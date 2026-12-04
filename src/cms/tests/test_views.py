__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

from unittest.mock import patch

from django.contrib.contenttypes.models import ContentType
from django.shortcuts import Http404
from django.test import TestCase, override_settings
from django.urls import reverse

from cms import models, views as cms_views
from utils.testing import helpers
from cms.tests import test_models


class ViewTests(test_models.TestCaseWithCMSData):
    @patch("cms.views.render")
    def test_view_page_journal(self, render):
        cms_views.view_page(self.request_journal, "test-name")
        render.assert_called_with(
            self.request_journal, "cms/page.html", {"page": self.journal_cms_page}
        )

    @patch("cms.views.render")
    def test_view_page_press(self, render):
        cms_views.view_page(self.request_press, "test-name")
        render.assert_called_with(
            self.request_press, "press/cms/page.html", {"page": self.press_cms_page}
        )

    @patch("os.path.exists")
    @patch("cms.logic.get_custom_templates_path")
    @patch("cms.views.render")
    def test_view_page_press_custom_template(self, render, get_path, path_exists):
        get_path.return_value = "fake/path/to/custom"
        path_exists.return_value = True
        self.press_cms_page.template = "custom/my_template.html"
        self.press_cms_page.save()
        cms_views.view_page(self.request_press, "test-name")
        render.assert_called_with(
            self.request_press, "custom/my_template.html", {"page": self.press_cms_page}
        )
        self.press_cms_page.template = ""
        self.press_cms_page.save()

    @patch("cms.logic.get_custom_templates_path")
    @patch("cms.views.render")
    def test_view_page_no_custom_folder_set_raises_error(self, _render, get_path):
        self.press_cms_page.template = "custom/my_template.html"
        self.press_cms_page.save()
        get_path.return_value = ""
        with self.assertRaises(Http404):
            cms_views.view_page(self.request_press, "test-name")
        self.press_cms_page.template = ""
        self.press_cms_page.save()

    @patch("os.path.exists")
    @patch("cms.logic.get_custom_templates_path")
    @patch("cms.views.render")
    def test_view_page_bad_custom_template_path_raises_error(
        self, _render, get_path, path_exists
    ):
        self.press_cms_page.template = "custom/my_template.html"
        self.press_cms_page.save()
        get_path.return_value = "fake/path/to/custom"
        path_exists.return_value = False
        with self.assertRaises(Http404):
            cms_views.view_page(self.request_press, "test-name")
        self.press_cms_page.template = ""
        self.press_cms_page.save()

    def test_draft_page_without_access_code_raises_http404(self):
        with self.assertRaises(Http404):
            cms_views.view_page(self.request_journal, "draft-page")

    def test_draft_page_with_wrong_access_code_raises_http404(self):
        self.request_journal.GET = {"access_code": "wrong-code"}
        with self.assertRaises(Http404):
            cms_views.view_page(self.request_journal, "draft-page")

    @patch("cms.views.render")
    def test_draft_page_with_correct_access_code_renders(self, render):
        from cms.models import Page

        page = Page.objects.get(pk=self.journal_draft_page.pk)
        self.request_journal.GET = {"access_code": str(page.preview_token)}
        cms_views.view_page(self.request_journal, "draft-page")
        render.assert_called_once()

    def test_published_page_with_stray_access_code_redirects_to_clean_url(self):
        # A published page must not 404 on a stray preview access_code, and it
        # must not serve the query-string variant either: it 301-redirects to
        # the clean canonical URL so the variant is not indexed separately.
        type(self.request_journal).path = "/site/test-name/"
        self.request_journal.GET = {"access_code": "some-code"}
        response = cms_views.view_page(self.request_journal, "test-name")
        self.assertEqual(response.status_code, 301)
        self.assertEqual(response["Location"], "/site/test-name/")

    def test_draft_page_token_persists_when_draft_status_toggled(self):
        page = self.journal_draft_page
        token = page.preview_token

        page.is_draft = False
        page.save()

        page.is_draft = True
        page.save()

        self.assertEqual(
            token,
            page.preview_token,
        )

        self.request_journal.GET = {"access_code": str(token)}
        with patch("cms.views.render") as render:
            cms_views.view_page(self.request_journal, "draft-page")
            render.assert_called_once()


@override_settings(URL_CONFIG="domain")
class CMSScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        journal_type = ContentType.objects.get_for_model(cls.journal_one)
        cls.own_nav = models.NavigationItem.objects.create(
            content_type=journal_type,
            object_id=cls.journal_one.pk,
            link_name="Own",
            link="own",
        )
        cls.other_nav = models.NavigationItem.objects.create(
            content_type=journal_type,
            object_id=cls.journal_two.pk,
            link_name="Other",
            link="other",
        )

    def setUp(self):
        self.client.force_login(self.editor)

    def get(self, url):
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def post(self, url, data):
        return self.client.post(url, data, SERVER_NAME=self.journal_one.domain)

    def test_other_site_nav_item_cannot_be_opened(self):
        url = reverse("cms_nav_edit", kwargs={"nav_id": self.other_nav.pk})
        self.assertEqual(self.get(url).status_code, 404)

    def test_own_nav_item_can_be_opened(self):
        url = reverse("cms_nav_edit", kwargs={"nav_id": self.own_nav.pk})
        self.assertEqual(self.get(url).status_code, 200)

    def test_nav_toggle_ignores_other_journal_fields(self):
        self.post(reverse("cms_nav"), {"nav": "is_archived"})
        self.journal_one.refresh_from_db()
        self.assertFalse(self.journal_one.is_archived)

    def test_nav_toggle_still_toggles_nav_fields(self):
        before = self.journal_one.nav_news
        self.post(reverse("cms_nav"), {"nav": "nav_news"})
        self.journal_one.refresh_from_db()
        self.assertEqual(self.journal_one.nav_news, not before)

    def test_nav_toggle_toggles_every_template_field(self):
        for field in (
            "nav_home",
            "nav_news",
            "nav_articles",
            "nav_issues",
            "nav_contact",
            "nav_start",
            "nav_review",
            "nav_sub",
        ):
            before = getattr(self.journal_one, field)
            self.post(reverse("cms_nav"), {"nav": field})
            self.journal_one.refresh_from_db()
            self.assertEqual(getattr(self.journal_one, field), not before, field)
