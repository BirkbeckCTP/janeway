__copyright__ = "Copyright 2025 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

from django.contrib.contenttypes.models import ContentType
from django.urls import reverse
from django.test import TestCase, override_settings

from core import models as core_models
from press import views as press_views
from utils import models as utils_models
from utils.testing import helpers


class PressViewTestsWithData(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.press_manager = helpers.create_user(
            username="rcuaekqhrswerhrttydo@example.org",
        )
        cls.press_manager.is_active = True
        cls.press_manager.is_staff = True
        cls.press_manager.save()
        cls.contact_person = helpers.create_contact_person(
            cls.press_manager,
            cls.press,
        )
        cls.press_content_type = ContentType.objects.get_for_model(cls.press)


class URLWithReturnTests(PressViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_press_nav_account_links_do_not_have_return(self):
        """
        Check that the url_with_return tag has *not* been used
        in the site nav links for login and registration.
        """
        response = self.client.get(
            "/",
            SERVER_NAME=self.press.domain,
        )
        content = response.content.decode()
        self.assertNotIn("/login/?next=", content)
        self.assertNotIn("/register/step/1/?next=", content)


@override_settings(URL_CONFIG="domain")
class MergeUsersPermissionTests(PressViewTestsWithData):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.superuser = helpers.create_user(
            "merge-super@example.org",
            is_superuser=True,
            is_staff=True,
            is_active=True,
        )

    def merge(self, user, from_account, to_account):
        self.client.force_login(user)
        return self.client.post(
            reverse("merge_users"),
            {"from": from_account.pk, "to": to_account.pk},
            SERVER_NAME=self.press.domain,
        )

    def test_missing_account_redirects_without_merging(self):
        self.client.force_login(self.press_manager)
        response = self.client.post(
            reverse("merge_users"),
            {"from": 999999, "to": self.press_manager.pk},
            SERVER_NAME=self.press.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            core_models.Account.objects.filter(pk=self.press_manager.pk).exists()
        )

    def test_staff_cannot_merge_superuser_away(self):
        response = self.merge(self.press_manager, self.superuser, self.press_manager)
        self.assertEqual(response.status_code, 403)
        self.assertTrue(
            core_models.Account.objects.filter(pk=self.superuser.pk).exists()
        )

    def test_staff_cannot_merge_into_superuser(self):
        other = helpers.create_user("merge-other@example.org", is_active=True)
        response = self.merge(self.press_manager, other, self.superuser)
        self.assertEqual(response.status_code, 403)
        self.assertTrue(core_models.Account.objects.filter(pk=other.pk).exists())

    def test_staff_can_merge_other_accounts(self):
        one = helpers.create_user("merge-one@example.org", is_active=True)
        two = helpers.create_user("merge-two@example.org", is_active=True)
        response = self.merge(self.press_manager, one, two)
        self.assertEqual(response.status_code, 302)
        self.assertFalse(core_models.Account.objects.filter(pk=one.pk).exists())


class PressContactTests(PressViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_press_contact_GET(self):
        response = self.client.get(
            reverse("press_contact"),
            SERVER_NAME=self.press.domain,
        )
        self.assertEqual(
            self.contact_person.account.email,
            response.context["contacts"][0].account.email,
        )
        self.assertEqual(
            [(self.contact_person.pk, self.contact_person.account.full_name())],
            response.context["contact_form"].fields["contact_person"].choices,
        )
        self.assertTemplateUsed("press/journal/contact.html")

    @override_settings(URL_CONFIG="domain")
    def test_journal_contact_view_redirects_to_press_contact_when_no_journal(self):
        """
        The tested behavior is for backwards compatibility,
        since the press used to use the journal 'contact' view.
        """
        response = self.client.get(
            reverse("contact"),
            SERVER_NAME=self.press.domain,
            follow=True,
        )
        self.assertIn((reverse("press_contact"), 302), response.redirect_chain)

    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    def test_press_contact_POST(self):
        post_data = {
            "contact_person": self.contact_person.pk,
            "sender": "santa@example.org",
            "subject": "Merry Christmas",
            "body": "Tis the season\nTo be jolly",
        }
        self.client.post(
            reverse("press_contact"),
            post_data,
            SERVER_NAME=self.press.domain,
        )
        self.assertTrue(
            utils_models.LogEntry.objects.filter(
                actor_email="santa@example.org",
                content_type=self.press_content_type,
                object_id=self.press.pk,
            ).exists()
        )
