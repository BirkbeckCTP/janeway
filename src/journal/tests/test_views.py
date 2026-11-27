__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core import models as core_models
from journal import models as journal_models
from submission import models as submission_models
from utils.testing import helpers


class PublishedArticlesListViewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.sections = []
        cls.articles = []
        thirty_days_ago = timezone.now() - timezone.timedelta(days=30)
        for section_name in ["Article", "Review", "Comment", "Editorial"]:
            section = helpers.create_section(
                journal=cls.journal_one,
                name=section_name,
            )
            cls.sections.append(section)
            for num in range(1, 16):
                cls.articles.append(
                    helpers.create_article(
                        journal=cls.journal_one,
                        title=f"{section_name} {num}",
                        section=section,
                        stage="Published",
                        date_published=thirty_days_ago,
                    )
                )

    def setUp(self):
        self.client = Client()

    def test_count_no_filters(self):
        data = {}
        response = self.client.get("/articles/", data)
        self.assertIn(
            f"60 results",
            response.content.decode(),
        )

    def test_count_filtered_on_section(self):
        data = {"section__pk": self.sections[0].pk}
        response = self.client.get("/articles/", data)
        self.assertIn(
            f"15 results",
            response.content.decode(),
        )

    def test_counts_match_with_filters(self):
        data = {
            "section__pk": self.sections[0].pk,
        }
        response = self.client.get("/articles/", data)
        self.assertIn(
            f"15 results",
            response.content.decode(),
        )
        self.assertIn(
            f"Article (15)",
            response.content.decode(),
        )


class ArticleDownloadAccessTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.under_review = helpers.create_article(
            cls.journal_one,
            stage=submission_models.STAGE_UNDER_REVIEW,
        )
        cls.accepted = helpers.create_article(
            cls.journal_one,
            stage=submission_models.STAGE_ACCEPTED,
        )
        xml_file = core_models.File.objects.create(
            article_id=cls.accepted.pk,
            label="XML",
            mime_type="application/xml",
            uuid_filename="article.xml",
        )
        helpers.create_galley(cls.accepted, file_obj=xml_file)

    def download(self, url_name, identifier):
        return self.client.get(
            reverse(
                url_name,
                kwargs={"identifier_type": "id", "identifier": identifier},
            ),
            SERVER_NAME=self.journal_one.domain,
        )

    @override_settings(URL_CONFIG="domain")
    def test_xml_not_served_for_unpublished_article(self):
        response = self.download("serve_article_xml", self.accepted.pk)
        self.assertEqual(response.status_code, 404)

    @override_settings(URL_CONFIG="domain")
    def test_citation_downloads_refused_before_acceptance(self):
        for url_name in ("serve_article_ris", "serve_article_bib"):
            with self.subTest(url_name=url_name):
                response = self.download(url_name, self.under_review.pk)
                self.assertEqual(response.status_code, 403)


@override_settings(URL_CONFIG="domain")
class IssueManagementScopeTests(TestCase):
    """Issue management only works on the current journal's issues."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(
            cls.journal_one,
            email="editor_issue_scope@example.org",
        )
        cls.other_editor = helpers.create_editor(
            cls.journal_two,
            email="editor_issue_scope_two@example.org",
        )

    def setUp(self):
        self.article_one = helpers.create_article(self.journal_one)
        self.article_two = helpers.create_article(self.journal_two)
        self.issue_one = helpers.create_issue(
            self.journal_one, vol=1, number=1, articles=[self.article_one]
        )
        self.issue_two = helpers.create_issue(
            self.journal_two, vol=1, number=1, articles=[self.article_two]
        )
        self.client.force_login(self.editor)

    def post(self, url, data=None):
        return self.client.post(url, data or {}, SERVER_NAME=self.journal_one.domain)

    def get(self, url):
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def test_other_journal_issue_cannot_be_opened(self):
        url = reverse("manage_issues_id", kwargs={"issue_id": self.issue_two.pk})
        self.assertEqual(self.get(url).status_code, 404)

    def test_other_journal_issue_cannot_be_deleted(self):
        url = reverse("manage_issues_id", kwargs={"issue_id": self.issue_two.pk})
        self.post(url, {"delete_issue": ""})
        self.assertTrue(
            self.journal_two.issue_set.filter(pk=self.issue_two.pk).exists()
        )

    def test_other_journal_issue_cannot_be_made_current(self):
        response = self.post(
            reverse("manage_issues"), {"make_current": self.issue_two.pk}
        )
        self.assertEqual(response.status_code, 404)
        self.journal_one.refresh_from_db()
        self.assertNotEqual(self.journal_one.current_issue, self.issue_two)

    def test_own_issue_can_be_made_current(self):
        self.post(reverse("manage_issues"), {"make_current": self.issue_one.pk})
        self.journal_one.refresh_from_db()
        self.assertEqual(self.journal_one.current_issue, self.issue_one)

    def test_own_issue_can_be_deleted(self):
        url = reverse("manage_issues_id", kwargs={"issue_id": self.issue_one.pk})
        self.post(url, {"delete_issue": ""})
        self.assertFalse(
            self.journal_one.issue_set.filter(pk=self.issue_one.pk).exists()
        )

    def remove_url(self, issue):
        return reverse(
            "manage_issues_event", kwargs={"issue_id": issue.pk, "event": "remove"}
        )

    def test_remove_article_on_get_does_nothing(self):
        self.get(f"{self.remove_url(self.issue_one)}?article={self.article_one.pk}")
        self.assertIn(self.article_one, self.issue_one.articles.all())

    def test_remove_article_on_post(self):
        self.post(self.remove_url(self.issue_one), {"article": self.article_one.pk})
        self.assertNotIn(self.article_one, self.issue_one.articles.all())

    def test_other_journal_issue_galley_cannot_be_deleted(self):
        galley_file = core_models.File.objects.create(
            label="Issue PDF",
            original_filename="issue.pdf",
            uuid_filename="issue-scope-test.pdf",
        )
        journal_models.IssueGalley.objects.create(
            file=galley_file, issue=self.issue_two
        )
        url = reverse("issue_galley", kwargs={"issue_id": self.issue_two.pk})
        response = self.post(url, {"delete": ""})
        self.assertEqual(response.status_code, 404)
        self.assertTrue(
            journal_models.IssueGalley.objects.filter(issue=self.issue_two).exists()
        )

    def test_other_issue_editor_cannot_be_removed(self):
        issue_editor = journal_models.IssueEditor.objects.create(
            issue=self.issue_two,
            account=self.other_editor,
        )
        url = reverse(
            "manage_remove_issue_editor", kwargs={"issue_id": self.issue_one.pk}
        )
        self.post(url, {"user_remove": issue_editor.pk})
        self.assertTrue(
            journal_models.IssueEditor.objects.filter(pk=issue_editor.pk).exists()
        )

    def test_own_issue_editor_can_be_removed(self):
        issue_editor = journal_models.IssueEditor.objects.create(
            issue=self.issue_one,
            account=self.editor,
        )
        url = reverse(
            "manage_remove_issue_editor", kwargs={"issue_id": self.issue_one.pk}
        )
        self.post(url, {"user_remove": issue_editor.pk})
        self.assertFalse(
            journal_models.IssueEditor.objects.filter(pk=issue_editor.pk).exists()
        )


@override_settings(URL_CONFIG="domain")
class PublisherNoteScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(
            cls.journal_one,
            email="editor_note_scope@example.org",
        )
        cls.article_one = helpers.create_article(cls.journal_one, stage="Published")
        cls.article_two = helpers.create_article(cls.journal_two, stage="Published")

    def setUp(self):
        self.own_note = submission_models.PublisherNote.objects.create(text="Own")
        self.article_one.publisher_notes.add(self.own_note)
        self.other_note = submission_models.PublisherNote.objects.create(text="Other")
        self.article_two.publisher_notes.add(self.other_note)
        self.client.force_login(self.editor)
        self.url = reverse(
            "manage_archive_article", kwargs={"article_id": self.article_one.pk}
        )

    def post(self, data):
        return self.client.post(self.url, data, SERVER_NAME=self.journal_one.domain)

    def test_other_article_note_cannot_be_deleted(self):
        response = self.post({"delete_note": self.other_note.pk})
        self.assertEqual(response.status_code, 404)
        self.assertTrue(
            submission_models.PublisherNote.objects.filter(
                pk=self.other_note.pk
            ).exists()
        )

    def test_other_article_note_cannot_be_edited(self):
        response = self.post(
            {"save_publisher_note": self.other_note.pk, "text": "Changed"}
        )
        self.assertEqual(response.status_code, 404)
        self.other_note.refresh_from_db()
        self.assertEqual(self.other_note.text, "Other")

    def test_own_note_can_be_edited_and_deleted(self):
        self.post({"save_publisher_note": self.own_note.pk, "text": "Changed"})
        self.own_note.refresh_from_db()
        self.assertEqual(self.own_note.text, "Changed")
        self.post({"delete_note": self.own_note.pk})
        self.assertFalse(
            submission_models.PublisherNote.objects.filter(pk=self.own_note.pk).exists()
        )
