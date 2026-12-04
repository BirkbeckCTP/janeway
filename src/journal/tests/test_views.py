__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.http import HttpResponse
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core import models as core_models
from core.logic import reverse_with_query
from journal import models as journal_models
from submission import models as submission_models
from utils import models as utils_models
from utils.testing import helpers


class JournalViewTestsWithData(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor_one = helpers.create_editor(
            cls.journal_one,
            email="editor_jiqjgaysqge1pahnj4xn@example.org",
            first_name="Editor",
            last_name="One",
        )
        cls.editor_two = helpers.create_editor(
            cls.journal_one,
            email="editor_iw9pm21rrrxhm9kp5rfa@example.org",
            first_name="Editor",
            last_name="Two",
        )
        cls.contact_person_one = helpers.create_contact_person(
            cls.editor_one,
            cls.journal_one,
        )
        cls.contact_person_two = helpers.create_contact_person(
            cls.editor_two,
            cls.journal_one,
        )
        cls.journal_content_type = ContentType.objects.get_for_model(cls.journal_one)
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


class PublishedArticlesListViewTests(JournalViewTestsWithData):
    def setUp(self):
        self.client = Client()

    def test_count_no_filters(self):
        data = {}
        response = self.client.get("/articles/", data)
        self.assertIn(
            "60 results",
            response.content.decode(),
        )

    def test_count_filtered_on_section(self):
        data = {"section__pk": self.sections[0].pk}
        response = self.client.get("/articles/", data)
        self.assertIn(
            "15 results",
            response.content.decode(),
        )

    def test_counts_match_with_filters(self):
        data = {
            "section__pk": self.sections[0].pk,
        }
        response = self.client.get("/articles/", data)
        self.assertIn(
            "15 results",
            response.content.decode(),
        )
        self.assertIn(
            "Article (15)",
            response.content.decode(),
        )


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


@override_settings(URL_CONFIG="domain")
class ArticleFileScopeTests(TestCase):
    """File views only act on files that belong to the article in the URL."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(
            cls.journal_one,
            email="editor_file_scope@example.org",
        )
        cls.article = helpers.create_article(cls.journal_one)
        cls.other_article = helpers.create_article(cls.journal_one)
        cls.other_journal_article = helpers.create_article(cls.journal_two)

    def setUp(self):
        self.own_file = self.make_file(self.article, "own.docx")
        self.other_file = self.make_file(self.other_journal_article, "other.docx")
        self.same_journal_file = self.make_file(self.other_article, "sibling.docx")
        self.client.force_login(self.editor)
        patcher = mock.patch.object(core_models.File, "unlink_file")
        patcher.start()
        self.addCleanup(patcher.stop)
        serve_patcher = mock.patch(
            "core.files.serve_file_to_browser",
            return_value=HttpResponse("served"),
        )
        self.serve = serve_patcher.start()
        self.addCleanup(serve_patcher.stop)

    @staticmethod
    def make_file(article, name):
        return core_models.File.objects.create(
            article_id=article.pk,
            label=name,
            original_filename=name,
            uuid_filename=f"scope-{name}",
        )

    @staticmethod
    def add_history(file_object, name):
        history = core_models.FileHistory.objects.create(
            original_filename=name,
            uuid_filename=f"history-{name}",
        )
        file_object.history.add(history)
        return history

    def get(self, url):
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def post(self, url, data=None):
        return self.client.post(url, data or {}, SERVER_NAME=self.journal_one.domain)

    def test_file_delete_rejects_files_from_other_articles(self):
        for file_object in (self.other_file, self.same_journal_file):
            with self.subTest(file=file_object.original_filename):
                url = reverse(
                    "file_delete",
                    kwargs={"article_id": self.article.pk, "file_id": file_object.pk},
                )
                response = self.post(f"{url}?return=/")
                self.assertIn(response.status_code, (403, 404))
                self.assertTrue(
                    core_models.File.objects.filter(pk=file_object.pk).exists()
                )

    def test_file_delete_still_deletes_own_file(self):
        url = reverse(
            "file_delete",
            kwargs={"article_id": self.article.pk, "file_id": self.own_file.pk},
        )
        response = self.post(f"{url}?return=/")
        self.assertEqual(response.status_code, 302)
        self.assertFalse(core_models.File.objects.filter(pk=self.own_file.pk).exists())

    def test_replace_article_file_rejects_other_articles_file(self):
        url = reverse(
            "article_file_replace",
            kwargs={
                "identifier_type": "id",
                "identifier": self.article.pk,
                "file_id": self.other_file.pk,
            },
        )
        response = self.get(url)
        self.assertIn(response.status_code, (403, 404))

    def test_submit_files_info_rejects_other_articles_file(self):
        url = reverse(
            "submit_replacement_files_info",
            kwargs={"article_id": self.article.pk, "file_id": self.other_file.pk},
        )
        response = self.post(url, {"label": "Changed", "description": "Changed"})
        self.assertIn(response.status_code, (403, 404))
        self.other_file.refresh_from_db()
        self.assertEqual(self.other_file.label, "other.docx")

    def reinstate_url(self, file_object, history):
        url = reverse(
            "file_reinstate",
            kwargs={
                "article_id": self.article.pk,
                "file_id": file_object.pk,
                "file_history_id": history.pk,
            },
        )
        return f"{url}?return=/"

    def test_file_reinstate_requires_post(self):
        history = self.add_history(self.own_file, "old.docx")
        response = self.get(self.reinstate_url(self.own_file, history))
        self.assertEqual(response.status_code, 405)
        self.own_file.refresh_from_db()
        self.assertEqual(self.own_file.original_filename, "own.docx")

    def test_file_reinstate_rejects_history_of_another_file(self):
        history = self.add_history(self.other_file, "foreign.docx")
        response = self.post(self.reinstate_url(self.own_file, history))
        self.assertEqual(response.status_code, 404)
        self.own_file.refresh_from_db()
        self.assertEqual(self.own_file.original_filename, "own.docx")

    def test_file_reinstate_still_reinstates_own_history(self):
        history = self.add_history(self.own_file, "old.docx")
        response = self.post(self.reinstate_url(self.own_file, history))
        self.assertEqual(response.status_code, 302)
        self.own_file.refresh_from_db()
        self.assertEqual(self.own_file.original_filename, "old.docx")

    def history_download_url(self, history):
        return reverse(
            "article_file_history_download",
            kwargs={
                "identifier_type": "id",
                "identifier": self.article.pk,
                "file_id": history.pk,
            },
        )

    def test_file_history_download_rejects_other_articles_history(self):
        history = self.add_history(self.other_file, "foreign.docx")
        response = self.get(self.history_download_url(history))
        self.assertEqual(response.status_code, 404)
        self.serve.assert_not_called()

    def test_file_history_download_checks_the_history_not_a_file_with_its_pk(self):
        # A File on this article that happens to share the FileHistory's pk.
        history = core_models.FileHistory.objects.create(
            pk=900001,
            original_filename="foreign.docx",
            uuid_filename="history-foreign.docx",
        )
        self.other_file.history.add(history)
        core_models.File.objects.create(
            pk=900001,
            article_id=self.article.pk,
            original_filename="same-pk.docx",
            uuid_filename="same-pk.docx",
        )
        response = self.get(self.history_download_url(history))
        self.assertEqual(response.status_code, 404)
        self.serve.assert_not_called()

    def test_file_history_download_still_serves_own_history(self):
        history = self.add_history(self.own_file, "old.docx")
        response = self.get(self.history_download_url(history))
        self.assertEqual(response.status_code, 200)
        self.serve.assert_called_once()

    def file_history_url(self, file_object):
        url = reverse(
            "file_history",
            kwargs={"article_id": self.article.pk, "file_id": file_object.pk},
        )
        return f"{url}?return=/"

    def test_file_history_rejects_other_articles_file(self):
        for file_object in (self.other_file, self.same_journal_file):
            with self.subTest(file=file_object.original_filename):
                response = self.get(self.file_history_url(file_object))
                self.assertIn(response.status_code, (403, 404))

    def test_file_history_still_shows_own_file(self):
        response = self.get(self.file_history_url(self.own_file))
        self.assertEqual(response.status_code, 200)

    def make_galley_url(self, file_object):
        url = reverse(
            "article_file_make_galley",
            kwargs={"article_id": self.article.pk, "file_id": file_object.pk},
        )
        return f"{url}?return=/"

    @mock.patch("production.logic.save_galley")
    def test_make_galley_rejects_other_articles_file(self, save_galley):
        for file_object in (self.other_file, self.same_journal_file):
            with self.subTest(file=file_object.original_filename):
                response = self.get(self.make_galley_url(file_object))
                self.assertIn(response.status_code, (403, 404))
        save_galley.assert_not_called()

    @mock.patch("production.logic.save_galley")
    @mock.patch.object(core_models.File, "get_file", return_value=b"content")
    def test_make_galley_still_uses_own_file(self, get_file, save_galley):
        response = self.get(self.make_galley_url(self.own_file))
        self.assertEqual(response.status_code, 302)
        save_galley.assert_called_once()


class DownloadGalleyScopeTests(TestCase):
    """A galley is only served through the article it belongs to."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.article = helpers.create_article(
            cls.journal_one,
            stage=submission_models.STAGE_PUBLISHED,
            date_published=timezone.now() - timezone.timedelta(days=1),
        )
        cls.other_article = helpers.create_article(
            cls.journal_one,
            stage=submission_models.STAGE_PUBLISHED,
            date_published=timezone.now() - timezone.timedelta(days=1),
        )
        cls.galley = helpers.create_galley(cls.article, public=True)
        cls.other_galley = helpers.create_galley(cls.other_article, public=True)

    def setUp(self):
        patcher = mock.patch(
            "core.files.serve_file_to_browser",
            return_value=HttpResponse("served"),
        )
        self.serve = patcher.start()
        self.addCleanup(patcher.stop)

    def download(self, galley):
        url = reverse(
            "article_download_galley",
            kwargs={"article_id": self.article.pk, "galley_id": galley.pk},
        )
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def test_other_articles_galley_is_not_served(self):
        response = self.download(self.other_galley)
        self.assertEqual(response.status_code, 404)
        self.serve.assert_not_called()

    def test_own_galley_is_served(self):
        response = self.download(self.galley)
        self.assertEqual(response.status_code, 200)
        self.serve.assert_called_once()


class JournalContactTests(JournalViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_contact_GET(self):
        response = self.client.get(
            reverse("contact"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(
            self.contact_person_one.account.email,
            response.context["contacts"][0].account.email,
        )
        self.assertEqual(
            [
                (self.contact_person_one.pk, self.editor_one.full_name()),
                (self.contact_person_two.pk, self.editor_two.full_name()),
            ],
            response.context["contact_form"].fields["contact_person"].choices,
        )

    @override_settings(URL_CONFIG="domain")
    def test_journal_contact_with_recipient_GET(self):
        url = reverse(
            "journal_contact_with_recipient",
            kwargs={"contact_person_id": self.contact_person_two.pk},
        )
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(
            self.contact_person_two.pk,
            response.context["contact_form"].fields["contact_person"].initial,
        )

    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    def test_contact_POST(self):
        post_data = {
            "contact_person": self.contact_person_one.pk,
            "sender": "santa@example.org",
            "subject": "Merry Christmas",
            "body": "Tis the season\nTo be jolly",
        }
        self.client.post(
            reverse("contact"),
            post_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(
            utils_models.LogEntry.objects.filter(
                actor_email="santa@example.org",
                content_type=self.journal_content_type,
                object_id=self.journal_one.pk,
            ).exists()
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_GET_announces_required_message_body(self):
        response = self.client.get(
            reverse("contact"),
            SERVER_NAME=self.journal_one.domain,
        )
        content = response.content.decode()
        self.assertIn('aria-required="true"', content)

    @override_settings(URL_CONFIG="domain")
    def test_contact_GET_body_is_plain_textarea(self):
        from django import forms as django_forms
        from tinymce.widgets import TinyMCE

        response = self.client.get(
            reverse("contact"),
            SERVER_NAME=self.journal_one.domain,
        )
        widget = response.context["contact_form"].fields["body"].widget
        self.assertNotIsInstance(widget, TinyMCE)
        self.assertIsInstance(widget, django_forms.Textarea)

    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    def test_contact_POST_email_names_journal_and_press(self):
        from django.core import mail

        post_data = {
            "contact_person": self.contact_person_one.pk,
            "sender": "santa@example.org",
            "subject": "Where am I from?",
            "body": "A message of unclear provenance.",
        }
        self.client.post(
            reverse("contact"),
            post_data,
            SERVER_NAME=self.journal_one.domain,
        )
        message = mail.outbox[-1]
        self.assertIn(self.journal_one.name, message.body)
        self.assertIn(self.press.name, message.body)

    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    def test_contact_invalid_POST_error_summary(self):
        post_data = {
            "contact_person": self.contact_person_one.pk,
            "sender": "not-an-email-address",
            "subject": "Merry Christmas",
            "body": "",
        }
        response = self.client.post(
            reverse("contact"),
            post_data,
            SERVER_NAME=self.journal_one.domain,
        )
        content = response.content.decode()
        self.assertIn('id="form-errors-heading"', content)
        self.assertIn('aria-labelledby="form-errors-heading"', content)
        self.assertIn("There is a problem with the form", content)
        self.assertIn("<dl>", content)
        self.assertIn('<a href="#id_sender">', content)
        self.assertIn('<a href="#id_body">', content)
        self.assertIn(
            "Provide a valid email address in the format name@domain.com.",
            content,
        )
        self.assertIn(
            "Enter the message you would like to send.",
            content,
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
class FileDeleteTests(TestCase):
    """The file delete view asks for confirmation and only deletes on POST."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(
            cls.journal_one,
            email="editor_file_delete@example.org",
        )
        cls.regular_user = helpers.create_regular_user()
        cls.article = helpers.create_article(cls.journal_one)

    def setUp(self):
        self.file = core_models.File.objects.create(
            article_id=self.article.pk,
            label="Manuscript",
            original_filename="manuscript.docx",
            uuid_filename="file-delete-test.docx",
            owner=self.editor,
        )
        self.delete_url = reverse(
            "file_delete",
            kwargs={"article_id": self.article.pk, "file_id": self.file.pk},
        )
        self.return_url = reverse(
            "document_management", kwargs={"article_id": self.article.pk}
        )
        self.client.force_login(self.editor)

        # No test file is written to disk, so stub out the unlinking of the
        # stored copy. This keeps the tests off the real files directory and
        # stops File.unlink_file printing "file_not_found".
        patcher = mock.patch.object(core_models.File, "unlink_file")
        self.unlink_file = patcher.start()
        self.addCleanup(patcher.stop)

    def get(self, url):
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def post(self, url):
        return self.client.post(url, SERVER_NAME=self.journal_one.domain)

    def file_exists(self):
        return core_models.File.objects.filter(pk=self.file.pk).exists()

    def test_get_shows_confirmation_and_does_not_delete(self):
        response = self.get(f"{self.delete_url}?return={self.return_url}")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "admin/journal/file_delete.html")
        self.assertContains(response, "manuscript.docx")
        self.assertTrue(self.file_exists())
        self.unlink_file.assert_not_called()

    def test_get_without_return_does_not_error_or_delete(self):
        response = self.get(self.delete_url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.file_exists())

    def cancel_link(self, href):
        return f'<a href="{href}" class="button no-bottom-margin">'

    def test_cancel_link_points_to_return_url(self):
        response = self.get(f"{self.delete_url}?return={self.return_url}")
        self.assertContains(response, self.cancel_link(self.return_url))

    def test_cancel_link_falls_back_when_return_is_unsafe(self):
        for unsafe in ("", "https://evil.example.com/", "//evil.example.com/"):
            with self.subTest(return_url=unsafe):
                response = self.get(f"{self.delete_url}?return={unsafe}")
                self.assertContains(response, self.cancel_link(self.return_url))
                # The page chrome echoes the request URL in hidden fields, so
                # only check that nothing links off-site.
                self.assertNotContains(response, 'href="https://evil.example.com')
                self.assertNotContains(response, 'href="//evil.example.com')

    def test_following_cancel_link_keeps_file(self):
        response = self.get(f"{self.delete_url}?return={self.return_url}")
        self.assertContains(response, self.cancel_link(self.return_url))
        response = self.get(self.return_url)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.file_exists())
        self.unlink_file.assert_not_called()

    def test_post_deletes_file_and_redirects_to_return(self):
        response = self.post(f"{self.delete_url}?return={self.return_url}")
        self.assertRedirects(response, self.return_url, fetch_redirect_response=False)
        self.assertFalse(self.file_exists())
        self.unlink_file.assert_called_once()

    def test_post_without_return_falls_back_to_document_management(self):
        response = self.post(self.delete_url)
        self.assertRedirects(response, self.return_url, fetch_redirect_response=False)
        self.assertFalse(self.file_exists())

    def test_unsafe_return_url_is_ignored(self):
        for unsafe in ("https://evil.example.com/", "//evil.example.com/"):
            with self.subTest(return_url=unsafe):
                file = core_models.File.objects.create(
                    article_id=self.article.pk,
                    original_filename="other.docx",
                    uuid_filename="file-delete-other.docx",
                    owner=self.editor,
                )
                url = reverse(
                    "file_delete",
                    kwargs={"article_id": self.article.pk, "file_id": file.pk},
                )
                response = self.post(f"{url}?return={unsafe}")
                self.assertRedirects(
                    response, self.return_url, fetch_redirect_response=False
                )

    def test_post_writes_log_entry(self):
        file_pk = self.file.pk
        self.post(f"{self.delete_url}?return={self.return_url}")
        entry = utils_models.LogEntry.objects.get(types="File Deleted")
        self.assertEqual(entry.actor, self.editor)
        self.assertEqual(entry.target, self.article)
        self.assertIn(str(file_pk), entry.description)
        self.assertIn("manuscript.docx", entry.description)
        self.assertIn("file-delete-test.docx", entry.description)
        self.assertIn(self.editor.username, entry.description)

    def test_get_writes_no_log_entry(self):
        self.get(self.delete_url)
        self.assertFalse(
            utils_models.LogEntry.objects.filter(types="File Deleted").exists()
        )

    def test_user_without_permission_cannot_delete(self):
        self.client.force_login(self.regular_user)
        for method in (self.get, self.post):
            with self.subTest(method=method.__name__):
                response = method(self.delete_url)
                self.assertNotEqual(response.status_code, 200)
                self.assertTrue(self.file_exists())
        self.unlink_file.assert_not_called()
        self.assertFalse(
            utils_models.LogEntry.objects.filter(types="File Deleted").exists()
        )

    def test_replace_page_delete_param_redirects_to_confirmation(self):
        url = reverse(
            "article_file_replace",
            kwargs={
                "identifier_type": "id",
                "identifier": self.article.pk,
                "file_id": self.file.pk,
            },
        )
        response = self.get(f"{url}?delete=1")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith(self.delete_url))
        self.assertIn("return=", response.url)
        self.assertTrue(self.file_exists())
