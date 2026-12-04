"""
Named to sort after test_preprint_oai.py, whose expected XML hardcodes PKs.
"""

from datetime import timedelta

from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode

from repository import models as repository_models
from submission import models as submission_models
from utils.testing import helpers

DOMAIN = "api-scoping.domain.com"
OTHER_DOMAIN = "other-api-scoping.domain.com"


@override_settings(URL_CONFIG="domain")
class TestOAIGetRecordScoping(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.manager = helpers.create_user("api.scoping.manager@example.org")
        cls.owner = helpers.create_user("api.scoping.owner@example.org")
        cls.repository, cls.subject = helpers.create_repository(
            cls.press, [cls.manager], [], domain=DOMAIN
        )
        cls.other_repository = repository_models.Repository.objects.create(
            press=cls.press,
            name="Other",
            short_name="otherapi",
            object_name="Preprint",
            object_name_plural="Preprints",
            publisher="Publisher",
            live=True,
            domain=OTHER_DOMAIN,
        )
        cls.other_subject = repository_models.Subject.objects.create(
            repository=cls.other_repository,
            name="Other Subject",
            slug="other-subject",
            enabled=True,
        )
        cls.scheduled = helpers.create_preprint(
            cls.repository, cls.owner, cls.subject, title="Scheduled"
        )
        cls.scheduled.accept(date_published=timezone.now() + timedelta(days=7))
        cls.other_preprint = helpers.create_preprint(
            cls.other_repository, cls.owner, cls.other_subject, title="Elsewhere"
        )
        cls.other_preprint.accept(date_published=timezone.now() - timedelta(days=1))

        cls.journal, cls.other_journal = helpers.create_journals()
        cls.article = helpers.create_article(
            cls.journal,
            stage=submission_models.STAGE_PUBLISHED,
            date_published=timezone.now() - timedelta(days=1),
        )
        cls.scheduled_article = helpers.create_article(
            cls.journal,
            stage=submission_models.STAGE_PUBLISHED,
            date_published=timezone.now() + timedelta(days=7),
        )
        cls.other_article = helpers.create_article(
            cls.other_journal,
            stage=submission_models.STAGE_PUBLISHED,
            date_published=timezone.now() - timedelta(days=1),
        )

    def get_record(self, identifier, server_name):
        query = urlencode(
            dict(verb="GetRecord", metadataPrefix="oai_dc", identifier=identifier)
        )
        return self.client.get(
            f"{reverse('OAI_list_records')}?{query}", SERVER_NAME=server_name
        )

    def test_published_article_is_returned(self):
        response = self.get_record(f"oai:TST:id:{self.article.pk}", "testserver")
        self.assertNotContains(response, "idDoesNotExist")

    def test_scheduled_article_is_not_returned(self):
        response = self.get_record(
            f"oai:TST:id:{self.scheduled_article.pk}", "testserver"
        )
        self.assertContains(response, "idDoesNotExist")

    def test_other_journals_article_is_not_returned(self):
        response = self.get_record(f"oai:TST:id:{self.other_article.pk}", "testserver")
        self.assertContains(response, "idDoesNotExist")

    def test_issue_set_lists_only_published_articles(self):
        issue = helpers.create_issue(
            self.journal,
            vol=9,
            number=9,
            articles=[self.article, self.scheduled_article],
        )
        query = urlencode(
            dict(
                verb="ListRecords",
                metadataPrefix="oai_dc",
                set=f"{self.journal.code}:issue:{issue.pk}",
            )
        )
        response = self.client.get(
            f"{reverse('OAI_list_records')}?{query}", SERVER_NAME="testserver"
        )
        self.assertContains(response, f"id:{self.article.pk}</identifier>")
        self.assertNotContains(response, f"id:{self.scheduled_article.pk}</identifier>")

    def list_issue_set(self, journal, issue_pk, server_name):
        query = urlencode(
            dict(
                verb="ListRecords",
                metadataPrefix="oai_dc",
                set=f"{journal.code}:issue:{issue_pk}",
            )
        )
        return self.client.get(
            f"{reverse('OAI_list_records')}?{query}", SERVER_NAME=server_name
        )

    @override_settings(URL_CONFIG="path")
    def test_press_issue_set_hides_journals_hidden_from_press(self):
        self.other_journal.hide_from_press = True
        self.other_journal.save()
        issue = helpers.create_issue(
            self.other_journal, vol=8, number=8, articles=[self.other_article]
        )
        response = self.list_issue_set(self.other_journal, issue.pk, self.press.domain)
        self.assertNotContains(response, f"id:{self.other_article.pk}</identifier>")

    def test_issue_set_with_bad_pk_is_not_an_error(self):
        response = self.list_issue_set(self.journal, "abc", "testserver")
        self.assertEqual(response.status_code, 200)

    def test_scheduled_preprint_is_not_returned(self):
        response = self.get_record(f"oai:testrepo:id:{self.scheduled.pk}", DOMAIN)
        self.assertContains(response, "idDoesNotExist")

    def test_other_repositorys_preprint_is_not_returned(self):
        response = self.get_record(f"oai:testrepo:id:{self.other_preprint.pk}", DOMAIN)
        self.assertContains(response, "idDoesNotExist")

    def test_unknown_preprint_gives_an_oai_error(self):
        response = self.get_record("oai:testrepo:id:999999", DOMAIN)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "idDoesNotExist")
