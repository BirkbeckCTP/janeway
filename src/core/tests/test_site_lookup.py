from django.apps import apps
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.http import Http404
from django.test import TestCase

from cms import models as cms_models
from comms import models as comms_models
from core import models as core_models
from core.model_utils import AbstractSiteChild, get_site_object_or_404
from journal import models as journal_models
from press import models as press_models
from repository import models as repository_models
from review import models as review_models
from utils.testing import helpers


class GetSiteObjectTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.issue_one = helpers.create_issue(cls.journal_one, vol=1, number=1)
        cls.issue_two = helpers.create_issue(cls.journal_two, vol=1, number=1)
        cls.form_one = review_models.ReviewForm.objects.create(
            journal=cls.journal_one, name="Form one"
        )
        cls.form_two = review_models.ReviewForm.objects.create(
            journal=cls.journal_two, name="Form two"
        )
        cls.journal_news = comms_models.NewsItem.objects.create(
            object=cls.journal_one, title="Journal news", body="Body"
        )
        cls.press_news = comms_models.NewsItem.objects.create(
            object=cls.press, title="Press news", body="Body"
        )
        cls.journal_nav = cms_models.NavigationItem.objects.create(
            content_type=ContentType.objects.get_for_model(cls.journal_one),
            object_id=cls.journal_one.pk,
            link_name="Journal nav",
            link="journal-nav",
        )

    def test_issue_is_returned_on_its_journal(self):
        self.assertEqual(
            get_site_object_or_404(
                journal_models.Issue, self.journal_one, pk=self.issue_one.pk
            ),
            self.issue_one,
        )

    def test_issue_is_404_on_another_journal(self):
        with self.assertRaises(Http404):
            get_site_object_or_404(
                journal_models.Issue, self.journal_one, pk=self.issue_two.pk
            )

    def test_review_form_is_scoped_to_its_journal(self):
        self.assertEqual(
            get_site_object_or_404(
                review_models.ReviewForm, self.journal_one, pk=self.form_one.pk
            ),
            self.form_one,
        )
        with self.assertRaises(Http404):
            get_site_object_or_404(
                review_models.ReviewForm, self.journal_one, pk=self.form_two.pk
            )

    def test_generic_child_is_returned_on_its_journal(self):
        self.assertEqual(
            get_site_object_or_404(
                comms_models.NewsItem, self.journal_one, pk=self.journal_news.pk
            ),
            self.journal_news,
        )
        self.assertEqual(
            get_site_object_or_404(
                cms_models.NavigationItem, self.journal_one, pk=self.journal_nav.pk
            ),
            self.journal_nav,
        )

    def test_generic_child_is_404_on_another_journal(self):
        with self.assertRaises(Http404):
            get_site_object_or_404(
                comms_models.NewsItem, self.journal_two, pk=self.journal_news.pk
            )
        with self.assertRaises(Http404):
            get_site_object_or_404(
                cms_models.NavigationItem, self.journal_two, pk=self.journal_nav.pk
            )

    def test_generic_child_is_returned_on_the_press(self):
        self.assertEqual(
            get_site_object_or_404(
                comms_models.NewsItem, self.press, pk=self.press_news.pk
            ),
            self.press_news,
        )

    def test_generic_child_keeps_press_and_journal_apart(self):
        # The press and a journal can share a pk, so the content type matters.
        with self.assertRaises(Http404):
            get_site_object_or_404(
                comms_models.NewsItem, self.press, pk=self.journal_news.pk
            )
        with self.assertRaises(Http404):
            get_site_object_or_404(
                comms_models.NewsItem, self.journal_one, pk=self.press_news.pk
            )

    def test_queryset_is_accepted(self):
        issues = journal_models.Issue.objects.filter(volume=1)
        self.assertEqual(
            get_site_object_or_404(issues, self.journal_one, pk=self.issue_one.pk),
            self.issue_one,
        )
        with self.assertRaises(Http404):
            get_site_object_or_404(issues, self.journal_one, pk=self.issue_two.pk)

    def test_manager_is_accepted(self):
        self.assertEqual(
            get_site_object_or_404(
                journal_models.Issue.objects, self.journal_one, pk=self.issue_one.pk
            ),
            self.issue_one,
        )

    def test_lookup_need_not_be_pk(self):
        self.assertEqual(
            get_site_object_or_404(
                journal_models.Issue,
                self.journal_one,
                volume=1,
                issue=self.issue_one.issue,
            ),
            self.issue_one,
        )

    def test_extra_filters_must_also_match(self):
        with self.assertRaises(Http404):
            get_site_object_or_404(
                journal_models.Issue, self.journal_one, pk=self.issue_one.pk, volume=99
            )

    def test_missing_object_is_404(self):
        with self.assertRaises(Http404):
            get_site_object_or_404(journal_models.Issue, self.journal_one, pk=0)

    def test_no_site_is_404(self):
        with self.assertRaises(Http404):
            get_site_object_or_404(journal_models.Issue, None, pk=self.issue_one.pk)
        with self.assertRaises(Http404):
            get_site_object_or_404(comms_models.NewsItem, None, pk=self.journal_news.pk)

    def test_model_without_mixin_is_refused(self):
        galley = helpers.create_galley(helpers.create_article(self.journal_one))
        with self.assertRaises(TypeError):
            get_site_object_or_404(core_models.Galley, self.journal_one, pk=galley.pk)

    def test_lookup_key_can_be_a_path(self):
        class GalleyLike(AbstractSiteChild):
            SITE_LOOKUP_KEY = "article__journal"

        self.assertEqual(
            GalleyLike.get_site_lookup(self.journal_one),
            {"article__journal": self.journal_one},
        )

    def test_multi_child_follows_the_kind_of_site(self):
        journal_group = core_models.EditorialGroup.objects.create(
            name="Journal group", journal=self.journal_one, sequence=1
        )
        press_group = core_models.EditorialGroup.objects.create(
            name="Press group", press=self.press, sequence=1
        )
        self.assertEqual(
            get_site_object_or_404(
                core_models.EditorialGroup, self.journal_one, pk=journal_group.pk
            ),
            journal_group,
        )
        self.assertEqual(
            get_site_object_or_404(
                core_models.EditorialGroup, self.press, pk=press_group.pk
            ),
            press_group,
        )
        with self.assertRaises(Http404):
            get_site_object_or_404(
                core_models.EditorialGroup, self.press, pk=journal_group.pk
            )
        with self.assertRaises(Http404):
            get_site_object_or_404(
                core_models.EditorialGroup, self.journal_two, pk=journal_group.pk
            )


# Generic foreign keys that point at something other than a site.
NOT_SITE_LINKED = {"AltText", "Task", "LogEntry"}


class SiteChildCoverageTests(TestCase):
    """Every model linked to a site declares how, and the lookup works."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal, _ = helpers.create_journals()
        cls.repository, _ = helpers.create_repository(
            cls.press, [], [], domain="site-coverage-repo.example.org"
        )
        cls.sites = {
            journal_models.Journal: cls.journal,
            repository_models.Repository: cls.repository,
            press_models.Press: cls.press,
        }

    def site_linked_models(self):
        for model in apps.get_models():
            if model in self.sites or model.__name__.startswith("Historical"):
                continue
            site_fields = [
                field
                for field in model._meta.get_fields()
                if getattr(field, "many_to_one", False)
                and field.concrete
                and field.related_model in self.sites
                and not field.name.startswith("email_")
            ]
            generic = [
                field
                for field in model._meta.private_fields
                if isinstance(field, GenericForeignKey)
            ]
            if site_fields:
                yield model, [field.related_model for field in site_fields]
            elif generic and model.__name__ not in NOT_SITE_LINKED:
                yield model, list(self.sites)

    def test_site_linked_models_inherit_abstract_site_child(self):
        missing = [
            model.__name__
            for model, _ in self.site_linked_models()
            if not issubclass(model, AbstractSiteChild)
        ]
        self.assertEqual(missing, [])

    def test_site_lookups_are_valid_queries(self):
        for model, site_models in self.site_linked_models():
            for site_model in site_models:
                with self.subTest(model=model.__name__, site=site_model.__name__):
                    lookup = model.get_site_lookup(self.sites[site_model])
                    model.objects.filter(**lookup).exists()
