from importlib import import_module

from django.apps import apps
from django.test import TestCase

from core import models as core_models
from utils.testing import helpers

migration = import_module("core.migrations.0111_galley_file_article_ids")


class GalleyFileArticleIdTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.journal, _ = helpers.create_journals()
        cls.article = helpers.create_article(cls.journal)
        cls.old_file = core_models.File.objects.create(
            original_filename="old.html", uuid_filename="old.html", is_galley=True
        )
        core_models.Galley.objects.create(article=cls.article, file=cls.old_file)
        cls.loose_file = core_models.File.objects.create(
            original_filename="loose.pdf", uuid_filename="loose.pdf"
        )

    def test_galley_file_gets_its_article_id(self):
        migration.set_galley_file_article_ids(apps, None)
        self.old_file.refresh_from_db()
        self.assertEqual(self.old_file.article_id, self.article.pk)

    def test_files_without_a_galley_are_left_alone(self):
        migration.set_galley_file_article_ids(apps, None)
        self.loose_file.refresh_from_db()
        self.assertIsNone(self.loose_file.article_id)
