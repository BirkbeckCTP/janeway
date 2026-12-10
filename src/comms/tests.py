import datetime

from django.conf import settings
from django.core.cache import cache
from django.templatetags.static import static
from django.test import TestCase, override_settings
from django.urls import reverse
from django.contrib.contenttypes.models import ContentType
from django.utils import timezone
from django.core.files.base import ContentFile

from core import models as core_models
from comms import models
from utils import setting_handler
from utils.testing import helpers


class NewsViewsTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.hidden_journal = helpers.create_journals()
        cls.hidden_journal.hide_from_press = True
        cls.hidden_journal.save()
        cls.content_type = ContentType.objects.get_for_model(cls.journal_one)

        cls.editor = helpers.create_editor(cls.journal_one)
        cls.author = helpers.create_author(cls.journal_one)
        cls.news_item = helpers.create_news_item(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            posted_by=cls.editor,
            title="Test News",
            body="Some content",
        )

        cls.news_url = reverse("core_manager_news")
        cls.manage_url = reverse(
            "core_manager_edit_news",
            kwargs={"news_pk": cls.news_item.pk},
        )
        cls.create_url = reverse("core_manager_create_news")
        cls.hidden_news_item = helpers.create_news_item(
            content_type=cls.content_type,
            object_id=cls.hidden_journal.pk,
            posted_by=cls.editor,
            title="Hidden news item",
            body="Secrets known only to those who can find the journal website",
        )

    def setUp(self):
        self.client.force_login(self.editor)

    def test_news_view_get(self):
        """Test that the news listing view renders correctly with existing items."""
        response = self.client.get(self.news_url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Test News")

    def test_news_delete_post(self):
        """Test that a POST with 'delete' removes the correct news item."""
        response = self.client.post(
            self.news_url,
            data={"delete": self.news_item.pk},
        )
        self.assertRedirects(response, self.news_url)
        self.assertFalse(models.NewsItem.objects.filter(pk=self.news_item.pk).exists())

    def test_manage_news_view_edit_get(self):
        """Test that the manage_news view loads for editing an existing item."""
        response = self.client.get(self.manage_url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Test News")

    def test_manage_news_view_create_post(self):
        """Test that posting new data to manage_news creates a new news item."""
        data = {
            "title": "New Item",
            "body": "This is new content.",
            "start_display": timezone.now().date(),
            "sequence": 1,
        }
        response = self.client.post(self.create_url, data=data)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(models.NewsItem.objects.filter(title="New Item").exists())

    def test_manage_news_upload_image(self):
        """Test that an image file can be uploaded and linked to a news item."""
        image_data = ContentFile(b"fake image content", name="test.png")
        data = {
            "title": "Image News",
            "body": "With image",
            "start_display": timezone.now().date(),
            "sequence": 2,
            "image_file": image_data,
        }
        response = self.client.post(
            self.create_url,
            data=data,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(models.NewsItem.objects.filter(title="Image News").exists())
        item = models.NewsItem.objects.get(title="Image News")
        self.assertIsNotNone(item.large_image_file)

    def test_manage_news_delete_image(self):
        """Test that an existing image file attached to a news item can be deleted."""
        image_file = core_models.File.objects.create(
            article_id=1,
            mime_type="image/png",
            original_filename="sample.png",
            uuid_filename="sample.png",
            owner=self.editor,
        )
        self.news_item.large_image_file = image_file
        self.news_item.save()

        response = self.client.post(
            self.manage_url,
            data={"delete_image": image_file.pk},
            follow=False,
        )

        self.assertTrue(
            response.url.startswith(self.manage_url),
            msg=f"Redirect URL was {response.url}, expected to start with {self.manage_url}",
        )

        self.assertFalse(
            core_models.File.objects.filter(pk=image_file.pk).exists(),
            msg="File was not deleted as expected.",
        )

    @override_settings(URL_CONFIG="domain")
    def test_presswide_list_excludes_journals_hidden_from_press(self):
        url = reverse("core_news_list_presswide", kwargs={"presswide": "all"})
        response = self.client.get(
            url,
            SERVER_NAME=self.press.domain,
        )
        self.assertNotIn(self.hidden_news_item, response.context["news_items"])


class NewsItemAltTextTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.content_type = ContentType.objects.get_for_model(cls.journal_one)
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.news_item = helpers.create_news_item(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            posted_by=cls.editor,
            title="Alt Text News",
            body="Some content",
        )
        cls.image_file = core_models.File.objects.create(
            article_id=1,
            mime_type="image/png",
            original_filename="banner.png",
            uuid_filename="banner.png",
            owner=cls.editor,
        )
        cls.news_item.large_image_file = cls.image_file
        cls.news_item.save()
        cls.alt_text = core_models.AltText.objects.create(
            content_type=ContentType.objects.get_for_model(cls.image_file),
            object_id=cls.image_file.pk,
            alt_text="A crowd celebrating the journal launch",
        )

    def setUp(self):
        cache.clear()

    @override_settings(URL_CONFIG="domain")
    def test_news_item_page_renders_alt_text_on_clean_theme(self):
        """Regression test for #5453: the clean and material themes called a
        nonexistent news_item.best_image_alt_text property, rendering an
        empty alt."""
        setting_handler.save_setting(
            "general",
            "journal_theme",
            self.journal_one,
            "clean",
        )
        url = reverse("core_news_item", kwargs={"news_pk": self.news_item.pk})
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertContains(response, "A crowd celebrating the journal launch")


class NewsItemOrderingTest(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.content_type = ContentType.objects.get_for_model(cls.journal_one)

        today = datetime.date.today()
        yesterday = today - datetime.timedelta(days=1)
        last_week = today - datetime.timedelta(days=7)

        cls.item_pinned = models.NewsItem.objects.create(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            title="Pinned Item",
            body="body",
            start_display=yesterday,
            pinned=True,
        )
        cls.item_seq_1 = models.NewsItem.objects.create(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            title="Sequence 1",
            body="body",
            start_display=today,
            sequence=1,
        )
        cls.item_seq_2 = models.NewsItem.objects.create(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            title="Sequence 2",
            body="body",
            start_display=last_week,
            sequence=2,
        )
        # Two items sharing the same sequence and start_display — title breaks the tie.
        cls.item_title_apple = models.NewsItem.objects.create(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            title="Apple",
            body="body",
            start_display=last_week,
            sequence=3,
        )
        cls.item_title_zebra = models.NewsItem.objects.create(
            content_type=cls.content_type,
            object_id=cls.journal_one.pk,
            title="Zebra",
            body="body",
            start_display=last_week,
            sequence=3,
        )
        cls.url = reverse("core_news_list")

    @override_settings(URL_CONFIG="domain")
    def test_pinned_item_appears_first(self):
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        items = list(response.context["news_items"])
        self.assertEqual(items[0], self.item_pinned)

    @override_settings(URL_CONFIG="domain")
    def test_sequence_respected_after_pinned(self):
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        items = list(response.context["news_items"])
        self.assertEqual(items[1], self.item_seq_1)
        self.assertEqual(items[2], self.item_seq_2)

    @override_settings(URL_CONFIG="domain")
    def test_ordering_uses_start_display_not_posted(self):
        # item_seq_2 has an older start_display but was created after item_seq_1.
        # Sequence drives order so seq_1 (sequence=1) precedes seq_2 (sequence=2),
        # confirming posted timestamp is not used.
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        items = [i for i in response.context["news_items"] if not i.pinned]
        self.assertEqual(items[0], self.item_seq_1)
        self.assertEqual(items[1], self.item_seq_2)

    @override_settings(URL_CONFIG="domain")
    def test_same_sequence_and_start_display_orders_by_title(self):
        # item_title_apple and item_title_zebra share sequence=3 and start_display,
        # so title alphabetical order is the tiebreaker.
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        items = [i for i in response.context["news_items"] if i.sequence == 3]
        self.assertEqual(items[0], self.item_title_apple)
        self.assertEqual(items[1], self.item_title_zebra)

    @override_settings(URL_CONFIG="domain")
    def test_higher_sequence_with_newer_start_display_sorts_after_lower_sequence(self):
        # item_seq_1 (sequence=1, start_display=today) must appear before
        # item_seq_2 (sequence=2, start_display=last_week) even though a naive
        # date-first sort would put last_week after today.
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        items = [
            i
            for i in response.context["news_items"]
            if not i.pinned and i.sequence in (1, 2)
        ]
        self.assertLess(
            items.index(self.item_seq_1),
            items.index(self.item_seq_2),
        )


@override_settings(URL_CONFIG="domain")
class ManageNewsScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        journal_type = ContentType.objects.get_for_model(cls.journal_one)
        cls.own_item = helpers.create_news_item(
            journal_type, cls.journal_one.pk, title="Own", posted_by=cls.editor
        )
        cls.other_item = helpers.create_news_item(
            journal_type, cls.journal_two.pk, title="Other", posted_by=cls.editor
        )
        cls.press_item = helpers.create_news_item(
            ContentType.objects.get_for_model(cls.press),
            cls.press.pk,
            title="Press",
            posted_by=cls.editor,
        )

    def setUp(self):
        self.client.force_login(self.editor)

    def get(self, item):
        url = reverse("core_manager_edit_news", kwargs={"news_pk": item.pk})
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def test_other_site_news_cannot_be_edited(self):
        for item in (self.other_item, self.press_item):
            with self.subTest(item=item.title):
                self.assertEqual(self.get(item).status_code, 404)

    def test_own_news_can_be_edited(self):
        self.assertEqual(self.get(self.own_item).status_code, 200)


class NewsItemBestImageURLTests(TestCase):
    """
    Covers every route through NewsItem.best_image_url, including the
    regression from #3501: default image fallbacks are media files
    served from the root of the domain, so their URLs must not gain a
    journal code prefix in path mode.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.press.default_carousel_image = "press_carousel/test-carousel.jpg"
        cls.press.save()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.journal_one.default_large_image = "cover_images/test-cover.jpg"
        cls.journal_one.save()
        cls.journal_item = helpers.create_news_item(
            ContentType.objects.get_for_model(cls.journal_one),
            cls.journal_one.pk,
        )
        cls.journal_two_item = helpers.create_news_item(
            ContentType.objects.get_for_model(cls.journal_two),
            cls.journal_two.pk,
        )
        cls.press_item = helpers.create_news_item(
            ContentType.objects.get_for_model(cls.press),
            cls.press.pk,
        )
        cls.image_file = core_models.File.objects.create(
            mime_type="image/jpeg",
            original_filename="dedicated.jpg",
            uuid_filename="dedicated.jpg",
        )

    def download_url_path(self, item):
        return reverse(
            "news_file_download",
            kwargs={
                "identifier_type": "id",
                "identifier": item.pk,
                "file_id": self.image_file.pk,
            },
        )

    @override_settings(URL_CONFIG="path")
    def test_journal_dedicated_image_uses_journal_url_in_path_mode(self):
        self.journal_item.large_image_file = self.image_file
        self.assertEqual(
            self.journal_item.best_image_url(),
            "http://{}/{}{}".format(
                self.press.domain,
                self.journal_one.code,
                self.download_url_path(self.journal_item),
            ),
        )

    @override_settings(URL_CONFIG="domain")
    def test_journal_dedicated_image_uses_journal_domain_in_domain_mode(self):
        self.journal_item.large_image_file = self.image_file
        self.assertEqual(
            self.journal_item.best_image_url(),
            "http://{}{}".format(
                self.journal_one.domain,
                self.download_url_path(self.journal_item),
            ),
        )

    @override_settings(URL_CONFIG="path")
    def test_press_dedicated_image_uses_press_url(self):
        self.press_item.large_image_file = self.image_file
        self.assertEqual(
            self.press_item.best_image_url(),
            "http://{}{}".format(
                self.press.domain,
                self.download_url_path(self.press_item),
            ),
        )

    @override_settings(URL_CONFIG="path")
    def test_journal_default_image_served_from_domain_root_in_path_mode(self):
        self.assertEqual(
            self.journal_item.best_image_url(),
            f"http://{self.press.domain}/media/cover_images/test-cover.jpg",
        )

    @override_settings(URL_CONFIG="domain")
    def test_journal_default_image_served_from_domain_root_in_domain_mode(self):
        self.assertEqual(
            self.journal_item.best_image_url(),
            f"http://{self.press.domain}/media/cover_images/test-cover.jpg",
        )

    @override_settings(URL_CONFIG="path")
    def test_journal_falls_back_to_press_image_from_domain_root(self):
        self.assertEqual(
            self.journal_two_item.best_image_url(),
            f"http://{self.press.domain}/media/press_carousel/test-carousel.jpg",
        )

    @override_settings(URL_CONFIG="path")
    def test_press_default_image_served_from_domain_root(self):
        self.assertEqual(
            self.press_item.best_image_url(),
            f"http://{self.press.domain}/media/press_carousel/test-carousel.jpg",
        )

    @override_settings(URL_CONFIG="path")
    def test_journal_item_without_any_images_uses_static_fallback(self):
        self.press.default_carousel_image = None
        self.press.save()
        self.assertEqual(
            self.journal_two_item.best_image_url(),
            static(settings.HERO_IMAGE_FALLBACK),
        )

    @override_settings(URL_CONFIG="path")
    def test_press_item_without_any_images_uses_static_fallback(self):
        self.press.default_carousel_image = None
        self.press.save()
        self.assertEqual(
            self.press_item.best_image_url(),
            static(settings.HERO_IMAGE_FALLBACK),
        )
