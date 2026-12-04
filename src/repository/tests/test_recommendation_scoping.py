from django.test import TestCase, override_settings
from django.urls import reverse
from django.urls.base import clear_script_prefix

from repository import install, models as rm
from utils.testing import helpers

DOMAIN = "repo-recommendations.test.com"


@override_settings(URL_CONFIG="domain")
class ReviewRecommendationScopeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.manager = helpers.create_user(
            "recommendations.manager@example.org", is_active=True
        )
        cls.repository, cls.subject = helpers.create_repository(
            cls.press, [cls.manager], [], domain=DOMAIN
        )
        install.load_settings(cls.repository)
        cls.other_repository = rm.Repository.objects.create(
            press=cls.press,
            name="Other Repository",
            short_name="otherrecs",
            object_name="Preprint",
            object_name_plural="Preprints",
            publisher="Publisher",
            live=True,
            domain="other-repo-recommendations.test.com",
        )

    def setUp(self):
        clear_script_prefix()
        self.client.force_login(self.manager)

    def delete(self, recommendation):
        self.client.post(
            reverse("repository_list_review_recommendations"),
            {"delete": recommendation.pk},
            SERVER_NAME=DOMAIN,
        )
        return rm.ReviewRecommendation.objects.filter(pk=recommendation.pk).exists()

    def test_other_repositorys_recommendation_cannot_be_deleted(self):
        recommendation = rm.ReviewRecommendation.objects.create(
            repository=self.other_repository,
            name="Other recommendation",
        )
        self.assertTrue(self.delete(recommendation))

    def test_own_recommendation_can_be_deleted(self):
        recommendation = rm.ReviewRecommendation.objects.create(
            repository=self.repository,
            name="Own recommendation",
        )
        self.assertFalse(self.delete(recommendation))
