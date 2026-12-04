__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

from types import SimpleNamespace

from mock import Mock, patch
from uuid import uuid4
from django.urls.base import clear_script_prefix
from django.shortcuts import reverse
from django.test import Client, TestCase, override_settings
from django.template.loader import get_template
from django.utils import timezone

from core import models as core_models
from core import views as core_views
from submission import models as submission_models
from utils import models as util_models, orcid
from utils.testing import helpers


class CoreViewTestsWithData(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_roles(["author", "editor", "reviewer"])
        cls.themes = ["clean", "OLH", "material"]
        cls.user_email = "sukv8golcvwervs0y7e5@example.org"
        cls.user_password = "xUMXW1oXn2l8L26Kixi2"
        cls.user = core_models.Account.objects.create_user(
            cls.user_email,
            password=cls.user_password,
        )
        cls.user.confirmation_code = uuid4()
        cls.user.is_active = True
        cls.user_orcid = "0000-0001-2345-6789"
        cls.user_orcid_uri = f"https://orcid.org/{cls.user_orcid}/"
        cls.user.orcid = cls.user_orcid_uri
        cls.orcid_token_uuid = uuid4()
        cls.orcid_token = core_models.OrcidToken.objects.create(
            token=cls.orcid_token_uuid,
            orcid=cls.user_orcid_uri,
        )
        cls.reset_token_uuid = uuid4()
        cls.reset_token = core_models.PasswordResetToken.objects.create(
            account=cls.user,
            token=cls.reset_token_uuid,
        )
        cls.user.save()

        cls.organization_bbk = core_models.Organization.objects.create(
            ror_id="02mb95055",
        )
        cls.name_bbk_uol = core_models.OrganizationName.objects.create(
            value="Birkbeck, University of London",
            language="en",
            ror_display_for=cls.organization_bbk,
            label_for=cls.organization_bbk,
        )
        cls.affiliation = core_models.ControlledAffiliation.objects.create(
            account=cls.user,
            organization=cls.organization_bbk,
        )
        cls.country_us, _ = core_models.Country.objects.get_or_create(
            code="US",
            defaults={"name": "United States"},
        )
        cls.location_oakland = core_models.Location.objects.create(
            name="Oakland",
            geonames_id=5378538,
            country=cls.country_us,
        )
        cls.organization_cdl = core_models.Organization.objects.create(
            ror_id="03yrm5c26",
        )
        cls.organization_cdl.locations.add(cls.location_oakland)
        cls.name_cdl = core_models.OrganizationName.objects.create(
            value="California Digital Library",
            language="en",
            ror_display_for=cls.organization_cdl,
            label_for=cls.organization_cdl,
        )

        # The raw unicode string of a 'next' URL
        cls.next_url_raw = "/target/page/?a=b&x=y"

        # The unicode string url-encoded with safe='/'
        cls.next_url_encoded = "/target/page/%3Fa%3Db%26x%3Dy"

        # The unicode string url-encoded with safe='/' two times
        cls.next_url_doubly_encoded = "/target/page/%253Fa%253Db%2526x%253Dy"

        # The state parameter with action=login
        cls.state_login = orcid.encode_state(cls.next_url_raw, "login")

        # The state parameter including login and the next URL
        cls.state_register = orcid.encode_state(cls.next_url_raw, "register")

        # next_url_encoded with its 'next' key
        cls.next_url_query_string = "next=/target/page/%3Fa%3Db%26x%3Dy"

        # The core_login url with encoded next url
        cls.core_login_with_next = "/login/?next=/target/page/%3Fa%3Db%26x%3Dy"

    def setUp(self):
        clear_script_prefix()
        self.client = Client()


class AccountManagementTemplateTests(CoreViewTestsWithData):
    def test_user_login(self):
        url = "/login/"
        data = {}
        template = "admin/core/accounts/login.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_get_reset_token(self):
        url = "/reset/step/1/"
        data = {}
        template = "admin/core/accounts/get_reset_token.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_reset_password(self):
        url = f"/reset/step/2/{self.reset_token_uuid}/"
        data = {}
        template = "admin/core/accounts/reset_password.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_register(self):
        url = "/register/step/1/"
        data = {}
        template = "admin/core/accounts/register.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_orcid_registration(self):
        url = f"/register/step/orcid/{self.orcid_token_uuid}/"
        data = {}
        template = "admin/core/accounts/orcid_registration.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_activate_account(self):
        url = f"/register/step/2/{self.user.confirmation_code}/"
        data = {}
        template = "admin/core/accounts/activate_account.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)

    def test_edit_profile(self):
        self.client.login(username=self.user_email, password=self.user_password)
        url = "/profile/"
        data = {}
        template = "admin/core/accounts/edit_profile.html"
        response = self.client.get(url, data)
        self.assertTemplateUsed(response, template)


class GenericFacetedListViewTests(CoreViewTestsWithData):
    """
    A test suite for the core logic in GenericFacetedListView.
    Uses JournalUsers and BaseUserList to get access to URLs and facets
    as they are actually used, and so to help these tests catch
    potential regressions.
    """

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()

        # Journal 1 users
        cls.journal_one_authors = []
        for num in range(0, 30):
            cls.journal_one_authors.append(
                helpers.create_user(
                    f"author_{num}_eblazi52pnxnivl4vox2@example.org",
                    roles=["author"],
                    journal=cls.journal_one,
                )
            )
        cls.journal_one_editor = helpers.create_user(
            "editor_q2flnkp5ryxqtr5iuvvl@example.org",
            roles=["editor"],
            journal=cls.journal_one,
        )
        cls.journal_one_editor.is_active = True
        cls.journal_one_editor.save()
        cls.journal_one_reviewer = cls.journal_one_authors[0]
        cls.journal_one_reviewer.add_account_role("reviewer", cls.journal_one)

        # Journal 2 users
        cls.journal_two_authors = []
        # The first five authors are the same as journal 1
        for author in cls.journal_one_authors[:5]:
            author.add_account_role("author", cls.journal_two)
            cls.journal_two_authors.append(author)

        # The next five are new
        for num in range(0, 5):
            cls.journal_two_authors.append(
                helpers.create_user(
                    f"author_{num}_c9zn2ag7efuyecanpyl1@example.org",
                    roles=["author"],
                    journal=cls.journal_two,
                )
            )
        # Journal 2's reviewer is the same as journal 1's 15th author
        cls.journal_two_reviewer = cls.journal_one_authors[15]
        cls.journal_two_reviewer.add_account_role(
            "reviewer",
            journal=cls.journal_two,
        )

    def setUp(self):
        super().setUp()
        self.client.force_login(self.journal_one_editor)

    def test_get_paginate_by_default(self):
        url = "/user/all/"
        data = {}
        response = self.client.get(url, data)
        self.assertEqual(response.context["paginate_by"], 25)
        self.assertEqual(len(response.context["account_list"]), 25)

    def test_get_paginate_by_all(self):
        url = "/user/all/"
        data = {
            "paginate_by": "all",
        }
        response = self.client.get(url, data)
        self.assertGreater(len(response.context["account_list"]), 25)

    def test_get_facet_form_foreign_key(self):
        """
        Checks that only account roles in Journal One
        are included in facet counts.
        """
        url = "/user/all/"
        data = {}
        response = self.client.get(url, data)
        form = response.context["facet_form"]
        labels = [label for pk, label in form.fields["accountrole__role__pk"].choices]
        self.assertEqual(labels, ["Author (30)", "Editor (1)", "Reviewer (1)"])

    def test_get_queryset_foreign_key(self):
        """
        Checks that only account roles in Journal One
        are included in queryset results.
        """
        url = "/user/all/"
        reviewer_role = core_models.Role.objects.get(slug="reviewer")
        data = {
            "accountrole__role__pk": reviewer_role.pk,
        }
        response = self.client.get(url, data)
        self.assertEqual(len(response.context["account_list"]), 1)


class UserLoginTests(CoreViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_is_authenticated_redirects_to_next(self):
        self.client.login(username=self.user_email, password=self.user_password)
        get_data = {
            "next": self.next_url_raw,
        }
        url = f"/login/?next={self.next_url_encoded}"
        response = self.client.get(
            url,
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.next_url_raw, 302), response.redirect_chain)

    @override_settings(URL_CONFIG="domain")
    @patch("core.views.authenticate")
    def test_login_success_redirects_to_next(self, authenticate):
        authenticate.return_value = self.user
        post_data = {
            "user_name": self.user_email,
            "user_pass": self.user_password,
        }
        url = f"/login/?next={self.next_url_encoded}"
        response = self.client.post(url, post_data, follow=True)
        self.assertIn((self.next_url_raw, 302), response.redirect_chain)

    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_OIDC=True)
    def test_oidc_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/oidc/authenticate/?next={self.next_url_encoded}",
            response.content.decode(),
        )

    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_orcid_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/login/orcid/?next={self.next_url_encoded}",
            response.content.decode(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_forgot_password_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/reset/step/1/?next={self.next_url_encoded}",
            response.content.decode(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_register_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/register/step/1/?next={self.next_url_encoded}",
            response.content.decode(),
        )


class UserLoginOrcidTests(CoreViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=False)
    def test_orcid_disabled_redirects_with_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(self.next_url_encoded, response.redirect_chain[0][0])

    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_no_orcid_code_redirects_with_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(self.next_url_doubly_encoded, response.url)

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_no_orcid_id_redirects_with_next(self, retrieve_tokens):
        retrieve_tokens.return_value = None
        get_data = {
            "code": "12345",
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.core_login_with_next, 302), response.redirect_chain)

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_login_account_found_redirects_to_next(
        self,
        retrieve_tokens,
    ):
        retrieve_tokens.return_value = self.user_orcid_uri
        get_data = {
            "code": "12345",
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.next_url_raw, 302), response.redirect_chain)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_login_matching_email_redirects_to_next(
        self,
        retrieve_tokens,
        orcid_details,
    ):
        # Change ORCID so it doesn't work
        retrieve_tokens.return_value = "https://orcid.org/0000-0001-2312-3123"

        # Return an email that will work
        orcid_details.return_value = {"emails": [self.user_email]}

        get_data = {
            "code": "12345",
            "state": self.state_login,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.next_url_raw, 302), response.redirect_chain)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_login_failure_redirects_with_next(
        self,
        retrieve_tokens,
        orcid_details,
    ):
        # Change ORCID so it doesn't work
        retrieve_tokens.return_value = "https://orcid.org/0000-0001-2312-3123"

        orcid_details.return_value = {"emails": []}
        get_data = {
            "code": "12345",
            "state": self.state_login,
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            self.next_url_query_string,
            response.redirect_chain[0][0],
        )

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_register_redirects_with_next(self, retrieve_tokens):
        retrieve_tokens.return_value = self.user_orcid_uri
        get_data = {
            "code": "12345",
            "next": self.next_url_raw,
            "action": "register",
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            self.next_url_query_string,
            response.redirect_chain[0][0],
        )


class GetResetTokenTests(CoreViewTestsWithData):
    @patch("core.views.logic.start_reset_process")
    @override_settings(URL_CONFIG="domain")
    def test_start_reset_redirects_with_next(self, _start_reset):
        post_data = {
            "email_address": self.user_email,
        }
        response = self.client.post(
            f"/reset/step/1/?next={self.next_url_encoded}",
            post_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.core_login_with_next, 302), response.redirect_chain)


class ResetPasswordTests(CoreViewTestsWithData):
    @patch("core.views.logic.password_policy_check")
    @override_settings(URL_CONFIG="domain")
    def test_reset_password_form_valid_redirects_with_next(self, password_check):
        password_check.return_value = None
        post_data = {
            "password_1": "qsX1roLama3ADotEopfq",
            "password_2": "qsX1roLama3ADotEopfq",
        }
        path = f"/reset/step/2/{self.reset_token.token}/"
        query = f"next={self.next_url_encoded}"
        response = self.client.post(
            f"{path}?{query}",
            post_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.core_login_with_next, 302), response.redirect_chain)


class RegisterTests(CoreViewTestsWithData):
    @patch("core.views.logic.password_policy_check")
    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    @override_settings(ENABLE_ORCID=True)
    def test_register_email_form_valid_redirects_with_next(self, password_check):
        password_check.return_value = None
        post_data = {
            "email": "kjhsaqccxf7qfwirhqia@example.org",
            "password_1": "qsX1roLama3ADotEopfq",
            "password_2": "qsX1roLama3ADotEopfq",
            "first_name": "New",
            "last_name": "User",
        }
        response = self.client.post(
            f"/register/step/1/?next={self.next_url_encoded}",
            post_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.core_login_with_next, 302), response.redirect_chain)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.logic.password_policy_check")
    @override_settings(URL_CONFIG="domain")
    @override_settings(CAPTCHA_TYPE="")
    @override_settings(ENABLE_ORCID=True)
    def test_register_orcid_form_valid_redirects_to_next(
        self, password_check, get_orcid_details
    ):
        get_orcid_details.return_value = {
            "first_name": "New",
            "last_name": "User",
            "emails": ["kjhsaqccxf7qfwirhqia@example.org"],
            "orcid": self.user_orcid,
            "uri": self.user_orcid_uri,
        }
        password_check.return_value = None
        post_data = {
            "first_name": "New",
            "last_name": "User",
            "email": "kjhsaqccxf7qfwirhqia@example.org",
            "password_1": "qsX1roLama3ADotEopfq",
            "password_2": "qsX1roLama3ADotEopfq",
        }
        path = f"/register/step/1/{self.orcid_token_uuid}/"
        query = f"next={self.next_url_encoded}"
        response = self.client.post(
            f"{path}?{query}",
            post_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.next_url_raw, 302), response.redirect_chain)


class OrcidRegistrationTests(CoreViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_login_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            f"/register/step/orcid/{self.orcid_token_uuid}/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/login/?next={self.next_url_encoded}",
            response.content.decode(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_forgot_password_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            f"/register/step/orcid/{self.orcid_token_uuid}/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/reset/step/1/?next={self.next_url_encoded}",
            response.content.decode(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_register_link_has_next(self):
        get_data = {
            "next": self.next_url_raw,
        }
        orcid_registration_path = f"/register/step/orcid/{self.orcid_token_uuid}/"
        response = self.client.get(
            orcid_registration_path,
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/register/step/1/{self.orcid_token_uuid}/?next={self.next_url_encoded}",
            response.content.decode(),
        )


class ActivateAccountTests(CoreViewTestsWithData):
    @patch("core.views.models.Account.objects.get")
    @override_settings(URL_CONFIG="domain")
    def test_activate_success_redirects_with_next(self, objects_get):
        objects_get.return_value = self.user
        post_data = {}
        response = self.client.post(
            f"/register/step/2/12345/?next={self.next_url_encoded}",
            post_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn((self.core_login_with_next, 302), response.redirect_chain)

    @patch("core.views.models.Account.objects.get")
    @override_settings(URL_CONFIG="domain")
    def test_login_link_has_next(self, objects_get):
        objects_get.return_value = None
        get_data = {
            "next": self.next_url_raw,
        }
        response = self.client.get(
            "/register/step/2/12345/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            self.core_login_with_next,
            response.content.decode(),
        )


class ReturnURLTests(CoreViewTestsWithData):
    @override_settings(URL_CONFIG="domain")
    def test_site_nav_account_links_do_not_have_return(self):
        """
        Check that the url_with_return tag has *not* been used
        in the site nav links for login and registration.
        """
        for theme in self.themes:
            response = self.client.get(
                "/",
                data={"theme": theme},
                SERVER_NAME=self.journal_one.domain,
            )
            content = response.content.decode()
            self.assertNotIn("/login/?next=", content)
            self.assertNotIn("/register/step/1/?next=", content)

    @override_settings(URL_CONFIG="domain")
    def test_journal_submissions_account_links_have_return(self):
        """
        Check that the url_with_return tag *has* been used
        in the submission pathway.
        """
        for theme in self.themes:
            response = self.client.get(
                "/submissions/",
                data={"theme": theme},
                SERVER_NAME=self.journal_one.domain,
            )
            content = response.content.decode()
            self.assertIn(f"/login/?next=/submissions/", content)
            self.assertIn(f"/register/step/1/?next=/submissions/", content)


class ControlledAffiliationManagementTests(CoreViewTestsWithData):
    def test_organization_list_view_get(self):
        self.client.force_login(self.user)
        url = "/profile/organization/search/"
        response = self.client.get(url, {})
        template = "admin/core/organization_search.html"
        self.assertTemplateUsed(response, template)

    def test_organization_list_view_post(self):
        self.client.force_login(self.user)
        get_data = {
            "q": "London",
        }
        url = f"/profile/organization/search/"
        response = self.client.get(url, get_data)
        content = response.content.decode()
        self.assertIn(self.name_bbk_uol.value, content)

    def test_organization_name_create_get(self):
        self.client.force_login(self.user)
        url = "/profile/organization_name/create/"
        response = self.client.get(url, {})
        template = "admin/core/organizationname_form.html"
        self.assertTemplateUsed(response, template)

    def test_organization_name_create_post(self):
        self.client.force_login(self.user)
        post_data = {
            "value": "University of Finsbury",
        }
        url = "/profile/organization_name/create/"
        self.client.post(url, post_data, follow=True)
        try:
            core_models.Organization.objects.get(
                custom_label__value="University of Finsbury",
            )
        except core_models.Organization.DoesNotExist:
            self.fail()

    def test_organization_name_update_get(self):
        # Set up custom org with affiliation
        organization = core_models.Organization.objects.create()
        organization_name = core_models.OrganizationName.objects.create(
            value="University of Finsbury",
            custom_label_for=organization,
        )
        affiliation = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=organization,
        )
        self.client.force_login(self.user)
        url = f"/profile/organization_name/{organization_name.pk}/update/"
        response = self.client.get(url, {})
        template = "admin/core/organizationname_form.html"
        self.assertTemplateUsed(response, template)

    def test_organization_name_update_post(self):
        # Set up custom org with affiliation
        organization = core_models.Organization.objects.create()
        organization_name = core_models.OrganizationName.objects.create(
            value="University of Finsbury",
            custom_label_for=organization,
        )
        affiliation = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=organization,
        )

        # Run test
        self.client.force_login(self.user)
        url = f"/profile/organization_name/{organization_name.pk}/update/"
        post_data = {
            "value": "University of Finsbury Park",
        }
        self.client.post(url, post_data, follow=True)
        organization_name.refresh_from_db()
        self.assertEqual(
            organization_name.value,
            "University of Finsbury Park",
        )

    def test_affiliation_create_get(self):
        organization = core_models.Organization.objects.create()
        self.client.force_login(self.user)
        url = f"/profile/organization/{organization.pk}/affiliation/create/"
        response = self.client.get(url, {})
        template = "admin/core/affiliation_form.html"
        self.assertTemplateUsed(response, template)

    def test_affiliation_create_post(self):
        organization = core_models.Organization.objects.create()

        self.client.force_login(self.user)
        post_data = {}
        url = f"/profile/organization/{organization.pk}/affiliation/create/"
        response = self.client.post(url, post_data, follow=True)
        self.assertIn(
            organization, [affil.organization for affil in self.user.affiliations]
        )

    def test_affiliation_update_get(self):
        self.client.force_login(self.user)
        url = f"/profile/affiliation/{self.affiliation.pk}/update/"
        response = self.client.get(url, {})
        template = "admin/core/affiliation_form.html"
        self.assertTemplateUsed(response, template)

    def test_affiliation_update_post(self):
        self.client.force_login(self.user)
        post_data = {
            "title": "New Job Title",
            "department": "New Department",
        }
        affil_id = self.affiliation.pk
        url = f"/profile/affiliation/{affil_id}/update/"
        response = self.client.post(url, post_data, follow=True)
        self.affiliation.refresh_from_db()
        self.assertEqual(self.affiliation.title, "New Job Title")
        self.assertEqual(self.affiliation.department, "New Department")

    def test_affiliation_delete_get(self):
        self.client.force_login(self.user)
        url = f"/profile/affiliation/{self.affiliation.pk}/delete/"
        response = self.client.get(url, {})
        template = "admin/core/affiliation_confirm_remove.html"
        self.assertTemplateUsed(response, template)

    def test_affiliation_delete_post(self):
        self.client.force_login(self.user)
        post_data = {}
        affil_id = self.affiliation.pk
        url = f"/profile/affiliation/{affil_id}/delete/"
        response = self.client.post(url, post_data, follow=True)
        with self.assertRaises(core_models.ControlledAffiliation.DoesNotExist):
            core_models.ControlledAffiliation.objects.get(pk=affil_id)

    @patch("utils.orcid.get_orcid_record")
    def test_affiliation_update_from_orcid_get(self, get_orcid_record):
        get_orcid_record.return_value = helpers.get_orcid_record_all_fields()
        self.client.force_login(self.user)
        get_data = {}
        url = reverse(
            "core_affiliation_update_from_orcid", kwargs={"how_many": "primary"}
        )
        response = self.client.get(url, get_data)
        self.assertEqual(
            response.context["new_affils"][0].__str__(), "California Digital Library"
        )

    @patch("utils.orcid.get_orcid_record")
    def test_affiliation_update_from_orcid_confirmed(self, get_orcid_record):
        get_orcid_record.return_value = helpers.get_orcid_record_all_fields()
        self.client.force_login(self.user)
        post_data = {}
        url = reverse(
            "core_affiliation_update_from_orcid", kwargs={"how_many": "primary"}
        )
        self.client.post(url, post_data, follow=True)
        self.user.refresh_from_db()
        self.assertEqual(
            self.user.primary_affiliation(as_object=False), "California Digital Library"
        )


class ControlledAffiliationDisplayTests(CoreViewTestsWithData):
    maxDiff = None

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        ror_svg_template = get_template("common/svg/ror-mono.svg")
        cls.ror_svg = ror_svg_template.render({})

    def test_all_custom(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        org = core_models.Organization.objects.create()
        core_models.OrganizationName(
            value="Birkbeck",
            custom_label_for=org,
        )
        country, _ = core_models.Country.objects.get_or_create(
            code="GB",
            defaults={"name": "United Kingdom"},
        )
        location, _ = core_models.Location.objects.get_or_create(
            name="London",
            country=country,
        )
        org.locations.add(location)
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=org,
            title="Reader",
            department="English",
            start=timezone.datetime(2010, 5, 5, tzinfo=timezone.utc),
            end=timezone.datetime(2016, 10, 15, tzinfo=timezone.utc),
        )
        context = {
            "affiliation": affil,
        }
        expected = """
          <li>Reader</li>
          <li>English</li>
          <li itemprop="worksFor" itemscope itemtype="http://schema.org/CollegeOrUniversity">
              <span itemprop="name">
                  <span>Birkbeck</span>
              </span>
          </li>
          <li>London, United Kingdom</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_title(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        context = {
            "affiliation": core_models.ControlledAffiliation.objects.create(
                account=self.user,
                title="Reader",
            ),
        }
        expected = """
          <li>Reader</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_department(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        context = {
            "affiliation": core_models.ControlledAffiliation.objects.create(
                account=self.user,
                department="English",
            ),
        }
        expected = """
          <li>English</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_controlled_org(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        org, _ = core_models.Organization.objects.get_or_create(
            ror_id="02mb95055",
        )
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=org,
        )
        context = {
            "affiliation": affil,
        }
        expected = f"""
          <li itemprop="worksFor" itemscope itemtype="http://schema.org/CollegeOrUniversity">
            <span itemprop="name">
              <span>Birkbeck, University of London</span>
            </span>
            <a href="https://ror.org/02mb95055" itemprop="url" target="_blank">
              <span class="sr-only show-for-sr">
                View ROR record for Birkbeck, University of London.
              </span>
              <span class="show-for-sr sr-only">(opens in new tab)</span>
              {self.ror_svg}
            </a>
          </li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_custom_org(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        org = core_models.Organization.objects.create()
        core_models.OrganizationName(
            value="Birkbeck",
            custom_label_for=org,
        )
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=org,
        )
        context = {
            "affiliation": affil,
        }
        expected = """
          <li itemprop="worksFor" itemscope itemtype="http://schema.org/CollegeOrUniversity">
            <span itemprop="name">
              <span>Birkbeck</span>
            </span>
          </li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_location_city(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        org = core_models.Organization.objects.create()
        location, _ = core_models.Location.objects.get_or_create(
            name="London",
        )
        org.locations.add(location)
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=org,
        )
        context = {
            "affiliation": affil,
        }
        expected = """
          <li>London</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_location_country(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        org = core_models.Organization.objects.create()
        country, _ = core_models.Country.objects.get_or_create(
            code="GB",
            defaults={"name": "United Kingdom"},
        )
        location, _ = core_models.Location.objects.get_or_create(
            country=country,
        )
        org.locations.add(location)
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            organization=org,
        )
        context = {
            "affiliation": affil,
        }
        expected = """
          <li>United Kingdom</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_start(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            title="Independent scholar",
            start=timezone.datetime(2010, 5, 5, tzinfo=timezone.utc),
        )
        context = {
            "affiliation": affil,
            "include_dates": True,
        }
        expected = """
          <li>Independent scholar</li>
          <li>May 2010&ndash;</li>
        """
        self.assertHTMLEqual(expected, template.render(context))

    def test_end(self):
        template = get_template("common/elements/affiliation_inner_li_details.html")
        affil = core_models.ControlledAffiliation.objects.create(
            account=self.user,
            title="Independent scholar",
            end=timezone.datetime(2016, 10, 15, tzinfo=timezone.utc),
        )
        context = {
            "affiliation": affil,
            "include_dates": True,
        }
        expected = """
          <li>Independent scholar</li>
          <li>&ndash;Oct 2016</li>
        """
        self.assertHTMLEqual(expected, template.render(context))


@override_settings(URL_CONFIG="domain")
class UserEditPermissionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_roles(["editor", "author"])
        cls.editor = helpers.create_user(
            "editor@example.com",
            roles=["editor"],
            journal=cls.journal_one,
            is_active=True,
        )
        cls.staff_member = helpers.create_user(
            "staff@example.com",
            is_staff=True,
            is_active=True,
        )
        cls.superuser = helpers.create_user(
            "super@example.com",
            is_superuser=True,
            is_active=True,
        )
        cls.author = helpers.create_user(
            "author@example.com",
            roles=["author"],
            journal=cls.journal_one,
            is_active=True,
        )

    def post_edit(self, user, account, email):
        self.client.force_login(user)
        return self.client.post(
            reverse("core_user_edit", kwargs={"user_id": account.pk}),
            {
                "email": email,
                "is_active": "True",
                "first_name": "First",
                "last_name": "Last",
                "orcid": "0000-0002-1825-0097",
                "enable_public_profile": "False",
            },
            SERVER_NAME=self.journal_one.domain,
        )

    def test_editor_cannot_edit_superuser(self):
        response = self.post_edit(self.editor, self.superuser, "changed@example.com")
        self.superuser.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.superuser.email, "super@example.com")
        self.assertFalse(self.superuser.orcid)

    def test_editor_cannot_edit_staff(self):
        response = self.post_edit(self.editor, self.staff_member, "changed@example.com")
        self.staff_member.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.staff_member.email, "staff@example.com")

    def test_editor_can_edit_author(self):
        response = self.post_edit(self.editor, self.author, "fixed@example.com")
        self.author.refresh_from_db()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.author.email, "fixed@example.com")

    def test_editor_cannot_edit_editor_of_another_journal(self):
        other_editor = helpers.create_user(
            "other-editor@example.com",
            roles=["author"],
            journal=self.journal_one,
            is_active=True,
        )
        other_editor.add_account_role("editor", self.journal_two)
        response = self.post_edit(self.editor, other_editor, "changed@example.com")
        other_editor.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(other_editor.email, "other-editor@example.com")

    def test_editor_cannot_edit_section_editor_of_another_journal(self):
        helpers.create_roles(["section-editor"])
        other = helpers.create_user(
            "other-section-editor@example.com",
            roles=["author"],
            journal=self.journal_one,
            is_active=True,
        )
        other.add_account_role("section-editor", self.journal_two)
        response = self.post_edit(self.editor, other, "changed@example.com")
        other.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(other.email, "other-section-editor@example.com")

    def test_staff_cannot_edit_superuser(self):
        response = self.post_edit(
            self.staff_member, self.superuser, "changed@example.com"
        )
        self.superuser.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.superuser.email, "super@example.com")

    def test_superuser_can_edit_superuser(self):
        other_superuser = helpers.create_user(
            "super-two@example.com",
            is_superuser=True,
            is_staff=True,
            is_active=True,
        )
        response = self.post_edit(other_superuser, self.superuser, "new@example.com")
        self.superuser.refresh_from_db()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.superuser.email, "new@example.com")

    def test_staff_can_edit_staff(self):
        other_staff = helpers.create_user(
            "staff-two@example.com",
            is_staff=True,
            is_active=True,
        )
        response = self.post_edit(self.staff_member, other_staff, "new@example.com")
        other_staff.refresh_from_db()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(other_staff.email, "new@example.com")


@override_settings(URL_CONFIG="domain")
class RoleManagementTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_roles(["editor", "author", "reviewer", "journal-manager"])
        cls.editor = helpers.create_user(
            "role-editor@example.com",
            roles=["editor"],
            journal=cls.journal_one,
            is_active=True,
        )
        cls.staff_member = helpers.create_user(
            "role-staff@example.com",
            is_staff=True,
            is_active=True,
        )
        cls.author = helpers.create_user(
            "role-author@example.com",
            roles=["author"],
            journal=cls.journal_one,
            is_active=True,
        )
        cls.other_journal_user = helpers.create_user(
            "role-other@example.com",
            roles=["author"],
            journal=cls.journal_two,
            is_active=True,
        )
        cls.reviewer_role = core_models.Role.objects.get(slug="reviewer")
        cls.manager_role = core_models.Role.objects.get(slug="journal-manager")

    def has_role(self, user, journal, role):
        return core_models.AccountRole.objects.filter(
            user=user,
            journal=journal,
            role=role,
        ).exists()

    def post_user_list(self, data):
        self.client.force_login(self.editor)
        return self.client.post(
            reverse("journal_users"),
            data,
            SERVER_NAME=self.journal_one.domain,
        )

    def test_editor_can_add_role_on_current_journal(self):
        self.post_user_list(
            {
                "user": self.author.pk,
                "role": self.reviewer_role.pk,
                "journal": self.journal_one.pk,
            }
        )
        self.assertTrue(
            self.has_role(self.author, self.journal_one, self.reviewer_role)
        )

    def test_editor_cannot_add_role_on_other_journal(self):
        self.post_user_list(
            {
                "user": self.author.pk,
                "role": self.reviewer_role.pk,
                "journal": self.journal_two.pk,
            }
        )
        self.assertFalse(
            self.has_role(self.author, self.journal_two, self.reviewer_role)
        )

    def test_editor_cannot_add_journal_manager_from_user_list(self):
        self.post_user_list(
            {
                "user": self.author.pk,
                "role": self.manager_role.pk,
                "journal": self.journal_one.pk,
            }
        )
        self.assertFalse(
            self.has_role(self.author, self.journal_one, self.manager_role)
        )

    def test_editor_cannot_remove_role_on_other_journal(self):
        accountrole = core_models.AccountRole.objects.get(
            user=self.other_journal_user,
            journal=self.journal_two,
        )
        response = self.post_user_list({"remove_accountrole": accountrole.pk})
        self.assertEqual(response.status_code, 404)
        self.assertTrue(
            core_models.AccountRole.objects.filter(pk=accountrole.pk).exists()
        )

    def test_editor_cannot_remove_journal_manager_from_user_list(self):
        accountrole = core_models.AccountRole.objects.create(
            user=self.author,
            journal=self.journal_one,
            role=self.manager_role,
        )
        self.post_user_list({"remove_accountrole": accountrole.pk})
        self.assertTrue(
            core_models.AccountRole.objects.filter(pk=accountrole.pk).exists()
        )

    def test_staff_can_add_role_on_any_journal_from_press_list(self):
        self.client.force_login(self.staff_member)
        self.client.post(
            reverse("press_all_users"),
            {
                "user": self.author.pk,
                "role": self.manager_role.pk,
                "journal": self.journal_two.pk,
            },
            SERVER_NAME=self.press.domain,
        )
        self.assertTrue(self.has_role(self.author, self.journal_two, self.manager_role))

    def role_action_url(self, slug, user, action):
        return reverse(
            "core_manager_role_action",
            kwargs={"slug": slug, "user_id": user.pk, "action": action},
        )

    def test_role_action_refuses_get(self):
        self.client.force_login(self.editor)
        response = self.client.get(
            self.role_action_url("reviewer", self.author, "add"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 405)
        self.assertFalse(
            self.has_role(self.author, self.journal_one, self.reviewer_role)
        )

    def test_role_action_post_adds_role(self):
        self.client.force_login(self.editor)
        self.client.post(
            self.role_action_url("reviewer", self.author, "add"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(
            self.has_role(self.author, self.journal_one, self.reviewer_role)
        )

    def test_editor_cannot_add_journal_manager_with_role_action(self):
        self.client.force_login(self.editor)
        response = self.client.post(
            self.role_action_url("journal-manager", self.author, "add"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(
            self.has_role(self.author, self.journal_one, self.manager_role)
        )

    def test_role_page_removes_role_with_post_form(self):
        core_models.AccountRole.objects.create(
            user=self.author,
            journal=self.journal_one,
            role=self.reviewer_role,
        )
        self.client.force_login(self.editor)
        response = self.client.get(
            reverse("core_manager_role", kwargs={"slug": "reviewer"}),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(
            response,
            f'<form method="POST" action="'
            f'{self.role_action_url("reviewer", self.author, "remove")}">',
        )

    def test_editor_cannot_add_journal_manager_with_users_page(self):
        self.client.force_login(self.editor)
        self.client.post(
            reverse("core_manager_users"),
            {"users": [self.author.pk], "role": self.manager_role.pk},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertFalse(
            self.has_role(self.author, self.journal_one, self.manager_role)
        )

    def test_staff_can_add_journal_manager_with_users_page(self):
        self.client.force_login(self.staff_member)
        self.client.post(
            reverse("core_manager_users"),
            {"users": [self.author.pk], "role": self.manager_role.pk},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(self.has_role(self.author, self.journal_one, self.manager_role))

    def test_editor_cannot_add_journal_manager_with_add_user(self):
        self.client.force_login(self.editor)
        self.client.post(
            reverse("core_add_user") + "?role=journal-manager",
            {
                "email": "new-manager@example.com",
                "is_active": "True",
                "password_1": "qsX1roLama3ADotEopfq",
                "password_2": "qsX1roLama3ADotEopfq",
                "first_name": "New",
                "last_name": "Manager",
                "enable_public_profile": "False",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        new_user = core_models.Account.objects.get(email="new-manager@example.com")
        self.assertTrue(
            self.has_role(
                new_user,
                self.journal_one,
                core_models.Role.objects.get(slug="author"),
            )
        )
        self.assertFalse(self.has_role(new_user, self.journal_one, self.manager_role))

    def test_editor_cannot_edit_user_without_role_on_journal(self):
        self.client.force_login(self.editor)
        response = self.client.post(
            reverse("core_user_edit", kwargs={"user_id": self.other_journal_user.pk}),
            {
                "email": "changed-other@example.com",
                "is_active": "True",
                "first_name": "First",
                "last_name": "Last",
                "enable_public_profile": "False",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.other_journal_user.refresh_from_db()
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.other_journal_user.email, "role-other@example.com")


@override_settings(URL_CONFIG="domain")
class AccountIdentityTests(CoreViewTestsWithData):
    def test_profile_form_does_not_change_orcid(self):
        self.client.force_login(self.user)
        response = self.client.post(
            reverse("core_edit_profile"),
            {
                "first_name": "First",
                "last_name": "Last",
                "orcid": "0000-0002-1825-0097",
                "enable_public_profile": "False",
                "edit_profile": "",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.user.refresh_from_db()
        self.assertEqual(self.user.orcid, self.user_orcid_uri)

    def test_profile_page_shows_orcid_read_only(self):
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("core_edit_profile"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, self.user_orcid_uri)
        self.assertNotContains(response, 'name="orcid"')

    @patch("core.views.logic.password_policy_check")
    @override_settings(CAPTCHA_TYPE="")
    def test_register_ignores_posted_orcid(self, password_check):
        password_check.return_value = None
        self.client.post(
            "/register/step/1/",
            {
                "email": "posted-orcid@example.org",
                "password_1": "qsX1roLama3ADotEopfq",
                "password_2": "qsX1roLama3ADotEopfq",
                "first_name": "New",
                "last_name": "User",
                "orcid": "0000-0002-1825-0097",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        new_user = core_models.Account.objects.get(email="posted-orcid@example.org")
        self.assertFalse(new_user.orcid)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.logic.password_policy_check")
    @override_settings(CAPTCHA_TYPE="", ENABLE_ORCID=True)
    def test_register_with_token_uses_token_orcid(
        self, password_check, get_orcid_details
    ):
        password_check.return_value = None
        get_orcid_details.return_value = {
            "first_name": "New",
            "last_name": "User",
            "emails": ["token-orcid@example.org"],
            "orcid": self.user_orcid,
            "uri": self.user_orcid_uri,
        }
        token = core_models.OrcidToken.objects.create(orcid="0000-0003-1111-2222")
        self.client.post(
            f"/register/step/1/{token.token}/",
            {
                "email": "token-orcid@example.org",
                "password_1": "qsX1roLama3ADotEopfq",
                "password_2": "qsX1roLama3ADotEopfq",
                "first_name": "New",
                "last_name": "User",
                "orcid": "0000-0002-1825-0097",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        new_user = core_models.Account.objects.get(email="token-orcid@example.org")
        self.assertEqual(new_user.orcid, "0000-0003-1111-2222")

    @patch("core.views.orcid.get_orcid_record_details")
    @override_settings(ENABLE_ORCID=True)
    def test_register_refuses_expired_orcid_token(self, get_orcid_details):
        get_orcid_details.return_value = {"orcid": self.user_orcid, "uri": ""}
        token = core_models.OrcidToken.objects.create(
            orcid=self.user_orcid,
            expiry=timezone.now() - timezone.timedelta(minutes=1),
        )
        response = self.client.get(
            f"/register/step/1/{token.token}/",
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 404)

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(ENABLE_ORCID=True)
    def test_orcid_login_with_duplicate_accounts_does_not_log_in(self, retrieve_tokens):
        helpers.create_user(
            "duplicate-orcid@example.org",
            is_active=True,
            orcid=self.user_orcid_uri,
        )
        retrieve_tokens.return_value = self.user_orcid_uri
        response = self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.state_login},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login/", response.url)
        self.assertNotIn("_auth_user_id", self.client.session)


@override_settings(URL_CONFIG="domain")
class ManagerScopeTests(TestCase):
    """Manager views only act on the current journal's objects."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(
            cls.journal_one, email="manager_scope_editor@example.org"
        )
        cls.regular_user = helpers.create_user(
            "manager_scope_regular@example.org", is_active=True
        )
        cls.member_user = helpers.create_user(
            "manager_scope_member@example.org", is_active=True
        )

    def setUp(self):
        self.client.force_login(self.editor)

    def get(self, url, data=None):
        return self.client.get(url, data, SERVER_NAME=self.journal_one.domain)

    def post(self, url, data=None):
        return self.client.post(url, data or {}, SERVER_NAME=self.journal_one.domain)

    def test_other_journal_group_member_cannot_be_removed(self):
        own_group = core_models.EditorialGroup.objects.create(
            name="Own", journal=self.journal_one, sequence=1
        )
        other_group = core_models.EditorialGroup.objects.create(
            name="Other", journal=self.journal_two, sequence=1
        )
        membership = core_models.EditorialGroupMember.objects.create(
            group=other_group, user=self.member_user, sequence=1
        )
        url = reverse(
            "core_editorial_member_to_group", kwargs={"group_id": own_group.pk}
        )
        response = self.post(url, {"delete": membership.pk})
        self.assertEqual(response.status_code, 404)
        self.assertTrue(
            core_models.EditorialGroupMember.objects.filter(pk=membership.pk).exists()
        )

    def test_other_journal_section_cannot_be_deleted(self):
        section = helpers.create_section(self.journal_two, name="Other section")
        response = self.post(reverse("core_manager_sections"), {"delete": section.pk})
        self.assertEqual(response.status_code, 404)
        self.assertTrue(
            submission_models.Section.objects.filter(pk=section.pk).exists()
        )

    def test_user_history_leaves_out_other_journal_emails(self):
        own_article = helpers.create_article(self.journal_one)
        other_article = helpers.create_article(self.journal_two)
        own_entry = util_models.LogEntry.add_entry(
            "Email",
            "Own journal email",
            "Info",
            target=own_article,
            is_email=True,
            to=[self.member_user.email],
        )
        other_entry = util_models.LogEntry.add_entry(
            "Email",
            "Other journal email",
            "Info",
            target=other_article,
            is_email=True,
            to=[self.member_user.email],
        )
        account_entry = util_models.LogEntry.add_entry(
            "Email Change Confirmation",
            "Account email",
            "Info",
            target=self.member_user,
            is_email=True,
            to=[self.member_user.email],
        )
        untargeted_entry = util_models.LogEntry.objects.create(
            types="Email",
            description="No target",
            level="Info",
            is_email=True,
        )
        untargeted_entry.addressee_set.create(email=self.member_user.email)
        response = self.get(
            reverse("core_user_history", kwargs={"user_id": self.member_user.pk})
        )
        entries = list(response.context["log_entries"])
        self.assertIn(untargeted_entry, entries)
        self.assertIn(own_entry, entries)
        self.assertNotIn(other_entry, entries)
        self.assertIn(account_entry, entries)

    def plugin_settings_url(self, journal_id, group="get_settings"):
        return reverse(
            "core_edit_plugin_settings_groups",
            kwargs={
                "plugin": "scope_test_plugin",
                "setting_group_name": group,
                "journal": journal_id,
            },
        )

    def fake_plugin_settings(self):
        setting = SimpleNamespace(
            processed_value="",
            setting=SimpleNamespace(description=""),
        )
        return SimpleNamespace(
            MANAGER_URL="",
            SETTINGS_GROUPS=("get_settings",),
            get_settings=lambda: [
                {"name": "scope_setting", "types": "char", "object": setting}
            ],
            install=Mock(),
        )

    def post_plugin_settings(self, journal_id):
        util_models.Plugin.objects.create(name="scope_test_plugin", version="1")
        with (
            patch(
                "core.views.import_module",
                return_value=self.fake_plugin_settings(),
            ),
            patch("utils.setting_handler.save_plugin_setting") as save,
        ):
            response = self.post(
                f"{self.plugin_settings_url(journal_id)}?return=core_manager_index",
                {"scope_setting": "changed"},
            )
        return response, save

    def test_plugin_settings_press_wide_denied_to_editor(self):
        response, save = self.post_plugin_settings(0)
        self.assertEqual(response.status_code, 404)
        save.assert_not_called()

    def test_plugin_settings_other_journal_denied(self):
        response, save = self.post_plugin_settings(self.journal_two.pk)
        self.assertEqual(response.status_code, 404)
        save.assert_not_called()

    def test_plugin_settings_current_journal_saves(self):
        response, save = self.post_plugin_settings(self.journal_one.pk)
        self.assertEqual(response.status_code, 302)
        save.assert_called_once()

    def test_plugin_settings_only_calls_listed_groups(self):
        util_models.Plugin.objects.create(name="scope_test_plugin", version="1")
        fake = self.fake_plugin_settings()
        with patch("core.views.import_module", return_value=fake):
            response = self.get(
                self.plugin_settings_url(self.journal_one.pk, group="install")
            )
        self.assertEqual(response.status_code, 404)
        fake.install.assert_not_called()
