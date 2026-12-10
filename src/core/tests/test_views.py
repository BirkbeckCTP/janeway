__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

import datetime
import json
from unittest.mock import Mock, patch
from types import SimpleNamespace

from uuid import uuid4
from django.core.cache import cache as django_cache
from django.contrib.contenttypes.models import ContentType
from django.http import QueryDict
from requests.exceptions import ConnectionError
from django.shortcuts import reverse
from django.test import Client, TestCase, override_settings
from django.test.client import RequestFactory
from django.template.loader import get_template
from django.urls.base import clear_script_prefix
from django.utils import timezone

from django.conf import settings

from core import models as core_models
from core import forms as core_forms
from core import logic as core_logic
from core import middleware as core_middleware
from core import text_format as core_text_format
from core import views as core_views
from submission import models as submission_models
from utils import install, models as util_models, orcid, setting_handler
from utils.template_override_middleware import Loader
from utils.testing import helpers


def a_registered_font():
    """A real, non-default font slug from the registry."""
    for slug, entry in core_text_format.FONTS.items():
        if slug != "default" and entry.get("value"):
            return slug
    raise AssertionError("text_format.FONTS has no usable non-default font")


def a_preset_scheme():
    """A real preset colour scheme (slug, entry) from the registry.

    Skips "default" (no light-mode) and "customise" (user-supplied colours)
    """
    for slug, entry in core_text_format.COLOUR_SCHEMES.items():
        if slug in ("default", "customise"):
            continue
        if entry.get("light") and entry.get("dark"):
            return slug, entry
    raise AssertionError("text_format.COLOUR_SCHEMES has no usable preset scheme")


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
        cls.orcid_access_token_uuid = uuid4()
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

        # next_url_encoded with its 'next' key
        cls.next_url_query_string = "next=/target/page/%3Fa%3Db%26x%3Dy"

        # The core_login url with encoded next url
        cls.core_login_with_next = "/login/?next=/target/page/%3Fa%3Db%26x%3Dy"

    def setUp(self):
        clear_script_prefix()
        self.client = Client()

    def orcid_state(self, action="login", next_url=None, flow_secret="test-secret"):
        """
        Store a flow secret in the test client's session, as user_login_orcid does
        before redirecting to orcid.org, and return the matching state.
        """
        session = self.client.session
        session[core_views.ORCID_FLOW_SECRET_SESSION_KEY] = flow_secret
        session.save()
        if next_url is None:
            next_url = self.next_url_raw
        return orcid.encode_state(next_url, action, flow_secret=flow_secret)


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
        self.client.login(
            username=self.user_email,
            password=self.user_password,
            backend="django.contrib.auth.backends.ModelBackend",
        )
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
        self.client.login(
            username=self.user_email,
            password=self.user_password,
            backend="django.contrib.auth.backends.ModelBackend",
        )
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
        self.user.backend = "django.contrib.auth.backends.ModelBackend"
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
        retrieve_tokens.return_value = "", None, None
        get_data = {
            "code": "12345",
            "state": self.orcid_state(),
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
        retrieve_tokens.return_value = "", None, self.user_orcid_uri
        get_data = {
            "code": "12345",
            "state": self.orcid_state(),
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
        retrieve_tokens.return_value = (
            "",
            "",
            "https://orcid.org/0000-0001-2312-3123",
        )

        # Return an email that will work
        orcid_details.return_value = {"emails": [self.user_email]}

        get_data = {
            "code": "12345",
            "state": self.orcid_state(),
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
        retrieve_tokens.return_value = (
            self.orcid_access_token_uuid,
            datetime.datetime(
                2050, 5, 17, 10, 30, 0, tzinfo=timezone.get_current_timezone()
            ),
            "https://orcid.org/0000-0001-2312-3123",
        )

        orcid_details.return_value = {"emails": []}
        get_data = {
            "code": "12345",
            "state": self.orcid_state(),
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

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_register_redirects_with_next(self, retrieve_tokens, orcid_record):
        retrieve_tokens.return_value = "", None, self.user_orcid_uri
        orcid_record.return_value = {
            "uri": self.user_orcid_uri,
            "orcid": self.user_orcid,
        }
        get_data = {
            "code": "12345",
            "state": self.orcid_state(action="register"),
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

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_register_stores_access_token(self, retrieve_tokens, orcid_record):
        new_orcid = "0000-0001-2312-3123"
        expiration = datetime.datetime(
            2050, 5, 17, 10, 30, 0, tzinfo=timezone.get_current_timezone()
        )
        retrieve_tokens.return_value = (
            str(self.orcid_access_token_uuid),
            expiration,
            new_orcid,
        )
        orcid_record.return_value = {
            "uri": f"https://orcid.org/{new_orcid}",
            "orcid": new_orcid,
        }
        get_data = {
            "code": "12345",
            "state": self.orcid_state(action="register"),
        }
        self.client.get(
            "/login/orcid/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        token = core_models.OrcidToken.objects.get(orcid=new_orcid)
        self.assertEqual(token.access_token, str(self.orcid_access_token_uuid))
        self.assertEqual(token.access_token_expiration, expiration)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_duplicate_orcid_inactive(self, retrieve_tokens, orcid_details):
        inactive_email = "2LKEgc2a23@example.org"
        inactive_orcid = "0000-0001-1111-1111"
        inactive_user = core_models.Account.objects.create_user(
            inactive_email, password="RFBsviApaN6jfAdHyHXY", orcid=inactive_orcid
        )
        inactive_user.is_active = False
        retrieve_tokens.return_value = (
            self.orcid_access_token_uuid,
            datetime.datetime(
                2050, 5, 17, 10, 30, 0, tzinfo=timezone.get_current_timezone()
            ),
            inactive_orcid,
        )
        orcid_details.return_value = {"emails": [inactive_email]}
        get_data = {
            "code": "12345",
            "state": self.orcid_state(),
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            follow=True,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertIn(
            f"/register/step/orcid/",
            response.redirect_chain[0][0],
        )

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_login_stores_token(self, retrieve_tokens):
        expiration = timezone.now() + datetime.timedelta(days=1)
        retrieve_tokens.return_value = (
            str(self.orcid_access_token_uuid),
            expiration,
            self.user_orcid_uri,
        )
        self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.orcid_state()},
            SERVER_NAME=self.journal_one.domain,
        )
        self.user.refresh_from_db()
        self.assertEqual(self.user.orcid_token, str(self.orcid_access_token_uuid))
        self.assertEqual(self.user.orcid_token_expiration, expiration)

    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_login_matching_email_stores_orcid_and_token(
        self, retrieve_tokens, orcid_details
    ):
        new_orcid = "0000-0001-2312-3123"
        expiration = timezone.now() + datetime.timedelta(days=1)
        retrieve_tokens.return_value = (
            str(self.orcid_access_token_uuid),
            expiration,
            new_orcid,
        )
        orcid_details.return_value = {"emails": [self.user_email]}
        self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.orcid_state()},
            SERVER_NAME=self.journal_one.domain,
        )
        self.user.refresh_from_db()
        self.assertEqual(self.user.orcid, new_orcid)
        self.assertEqual(self.user.orcid_token, str(self.orcid_access_token_uuid))

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_add_logged_out_restarts_flow_after_login(self, retrieve_tokens):
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        response = self.client.get(
            "/login/orcid/",
            {
                "code": "12345",
                "state": self.orcid_state(action="add_profile_orcid"),
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(response.url.startswith("/login/?next="))
        self.assertNotIn("12345", response.url)
        self.assertIn("add_profile_orcid", response.url)

    def create_duplicate_orcid_accounts(self, orcid_id):
        # Accounts are ordered by username, so the validated account is
        # considered first and must not be replaced by the unvalidated one.
        validated = core_models.Account.objects.create_user(
            "a-validated-dup@example.org",
            password="RFBsviApaN6jfAdHyHXY",
        )
        validated.orcid = orcid_id
        validated.orcid_token = "0a0aaaaa-0aa0-0000-aa00-a00aa0a00000"
        validated.orcid_token_expiration = timezone.now() + datetime.timedelta(days=1)
        validated.is_active = True
        validated.save()
        unvalidated = core_models.Account.objects.create_user(
            "b-unvalidated-dup@example.org",
            password="RFBsviApaN6jfAdHyHXY",
        )
        unvalidated.orcid = orcid_id
        unvalidated.is_active = True
        unvalidated.save()
        return validated, unvalidated

    @patch("core.models.is_token_valid", return_value=True)
    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_duplicate_orcid_prefers_validated_account(
        self, retrieve_tokens, orcid_details, _token_valid
    ):
        orcid_id = "0000-0001-5555-5555"
        validated, unvalidated = self.create_duplicate_orcid_accounts(orcid_id)
        retrieve_tokens.return_value = "token", None, orcid_id
        # The unvalidated account's email is listed by ORCID
        orcid_details.return_value = {"emails": [unvalidated.email]}
        self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.orcid_state()},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(int(self.client.session["_auth_user_id"]), validated.pk)

    @patch("core.models.is_token_valid", side_effect=ConnectionError("down"))
    @patch("core.views.orcid.get_orcid_record_details")
    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_duplicate_orcid_orcid_unreachable(
        self, retrieve_tokens, orcid_details, _token_valid
    ):
        orcid_id = "0000-0001-5555-5555"
        validated, unvalidated = self.create_duplicate_orcid_accounts(orcid_id)
        retrieve_tokens.return_value = "token", None, orcid_id
        orcid_details.return_value = {"emails": [unvalidated.email]}
        response = self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.orcid_state()},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(int(self.client.session["_auth_user_id"]), validated.pk)

    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_no_orcid_code_stores_flow_secret_in_session_and_state(self):
        response = self.client.get(
            "/login/orcid/",
            {"next": self.next_url_raw},
            SERVER_NAME=self.journal_one.domain,
        )
        flow_secret = self.client.session[core_views.ORCID_FLOW_SECRET_SESSION_KEY]
        self.assertTrue(flow_secret)
        self.assertIn(flow_secret, response.url)

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_callback_without_session_flow_secret_is_rejected(self, retrieve_tokens):
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        get_data = {
            "code": "12345",
            "state": orcid.encode_state(
                self.next_url_raw, "add_profile_orcid", flow_secret="attacker"
            ),
        }
        self.client.force_login(self.user)
        response = self.client.get(
            "/login/orcid/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.url, self.core_login_with_next)
        retrieve_tokens.assert_not_called()

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_callback_with_mismatched_flow_secret_is_rejected(self, retrieve_tokens):
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        self.orcid_state(flow_secret="victim-secret")
        get_data = {
            "code": "12345",
            "state": orcid.encode_state(
                self.next_url_raw, "add_profile_orcid", flow_secret="attacker"
            ),
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.url, self.core_login_with_next)
        retrieve_tokens.assert_not_called()
        # The flow secret is single use
        self.assertNotIn(
            core_views.ORCID_FLOW_SECRET_SESSION_KEY,
            self.client.session,
        )

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_callback_without_state_is_rejected(self, retrieve_tokens):
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        self.orcid_state()
        response = self.client.get(
            "/login/orcid/",
            {"code": "12345", "next": self.next_url_raw},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.url, self.core_login_with_next)
        retrieve_tokens.assert_not_called()

    @patch("core.views.orcid.retrieve_tokens")
    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_callback_with_non_ascii_flow_secret_is_rejected(self, retrieve_tokens):
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        self.orcid_state()
        get_data = {
            "code": "12345",
            "state": orcid.encode_state(
                self.next_url_raw, "login", flow_secret="sécret"
            ),
        }
        response = self.client.get(
            "/login/orcid/",
            get_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.url, self.core_login_with_next)
        retrieve_tokens.assert_not_called()

    @override_settings(URL_CONFIG="domain")
    @override_settings(ENABLE_ORCID=True)
    def test_action_add_logged_out_logs_in_before_orcid(self):
        response = self.client.get(
            "/login/orcid/",
            {"action": "add_profile_orcid", "next": self.next_url_raw},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(response.url.startswith("/login/?next="))
        self.assertIn("add_profile_orcid", response.url)
        self.assertNotIn(
            core_views.ORCID_FLOW_SECRET_SESSION_KEY,
            self.client.session,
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


# accessibility_mode


class AccessibilityModeLoaderTests(TestCase):
    """Tests for the Clarity-override branch in the template Loader."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        # Configure the journal to use a non-Clarity theme so we can confirm
        # the accessibility-mode flag overrides the journal setting.
        setting_handler.save_setting(
            "general", "journal_theme", cls.journal_one, "material"
        )

    def setUp(self):
        # The Loader memoises journal_theme/base_theme via function_cache,
        # which uses the Django cache. Clear it so each test starts fresh.
        django_cache.clear()
        self.factory = RequestFactory()
        # The loader only ever reads `engine.dirs`, so a stub object is
        # sufficient for unit-testing get_theme_dirs.
        self.loader = Loader(engine=SimpleNamespace(dirs=[]))

    def build_request(self, session=None, query=None):
        request = self.factory.get("/", data=query or {})
        request.journal = self.journal_one
        request.repository = None
        request.press = self.press
        request.session = session or {}
        core_middleware.GlobalRequestMiddleware.process_request(request)
        return request

    def test_accessibility_mode_session_serves_clarity(self):
        self.build_request(session={"accessibility_mode": True})
        dirs = self.loader.get_theme_dirs()
        joined = " ".join(dirs)
        self.assertIn("/themes/clarity/templates", joined)
        self.assertNotIn("/themes/material/templates", joined)

    def test_accessibility_mode_off_serves_journal_theme(self):
        self.build_request(session={})
        dirs = self.loader.get_theme_dirs()
        joined = " ".join(dirs)
        self.assertIn("/themes/material/templates", joined)
        self.assertNotIn("/themes/clarity/templates", joined)

    @override_settings(DEBUG=True)
    def test_debug_theme_query_param_wins_over_session(self):
        self.build_request(
            session={"accessibility_mode": True},
            query={"theme": "OLH"},
        )
        dirs = self.loader.get_theme_dirs()
        joined = " ".join(dirs)
        self.assertIn("/themes/OLH/templates", joined)
        self.assertNotIn("/themes/clarity/templates", joined)

    def test_journal_setting_off_disables_loader_override(self):
        setting_handler.save_setting(
            "general", "accessibility_mode", self.journal_one, False
        )
        try:
            self.build_request(session={"accessibility_mode": True})
            dirs = self.loader.get_theme_dirs()
            joined = " ".join(dirs)
            self.assertIn("/themes/material/templates", joined)
            self.assertNotIn("/themes/clarity/templates", joined)
        finally:
            setting_handler.save_setting(
                "general", "accessibility_mode", self.journal_one, True
            )

    def test_authenticated_user_attribute_serves_clarity(self):
        user = helpers.create_regular_user()
        user.accessibility_mode = True
        user.save()
        request = self.factory.get("/")
        request.journal = self.journal_one
        request.repository = None
        request.press = self.press
        request.user = user
        request.session = {}
        core_middleware.GlobalRequestMiddleware.process_request(request)
        dirs = self.loader.get_theme_dirs()
        joined = " ".join(dirs)
        self.assertIn("/themes/clarity/templates", joined)
        self.assertNotIn("/themes/material/templates", joined)


class AccessibilityModeToggleViewTests(TestCase):
    """Tests for the toggle_accessibility_mode view."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.user_email = "a11y_toggle@example.org"
        cls.user_password = "Yk3pNq8wL2vZr7tX"
        cls.user = core_models.Account.objects.create_user(
            cls.user_email,
            password=cls.user_password,
        )
        cls.user.is_active = True
        cls.user.save()

    def setUp(self):
        clear_script_prefix()
        # accessibility_mode_active reads journal settings through
        # function_cache, which uses the Django cache. Clear it so stale
        # values left by earlier test classes cannot shadow the database.
        django_cache.clear()
        self.client = Client()

    @override_settings(URL_CONFIG="domain")
    def test_anonymous_post_flips_session_value_true_then_false(self):
        url = reverse("toggle_accessibility_mode")

        first = self.client.post(url, {}, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(first.status_code, 302)
        self.assertTrue(self.client.session.get("accessibility_mode"))

        second = self.client.post(url, {}, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(second.status_code, 302)
        self.assertFalse(self.client.session.get("accessibility_mode"))

    @override_settings(URL_CONFIG="domain")
    def test_safe_next_url_is_followed(self):
        url = reverse("toggle_accessibility_mode")
        response = self.client.post(
            url,
            {"next": "/about/"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], "/about/")

    @override_settings(URL_CONFIG="domain")
    def test_unsafe_next_url_falls_back_to_safe_redirect(self):
        url = reverse("toggle_accessibility_mode")
        response = self.client.post(
            url,
            {"next": "https://evil.example.com/steal/"},
            headers={"referer": "https://evil.example.com/steal/"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        # Both `next` and the referer point to a different host, so the view
        # falls back to the root path.
        self.assertEqual(response["Location"], "/")
        self.assertNotIn("evil.example.com", response["Location"])

    @override_settings(URL_CONFIG="domain")
    def test_get_method_is_not_allowed(self):
        url = reverse("toggle_accessibility_mode")
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(response.status_code, 405)

    @override_settings(URL_CONFIG="domain")
    def test_journal_setting_off_returns_404(self):
        setting_handler.save_setting(
            "general", "accessibility_mode", self.journal_one, False
        )
        try:
            url = reverse("toggle_accessibility_mode")
            response = self.client.post(url, {}, SERVER_NAME=self.journal_one.domain)
            self.assertEqual(response.status_code, 404)
            self.assertFalse(self.client.session.get("accessibility_mode"))
        finally:
            setting_handler.save_setting(
                "general", "accessibility_mode", self.journal_one, True
            )

    @override_settings(URL_CONFIG="domain")
    def test_authenticated_post_flips_user_attribute_not_session(self):
        user = helpers.create_regular_user()
        self.client.force_login(user)
        url = reverse("toggle_accessibility_mode")

        first = self.client.post(url, {}, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(first.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.accessibility_mode)
        self.assertIsNone(self.client.session.get("accessibility_mode"))

        second = self.client.post(url, {}, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(second.status_code, 302)
        user.refresh_from_db()
        self.assertFalse(user.accessibility_mode)

    @override_settings(URL_CONFIG="domain")
    def test_mode_can_be_disabled_after_enabling_then_logging_in(self):
        # Regression test for the reported bug: enabling accessibility mode
        # while anonymous and then logging in must leave the mode disableable.
        # Previously the stale session flag shadowed the account flag, so the
        # toggle re-enabled the account flag instead of disabling the mode.
        self.client.post(
            reverse("toggle_accessibility_mode"),
            {},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertTrue(self.client.session.get("accessibility_mode"))

        self.client.login(
            username=self.user_email,
            password=self.user_password,
            backend="django.contrib.auth.backends.ModelBackend",
        )
        # The preference has migrated onto the account and the mode is active.
        self.user.refresh_from_db()
        self.assertTrue(self.user.accessibility_mode)

        # A single toggle now disables the mode for good.
        self.client.post(
            reverse("toggle_accessibility_mode"),
            {},
            SERVER_NAME=self.journal_one.domain,
        )
        self.user.refresh_from_db()
        self.assertFalse(self.user.accessibility_mode)
        self.assertIsNone(self.client.session.get("accessibility_mode"))


@override_settings(URL_CONFIG="domain")
class AccessibilityModePersistenceTests(TestCase):
    """Login and logout persistence for the accessibility-mode preference.

    These cover the truth tables agreed in review of PR #5314: on login the
    anonymous session preference wins only when the visitor explicitly toggled
    (key present), otherwise the account value stands; on logout the mode is
    sticky and reflects the account's saved value.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.user_email = "a11y_persist@example.org"
        cls.user_password = "Yk3pNq8wL2vZr7tX"
        cls.user = core_models.Account.objects.create_user(
            cls.user_email,
            password=cls.user_password,
        )
        cls.user.is_active = True
        cls.user.save()

    def setUp(self):
        clear_script_prefix()
        self.client = Client()

    def seed_anonymous_session(self, value):
        """Seed the anonymous session flag.

        ``None`` leaves the session untouched (no key, i.e. the visitor never
        toggled); ``True``/``False`` records an explicit anonymous choice.
        """
        if value is None:
            return
        session = self.client.session
        session["accessibility_mode"] = value
        session.save()

    def login_after(self, anonymous, account):
        """Apply an anonymous session state and account flag, then log in."""
        self.user.accessibility_mode = account
        self.user.save()
        self.seed_anonymous_session(anonymous)
        self.assertTrue(
            self.client.login(
                username=self.user_email,
                password=self.user_password,
                backend="django.contrib.auth.backends.ModelBackend",
            )
        )
        self.user.refresh_from_db()

    def assertLoginResult(self, anonymous, account, expected_account):
        self.login_after(anonymous=anonymous, account=account)
        self.assertEqual(self.user.accessibility_mode, expected_account)
        # The session flag is always cleared so it can never shadow the
        # account preference on later requests.
        self.assertIsNone(self.client.session.get("accessibility_mode"))

    def test_login_row_1_untouched_account_off_stays_off(self):
        self.assertLoginResult(
            anonymous=None,
            account=False,
            expected_account=False,
        )

    def test_login_row_2_untouched_account_on_stays_on(self):
        self.assertLoginResult(
            anonymous=None,
            account=True,
            expected_account=True,
        )

    def test_login_row_3_explicit_on_account_off_writes_on(self):
        self.assertLoginResult(
            anonymous=True,
            account=False,
            expected_account=True,
        )

    def test_login_row_4_explicit_on_account_on_stays_on(self):
        self.assertLoginResult(
            anonymous=True,
            account=True,
            expected_account=True,
        )

    def test_login_row_5_explicit_off_account_off_stays_off(self):
        self.assertLoginResult(
            anonymous=False,
            account=False,
            expected_account=False,
        )

    def test_login_row_6_explicit_off_account_on_writes_off(self):
        # The key fix: an explicit anonymous off disables a previously enabled
        # account preference, rather than being indistinguishable from
        # "untouched" and leaving the account on.
        self.assertLoginResult(
            anonymous=False,
            account=True,
            expected_account=False,
        )

    def test_logout_row_1_account_on_stays_on(self):
        self.user.accessibility_mode = True
        self.user.save()
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("core_logout"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        # Logout flushes the session; the account value is re-seeded so the
        # mode is sticky for the now-anonymous visitor.
        self.assertTrue(self.client.session.get("accessibility_mode"))

    def test_logout_row_2_account_off_stays_off(self):
        self.user.accessibility_mode = False
        self.user.save()
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("core_logout"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.client.session.get("accessibility_mode"))


# the reading-options bar


class CleanTextFormatPreferencesTests(TestCase):
    """Unit tests for the reading-options payload sanitiser and its
    text_format registry helpers (size bounds)."""

    def test_non_dict_payload_returns_empty(self):
        self.assertEqual(core_logic.clean_text_format_preferences(None), {})
        self.assertEqual(core_logic.clean_text_format_preferences("nope"), {})
        self.assertEqual(core_logic.clean_text_format_preferences([1, 2]), {})

    def test_known_values_are_kept(self):
        scheme, _entry = a_preset_scheme()
        payload = {
            "font": a_registered_font(),
            "scheme": scheme,
            "custom": {"light": "#ffffff", "dark": "#1a1a1a"},
            "textSize": 2,
        }
        # Alternate True/False so both survive the round trip; iterating
        # TOGGLE_FLAGS means a newly added toggle is covered automatically.
        for index, flag in enumerate(core_logic.TOGGLE_FLAGS):
            payload[flag] = index % 2 == 0
        self.assertEqual(core_logic.clean_text_format_preferences(payload), payload)

    def test_unknown_font_and_scheme_are_dropped(self):
        cleaned = core_logic.clean_text_format_preferences(
            {"font": "comic-sans", "scheme": "rainbow"}
        )
        self.assertEqual(cleaned, {})

    def test_allow_lists_track_the_registry(self):
        # Every registry slug validates; a slug absent from the registry does not.
        for slug in core_text_format.FONTS:
            self.assertEqual(
                core_logic.clean_text_format_preferences({"font": slug}),
                {"font": slug},
            )
        for slug in core_text_format.COLOUR_SCHEMES:
            self.assertEqual(
                core_logic.clean_text_format_preferences({"scheme": slug}),
                {"scheme": slug},
            )
        self.assertNotIn("not-a-registered-font", core_text_format.FONTS)
        self.assertEqual(
            core_logic.clean_text_format_preferences({"font": "not-a-registered-font"}),
            {},
        )

    def test_unknown_keys_are_dropped(self):
        font = a_registered_font()
        cleaned = core_logic.clean_text_format_preferences(
            {"font": font, "evil": "<script>"}
        )
        self.assertEqual(cleaned, {"font": font})

    def test_non_bool_flags_are_dropped(self):
        # Every registered toggle rejects a non-bool value, whatever is added later.
        payload = {flag: "not-a-bool" for flag in core_logic.TOGGLE_FLAGS}
        self.assertEqual(core_logic.clean_text_format_preferences(payload), {})

    def test_invalid_custom_hex_is_dropped(self):
        cleaned = core_logic.clean_text_format_preferences(
            {"custom": {"light": "red", "dark": "#1a1a1a"}}
        )
        self.assertEqual(cleaned, {"custom": {"dark": "#1a1a1a"}})

    def test_custom_with_no_valid_colours_is_dropped(self):
        cleaned = core_logic.clean_text_format_preferences(
            {"custom": {"light": "red", "dark": "blue"}}
        )
        self.assertEqual(cleaned, {})

    def test_text_size_bounds_are_inclusive(self):
        bounds = core_text_format.size_bounds()
        self.assertEqual(
            core_logic.clean_text_format_preferences({"textSize": bounds["min"]}),
            {"textSize": bounds["min"]},
        )
        self.assertEqual(
            core_logic.clean_text_format_preferences({"textSize": bounds["max"]}),
            {"textSize": bounds["max"]},
        )

    def test_text_size_validates_via_size_bounds(self):
        # One step outside the resolved bounds is dropped.
        bounds = core_text_format.size_bounds()
        self.assertEqual(
            core_logic.clean_text_format_preferences({"textSize": bounds["min"] - 1}),
            {},
        )
        self.assertEqual(
            core_logic.clean_text_format_preferences({"textSize": bounds["max"] + 1}),
            {},
        )

    def test_bool_text_size_is_dropped(self):
        # bool is a subclass of int; True must not be accepted as a size.
        self.assertEqual(
            core_logic.clean_text_format_preferences({"textSize": True}), {}
        )

    def test_size_bounds_default_is_global(self):
        # No font currently narrows the bounds; both calls resolve to the same default.
        self.assertEqual(
            core_text_format.size_bounds(),
            core_text_format.DEFAULT_SIZE_BOUNDS,
        )
        self.assertEqual(
            core_text_format.size_bounds(a_registered_font()),
            core_text_format.DEFAULT_SIZE_BOUNDS,
        )


class InitialRegionColourCssTests(TestCase):
    """Unit tests for the no-flash bootstrap CSS resolver."""

    def css(self, preferences):
        return core_text_format.initial_region_colour_css(preferences)

    def test_non_dict_and_empty_yield_nothing(self):
        self.assertEqual(self.css(None), "")
        self.assertEqual(self.css("nope"), "")
        self.assertEqual(self.css({}), "")

    def test_default_scheme_light_has_no_override(self):
        # The default scheme in light mode shows the theme's own colours.
        self.assertEqual(self.css({"scheme": "default"}), "")
        self.assertEqual(self.css({"scheme": "default", "darkmode": False}), "")

    def test_default_scheme_dark_applies_dark_pair(self):
        default = core_text_format.COLOUR_SCHEMES["default"]
        css = self.css({"scheme": "default", "darkmode": True})
        # Dark mode swaps: the dark colour becomes the background.
        self.assertIn("background-color:%s" % default["dark"], css)
        self.assertIn("color:%s" % default["light"], css)

    def test_preset_scheme_light(self):
        scheme, entry = a_preset_scheme()
        css = self.css({"scheme": scheme})
        self.assertIn(".text-format-region", css)
        # Light mode: the scheme's light colour is the background, dark the text.
        self.assertIn("background-color:%s" % entry["light"], css)
        self.assertIn("color:%s" % entry["dark"], css)
        self.assertIn("padding:20px", css)

    def test_preset_scheme_dark_swaps_pair(self):
        scheme, entry = a_preset_scheme()
        css = self.css({"scheme": scheme, "darkmode": True})
        # Dark mode swaps the pair: dark becomes background, light becomes text.
        self.assertIn("background-color:%s" % entry["dark"], css)
        self.assertIn("color:%s" % entry["light"], css)

    def test_customise_uses_custom_hex(self):
        css = self.css(
            {"scheme": "customise", "custom": {"light": "#abcdef", "dark": "#123456"}}
        )
        self.assertIn("background-color:#abcdef", css)
        self.assertIn("color:#123456", css)

    def test_unknown_scheme_yields_nothing(self):
        self.assertEqual(self.css({"scheme": "not-a-real-scheme"}), "")

    def test_non_hex_values_are_rejected(self):
        # A tampered custom colour must never reach the emitted CSS.
        self.assertEqual(
            self.css(
                {"scheme": "customise", "custom": {"light": "red", "dark": "#000000"}}
            ),
            "",
        )
        self.assertEqual(
            self.css(
                {
                    "scheme": "customise",
                    "custom": {"light": "#fff;}body{display:none", "dark": "#000000"},
                }
            ),
            "",
        )


@override_settings(URL_CONFIG="domain")
class SaveTextFormatPreferencesViewTests(TestCase):
    """Tests for the save_text_format_preferences POST endpoint."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.user_email = "tf_save@example.org"
        cls.user_password = "Yk3pNq8wL2vZr7tX"
        cls.user = core_models.Account.objects.create_user(
            cls.user_email,
            password=cls.user_password,
        )
        cls.user.is_active = True
        cls.user.save()

    def setUp(self):
        clear_script_prefix()
        self.client = Client()
        self.url = reverse("save_text_format_preferences")
        self.scheme, _entry = a_preset_scheme()
        self.valid = {
            "font": a_registered_font(),
            "scheme": self.scheme,
            "textSize": 2,
        }

    def post_preferences(self, payload):
        return self.client.post(
            self.url,
            data=json.dumps(payload),
            content_type="application/json",
            SERVER_NAME=self.journal_one.domain,
        )

    def test_get_method_is_not_allowed(self):
        response = self.client.get(self.url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(response.status_code, 405)

    def test_invalid_json_returns_400(self):
        response = self.client.post(
            self.url,
            data="not json",
            content_type="application/json",
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 400)

    def test_anonymous_save_stores_cleaned_in_session(self):
        response = self.post_preferences(self.valid)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.session.get("text_format_preferences"), self.valid)

    def test_tampered_payload_is_sanitised_before_storage(self):
        # An unregistered font and an unknown key are dropped; the valid scheme
        # survives sanitisation.
        response = self.post_preferences(
            {"font": "comic-sans", "scheme": self.scheme, "evil": "x"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.client.session.get("text_format_preferences"),
            {"scheme": self.scheme},
        )

    def test_authenticated_save_stores_on_account_not_session(self):
        self.client.force_login(self.user)
        response = self.post_preferences(self.valid)
        self.assertEqual(response.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.text_format_preferences, self.valid)
        self.assertIsNone(self.client.session.get("text_format_preferences"))


@override_settings(URL_CONFIG="domain")
class TextFormatPreferencesPersistenceTests(TestCase):
    """Login and logout persistence for the reading-options preferences.

    Both this and accessibility_mode go through the same generic, value-type
    -agnostic migrate/reseed helpers in core.logic (see PreferenceDescriptor),
    so the full login/logout truth table is only exercised once, against the
    bool case, in AccessibilityModePersistenceTests. What's actually specific
    to a dict-shaped preference - an empty dict standing in for "unset" rather
    than a bool - is what these tests cover.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.user_email = "tf_persist@example.org"
        cls.user_password = "Yk3pNq8wL2vZr7tX"
        cls.user = core_models.Account.objects.create_user(
            cls.user_email,
            password=cls.user_password,
        )
        cls.user.is_active = True
        cls.user.save()
        cls.account_prefs = {"scheme": a_preset_scheme()[0]}

    def setUp(self):
        clear_script_prefix()
        self.client = Client()

    def seed_anonymous_session(self, value):
        """Seed the anonymous session preferences.

        ``None`` leaves the session untouched (no key, i.e. the visitor never
        changed a setting); a dict records an explicit anonymous choice.
        """
        if value is None:
            return
        session = self.client.session
        session["text_format_preferences"] = value
        session.save()

    def login_after(self, anonymous, account):
        """Apply an anonymous session state and account value, then log in."""
        self.user.text_format_preferences = account
        self.user.save()
        self.seed_anonymous_session(anonymous)
        self.assertTrue(
            self.client.login(
                username=self.user_email,
                password=self.user_password,
                backend="django.contrib.auth.backends.ModelBackend",
            )
        )
        self.user.refresh_from_db()

    def assertLoginResult(self, anonymous, account, expected_account):
        self.login_after(anonymous=anonymous, account=account)
        self.assertEqual(self.user.text_format_preferences, expected_account)
        # The session copy is always cleared so it can never shadow the
        # account preference on later requests.
        self.assertIsNone(self.client.session.get("text_format_preferences"))

    def test_login_untouched_account_applied(self):
        self.assertLoginResult(
            anonymous=None,
            account=self.account_prefs,
            expected_account=self.account_prefs,
        )

    def test_login_explicit_clear_disables_account(self):
        # An explicit anonymous reset (empty dict present) clears a previously
        # stored account preference, rather than being read as "untouched".
        self.assertLoginResult(
            anonymous={},
            account=self.account_prefs,
            expected_account={},
        )

    def test_logout_account_value_is_sticky(self):
        self.user.text_format_preferences = self.account_prefs
        self.user.save()
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("core_logout"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        # Logout flushes the session; the account value is re-seeded so the
        # preference stays for the now-anonymous visitor.
        self.assertEqual(
            self.client.session.get("text_format_preferences"),
            self.account_prefs,
        )

    def test_logout_empty_account_leaves_no_session_key(self):
        self.user.text_format_preferences = {}
        self.user.save()
        self.client.force_login(self.user)
        response = self.client.get(
            reverse("core_logout"),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.client.session.get("text_format_preferences"))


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
            start=timezone.datetime(2010, 5, 5, tzinfo=datetime.timezone.utc),
            end=timezone.datetime(2016, 10, 15, tzinfo=datetime.timezone.utc),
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
            start=timezone.datetime(2010, 5, 5, tzinfo=datetime.timezone.utc),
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
            end=timezone.datetime(2016, 10, 15, tzinfo=datetime.timezone.utc),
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
        self.assertContains(response, self.user_orcid)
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
        retrieve_tokens.return_value = "token", None, self.user_orcid_uri
        response = self.client.get(
            "/login/orcid/",
            {"code": "12345", "state": self.orcid_state()},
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


class ContactSystemTests(CoreViewTestsWithData):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()

        cls.editor_one = helpers.create_editor(
            cls.journal_one,
            email="editor_awydh5q7z0q0hpfallko@example.org",
            first_name="Editor",
            last_name="One",
        )
        cls.editor_two = helpers.create_editor(
            cls.journal_one,
            email="editor_f0nexsowxw3tcz27td5q@example.org",
            first_name="Editor",
            last_name="Two",
        )
        cls.tech_person = helpers.create_user(
            "tech_person_npavexim0doaqr9w9cqz@example.org",
            roles=["author"],
            journal=cls.journal_one,
            is_staff=True,
            is_active=True,
            first_name="Tech",
            last_name="Person",
        )
        cls.press_manager = helpers.create_user(
            "press_manager_lpnp50waqhk5wwlcbyie@example.org",
            roles=["author"],
            journal=cls.journal_one,
            is_staff=True,
            is_active=True,
            first_name="Press",
            last_name="Manager",
        )
        cls.contact_one = helpers.create_contact_person(cls.editor_one, cls.journal_one)
        cls.contact_two = helpers.create_contact_person(
            cls.tech_person,
            cls.journal_one,
        )
        cls.contact_three = helpers.create_contact_person(
            cls.press_manager,
            cls.press,
        )
        cls.press_content_type = ContentType.objects.get_for_model(cls.press)
        cls.journal_content_type = ContentType.objects.get_for_model(cls.journal_one)

        # Create some log entries containing contact messages
        cls.contact_message_one = helpers.send_contact_message(
            cls.journal_one,
            cls.contact_one,
        )
        cls.contact_message_two = helpers.send_contact_message(
            cls.press,
            cls.contact_three,
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_people_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_people")
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertIn(self.contact_one, response.context["contacts"])
        self.assertNotIn(self.contact_three, response.context["contacts"])
        self.assertTemplateUsed(
            "core/manager/contacts/index.html",
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_people_delete_POST(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_people")
        post_data = {
            "delete": self.contact_two.pk,
        }
        self.client.post(url, post_data, SERVER_NAME=self.journal_one.domain)
        self.assertFalse(
            self.journal_one.contact_people.filter(
                account=self.tech_person,
            ).exists(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_person_create_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_person_create",
            kwargs={"account_id": self.editor_two.pk},
        )
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(
            response.context["account"],
            self.editor_two,
        )
        self.assertTemplateUsed(
            "core/manager/contacts/contact_person_form.html",
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_person_create_POST(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_person_create",
            kwargs={"account_id": self.editor_two.pk},
        )
        post_data = {
            "role": "Managing editor",
            "sequence": "2",
        }
        self.client.post(url, post_data, SERVER_NAME=self.journal_one.domain)
        self.assertTrue(
            self.journal_one.contact_people.filter(
                account=self.editor_two,
            ).exists(),
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_person_update_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_person_update",
            kwargs={"contact_person_id": self.contact_one.pk},
        )
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(
            response.context["contact_person"],
            self.contact_one,
        )
        self.assertListEqual(
            [cp.pk for cp in response.context["contact_people"]],
            [cp.pk for cp in self.journal_one.contact_people],
        )
        self.assertTemplateUsed(
            "core/manager/contacts/contact_person_form.html",
        )

    @override_settings(URL_CONFIG="domain")
    @override_settings(LANGUAGE_CODE="en")
    def test_contact_person_update_POST(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_person_update",
            kwargs={"contact_person_id": self.contact_one.pk},
        )
        post_data = {
            "role": "Keeper of the issue numbers",
            "sequence": self.contact_one.sequence,
        }
        self.client.post(url, post_data, SERVER_NAME=self.journal_one.domain)
        self.contact_one.refresh_from_db()
        self.assertEqual(
            self.contact_one.role,
            "Keeper of the issue numbers",
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_person_reorder(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_people_reorder")
        post_data = {
            "contact[]": [self.contact_two.pk, self.contact_one.pk],
        }
        self.client.post(url, post_data, SERVER_NAME=self.journal_one.domain)
        self.contact_one.refresh_from_db()
        self.contact_two.refresh_from_db()
        self.assertEqual(self.contact_two.sequence, 1)
        self.assertEqual(self.contact_one.sequence, 2)

    @override_settings(URL_CONFIG="domain")
    def test_potential_contact_list_view_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_person_search")
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertListEqual(
            [cp.pk for cp in response.context["contact_people"]],
            [cp.pk for cp in self.journal_one.contact_people],
        )
        self.assertTemplateUsed(
            "core/manager/contacts/search_potential.html",
        )

    @override_settings(URL_CONFIG="domain")
    def test_potential_contact_list_view_GET_with_q(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_person_search")
        get_data = {
            "q": self.editor_two.last_name,
        }
        response = self.client.get(url, get_data, SERVER_NAME=self.journal_one.domain)
        self.assertIn(
            self.editor_two,
            response.context["account_list"],
        )

    @override_settings(URL_CONFIG="domain")
    def test_potential_contact_list_view_GET_marks_existing_contacts(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_person_search")
        get_data = {
            "q": self.editor_one.first_name,
        }
        response = self.client.get(url, get_data, SERVER_NAME=self.journal_one.domain)
        self.assertTrue(response.context["account_list"][0].is_contact_person)

    @override_settings(URL_CONFIG="domain")
    def test_core_contact_messages_journal_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse("core_contact_messages")
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertIn(
            self.contact_message_one,
            response.context["logentry_list"],
        )
        self.assertNotIn(
            self.contact_message_two,
            response.context["logentry_list"],
        )
        self.assertTemplateUsed(
            "core/manager/contacts/message_list.html",
        )

    @override_settings(URL_CONFIG="domain")
    def test_core_contact_messages_press_GET(self):
        self.client.force_login(self.press_manager)
        url = reverse("core_contact_messages")
        response = self.client.get(url, SERVER_NAME=self.press.domain)
        self.assertIn(
            self.contact_message_two,
            response.context["logentry_list"],
        )
        self.assertNotIn(
            self.contact_message_one,
            response.context["logentry_list"],
        )
        self.assertTemplateUsed(
            "core/manager/contacts/message_list.html",
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_message_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_message",
            kwargs={"log_entry_id": self.contact_message_one.pk},
        )
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(
            self.contact_message_one,
            response.context["log_entry"],
        )

    @override_settings(URL_CONFIG="domain")
    def test_contact_message_delete_GET(self):
        self.client.force_login(self.editor_one)
        url = reverse(
            "core_contact_message_delete",
            kwargs={"log_entry_id": self.contact_message_one.pk},
        )
        response = self.client.get(url, SERVER_NAME=self.journal_one.domain)
        self.assertEqual(
            self.contact_message_one,
            response.context["log_entry"],
        )


class ThemeDependentSettingsTests(TestCase):
    """
    Settings that belong to particular themes, such as the Clarity
    palette, are always part of the journal settings form so their
    values survive a save. The page shows and hides them based on the
    themes named in each field's data-themes attribute.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        helpers.create_roles(["editor", "journal-manager"])
        cls.journal_one, cls.journal_two = helpers.create_journals()
        # Settings are only given their editable_by roles when their
        # value is first created, so a settings page shows nothing to a
        # non-staff user unless permissions are loaded explicitly.
        install.load_permissions()
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.settings_url = reverse(
            "core_edit_settings_group",
            kwargs={"display_group": "journal"},
        )

    def setUp(self):
        django_cache.clear()
        self.client.force_login(self.editor)

    def set_theme(self, theme):
        setting_handler.save_setting(
            "general",
            "journal_theme",
            self.journal_one,
            theme,
        )

    def setting_names(self):
        settings_to_edit, group = core_logic.get_settings_to_edit(
            "journal",
            self.journal_one,
            self.editor,
        )
        return [setting["name"] for setting in settings_to_edit]

    def test_theme_settings_present_whatever_the_theme(self):
        for theme in ["OLH", "clarity"]:
            with self.subTest(theme=theme):
                self.set_theme(theme)
                names = self.setting_names()
                self.assertIn("clarity_palette", names)
                self.assertIn("journal_base_theme", names)

    def test_palette_is_tagged_with_its_theme(self):
        theme_settings = core_logic.get_theme_dependent_settings(self.journal_one)
        palette = next(
            setting
            for setting in theme_settings
            if setting["name"] == "clarity_palette"
        )
        self.assertEqual(palette["themes"], ["clarity"])
        self.assertEqual(
            [choice[0] for choice in palette["choices"]],
            setting_handler.get_setting(
                "theme:clarity",
                "clarity_palette_choices",
                self.journal_one,
            ).processed_value,
        )

    def test_base_theme_is_tagged_with_non_core_themes(self):
        theme_settings = core_logic.get_theme_dependent_settings(self.journal_one)
        base_theme = next(
            setting
            for setting in theme_settings
            if setting["name"] == "journal_base_theme"
        )
        self.assertIn("clarity", base_theme["themes"])
        for core_theme in settings.CORE_THEMES:
            self.assertNotIn(core_theme, base_theme["themes"])

    def test_widgets_carry_the_themes_they_apply_to(self):
        settings_to_edit, group = core_logic.get_settings_to_edit(
            "journal",
            self.journal_one,
            self.editor,
        )
        form = core_forms.GeneratedSettingForm(settings=settings_to_edit)
        self.assertEqual(
            form.fields["clarity_palette"].widget.attrs.get("data-themes"),
            "clarity",
        )
        self.assertNotIn(
            "data-themes",
            form.fields["journal_theme"].widget.attrs,
        )

    @override_settings(URL_CONFIG="domain")
    def test_palette_saves_when_theme_selected_in_same_post(self):
        self.set_theme("OLH")
        settings_to_edit, group = core_logic.get_settings_to_edit(
            "journal",
            self.journal_one,
            self.editor,
        )
        post_data = {
            setting["name"]: setting["object"].value or ""
            for setting in settings_to_edit
        }
        post_data["journal_theme"] = "clarity"
        post_data["clarity_palette"] = "ocean"
        # The page posts the journal attribute form alongside the
        # settings form, and it requires a publishing status.
        post_data["status"] = self.journal_one.status

        response = self.client.post(
            self.settings_url,
            post_data,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            setting_handler.get_setting(
                "theme:clarity",
                "clarity_palette",
                self.journal_one,
            ).value,
            "ocean",
        )
        # The value must land on the journal, not overwrite the
        # theme's default for every journal.
        self.assertEqual(
            setting_handler.get_setting(
                "theme:clarity",
                "clarity_palette",
                self.journal_two,
            ).value,
            "evergreen",
        )

    def test_choices_setting_is_not_a_form_field(self):
        self.assertNotIn("clarity_palette_choices", self.setting_names())

    def test_palette_available_in_template_context(self):
        django_cache.clear()
        context_settings = core_logic.cached_settings_for_context(
            self.journal_one,
            "en",
        )
        self.assertEqual(
            context_settings["theme"]["clarity"]["clarity_palette"],
            "evergreen",
        )

    @override_settings(URL_CONFIG="domain")
    def test_settings_page_renders_palette_and_toggle(self):
        self.set_theme("clarity")
        response = self.client.get(
            self.settings_url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'data-themes="clarity"')
        self.assertContains(response, "data-theme-settings")


class SettingsGroupPageTests(TestCase):
    """
    Each settings group must be rendered once per page. The template
    used to include it twice, so every field was posted twice, and
    because Django keeps the last value for a repeated key, anything
    edited in the first copy was silently discarded on save.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        helpers.create_roles(["editor", "journal-manager"])
        cls.journal_one, cls.journal_two = helpers.create_journals()
        # See ThemeDependentSettingsTests: without this the settings
        # pages render no fields at all for a non-staff user.
        install.load_permissions()
        cls.editor = helpers.create_editor(cls.journal_one)

    def setUp(self):
        django_cache.clear()
        self.client.force_login(self.editor)

    @override_settings(URL_CONFIG="domain")
    def test_each_group_renders_its_fields_once(self):
        groups = [
            "journal",
            "submission",
            "styling",
            "article",
            "review",
            "metadata",
        ]
        for group in groups:
            with self.subTest(group=group):
                response = self.client.get(
                    reverse(
                        "core_edit_settings_group",
                        kwargs={"display_group": group},
                    ),
                    SERVER_NAME=self.journal_one.domain,
                )
                self.assertEqual(response.status_code, 200)
                content = response.content.decode()
                expected = 1 if group == "journal" else 0
                # The select element itself, not the selector used by the
                # theme settings script.
                self.assertEqual(
                    content.count('<select name="journal_theme"'),
                    expected,
                )
                self.assertEqual(
                    content.count("<h2>Disciplines</h2>"),
                    expected,
                )


class PublicProfileViewTests(TestCase):
    """Covers the visibility rules for core_public_profile (#5465):
    owners always see their own profile; others only see it when it is
    public and, at journal level, the owner holds a role there."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        helpers.create_roles(["author"])
        cls.owner = helpers.create_user(
            "profile_owner_5465@example.org",
            is_active=True,
        )
        cls.other_user = helpers.create_user(
            "profile_viewer_5465@example.org",
            is_active=True,
        )
        cls.url = reverse(
            "core_public_profile",
            kwargs={"uuid": cls.owner.uuid},
        )

    @override_settings(URL_CONFIG="domain")
    def test_owner_sees_own_hidden_profile_with_notice(self):
        self.client.force_login(self.owner)
        response = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(response, "Only you can see this profile")

    @override_settings(URL_CONFIG="domain")
    def test_hidden_profile_is_not_visible_to_others(self):
        anonymous = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(anonymous.status_code, 404)

        self.client.force_login(self.other_user)
        other = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(other.status_code, 404)

    @override_settings(URL_CONFIG="domain")
    def test_owner_sees_own_public_profile_without_journal_role(self):
        self.owner.enable_public_profile = True
        self.owner.save()

        self.client.force_login(self.owner)
        response = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "Only you can see this profile")

        self.client.force_login(self.other_user)
        other = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(other.status_code, 404)

    @override_settings(URL_CONFIG="domain")
    def test_public_profile_with_journal_role_is_visible_to_others(self):
        self.owner.enable_public_profile = True
        self.owner.save()
        core_models.AccountRole.objects.create(
            user=self.owner,
            journal=self.journal_one,
            role=core_models.Role.objects.get(slug="author"),
        )
        response = self.client.get(
            self.url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)
