__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

from unittest.mock import patch

from contextlib import redirect_stdout
from io import StringIO

from django.core.management import call_command
from django.db import IntegrityError
from django.test import TestCase, override_settings
from django.urls import reverse
from django.urls.base import clear_script_prefix
from django.utils import timezone
from django.core import mail
from journal.tests.utils import make_test_journal

from utils.testing import helpers
from utils import setting_handler, install
from utils.shared import clear_cache
from core import models
from core.logic import reverse_with_next
from review import models as review_models
from submission import models as submission_models
from unittest import mock
from datetime import timedelta


class CoreTests(TestCase):
    """
    Regression tests for the core application.
    """

    @override_settings(URL_CONFIG="domain")
    def test_create_user_form(self):
        data = {
            "email": "test@test.com",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": 235,
        }

        self.client.force_login(self.admin_user)
        response = self.client.post(reverse("core_add_user"), data)

        try:
            models.Account.objects.get(email="test@test.com")
        except models.Account.DoesNotExist:
            self.fail("User account has not been saved.")

    @override_settings(URL_CONFIG="domain")
    def test_create_user_form_mixed_case(self):
        data = {
            "email": "test@test.com",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": 235,
        }
        new_email = "TeSt@test.com"

        self.client.force_login(self.admin_user)
        response_1 = self.client.post(reverse("core_add_user"), data)
        response_2 = self.client.post(
            reverse("core_add_user"),
            dict(data, email=new_email),
        )

        try:
            models.Account.objects.get(email="test@test.com")
        except models.Account.DoesNotExist:
            self.fail("User account has not been saved.")

        self.assertEqual(response_2.status_code, 200)

    @override_settings(URL_CONFIG="domain")
    def test_create_user_form_normalise_email(self):
        data = {
            "email": "Test@TEST.com",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": 235,
        }

        self.client.force_login(self.admin_user)
        response = self.client.post(reverse("core_add_user"), data)

        try:
            models.Account.objects.get(email="Test@test.com")
        except models.Account.DoesNotExist:
            self.fail("User account has not been saved.")

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_mixed_case_email_address_correct_username(self):
        data = {
            "email": "MiXeDcAsE@TEST.com",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
        }

        response = self.client.post(reverse("core_register"), data)
        try:
            models.Account.objects.get(username="mixedcase@test.com")
        except models.Account.DoesNotExist:
            self.fail("Username has not been set to lowercase.")

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_mixed_case_email_address_no_duplicates(self):
        """Ensure no duplicate accounts can be created for mixed case emails"""
        email = "MiXeDcAsE@TEST.com"
        other_email = email.lower()

        data = {
            "email": email,
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
        }

        response = self.client.post(reverse("core_register"), data)
        try:
            models.Account.objects.get(username="mixedcase@test.com")
        except models.Account.DoesNotExist:
            self.fail("Username has not been set to lowercase.")
        with self.assertRaises(
            IntegrityError,
            msg="Managed to issue accounts for %s and %s" % (email, other_email),
        ):
            models.Account.objects.create(email=other_email)

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_mixed_case_login_same_case(self):
        email = "Janeway@voyager.com"
        password = "random_password"

        data = {
            "email": email,
            "is_active": True,
            "password_1": password,
            "password_2": password,
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
        }

        response = self.client.post(reverse("core_register"), data)
        account = models.Account.objects.get(email=email)
        account.is_active = True
        account.save()
        data = {"user_name": email, "user_pass": password}
        response = self.client.post(
            reverse("core_login"), data, headers={"user-agent": "Mozilla/5.0"}
        )
        self.assertEqual(
            self.client.session["_auth_user_id"],
            str(account.pk),
            msg="Registered user %s can't login with email %s" % (email, email),
        )

    orcid_record = {
        "orcid": "0000-0000-0000-0000",
        "uri": "http://sandbox.orcid.org/0000-0000-0000-0000",
        "emails": ["campbell@evu.edu"],
        "last_name": "Kasey",
        "first_name": "Campbell",
        "affiliations": [
            {
                "organization": {
                    "name": "Elk Valley University",
                    "address": {"country": "US"},
                }
            }
        ],
    }

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    @mock.patch("utils.orcid.get_orcid_record_details", return_value=orcid_record)
    def test_register_with_orcid_token(self, record_mock):
        orcid_id = "0000-0000-0000-0000"
        token = models.OrcidToken.objects.create(orcid=orcid_id)
        register_url = f"/register/step/1/{token.token}/"

        response = self.client.get(register_url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Campbell")
        self.assertContains(response, "Kasey")
        self.assertContains(response, "campbell@evu.edu")
        self.assertNotContains(response, "Register with ORCID")
        self.assertContains(response, "http://sandbox.orcid.org/0000-0000-0000-0000")
        self.assertNotContains(response, 'name="orcid"')

        response = self.client.post(
            register_url,
            {
                "first_name": "Campbell",
                "last_name": "Kasey",
                "email": "campbell@evu.edu",
                "institution": "Elk Valley University",
                "password_1": "test_password",
                "password_2": "test_password",
                "orcid": "0000-0000-0000-0000",
            },
        )

        self.assertTrue(
            models.Account.objects.filter(email="campbell@evu.edu").exists()
        )
        a = models.Account.objects.get(email="campbell@evu.edu")
        self.assertEqual(a.first_name, "Campbell")
        self.assertEqual(a.last_name, "Kasey")
        self.assertEqual(a.institution, "Elk Valley University")
        self.assertEqual(a.email, "campbell@evu.edu")
        self.assertEqual(a.orcid, orcid_id)

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    @mock.patch("utils.orcid.get_orcid_record_details", return_value=orcid_record)
    def test_register_with_orcid_token_ignores_posted_orcid(self, record_mock):
        orcid_id = "0000-0000-0000-0000"
        token = models.OrcidToken.objects.create(
            orcid=orcid_id,
            access_token="0a0aaaaa-0aa0-0000-aa00-a00aa0a00000",
            access_token_expiration=timezone.now() + timedelta(days=1),
        )
        register_url = f"/register/step/1/{token.token}/"

        self.client.post(
            register_url,
            {
                "first_name": "Campbell",
                "last_name": "Kasey",
                "email": "campbell@evu.edu",
                "institution": "Elk Valley University",
                "password_1": "test_password",
                "password_2": "test_password",
                # Tampered hidden field
                "orcid": "0000-0002-9999-9999",
            },
        )

        a = models.Account.objects.get(email="campbell@evu.edu")
        self.assertEqual(a.orcid, orcid_id)
        self.assertEqual(a.orcid_token, token.access_token)

    def test_registration(self):
        response = self.client.get(reverse("core_register"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Register with ORCID")

    @override_settings(ENABLE_ORCID=False)
    def test_registration(self):
        response = self.client.get(reverse("core_register"))
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "Register with ORCID")

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_mixed_case_login_different_case(self):
        email = "Janeway@voyager.com"
        login_email = email.lower()
        password = "random_password"

        data = {
            "email": email,
            "is_active": True,
            "password_1": password,
            "password_2": password,
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
        }

        response = self.client.post(reverse("core_register"), data)
        account = models.Account.objects.get(email=email)
        account.is_active = True
        account.save()
        data = {"user_name": login_email, "user_pass": password}
        response = self.client.post(
            reverse("core_login"), data, headers={"user-agent": "Mozilla/5.0"}
        )
        self.assertEqual(
            self.client.session["_auth_user_id"],
            str(account.pk),
            msg="Registered user %s can't login with email %s" % (email, login_email),
        )

    @override_settings(URL_CONFIG="domain")
    def test_create_user_form_mixed_case(self):
        data = {
            "email": "test@test.com",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": 235,
        }
        new_email = "TeSt@test.com"

        self.client.force_login(self.admin_user)
        response_1 = self.client.post(reverse("core_add_user"), data)
        response_2 = self.client.post(
            reverse("core_add_user"),
            dict(data, email=new_email),
        )

        try:
            models.Account.objects.get(email="test@test.com")
        except models.Account.DoesNotExist:
            self.fail("User account has not been saved.")

        self.assertEqual(response_2.status_code, 200)

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_register_as_reader(self):
        setting_handler.save_setting(
            setting_group_name="notifications",
            setting_name="send_reader_notifications",
            journal=self.journal_one,
            value="On",
        )
        data = {
            "email": "reader@janeway.systems",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
            "register_as_reader": True,
        }

        clear_script_prefix()
        clear_cache()
        response = self.client.post(
            reverse("core_register"), data, SERVER_NAME="testserver"
        )
        user = models.Account.objects.get(username="reader@janeway.systems")
        role_check = user.check_role(
            self.journal_one,
            "reader",
        )
        self.assertTrue(role_check)

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_sending_reader_notification(self):
        setting_handler.save_setting(
            setting_group_name="notifications",
            setting_name="send_reader_notifications",
            journal=self.journal_one,
            value="On",
        )
        reader_email = "another_reader@janeway.systems"
        data = {
            "email": reader_email,
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
            "register_as_reader": True,
        }
        clear_script_prefix()
        clear_cache()
        response = self.client.post(
            reverse("core_register"), data, SERVER_NAME="testserver"
        )

        with redirect_stdout(StringIO()):
            call_command(
                "send_publication_notifications",
                self.article_two.journal.code,
            )

        email = None

        for message in mail.outbox:
            if message.subject == "[TST] New Articles Published":
                email = message

        self.assertTrue(email)
        self.assertIn(reader_email, email.bcc)

    @override_settings(URL_CONFIG="domain", CAPTCHA_TYPE=None)
    def test_register_without_reader(self):
        data = {
            "email": "reader@janeway.systems",
            "is_active": True,
            "password_1": "this_is_a_password",
            "password_2": "this_is_a_password",
            "salutation": "Prof.",
            "first_name": "Martin",
            "last_name": "Eve",
            "department": "English & Humanities",
            "institution": "Birkbeck, University of London",
            "country": "",
            "register_as_reader": False,
        }

        response = self.client.post(
            reverse("core_register"), data, SERVER_NAME="testserver"
        )
        user = models.Account.objects.get(username="reader@janeway.systems")
        role_check = user.check_role(
            self.journal_one,
            "reader",
        )
        self.assertFalse(role_check)

    def test_email_subjects(self):
        email_settings = models.Setting.objects.filter(
            group__name="email",
        ).values_list("name", flat=True)
        subject_settings = models.Setting.objects.filter(
            group__name="email_subject",
        ).values_list("name", flat=True)
        missing = set(email_settings) - {s[len("subject_") :] for s in subject_settings}
        self.assertFalse(missing, msg="Found emails that don't have a subject setting")

    @patch.object(models.Setting, "validate")
    def test_setting_validation(self, mock_method):
        setting_handler.save_setting(
            "email", "editor_assignment", self.journal_one, "test"
        )
        mock_method.assert_called()

    @override_settings(URL_CONFIG="domain")
    def test_hide_review_details_on(self):
        # Make sure there aren't any review assignments
        # for author consumption as that would corrupt
        # this test.
        clear_script_prefix()
        clear_cache()
        review_models.ReviewAssignment.objects.filter(
            article=self.article_one,
        ).update(for_author_consumption=False)

        self.client.force_login(
            self.article_one.owner,
        )
        response = self.client.get(
            reverse(
                "core_dashboard_article",
                kwargs={
                    "article_id": self.article_one.pk,
                },
            ),
            SERVER_NAME="testserver",
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "<h2>Reviews</h2>")

    @override_settings(URL_CONFIG="domain")
    def test_peer_reviews_for_author_consumption_overrides_hide_review_data(self):
        clear_script_prefix()
        clear_cache()
        review_models.ReviewAssignment.objects.filter(
            article=self.article_one,
        ).update(for_author_consumption=True)

        self.client.force_login(
            self.article_one.owner,
        )
        response = self.client.get(
            reverse(
                "core_dashboard_article",
                kwargs={
                    "article_id": self.article_one.pk,
                },
            ),
            SERVER_NAME="testserver",
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Reviews")

    @override_settings(URL_CONFIG="domain")
    def test_enable_peer_review_data_block(self):
        clear_script_prefix()
        clear_cache()
        # Test will fail without a review assignment available
        review_models.ReviewAssignment.objects.filter(
            article=self.article_one,
        ).update(for_author_consumption=True)

        # Set setting being tested
        setting_handler.save_setting(
            "general", "enable_peer_review_data_block", self.journal_one, "on"
        )
        self.client.force_login(
            self.article_one.owner,
        )
        response = self.client.get(
            reverse(
                "core_dashboard_article",
                kwargs={
                    "article_id": self.article_one.pk,
                },
            ),
            SERVER_NAME="testserver",
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "peer_review_data_block")

    def setUp(self):
        self.press = helpers.create_press()
        self.press.save()
        self.journal_one, self.journal_two = helpers.create_journals()
        helpers.create_roles(
            [
                "editor",
                "author",
                "reviewer",
                "proofreader",
                "production",
                "copyeditor",
                "typesetter",
                "proofing-manager",
                "section-editor",
                "reader",
            ]
        )

        self.regular_user = helpers.create_user("regularuser@martineve.com")
        self.regular_user.is_active = True
        self.regular_user.save()

        self.second_user = helpers.create_user(
            "seconduser@martineve.com", ["reviewer"], journal=self.journal_one
        )
        self.second_user.is_active = True
        self.second_user.save()

        self.admin_user = helpers.create_user("adminuser@martineve.com")
        self.admin_user.is_staff = True
        self.admin_user.is_active = True
        self.admin_user.save()

        call_command("install_plugins")
        install.update_settings(management_command=False)
        self.article_one = helpers.create_article(
            self.journal_one,
            with_author=True,
        )
        self.article_one.stage = submission_models.STAGE_UNASSIGNED
        self.article_one.save()

        self.article_two = helpers.create_article(
            self.journal_one,
            with_author=True,
        )
        self.article_two.stage = submission_models.STAGE_PUBLISHED
        self.article_two.date_published = timezone.now()
        self.article_two.title = "There is coffee in that nebula!"
        self.article_two.save()

        review_assignment = helpers.create_review_assignment(
            journal=self.journal_one,
            article=self.article_one,
            reviewer=self.second_user,
        )

        clear_script_prefix()

    @override_settings(ENABLE_ORCID=False)
    def test_profile_orcid_disabled(self):
        self.client.force_login(self.admin_user)
        response = self.client.get(reverse("core_edit_profile"))
        # The iD is read-only and there is no way to connect one
        self.assertNotContains(response, 'name="orcid"')
        self.assertNotContains(response, "Connect your ORCID")
        self.assertContains(response, "No ORCID")

    @override_settings(ENABLE_ORCID=True)
    def test_profile_orcid_enabled_no_orcid(self):
        # Profile should offer to connect orcid
        self.client.force_login(self.admin_user)
        response = self.client.get(reverse("core_edit_profile"))
        self.assertNotContains(response, "ORCID could not be validated.")
        self.assertContains(response, "Connect your ORCID")

    @patch("core.views.orcid.is_token_valid", return_value=False)
    @override_settings(
        ENABLE_ORCID=True, ORCID_URL="https://sandbox.orcid.org/oauth/authorize"
    )
    def test_profile_orcid_unverified(self, mock_method):
        self.admin_user.orcid = "0000-0000-0000-0000"
        self.admin_user.save()
        self.client.force_login(self.admin_user)
        response = self.client.get(reverse("core_edit_profile"))
        self.assertContains(response, "ORCID iD could not be validated.")
        self.assertContains(response, "Connect your ORCID")
        self.assertContains(response, "https://sandbox.orcid.org/0000-0000-0000-0000")

    @patch.object(models.Account, "has_orcid_token")
    @override_settings(
        ENABLE_ORCID=True, ORCID_URL="https://sandbox.orcid.org/oauth/authorize"
    )
    def test_profile_orcid(self, mock_method):
        # override is_orcid_token valid make if valid
        mock_method.return_value = True
        self.admin_user.orcid = "0000-0000-0000-0000"
        self.admin_user.orcid_token = "0a0aaaaa-0aa0-0000-aa00-a00aa0a00000"
        self.admin_user.save()
        self.client.force_login(self.admin_user)
        response = self.client.get(reverse("core_edit_profile"))
        self.assertContains(response, "https://sandbox.orcid.org/0000-0000-0000-0000")
        self.assertContains(response, "remove_orcid")
        self.assertNotContains(response, "ORCID iD could not be validated.")

    @patch.object(models.Account, "has_orcid_token")
    @override_settings(
        ENABLE_ORCID=True,
        URL_CONFIG="domain",
        ORCID_URL="https://sandbox.orcid.org/oauth/authorize",
    )
    def test_profile_orcid_not_admin(self, mock_method):
        mock_method.return_value = True

        journal_kwargs = {
            "code": "fetests",
            "domain": "fetests.janeway.systems",
        }
        journal = make_test_journal(**journal_kwargs)

        journal_manager = helpers.create_user(
            "jmanager@mailinator.com", ["journal-manager"], journal=journal
        )
        journal_manager.is_active = True
        journal_manager.save()

        self.regular_user.orcid = "0000-0000-0000-0000"
        self.regular_user.orcid_token = "0a0aaaaa-0aa0-0000-aa00-a00aa0a00000"
        self.regular_user.save()
        # Managers can only edit accounts with a role in their journal
        self.regular_user.add_account_role("author", journal)

        self.client.force_login(journal_manager)

        url = reverse("core_user_edit", kwargs={"user_id": self.regular_user.pk})
        response = self.client.get(url, SERVER_NAME=journal.domain)
        self.assertContains(response, "https://sandbox.orcid.org/0000-0000-0000-0000")
        self.assertNotContains(response, "ORCID iD could not be validated.")
        self.assertNotContains(response, "remove_orcid")

    @patch.object(models.Account, "has_orcid_token")
    @override_settings(
        ENABLE_ORCID=True,
        URL_CONFIG="domain",
        ORCID_URL="https://sandbox.orcid.org/oauth/authorize",
    )
    def test_edit_profile_with_orcid(self, mock_method):
        mock_method.return_value = True

        orcid = "0000-0000-0000-0000"
        token = "0a0aaaaa-0aa0-0000-aa00-a00aa0a00000"
        token_expiration = timezone.now()
        biography = "<p>this is my biography</p>"

        self.regular_user.first_name = "Regular"
        self.regular_user.last_name = "User"
        self.regular_user.orcid = orcid
        self.regular_user.orcid_token = token
        self.regular_user.orcid_token_expiration = token_expiration
        self.regular_user.save()

        self.client.force_login(self.regular_user)

        data = {
            "first_name": self.regular_user.first_name,
            "last_name": self.regular_user.last_name,
            "biography": biography,
            "edit_profile": "",
        }

        url = reverse("core_edit_profile")
        _r = self.client.post(url, data)

        user = models.Account.objects.get(pk=self.regular_user.pk)

        self.assertEqual(user.orcid, orcid)
        self.assertEqual(user.orcid_token, token)
        self.assertEqual(user.orcid_token_expiration, token_expiration)
        self.assertEqual(user.biography, biography)

    @patch("core.logic.send_orcid_request")
    @override_settings(
        ENABLE_ORCID=True,
        URL_CONFIG="domain",
        ORCID_URL="https://sandbox.orcid.org/oauth/authorize",
    )
    def test_orcid_request(self, mock_method):
        self.client.force_login(self.admin_user)
        url = reverse_with_next(
            "request_orcid",
            reverse("core_edit_profile"),
            kwargs={"account_id": self.regular_user.pk},
        )
        _r = self.client.post(url, {})

        mock_method.assert_called()

    @patch("core.logic.send_orcid_request")
    @override_settings(
        ENABLE_ORCID=True,
        URL_CONFIG="domain",
        ORCID_URL="https://sandbox.orcid.org/oauth/authorize",
    )
    def test_orcid_requests_already_requested(self, mock_method):
        self.regular_user.date_orcid_requested = timezone.now()
        self.regular_user.save()

        self.client.force_login(self.admin_user)
        url = reverse_with_next(
            "request_orcid",
            reverse("core_edit_profile"),
            kwargs={"account_id": self.regular_user.pk},
        )
        _r = self.client.post(url, {})
        mock_method.assert_not_called()

    def give_regular_user_orcid(self):
        self.regular_user.orcid = "0000-0000-0000-0000"
        self.regular_user.orcid_token = "0a0aaaaa-0aa0-0000-aa00-a00aa0a00000"
        self.regular_user.orcid_token_expiration = timezone.now() + timedelta(days=1)
        self.regular_user.save()

    @patch("core.models.revoke_token", return_value=False)
    @override_settings(ENABLE_ORCID=True)
    def test_remove_orcid_when_revoke_fails(self, revoke_mock):
        self.give_regular_user_orcid()
        self.client.force_login(self.regular_user)
        self.client.post(reverse("core_edit_profile"), {"remove_orcid": ""})

        self.regular_user.refresh_from_db()
        revoke_mock.assert_called()
        self.assertEqual(self.regular_user.orcid, "")
        self.assertEqual(self.regular_user.orcid_token, "")
        self.assertIsNone(self.regular_user.orcid_token_expiration)

    @patch("core.models.revoke_token", return_value=True)
    @override_settings(ENABLE_ORCID=True)
    def test_remove_unvalidated_orcid(self, revoke_mock):
        self.regular_user.orcid = "0000-0000-0000-0000"
        self.regular_user.save()
        self.client.force_login(self.regular_user)

        response = self.client.get(reverse("core_edit_profile"))
        self.assertContains(response, 'name="remove_orcid"')

        self.client.post(reverse("core_edit_profile"), {"remove_orcid": ""})
        self.regular_user.refresh_from_db()
        self.assertEqual(self.regular_user.orcid, "")
        # Nothing to revoke without a token
        revoke_mock.assert_not_called()

    @patch("core.models.revoke_token", return_value=True)
    @override_settings(ENABLE_ORCID=True)
    def test_staff_remove_orcid_from_user_edit(self, revoke_mock):
        self.give_regular_user_orcid()
        self.client.force_login(self.admin_user)
        url = reverse("core_user_edit", kwargs={"user_id": self.regular_user.pk})
        self.client.post(url, {"remove_orcid": ""})

        self.regular_user.refresh_from_db()
        self.assertEqual(self.regular_user.orcid, "")
        self.assertEqual(self.regular_user.orcid_token, "")

    @patch("core.models.revoke_token", return_value=True)
    @override_settings(ENABLE_ORCID=True)
    def test_editor_cannot_remove_orcid_from_user_edit(self, revoke_mock):
        self.give_regular_user_orcid()
        editor = helpers.create_user(
            "orcideditor@example.org", ["editor"], journal=self.journal_one
        )
        editor.is_active = True
        editor.save()
        self.client.force_login(editor)
        url = reverse("core_user_edit", kwargs={"user_id": self.regular_user.pk})
        response = self.client.post(url, {"remove_orcid": ""})

        self.assertEqual(response.status_code, 403)
        self.regular_user.refresh_from_db()
        self.assertEqual(self.regular_user.orcid, "0000-0000-0000-0000")

    @patch("core.logic.send_orcid_request")
    @override_settings(ENABLE_ORCID=True, URL_CONFIG="domain")
    def test_orcid_request_unrelated_user_denied(self, mock_method):
        # second_user is a reviewer on the journal but shares no article
        # with regular_user
        self.client.force_login(self.second_user)
        url = reverse_with_next(
            "request_orcid",
            reverse("core_edit_profile"),
            kwargs={"account_id": self.regular_user.pk},
        )
        response = self.client.post(url, {})

        self.assertEqual(response.status_code, 403)
        mock_method.assert_not_called()

    @patch("core.logic.send_orcid_request")
    @override_settings(ENABLE_ORCID=True, URL_CONFIG="domain")
    def test_orcid_request_co_author_allowed(self, mock_method):
        self.regular_user.snapshot_as_author(self.article_one)
        self.second_user.snapshot_as_author(self.article_one)
        self.client.force_login(self.second_user)
        url = reverse_with_next(
            "request_orcid",
            reverse("core_edit_profile"),
            kwargs={"account_id": self.regular_user.pk},
        )
        self.client.post(url, {})

        mock_method.assert_called()
