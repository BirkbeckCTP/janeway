__copyright__ = "Copyright 2024 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Open Library of Humanities"

import uuid
from unittest.mock import patch

from django.shortcuts import reverse
from django.test import TestCase, override_settings
from django.contrib.sessions.backends.db import SessionStore

from core import logic
from utils import models as utils_models
from utils.testing import helpers


class TestLogic(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.press.save()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.request = helpers.get_request(
            press=cls.press,
            journal=cls.journal_one,
        )
        cls.inactive_user = helpers.create_user("zlwdi6frbtlh4gditdir@example.org")
        cls.inactive_user.is_active = False
        cls.inactive_user.confirmation_code = "8bd3cdc9-1c3c-4ec9-99bc-9ea0b86a3c55"
        cls.inactive_user.clean()
        cls.inactive_user.save()

        # A decoded next URL
        cls.next_url_raw = "/target/page/?q=a"

        # An encoded next URL
        cls.next_url_encoded = "/target/page/%3Fq%3Da"

    def test_render_nested_settings(self):
        expected_rendered_setting = '<p>For help with Janeway, contact <a href="mailto:--No support email set--">--No support email set--</a>.</p>'
        rendered_setting = logic.render_nested_setting(
            "support_contact_message_for_staff",
            "general",
            self.request,
            nested_settings=[("support_email", "general")],
        )
        self.assertEqual(expected_rendered_setting, rendered_setting)

    @patch("core.logic.reverse")
    def test_reverse_with_next_in_kwarg(self, mock_reverse):
        mock_reverse.return_value = "/my/path/?my=params"
        reversed_url = logic.reverse_with_next(
            "/test/",
            next_url=self.next_url_raw,
        )
        self.assertIn(self.next_url_encoded, reversed_url)

    @patch("core.logic.reverse")
    def test_reverse_with_next_no_next(self, mock_reverse):
        mock_reverse.return_value = "/my/url/?my=params"
        reversed_url = logic.reverse_with_next("/test/", "")
        self.assertEqual(mock_reverse.return_value, reversed_url)

    @patch("core.logic.reverse")
    def test_reverse_with_query(self, mock_reverse):
        mock_reverse.return_value = "/my/url/?my=params"
        reversed_url = logic.reverse_with_query(
            "/test/",
            query_params={
                "important": "stuff",
            },
        )
        self.assertIn("important=stuff", reversed_url)

    def test_get_confirm_account_url(self):
        url = logic.get_confirm_account_url(
            self.request,
            self.inactive_user,
            next_url=self.next_url_raw,
        )
        self.assertIn(
            f"/register/step/2/8bd3cdc9-1c3c-4ec9-99bc-9ea0b86a3c55/?next={self.next_url_encoded}",
            url,
        )

    def test_handle_email_change_is_logged(self):
        user = helpers.create_user("emailchange@example.org")
        new_email = "changed@example.org"
        request = helpers.get_request(
            press=self.press,
            journal=self.journal_one,
            user=user,
        )
        request.session = SessionStore()

        logic.handle_email_change(request, new_email)

        self.assertTrue(
            utils_models.LogEntry.objects.filter(
                is_email=True,
                types="Email Change Confirmation",
                addressee__field="to",
                addressee__email=new_email,
            ).exists(),
        )

    def test_handle_email_change_expires_reset_tokens(self):
        from core import models as core_models

        user = helpers.create_user("emailchange-token@example.org", is_active=True)
        reset_token = core_models.PasswordResetToken.objects.create(account=user)
        request = helpers.get_request(
            press=self.press,
            journal=self.journal_one,
            user=user,
        )
        request.session = SessionStore()

        logic.handle_email_change(request, "changed-token@example.org")

        reset_token.refresh_from_db()
        self.assertTrue(reset_token.expired)
