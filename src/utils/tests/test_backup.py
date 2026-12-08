__copyright__ = "Copyright 2026 Birkbeck, University of London"
__author__ = "Open Library of Humanities"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

import shutil
import tempfile
from unittest.mock import MagicMock, patch

from django.core import mail
from django.core.management import call_command
from django.test import TestCase, override_settings

from utils.testing import helpers


def _fake_dumpdata(command_name, *args, **kwargs):
    """dumpdata fails on sqlite because PGFileText is postgres-only."""
    assert command_name == "dumpdata"
    stdout = kwargs.get("stdout")
    if stdout is not None:
        stdout.write("[]")


@override_settings(
    BACKUP_TYPE="s3",
    BACKUP_EMAIL=True,
    S3_ACCESS_KEY="test-access-key",
    S3_SECRET_KEY="test-secret-key",
    S3_BUCKET_NAME="test-bucket",
    S3_HOST="s3.eu-west-2.amazonaws.com",
    END_POINT="eu-west-2",
)
class BackupCommandS3Test(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.superuser = helpers.create_user(
            "backup-admin@example.org",
            is_superuser=True,
            is_active=True,
        )

    def setUp(self):
        self.tmp_base_dir = tempfile.mkdtemp(prefix="janeway-backup-test-")
        self.addCleanup(shutil.rmtree, self.tmp_base_dir, ignore_errors=True)
        self.override = override_settings(BASE_DIR=self.tmp_base_dir)
        self.override.enable()
        self.addCleanup(self.override.disable)

    @patch("utils.management.commands.backup.call_command", side_effect=_fake_dumpdata)
    @patch("utils.management.commands.backup.boto3.client")
    def test_backup_uploads_to_s3_and_emails_superusers(
        self, mock_boto3_client, mock_call_command
    ):
        mock_s3_client = MagicMock()
        mock_boto3_client.return_value = mock_s3_client

        call_command("backup")

        mock_boto3_client.assert_called_once_with(
            "s3",
            region_name="eu-west-2",
            endpoint_url="https://s3.eu-west-2.amazonaws.com",
            aws_access_key_id="test-access-key",
            aws_secret_access_key="test-secret-key",
        )

        mock_s3_client.upload_fileobj.assert_called_once()
        args, kwargs = mock_s3_client.upload_fileobj.call_args
        _, bucket_name, uploaded_key = args
        self.assertEqual(bucket_name, "test-bucket")
        self.assertTrue(uploaded_key.endswith(".zip"))
        self.assertTrue(uploaded_key.startswith("backups/"))

        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertIn(self.superuser.email, sent.to)
        self.assertEqual(sent.subject, "Backup")
        self.assertIn("successfully completed", sent.body)

    @patch("utils.management.commands.backup.call_command", side_effect=_fake_dumpdata)
    @patch("utils.management.commands.backup.boto3.client")
    def test_backup_emails_superusers_on_s3_failure(
        self, mock_boto3_client, mock_call_command
    ):
        mock_boto3_client.side_effect = Exception("boom: could not connect")

        call_command("backup")

        mock_boto3_client.assert_called_once()

        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertIn(self.superuser.email, sent.to)
        self.assertEqual(sent.subject, "Backup")
        self.assertIn("There was an error during the backup process", sent.body)
        self.assertIn("boom: could not connect", sent.body)
