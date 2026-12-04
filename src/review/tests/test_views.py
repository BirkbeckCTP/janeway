__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

import datetime
import os

from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.conf import settings

from core import models as core_models, files
from journal import models as journal_models
from production import models as production_models
from review import models as review_models, forms, logic
from submission import models as submission_models
from proofing import models as proofing_models
from press import models as press_models
from utils.install import update_xsl_files, update_settings
from utils import setting_handler
from utils.testing import helpers
from utils.testing.context_managers import janeway_setting_override
from utils.shared import clear_cache
from review.const import EditorialDecisions as ED, ReviewerDecisions as RD


# Create your tests here.
class ReviewTests(TestCase):
    def setUp(self):
        self.files = list()

    @override_settings(URL_CONFIG="domain")
    def test_index_view_with_no_questions(self):
        """
        If no questions exist, an appropriate message should be displayed.
        """
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_review_form_can_save(self):
        review_field_text = "Here is a review of this paper."
        first_form = forms.GeneratedForm(
            review_assignment=self.review_assignment,
            fields_required=False,
            data={
                str(self.review_form_element.pk): review_field_text,
            },
        )
        first_form.is_valid()
        self.review_assignment.save_review_form(first_form, self.review_assignment)
        second_form = forms.GeneratedForm(
            review_assignment=self.review_assignment,
            fields_required=False,
        )
        self.assertEqual(
            second_form.fields[str(self.review_form_element.pk)].initial,
            review_field_text,
        )

    def test_total_review_count(self):
        self.assertEqual(
            self.article_review_completed.reviewassignment_set.all().count(),
            3,
        )

    def test_completed_reviews_with_decision_count(self):
        self.assertEqual(
            self.article_review_completed.completed_reviews_with_decision.count(),
            1,
        )

    def test_review_assignment_form_valid(self):
        data = {
            "visibility": "double-blind",
            "form": self.review_form.pk,
            "date_due": "2900-01-01",
            "reviewer": self.reviewer.pk,
        }
        form = forms.ReviewAssignmentForm(
            journal=self.journal_one,
            article=self.article_under_review,
            editor=self.editor,
            reviewers=logic.get_reviewer_candidates(
                self.article_under_review, self.editor
            ),
            data=data,
        )
        self.assertTrue(form.is_valid())

    def test_review_assignment_form_bad_reviewer(self):
        data = {
            "visibility": "double-blind",
            "form": self.review_form.pk,
            "date_due": "2900-01-01",
            "reviewer": self.regular_user.pk,
        }
        reviewers = logic.get_reviewer_candidates(
            self.article_under_review, self.editor
        )
        form = forms.ReviewAssignmentForm(
            journal=self.journal_one,
            article=self.article_under_review,
            editor=self.editor,
            reviewers=reviewers,
            data=data,
        )
        self.assertFalse(form.is_valid())

    def test_reviewer_decision_form_no_decision(self):
        article = helpers.create_article(
            self.journal_one,
            **{
                "owner": self.regular_user,
                "title": "Test Article",
                "stage": submission_models.STAGE_UNDER_REVIEW,
            },
        )
        round, c = review_models.ReviewRound.objects.get_or_create(
            article=article,
            round_number=1,
        )

        data = {
            "reviewer": str(self.regular_user.id),
            "form": self.review_form.pk,
            "visibility": "double-blind",
            "date_due": "2024-03-13",
        }
        form = forms.ReviewAssignmentForm(
            data,
            journal=self.journal_one,
            article=article,
            editor=self.editor,
            reviewers=[],
        )
        assignment = form.save()
        form = forms.ReviewerDecisionForm(
            instance=assignment,
            decision_required=True,
        )

        self.assertIn('<option value="" selected>-----------</option>', form.as_p())
        self.assertFalse(form.is_valid())

    def test_csv_reviewer_import_good(self):
        # create a fake request object
        request = self.setup_request_object()

        # prep csv
        csv_content = "{}\n{}".format(
            self.reviewer_csv_header_row,
            self.good_reviewer_content_line,
        )
        self.test_csv = SimpleUploadedFile(
            "test_reviewer_file.csv", bytes(csv_content.encode("utf-8"))
        )
        filename, path = files.save_file_to_temp(self.test_csv)

        # prep form with data
        details_form = forms.BulkReviewAssignmentForm(
            {
                "visibility": "double-blind",
                "form": self.review_form,
                "date_due": "2023-01-01",
            }
        )
        details_form.is_valid()

        reviewers, error = logic.process_reviewer_csv(
            path,
            request,
            self.article_under_review,
            details_form,
        )
        self.assertTrue(
            isinstance(
                reviewers[0].get("review_assignment"),
                review_models.ReviewAssignment,
            )
        )
        self.assertFalse(error)
        os.unlink(path)

    def test_csv_reviewer_import_bad(self):
        # create a fake request object
        request = self.setup_request_object()
        self.test_csv = SimpleUploadedFile(
            "test_reviewer_file.csv", bytes(self.empty_reviewer_content_line)
        )
        filename, path = files.save_file_to_temp(self.test_csv)

        # prep form with data
        details_form = forms.BulkReviewAssignmentForm(
            {
                "visibility": "double-blind",
                "form": self.review_form,
                "date_due": "2023-01-01",
            }
        )
        details_form.is_valid()
        reviewers, error = logic.process_reviewer_csv(
            path,
            request,
            self.article_under_review,
            details_form,
        )
        self.assertFalse(reviewers)
        os.unlink(path)

    def test_csv_review_import_uses_existing_user_account(self):
        request = self.setup_request_object()

        # prep csv
        csv_content = "{}\n{}".format(
            self.reviewer_csv_header_row,
            self.regular_user_csv_line,
        )
        self.test_csv = SimpleUploadedFile(
            "test_reviewer_file.csv", bytes(csv_content.encode("utf-8"))
        )
        filename, path = files.save_file_to_temp(self.test_csv)

        # prep form with data
        details_form = forms.BulkReviewAssignmentForm(
            {
                "visibility": "double-blind",
                "form": self.review_form,
                "date_due": "2023-01-01",
            }
        )
        details_form.is_valid()
        reviewers, error = logic.process_reviewer_csv(
            path,
            request,
            self.article_under_review,
            details_form,
        )
        self.assertTrue(
            reviewers[0].get("account"),
            self.regular_user,
        )

    def test_csv_doesnt_create_duplicate_assignments(self):
        request = self.setup_request_object()

        # prep csv
        csv_content = "{}\n{}".format(
            self.reviewer_csv_header_row,
            self.regular_user_csv_line,
        )
        self.test_csv = SimpleUploadedFile(
            "test_reviewer_file.csv", bytes(csv_content.encode("utf-8"))
        )
        filename, path = files.save_file_to_temp(self.test_csv)

        # prep form with data
        details_form = forms.BulkReviewAssignmentForm(
            {
                "visibility": "double-blind",
                "form": self.review_form,
                "date_due": "2023-01-01",
            }
        )
        details_form.is_valid()
        reviewers, error = logic.process_reviewer_csv(
            path,
            request,
            self.article_review_completed,
            details_form,
        )
        self.assertTrue(
            reviewers[0].get("review_assignment"),
            self.review_assignment_complete,
        )

    def test_incomplete_reviews(self):
        args = {
            "owner": self.regular_user,
            "title": "Test Article",
            "stage": submission_models.STAGE_UNDER_REVIEW,
        }
        article1 = helpers.create_article(self.journal_one, **args)

        article1.correspondence_author = self.regular_user
        article1.save()

        round = review_models.ReviewRound.objects.create(
            article=article1,
            round_number=1,
        )

        assignment = helpers.create_review_assignment(
            journal=self.journal_one,
            article=article1,
            is_complete=False,
            review_round=round,
            reviewer=self.third_reviewer,
        )
        assignment.decision = None
        assignment.save()

        self.client.force_login(self.editor)
        decline_url = reverse(
            "review_decision", kwargs={"article_id": article1.pk, "decision": "decline"}
        )
        response = self.client.get(
            decline_url,
            SERVER_NAME=self.journal_one.domain,
        )
        msg = "The following incomplete reviews will be marked as withdrawn"
        self.assertContains(response, msg)

        data = {
            "cc": [""],
            "bcc": [""],
            "subject": ["Article Declined"],
            "body": ["Article Declined"],
            "attachments": [""],
            "skip": ["skip"],
        }
        response = self.client.post(
            decline_url,
            data,
            SERVER_NAME=self.journal_one.domain,
        )
        review_set = article1.reviewassignment_set.all()
        self.assertEqual(review_set.filter(is_complete=True).count(), 1)
        self.assertEqual(review_set.filter(is_complete=False).count(), 0)

    def test_completed_reviews_shared_setting(self):
        # setup data
        article_with_completed_reviews = helpers.create_article(
            self.journal_one,
            **{
                "owner": self.regular_user,
                "title": "Test Article",
                "stage": submission_models.STAGE_UNDER_REVIEW,
            },
        )
        round_one, c = review_models.ReviewRound.objects.get_or_create(
            article=article_with_completed_reviews,
            round_number=1,
        )
        round_two, c = review_models.ReviewRound.objects.get_or_create(
            article=article_with_completed_reviews,
            round_number=2,
        )
        round_one_completed_review = helpers.create_review_assignment(
            journal=self.journal_one,
            article=article_with_completed_reviews,
            is_complete=True,
            review_round=round_one,
        )
        round_two_active_review = helpers.create_review_assignment(
            journal=self.journal_one,
            article=article_with_completed_reviews,
            is_complete=False,
            review_round=round_two,
            reviewer=self.third_reviewer,
        )

        # turn setting on
        setting_handler.save_setting(
            setting_group_name="general",
            setting_name="display_completed_reviews_in_additional_rounds",
            journal=self.journal_one,
            value="On",
        )
        clear_cache()

        # test on
        self.client.force_login(self.second_user)
        reversed_url = reverse(
            "do_review",
            kwargs={
                "assignment_id": round_two_active_review.pk,
            },
        )
        url_with_access_code = (
            f"{reversed_url}?access_code={round_two_active_review.access_code}"
        )
        response = self.client.get(
            url_with_access_code,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(response, f"View Review #{round_one_completed_review.pk}")

        # turn setting off
        setting_handler.save_setting(
            setting_group_name="general",
            setting_name="display_completed_reviews_in_additional_rounds",
            journal=self.journal_one,
            value="",
        )
        clear_cache()

        # test off
        self.client.force_login(self.regular_user)
        response = self.client.get(
            url_with_access_code,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertNotContains(
            response, "Please click 'View Review' below to view the peer review report"
        )

    def test_shared_review_download_view(self):
        """
        Tests route 1 of the reviewer_shared_review_download view allows and
        denies access as required.
        """
        article_with_completed_reviews = helpers.create_article(
            self.journal_one,
            **{
                "owner": self.regular_user,
                "title": "Test Article",
                "stage": submission_models.STAGE_UNDER_REVIEW,
            },
        )
        round_one, c = review_models.ReviewRound.objects.get_or_create(
            article=article_with_completed_reviews,
            round_number=1,
        )
        round_two, c = review_models.ReviewRound.objects.get_or_create(
            article=article_with_completed_reviews,
            round_number=2,
        )
        request = self.setup_request_object()
        test_file = SimpleUploadedFile(
            "file.txt",
            b"content",
        )
        file = files.save_file(
            request,
            test_file,
            label="Test",
            public=True,
            path_parts=("articles", article_with_completed_reviews.pk),
        )
        round_one_completed_review = helpers.create_review_assignment(
            journal=self.journal_one,
            article=article_with_completed_reviews,
            is_complete=True,
            review_round=round_one,
            reviewer=self.second_reviewer,
            review_file=file,
        )
        round_two_active_review = helpers.create_review_assignment(
            journal=self.journal_one,
            article=article_with_completed_reviews,
            is_complete=False,
            review_round=round_two,
            reviewer=self.second_user,
        )

        # turn setting on
        setting_handler.save_setting(
            setting_group_name="general",
            setting_name="display_completed_reviews_in_additional_rounds",
            journal=self.journal_one,
            value="On",
        )
        clear_cache()
        download_url = reverse(
            "reviewer_shared_review_download",
            kwargs={
                "article_id": article_with_completed_reviews.pk,
                "review_id": round_one_completed_review.pk,
            },
        )

        # in this instance, second_user should have access to download the
        self.client.force_login(
            self.second_user,
        )
        response = self.client.get(
            download_url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(
            response.status_code,
            200,
        )

        # in this instance second_reviewer should not have any access.
        self.client.force_login(
            self.second_reviewer,
        )
        response = self.client.get(
            download_url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(
            response.status_code,
            404,
        )

        # if we now mark this article as shared second_reviewer should
        # be able to access the download
        article_with_completed_reviews.reviews_shared = True
        article_with_completed_reviews.save()

        self.client.force_login(
            self.second_reviewer,
        )
        response = self.client.get(
            download_url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(
            response.status_code,
            200,
        )

        # test that a regular user cant access the download link
        self.client.force_login(
            self.regular_user,
        )
        response = self.client.get(
            download_url,
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(
            response.status_code,
            403,
        )

        # finally, delete the file from disk
        files.delete_file(article_with_completed_reviews, file)

    def test_withdrawing_review_assignment(self):
        review_to_withdraw, created = (
            review_models.ReviewAssignment.objects.get_or_create(
                article=self.article_under_review,
                reviewer=self.second_reviewer,
                editor=self.editor,
                date_due=timezone.now(),
                form=self.review_form,
            )
        )
        review_to_withdraw.withdraw()
        self.assertTrue(
            review_to_withdraw.decision,
            RD.DECISION_WITHDRAWN.value,
        )

    def setup_request_object(self):
        request = helpers.Request()
        request.user = self.editor
        request.journal = self.journal_one
        request.press = self.journal_one.press
        request.site_type = self.journal_one
        return request

    @staticmethod
    def create_user(username, roles=None, journal=None):
        """
        Creates a user with the specified permissions.
        :return: a user with the specified permissions
        """
        # For consistency, outsourced to newer testing helpers
        return helpers.create_user(
            username,
            roles=roles,
            journal=journal,
        )

    @staticmethod
    def create_roles(roles=None):
        """
        Creates the necessary roles for testing.
        :return: None
        """
        # For consistency, outsourced to newer testing helpers
        helpers.create_roles(roles=roles)

    @staticmethod
    def create_journals():
        """
        Creates a set of dummy journals for testing
        :return: a 2-tuple of two journals
        """
        update_settings()
        update_xsl_files()
        journal_one = journal_models.Journal(code="TST", domain="testserver")
        journal_one.save()

        journal_two = journal_models.Journal(code="TSA", domain="journal2.localhost")
        journal_two.save()

        return journal_one, journal_two

    def setUp(self):
        """
        Setup the test environment.
        :return: None
        """
        self.journal_one, self.journal_two = self.create_journals()
        self.create_roles(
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
            ]
        )

        self.regular_user = self.create_user("regularuser@martineve.com")
        self.regular_user.is_active = True
        self.regular_user.save()

        self.second_user = self.create_user(
            "seconduser@martineve.com", ["reviewer"], journal=self.journal_one
        )
        self.second_user.is_active = True
        self.second_user.save()

        self.admin_user = self.create_user("adminuser@martineve.com")
        self.admin_user.is_staff = True
        self.admin_user.is_active = True
        self.admin_user.save()

        self.inactive_user = self.create_user(
            "disableduser@martineve.com",
            ["editor", "author", "proofreader", "production"],
            journal=self.journal_one,
        )
        self.inactive_user.is_active = False
        self.inactive_user.save()

        self.editor = self.create_user(
            "editoruser@martineve.com", ["editor"], journal=self.journal_one
        )
        self.editor.is_active = True
        self.editor.save()
        self.reviewer = self.create_user(
            "revieweruser@email.com", ["reviewer"], journal=self.journal_one
        )
        self.reviewer.is_active = True
        self.reviewer.save()

        self.author = self.create_user(
            "authoruser@martineve.com", ["author"], journal=self.journal_one
        )
        self.author.is_active = True
        self.author.save()

        self.proofreader = self.create_user(
            "proofreader@martineve.com", ["proofreader"], journal=self.journal_one
        )
        self.proofreader.is_active = True
        self.proofreader.save()

        self.proofreader_two = self.create_user(
            "proofreader2@martineve.com", ["proofreader"], journal=self.journal_one
        )
        self.proofreader_two.is_active = True
        self.proofreader_two.save()

        self.production = self.create_user(
            "production@martineve.com", ["production"], journal=self.journal_one
        )
        self.production.is_active = True
        self.production.save()

        self.copyeditor = self.create_user(
            "copyeditor@martineve.com", ["copyeditor"], journal=self.journal_one
        )
        self.copyeditor.is_active = True
        self.copyeditor.save()

        self.typesetter = self.create_user(
            "typesetter@martineve.com", ["typesetter"], journal=self.journal_one
        )
        self.typesetter.is_active = True
        self.typesetter.save()

        self.other_typesetter = self.create_user(
            "other_typesetter@martineve.com", ["typesetter"], journal=self.journal_one
        )
        self.other_typesetter.is_active = True
        self.other_typesetter.save()

        self.proofing_manager = self.create_user(
            "proofing_manager@martineve.com",
            ["proofing-manager"],
            journal=self.journal_one,
        )
        self.proofing_manager.is_active = True
        self.proofing_manager.save()

        self.other_typesetter.is_active = True
        self.other_typesetter.save()

        self.section_editor = self.create_user(
            "section_editor@martineve.com", ["section-editor"], journal=self.journal_one
        )
        self.section_editor.is_active = True
        self.section_editor.save()

        self.second_reviewer = self.create_user(
            "second_reviewer@martineve.com", ["reviewer"], journal=self.journal_one
        )
        self.second_reviewer.is_active = True
        self.second_reviewer.save()

        self.third_reviewer = self.create_user(
            "third_reviewer@invalid.com", ["reviewer"], journal=self.journal_one
        )
        self.third_reviewer.is_active = True
        self.third_reviewer.save()

        self.public_file = core_models.File(
            mime_type="A/FILE",
            original_filename="blah.txt",
            uuid_filename="UUID.txt",
            label="A file that is public",
            description="Oh yes, it's a file",
            owner=self.regular_user,
            is_galley=False,
            privacy="public",
        )

        self.public_file.save()

        self.private_file = core_models.File(
            mime_type="A/FILE",
            original_filename="blah.txt",
            uuid_filename="UUID.txt",
            label="A file that is private",
            description="Oh yes, it's a file",
            owner=self.regular_user,
            is_galley=False,
            privacy="owner",
        )

        self.private_file.save()

        self.article_in_production = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_TYPESETTING,
            journal_id=self.journal_one.id,
        )
        self.article_in_production.save()
        self.article_in_production.data_figure_files.add(self.public_file)

        self.article_unsubmitted = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_UNSUBMITTED,
            journal_id=self.journal_one.id,
        )
        self.article_unsubmitted.save()

        self.article_unassigned = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_UNASSIGNED,
            journal_id=self.journal_one.id,
        )
        self.article_unassigned.save()

        self.article_assigned = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_ASSIGNED,
            journal_id=self.journal_one.id,
        )
        self.article_assigned.save()

        self.article_under_review = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_UNDER_REVIEW,
            journal_id=self.journal_one.id,
        )
        self.article_under_review.save()

        self.article_review_completed = submission_models.Article.objects.create(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_ACCEPTED,
            journal_id=self.journal_one.id,
            date_accepted=timezone.now(),
        )

        self.article_author_is_owner = submission_models.Article.objects.create(
            owner=self.author,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_ACCEPTED,
            journal_id=self.journal_one.id,
            date_accepted=timezone.now(),
        )

        self.editor.snapshot_as_author(self.article_author_is_owner)
        self.author.snapshot_as_author(self.article_author_is_owner)

        self.review_form = review_models.ReviewForm(
            name="A Form", intro="i", thanks="t", journal=self.journal_one
        )
        self.review_form.save()

        self.review_form_element, c = (
            review_models.ReviewFormElement.objects.get_or_create(
                name="Review",
                kind="text",
                order=1,
                required=True,
            )
        )
        self.review_form.elements.add(self.review_form_element)
        self.second_review_form_element, c = (
            review_models.ReviewFormElement.objects.get_or_create(
                name="Second Review Form Element",
                kind="text",
                order=2,
                required=True,
            )
        )
        self.review_form.elements.add(self.second_review_form_element)
        setting_handler.save_setting(
            "general",
            "enable_save_review_progress",
            self.journal_one,
            "On",
        )

        self.round_one = review_models.ReviewRound.objects.create(
            article=self.article_review_completed,
            round_number=1,
        )
        self.round_two = review_models.ReviewRound.objects.create(
            article=self.article_review_completed,
            round_number=2,
        )

        self.review_assignment_complete = review_models.ReviewAssignment(
            article=self.article_review_completed,
            review_round=self.round_one,
            reviewer=self.third_reviewer,
            editor=self.editor,
            date_due=timezone.now(),
            form=self.review_form,
            is_complete=True,
            date_complete=timezone.now(),
            decision="accept",
        )

        self.review_assignment_complete.save()

        self.review_assignment_withdrawn = (
            review_models.ReviewAssignment.objects.create(
                article=self.article_review_completed,
                review_round=self.round_two,
                reviewer=self.second_reviewer,
                editor=self.editor,
                date_due=datetime.datetime.now(),
                form=self.review_form,
                is_complete=True,
                decision="withdrawn",
                date_complete=timezone.now(),
            )
        )

        self.review_assignment_declined, created = (
            review_models.ReviewAssignment.objects.get_or_create(
                article=self.article_review_completed,
                review_round=self.round_two,
                reviewer=self.second_reviewer,
                editor=self.editor,
                date_due=timezone.now(),
                date_declined=timezone.now(),
                form=self.review_form,
                is_complete=False,
            )
        )

        self.review_to_withdraw, created = (
            review_models.ReviewAssignment.objects.get_or_create(
                article=self.article_under_review,
                reviewer=self.second_reviewer,
                editor=self.editor,
                date_due=timezone.now(),
                form=self.review_form,
            )
        )

        self.review_assignment = review_models.ReviewAssignment(
            article=self.article_under_review,
            reviewer=self.second_user,
            editor=self.editor,
            date_due=timezone.now(),
            form=self.review_form,
        )

        self.review_assignment.save()

        self.review_assignment_not_in_scope = review_models.ReviewAssignment(
            article=self.article_in_production,
            reviewer=self.third_reviewer,
            editor=self.editor,
            date_due=timezone.now(),
            form=self.review_form,
        )
        self.review_assignment_not_in_scope.save()

        self.article_under_revision = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_UNDER_REVISION,
            journal_id=self.journal_one.id,
        )
        self.article_under_revision.save()

        self.article_rejected = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_REJECTED,
            journal_id=self.journal_one.id,
        )
        self.article_rejected.save()

        self.article_accepted = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_ACCEPTED,
            journal_id=self.journal_one.id,
        )
        self.article_accepted.save()

        self.section_editor_assignment = review_models.EditorAssignment(
            article=self.article_assigned,
            editor=self.section_editor,
            editor_type="section-editor",
            notified=True,
        )
        self.section_editor_assignment.save()

        self.article_editor_copyediting = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_EDITOR_COPYEDITING,
            journal_id=self.journal_one.id,
        )
        self.article_editor_copyediting.save()

        self.article_author_copyediting = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_AUTHOR_COPYEDITING,
            journal_id=self.journal_one.id,
        )
        self.article_author_copyediting.save()

        self.article_final_copyediting = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_FINAL_COPYEDITING,
            journal_id=self.journal_one.id,
        )
        self.article_final_copyediting.save()

        self.article_proofing = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_PROOFING,
            journal_id=self.journal_one.id,
        )
        self.article_proofing.save()

        assigned = production_models.ProductionAssignment(
            article=self.article_in_production, production_manager=self.production
        )
        assigned.save()

        self.article_published = submission_models.Article(
            owner=self.regular_user,
            title="A Second Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_PUBLISHED,
            journal_id=self.journal_one.id,
        )
        self.article_published.save()

        assigned = production_models.ProductionAssignment(
            article=self.article_published, production_manager=self.production
        )
        assigned.save()

        self.article_in_production_inactive = submission_models.Article(
            owner=self.regular_user,
            title="A Test Article",
            abstract="An abstract",
            stage=submission_models.STAGE_TYPESETTING,
            journal_id=self.journal_one.id,
        )
        self.article_in_production_inactive.save()

        self.assigned = production_models.ProductionAssignment(
            article=self.article_in_production_inactive,
            production_manager=self.inactive_user,
        )
        self.assigned.save()

        self.typeset_task = production_models.TypesetTask(
            assignment=self.assigned,
            typesetter=self.typesetter,
            notified=True,
            accepted=timezone.now(),
        )
        self.typeset_task.save()

        self.other_typeset_task = production_models.TypesetTask(
            assignment=self.assigned,
            typesetter=self.other_typesetter,
            notified=True,
            accepted=timezone.now(),
        )
        self.other_typeset_task.save()

        self.proofing_assignment = proofing_models.ProofingAssignment(
            article=self.article_proofing,
            proofing_manager=self.proofing_manager,
            notified=True,
        )
        self.proofing_assignment.save()
        self.proofing_assignment.add_new_proofing_round()

        self.proofing_task = proofing_models.ProofingTask(
            round=self.proofing_assignment.current_proofing_round(),
            proofreader=self.proofreader,
            notified=True,
            due=timezone.now(),
            accepted=timezone.now(),
            task="sdfsdffs",
        )
        self.proofing_task.save()

        self.correction_task = proofing_models.TypesetterProofingTask(
            proofing_task=self.proofing_task,
            typesetter=self.typesetter,
            notified=True,
            due=timezone.now(),
            accepted=timezone.now(),
            task="fsddsff",
        )
        self.correction_task.save()

        self.journal_one.name = "Journal One"
        self.journal_two.name = "Journal Two"
        self.press = helpers.create_press()
        self.press.save()
        update_settings(
            self.journal_one,
            management_command=False,
        )
        self.reviewer_csv_header_row = b"salutation,firstname,middlename,lastname,email_address,department,institution,country,interests,reason"
        self.good_reviewer_content_line = b"Mr,Andy,James,Byers,andy@janeway.systems,Open Library of Humanities,Birkbeck,GB,,Test Reason"
        self.empty_reviewer_content_line = b" "
        self.regular_user_csv_line = b"Mr,Regular,,User,regularuser@martineve.com,Somewhere Dept,Some Inst,GB,,A Reason"

    def test_open_review_name_and_review_id_visibility(self):
        """
        Open reviews show the reviewer's name to the author (keyed off
        review.visibility == 'open' in the template) while double-blind
        reviews keep it hidden, and reviewers can see the ID of their own
        review, the same ID that is visible to authors.
        """
        self.second_user.first_name = "Jane"
        self.second_user.last_name = "Reviewer"
        self.second_user.save()

        self.client.force_login(self.author)
        for visibility, name_visible in (("open", True), ("double-blind", False)):
            article = helpers.create_article(
                self.journal_one,
                **{
                    "owner": self.author,
                    "title": "{} Review Article".format(visibility),
                    "stage": submission_models.STAGE_UNDER_REVIEW,
                },
            )
            self.author.snapshot_as_author(article)
            review_round, _ = review_models.ReviewRound.objects.get_or_create(
                article=article, round_number=1
            )
            review_models.ReviewAssignment.objects.create(
                article=article,
                review_round=review_round,
                reviewer=self.second_user,
                editor=self.editor,
                date_due=timezone.now(),
                form=self.review_form,
                is_complete=True,
                date_complete=timezone.now(),
                decision="accept",
                for_author_consumption=True,
                visibility=visibility,
            )
            response = self.client.get(
                reverse("review_author_view", kwargs={"article_id": article.pk}),
                SERVER_NAME=self.journal_one.domain,
            )
            if name_visible:
                self.assertContains(
                    response,
                    self.second_user.full_name(),
                    msg_prefix="Open review should display reviewer name to author",
                )
            else:
                self.assertNotContains(
                    response,
                    self.second_user.full_name(),
                    msg_prefix="Double-blind review must not display reviewer name to author",
                )

        self.client.force_login(self.second_user)
        response = self.client.get(
            reverse("do_review", kwargs={"assignment_id": self.review_assignment.pk}),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertContains(
            response,
            "Review ID",
            msg_prefix="Reviewer should see their review ID on the review form",
        )
        self.assertContains(
            response,
            str(self.review_assignment.pk),
            msg_prefix="Reviewer should see the correct review ID on the review form",
        )

    # assignment_notification tests

    def _make_editor_assignment(self, notified=False):
        return review_models.EditorAssignment.objects.create(
            article=self.article_unassigned,
            editor=self.editor,
            editor_type="editor",
            notified=notified,
        )

    def _assignment_notification_url(self):
        return reverse(
            "review_assignment_notification",
            kwargs={
                "article_id": self.article_unassigned.pk,
                "editor_id": self.editor.pk,
            },
        )

    def test_assignment_notification_get(self):
        self._make_editor_assignment()
        self.client.force_login(self.editor)
        response = self.client.get(
            self._assignment_notification_url(),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)

    def test_assignment_notification_post_sends(self):
        """A valid POST redirects and marks the assignment as notified."""
        assignment = self._make_editor_assignment()
        self.client.force_login(self.editor)
        response = self.client.post(
            self._assignment_notification_url(),
            {
                "cc": "",
                "bcc": "",
                "subject": "You have been assigned",
                "body": "You have been assigned as an editor.",
                "send": "send",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        assignment.refresh_from_db()
        self.assertTrue(assignment.notified)

    def test_assignment_notification_skip_redirects_and_notifies(self):
        """Clicking Skip redirects and marks the assignment as notified without sending email."""
        assignment = self._make_editor_assignment()
        self.client.force_login(self.editor)
        response = self.client.post(
            self._assignment_notification_url(),
            {
                "cc": "",
                "bcc": "",
                "subject": "You have been assigned",
                "body": "You have been assigned as an editor.",
                "skip": "skip",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        assignment.refresh_from_db()
        self.assertTrue(assignment.notified)
        self.assertEqual(len(mail.outbox), 0)

    def test_assignment_notification_send_delivers_email(self):
        """Submitting the form sends an email to the assigned editor."""
        self._make_editor_assignment()
        self.client.force_login(self.editor)
        self.client.post(
            self._assignment_notification_url(),
            {
                "cc": "",
                "bcc": "",
                "subject": "You have been assigned",
                "body": "You have been assigned as an editor.",
                "send": "send",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(self.editor.email, mail.outbox[0].to)

    def test_notify_reviewer_post_redirects(self):
        """A valid POST redirects when one-click access is off (no URL check)."""
        self.client.force_login(self.editor)
        with janeway_setting_override(
            "general", "enable_one_click_access", self.journal_one, ""
        ):
            response = self.client.post(
                reverse(
                    "review_notify_reviewer",
                    kwargs={
                        "article_id": self.article_under_review.pk,
                        "review_id": self.review_assignment.pk,
                    },
                ),
                {
                    "cc": "",
                    "bcc": "",
                    "subject": "Review request",
                    "body": "Please review this article.",
                    "send": "send",
                },
                SERVER_NAME=self.journal_one.domain,
            )
        self.assertEqual(response.status_code, 302)

    def test_notify_reviewer_skip_redirects_without_email(self):
        """Skip bypasses URL validation and redirects without sending an email."""
        self.client.force_login(self.editor)
        response = self.client.post(
            reverse(
                "review_notify_reviewer",
                kwargs={
                    "article_id": self.article_under_review.pk,
                    "review_id": self.review_assignment.pk,
                },
            ),
            {
                "cc": "",
                "bcc": "",
                "subject": "Review request",
                "body": "No link here.",
                "skip": "skip",
            },
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

    def test_notify_reviewer_with_correct_url_redirects(self):
        """A POST containing the correct reviewer URL redirects when one-click access is on."""
        self.client.force_login(self.editor)
        review_url = self.journal_one.site_url(
            path=reverse(
                "do_review", kwargs={"assignment_id": self.review_assignment.pk}
            )
        )
        review_url = "{}?access_code={}".format(
            review_url, self.review_assignment.access_code
        )
        with janeway_setting_override(
            "general", "enable_one_click_access", self.journal_one, "on"
        ):
            response = self.client.post(
                reverse(
                    "review_notify_reviewer",
                    kwargs={
                        "article_id": self.article_under_review.pk,
                        "review_id": self.review_assignment.pk,
                    },
                ),
                {
                    "cc": "",
                    "bcc": "",
                    "subject": "Review request",
                    "body": "Please review at {}".format(review_url),
                    "send": "send",
                },
                SERVER_NAME=self.journal_one.domain,
            )
        self.assertEqual(response.status_code, 302)

    def test_notify_reviewer_missing_url_does_not_redirect(self):
        """A POST without the reviewer URL and without skip stays on the page."""
        self.client.force_login(self.editor)
        with janeway_setting_override(
            "general", "enable_one_click_access", self.journal_one, "on"
        ):
            response = self.client.post(
                reverse(
                    "review_notify_reviewer",
                    kwargs={
                        "article_id": self.article_under_review.pk,
                        "review_id": self.review_assignment.pk,
                    },
                ),
                {
                    "cc": "",
                    "bcc": "",
                    "subject": "Review request",
                    "body": "No link here.",
                    "send": "send",
                },
                SERVER_NAME=self.journal_one.domain,
            )
        self.assertEqual(response.status_code, 200)


class DefaultReviewVisibleToAuthorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.reviewer = helpers.create_second_user(cls.journal_one)
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.review_form = helpers.create_review_form(cls.journal_one)
        cls.form_element = review_models.ReviewFormElement.objects.create(
            name="Review",
            kind="textarea",
            required=True,
            order=1,
        )
        cls.review_form.elements.add(cls.form_element)

    def make_assignment(self):
        article = helpers.create_article(self.journal_one)
        article.stage = submission_models.STAGE_UNDER_REVIEW
        article.save()
        review_round = helpers.create_round(article)
        return helpers.create_review_assignment(
            journal=self.journal_one,
            article=article,
            reviewer=self.reviewer,
            editor=self.editor,
            review_form=self.review_form,
            review_round=review_round,
            is_complete=False,
            decision=None,
        )

    @override_settings(URL_CONFIG="domain")
    def test_setting_enabled_marks_review_visible(self):
        assignment = self.make_assignment()
        self.client.force_login(self.reviewer)
        with janeway_setting_override(
            "general",
            "default_review_visible_to_author",
            journal=self.journal_one,
            value="on",
        ):
            helpers.submit_review(
                self.client,
                assignment,
                self.form_element,
                self.journal_one,
            )
        assignment.refresh_from_db()
        self.assertTrue(assignment.is_complete)
        self.assertTrue(assignment.for_author_consumption)

    @override_settings(URL_CONFIG="domain")
    def test_setting_disabled_leaves_review_hidden(self):
        assignment = self.make_assignment()
        self.client.force_login(self.reviewer)
        with janeway_setting_override(
            "general",
            "default_review_visible_to_author",
            journal=self.journal_one,
            value="",
        ):
            helpers.submit_review(
                self.client,
                assignment,
                self.form_element,
                self.journal_one,
            )
        assignment.refresh_from_db()
        self.assertTrue(assignment.is_complete)
        self.assertFalse(assignment.for_author_consumption)


class InReviewActionsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.article = helpers.create_article(cls.journal_one)
        review_models.ReviewRound.objects.create(
            article=cls.article,
            round_number=1,
        )

    def test_rolled_back_article_offers_decision_actions(self):
        # Acceptance leaves a historical ArticleStageLog entry that
        # keeps is_accepted() True even after rollback.
        self.article.stage = submission_models.STAGE_ACCEPTED
        self.article.date_accepted = timezone.now()
        self.article.save()
        self.article.stage = submission_models.STAGE_UNDER_REVIEW
        self.article.date_accepted = None
        self.article.date_declined = None
        self.article.save()
        self.assertTrue(self.article.is_accepted())

        self.client.force_login(self.editor)
        response = self.client.get(
            reverse(
                "review_in_review",
                kwargs={"article_id": self.article.pk},
            ),
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "New Review Round")
        self.assertContains(
            response,
            reverse("decision_helper", kwargs={"article_id": self.article.pk}),
        )
        self.assertNotContains(response, "Move to Next Stage")


class UnassignEditorTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.article = helpers.create_article(cls.journal_one)
        cls.assignment = helpers.create_editor_assignment(
            cls.article,
            cls.editor,
        )

    @override_settings(URL_CONFIG="domain")
    def test_skip_with_invalid_form_deletes_assignment(self):
        # Regression for #5373: skipping the notification with an invalid
        # (empty) email form must not raise when building the email data.
        self.client.force_login(self.editor)
        response = self.client.post(
            reverse(
                "review_unassign_editor",
                kwargs={
                    "article_id": self.article.pk,
                    "editor_id": self.editor.pk,
                },
            ),
            data={"skip": "skip"},
            SERVER_NAME=self.journal_one.domain,
        )
        self.assertEqual(response.status_code, 302)
        self.assertFalse(
            review_models.EditorAssignment.objects.filter(
                pk=self.assignment.pk,
            ).exists()
        )
        self.assertEqual(len(mail.outbox), 0)


class ReviewObjectScopingTests(TestCase):
    """
    Review child objects (assignments, rounds, answers and drafts) must
    belong to the article in the URL, or the view returns a 404.
    """

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.article = helpers.create_article(
            cls.journal_one,
            stage=submission_models.STAGE_UNDER_REVIEW,
        )
        cls.round = helpers.create_round(cls.article)
        cls.review = helpers.create_review_assignment(
            journal=cls.journal_one,
            article=cls.article,
            reviewer=helpers.create_peer_reviewer(cls.journal_one),
            editor=cls.editor,
            review_round=cls.round,
        )

        # A review on another journal's article, which the editor of
        # journal one has no role on.
        cls.other_article = helpers.create_article(
            cls.journal_two,
            stage=submission_models.STAGE_UNDER_REVIEW,
        )
        cls.other_round = helpers.create_round(cls.other_article)
        cls.other_review = helpers.create_review_assignment(
            journal=cls.journal_two,
            article=cls.other_article,
            reviewer=helpers.create_peer_reviewer(
                cls.journal_two,
                email="other_reviewer@example.com",
            ),
            editor=helpers.create_editor(
                cls.journal_two,
                email="other_editor@example.com",
            ),
            review_round=cls.other_round,
            is_complete=True,
        )
        cls.other_draft = review_models.DecisionDraft.objects.create(
            article=cls.other_article,
            decision=ED.ACCEPT.value,
        )

    def setUp(self):
        self.client.force_login(self.editor)

    def get(self, url_name, **kwargs):
        return self.client.get(
            reverse(url_name, kwargs=kwargs),
            SERVER_NAME=self.journal_one.domain,
        )

    def post(self, url_name, data=None, **kwargs):
        return self.client.post(
            reverse(url_name, kwargs=kwargs),
            data=data or {},
            SERVER_NAME=self.journal_one.domain,
        )

    @override_settings(URL_CONFIG="domain")
    def test_review_views_reject_other_articles_review(self):
        for url_name in (
            "review_notify_reviewer",
            "review_view_review",
            "review_edit_review",
            "review_delete_review",
            "review_withdraw_review",
            "review_reset_review",
        ):
            with self.subTest(url_name=url_name):
                response = self.get(
                    url_name,
                    article_id=self.article.pk,
                    review_id=self.other_review.pk,
                )
                self.assertEqual(response.status_code, 404)

    @override_settings(URL_CONFIG="domain")
    def test_draft_views_reject_other_articles_draft(self):
        response = self.get(
            "review_edit_draft_decision",
            article_id=self.article.pk,
            draft_id=self.other_draft.pk,
        )
        self.assertEqual(response.status_code, 404)
        response = self.post(
            "review_manage_draft",
            data={"accept_draft": "accept_draft"},
            article_id=self.article.pk,
            draft_id=self.other_draft.pk,
        )
        self.assertEqual(response.status_code, 404)
        self.other_draft.refresh_from_db()
        self.assertIsNone(self.other_draft.editor_decision)

    @override_settings(URL_CONFIG="domain")
    def test_section_editor_cannot_accept_own_draft(self):
        setting_handler.save_setting(
            "general",
            "draft_decisions",
            self.journal_one,
            True,
        )
        section_editor = helpers.create_section_editor(self.journal_one)
        helpers.create_editor_assignment(
            self.article,
            section_editor,
            assignment_type="section-editor",
        )
        draft = review_models.DecisionDraft.objects.create(
            article=self.article,
            section_editor=section_editor,
            editor=self.editor,
            decision=ED.ACCEPT.value,
        )
        self.client.force_login(section_editor)
        response = self.post(
            "review_manage_draft",
            data={"accept_draft": "accept_draft"},
            article_id=self.article.pk,
            draft_id=draft.pk,
        )
        self.assertEqual(response.status_code, 403)
        self.article.refresh_from_db()
        self.assertEqual(self.article.stage, submission_models.STAGE_UNDER_REVIEW)


@override_settings(URL_CONFIG="domain")
class ReviewFormScopeTests(TestCase):
    """Review form management only reaches the current journal's forms."""

    @classmethod
    def setUpTestData(cls):
        cls.press = helpers.create_press()
        cls.journal_one, cls.journal_two = helpers.create_journals()
        cls.editor = helpers.create_editor(cls.journal_one)
        cls.own_form = helpers.create_review_form(cls.journal_one)
        cls.other_form = helpers.create_review_form(cls.journal_two)

    def setUp(self):
        self.own_element = review_models.ReviewFormElement.objects.create(
            name="Own", kind="text", order=1
        )
        self.own_form.elements.add(self.own_element)
        self.other_element = review_models.ReviewFormElement.objects.create(
            name="Other", kind="text", order=1
        )
        self.other_form.elements.add(self.other_element)
        self.client.force_login(self.editor)

    def get(self, url):
        return self.client.get(url, SERVER_NAME=self.journal_one.domain)

    def post(self, url, data):
        return self.client.post(url, data, SERVER_NAME=self.journal_one.domain)

    def test_other_journal_form_cannot_be_opened(self):
        for url_name in ("edit_review_form", "preview_form"):
            with self.subTest(url_name=url_name):
                url = reverse(url_name, kwargs={"form_id": self.other_form.pk})
                self.assertEqual(self.get(url).status_code, 404)

    def test_other_journal_form_cannot_be_renamed(self):
        url = reverse("edit_review_form", kwargs={"form_id": self.other_form.pk})
        self.post(
            url, {"review_form": "", "name": "Changed", "intro": "i", "thanks": "t"}
        )
        self.other_form.refresh_from_db()
        self.assertEqual(self.other_form.name, "A Form")

    def test_other_form_element_cannot_be_opened(self):
        url = reverse(
            "edit_review_form_element",
            kwargs={"form_id": self.own_form.pk, "element_id": self.other_element.pk},
        )
        self.assertEqual(self.get(url).status_code, 404)

    def test_other_form_element_cannot_be_deleted(self):
        url = reverse("edit_review_form", kwargs={"form_id": self.own_form.pk})
        self.post(url, {"delete": self.other_element.pk})
        self.assertTrue(
            review_models.ReviewFormElement.objects.filter(
                pk=self.other_element.pk
            ).exists()
        )

    def test_own_form_element_can_be_opened_and_deleted(self):
        url = reverse(
            "edit_review_form_element",
            kwargs={"form_id": self.own_form.pk, "element_id": self.own_element.pk},
        )
        self.assertEqual(self.get(url).status_code, 200)
        url = reverse("edit_review_form", kwargs={"form_id": self.own_form.pk})
        self.post(url, {"delete": self.own_element.pk})
        self.assertFalse(
            review_models.ReviewFormElement.objects.filter(
                pk=self.own_element.pk
            ).exists()
        )
