__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

import uuid
import json
import os
import warnings

from django import forms
from django.db.models import Q
from django.utils.datastructures import MultiValueDict
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.contrib.auth.forms import UserCreationForm
from django.core.validators import validate_email, ValidationError
from django.conf import settings as django_settings

from tinymce.widgets import TinyMCE
from dateutil import tz

from core import email, models, validators
from core.forms.fields import MultipleFileField, TagitField
from core.logic import resize_and_crop
from core.model_utils import JanewayBleachFormField, MiniHTMLFormField
from utils.logic import get_current_request
from journal import models as journal_models
from utils import render_template, setting_handler
from utils.forms import (
    KeywordModelForm,
    JanewayTranslationModelForm,
    CaptchaForm,
    HTMLDateInput,
    YesNoRadio,
)
from utils.logger import get_logger
from utils.models import ACTOR_EMAIL_MAX_LENGTH
from submission import models as submission_models

logger = get_logger(__name__)


class EditKey(forms.Form):
    def __init__(self, *args, **kwargs):
        self.key_type = kwargs.pop("key_type", None)
        value = kwargs.pop("value", None)
        super(EditKey, self).__init__(*args, **kwargs)

        if self.key_type == "rich-text":
            self.fields["value"] = JanewayBleachFormField()
        elif self.key_type == "mini-html":
            self.fields["value"] = MiniHTMLFormField()
        elif self.key_type == "text":
            self.fields["value"].widget = forms.Textarea()
        elif self.key_type == "char":
            self.fields["value"].widget = forms.TextInput()
        elif self.key_type in {"number", "integer"}:
            # 'integer' is either a bug or used by a plugin
            self.fields["value"].widget = forms.TextInput(attrs={"type": "number"})
        elif self.key_type == "boolean":
            self.fields["value"] = forms.BooleanField(widget=forms.CheckboxInput)
        elif self.key_type == "file" or self.key_type == "journalthumb":
            self.fields["value"].widget = forms.FileInput()
        elif self.key_type == "json":
            self.fields["value"].widget = forms.Textarea()
        else:
            self.fields["value"].widget.attrs["size"] = "100%"

        self.fields["value"].initial = value
        self.fields["value"].required = False
        self.fields["value"].label = ""

    value = forms.CharField(label="")

    def clean(self):
        cleaned_data = self.cleaned_data

        if self.key_type == "json":
            try:
                json.loads(cleaned_data.get("value"))
            except json.JSONDecodeError as e:
                self.add_error(
                    "value",
                    f"JSON not valid: {e}",
                )

        return cleaned_data


class ContactPersonForm(JanewayTranslationModelForm):
    def __init__(self, *args, **kwargs):
        next_sequence = kwargs.pop("next_sequence", None)
        super().__init__(*args, **kwargs)
        if next_sequence:
            self.fields["sequence"].initial = next_sequence

    class Meta:
        model = models.ContactPerson
        fields = (
            "role",
            "sequence",
        )
        exclude = (
            "content_type",
            "object_id",
        )


class ContactMessageForm(CaptchaForm):
    # Bootstrap and Materialize form renderers put this class on required
    # fields' labels and wrappers; themes mark them with an asterisk
    required_css_class = "required-field"

    contact_person = forms.TypedChoiceField(
        label=_("Who would you like to contact?"),
        error_messages={
            "required": _("Select who you would like to contact from the list."),
            "invalid_choice": _("Select who you would like to contact from the list."),
        },
    )
    sender = forms.EmailField(
        max_length=ACTOR_EMAIL_MAX_LENGTH,
        label=_("Your contact email address"),
        widget=forms.EmailInput(attrs={"autocomplete": "email"}),
        error_messages={
            "required": _(
                "Enter the email address you would like to receive a reply on."
            ),
            "invalid": _(
                "Provide a valid email address in the format name@domain.com."
            ),
        },
    )
    subject = forms.CharField(
        max_length=300,
        label=_("Subject"),
        error_messages={
            "required": _("Enter a short subject line for your message."),
        },
    )
    body = JanewayBleachFormField(
        label=_("Your message"),
        widget=forms.Textarea,
        error_messages={
            "required": _("Enter the message you would like to send."),
        },
    )

    def __init__(self, *args, **kwargs):
        subject = kwargs.pop("subject", "")
        contact_person = kwargs.pop("contact_person", None)
        contact_people = kwargs.pop("contact_people", [])
        super().__init__(*args, **kwargs)
        self.fields["contact_person"].choices = [
            (person.pk, person.account.full_name()) for person in contact_people
        ]
        self.fields["subject"].initial = subject
        # Announce the requirement explicitly in case a theme form
        # renderer drops the native required attribute
        self.fields["body"].widget.attrs["aria-required"] = "true"

        if contact_person:
            self.fields["contact_person"].initial = contact_person.pk


class JournalContactForm(ContactPersonForm):
    def __init__(self, *args, **kwargs):
        warnings.warn("Use ContactPersonForm instead.")
        super().__init__(*args, **kwargs)


class EditorialGroupForm(JanewayTranslationModelForm):
    def __init__(self, *args, **kwargs):
        next_sequence = kwargs.pop("next_sequence", None)
        super(EditorialGroupForm, self).__init__(*args, **kwargs)
        if next_sequence:
            self.fields["sequence"].initial = next_sequence

    class Meta:
        model = models.EditorialGroup
        fields = ("name", "description", "sequence", "display_profile_images")
        exclude = ("journal", "press")


class PasswordResetForm(forms.Form):
    password_1 = forms.CharField(
        label=_("Password"),
        widget=forms.PasswordInput(
            attrs={
                "autofocus": True,
                "autocomplete": "new-password",
            }
        ),
    )
    password_2 = forms.CharField(
        label=_("Repeat Password"),
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
            }
        ),
    )

    def clean_password_2(self):
        password_1 = self.cleaned_data.get("password_1")
        password_2 = self.cleaned_data.get("password_2")
        if password_1 and password_2 and password_1 != password_2:
            raise forms.ValidationError(
                "Your passwords do not match.",
                code="password_mismatch",
            )

        return password_2


class GetResetTokenForm(forms.Form):
    """A form that validates password reset email addresses"""

    email_address = forms.EmailField(
        required=True,
        label=_("Email"),
        widget=forms.EmailInput(
            attrs={
                "autofocus": True,
            }
        ),
    )


class RegistrationForm(forms.ModelForm, CaptchaForm):
    """A form that creates a user, with no privileges,
    from the given username and password."""

    password_1 = forms.CharField(
        label=_("Password"),
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
            }
        ),
    )
    password_2 = forms.CharField(
        label=_("Repeat Password"),
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
            }
        ),
    )
    register_as_reader = forms.BooleanField(
        label="Register for Article Notifications",
        help_text=_(
            "Check this box if you would like to receive notifications of new articles published in this journal"
        ),
        required=False,
    )

    class Meta:
        model = models.Account
        fields = (
            "email",
            "salutation",
            "first_name",
            "middle_name",
            "last_name",
            "suffix",
        )

    def __init__(self, *args, **kwargs):
        self.journal = kwargs.pop("journal", None)
        super(RegistrationForm, self).__init__(*args, **kwargs)

        if not self.journal:
            self.fields.pop("register_as_reader")
        elif self.journal:
            send_reader_notifications = setting_handler.get_setting(
                "notifications", "send_reader_notifications", self.journal
            ).value
            if not send_reader_notifications:
                self.fields.pop("register_as_reader")

    def clean_password_2(self):
        password_1 = self.cleaned_data.get("password_1")
        password_2 = self.cleaned_data.get("password_2")
        if password_1 and password_2 and password_1 != password_2:
            raise forms.ValidationError(
                "Your passwords do not match.",
                code="password_mismatch",
            )

        return password_2

    def save(self, commit=True):
        user = super(RegistrationForm, self).save(commit=False)
        user.set_password(self.cleaned_data["password_1"])
        user.is_active = False
        user.confirmation_code = uuid.uuid4()
        user.email_sent = timezone.now()

        if commit:
            user.save()
            if self.cleaned_data.get("register_as_reader") and self.journal:
                user.add_account_role(
                    role_slug="reader",
                    journal=self.journal,
                )

        return user


class PasswordChangeForm(forms.Form):
    """
    A form for changing the password of an already-authenticated user.

    Validates the current password, confirms the two new-password fields
    match, and runs the press password policy check so that all failures
    are surfaced as inline form errors rather than disappearing toast
    messages.
    """

    old_password = forms.CharField(
        label=_("Current password"),
        widget=forms.PasswordInput,
    )
    new_password_one = forms.CharField(
        label=_("New password"),
        widget=forms.PasswordInput,
    )
    new_password_two = forms.CharField(
        label=_("Confirm new password"),
        widget=forms.PasswordInput,
    )

    def __init__(self, *args, user=None, request=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.request = request

    def clean_old_password(self):
        value = self.cleaned_data.get("old_password")
        if self.user and not self.user.check_password(value):
            raise ValidationError(_("Current password is incorrect."))
        return value

    def clean(self):
        cleaned = super().clean()
        new_one = cleaned.get("new_password_one")
        new_two = cleaned.get("new_password_two")

        if new_one and new_two and new_one != new_two:
            self.add_error("new_password_two", _("Passwords do not match."))

        if new_one and self.user and self.request:
            problems = self.user.password_policy_check(self.request, new_one)
            for problem in problems:
                self.add_error(
                    "new_password_one", _("Password not updated: ") + str(problem)
                )

        return cleaned

    def save(self):
        self.user.set_password(self.cleaned_data["new_password_one"])
        self.user.save()


class EditAccountForm(forms.ModelForm):
    """
    A form for modifying profile details of an account, such as
    name, bio, signature, socials, picture, and interests.
    """

    interests = forms.CharField(required=False)

    class Meta:
        model = models.Account
        exclude = (
            "email",
            "username",
            "activation_code",
            "email_sent",
            "date_confirmed",
            "confirmation_code",
            "is_active",
            "is_staff",
            "is_admin",
            "date_joined",
            "password",
            "is_superuser",
            "enable_digest",
            "orcid",
            "orcid_token",
            "orcid_token_expiration",
            "date_orcid_requested",
        )
        widgets = {
            "biography": TinyMCE,
            "signature": TinyMCE,
            "enable_public_profile": YesNoRadio,
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        if django_settings.ENABLE_ORCID:
            self.fields.pop("orcid", None)

    def save(self, commit=True):
        user = super(EditAccountForm, self).save(commit=False)
        user.clean()

        posted_interests = self.cleaned_data["interests"].split(",")
        user.interest.clear()
        for interest in posted_interests:
            if interest:
                new_interest, _ = models.Interest.objects.get_or_create(
                    name=interest,
                )
                user.interest.add(new_interest)

        user.save()

        if commit:
            user.save()

        return user


class AdminUserForm(forms.ModelForm):
    """
    A form for editors and staff to edit user accounts.
    """

    class Meta:
        model = models.Account
        fields = ("email", "is_active", "is_staff", "is_superuser")
        widgets = {
            "is_active": YesNoRadio,
            "is_staff": YesNoRadio,
            "is_superuser": YesNoRadio,
        }

    def __init__(self, *args, **kwargs):
        active = kwargs.pop("active", None)
        request = kwargs.pop("request", None)
        super(AdminUserForm, self).__init__(*args, **kwargs)

        if not kwargs.get("instance", None):
            self.fields["is_active"].initial = True

        if active == "add":
            self.fields["password_1"] = forms.CharField(
                widget=forms.PasswordInput, label="Password"
            )
            self.fields["password_2"] = forms.CharField(
                widget=forms.PasswordInput, label="Repeat Password"
            )

        if request and not request.user.is_admin:
            self.fields.pop("is_staff", None)
            self.fields.pop("is_admin", None)

        if request and not request.user.is_superuser:
            self.fields.pop("is_superuser")

    def clean_password_2(self):
        password_1 = self.cleaned_data.get("password_1")
        password_2 = self.cleaned_data.get("password_2")

        if password_1 and password_2 and password_1 != password_2:
            raise forms.ValidationError(
                "Your passwords do not match.",
                code="password_mismatch",
            )

        if password_2 and not len(password_2) >= 12:
            raise forms.ValidationError(
                "Your password is too short, it should be 12 characters or greater in length.",
                code="password_to_short",
            )

        return password_2

    def save(self, commit=True):
        user = super(AdminUserForm, self).save(commit=False)

        if self.cleaned_data.get("password_1"):
            user.set_password(self.cleaned_data["password_1"])
        user.save()

        if commit:
            user.save()

        return user


class GeneratedPluginSettingForm(forms.Form):
    def __init__(self, *args, **kwargs):
        settings = kwargs.pop("settings", None)
        super(GeneratedPluginSettingForm, self).__init__(*args, **kwargs)

        for field in settings:
            object = field["object"]
            if field["types"] == "char":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.TextInput(), required=False
                )
            elif field["types"] == "rich-text":
                self.fields[field["name"]] = JanewayBleachFormField(
                    required=False,
                )
            elif field["types"] == "mini-html":
                self.fields[field["name"]] = MiniHTMLFormField(
                    required=False,
                )
            elif field["types"] in {"text", "Text"}:
                # Keeping Text because a plugin may use it
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.Textarea,
                    required=False,
                )
            elif field["types"] == "json":
                self.fields[field["name"]] = forms.MultipleChoiceField(
                    widget=forms.CheckboxSelectMultiple,
                    choices=field["choices"],
                    required=False,
                )
            elif field["types"] == "number":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.TextInput(attrs={"type": "number"})
                )
            elif field["types"] == "select":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.Select(choices=field["choices"])
                )
            elif field["types"] == "date":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.DateInput(attrs={"class": "datepicker"})
                )
            elif field["types"] == "boolean":
                self.fields[field["name"]] = forms.BooleanField(
                    widget=forms.CheckboxInput(attrs={"is_checkbox": True}),
                    required=False,
                )

            self.fields[field["name"]].initial = object.processed_value
            self.fields[field["name"]].help_text = object.setting.description

    def save(self, journal, plugin, commit=True):
        for setting_name, setting_value in self.cleaned_data.items():
            setting_handler.save_plugin_setting(
                plugin, setting_name, setting_value, journal
            )


class GeneratedSettingForm(forms.Form):
    def __init__(self, *args, **kwargs):
        settings = kwargs.pop("settings", None)
        super(GeneratedSettingForm, self).__init__(*args, **kwargs)
        self.translatable_field_names = []
        # Settings on one form can come from different groups, e.g. the
        # theme:<theme_name> groups alongside general, so each field
        # remembers its own group for saving.
        self.setting_group_names = {}
        for field in settings:
            object = field["object"]
            self.setting_group_names[field["name"]] = object.setting.group.name

            if object.setting.types == "char":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.TextInput(), required=False
                )
            elif object.setting.types == "rich-text":
                self.fields[field["name"]] = JanewayBleachFormField(
                    required=False,
                )
            elif object.setting.types == "mini-html":
                self.fields[field["name"]] = MiniHTMLFormField(
                    required=False,
                )
            elif object.setting.types == "text":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.Textarea,
                    required=False,
                )
            elif object.setting.types == "json":
                self.fields[field["name"]] = forms.MultipleChoiceField(
                    widget=forms.CheckboxSelectMultiple,
                    choices=field["choices"],
                    required=False,
                )
            elif object.setting.types == "number":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.TextInput(attrs={"type": "number"})
                )
            elif object.setting.types == "select":
                attrs = {}
                if field.get("themes"):
                    # Lets the settings page show the field only while one
                    # of these themes is selected.
                    attrs["data-themes"] = " ".join(field["themes"])
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.Select(choices=field["choices"], attrs=attrs)
                )
            elif object.setting.types == "date":
                self.fields[field["name"]] = forms.CharField(
                    widget=forms.DateInput(attrs={"class": "datepicker"})
                )
            elif object.setting.types == "boolean":
                self.fields[field["name"]] = forms.BooleanField(
                    widget=forms.CheckboxInput(attrs={"is_checkbox": True}),
                    required=False,
                )

            if object.setting.is_translatable:
                self.translatable_field_names.append(object.setting.name)

            self.fields[field["name"]].label = object.setting.pretty_name
            self.fields[field["name"]].initial = object.processed_value
            self.fields[field["name"]].help_text = object.setting.description

    def save(self, journal, group, commit=True):
        for setting_name, setting_value in self.cleaned_data.items():
            setting_handler.save_setting(
                self.setting_group_names.get(setting_name, group),
                setting_name,
                journal,
                setting_value,
            )

    @property
    def theme_dependent_fields(self):
        return [field for field in self if "data-themes" in field.field.widget.attrs]


class JournalAttributeForm(JanewayTranslationModelForm, KeywordModelForm):
    class Meta:
        model = journal_models.Journal
        fields = (
            "contact_info",
            "is_conference",
            "is_remote",
            "remote_view_url",
            "remote_submit_url",
            "hide_from_press",
            "status",
        )


class JournalImageForm(forms.ModelForm):
    default_thumbnail = forms.FileField(required=False)

    class Meta:
        model = journal_models.Journal
        fields = (
            "header_image",
            "default_cover_image",
            "default_large_image",
            "favicon",
            "press_image_override",
            "default_profile_image",
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if isinstance(field.widget, forms.ClearableFileInput):
                field.widget = forms.FileInput()

    def save(self, commit=True):
        instance = super().save(commit=True)
        try:
            if "default_large_image" in self.cleaned_data:
                resize_and_crop(
                    instance.default_large_image.path,
                    field_name="Default large image",
                )
        except ValueError:
            pass
        return instance


class JournalSingleImageForm(forms.ModelForm):
    """Single-field form for uploading one journal image field at a time."""

    class Meta:
        model = journal_models.Journal
        fields = (
            "header_image",
            "default_cover_image",
            "default_large_image",
            "favicon",
            "press_image_override",
            "default_profile_image",
        )

    def __init__(self, *args, field_name, **kwargs):
        super().__init__(*args, **kwargs)
        for name in list(self.fields):
            if name != field_name:
                del self.fields[name]
        if field_name in self.fields:
            self.fields[field_name].widget = forms.FileInput()

    def save(self, commit=True):
        instance = super().save(commit=True)
        if "default_large_image" in self.fields and instance.default_large_image:
            try:
                resize_and_crop(
                    instance.default_large_image.path,
                    field_name="Default large image",
                )
            except ValueError:
                pass
        return instance


class JournalStylingForm(forms.ModelForm):
    class Meta:
        model = journal_models.Journal
        fields = ("full_width_navbar",)


class JournalSubmissionForm(forms.ModelForm):
    class Meta:
        model = journal_models.Journal
        fields = ("enable_correspondence_authors",)


class JournalArticleForm(forms.ModelForm):
    class Meta:
        model = journal_models.Journal
        fields = (
            "view_pdf_button",
            "disable_metrics_display",
            "disable_html_downloads",
        )


class PressJournalAttrForm(KeywordModelForm, JanewayTranslationModelForm):
    default_thumbnail = forms.FileField(required=False)
    press_image_override = forms.FileField(required=False)

    class Meta:
        model = journal_models.Journal
        fields = (
            "contact_info",
            "header_image",
            "default_cover_image",
            "default_large_image",
            "favicon",
            "is_remote",
            "is_conference",
            "remote_view_url",
            "remote_submit_url",
            "hide_from_press",
            "disable_metrics_display",
        )


class NotificationForm(forms.ModelForm):
    class Meta:
        model = journal_models.Notifications
        exclude = ("journal",)
        widgets = {
            "active": forms.CheckboxInput(
                attrs={
                    "is_checkbox": True,
                }
            ),
        }


class ArticleMetaImageForm(forms.ModelForm):
    class Meta:
        model = submission_models.Article
        fields = ("meta_image",)


class SectionForm(JanewayTranslationModelForm):
    class Meta:
        model = submission_models.Section
        fields = [
            "name",
            "plural",
            "number_of_reviewers",
            "is_filterable",
            "sequence",
            "section_editors",
            "editors",
            "jats_article_type",
            "public_submissions",
            "indexing",
            "auto_assign_editors",
        ]

    def __init__(self, *args, **kwargs):
        request = kwargs.pop("request", None)
        super(SectionForm, self).__init__(*args, **kwargs)
        if request:
            self.fields["section_editors"].queryset = request.journal.users_with_role(
                "section-editor",
            )
            self.fields["section_editors"].required = False
            self.fields["editors"].queryset = request.journal.users_with_role("editor")
            self.fields["editors"].required = False


class QuickUserForm(forms.ModelForm):
    class Meta:
        model = models.Account
        fields = (
            "email",
            "salutation",
            "first_name",
            "last_name",
        )


class LoginForm(CaptchaForm):
    user_name = forms.CharField(max_length=255, label="Email")
    user_pass = forms.CharField(
        max_length=255,
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "current-password",
            }
        ),
    )

    def __init__(self, *args, **kwargs):
        bad_logins = kwargs.pop("bad_logins", 0)
        super(LoginForm, self).__init__(*args, **kwargs)
        if bad_logins:
            logger.warning(
                "[FAILED_LOGIN:%s][FAILURES: %s]"
                "" % (self.fields["user_name"], bad_logins),
            )
        if bad_logins <= 3:
            self.fields["captcha"] = forms.CharField(
                widget=forms.HiddenInput(), required=False
            )


class FileUploadForm(forms.Form):
    file = forms.FileField()

    def __init__(self, *args, extensions=None, mimetypes=None, **kwargs):
        super().__init__(*args, **kwargs)
        validator = validators.FileTypeValidator(
            extensions=extensions,
            mimetypes=mimetypes,
        )
        self.fields["file"].validators.append(validator)


class UserCreationFormExtended(UserCreationForm):
    def __init__(self, *args, **kwargs):
        super(UserCreationFormExtended, self).__init__(*args, **kwargs)
        self.fields["email"] = forms.EmailField(
            label=_("E-mail"),
            max_length=75,
        )


class XSLFileForm(forms.ModelForm):
    class Meta:
        model = models.XSLFile
        exclude = ["date_uploaded", "journal", "original_filename"]

    def save(self, commit=True):
        instance = super().save(commit=False)
        request = get_current_request()

        if request:
            instance.journal = request.journal

        if commit:
            instance.save()

        return instance


class AccessRequestForm(forms.ModelForm):
    class Meta:
        model = models.AccessRequest
        fields = ("text",)
        labels = {
            "text": "Supporting Information",
        }

    def __init__(self, *args, **kwargs):
        self.journal = kwargs.pop("journal", None)
        self.repository = kwargs.pop("repository", None)
        self.user = kwargs.pop("user")
        self.role = kwargs.pop("role")
        super(AccessRequestForm, self).__init__(*args, **kwargs)

    def save(self, commit=True):
        access_request = super().save(commit=False)
        access_request.journal = self.journal
        access_request.repository = self.repository
        access_request.user = self.user
        access_request.role = self.role

        if commit:
            access_request.save()

        return access_request


class CBVFacetForm(forms.Form):
    def __init__(self, *args, **kwargs):
        # This form populates the facets that users can filter results on.
        # The facets dynamically change based on the queryset of results,
        # so users only see filter options that will have an effect on the
        # current results.

        self.id = "facet_form"
        self.queryset = kwargs.pop("queryset")
        self.facets = kwargs.pop("facets")
        self.journal_filter_query = kwargs.pop("journal_filter_query", Q())

        super().__init__(*args, **kwargs)

        for facet_key, facet in self.facets.items():
            if facet["type"] == "foreign_key":
                # Note: This retrieval is written to work even for sqlite3.
                # It might be rewritten differently if sqlite3 support isn't needed.
                column = self.queryset.values_list(facet_key, flat=True)
                values_list = list(filter(bool, column))
                choice_queryset = facet["model"].objects.filter(pk__in=values_list)
                choices = []
                for each in choice_queryset:
                    label = getattr(each, facet["choice_label_field"])
                    count = self.queryset.filter(
                        Q((facet_key, each.pk)),
                        self.journal_filter_query,
                    ).count()
                    label_with_count = f"{label} ({count})"
                    choices.append((each.pk, label_with_count))

                choices = sorted(choices, key=lambda x: x[1])
                self.fields[facet_key] = forms.MultipleChoiceField(
                    widget=forms.widgets.CheckboxSelectMultiple,
                    choices=choices,
                    required=False,
                )

            elif facet["type"] == "charfield_with_choices":
                # Note: This retrieval is written to work even for sqlite3.
                # It might be rewritten differently if sqlite3 support isn't needed.

                column = []
                values_list = []
                lookup_parts = facet_key.split(".")
                for obj in self.queryset:
                    for part in lookup_parts:
                        if obj:
                            try:
                                result = getattr(obj, part)
                                obj = result
                            except:
                                result = None

                    if result is not None:
                        values_list.append(result)
                    elif result == None and "default" in facet:
                        values_list.append(facet["default"])

                unique_values = set(values_list)
                choices = []
                model_choice_dict = dict(facet["model_choices"])
                for value in unique_values:
                    label = model_choice_dict.get(value, value)
                    count = values_list.count(value)
                    label_with_count = f"{label} ({count})"
                    choices.append((value, label_with_count))

                choices = sorted(choices, key=lambda x: x[1])
                self.fields[facet_key] = forms.MultipleChoiceField(
                    widget=forms.widgets.CheckboxSelectMultiple,
                    choices=choices,
                    required=False,
                )

            elif facet["type"] == "date_time":
                self.fields[facet_key] = forms.DateTimeField(
                    required=False,
                    widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
                )

            elif facet["type"] == "date":
                self.fields[facet_key] = forms.DateField(
                    required=False,
                    widget=forms.DateInput(attrs={"type": "date"}),
                )

            elif facet["type"] == "integer":
                self.fields[facet_key] = forms.IntegerField(
                    required=False,
                )

            elif facet["type"] == "search":
                self.fields[facet_key] = forms.CharField(
                    required=False,
                    widget=forms.TextInput(attrs={"type": "search"}),
                )

            elif facet["type"] == "boolean":
                self.fields[facet_key] = forms.TypedChoiceField(
                    widget=forms.widgets.RadioSelect,
                    choices=[
                        ("", facet.get("all_label", "All")),
                        (1, facet.get("true_label", "Yes")),
                        (0, facet.get("false_label", "No")),
                    ],
                    required=False,
                    coerce=int,
                )

            self.fields[facet_key].label = facet["field_label"]

    def order_by(self, queryset, facet, fks):
        order_by = facet.get("order_by")
        if order_by != "facet_count" and order_by in facet["model"]._meta.get_fields():
            queryset = queryset.order_by(order_by)
        elif order_by == "facet_count":
            sorted_fk_tuples = sorted(
                [(fk, fks.count(fk)) for fk in fks],
                key=lambda x: x[1],
                reverse=True,
            )
            sorted_fks = [tup[0] for tup in sorted_fk_tuples]
            queryset = sorted(queryset, key=lambda x: sorted_fks.index(x.pk))

        return queryset


class ConfirmableForm(forms.Form):
    """
    Adds a modal at form submission asking
    the user a question and showing them
    potential problems with how they
    completed the form. Different from
    validation because potential errors
    are more nuanced than invalid data.

    The modal always appears on submission,
    even if there are no potential errors.
    For a version where the modal only appears
    if there are errrors, see ConfirmableIfErrorsForm.
    """

    CONFIRMABLE_BUTTON_NAME = "confirmable"
    CONFIRMED_BUTTON_NAME = "confirmed"
    QUESTION = _("Are you sure?")

    def __init__(self, *args, **kwargs):
        self.modal = None
        super().__init__(*args, **kwargs)

    def is_valid(self, *args, **kwargs):
        parent_return = super().is_valid(*args, **kwargs)
        if self.CONFIRMABLE_BUTTON_NAME in self.data:
            self.create_modal()
        return parent_return

    def create_modal(self):
        self.modal = {
            "id": "confirm_modal",
            "confirmed_button_name": self.CONFIRMED_BUTTON_NAME,
            "question": self.QUESTION,
            "potential_errors": self.check_for_potential_errors(),
        }

    def check_for_potential_errors(self):
        return []

    def check_for_inactive_account(self, account):
        if not isinstance(account, models.Account):
            try:
                account = models.Account.objects.get(id=account)
            except models.Account.DoesNotExist:
                return "Could not check account status"
        if not account.is_active:
            return _(
                "The account belonging to %(email)s has not yet been activated, "
                "so the recipient of this assignment may not be able "
                "to log in and view it."
            ) % {"email": account.email}

    def is_confirmed(self):
        return self.CONFIRMED_BUTTON_NAME in self.data


class ConfirmableIfErrorsForm(ConfirmableForm):
    """
    A variant of ConfirmableForm
    that only shows the modal if
    there are potential errors.
    Otherwise it submits the form.
    """

    def create_modal(self):
        if self.check_for_potential_errors():
            super().create_modal()

    def is_confirmed(self):
        if self.check_for_potential_errors():
            return super().is_confirmed()
        else:
            return True


class EmailForm(forms.Form):
    cc = TagitField(
        required=False,
        max_length=10000,
    )
    bcc = TagitField(
        required=False,
        max_length=10000,
    )
    subject = forms.CharField(max_length=1000)
    body = forms.CharField(widget=TinyMCE)
    attachments = MultipleFileField(required=False)

    def clean_cc(self):
        cc = self.cleaned_data["cc"]
        return self.email_sequence_cleaner("cc", cc)

    def clean_bcc(self):
        cc = self.cleaned_data["bcc"]
        return self.email_sequence_cleaner("bcc", cc)

    def email_sequence_cleaner(self, field, email_seq):
        if not email_seq or email_seq == "":
            return tuple()

        for address in email_seq:
            try:
                validate_email(address)
            except ValidationError:
                self.add_error(field, "Invalid email address ({}).".format(address))

        return email_seq

    def as_dataclass(self):
        return email.EmailData(**self.cleaned_data)


class FullEmailForm(EmailForm):
    """An email form that includes the To field"""

    to = TagitField(
        required=True,
        max_length=10000,
    )

    field_order = ["to", "cc", "bcc", "subject", "body", "attachments"]

    def clean_to(self):
        to = self.cleaned_data["to"]
        return self.email_sequence_cleaner("to", to)


class SettingEmailForm(EmailForm):
    """An Email form that populates initial data using Janeway email settings

    During initialization, the email and subject settings are retrieved,
    matching the given setting_name
    :param setting_name: The name of the setting (Group must be email)
    :param email_context: A dict of the context required to populate the email
    :param request: The instance of this HttpRequest
    :param journal: (Optional) an instance of journal.models.Journal
    """

    def __init__(self, *args, **kwargs):
        setting_name = kwargs.pop("setting_name")
        email_context = kwargs.pop("email_context", {})
        subject_setting_name = "subject_" + setting_name
        request = kwargs.pop("request")
        journal = kwargs.pop("journal", None) or request.journal
        initial_subject = setting_handler.get_email_subject_setting(
            setting_name=subject_setting_name,
            journal=journal,
        )

        super().__init__(*args, **kwargs)
        self.fields["subject"].initial = initial_subject
        self.fields["body"].initial = render_template.get_message_content(
            request,
            email_context,
            setting_name,
        )


class FullSettingEmailForm(SettingEmailForm, FullEmailForm):
    """A setting-based email form that includes the To field"""

    pass


class SimpleTinyMCEForm(forms.Form):
    """A one-field form for populating a TinyMCE textarea"""

    def __init__(self, field_name, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields[field_name] = forms.CharField(widget=TinyMCE)


class AccountRoleForm(forms.ModelForm):
    class Meta:
        model = models.AccountRole
        fields = "__all__"


class OrganizationNameForm(forms.ModelForm):
    class Meta:
        model = models.OrganizationName
        fields = ("value",)


class AccountAffiliationForm(forms.ModelForm):
    """
    A form for account holders to edit their own affiliations.
    Not intended for editing someone else's affiliations.
    """

    class Meta:
        model = models.ControlledAffiliation
        fields = ("title", "department", "is_primary", "start", "end")
        widgets = {
            "start": HTMLDateInput,
            "end": HTMLDateInput,
            "is_primary": YesNoRadio,
        }

    def __init__(self, *args, **kwargs):
        self.account = kwargs.pop("account", None)
        self.organization = kwargs.pop("organization", None)
        super().__init__(*args, **kwargs)

    def clean(self):
        cleaned_data = super().clean()
        if not self.instance.pk:
            query = Q(account=self.account, organization=self.organization)
            for key, value in cleaned_data.items():
                if key not in ["is_primary", "start", "end"]:
                    query &= Q((key, value))
            if self._meta.model.objects.filter(query).exists():
                self.add_error(
                    None, "An affiliation with matching details already exists."
                )
        return cleaned_data

    def save(self, commit=True):
        affiliation = super().save(commit=False)
        affiliation.account = self.account
        affiliation.organization = self.organization
        if commit:
            affiliation.save()
        return affiliation


class OrcidAffiliationForm(forms.ModelForm):
    """
    A form for creating ControlledAffiliation objects
    from ORCID data.
    """

    class Meta:
        model = models.ControlledAffiliation
        fields = "__all__"

    def __init__(
        self,
        orcid_affiliation,
        tzinfo=None,
        data=None,
        journal=None,
        *args,
        **kwargs,
    ):
        if not data:
            data = MultiValueDict()

        if tzinfo and not isinstance(tzinfo, timezone.tzinfo):
            # Handle case of raw string
            tzinfo = tz.gettz(tzinfo)
            # tzinfo is now a subclass of timezone.tzinfo or None

        if not tzinfo:
            # Handle missing tzinfo
            tzinfo = timezone.get_current_timezone()

        # The `get` methods below are used together with `or`
        # defensively because of the data population in the API.
        # It can have keys pointing to None values like:
        # {"year": {"value": 2019}, "month": None}

        data["title"] = orcid_affiliation.get("role-title", "") or ""
        data["department"] = orcid_affiliation.get("department-name", "") or ""

        org = None
        orcid_org = orcid_affiliation.get("organization", {}) or {}
        disamb_org = orcid_org.get("disambiguated-organization", {}) or {}
        disamb_id = disamb_org.get("disambiguated-organization-identifier", "") or ""
        if disamb_id.startswith("https://ror.org/"):
            ror_id = os.path.split(disamb_id)[-1]
            try:
                org = models.Organization.objects.get(ror_id=ror_id)
            except models.Organization.DoesNotExist:
                pass
        if not org:
            address = orcid_org.get("address", {}) or {}
            org, _created = models.Organization.get_or_create_without_ror(
                institution=orcid_org.get("name", "") or "",
                country=address.get("country", "") or "",
                account=data.get("account"),
                frozen_author=data.get("frozen_author"),
            )
        data["organization"] = org

        orcid_start = orcid_affiliation.get("start-date", {}) or {}
        if orcid_start:
            data["start"] = timezone.datetime(
                int((orcid_start.get("year", {}) or {}).get("value", 1)),
                int((orcid_start.get("month", {}) or {}).get("value", 1)),
                int((orcid_start.get("day", {}) or {}).get("value", 2)),
                tzinfo=tzinfo,
            )
        orcid_end = orcid_affiliation.get("end-date", {}) or {}
        if orcid_end:
            data["end"] = timezone.datetime(
                int((orcid_end.get("year", {}) or {}).get("value", 1)),
                int((orcid_end.get("month", {}) or {}).get("value", 1)),
                int((orcid_end.get("day", {}) or {}).get("value", 2)),
                tzinfo=tzinfo,
            )

        super().__init__(data=data, *args, **kwargs)
        if journal:
            if not journal.get_setting("metadata", "author_job_title"):
                self.fields.pop("title")
            if not journal.get_setting("metadata", "author_department"):
                self.fields.pop("department")
            if not journal.get_setting("metadata", "author_affiliation_dates"):
                self.fields.pop("start")
                self.fields.pop("end")


class ConfirmDeleteForm(forms.Form):
    """
    A generic form for use on confirm-delete pages
    where a valid form with POST data means yes, delete.
    """

    pass


class AltTextForm(forms.ModelForm):
    class Meta:
        model = models.AltText
        fields = [
            "alt_text",
        ]
        widgets = {
            "alt_text": forms.Textarea(
                attrs={"rows": 5},
            ),
        }

    def __init__(
        self,
        *args,
        content_type=None,
        object_id=None,
        file_path=None,
        **kwargs,
    ):
        if "initial" not in kwargs:
            kwargs["initial"] = {}

        # Populate initial to help form rendering
        if content_type and object_id:
            kwargs["initial"].update(
                {
                    "content_type": content_type,
                    "object_id": object_id,
                }
            )
        elif file_path:
            kwargs["initial"].update(
                {
                    "file_path": file_path,
                }
            )

        super().__init__(*args, **kwargs)

        # Set these on the form so we can assign them to the instance in save()
        self.content_type = content_type
        self.object_id = object_id
        self.file_path = file_path

    def clean(self):
        cleaned_data = super().clean()
        self.instance.content_type = self.content_type
        self.instance.object_id = self.object_id
        self.instance.file_path = self.file_path
        return cleaned_data

    def save(self, commit=True):
        # Attempt to find an existing instance to update
        existing = None

        if self.content_type and self.object_id:
            existing = models.AltText.objects.filter(
                content_type=self.content_type,
                object_id=self.object_id,
            ).first()

        elif self.file_path:
            existing = models.AltText.objects.filter(
                file_path=self.file_path,
            ).first()

        # If existing, update its fields
        if existing:
            existing.alt_text = self.cleaned_data["alt_text"]
            instance = existing
        else:
            instance = super().save(commit=False)
            instance.content_type = self.content_type
            instance.object_id = self.object_id
            instance.file_path = self.file_path

        if commit:
            instance.full_clean()
            instance.save()

        return instance
