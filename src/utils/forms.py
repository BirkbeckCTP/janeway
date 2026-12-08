import bleach

from django.forms import (
    CharField,
    CheckboxInput,
    ModelForm,
    DateInput,
    HiddenInput,
    Form,
    RadioSelect,
)
from django.utils.translation import gettext_lazy as _
from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils.safestring import mark_safe

from modeltranslation import forms as mt_forms, translator
from django_recaptcha.fields import ReCaptchaField
from django_recaptcha.widgets import ReCaptchaV2Checkbox as ReCaptchaWidget
from simplemathcaptcha.fields import MathCaptchaField
from simplemathcaptcha.widgets import MathCaptchaWidget
from hcaptcha.fields import hCaptchaField

from submission import models as submission_models
from utils.orcid import COMPILED_ORCID_REGEX


ENTITIES_MAP = (("&amp;", "&"), ("&gt;", ">"), ("&lt;", "<"))


class JanewayTranslationModelForm(mt_forms.TranslationModelForm):
    def __init__(self, *args, **kwargs):
        super(JanewayTranslationModelForm, self).__init__(*args, **kwargs)
        opts = translator.translator.get_options_for_model(self._meta.model)
        self.translated_field_names = opts.get_field_names()

        for field_name in self.translated_field_names:
            if field_name in self.fields:
                label = f"{self.fields[field_name].label} <small class='green'>[translatable]</small>"
                self.fields[field_name].label = mark_safe(label)


class FakeModelForm(ModelForm):
    """A form that can't be saved

    Usefull for rendering a sample form
    """

    def __init__(self, *args, disable_fields=False, **kwargs):
        super().__init__(*args, **kwargs)
        self.disable_fields = disable_fields
        if disable_fields is True:
            for field in self.fields:
                self.fields[field].widget.attrs["readonly"] = True

    def save(self, *args, **kwargs):
        raise NotImplementedError("FakeModelForm can't be saved")

    def clean(self, *args, **kwargs):
        if self.disable_fields is True:
            raise NotImplementedError(
                "FakeModelForm can't be cleaned: disable_fields is True",
            )
        return super().clean(*args, **kwargs)


class KeywordModelForm(ModelForm):
    """A ModelForm for models implementing a Keyword M2M relationship"""

    keywords = CharField(required=False, help_text=_("Hit Enter to add a new keyword."))

    def __init__(self, *args, **kwargs):
        from core.forms.widgets import TagitWidget

        super().__init__(*args, **kwargs)
        self.fields["keywords"].widget = TagitWidget(
            attrs={"data-allow-spaces": "true"},
        )
        if self.instance.pk:
            current_keywords = self.instance.keywords.values_list("word", flat=True)
            field = self.fields["keywords"]
            field.initial = ",".join(current_keywords)

    def clean_keywords(self):
        posted_keywords = self.cleaned_data.get("keywords", "")
        max_length = submission_models.Keyword._meta.get_field("word").max_length
        for keyword in posted_keywords.split(","):
            if len(keyword) > max_length:
                raise ValidationError(
                    _(
                        "A keyword cannot exceed %(max_length)s characters. "
                        "Please enter keywords one at a time, pressing Enter "
                        "after each keyword."
                    ),
                    params={"max_length": max_length},
                )
        return posted_keywords

    def save(self, commit=True, *args, **kwargs):
        posted_keywords = self.cleaned_data.get("keywords", "")

        instance = super().save(commit=commit, *args, **kwargs)
        instance.keywords.clear()

        if posted_keywords:
            keyword_list = posted_keywords.split(",")
            for i, keyword in enumerate(keyword_list):
                obj, _ = submission_models.Keyword.objects.get_or_create(word=keyword)
                instance.keywords.add(obj)
        if commit:
            instance.save()
        return instance


class HTMLDateInput(DateInput):
    input_type = "date"

    def __init__(self, **kwargs):
        kwargs["format"] = "%Y-%m-%d"
        super().__init__(**kwargs)


class HTMLSwitchInput(CheckboxInput):
    template_name = "admin/elements/forms/foundation_switch_input.html"


class LabelledMathCaptchaWidget(MathCaptchaWidget):
    """
    MathCaptchaWidget whose label targets the answer input and whose answer
    input is described by the question it asks.

    Django's MultiWidget.id_for_label returns an empty string, and form
    renderers that label fields by auto_id point at the widget's id, which
    no element carries. The answer input therefore takes the widget's own
    id, so both kinds of label reach it.
    """

    template_name = "admin/elements/forms/math_captcha.html"

    def id_for_label(self, id_):
        return id_

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        widget_id = context["widget"]["attrs"].get("id")
        if widget_id:
            question_id = f"{widget_id}_question"
            context["question_id"] = question_id
            answer_attrs = context["widget"]["subwidgets"][0]["attrs"]
            answer_attrs["id"] = widget_id
            described_by = answer_attrs.get("aria-describedby")
            answer_attrs["aria-describedby"] = (
                f"{question_id} {described_by}" if described_by else question_id
            )
        return context


class CaptchaForm(Form):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        # Used by simple math captcha
        self.question_template = None

        if settings.CAPTCHA_TYPE == "simple_math":
            self.question_template = _("What is %(num1)i %(operator)s %(num2)i? ")
            captcha = MathCaptchaField(
                widget=LabelledMathCaptchaWidget(),
                label=_("Answer this question: "),
                error_messages={
                    "required": _(
                        "Answer the maths question to show you are not a robot."
                    ),
                },
            )
        elif settings.CAPTCHA_TYPE == "recaptcha":
            captcha = ReCaptchaField(widget=ReCaptchaWidget())
        elif settings.CAPTCHA_TYPE == "hcaptcha":
            captcha = hCaptchaField()
        else:
            captcha = CharField(widget=HiddenInput, required=False)

        self.fields["captcha"] = captcha


def text_sanitizer(text_value, tags=None, attrs=None, excl=ENTITIES_MAP):
    """A sanitizer for clearing potential harmful html/css/js from the input
    :param text_value: the string to sanitize
    :param tags: A list of allowed html tags
    :param attrs: A dict of allowed html attributes
    :param excl: A list of pairs of allowed items and their replacement
    :return: Sanitized string
    """
    tags = tags or []
    attrs = attrs or {}
    excl = excl or {}

    cleaned = bleach.clean(
        text_value,
        tags=tags,
        attributes=attrs,
        strip=True,
    )
    # Allow certain entities that bleach won't whitelist
    # https://github.com/mozilla/bleach/issues/192#issuecomment-2304545475
    for escaped, raw in excl:
        cleaned = cleaned.replace(escaped, raw)

    return cleaned


def plain_text_validator(value):
    """A field validator that ensures a textual input has no harmful code"""

    string_with_no_carriage_returns = value.replace("\r", "")
    sanitized = text_sanitizer(string_with_no_carriage_returns)

    if string_with_no_carriage_returns != sanitized:
        raise ValidationError(_("HTML is not allowed in this field"))


def clean_orcid_id(orcid):
    """
    Utility function that cleans an ORCID ID.
    """
    if orcid:
        result = COMPILED_ORCID_REGEX.search(orcid)

        if result:
            return result.group(0)
        else:
            raise ValueError("ORCID is not valid.")

    # ORCID is None.
    return orcid


class YesNoRadio(RadioSelect):
    """
    A drop-in radio widget to use with BooleanField
    when the user is meant to express a simple yes/no preference.
    Displays compactly inline.
    """

    def __init__(self, attrs=None, choices=()):
        yes_no_attrs = {"class": "yes-no-radio"}
        if attrs:
            yes_no_attrs.update(attrs)
        yes_no_choices = [
            (True, _("Yes")),
            (False, _("No")),
        ]
        if choices:
            raise ImproperlyConfigured(
                "The YesNoRadio widget does not expect choices from the initializer."
            )
        super().__init__(attrs=yes_no_attrs, choices=yes_no_choices)
