__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"


from importlib import import_module
import json
from urllib.parse import unquote, urlencode
import pytz
import secrets
import time
import warnings
from datetime import timedelta

from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth import authenticate, logout, login
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.urls import NoReverseMatch, reverse, reverse_lazy
from django.shortcuts import render, get_object_or_404, redirect, Http404
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.http import HttpResponse, JsonResponse, QueryDict
from django.contrib.messages.views import SuccessMessageMixin
from django.contrib.sessions.models import Session
from django.core.validators import validate_email
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError
from django.conf import settings as django_settings
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import ensure_csrf_cookie
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.generic import CreateView, UpdateView, DeleteView
from django.contrib.contenttypes.models import ContentType
from django.utils.translation import gettext_lazy as _
from django.utils.html import mark_safe
from django.utils import translation
from django.db.models import Q, OuterRef, Subquery, Count, Avg, Exists
from django.views import generic

from core import models, forms, logic, workflow, files, models as core_models
from core.model_utils import NotImplementedField, SafePaginator, search_model_admin
from security import logic as security_logic
from security.decorators import (
    editor_user_required,
    article_author_required,
    has_journal,
    any_editor_user_required,
    deny_access,
    role_can_access,
    user_can_edit_setting,
)
from submission import models as submission_models
from utils.forms import clean_orcid_id
from review import models as review_models
from copyediting import models as copyedit_models
from production import models as production_models
from journal import models as journal_models
from proofing import logic as proofing_logic
from proofing import models as proofing_models
from press import forms as press_forms
from utils import models as util_models, setting_handler, orcid
from utils.logger import get_logger
from utils.decorators import GET_language_override
from utils.shared import language_override_redirect, clear_cache
from repository import models as rm
from events import logic as events_logic


logger = get_logger(__name__)


def user_login(request):
    """
    Allows an unauthenticated user to login
    :param request: HttpRequest
    :return: HttpResponse
    """
    next_url = request.GET.get("next", "")
    if request.user.is_authenticated:
        messages.info(request, "You are already logged in.")
        return redirect(request.site_type.auth_success_url(next_url=next_url))

    else:
        bad_logins = logic.check_for_bad_login_attempts(request)

    if bad_logins >= 10:
        messages.info(
            request,
            _("You have been banned from logging in due to failed attempts."),
        )
        logger.warning("[LOGIN_DENIED][FAILURES:%d]" % bad_logins)
        return redirect(reverse("website_index"))

    form = forms.LoginForm(bad_logins=bad_logins)

    if request.POST:
        form = forms.LoginForm(request.POST, bad_logins=bad_logins)

        if form.is_valid():
            username = request.POST.get("user_name").lower()
            password = request.POST.get("user_pass")

            user = authenticate(username=username, password=password)

            if user is not None:
                login(
                    request,
                    user,
                )
                messages.info(request, "Login successful.")
                logic.clear_bad_login_attempts(request)

                orcid_token = request.POST.get("orcid_token", None)
                if orcid_token:
                    try:
                        token_obj = models.OrcidToken.objects.get(
                            token=orcid_token, expiry__gt=timezone.now()
                        )
                        user.orcid = token_obj.orcid
                        user.save()
                        token_obj.delete()
                    except models.OrcidToken.DoesNotExist:
                        pass
                return redirect(request.site_type.auth_success_url(next_url=next_url))

            else:
                empty_password_check = logic.no_password_check(
                    request.POST.get("user_name").lower()
                )

                if empty_password_check:
                    messages.add_message(
                        request,
                        messages.INFO,
                        _(
                            "Password reset process has been initiated,"
                            " please check your inbox for a"
                            " reset request link."
                        ),
                    )
                    logic.start_reset_process(request, empty_password_check)
                else:
                    messages.add_message(
                        request,
                        messages.ERROR,
                        _(
                            "Wrong email/password combination or your"
                            " email address has not been confirmed yet."
                        ),
                    )
                    util_models.LogEntry.add_entry(
                        types="Authentication",
                        description="Failed login attempt for user {0}".format(
                            request.POST.get("user_name")
                        ),
                        level="Info",
                        actor=None,
                        request=request,
                    )
                    logic.add_failed_login_attempt(request)

    context = {
        "form": form,
    }
    template = "admin/core/accounts/login.html"

    return render(request, template, context)


ORCID_FLOW_SECRET_SESSION_KEY = "orcid_flow_secret"


def user_login_orcid(request):
    """
    Allow a user to log in with their ORCID account
    or switch to registering if needed.

    :param request: HttpRequest object
    :return: HttpResponse object
    """
    # First figure out what the user is trying to do (action) and where they want to
    # be returned to in Janeway (next).
    # This information may be encoded in a 'state' parameter that we get back from ORCID
    # or it may be in the generic request parameters.
    state_string = request.GET.get("state", "")
    state = orcid.decode_state(state_string)
    if "action" in state:
        action = state.get("action", "login")
    else:
        action = request.GET.get("action", "login")

    if "next" in state:
        next_url = state.get("next", "")
    else:
        next_url = request.GET.get("next", "")

    # If ORCID is not enabled, redirect the user to the regular Janeway login page.
    if not django_settings.ENABLE_ORCID:
        messages.add_message(
            request,
            messages.WARNING,
            _("ORCID is not enabled. Please log in with your username and password."),
        )
        return redirect(logic.reverse_with_next("core_login", next_url))

    # If the orcid code is missing, that means the user has not come from
    # orcid.org, just from a Janeway link.
    # Send them to orcid.org to authenticate first.
    # Encode the next URL and the action via 'state',
    # which the ORCID auth system will pass back.
    # A random flow secret is stored in the session and sent in 'state' so that
    # the callback can be tied to the session that started the flow.
    orcid_code = request.GET.get("code", "")
    if not orcid_code:
        # Connecting an ORCID iD needs a logged in user. Send them to log in
        # first, otherwise the ORCID round trip is wasted.
        if action == "add_profile_orcid" and not request.user.is_authenticated:
            return login_then_restart_orcid_add(request, next_url)
        flow_secret = secrets.token_urlsafe(32)
        request.session[ORCID_FLOW_SECRET_SESSION_KEY] = flow_secret
        base = django_settings.ORCID_URL
        query_dict = {
            "client_id": django_settings.ORCID_CLIENT_ID,
            "response_type": "code",
            "scope": "/authenticate",
            "redirect_uri": orcid.build_redirect_uri(request.site_type),
            "state": orcid.encode_state(next_url, action, flow_secret=flow_secret),
        }
        orcid_login_url = f"{base}?{urlencode(query_dict, safe='/')}"
        return redirect(orcid_login_url)

    expected_flow_secret = request.session.pop(ORCID_FLOW_SECRET_SESSION_KEY, "")
    # Compare as bytes: compare_digest raises TypeError on non-ASCII str,
    # and the state value comes from the request.
    if not expected_flow_secret or not secrets.compare_digest(
        expected_flow_secret.encode(),
        state.get("flow_secret", "").encode(),
    ):
        logger.warning("ORCID callback rejected: flow secret did not match session.")
        messages.add_message(
            request,
            messages.WARNING,
            _(
                "Your ORCID sign-in could not be verified this time. "
                "Please try again, or log in with your username and password."
            ),
        )
        return redirect(logic.reverse_with_next("core_login", next_url))

    # There is an orcid code, meaning the user has authenticated on orcid.org.
    # Make another request to orcid.org to verify it.
    access_token, expiration, orcid_id = orcid.retrieve_tokens(
        orcid_code, request.site_type
    )

    # If verification did not work, send them to the regular login page.
    if not orcid_id:
        messages.add_message(
            request,
            messages.WARNING,
            "Valid ORCID not returned. "
            "Please try again, or log in with your username and password.",
        )
        return redirect(logic.reverse_with_next("core_login", next_url))

    # user is logging in with orcid
    if action == "login":
        return orcid_login_action(request, orcid_id, next_url, access_token, expiration)
    # If the user wanted to register, send them to the registration page
    # and pass along their orcid token so information can be pre-filled.
    elif action == "register":
        return orcid_register_action(
            request, orcid_id, next_url, access_token, expiration
        )
    # user is adding orcid through their profile
    elif action == "add_profile_orcid":
        return orcid_add_action(request, orcid_id, next_url, access_token, expiration)


def orcid_login_action(request, orcid_id, next_url, access_token, expiration):
    orcid_accounts = models.Account.objects.filter(orcid=orcid_id, is_active=True)
    # if we have exactly one account with this orcid do the login
    if orcid_accounts.count() == 1:
        user = orcid_accounts.first()
    elif orcid_accounts.count() > 1:
        # ORCID iDs used to be free text, so a duplicate may not belong to
        # the person signing in. Only log in when exactly one of the
        # accounts has a validated ORCID iD.
        validated_accounts = [a for a in orcid_accounts if a.check_orcid_token()]
        if len(validated_accounts) != 1:
            messages.add_message(
                request,
                messages.WARNING,
                _(
                    "More than one account is linked to this ORCID. "
                    "Please log in with your email address and password, "
                    "or contact us for help."
                ),
            )
            return redirect(logic.reverse_with_next("core_login", next_url))
        user = validated_accounts[0]
    else:
        user = None
        orcid_details = orcid.get_orcid_record_details(orcid_id)
        emails = orcid_details.get("emails", [])
        # if there are no accounts with this orcid
        # look for an account with emails reported by orcid
        for e in emails:
            email_accounts = models.Account.objects.filter(email=e, is_active=True)
            if email_accounts.exists():
                user = email_accounts.first()
                break

    if user is not None:
        if access_token and (user.orcid == orcid_id or not user.has_orcid_token):
            user.orcid = orcid_id
            user.orcid_token = access_token
            user.orcid_token_expiration = expiration
            user.save()
        login(
            request,
            user,
            backend="django.contrib.auth.backends.ModelBackend",
        )
        return redirect(request.site_type.auth_success_url(next_url=next_url))

    # If no account was found for login,
    # then prepare an ORCID token for registration.
    # Then send the user to a decision page that tells them
    # the ORCID login did not work and they will need to register.
    models.OrcidToken.objects.filter(orcid=orcid_id).delete()
    new_token = models.OrcidToken.objects.create(
        orcid=orcid_id,
        access_token=access_token,
        access_token_expiration=expiration,
    )
    return redirect(
        logic.reverse_with_next(
            "core_orcid_registration",
            next_url,
            kwargs={"token": str(new_token.token)},
        )
    )


def orcid_register_action(request, orcid_id, next_url, access_token, expiration):
    models.OrcidToken.objects.filter(orcid=orcid_id).delete()
    orcid_accounts = models.Account.objects.filter(orcid=orcid_id, is_active=True)
    validated_accounts = [a for a in orcid_accounts if a.check_orcid_token()]
    if len(validated_accounts) > 0:
        messages.add_message(
            request,
            messages.WARNING,
            _("An account with that ORCID iD already exists. Please login."),
        )
        return redirect(
            logic.reverse_with_next(
                "core_login",
                next_url,
            )
        )
    else:
        new_token = models.OrcidToken.objects.create(
            orcid=orcid_id,
            access_token=access_token,
            access_token_expiration=expiration,
        )
        return redirect(
            logic.reverse_with_next(
                "core_register_with_orcid_token",
                next_url,
                kwargs={"orcid_token": str(new_token.token)},
            )
        )


def login_then_restart_orcid_add(request, next_url):
    """
    Sends a logged out user to log in, then back to the start of the
    add ORCID flow. The flow is restarted rather than resumed because an
    ORCID code is single use.
    """
    messages.add_message(
        request,
        messages.WARNING,
        _("You must be logged in to connect an ORCID iD to your account."),
    )
    restart_url = logic.reverse_with_query(
        "core_login_orcid",
        query_params={"action": "add_profile_orcid", "next": next_url},
    )
    return redirect(logic.reverse_with_next("core_login", restart_url))


def orcid_add_action(request, orcid_id, next_url, access_token, expiration):
    if not request.user.is_authenticated:
        # user_login_orcid sends logged out users to log in before going to
        # ORCID, but the session can still end while they are on orcid.org.
        return login_then_restart_orcid_add(request, next_url)
    # Make sure there isn't already a validated account with this ORCID
    orcid_accounts = models.Account.objects.filter(
        orcid=orcid_id, is_active=True
    ).exclude(pk=request.user.pk)
    validated_accounts = [a for a in orcid_accounts if a.check_orcid_token()]
    if len(validated_accounts) > 0:
        messages.add_message(
            request,
            messages.ERROR,
            _("An account with that ORCID iD already exists."),
        )
    else:
        # user is adding orcid so save it to logged in user's profile
        request.user.orcid = orcid_id
        request.user.orcid_token = access_token
        request.user.orcid_token_expiration = expiration
        request.user.save()
        messages.add_message(
            request,
            messages.SUCCESS,
            _("Your ORCID iD has been connected to your account."),
        )
    # return to profile page
    return redirect(logic.reverse_with_next("core_edit_profile", next_url))


@login_required
@require_POST
def request_orcid(request, account_id):
    user = get_object_or_404(
        core_models.Account,
        pk=account_id,
    )
    if not logic.can_request_orcid(request, user):
        raise PermissionDenied(
            "You do not have permission to request an ORCID iD from this account."
        )

    delay = django_settings.ORCID_REQUEST_DELAY
    if (
        not user.date_orcid_requested is None
        and timezone.now() - user.date_orcid_requested < timedelta(days=delay)
    ):
        messages.warning(request, "An ORCID request has been sent recently.")
    else:
        logic.send_orcid_request(request, user)
        messages.add_message(
            request,
            messages.SUCCESS,
            f"Successfully requested ORCID iD from {user.full_name()}",
        )

    next_url = request.GET.get("next", "")
    return redirect(next_url)


@login_required
def user_logout(request):
    """
    Logs a user session out.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    messages.info(request, _("You have been logged out."))
    # Capture the account's reader preferences before logout() flushes the
    # session, then re-seed them into the fresh session so they are sticky
    # across logout: a non-default value stays, a default leaves no key.
    account_values = logic.capture_account_preferences(request.user)
    logout(request)
    logic.reseed_session_preferences(request.session, account_values)
    return redirect(reverse("website_index"))


def get_reset_token(request):
    """
    Generates a password reset token and emails it to the user's email account
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    new_reset_token = None
    next_url = request.GET.get("next", "")
    form = forms.GetResetTokenForm()

    if request.POST:
        form = forms.GetResetTokenForm(
            request.POST,
        )
        if form.is_valid():
            email_address = form.cleaned_data.get("email_address")
            messages.add_message(
                request,
                messages.INFO,
                _("If your account was found, an email has been sent to you."),
            )
            try:
                account = models.Account.objects.get(email__iexact=email_address)
                logic.start_reset_process(request, account)
                return redirect(logic.reverse_with_next("core_login", next_url))
            except models.Account.DoesNotExist:
                return redirect(logic.reverse_with_next("core_login", next_url))

    template = "admin/core/accounts/get_reset_token.html"
    context = {
        "new_reset_token": new_reset_token,
        "form": form,
    }

    return render(request, template, context)


def reset_password(request, token):
    """
    Takes a reset token and checks if it is valid.
    Then it allows a user to reset their password,
    and finally it expires the token.
    :param request: HttpRequest
    :param token: string, PasswordResetToken.token
    :return: HttpResponse object
    """
    next_url = request.GET.get("next", "")
    reset_token = get_object_or_404(
        models.PasswordResetToken, token=token, expired=False
    )
    form = forms.PasswordResetForm()

    if reset_token.has_expired():
        raise Http404

    if request.POST:
        form = forms.PasswordResetForm(request.POST)

        password_policy_check = logic.password_policy_check(request)

        if password_policy_check:
            for policy_fail in password_policy_check:
                form.add_error("password_1", policy_fail)

        if form.is_valid():
            password = form.cleaned_data["password_2"]
            reset_token.account.set_password(password)
            reset_token.account.is_active = True
            logic.clear_bad_login_attempts(request)
            reset_token.account.save()
            reset_token.expired = True
            reset_token.save()
            messages.add_message(
                request, messages.SUCCESS, "Your password has been reset."
            )
            return redirect(logic.reverse_with_next("core_login", next_url))

    template = "admin/core/accounts/reset_password.html"
    context = {
        "reset_token": reset_token,
        "form": form,
    }

    return render(request, template, context)


def register(request, orcid_token=None):
    """
    Displays a form for users to register with the press or journal.
    If the user is registering on a journal we give them
    the Author role.

    An ORCID token is passed when the user arrives here after they
    tried to log in with ORCID, but Janeway said "No account found,
    would you like to register instead?"

    :param request: HttpRequest object
    :param orcid_token: str UUID4 belonging to an active OrcidToken
    :return: HttpResponse object
    """
    context = {}
    initial = {}

    token_obj = None
    next_url = request.GET.get("next", "")

    if orcid_token:
        token_obj = get_object_or_404(
            models.OrcidToken,
            token=orcid_token,
            expiry__gt=timezone.now(),
        )
        orcid_details = orcid.get_orcid_record_details(token_obj.orcid)
        # we use the full orcid uri for display
        context["orcid"] = orcid_details["uri"]
        initial["first_name"] = orcid_details.get("first_name", "")
        initial["last_name"] = orcid_details.get("last_name", "")
        if orcid_details.get("emails"):
            initial["email"] = orcid_details["emails"][0]

    form = forms.RegistrationForm(
        journal=request.journal,
        initial=initial,
    )

    if request.POST:
        form = forms.RegistrationForm(
            request.POST,
            journal=request.journal,
        )

        password_policy_check = logic.password_policy_check(request)

        if password_policy_check:
            for policy_fail in password_policy_check:
                form.add_error("password_1", policy_fail)

        if form.is_valid():
            if token_obj:
                new_user = form.save()
                # Only the verified token sets the ORCID, never the POST data.
                new_user.orcid = token_obj.orcid
                new_user.orcid_token = token_obj.access_token
                new_user.orcid_token_expiration = token_obj.access_token_expiration
                new_user.save()
                if new_user.orcid:
                    orcid_details = orcid.get_orcid_record_details(token_obj.orcid)
                    orcid_affils = orcid_details.get("affiliations", [])
                    if orcid_affils:
                        orcid_affil_form = forms.OrcidAffiliationForm(
                            orcid_affiliation=orcid_affils[0],
                            tzinfo=new_user.preferred_timezone,
                            data={"account": new_user},
                            journal=request.journal,
                        )
                        if orcid_affil_form.is_valid():
                            orcid_affil_form.save()
                token_obj.delete()
                # If the email matches the user email on ORCID, log them in
                if new_user.email == initial.get("email"):
                    new_user.is_active = True
                    new_user.save()
                    login(
                        request,
                        new_user,
                        backend="django.contrib.auth.backends.ModelBackend",
                    )
                    return redirect(
                        request.site_type.auth_success_url(next_url=next_url)
                    )

            else:
                new_user = form.save()

            if request.journal:
                submission_limited = request.journal.get_setting(
                    "general", "limit_access_to_submission"
                )
                if not submission_limited:
                    new_user.add_account_role("author", request.journal)
            logic.send_confirmation_link(request, new_user)

            messages.add_message(
                request,
                messages.SUCCESS,
                _(
                    "Your account has been created. Please follow the "
                    "instructions in the email that has been sent to you."
                ),
            )
            return redirect(logic.reverse_with_next("core_login", next_url))

    template = "admin/core/accounts/register.html"
    context["form"] = form

    return render(request, template, context)


def orcid_registration(request, token):
    """
    Users arrive at this view when they have tried to log in
    via ORCID, but no suitable Janeway account was found.
    The view suggests to them they might want to register a new
    account instead, and gives them options.

    :param request: HttpRequest object
    :param token: str UUID4 belonging to active OrcidToken
    """
    token = get_object_or_404(models.OrcidToken, token=token, expiry__gt=timezone.now())

    template = "admin/core/accounts/orcid_registration.html"
    context = {
        "token": token,
    }

    return render(request, template, context)


def activate_account(request, token):
    """
    Activates a user account if an Account object with the
    matching token is found and is not already active.
    :param request: HttpRequest object
    :param token: string, Account.confirmation_token
    :return: HttpResponse object
    """
    next_url = request.GET.get("next", "")

    try:
        account = models.Account.objects.get(confirmation_code=token, is_active=False)
    except models.Account.DoesNotExist:
        account = None

    if account and request.method == "POST":
        account.is_active = True
        account.confirmation_code = None
        account.save()

        messages.add_message(
            request,
            messages.SUCCESS,
            _("Account activated"),
        )

        return redirect(logic.reverse_with_next("core_login", next_url))

    template = "admin/core/accounts/activate_account.html"
    context = {
        "account": account,
    }

    return render(request, template, context)


@login_required
def edit_profile(request):
    """
    Allows a user to edit their own profile, reset their password or change their email address.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    user = request.user

    form = forms.EditAccountForm(instance=user)
    password_form = forms.PasswordChangeForm(user=user, request=request)
    send_reader_notifications = False
    next_url = request.GET.get("next", "")

    if request.journal:
        send_reader_notifications = setting_handler.get_setting(
            "notifications", "send_reader_notifications", request.journal
        ).value

    if user.staffgroupmember_set.first():
        staff_group_membership_form = press_forms.StaffGroupMemberForm(
            instance=user.staffgroupmember_set.first()
        )
    else:
        staff_group_membership_form = None

    if request.POST:
        if "email" in request.POST:
            email_address = request.POST.get("email_address")
            try:
                validate_email(email_address)
                try:
                    next_url = reverse("core_edit_profile")
                    logic.handle_email_change(request, email_address, next_url=next_url)
                    return redirect(reverse("website_index"))
                except IntegrityError:
                    messages.add_message(
                        request,
                        messages.WARNING,
                        _("An account with that email address already exists."),
                    )
            except ValidationError:
                messages.add_message(
                    request,
                    messages.WARNING,
                    _("Email address is not valid."),
                )

        elif "change_password" in request.POST:
            password_form = forms.PasswordChangeForm(
                request.POST, user=request.user, request=request
            )
            if password_form.is_valid():
                password_form.save()
                messages.add_message(request, messages.SUCCESS, _("Password updated."))
                return redirect(reverse("core_edit_profile"))
            else:
                messages.add_message(
                    request,
                    messages.WARNING,
                    _("Password not updated. Please correct the errors below."),
                )

        elif "subscribe" in request.POST and send_reader_notifications:
            request.user.add_account_role(
                "reader",
                request.journal,
            )
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Successfully subscribed to article notifications."),
            )

        elif "unsubscribe" in request.POST and send_reader_notifications:
            request.user.remove_account_role("reader", request.journal)
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Successfully unsubscribed from article notifications."),
            )

        elif "edit_profile" in request.POST:
            form = forms.EditAccountForm(request.POST, request.FILES, instance=user)

            if form.is_valid():
                form.save()
                messages.add_message(request, messages.SUCCESS, "Profile updated.")
                if next_url:
                    return redirect(next_url)
                else:
                    return redirect(reverse("core_edit_profile"))

        elif "edit_staff_member_info" in request.POST:
            form = press_forms.StaffGroupMemberForm(
                request.POST, instance=user.staffgroupmember_set.first()
            )

            if form.is_valid():
                form.save()
                messages.add_message(
                    request, messages.SUCCESS, "Staff member info updated."
                )
                if next_url:
                    return redirect(next_url)
                else:
                    return redirect(reverse("core_edit_profile"))

        elif "export" in request.POST:
            return logic.export_gdpr_user_profile(user)
        elif "remove_orcid" in request.POST:
            user.remove_orcid()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Your ORCID iD has been removed from your account."),
            )
            form = forms.EditAccountForm(instance=user)

    template = "admin/core/accounts/edit_profile.html"
    context = {
        "form": form,
        "password_form": password_form,
        "staff_group_membership_form": staff_group_membership_form,
        "user_to_edit": user,
        "send_reader_notifications": send_reader_notifications,
        "user_is_reader": user.is_reader(request),
    }

    return render(request, template, context)


def public_profile(request, uuid):
    """
    A page that displays a user's public profile if they have enabled display
    :param request: django HTTPRequest object
    :param uuid: a uuid4 string
    :return: HTTPResponse
    """

    user = get_object_or_404(
        models.Account,
        uuid=uuid,
        is_active=True,
    )
    viewing_own_profile = request.user.is_authenticated and request.user == user

    if not user.enable_public_profile and not viewing_own_profile:
        raise Http404()
    template = "core/accounts/public_profile.html"
    context = {
        "user": user,
        "viewing_own_profile": viewing_own_profile,
    }

    if request.journal:
        context["editorial_groups"] = user.editorialgroupmember_set.filter(
            group__journal=request.journal
        )
        context["roles"] = models.AccountRole.objects.filter(
            user=user,
            journal=request.journal,
        )
        if not context["roles"] and not viewing_own_profile:
            raise Http404()

    elif request.press:
        context["editorial_groups"] = user.editorialgroupmember_set.filter(
            group__press=request.press,
            group__journal__isnull=True,
        )
        context["staff_groups"] = user.staffgroupmember_set.all()

    return render(request, template, context)


@login_required
def affiliation_update_from_orcid(request, how_many="primary"):
    """
    Allows a user to update their own affiliations
    from public ORCID records.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    next_url = request.GET.get("next", "")
    try:
        cleaned_orcid = clean_orcid_id(request.user.orcid)
    except ValueError:
        cleaned_orcid = None
    if not cleaned_orcid:
        messages.add_message(
            request,
            messages.WARNING,
            _(
                "Your account does not have an ORCID. "
                "Please log in with ORCID and try again."
            ),
        )
        if next_url:
            return redirect(next_url)
        else:
            return redirect(reverse("core_edit_profile"))

    orcid_details = orcid.get_orcid_record_details(cleaned_orcid)
    orcid_affils = orcid_details.get("affiliations", [])
    if not orcid_affils:
        messages.add_message(
            request,
            messages.WARNING,
            _(
                "No affiliations were found on your public ORCID record "
                "for ID %(orcid_id)s. "
                "Please update your affiliations on orcid.org and try again."
            )
            % {"orcid_id": cleaned_orcid},
        )
        if next_url:
            return redirect(next_url)
        else:
            return redirect(reverse("core_edit_profile"))

    form = forms.ConfirmDeleteForm()
    new_affils = []
    if how_many == "primary":
        orcid_affils = orcid_affils[:1]
    for orcid_affil in orcid_affils:
        orcid_affil_form = forms.OrcidAffiliationForm(
            orcid_affil,
            tzinfo=request.user.preferred_timezone,
            data={"account": request.user},
            journal=request.journal,
        )
        if orcid_affil_form.is_valid():
            new_affils.append(orcid_affil_form.save(commit=False))

    if request.method == "POST":
        form = forms.ConfirmDeleteForm(request.POST)
        if form.is_valid():
            request.user.affiliations.delete()
            for affil in new_affils:
                affil.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Affiliations updated."),
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_edit_profile"))

    template = "admin/core/affiliation_update_from_orcid.html"
    context = {
        "account": request.user,
        "form": form,
        "old_affils": request.user.affiliations,
        "new_affils": new_affils,
    }
    return render(request, template, context)


@has_journal
@login_required
def dashboard(request):
    """
    Displays a dashboard for authenticated users.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    template = "core/dashboard.html"
    new_proofing, active_proofing, completed_proofing = proofing_logic.get_tasks(
        request
    )
    (
        new_proofing_typesetting,
        active_proofing_typesetting,
        completed_proofing_typesetting,
    ) = proofing_logic.get_typesetting_tasks(request)
    section_editor_articles = review_models.EditorAssignment.objects.filter(
        editor=request.user,
        editor_type="section-editor",
        article__journal=request.journal,
    )

    # TODO: Move most of this to model logic.
    context = {
        "new_proofing": new_proofing.count(),
        "active_proofing": active_proofing.count(),
        "completed_proofing": completed_proofing.count(),
        "new_proofing_typesetting": new_proofing_typesetting.count(),
        "completed_proofing_typesetting": completed_proofing_typesetting.count(),
        "active_proofing_typesetting": active_proofing_typesetting.count(),
        "unassigned_articles_count": submission_models.Article.objects.filter(
            stage=submission_models.STAGE_UNASSIGNED, journal=request.journal
        ).count(),
        "assigned_articles_count": submission_models.Article.objects.filter(
            Q(stage=submission_models.STAGE_ASSIGNED)
            | Q(stage=submission_models.STAGE_UNDER_REVIEW)
            | Q(stage=submission_models.STAGE_UNDER_REVISION),
            journal=request.journal,
        ).count(),
        "editing_articles_count": submission_models.Article.objects.filter(
            Q(stage=submission_models.STAGE_EDITOR_COPYEDITING)
            | Q(stage=submission_models.STAGE_AUTHOR_COPYEDITING)
            | Q(stage=submission_models.STAGE_FINAL_COPYEDITING),
            journal=request.journal,
        ).count(),
        "production_articles_count": submission_models.Article.objects.filter(
            Q(stage=submission_models.STAGE_TYPESETTING), journal=request.journal
        ).count(),
        "proofing_articles_count": submission_models.Article.objects.filter(
            Q(stage=submission_models.STAGE_PROOFING), journal=request.journal
        ).count(),
        "prepub_articles_count": submission_models.Article.objects.filter(
            Q(stage=submission_models.STAGE_READY_FOR_PUBLICATION),
            journal=request.journal,
        ).count(),
        "is_editor": request.user.is_editor(request),
        "is_author": request.user.is_author(request),
        "is_reviewer": request.user.is_reviewer(request),
        "section_editor_articles": section_editor_articles,
        "active_submission_count": submission_models.Article.objects.filter(
            frozenauthor__author=request.user,
            journal=request.journal,
        )
        .exclude(stage=submission_models.STAGE_UNSUBMITTED)
        .count(),
        "in_progress_submission_count": submission_models.Article.objects.filter(
            owner=request.user,
            journal=request.journal,
            stage=submission_models.STAGE_UNSUBMITTED,
        ).count(),
        "assigned_articles_for_user_review_count": review_models.ReviewAssignment.objects.filter(
            Q(is_complete=False)
            & Q(reviewer=request.user)
            & Q(article__stage=submission_models.STAGE_UNDER_REVIEW)
            & Q(date_accepted__isnull=True),
            article__journal=request.journal,
        ).count(),
        "assigned_articles_for_user_review_accepted_count": review_models.ReviewAssignment.objects.filter(
            Q(is_complete=False)
            & Q(reviewer=request.user)
            & Q(article__stage=submission_models.STAGE_UNDER_REVIEW)
            & Q(date_accepted__isnull=False),
            article__journal=request.journal,
        ).count(),
        "assigned_articles_for_user_review_completed_count": review_models.ReviewAssignment.objects.filter(
            Q(is_complete=True)
            & Q(reviewer=request.user)
            & Q(date_declined__isnull=True),
            article__journal=request.journal,
        ).count(),
        "copyeditor_requests": copyedit_models.CopyeditAssignment.objects.filter(
            Q(copyeditor=request.user)
            & Q(decision__isnull=True)
            & Q(copyedit_reopened__isnull=True),
            article__journal=request.journal,
        ).count(),
        "copyeditor_accepted_requests": copyedit_models.CopyeditAssignment.objects.filter(
            Q(
                copyeditor=request.user,
                decision="accept",
                copyeditor_completed__isnull=True,
                article__journal=request.journal,
            )
            | Q(
                copyeditor=request.user,
                decision="accept",
                copyeditor_completed__isnull=False,
                article__journal=request.journal,
                copyedit_reopened__isnull=False,
                copyedit_reopened_complete__isnull=True,
            )
        ).count(),
        "copyeditor_completed_requests": copyedit_models.CopyeditAssignment.objects.filter(
            (Q(copyeditor=request.user) & Q(copyeditor_completed__isnull=False))
            | (
                Q(copyeditor=request.user)
                & Q(copyeditor_completed__isnull=False)
                & Q(copyedit_reopened_complete__isnull=False)
            ),
            article__journal=request.journal,
        ).count(),
        "typeset_tasks": production_models.TypesetTask.active_objects.filter(
            assignment__article__journal=request.journal,
            accepted__isnull=True,
            completed__isnull=True,
            typesetter=request.user,
        ).count(),
        "typeset_in_progress_tasks": production_models.TypesetTask.active_objects.filter(
            assignment__article__journal=request.journal,
            accepted__isnull=False,
            completed__isnull=True,
            typesetter=request.user,
        ).count(),
        "typeset_completed_tasks": production_models.TypesetTask.active_objects.filter(
            assignment__article__journal=request.journal,
            accepted__isnull=False,
            completed__isnull=False,
            typesetter=request.user,
        ).count(),
        "active_submissions": submission_models.Article.objects.filter(
            frozenauthor__author=request.user,
            journal=request.journal,
        )
        .exclude(
            stage__in=[
                submission_models.STAGE_UNSUBMITTED,
                submission_models.STAGE_PUBLISHED,
            ],
        )
        .order_by("-date_submitted"),
        "published_submissions": submission_models.Article.objects.filter(
            frozenauthor__author=request.user,
            journal=request.journal,
            stage=submission_models.STAGE_PUBLISHED,
        ).order_by("-date_published"),
        "progress_submissions": submission_models.Article.objects.filter(
            journal=request.journal,
            owner=request.user,
            stage=submission_models.STAGE_UNSUBMITTED,
        ).order_by("-date_started"),
        "workflow_elements": workflow.element_names(
            request.journal.workflow().elements.all()
        ),
        "workflow_element_url": request.GET.get("workflow_element_url", False),
    }

    return render(request, template, context)


@has_journal
@any_editor_user_required
def active_submissions(request):
    template = "core/active_submissions.html"

    active_submissions = (
        submission_models.Article.active_objects.exclude(
            stage=submission_models.STAGE_PUBLISHED,
        )
        .filter(journal=request.journal)
        .order_by("pk", "title")
    )

    if not request.user.is_editor(request) and request.user.is_section_editor(request):
        active_submissions = logic.filter_articles_to_editor_assigned(
            request, active_submissions
        )

    context = {
        "active_submissions": active_submissions,
        "sections": submission_models.Section.objects.filter(
            is_filterable=True, journal=request.journal
        ),
        "workflow_element_url": request.GET.get("workflow_element_url", False),
    }

    return render(request, template, context)


@has_journal
@any_editor_user_required
def active_submission_filter(request):
    articles = logic.build_submission_list(request)
    html = ""

    for article in articles:
        html = html + logic.create_html_snippet(
            "article", article, "elements/core/submission_list_element.html"
        )

    if not articles:
        html = "<p>There are no articles to display</p>"

    return HttpResponse(json.dumps({"status": 200, "html": html}))


@has_journal
@article_author_required
def dashboard_article(request, article_id):
    """
    Displays information about an article to its author only.
    :param request: HttpRequest object
    :param article_id: int, Article object primary key
    :return: HttpResponse object
    """
    article = get_object_or_404(
        submission_models.Article,
        pk=article_id,
        journal=request.journal,
    )

    template = "core/article.html"
    context = {
        "article": article,
    }

    return render(request, template, context)


@editor_user_required
def manager_index(request):
    """
    Displays the manager index if there is a journal, if not redirects the user to the press manager index.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    if not request.journal:
        from press import views as press_views

        return press_views.manager_index(request)

    template = "core/manager/index.html"

    support_message = logic.render_nested_setting(
        "support_contact_message_for_staff",
        "general",
        request,
        nested_settings=[("support_email", "general")],
    )

    context = {
        "published_articles": submission_models.Article.objects.filter(
            date_published__isnull=False,
            stage=submission_models.STAGE_PUBLISHED,
            journal=request.journal,
        ).select_related("section")[:25],
        "support_message": support_message,
    }
    return render(request, template, context)


@editor_user_required
def whats_new(request):
    """
    Displays the highlights of the current Janeway release for journal staff.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    template = "core/manager/whats_new.html"
    context = {
        "deprecated_workflow_elements": logic.deprecated_workflow_elements(
            request.journal
        ),
    }
    return render(request, template, context)


@staff_member_required
def flush_cache(request):
    """
    Flushes Django's cache
    :param request: HttpRequest object
    :return: HttpRedirect
    """
    cache.clear()
    messages.add_message(request, messages.SUCCESS, "Cache has been flushed.")

    return redirect(reverse("core_manager_index"))


@editor_user_required
def settings_index(request):
    """
    Displays a list of all settings objects.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    settings = models.Setting.objects.all().order_by("name")
    if not request.user.is_staff:
        settings = settings.filter(
            editable_by__in=request.user.roles_for_journal(request.journal)
        )

    template = "core/manager/settings/index.html"
    context = {
        "settings": settings,
    }

    return render(request, template, context)


@staff_member_required
def default_settings_index(request):
    """Proxy view for edit_setting allowing to edit defaults

    :param request: HttpRequest object
    :return: HttpResponse object
    """
    if request.journal:
        raise Http404()

    return settings_index(request)


@GET_language_override
@editor_user_required
@user_can_edit_setting
def edit_setting(request, setting_group, setting_name):
    """
    Allows a user to edit a setting. Fields are auto generated based on the setting.kind field
    :param request: HttpRequest object
    :param setting_group: string, SettingGroup.name
    :param setting_name: string, Setting.name
    :return: HttpResponse object
    """
    with translation.override(request.override_language):
        setting = models.Setting.objects.get(
            name=setting_name, group__name=setting_group
        )
        setting_value = setting_handler.get_setting(
            setting_group, setting_name, request.journal, default=False
        )

        edit_form = forms.EditKey(
            key_type=setting.types, value=setting_value.value if setting_value else None
        )

        if request.POST and "delete" in request.POST and setting_value:
            setting_value.delete()

            return redirect(reverse("core_settings_index"))

        if request.POST:
            edit_form = forms.EditKey(
                request.POST,
                key_type=setting.types,
            )
            if edit_form.is_valid():
                if request.FILES:
                    value = logic.handle_file(
                        request, setting_value, request.FILES["value"]
                    )

                # for JSON setting we should validate the JSON by attempting
                # to load the string.

                try:
                    setting_value = setting_handler.save_setting(
                        setting_group,
                        setting_name,
                        request.journal,
                        edit_form.cleaned_data.get("value"),
                    )
                except ValidationError as error:
                    messages.add_message(request, messages.ERROR, error)
                else:
                    cache.clear()

                return language_override_redirect(
                    request,
                    "core_edit_setting",
                    {"setting_group": setting_group, "setting_name": setting_name},
                )

        template = "core/manager/settings/edit_setting.html"
        context = {
            "setting": setting,
            "setting_value": setting_value,
            "group": setting.group,
            "edit_form": edit_form,
            "value": setting_value.value if setting_value else None,
        }
        return render(request, template, context)


@staff_member_required
def edit_default_setting(request, setting_group, setting_name):
    """Proxy view for edit_setting allowing editing the default value

    :param request: HttpRequest object
    :param setting_group: string, SettingGroup.name
    :param setting_name: string, Setting.name
    :return: HttpResponse object
    """
    return edit_setting(request, setting_group, setting_name)


@GET_language_override
@editor_user_required
def edit_settings_group(request, display_group):
    """
    Displays a group of settings on a page for editing. If there is no request.journal we are editing from the press
    and must set a temp request.journal and then unset it.
    :param request: HttpRequest object
    :param display_group: string, name of a group of settings
    :return: HttpResponse object
    """
    with translation.override(request.override_language):
        settings, setting_group = logic.get_settings_to_edit(
            display_group,
            request.journal,
            request.user,
        )
        edit_form = forms.GeneratedSettingForm(settings=settings)
        attr_form_object, attr_form, display_tabs, fire_redirect = (
            None,
            None,
            True,
            True,
        )

        if display_group == "journal":
            attr_form_object = forms.JournalAttributeForm
        elif display_group == "images":
            attr_form_object = forms.JournalImageForm
            display_tabs = False
        elif display_group == "article":
            attr_form_object = forms.JournalArticleForm
            display_tabs = False
        elif display_group == "styling":
            attr_form_object = forms.JournalStylingForm
            display_tabs = False
        elif display_group == "submission":
            attr_form_object = forms.JournalSubmissionForm

        if attr_form_object:
            attr_form = attr_form_object(instance=request.journal)

        if not settings and not attr_form_object:
            raise Http404

        if request.POST:
            edit_form = forms.GeneratedSettingForm(
                request.POST,
                settings=settings,
            )

            if edit_form.is_valid():
                edit_form.save(
                    group=setting_group,
                    journal=request.journal,
                )
            else:
                fire_redirect = False

            if attr_form_object and display_group != "images":
                attr_form = attr_form_object(
                    request.POST,
                    request.FILES,
                    instance=request.journal,
                )
                if attr_form.is_valid():
                    attr_form.save()
                else:
                    fire_redirect = False

            cache.clear()

            if fire_redirect:
                return language_override_redirect(
                    request,
                    "core_edit_settings_group",
                    {"display_group": display_group},
                )

        template = "admin/core/manager/settings/group.html"
        context = {
            "group": display_group,
            "settings_list": settings,
            "edit_form": edit_form,
            "attr_form": attr_form,
            "display_tabs": display_tabs,
        }

        return render(request, template, context)


@editor_user_required
def edit_plugin_settings_groups(
    request, plugin, setting_group_name, journal=None, title=None
):
    """
    Allows for editing a group of plugin settings
    :param request: HttpRequest object
    :param plugin: string, short name of a plugin
    :param setting_group_name: string, name of a group of settings
    :param journal: an optional argument, Journal object
    :param title: an optional argument, page title, string
    :return: HttpResponse object
    """
    if journal != "0":
        if not request.journal or int(journal) != request.journal.pk:
            raise Http404
        journal = request.journal
    elif request.user.is_staff:
        journal = None
    else:
        raise Http404

    from utils import models as utils_models

    plugin = get_object_or_404(utils_models.Plugin, name=plugin)

    module_name = "{0}.{1}.plugin_settings".format("plugins", plugin.name)
    plugin_settings = import_module(module_name)
    manager_url = getattr(plugin_settings, "MANAGER_URL", "")
    # Plugins must list the functions this view may call.
    if setting_group_name not in getattr(plugin_settings, "SETTINGS_GROUPS", ()):
        raise Http404
    settings = getattr(plugin_settings, setting_group_name)()

    if not settings:
        raise Http404

    edit_form = forms.GeneratedPluginSettingForm(settings=settings)

    if request.POST:
        edit_form = forms.GeneratedPluginSettingForm(request.POST, settings=settings)

        if edit_form.is_valid():
            edit_form.save(plugin=plugin, journal=journal)
            cache.clear()

            return redirect(reverse(request.GET["return"]))

    if not title:
        title = plugin.best_name()

    template = "core/manager/settings/plugin.html"
    context = {
        "plugin": plugin,
        "settings": settings,
        "edit_form": edit_form,
        "title": title,
        "manager_url": manager_url,
    }

    return render(request, template, context)


@editor_user_required
def roles(request):
    """
    Displays a list of the journal roles
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    template = "core/manager/roles/roles.html"

    roles = models.Role.objects.all().exclude(slug="reader")
    for role in roles:
        role.user_count = request.journal.users_with_role_count(role.slug)

    context = {
        "roles": roles,
    }

    return render(request, template, context)


@editor_user_required
def role(request, slug):
    """
    Displays details of a single role.
    :param request: HttpRequest object
    :param slug: string, matches Role.slug
    :return: HttpResponse object
    """
    role_obj = get_object_or_404(models.Role, slug=slug)

    account_roles = models.AccountRole.objects.filter(
        journal=request.journal,
        role=role_obj,
    ).select_related(
        "user",
        "journal",
    )

    # Grab additional context for the reviewer page.
    if slug == "reviewer":
        account_roles = (
            account_roles.filter(
                user__is_active=True,
            )
            .prefetch_related(
                "user__interest",
            )
            .annotate(
                total_assignments=Count(
                    "user__reviewer",
                    filter=Q(user__reviewer__article__journal=request.journal),
                ),
                last_completed_review=Subquery(
                    review_models.ReviewAssignment.completed_reviews.filter(
                        article__journal=request.journal,
                        reviewer=OuterRef("user__pk"),
                    )
                    .order_by("-date_complete")
                    .values("date_complete")[:1]
                ),
                average_score=Subquery(
                    review_models.ReviewerRating.objects.filter(
                        assignment__reviewer=OuterRef("user__pk")
                    )
                    .values("assignment__reviewer")
                    .annotate(avg_score=Avg("rating"))
                    .values("avg_score")[:1]
                ),
            )
        )

    template = "core/manager/roles/role.html"
    context = {"role": role_obj, "account_roles": account_roles}

    return render(request, template, context)


@require_POST
@editor_user_required
def role_action(request, slug, user_id, action):
    """
    Either adds or removes a user from a role depending on the action supplied.
    :param request: HttpRequest object
    :param slug: string, matches Roles.slug
    :param user_id: Account object PK
    :param action: string, either 'add' or 'remove'
    :return: HttpResponse object
    """
    user = get_object_or_404(models.Account, pk=user_id)
    role_obj = get_object_or_404(models.Role, slug=slug)

    if not security_logic.can_grant_role(request.user, slug, request.journal):
        raise PermissionDenied

    if action == "add":
        user.add_account_role(role_slug=slug, journal=request.journal)
    elif action == "remove":
        user.remove_account_role(role_slug=slug, journal=request.journal)

    user.save()

    return redirect(reverse("core_manager_role", kwargs={"slug": role_obj.slug}))


@editor_user_required
def users(request):
    """
    Displays a list of users, allows multiple users to be added to a role.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    if request.POST:
        users = request.POST.getlist("users")
        role = request.POST.get("role")
        logic.handle_add_users_to_role(users, role, request)
        return redirect(reverse("core_manager_users"))

    template = "core/manager/users/index.html"
    context = {
        "users": request.journal.journal_users(objects=True),
        "roles": models.Role.objects.all().order_by(("name")),
    }
    return render(request, template, context)


@editor_user_required
def add_user(request):
    """
    Allows an editor or staff member
    to create a new user account.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    form = forms.EditAccountForm()
    registration_form = forms.AdminUserForm(active="add", request=request)
    next_url = request.GET.get("return", None) or request.GET.get("next", None)
    role = request.GET.get("role", None)

    if request.POST:
        registration_form = forms.AdminUserForm(
            request.POST, active="add", request=request
        )

        if registration_form.is_valid():
            new_user = registration_form.save()
            # Every new user is given the author role
            if request.journal:
                new_user.add_account_role("author", request.journal)

            if (
                role
                and request.journal
                and security_logic.can_grant_role(request.user, role, request.journal)
            ):
                new_user.add_account_role(role, request.journal)

            form = forms.EditAccountForm(request.POST, request.FILES, instance=new_user)

            if form.is_valid():
                account = form.save()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    _("User account created for %(name)s (%(email)s)")
                    % {
                        "name": account.full_name(),
                        "email": account.email,
                    },
                )

                if next_url:
                    return redirect(next_url)
                else:
                    return redirect(reverse("core_manager_users"))

        else:
            # If the registration form is not valid,
            # we need to add post data to the Edit form for display.
            form = forms.EditAccountForm(request.POST)

    template = "core/manager/users/edit.html"
    context = {
        "form": form,
        "registration_form": registration_form,
        "active": "add",
    }
    return render(request, template, context)


@editor_user_required
def user_edit(request, user_id):
    """
    Allows an editor or staff member
    to edit an existing user account.
    :param request: HttpRequest object
    :param user_id: Account object PK
    :return: HttpResponse object
    """
    user = get_object_or_404(models.Account, pk=user_id)
    if not security_logic.check_hierarchy(request.user, user, request.journal):
        deny_access(request, "You cannot edit this account.")
    if not request.user.is_staff and not (
        request.journal
        and models.AccountRole.objects.filter(
            user=user,
            journal=request.journal,
        ).exists()
    ):
        deny_access(request, "You cannot edit this account.")
    form = forms.EditAccountForm(instance=user)
    registration_form = forms.AdminUserForm(instance=user, request=request)
    next_url = request.GET.get("next", "")

    if request.POST and "remove_orcid" in request.POST:
        if not request.user.is_staff:
            raise PermissionDenied("Only staff can remove another user's ORCID iD.")
        user.remove_orcid()
        messages.add_message(
            request,
            messages.SUCCESS,
            "ORCID iD removed from account.",
        )
        return redirect(request.get_full_path())

    if request.POST:
        form = forms.EditAccountForm(request.POST, request.FILES, instance=user)
        registration_form = forms.AdminUserForm(
            request.POST, instance=user, request=request
        )

        if form.is_valid() and registration_form.is_valid():
            registration_form.save()
            form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                "User account updated.",
            )

            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_manager_users"))

    template = "core/manager/users/edit.html"
    context = {
        "user_to_edit": user,
        "form": form,
        "registration_form": registration_form,
        "active": "update",
    }
    return render(request, template, context)


@staff_member_required
def inactive_users(request):
    """
    Displays a list of inactive user accounts.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    user_list = models.Account.objects.filter(is_active=False)

    template = "core/manager/users/inactive.html"
    context = {
        "users": user_list,
    }

    return render(request, template, context)


@staff_member_required
def logged_in_users(request):
    """
    Gets a list of authenticated users whose sessions have not expired yet.
    :param request: django request object
    :return: contextualised django template
    """
    sessions = Session.objects.filter(expire_date__gte=timezone.now())
    user_id_list = list()

    for session in sessions:
        data = session.get_decoded()
        user_id_list.append(data.get("_auth_user_id", None))

    users = models.Account.objects.filter(id__in=user_id_list)

    template = "core/manager/users/logged_in_users.html"
    context = {
        "users": users,
    }

    return render(request, template, context)


@editor_user_required
def user_history(request, user_id):
    """
    Displays a user's editorial history.
    :param request: django HTTPRequest object
    :param user_id: core.User primary key
    :return: a rendered template
    """

    user = get_object_or_404(models.Account, pk=user_id)
    # Leave out emails about another journal or its articles.
    article_type = ContentType.objects.get_for_model(submission_models.Article)
    journal_type = ContentType.objects.get_for_model(journal_models.Journal)
    log_entries = (
        util_models.LogEntry.objects.filter(
            is_email=True,
            addressee__email__iexact=user.email,
        )
        .filter(
            Q(
                content_type=article_type,
                object_id__in=submission_models.Article.objects.filter(
                    journal=request.journal,
                ).values("pk"),
            )
            | Q(
                content_type=journal_type,
                object_id=getattr(request.journal, "pk", None),
            )
            | ~Q(content_type__in=[article_type, journal_type])
        )
        .distinct()
    )

    template = "core/manager/users/history.html"
    context = {
        "user": user,
        "copyedit_assignments": copyedit_models.CopyeditAssignment.objects.filter(
            copyeditor=user,
            article__journal=request.journal,
        ),
        "log_entries": log_entries,
        "publications": submission_models.Article.objects.filter(
            frozenauthor__author=user,
            journal=request.journal,
            stage=submission_models.STAGE_PUBLISHED,
            date_published__isnull=False,
        ).order_by("-date_published"),
        "review_assignments": review_models.ReviewAssignment.objects.filter(
            reviewer=user,
            article__journal=request.journal,
        ),
        "stages": {
            "STAGE_UNSUBMITTED": submission_models.STAGE_UNSUBMITTED,
        },
        "submissions": submission_models.Article.objects.filter(
            frozenauthor__author=user,
            journal=request.journal,
        )
        .exclude(
            stage=submission_models.STAGE_PUBLISHED,
        )
        .order_by("-date_started"),
    }

    return render(request, template, context)


@editor_user_required
def enrol_users(request):
    user_search = []
    first_name = request.GET.get("first_name", "")
    last_name = request.GET.get("last_name", "")
    email = request.GET.get("email", "")
    assignable_roles = models.Role.objects.exclude(
        slug__in=["reader"],
    ).order_by(("name"))

    # if the current user is not staff, exclude the journal-manager role.
    if not request.user.is_staff:
        assignable_roles = assignable_roles.exclude(
            slug="journal-manager",
        )

    if first_name or last_name or email:
        filters = {}
        if first_name and len(first_name) >= 2:
            filters["first_name__icontains"] = first_name
        if last_name and len(last_name) >= 2:
            filters["last_name__icontains"] = last_name
        if email and len(email) >= 2:
            filters["email__icontains"] = email

        user_search = core_models.Account.objects.filter(**filters)

    template = "core/manager/users/enrol_users.html"
    context = {
        "user_search": user_search,
        "roles": assignable_roles,
        "first_name": first_name,
        "last_name": last_name,
        "email": email,
        "return": request.GET.get("return"),
        "reader": models.Role.objects.get(slug="reader"),
    }
    return render(request, template, context)


@editor_user_required
def settings_home(request):
    # this should return a context containing:
    # 1. An excluded list of homepage items
    # 2. A list of active homepage items

    active_elements = models.HomepageElement.objects.filter(
        content_type=request.model_content_type,
        object_id=request.site_type.pk,
        active=True,
    )
    active_pks = [f.pk for f in active_elements.all()]

    if request.press and not request.journal:
        elements = models.HomepageElement.objects.filter(
            content_type=request.model_content_type,
            object_id=request.site_type.pk,
            available_to_press=True,
        ).exclude(pk__in=active_pks)
    else:
        elements = models.HomepageElement.objects.filter(
            content_type=request.model_content_type, object_id=request.site_type.pk
        ).exclude(pk__in=active_pks)

    if "add" in request.POST:
        element_id = request.POST.get("add")
        homepage_element = get_object_or_404(
            models.HomepageElement,
            pk=element_id,
            content_type=request.model_content_type,
            object_id=request.site_type.pk,
        )
        if (
            homepage_element.name == "Carousel"
            and request.journal
            and not request.journal.default_large_image
        ):
            messages.add_message(
                request,
                messages.WARNING,
                "You cannot enable the carousel until you add a default"
                "large image file.",
            )
        else:
            homepage_element.active = True
            homepage_element.save()

        return redirect(reverse("home_settings_index"))

    if "delete" in request.POST:
        element_id = request.POST.get("delete")
        homepage_element = get_object_or_404(
            models.HomepageElement,
            pk=element_id,
            content_type=request.model_content_type,
            object_id=request.site_type.pk,
        )

        homepage_element.active = False
        homepage_element.save()

        return redirect(reverse("home_settings_index"))

    template = "core/manager/settings/index_home.html"
    context = {
        "active_elements": active_elements,
        "elements": elements,
    }

    return render(request, template, context)


@editor_user_required
def journal_home_order(request):
    """
    Allows the re-ordering of homepage elements
    :param request: HttpRequest object
    :return: HttpResponse
    """
    if request.POST:
        ids = request.POST.getlist("element[]")
        ids = [int(_id) for _id in ids]

        for he in models.HomepageElement.objects.filter(
            content_type=request.model_content_type,
            object_id=request.site_type.pk,
            active=True,
        ):
            he.sequence = ids.index(he.pk)
            he.save()

    return HttpResponse("Thanks")


@editor_user_required
def article_images(request):
    """
    Displays a list of articles for editing their images.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    articles = submission_models.Article.objects.filter(journal=request.journal)

    template = "core/manager/images/articles.html"
    context = {
        "articles": articles,
    }

    return render(request, template, context)


@editor_user_required
def article_image_edit(request, article_pk):
    """
    Displays the images an article has and allows a user to upload new images for display. Resizes these images for
    best fit.
    :param request: HttpRequest object
    :param article_pk: Article object PK
    :return: HttpResponse object
    """
    article = get_object_or_404(
        submission_models.Article, pk=article_pk, journal=request.journal
    )
    article_meta_image_form = forms.ArticleMetaImageForm(instance=article)

    if "delete" in request.POST:
        delete_id = request.POST.get("delete")
        file_to_delete = get_object_or_404(
            models.File, pk=delete_id, article_id=article_pk
        )
        article_files = [article.thumbnail_image_file, article.large_image_file]

        if (
            file_to_delete in article_files
            and request.user.is_staff
            or request.user == file_to_delete.owner
        ):
            file_to_delete.delete()

        return redirect(
            reverse("core_article_image_edit", kwargs={"article_pk": article.pk})
        )

    if request.POST and request.FILES and "large" in request.POST:
        uploaded_file = request.FILES.get("image_file")
        logic.handle_article_large_image_file(uploaded_file, article, request)

    elif request.POST and request.FILES and "thumb" in request.POST:
        uploaded_file = request.FILES.get("image_file")
        logic.handle_article_thumb_image_file(uploaded_file, article, request)

    elif request.POST and request.FILES and "meta" in request.POST:
        article.unlink_meta_file()
        article_meta_image_form = forms.ArticleMetaImageForm(
            request.POST, request.FILES, instance=article
        )
        if article_meta_image_form.is_valid():
            article_meta_image_form.save()

    if request.POST:
        flush_cache(request)
        return redirect(
            reverse("core_article_image_edit", kwargs={"article_pk": article.pk})
        )

    template = "core/manager/images/article_image.html"
    context = {
        "article": article,
        "article_meta_image_form": article_meta_image_form,
    }

    return render(request, template, context)


@editor_user_required
def contact_people(request):
    """
    See the list of ContactPerson objects,
    and delete individual ContactPerson records.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    contact_people = request.site_type.contact_people

    if "delete" in request.POST:
        contact_id = request.POST.get("delete")
        contact_person = get_object_or_404(
            models.ContactPerson,
            pk=contact_id,
            content_type=request.model_content_type,
            object_id=request.site_type.pk,
        )
        contact_person.delete()
        return redirect(reverse("core_contact_people"))

    template = "core/manager/contacts/index.html"
    context = {
        "contacts": contact_people,
    }
    return render(request, template, context)


@editor_user_required
@GET_language_override
def contact_person_create(request, account_id):
    """
    Create a new ContactPerson with the selected account.
    :param request: HttpRequest object
    :param contact_id: Contact object PK
    :return: HttpResponse object
    """
    next_url = request.GET.get("next", "")
    account = get_object_or_404(models.Account, pk=account_id)
    contact_people = request.site_type.contact_people
    with translation.override(request.override_language):
        form = forms.ContactPersonForm(
            next_sequence=request.site_type.next_contact_order(),
        )

        if request.POST:
            form = forms.ContactPersonForm(request.POST)
            if form.is_valid():
                contact_person = form.save(commit=False)
                contact_person.account = account
                contact_person.content_type = request.model_content_type
                contact_person.object_id = request.site_type.pk
                contact_person.save()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    _("Contact person added: %(contact_person)s")
                    % {"contact_person": contact_person},
                )

                if next_url:
                    return redirect(next_url)
                else:
                    return redirect(reverse("core_contact_people"))

    template = "core/manager/contacts/contact_person_form.html"
    context = {
        "account": account,
        "contact_people": contact_people,
        "form": form,
    }
    return render(request, template, context)


@editor_user_required
@GET_language_override
def contact_person_update(request, contact_person_id):
    """
    Allows for editing of existing Contact objects
    :param request: HttpRequest object
    :param contact_id: Contact object PK
    :return: HttpResponse object
    """
    next_url = request.GET.get("next", "")
    contact_person = get_object_or_404(
        models.ContactPerson,
        pk=contact_person_id,
        content_type=request.model_content_type,
        object_id=request.site_type.pk,
    )
    contact_people = request.site_type.contact_people
    with translation.override(request.override_language):
        form = forms.ContactPersonForm(instance=contact_person)
        if request.POST:
            form = forms.ContactPersonForm(
                request.POST,
                instance=contact_person,
            )
            if form.is_valid():
                contact_person = form.save()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    _("Contact person updated: %(contact_person)s")
                    % {"contact_person": contact_person},
                )
                if next_url:
                    return redirect(next_url)
                else:
                    return redirect(reverse("core_contact_people"))

    template = "core/manager/contacts/contact_person_form.html"
    context = {
        "form": form,
        "contact_person": contact_person,
        "contact_people": contact_people,
        "account": contact_person.account,
    }

    return render(request, template, context)


@login_required
def contact_person_delete(request, contact_person_id):
    """
    Allows a staff member or editor to remove a contact person.
    """

    next_url = request.GET.get("next", "")
    contact_person = get_object_or_404(
        models.ContactPerson,
        pk=contact_person_id,
        content_type=request.model_content_type,
        object_id=request.site_type.pk,
    )
    contact_people = request.site_type.contact_people
    form = forms.ConfirmDeleteForm()

    if request.method == "POST":
        form = forms.ConfirmDeleteForm(request.POST)
        if form.is_valid():
            contact_person.delete()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Contact person removed: %(contact_person)s")
                % {"contact_person": contact_person},
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_contact_people"))

    template = "admin/core/manager/contacts/confirm_remove.html"
    context = {
        "account": contact_person.account,
        "form": form,
        "thing_to_delete": contact_person,
        "contact_person": contact_person,
        "contact_people": contact_people,
    }
    return render(request, template, context)


@editor_user_required
@require_POST
def contact_people_reorder(request):
    """
    Reorders the ContactPerson list, posted via AJAX.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    if request.POST:
        ids = request.POST.getlist("contact[]")
        ids = [int(_id) for _id in ids]

        for contact_person in request.site_type.contact_people:
            contact_person.sequence = ids.index(contact_person.pk) + 1
            contact_person.save()

    return HttpResponse("Thanks")


@editor_user_required
@GET_language_override
def editorial_team(request):
    """
    Displays a list of EditorialGroup objects, allows them to be deleted and created,
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    with translation.override(request.override_language):
        editorial_groups = models.EditorialGroup.objects.filter(
            journal=request.journal,
        )
        settings, setting_group = logic.get_settings_to_edit(
            "editorial",
            request.journal,
            request.user,
        )
        edit_form = forms.GeneratedSettingForm(settings=settings)
        if request.POST:
            if "save" in request.POST:
                edit_form = forms.GeneratedSettingForm(
                    request.POST,
                    settings=settings,
                )

                if edit_form.is_valid():
                    edit_form.save(
                        group=setting_group,
                        journal=request.journal,
                    )
                    # clear cache to ensure changes display immediately
                    clear_cache()
                    return language_override_redirect(
                        request,
                        "core_editorial_team",
                        kwargs={},
                    )

        if "delete" in request.POST:
            delete_id = request.POST.get("delete")
            group = get_object_or_404(
                models.EditorialGroup, pk=delete_id, journal=request.journal
            )
            group.delete()
            return redirect(reverse("core_editorial_team"))

        template = "core/manager/editorial/index.html"
        context = {
            "editorial_groups": editorial_groups,
            "edit_form": edit_form,
        }

        return render(request, template, context)


@editor_user_required
@GET_language_override
def edit_editorial_group(request, group_id=None):
    """
    Allows editors to edit existing EditorialGroup objects
    :param request: HttpRequest object
    :param group_id: EditorialGroup object PK
    :return: HttpResponse object
    """
    with translation.override(request.override_language):
        if group_id:
            group = get_object_or_404(
                models.EditorialGroup,
                pk=group_id,
                journal=request.journal,
                press=request.press,
            )
            form = forms.EditorialGroupForm(
                instance=group,
            )
        else:
            group = None
            try:
                next_sequence = request.journal.next_group_order()
            except AttributeError:
                next_sequence = request.press.next_group_order()
            form = forms.EditorialGroupForm(next_sequence=next_sequence)

        if request.POST:
            form = forms.EditorialGroupForm(request.POST, instance=group)
            if form.is_valid():
                if group:
                    group = form.save()
                else:
                    group = form.save(commit=False)
                    group.journal = request.journal
                    group.press = request.press
                    group.save()

                return language_override_redirect(
                    request,
                    "core_edit_editorial_team",
                    {"group_id": group.pk},
                )

    template = "core/manager/editorial/manage_group.html"
    context = {
        "group": group,
        "form": form,
    }

    return render(request, template, context)


@editor_user_required
def add_member_to_group(request, group_id, user_id=None):
    """
    Displays a list of users that are eligible to be added to an Editorial
    Group and displays those already in said
    group. Members can also be removed from Groups.
    :param request: HttpRequest object
    :param group_id: EditorialGroup object PK
    :param user_id: Account object PK, optional
    :return:
    """
    group = get_object_or_404(
        models.EditorialGroup, pk=group_id, journal=request.journal
    )
    journal_users = request.journal.journal_users(objects=True)
    members = [member.user for member in group.editorialgroupmember_set.all()]

    # Drop users thagit t are in both lists.
    user_list = list(set(journal_users) ^ set(members))

    if "delete" in request.POST:
        delete_id = request.POST.get("delete")
        membership = get_object_or_404(
            models.EditorialGroupMember, pk=delete_id, group=group
        )
        membership.delete()
        return redirect(
            reverse("core_editorial_member_to_group", kwargs={"group_id": group.pk})
        )

    if user_id:
        user_to_add = get_object_or_404(models.Account, pk=user_id)
        if user_to_add not in members:
            models.EditorialGroupMember.objects.create(
                group=group, user=user_to_add, sequence=group.next_member_sequence()
            )
        return redirect(
            reverse("core_editorial_member_to_group", kwargs={"group_id": group.pk})
        )

    template = "core/manager/editorial/add_member.html"
    context = {
        "group": group,
        "users": user_list,
    }

    return render(request, template, context)


@editor_user_required
def plugin_list(request):
    """
    Fetches a list of plugins and fetching their manager urls.
    :param request: HttpRequest object
    :return: HttpResponse object
    """

    plugin_list = list()
    failed_to_load = []

    if request.journal:
        plugins = util_models.Plugin.objects.filter(
            enabled=True,
            homepage_element=False,
        )
    else:
        plugins = util_models.Plugin.objects.filter(
            enabled=True,
            press_wide=True,
            homepage_element=False,
        )

    for plugin in plugins:
        try:
            module_name = "{0}.{1}.plugin_settings".format("plugins", plugin.name)
            plugin_settings = import_module(module_name)
            manager_url = getattr(plugin_settings, "MANAGER_URL", "")
            if manager_url:
                reverse(manager_url)
            plugin_list.append(
                {
                    "model": plugin,
                    "manager_url": manager_url,
                    "settings": plugin_settings,
                },
            )
        except (ImportError, NoReverseMatch) as e:
            failed_to_load.append({"plugin": plugin, "error": str(e)})
            logger.error("Importing plugin %s failed: %s" % (plugin, e))
            logger.exception(e)

    plugin_list.sort(
        key=lambda p: (
            getattr(p["settings"], "DISPLAY_NAME", None)
            or getattr(p["settings"], "PLUGIN_NAME", "")
        ).lower()
    )

    template = "core/manager/plugins.html"
    context = {
        "plugins": plugin_list,
        "failed_to_load": failed_to_load,
    }

    return render(request, template, context)


@editor_user_required
def editorial_ordering(request, type_to_order, group_id=None):
    """
    Allows for drag and drop reordering of an editorialgroup
    :param request: HttpRequest object
    :param type_to_order: string, either 'group', 'sections', or 'member'
    :param group_id: EditorialGroup PK, optional
    :return: HttpRespons eobject
    """
    if type_to_order == "group":
        ids = request.POST.getlist("group[]")
        objects = models.EditorialGroup.objects.filter(journal=request.journal)
    elif type_to_order == "sections":
        ids = request.POST.getlist("section[]")
        objects = submission_models.Section.objects.filter(journal=request.journal)
    else:
        group = get_object_or_404(
            models.EditorialGroup, pk=group_id, journal=request.journal
        )
        ids = request.POST.getlist("member[]")
        objects = models.EditorialGroupMember.objects.filter(group=group)

    ids = [int(_id) for _id in ids]

    for _object in objects:
        _object.sequence = ids.index(_object.pk)
        _object.save()

    return HttpResponse("Thanks")


@has_journal
@editor_user_required
def kanban(request):
    """
    Displays lists of articles grouped by stage.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    unassigned_articles = submission_models.Article.objects.filter(
        Q(stage=submission_models.STAGE_UNASSIGNED), journal=request.journal
    ).order_by("-date_submitted")

    in_review = submission_models.Article.objects.filter(
        Q(stage=submission_models.STAGE_ASSIGNED)
        | Q(stage=submission_models.STAGE_UNDER_REVIEW)
        | Q(stage=submission_models.STAGE_UNDER_REVISION),
        journal=request.journal,
    ).order_by("-date_submitted")

    copyediting = submission_models.Article.objects.filter(
        Q(stage=submission_models.STAGE_ACCEPTED)
        | Q(stage__in=submission_models.COPYEDITING_STAGES),
        journal=request.journal,
    ).order_by("-date_submitted")

    assigned_table = production_models.ProductionAssignment.objects.filter(
        article__journal=request.journal
    )
    assigned = [assignment.article.pk for assignment in assigned_table]

    prod_articles = submission_models.Article.objects.filter(
        stage=submission_models.STAGE_TYPESETTING, journal=request.journal
    )
    assigned_articles = submission_models.Article.objects.filter(pk__in=assigned)

    proofing_assigned_table = proofing_models.ProofingAssignment.objects.filter(
        article__journal=request.journal,
    )
    proofing_assigned = [
        assignment.article.pk for assignment in proofing_assigned_table
    ]

    proof_articles = submission_models.Article.objects.filter(
        stage=submission_models.STAGE_PROOFING, journal=request.journal
    )
    proof_assigned_articles = submission_models.Article.objects.filter(
        pk__in=proofing_assigned,
    )
    typesetting_articles = submission_models.Article.objects.filter(
        stage=submission_models.STAGE_TYPESETTING_PLUGIN,
        journal=request.journal,
    )

    prepub = submission_models.Article.objects.filter(
        Q(stage=submission_models.STAGE_READY_FOR_PUBLICATION),
        journal=request.journal,
    ).order_by("-date_submitted")

    articles_in_workflow_plugins = workflow.articles_in_workflow_plugins(request)

    context = {
        "unassigned_articles": unassigned_articles,
        "in_review": in_review,
        "copyediting": copyediting,
        "production": prod_articles,
        "production_assigned": assigned_articles,
        "proofing": proof_articles,
        "proofing_assigned": proof_assigned_articles,
        "typesetting": typesetting_articles,
        "prepubs": prepub,
        "articles_in_workflow_plugins": articles_in_workflow_plugins,
        "workflow": request.journal.workflow(),
    }

    template = "core/kanban.html"

    return render(request, template, context)


@editor_user_required
def delete_note(request, article_id, note_id):
    """
    Deletes Note objects
    :param request: HttpRequest object
    :param article_id: Article object PK
    :param note_id: Note object PK
    :return:
    """
    note = get_object_or_404(
        submission_models.Note,
        pk=note_id,
        article__pk=article_id,
        article__journal=request.journal,
    )
    note.delete()

    url = reverse("kanban_home")

    return redirect("{0}?article_id={1}".format(url, article_id))


@staff_member_required
def manage_notifications(request, notification_id=None):
    notifications = journal_models.Notifications.objects.filter(journal=request.journal)
    notification = None
    form = forms.NotificationForm()

    if notification_id:
        notification = get_object_or_404(
            journal_models.Notifications, pk=notification_id
        )
        form = forms.NotificationForm(instance=notification)

    if request.POST:
        if "delete" in request.POST:
            delete_id = request.POST.get("delete")
            notification_to_delete = get_object_or_404(
                journal_models.Notifications, pk=delete_id
            )
            notification_to_delete.delete()
            return redirect(reverse("core_manager_notifications"))

        if notification:
            form = forms.NotificationForm(request.POST, instance=notification)
        else:
            form = forms.NotificationForm(request.POST)

        if form.is_valid():
            save_notification = form.save(commit=False)
            save_notification.journal = request.journal
            save_notification.save()

            return redirect(reverse("core_manager_notifications"))

    template = "core/manager/notifications/manage_notifications.html"
    context = {
        "notifications": notifications,
        "notification": notification,
        "form": form,
    }

    return render(request, template, context)


@editor_user_required
def email_templates(request):
    """
    Displays a list of email templates
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    template_list = (
        (setting, "subject_%s" % setting.name)
        for setting in models.Setting.objects.filter(group__name="email")
    )

    template = "core/manager/email/email_templates.html"
    context = {
        "template_list": template_list,
    }

    return render(request, template, context)


@role_can_access("sections")
def section_list(request):
    """
    Displays a list of the journals sections.
    :praram request: HttpRequest object
    :return: HttpResponse
    """
    section_objects = submission_models.Section.objects.filter(
        journal=request.journal,
    )

    if request.POST and "delete" in request.POST:
        section_id = request.POST.get("delete")
        section_to_delete = get_object_or_404(section_objects, pk=section_id)

        if section_to_delete.article_count():
            messages.add_message(
                request,
                messages.WARNING,
                _(
                    "You cannot remove a section that contains articles. Remove articles"
                    " from the section if you want to delete it."
                ),
            )
        else:
            section_to_delete.delete()
        return redirect(reverse("core_manager_sections"))

    template = "core/manager/sections/section_list.html"
    context = {
        "section_objects": section_objects,
    }
    return render(request, template, context)


@role_can_access("sections")
@GET_language_override
def manage_section(request, section_id=None):
    """
    Displays a list of sections, allows them to be added, edited and deleted.
    :param request: HttpRequest object
    :param section_id: Section object PK, optional
    :return: HttpResponse object
    """
    with translation.override(request.override_language):
        section = (
            get_object_or_404(
                submission_models.Section, pk=section_id, journal=request.journal
            )
            if section_id
            else None
        )
        sections = submission_models.Section.objects.filter(journal=request.journal)

        if section:
            form = forms.SectionForm(instance=section, request=request)
        else:
            form = forms.SectionForm(request=request)

        if request.POST:
            if section:
                form = forms.SectionForm(
                    request.POST, instance=section, request=request
                )
            else:
                form = forms.SectionForm(request.POST, request=request)

            if form.is_valid():
                form_section = form.save(commit=False)
                form_section.journal = request.journal
                form_section.save()
                form.save_m2m()

            return language_override_redirect(
                request,
                "core_manager_section",
                {"section_id": section.pk if section else form_section.pk},
            )

        template = "core/manager/sections/manage_section.html"
        context = {
            "sections": sections,
            "section": section,
            "form": form,
        }
    return render(request, template, context)


@role_can_access("sections")
def section_articles(request, section_id):
    """
    Displays a list of articles in a given section.
    """
    section = get_object_or_404(
        submission_models.Section,
        pk=section_id,
        journal=request.journal,
    )
    template = "core/manager/sections/section_articles.html"
    context = {
        "section": section,
    }
    return render(request, template, context)


@role_can_access("topics")
def topic_list(request):
    """
    Displays a list of the journal's topics.
    :param request: HttpRequest object
    :return: HttpResponse
    """
    topics = journal_models.Topic.objects.filter(
        journal=request.journal,
    )

    template = "core/manager/topics/topic_list.html"
    context = {
        "topics": topics,
    }
    return render(request, template, context)


@role_can_access("topics")
def topic_articles(request, topic_id):
    """
    Lists the articles of a topic. Moving or removing them is handled by
    partial_views.topic_articles_update.
    :param request: HttpRequest object
    :param topic_id: Topic object PK
    :return: HttpResponse
    """
    topic = get_object_or_404(
        journal_models.Topic,
        id=topic_id,
        journal=request.journal,
    )
    other_topics = journal_models.Topic.objects.filter(
        journal=request.journal,
    ).exclude(pk=topic.pk)

    template = "core/manager/topics/topic_articles.html"
    context = {
        "topic": topic,
        "other_topics": other_topics,
    }
    return render(request, template, context)


@editor_user_required
def pinned_articles(request):
    """
    Allows an Editor to pin articles to the top of the article page.
    :param request: HttpRequest object
    """
    pinned_articles = journal_models.PinnedArticle.objects.filter(
        journal=request.journal
    )
    published_articles = logic.get_unpinned_articles(request, pinned_articles)

    if request.POST:
        if "pin" in request.POST:
            article_id = request.POST.get("pin")
            article = get_object_or_404(
                submission_models.Article, pk=article_id, journal=request.journal
            )
            journal_models.PinnedArticle.objects.create(
                article=article,
                journal=request.journal,
                sequence=request.journal.next_pa_seq(),
            )
            messages.add_message(request, messages.INFO, "Article pinned.")

        if "unpin" in request.POST:
            article_id = request.POST.get("unpin")
            pinned_article = get_object_or_404(
                journal_models.PinnedArticle, journal=request.journal, pk=article_id
            )
            pinned_article.delete()
            messages.add_message(request, messages.INFO, "Article unpinned.")

        if "orders[]" in request.POST:
            logic.order_pinned_articles(request, pinned_articles)

        return redirect(reverse("core_pinned_articles"))

    template = "core/manager/pinned_articles.html"
    context = {
        "pinned_articles": pinned_articles,
        "published_articles": published_articles,
    }

    return render(request, template, context)


@has_journal
@staff_member_required
def journal_workflow(request):
    """
    Allows a staff member to setup workflows.
    :param request: django request object
    :return: template contextualised
    """
    journal_workflow, created = models.Workflow.objects.get_or_create(
        journal=request.journal
    )

    if created:
        workflow.create_default_workflow(request.journal)

    available_elements = logic.get_available_elements(journal_workflow)

    if request.POST:
        if "element_name" in request.POST:
            element_name = request.POST.get("element_name")
            element = logic.handle_element_post(journal_workflow, element_name, request)
            if element:
                journal_workflow.elements.add(element)
                messages.add_message(request, messages.SUCCESS, "Element added.")
            else:
                messages.add_message(request, messages.WARNING, "Element not found.")

        if "delete" in request.POST:
            delete_id = request.POST.get("delete")
            delete_element = get_object_or_404(
                models.WorkflowElement, journal=request.journal, pk=delete_id
            )
            workflow.remove_element(request, journal_workflow, delete_element)

        return redirect(reverse("core_journal_workflow"))

    template = "core/workflow.html"
    context = {
        "workflow": journal_workflow,
        "available_elements": available_elements,
    }

    return render(request, template, context)


@staff_member_required
def order_workflow_elements(request):
    """
    Orders workflow elements based on their position in a list group.
    :param request: django request object
    :return: an http reponse
    """
    workflow = models.Workflow.objects.get(journal=request.journal)

    if request.POST:
        ids = [int(_id) for _id in request.POST.getlist("element[]")]

        for element in workflow.elements.all():
            order = ids.index(element.pk)
            element.order = order
            element.save()

    return HttpResponse("Thanks")


@ensure_csrf_cookie
@require_POST
def set_session_timezone(request):
    chosen_timezone = request.POST.get("chosen_timezone")
    response_data = {}
    if chosen_timezone in pytz.all_timezones_set:
        request.session["janeway_timezone"] = chosen_timezone
        status = 200
        response_data["message"] = "OK"
        logger.debug("Timezone set to %s for this session" % chosen_timezone)
    else:
        status = 404
        response_data["message"] = "Timezone not found: %s" % chosen_timezone
    response_data = {}

    return HttpResponse(
        content=json.dumps(response_data),
        content_type="application/json",
        status=200,
    )


@require_POST
def toggle_accessibility_mode(request):
    """
    Toggle the accessibility mode flag.

    When enabled, the template override loader serves the Clarity theme
    regardless of the journal/repository/press theme setting, providing an
    accessible base palette and templates. Available to anonymous users.

    For authenticated users the preference is persisted on
    Account.accessibility_mode. Anonymous users have it stored in the
    session. If the journal-level setting general.accessibility_mode is
    turned off, the toggle is unavailable and the view returns 404.
    """
    if request.journal:
        try:
            setting_value = setting_handler.get_setting(
                "general",
                "accessibility_mode",
                request.journal,
            )
        except models.Setting.DoesNotExist:
            setting_value = None
        if setting_value is None or not setting_value.processed_value:
            raise Http404()

    if request.user.is_authenticated:
        # Base the new value on the effective state rather than the account
        # flag alone: an anonymous preference carried in the session can make
        # the mode read as active while the account flag is still False.
        # Toggling the account flag in isolation would then enable it instead
        # of disabling it, leaving the mode impossible to turn off. Read both
        # sources directly rather than via logic.accessibility_mode_active,
        # whose journal-setting consult is served from a cache that may lag
        # the database; the journal setting has already been checked,
        # uncached, above.
        current = bool(request.user.accessibility_mode) or bool(
            request.session.get("accessibility_mode")
        )
        request.user.accessibility_mode = not current
        request.user.save(update_fields=["accessibility_mode"])
        # Drop any stale anonymous session flag so it cannot shadow the
        # account preference on subsequent requests.
        request.session.pop("accessibility_mode", None)
    else:
        current = bool(request.session.get("accessibility_mode"))
        request.session["accessibility_mode"] = not current

    host = request.get_host()
    next_url = request.POST.get("next")
    if next_url and url_has_allowed_host_and_scheme(
        url=next_url,
        allowed_hosts={host},
        require_https=request.is_secure(),
    ):
        return redirect(next_url)

    referer = request.headers.get("referer")
    if referer:
        if url_has_allowed_host_and_scheme(
            url=referer,
            allowed_hosts={host},
            require_https=request.is_secure(),
        ):
            return redirect(referer)
        messages.add_message(
            request,
            messages.WARNING,
            _("Failed to redirect to disallowed url: %s") % referer,
        )

    return redirect("/")


@require_POST
def save_text_format_preferences(request):
    """Persist the reader's reading-options preferences.

    Authenticated users have the preferences stored on
    Account.text_format_preferences; anonymous users in the session.
    """
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (ValueError, TypeError, UnicodeDecodeError):
        return JsonResponse({"error": "invalid payload"}, status=400)

    cleaned = logic.clean_text_format_preferences(payload)

    if request.user.is_authenticated:
        request.user.text_format_preferences = cleaned
        request.user.save(update_fields=["text_format_preferences"])
        # Drop any stale anonymous session copy so it cannot shadow the account
        # preference on later requests.
        request.session.pop("text_format_preferences", None)
    else:
        request.session["text_format_preferences"] = cleaned

    return JsonResponse({"preferences": cleaned})


@login_required
def request_submission_access(request):
    if request.repository:
        check = rm.RepositoryRole.objects.filter(
            repository=request.repository,
            user=request.user,
            role__slug="author",
        ).exists()
    elif request.journal:
        check = request.user.is_author(request)
    else:
        raise Http404(
            "The Submission Access page is only accessible on Repository and Journal sites."
        )

    active_request = models.AccessRequest.objects.filter(
        user=request.user,
        journal=request.journal,
        repository=request.repository,
        processed=False,
    ).first()
    role = models.Role.objects.get(slug="author")
    form = forms.AccessRequestForm(
        journal=request.journal,
        repository=request.repository,
        user=request.user,
        role=role,
    )

    if request.POST and not active_request:
        form = forms.AccessRequestForm(
            request.POST,
            journal=request.journal,
            repository=request.repository,
            user=request.user,
            role=role,
        )
        if form.is_valid():
            access_request = form.save()
            event_kwargs = {
                "request": request,
                "access_request": access_request,
            }
            events_logic.Events.raise_event(
                "on_access_request",
                **event_kwargs,
            )
            messages.add_message(
                request,
                messages.SUCCESS,
                "Access Request Sent.",
            )
            return redirect(reverse("request_submission_access"))

    template = "admin/core/request_submission_access.html"
    context = {
        "check": check,
        "active_request": active_request,
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


@staff_member_required
def manage_access_requests(request):
    # If we don't have a journal or repository return a 404.
    if not request.journal and not request.repository:
        raise Http404(
            "The Submission Access page is only accessible on Repository and Journal sites."
        )

    active_requests = models.AccessRequest.objects.filter(
        journal=request.journal,
        repository=request.repository,
        processed=False,
    )
    if request.POST:
        if "approve" in request.POST:
            pk = request.POST.get("approve")
            access_request = active_requests.get(pk=pk)
            decision = "approve"

            if request.journal:
                access_request.user.add_account_role(
                    access_request.role.slug,
                    request.journal,
                )
            elif request.repository:
                rm.RepositoryRole.objects.get_or_create(
                    repository=access_request.repository,
                    user=access_request.user,
                    role=access_request.role,
                )
        elif "reject" in request.POST:
            pk = request.POST.get("reject")
            access_request = active_requests.get(pk=pk)
            decision = "reject"

        if access_request:
            eval_note = request.POST.get("eval_note")
            access_request.evaluation_note = eval_note
            access_request.processed = True
            access_request.save()
            event_kwargs = {
                "decision": decision,
                "access_request": access_request,
                "request": request,
            }
            events_logic.Events.raise_event(
                "on_access_request_complete",
                **event_kwargs,
            )
            messages.add_message(
                request,
                messages.SUCCESS,
                "Access Request Processed.",
            )
        return redirect(
            reverse(
                "manage_access_requests",
            )
        )
    template = "admin/core/manage_access_requests.html"
    context = {
        "active_requests": active_requests,
    }
    return render(
        request,
        template,
        context,
    )


def sitemap(request, path_parts):
    """
    Renders an XML sitemap based on articles and pages available to the journal.
    :param request: HttpRequest object
    :param path_parts: List making up the sitemap path. ['journal', 'code', 'sitemap.xml']
    :return: HttpResponse object
    """
    try:
        return files.serve_sitemap_file(path_parts)
    except FileNotFoundError:
        # request.journal is None in press/repository context, so log the
        # requested path rather than dereferencing a possibly-absent journal.
        logger.warning("Sitemap for {} not found.".format("/".join(path_parts)))

    raise Http404()


class GenericFacetedListView(generic.ListView):
    """
    This is a generic base class for creating filterable list views
    with Janeway models.
    """

    form_class = forms.CBVFacetForm
    model = NotImplementedField
    template_name = NotImplementedField
    paginator_class = SafePaginator
    paginate_by = 25
    facets = {}

    # These fields will receive a single initial value, not a list
    single_value_fields = {"date_time", "date", "integer", "search", "boolean"}

    # None or integer
    action_queryset_chunk_size = None

    def get(self, request, *args, **kwargs):
        if "clear_all" in request.GET:
            return redirect(request.path)
        else:
            return super().get(request, *args, **kwargs)

    def get_paginate_by(self, queryset):
        paginate_by = self.request.GET.get("paginate_by", self.paginate_by)
        if paginate_by == "all":
            if queryset:
                paginate_by = len(queryset)
            else:
                paginate_by = self.paginate_by
        return paginate_by

    def get_facet_form(self, queryset):
        GET_data = dict(self.request.GET.copy().lists())

        for keyword, values in GET_data.items():
            if keyword in self.facets:
                if self.facets[keyword]["type"] in self.single_value_fields:
                    GET_data[keyword] = values[0]

        form = self.form_class(
            GET_data,
            queryset=queryset,
            facets=self.facets,
            journal_filter_query=self.get_journal_filter_query(),
        )

        return form

    def get_context_data(self, **kwargs):
        params_querydict = self.request.GET.copy()
        context = super().get_context_data(**kwargs)
        queryset = self.get_queryset()
        form = self.get_facet_form(queryset)
        if params_querydict and not form.is_valid():
            messages.add_message(
                self.request,
                messages.ERROR,
                mark_safe(_("The form did not validate: ") + (f"{form.errors}")),
            )
        context["paginate_by"] = params_querydict.get("paginate_by", self.paginate_by)
        context["facet_form"] = form

        context["actions"] = self.get_actions()

        params_querydict.pop("action_status", "")
        params_querydict.pop("action_error", "")
        context["params_string"] = params_querydict.urlencode()
        context["action_maximum_size"] = setting_handler.get_setting(
            "Identifiers",
            "doi_manager_action_maximum_size",
            self.request.journal if self.request.journal else None,
        ).processed_value
        context["order_by"] = params_querydict.get("order_by", self.get_order_by())
        context["order_by_choices"] = self.get_order_by_choices()
        return context

    def get_queryset(self, params_querydict=None):
        self.facets = self.get_facets()
        if not params_querydict:
            params_querydict = self.request.GET.copy()

        # Clear any previous action status and error
        params_querydict.pop("action_status", "")
        params_querydict.pop("action_error", False)

        # Clear order_by, since it is handled separately
        params_querydict.pop("order_by", "")

        facets = self.facets
        self.queryset = super().get_queryset()

        for facet in facets.values():
            self.queryset = self.queryset.annotate(**facet.get("annotations", {}))
        self.queryset = self.queryset.filter(self.get_journal_filter_query())

        # Validate params against form ahead of filtering
        if params_querydict:
            form = self.get_facet_form(self.queryset)
            if not form.is_valid():
                return self.queryset

        q_stack = []
        for keyword, value_list in params_querydict.lists():
            # The following line prevents the user from passing any parameters
            # other than those specified in the facets.
            if keyword in facets and value_list:
                if facets[keyword]["type"] == "search" and value_list[0]:
                    self.queryset, _duplicates = search_model_admin(
                        self.request,
                        self.model,
                        q=value_list[0],
                        queryset=self.queryset,
                    )
                    predicates = []
                elif facets[keyword]["type"] == "boolean" and value_list[0] != "":
                    # All = None, Yes = 1, No = 0
                    predicates = [(f"{keyword}__exact", value_list[0])]
                elif value_list[0]:
                    predicates = [(keyword, value) for value in value_list]
                else:
                    predicates = []
                query = Q()
                for predicate in predicates:
                    query |= Q(predicate)
                q_stack.append(query)
        q_stack.append(self.get_journal_filter_query())
        self.queryset = self.queryset.filter(*q_stack).distinct()
        return self.order_queryset(self.queryset)

    def order_queryset(self, queryset):
        order_by = self.get_order_by()
        if order_by:
            return queryset.order_by(order_by)
        else:
            return queryset

    def get_order_by(self):
        chosen_order_by = self.request.GET.get("order_by", "")
        order_by_choices = self.get_order_by_choices()
        if chosen_order_by in dict(order_by_choices):
            return chosen_order_by
        else:
            try:
                return order_by_choices[0][0]
            except IndexError:
                return ""

    def get_order_by_choices(self):
        """Subclass must implement to allow ordering result set
        :return: A list of 2-item tuples compatible with Django choices
            eg: [("choice_a", "Choice A"), ("choice_b", "Choice B")]
        """
        return []

    def get_facets(self):
        """Subclass must implement to declare available facets"""
        facets = {}
        return self.filter_facets_if_journal(facets)

    def get_facet_queryset(self):
        # This method is deprecated.
        warnings.warn(
            ".get_facet_queryset() is deprecated and will"
            " be removed. Use .get_queryset instead"
        )
        return self.get_queryset()

    def get_actions(self):
        return []

    def post(self, request, *args, **kwargs):
        params_string = request.POST.get("params_string")
        params_querydict = QueryDict(params_string, mutable=True)

        actions = self.get_actions()
        if actions:
            start = time.time()

            action_status = ""
            action_error = False

            querysets = []
            queryset = self.get_queryset(params_querydict=params_querydict)

            if request.journal:
                querysets.extend(self.split_up_queryset_if_needed(queryset))
            elif hasattr(self.model, "journal"):
                for journal in journal_models.Journal.objects.all():
                    journal_queryset = queryset.filter(journal=journal)
                    if journal_queryset:
                        querysets.extend(
                            self.split_up_queryset_if_needed(journal_queryset)
                        )

            for action in actions:
                kwargs = {"start": start}
                if action.get("name") in request.POST:
                    for queryset in querysets:
                        action_status, action_error = action.get("action")(
                            queryset, **kwargs
                        )
                        messages.add_message(
                            request,
                            messages.INFO if not action_error else messages.ERROR,
                            action_status,
                        )

        if params_string:
            return redirect(f"{request.path}?{params_string}")
        else:
            return redirect(request.path)

    def split_up_queryset_if_needed(self, queryset):
        if self.action_queryset_chunk_size:
            n = self.action_queryset_chunk_size
            querysets = [queryset[i : i + n] for i in range(0, queryset.count(), n)]
            return querysets
        else:
            return [queryset]

    def get_journal_filter_query(self):
        if self.request.journal and hasattr(self.model, "journal"):
            return Q(journal=self.request.journal)
        else:
            return Q()

    def filter_facets_if_journal(self, facets):
        if self.request.journal:
            facets.pop("journal__pk", "")
            return facets
        else:
            return facets


class FilteredArticlesListView(GenericFacetedListView):
    """
    Deprecated. Former base class for article list views.
    """

    model = submission_models.Article
    template_name = "core/manager/article_list.html"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        warnings.warn("This view is deprecated. Use GenericFacetedListView instead.")


@method_decorator(editor_user_required, name="dispatch")
class BaseUserList(GenericFacetedListView):
    model = core_models.Account
    template_name = "core/manager/users/list.html"

    def get_facets(self):
        facets = {
            "q": {
                "type": "search",
                "field_label": "Search",
            },
            "is_active": {
                "type": "boolean",
                "field_label": "Active status",
                "true_label": "Active",
                "false_label": "Inactive",
            },
            "is_staff": {
                "type": "boolean",
                "field_label": "Staff member",
                "true_label": "Staff",
                "false_label": "Not staff",
            },
            "accountrole__role__pk": {
                "type": "foreign_key",
                "model": models.Role,
                "field_label": "Role",
                "choice_label_field": "name",
            },
            "accountrole__journal__pk": {
                "type": "foreign_key",
                "model": journal_models.Journal,
                "field_label": "Journal",
                "choice_label_field": "name",
            },
        }
        return self.filter_facets_if_journal(facets)

    def get_order_by_choices(self):
        return [
            ("-date_joined", _("Newest")),
            ("date_joined", _("Oldest")),
            ("last_name", _("Last name A-Z")),
            ("-last_name", _("Last name Z-A")),
        ]

    def get_journal_filter_query(self):
        if self.request.journal:
            return Q(accountrole__journal=self.request.journal)
        else:
            return Q()

    def filter_facets_if_journal(self, facets):
        if self.request.journal:
            facets.pop("accountrole__journal__pk", "")
            facets.pop("is_staff", "")
            return facets
        else:
            return facets

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)

        roles = models.Role.objects.exclude(slug="reader")
        if not self.request.user.is_staff:
            roles = roles.exclude(slug="journal-manager")
        context["roles"] = roles

        accountrole_form = forms.AccountRoleForm(
            {
                "journal": self.request.journal,
            }
        )
        if self.request.journal:
            accountrole_form.fields["journal"].widget.choices = [
                (self.request.journal.pk, self.request.journal.name)
            ]
        else:
            journal_names = core_models.SettingValue.objects.filter(
                setting__group__name="general",
                setting__name="journal_name",
                journal__isnull=False,
            ).order_by("value")
            choices = [(None, "---------")]
            choices.extend([(n.journal.pk, n.value) for n in journal_names])
            accountrole_form.fields["journal"].widget.choices = choices
        context["accountrole_form"] = accountrole_form

        return context

    def post(self, request, *args, **kwargs):
        is_staff = request.user.is_staff
        if not is_staff and not request.journal:
            raise PermissionDenied
        if "remove_accountrole" in request.POST:
            accountroles = core_models.AccountRole.objects.all()
            if not is_staff:
                accountroles = accountroles.filter(
                    journal=request.journal,
                ).exclude(
                    role__slug__in=security_logic.roles_above(
                        request.user, request.journal
                    ),
                )
            accountrole = get_object_or_404(
                accountroles,
                pk=request.POST.get("remove_accountrole"),
            )
            message = (
                f"{accountrole.role} role removed "
                f"from {accountrole.user} in {accountrole.journal.name}."
            )
            accountrole.delete()
            messages.success(request, message)
        elif "role" in request.POST:
            form = forms.AccountRoleForm(request.POST)
            if not is_staff:
                form.fields["journal"].queryset = journal_models.Journal.objects.filter(
                    pk=request.journal.pk,
                )
                form.fields["role"].queryset = models.Role.objects.exclude(
                    slug__in={"reader"}
                    | security_logic.roles_above(request.user, request.journal),
                )
            if form.is_valid():
                accountrole = form.save()
                message = (
                    f"{accountrole.role} role added "
                    f"for {accountrole.user} in {accountrole.journal.name}."
                )
                messages.success(request, message)

        return super().post(request, *args, **kwargs)


@method_decorator(login_required, name="dispatch")
class OrganizationListView(GenericFacetedListView):
    """
    Allows a user to search for an organization to add
    as one of their own affiliations.
    """

    model = core_models.Organization
    template_name = "admin/core/organization_search.html"

    def get_context_data(self, *args, **kwargs):
        context = super().get_context_data(*args, **kwargs)
        context["account"] = self.request.user
        return context

    def get_queryset(self, *args, **kwargs):
        queryset = super().get_queryset(*args, **kwargs)
        # Exclude user-created organizations from search results
        return queryset.exclude(custom_label__isnull=False)

    def get_facets(self):
        return {
            "q": {
                "type": "search",
                "field_label": "Search",
            },
        }


@login_required
def organization_name_create(request):
    """
    Allows a user to create a custom organization name
    if they cannot find one in ROR data.
    """

    next_url = request.GET.get("next", "")
    form = forms.OrganizationNameForm()

    if request.method == "POST":
        org_name = logic.create_organization_name(request)
        if org_name:
            return redirect(
                logic.reverse_with_next(
                    "core_affiliation_create",
                    next_url,
                    kwargs={
                        "organization_id": org_name.custom_label_for.pk,
                    },
                )
            )
    context = {
        "account": request.user,
        "form": form,
    }
    template = "admin/core/organizationname_form.html"
    return render(request, template, context)


@login_required
def organization_name_update(request, organization_name_id):
    """
    Allows a user to update a custom organization name
    if it is tied to their account via an affiliation.
    """
    next_url = request.GET.get("next", "")
    organization_name = get_object_or_404(
        core_models.OrganizationName,
        pk=organization_name_id,
        custom_label_for__controlledaffiliation__account=request.user,
    )
    form = forms.OrganizationNameForm(instance=organization_name)

    if request.method == "POST":
        form = forms.OrganizationNameForm(
            request.POST,
            instance=organization_name,
        )
        if form.is_valid():
            organization = form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Custom organization updated: %(organization)s")
                % {"organization": organization},
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_edit_profile"))

    template = "admin/core/organizationname_form.html"
    context = {
        "account": request.user,
        "form": form,
    }
    return render(request, template, context)


@login_required
def affiliation_create(request, organization_id):
    """
    Allows a user to create a new affiliation for themselves.
    """

    next_url = request.GET.get("next", "")
    organization = get_object_or_404(
        core_models.Organization,
        pk=organization_id,
    )
    user_has_affils = core_models.ControlledAffiliation.objects.filter(
        account=request.user,
    ).exists()
    form = forms.AccountAffiliationForm(
        account=request.user,
        organization=organization,
        initial={
            "is_primary": not user_has_affils,
        },
    )

    if request.method == "POST":
        form = forms.AccountAffiliationForm(
            request.POST,
            account=request.user,
            organization=organization,
        )
        if form.is_valid():
            affiliation = form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Affiliation created: %(affiliation)s")
                % {"affiliation": affiliation},
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_edit_profile"))

    template = "admin/core/affiliation_form.html"
    context = {
        "account": request.user,
        "form": form,
        "organization": organization,
    }
    return render(request, template, context)


@login_required
def affiliation_update(request, affiliation_id):
    """
    Allows a user to update one of their own affiliations.
    """
    next_url = request.GET.get("next", "")
    affiliation = get_object_or_404(
        core_models.ControlledAffiliation,
        pk=affiliation_id,
        account=request.user,
    )

    form = forms.AccountAffiliationForm(
        instance=affiliation,
        account=request.user,
        organization=affiliation.organization,
    )

    if request.method == "POST":
        form = forms.AccountAffiliationForm(
            request.POST,
            instance=affiliation,
            account=request.user,
            organization=affiliation.organization,
        )
        if form.is_valid():
            form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Affiliation updated: %(affiliation)s")
                % {"affiliation": affiliation},
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_edit_profile"))

    template = "admin/core/affiliation_form.html"
    context = {
        "account": request.user,
        "form": form,
        "affiliation": affiliation,
        "organization": affiliation.organization,
    }
    return render(request, template, context)


@login_required
def affiliation_delete(request, affiliation_id):
    """
    Allows a user to delete one of their own affiliations.
    """

    next_url = request.GET.get("next", "")
    affiliation = get_object_or_404(
        core_models.ControlledAffiliation,
        pk=affiliation_id,
        account=request.user,
    )
    form = forms.ConfirmDeleteForm()

    if request.method == "POST":
        form = forms.ConfirmDeleteForm(request.POST)
        if form.is_valid():
            affiliation.delete()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Affiliation removed: %(affiliation)s")
                % {"affiliation": affiliation},
            )
            if next_url:
                return redirect(next_url)
            else:
                return redirect(reverse("core_edit_profile"))

    template = "admin/core/affiliation_confirm_remove.html"
    context = {
        "account": request.user,
        "form": form,
        "affiliation": affiliation,
        "organization": affiliation.organization,
        "thing_to_delete": affiliation.organization.name,
    }
    return render(request, template, context)


@method_decorator(editor_user_required, name="dispatch")
class PotentialContactListView(GenericFacetedListView):
    """
    Allows an editor or press manager to search for someone in order to
    make them a contact person for the journal or press.
    """

    model = core_models.Account
    template_name = "admin/core/manager/contacts/search_potential.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["contact_people"] = self.request.site_type.contact_people
        return context

    def get_queryset(self, *args, **kwargs):
        queryset = super().get_queryset(*args, **kwargs)
        return queryset.annotate(
            is_contact_person=Exists(
                self.request.site_type.contact_people.filter(
                    account=OuterRef("pk"),
                )
            )
        )

    def get_journal_filter_query(self):
        if self.request.journal:
            journal_roles = ["editor", "section-editor", "press-manager"]
            return (
                Q(
                    accountrole__journal=self.request.journal,
                    accountrole__role__slug__in=journal_roles,
                )
                | Q(is_staff=True)
                | Q(is_superuser=True)
            )
        else:
            return Q(is_staff=True) | Q(is_superuser=True)

    def get_facets(self):
        return {
            "q": {
                "type": "search",
                "field_label": "Search",
            },
        }
