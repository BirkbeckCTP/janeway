__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

from django.shortcuts import render, redirect, get_object_or_404
from django.conf import settings
from django.contrib.admin.views.decorators import staff_member_required
from django.urls import reverse
from django.contrib import messages
from django.core.management import call_command
from django.http import HttpResponse, Http404
from django.utils import translation
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _

from core import (
    files,
    models as core_models,
    plugin_loader,
    logic as core_logic,
    views as core_views,
)
from core.forms import ContactMessageForm
from core.views import BaseUserList
from journal import (
    models as journal_models,
    views as journal_views,
    forms as journal_forms,
)
from press import models as press_models, forms, decorators
from security import logic as security_logic
from security.decorators import deny_access, press_only
from submission import models as submission_models
from utils import install, logger, setting_handler
from utils.logic import get_janeway_version
from repository import views as repository_views, models
from repository import logic as repository_logic
from core.model_utils import merge_models
from identifiers import views as identifier_views

logger = logger.get_logger(__name__)


def index(request):
    """
    Press index page, displays blocks of HomepageElement objects
    :param request: HttpRequest object
    :return: HttpResponse object or journal_views.home if there is a request,journal
    """
    if request.journal is not None:
        # if there's a journal, then we render the _journal_ homepage, not the press
        return journal_views.home(request)

    if request.repository is not None:
        # if there is a repository we return the repository homepage.
        return repository_views.repository_home(request)

    homepage_elements, homepage_element_names = core_logic.get_homepage_elements(
        request,
    )

    template = "press/press_index.html"
    context = {
        "homepage_elements": homepage_elements,
    }

    # call all registered plugin block hooks to get relevant contexts
    for hook in settings.PLUGIN_HOOKS.get("yield_homepage_element_context", []):
        if hook.get("name") in homepage_element_names:
            hook_module = plugin_loader.import_module(hook.get("module"))
            function = getattr(hook_module, hook.get("function"))
            element_context = function(request, homepage_elements)

            for k, v in element_context.items():
                context[k] = v

    return render(request, template, context)


def sitemap(request):
    """
    Serves an XML sitemap.
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    if request.journal is not None:
        # if there's a journal, then we render the _journal_ sitemap, not the press
        return journal_views.sitemap(request)

    if request.repository is not None:
        # if there is a repository we return the repository sitemap.
        return repository_views.sitemap(request)

    return core_views.sitemap(
        request,
        ["sitemap.xml"],
    )


def news_sitemap(request):
    """
    Serves the news sub-sitemap. Dispatches to the journal news sub-sitemap
    when in a journal context.
    """
    if request.journal is not None:
        return journal_views.news_sitemap(request)

    if request.repository is not None:
        # Repositories have no news sitemap, so serving the press file here
        # would leak press content under the repository host.
        raise Http404()

    return core_views.sitemap(
        request,
        ["news_sitemap.xml"],
    )


def pages_sitemap(request):
    """
    Serves the pages sub-sitemap. Dispatches to the journal or repository
    pages sub-sitemap when in that context.
    """
    if request.journal is not None:
        return journal_views.pages_sitemap(request)

    if request.repository is not None:
        return repository_views.pages_sitemap(request)

    return core_views.sitemap(
        request,
        ["pages_sitemap.xml"],
    )


def robots(request):
    """
    Serves a generated robots.txt.
    """
    try:
        if settings.URL_CONFIG == "domain" and request.journal or request.repository:
            if request.journal and request.journal.domain:
                return files.serve_robots_file(journal=request.journal)
            elif request.repository and request.repository.domain:
                return files.serve_robots_file(repository=request.repository)
            else:
                # raising a 404 here if you browse to this url in path mode.
                raise Http404()
        return files.serve_robots_file()
    except FileNotFoundError:
        logger.warning("Robots file not found.")
        raise Http404()


@decorators.journals_enabled
def journals(request):
    """
    Displays a filterable list of journals that are not marked as hidden
    :param request: HttpRequest object
    :return: HttpResponse object
    """

    template = "press/press_journals.html"

    context = {
        "active_journals": journal_models.Journal.objects.public_active_journals,
        "archived_journals": journal_models.Journal.objects.public_archived_journals,
        "coming_soon_journals": journal_models.Journal.objects.public_coming_soon_journals,
        "journals": journal_models.Journal.objects.public_journals,  # Backwards compatibility
    }

    return render(request, template, context)


def conferences(request):
    """
    Displays a filterable list of conferences that are not marked as hidden
    :param request: HttpRequest object
    :return: HttpResponse object
    """
    template = "press/conferences.html"

    journal_objects = journal_models.Journal.objects._apply_ordering(
        journal_models.Journal.objects.filter(
            hide_from_press=False,
            is_conference=True,
        )
    )

    context = {"conferences": journal_objects}

    return render(request, template, context)


@staff_member_required
def manager_index(request):
    """
    This is an over-ride view that is returned by core_manager_index when there is no journal.
    :param request: django request
    :return: contextualised template
    """
    with translation.override(settings.LANGUAGE_CODE):
        form = journal_forms.JournalForm()
        modal = None
        version = get_janeway_version()

        if request.POST:
            form = journal_forms.JournalForm(request.POST)
            modal = "new_journal"
            if form.is_valid():
                new_journal = form.save()
                new_journal.sequence = request.press.next_journal_order()
                new_journal.save()
                call_command("install_plugins")
                install.update_issue_types(new_journal)
                new_journal.setup_directory()
                return redirect(
                    new_journal.site_url(
                        path=reverse(
                            "core_edit_settings_group",
                            kwargs={
                                "display_group": "journal",
                            },
                        )
                    )
                )

    support_message = core_logic.render_nested_setting(
        "support_contact_message_for_staff",
        "general",
        request,
        nested_settings=[("support_email", "general")],
    )
    published_articles = submission_models.Article.objects.filter(
        stage=submission_models.STAGE_PUBLISHED,
        journal__isnull=False,
    ).select_related("journal")[:50]

    template = "press/press_manager_index.html"
    context = {
        "journals": journal_models.Journal.objects.all().order_by("sequence"),
        "form": form,
        "modal": modal,
        "published_articles": published_articles,
        "version": version,
        "repositories": models.Repository.objects.all(),
        "url_config": settings.URL_CONFIG,
        "support_message": support_message,
    }

    return render(request, template, context)


@staff_member_required
@press_only
def edit_press(request):
    """
    Staff members may edit the Press object.
    :param request: django request object
    :return: contextualised django template
    """

    press = request.press
    form = forms.PressForm(
        instance=press, initial={"press_logo": press.thumbnail_image}
    )

    if request.POST:
        form = forms.PressForm(request.POST, request.FILES, instance=press)
        if form.is_valid():
            form.save()

            if press.default_carousel_image:
                from core import logic as core_logic

                core_logic.resize_and_crop(
                    press.default_carousel_image.path,
                    field_name="Default carousel image",
                )

            messages.add_message(request, messages.INFO, "Press updated.")

            return redirect(reverse("press_edit_press"))

    template = "press/edit_press.html"
    context = {
        "press": press,
        "form": form,
    }

    return render(request, template, context)


def serve_press_cover(request):
    """
    Returns the Press's cover file
    :param request: HttpRequest object
    :return: HttpStreamingResponse object with file
    """
    p = press_models.Press.get_press(request)

    if p.thumbnail_image:
        return files.serve_press_cover(request, p.thumbnail_image)
    else:
        raise Http404


@staff_member_required
def serve_press_file(request, file_id):
    """
    If a user is staff this view will serve a press file.
    :param request: HttpRequest
    :param file_id: core.File object pk
    :return: HttpStreamingResponse or Http404
    """
    file = get_object_or_404(core_models.File, pk=file_id)

    # If the file has an article_id the press should not serve it.
    # TODO: when untangling Files/Galleys this should be reviewed
    if file.article_id:
        raise Http404

    path_parts = ("press",)

    response = files.serve_any_file(
        request,
        file,
        False,
        path_parts=path_parts,
    )

    return response


@staff_member_required
def journal_order(request):
    """
    Takes a list of posted ids and sorts journals.
    :param request: request object
    :return: a json string
    """

    journals = journal_models.Journal.objects.all()

    ids = [int(_id) for _id in request.POST.getlist("journal[]")]

    for journal in journals:
        sequence = ids.index(journal.pk)
        journal_models.Journal.objects.filter(pk=journal.pk).update(sequence=sequence)

    return HttpResponse("Thanks")


@staff_member_required
def journal_domain(request, journal_id):
    journal = get_object_or_404(journal_models.Journal, pk=journal_id)

    if request.POST:
        new_domain = request.POST.get("domain", None)

        journal.domain = new_domain
        journal.save()
        return redirect(reverse("core_manager_index"))
        if new_domain:
            messages.add_message(request, messages.SUCCESS, "Domain updated")
        else:
            messages.add_message(request, messages.WARNING, "No domain set")

    template = "press/journal_domain.html"
    context = {
        "journal": journal,
    }

    return render(request, template, context)


@staff_member_required
def merge_users(request):
    users = core_models.Account.objects.none()

    get_from = request.GET.get("from")
    get_to = request.GET.get("to")

    if request.POST:
        from_id = request.POST["from"]
        to_id = request.POST["to"]
        if from_id == to_id:
            messages.add_message(
                request,
                messages.ERROR,
                "Can't merge a user with itself",
            )
            return redirect(reverse("merge_users"))

        try:
            from_acc = core_models.Account.objects.get(id=from_id)
            to_acc = core_models.Account.objects.get(id=to_id)
        except core_models.Account.DoesNotExist:
            messages.add_message(
                request,
                messages.ERROR,
                "Can't find users with ids %s, %s" % (from_id, to_id),
            )
            return redirect(reverse("merge_users"))
        if not (
            security_logic.check_hierarchy(request.user, from_acc)
            and security_logic.check_hierarchy(request.user, to_acc)
        ):
            deny_access(request, "You cannot merge these accounts.")
        repository_logic.resolve_account_merge(from_acc, to_acc)
        merge_models(from_acc, to_acc)
        messages.add_message(
            request,
            messages.INFO,
            "Merged %s into %s" % (from_acc.username, to_acc.username),
        )
        return redirect(reverse("merge_users"))

    template = "press/merge_users.html"
    context = {
        "users": users,
    }
    return render(request, template, context)


@method_decorator(staff_member_required, name="dispatch")
class IdentifierManager(identifier_views.IdentifierManager):
    template_name = "core/manager/identifier_manager.html"


@staff_member_required
def edit_press_journal_description(request, journal_id):
    """
    Allows a staff member to edit the press specific description for a Journal.
    """
    journal = get_object_or_404(
        journal_models.Journal,
        pk=journal_id,
    )
    form = forms.PressJournalDescription(journal=journal)
    if request.POST:
        fire_redirect = False
        if "clear" in request.POST:
            setting_handler.save_setting(
                setting_group_name="general",
                setting_name="press_journal_description",
                journal=journal,
                value="",
            )
            messages.add_message(
                request,
                messages.INFO,
                _("Description deleted."),
            )
            fire_redirect = True
        else:
            form = forms.PressJournalDescription(
                request.POST,
                journal=journal,
            )
            if form.is_valid():
                form.save()
                messages.add_message(
                    request,
                    messages.INFO,
                    _("Description saved."),
                )
                fire_redirect = True

        if fire_redirect:
            return redirect(
                reverse(
                    "edit_press_journal_description",
                    kwargs={"journal_id": journal.pk},
                )
            )
    context = {
        "journal": journal,
        "form": form,
    }
    template = "press/edit_press_journal_description.html"
    return render(
        request,
        template,
        context,
    )


@method_decorator(staff_member_required, name="dispatch")
class AllUsers(BaseUserList):
    pass


def contact(request, contact_person_id=None):
    """
    Displays a form that allows a user to contact press representatives.
    :param request: HttpRequest object
    :param contact_person_id: pk for the ContactPerson that should be pre-selected
    :return: HttpResponse or HttpRedirect if POST
    """
    contact_form, contact_people = core_logic.get_contact_form(
        request,
        contact_person_id,
    )
    if request.POST and contact_form.is_valid():
        core_logic.send_contact_message(contact_form, request)
        return redirect(reverse("press_contact"))

    template = "press/journal/contact.html"
    context = {
        "contact_form": contact_form,
        "contacts": contact_people,
    }

    return render(request, template, context)
