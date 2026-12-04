__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

from datetime import datetime
from dateutil import tz

from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.db.models import Count
from django.db.models.query import RawQuerySet
from django.urls import reverse
from django.core.paginator import Paginator, EmptyPage, PageNotAnInteger
from django.contrib.auth.decorators import login_required
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib import messages
from django.views.decorators.http import require_POST
from django.http import HttpResponse, Http404, HttpResponseRedirect
from django.core.exceptions import PermissionDenied
from django.utils.translation import gettext_lazy as _
from django.utils.http import urlencode


from core import (
    email as core_email,
    files,
    models as core_models,
    forms as core_forms,
    views as core_views,
)
from journal import models as journal_models
from repository import (
    forms,
    logic as repository_logic,
    models,
    decorators,
)
from utils import (
    logger,
    logic as utils_logic,
    models as utils_models,
    shared as utils_shared,
)
from events import logic as event_logic
from security.decorators import (
    preprint_editor_or_author_required,
    is_article_preprint_editor,
    is_repository_manager,
    is_repository_moderator,
    submission_authorised,
    repository_setting_enabled,
)


logger = logger.get_logger(__name__)


@decorators.headless_mode_check
def repository_home(
    request,
    rou_code=None,
):
    repository = request.repository
    selected_rou = None
    rous = []

    if rou_code and not repository.has_organisation_units:
        raise Http404

    if rou_code:
        # Get the selected ROU
        selected_rou = get_object_or_404(
            models.RepositoryOrganisationUnit,
            repository=repository,
            code=rou_code,
        )
        # Get all descendant ROUs
        descendant_rous = selected_rou.get_descendants()
        relevant_rous = [selected_rou] + descendant_rous
        rous = selected_rou.children.all()
    elif repository.has_organisation_units:
        # Fetch top-level ROUs
        rous = models.RepositoryOrganisationUnit.objects.filter(
            repository=repository,
            parent__isnull=True,
        )
        relevant_rous = []
    else:
        relevant_rous = []

    # Filter preprints, ensuring they belong to the repository and are published
    preprints_query = models.Preprint.objects.filter(
        repository=repository,
        date_published__lte=timezone.now(),
        stage=models.STAGE_PREPRINT_PUBLISHED,
    )

    if relevant_rous:
        # Filter preprints that belong to the selected ROU or its sub-units
        preprints_query = preprints_query.filter(
            organisation_units__in=relevant_rous,
        ).distinct()

    # Limit to latest 6 preprints
    preprints = preprints_query.order_by("-date_published")[:6]

    # Fetch subjects related to the repository
    subjects = models.Subject.objects.filter(
        repository=repository,
        enabled=True,
    ).prefetch_related("preprint_set")

    template = "repository/home.html"
    context = {
        "preprints": preprints,
        "subjects": subjects,
        "rous": rous,
        "selected_rou": selected_rou,
    }
    return render(
        request,
        template,
        context,
    )


def sitemap(request, subject_id=None):
    """
    :param request: HttpRequest object
    :param subject_id: Int primary key of a Subject object, or the sentinel
        string "none" to serve the 'not in any subject' sub-sitemap.
    :return: HttpResponse
    """
    if subject_id == "none":
        path_parts = [
            request.repository.code,
            "no_subject_sitemap.xml",
        ]
    elif subject_id:
        subject = get_object_or_404(
            models.Subject,
            pk=subject_id,
            repository=request.repository,
        )
        path_parts = [
            request.repository.code,
            "{}_sitemap.xml".format(subject.pk),
        ]
    else:
        path_parts = [
            request.repository.code,
            "sitemap.xml",
        ]

    return core_views.sitemap(
        request,
        path_parts,
    )


def pages_sitemap(request):
    """
    Serves the pages sub-sitemap for the current repository.
    """
    path_parts = [
        request.repository.code,
        "pages_sitemap.xml",
    ]
    return core_views.sitemap(
        request,
        path_parts,
    )


@login_required
def repository_dashboard(request):
    """
    Displays a list of an author's preprints.
    :param request: HttpRequest object
    :return: HttpResponse
    """
    preprints = models.Preprint.objects.filter(
        owner=request.user,
        date_submitted__isnull=False,
        repository=request.repository,
    )
    incomplete_preprints = models.Preprint.objects.filter(
        owner=request.user,
        date_submitted__isnull=True,
        repository=request.repository,
    )

    if request.POST and "delete" in request.POST:
        preprint_id = request.POST.get("delete")
        if preprint_id:
            try:
                preprint = models.Preprint.objects.get(
                    pk=preprint_id,
                    owner=request.user,
                    stage=models.STAGE_PREPRINT_UNSUBMITTED,
                    repository=request.repository,
                )
                preprint.delete()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "{} deleted.".format(request.repository.object_name),
                )
            except models.Preprint.DoesNotExist:
                messages.add_message(
                    request,
                    messages.WARNING,
                    "No incomplete {} found matching the ID supplied and owned by the current user.".format(
                        request.repository.object_name,
                    ),
                )
        return redirect(
            reverse(
                "repository_dashboard",
            )
        )

    template = "admin/repository/dashboard.html"
    context = {
        "preprints": preprints,
        "incomplete_preprints": incomplete_preprints,
    }

    return render(request, template, context)


@preprint_editor_or_author_required
def repository_author_article(request, preprint_id):
    """
    Allows authors to view the metadata and replace galley files for their articles.
    :param request: HttpRequest
    :param preprint_id: Preprint PK
    :return: HttpRedirect if POST or HttpResponse
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        stage__in=models.SUBMITTED_STAGES,
        repository=request.repository,
    )

    template = "admin/repository/author_article.html"
    context = {
        "preprint": preprint,
        "preprint_journals": repository_logic.get_list_of_preprint_journals(),
        "pending_updates": models.VersionQueue.objects.filter(
            preprint=preprint,
            date_decision__isnull=True,
            is_draft=False,
        ),
        "draft_update": models.VersionQueue.objects.filter(
            preprint=preprint,
            is_draft=True,
        ).first(),
        "versions": preprint.preprintversion_set.select_related(
            "file",
            "moderated_version",
        ).order_by("version"),
        "views": models.PreprintAccess.objects.filter(
            preprint=preprint,
            file__isnull=True,
        ).count(),
        "downloads": models.PreprintAccess.objects.filter(
            preprint=preprint,
            file__isnull=False,
        ).count(),
    }

    return render(request, template, context)


@decorators.headless_mode_check
def repository_about(request):
    """
    Displays the about page with text about preprints
    :param request: HttpRequest object
    :return: HttpResponse
    """
    template = "repository/about.html"
    return render(request, template, {})


@decorators.headless_mode_check
def repository_subject_list(request):
    """
    Displays a list of enabled subjects for selection.
    :param request: a HttpRequest object
    :return: HttpResponse
    """
    top_level_subjects = models.Subject.objects.filter(
        repository=request.repository,
        enabled=True,
        parent__isnull=True,
    )

    template = "repository/list_subjects.html"
    context = {
        "top_level_subjects": top_level_subjects,
    }
    return render(request, template, context)


def redirect_old_subject(request, subject_id):
    """
    Redirects our old url pattern to the new query string filtering.
    """
    return redirect(
        f"{reverse('repository_list')}?subject={subject_id}",
        permanent=True,
    )


def repository_list(request):
    form = forms.PreprintFilterForm(repository=request.repository)

    preprints = (
        models.Preprint.objects.filter(
            date_published__lte=timezone.now(),
            repository=request.repository,
        )
        .select_related("submission_type")
        .prefetch_related("organisation_units")
    )

    if request.GET:
        form = forms.PreprintFilterForm(request.GET, repository=request.repository)
    if form.is_valid():
        subject = form.cleaned_data.get("subject")
        submission_type = form.cleaned_data.get("submission_type")
        search_term = form.cleaned_data.get("search_term", "").strip()
        sort = form.cleaned_data.get("sort", "")
        search_filters = None

        if search_term:
            search_filters = form.search_filters()

        if subject:
            preprints = preprints.filter(subject=subject)

        if submission_type:
            preprints = preprints.filter(submission_type=submission_type)

        if search_filters:
            preprints = models.Preprint.objects.search(
                search_term,
                search_filters,
                sort=sort or None,
                site=request.repository,
                queryset=preprints,
            )

    if isinstance(preprints, RawQuerySet):
        # RawQuerySets (used for postgres relevance sort) don't support .order_by() or pagination
        preprints_list = list(preprints)
        paginator = Paginator(preprints_list, 15)
    else:
        preprints = preprints.order_by("-date_published")
        paginator = Paginator(preprints, 15)
    page = request.GET.get("page", 1)

    try:
        preprints = paginator.page(page)
    except PageNotAnInteger:
        preprints = paginator.page(1)
    except EmptyPage:
        preprints = paginator.page(paginator.num_pages)

    return render(
        request,
        "repository/list.html",
        {
            "preprints": preprints,
            "form": form,
            "subject": form.cleaned_data.get("subject") if form.is_valid() else None,
            "submission_type": form.cleaned_data.get("submission_type")
            if form.is_valid()
            else None,
        },
    )


@decorators.headless_mode_check
def repository_search(request, search_term=None):
    """
    Redirects legacy search URL with optional search_term to the
    main repository list view.
    """
    if request.method == "POST":
        search_term = request.POST.get("search_term", "").strip()

    query = {}
    if search_term:
        query["search_term"] = search_term

    return redirect(f"{reverse('repository_list')}?{urlencode(query)}")


@decorators.headless_mode_check
def repository_preprint(request, preprint_id, version=None):
    """
    Displays a published preprint: its current version, or an earlier
    version with the metadata and file it was published with.
    :param request: HttpRequest
    :param preprint_id: integer, PK of a Preprint object
    :param version: an earlier version number, or None for the current one
    :return: HttpResponse or Http404 if object not found
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
        date_published__lte=timezone.now(),
    )
    if version is None:
        # Unsaved when there are no versions yet, so the page shows the
        # preprint's own metadata.
        shown_version = preprint.current_version or models.PreprintVersion(
            preprint=preprint,
        )
    else:
        shown_version = get_object_or_404(
            preprint.public_versions(),
            version=version,
        )
        if shown_version.is_current:
            return redirect(preprint.local_url)
    comments = models.Comment.objects.filter(preprint=preprint, is_public=True)

    if not preprint.repository.enable_invited_comments:
        comments = comments.exclude(review__isnull=False)

    if not preprint.repository.enable_comments:
        comments = comments.filter(review__isnull=False)

    form = forms.CommentForm(
        preprint=preprint,
        author=request.user,
    )

    if request.POST:
        if not request.user.is_authenticated:
            messages.add_message(
                request,
                messages.WARNING,
                "You must be logged in to comment",
            )
            return redirect(reverse("core_login"))

        if not request.repository.enable_comments:
            messages.add_message(
                request,
                messages.WARNING,
                "The comment feature is disabled for this repository.",
            )
            return redirect(
                reverse(
                    "repository_preprint",
                    kwargs={
                        "preprint_id": preprint.pk,
                    },
                )
            )

        form = forms.CommentForm(
            request.POST,
            preprint=preprint,
            author=request.user,
        )

        if form.is_valid():
            comment = form.save()
            repository_logic.raise_comment_event(request, comment)
            return redirect(
                reverse(
                    "repository_preprint",
                    kwargs={"preprint_id": preprint.pk},
                )
            )

    repository_logic.store_preprint_access(
        request,
        preprint,
    )

    template = "repository/preprint.html"
    context = {
        "preprint": preprint,
        "version": shown_version,
        "comments": comments,
        "form": form,
    }

    return render(request, template, context)


def repository_file_download(request, preprint_id, file_id):
    """
    Serves up a file for a published Preprint.
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
        date_published__lte=timezone.now(),
    )

    file = get_object_or_404(
        models.PreprintFile,
        preprint=preprint,
        pk=file_id,
    )

    if file in preprint.version_files():
        if not request.GET.get("embed"):
            # When the file is embedded we do not count this as a Download.
            repository_logic.store_preprint_access(
                request,
                preprint,
                file,
            )
        return files.serve_any_file(request, file, path_parts=(file.path_parts(),))

    raise PermissionDenied("You do not have permission to download this file.")


def repository_pdf(request, preprint_id):
    pdf_url = request.GET.get("file")

    template = "common/repository/pdf.html"
    context = {
        "pdf_url": pdf_url,
    }
    return render(request, template, context)


@decorators.headless_mode_check
def preprints_editors(request):
    """
    Displays lists of preprint editors by their subject group.
    :param request: HttpRequest
    :return: HttpResponse
    """
    subjects = models.Subject.objects.filter(
        repository=request.repository,
        enabled=True,
    )

    template = "preprints/editors.html"
    context = {
        "subjects": subjects,
    }

    return render(request, template, context)


@submission_authorised
def repository_submit(request):
    form = forms.PreSubmissionStartForm(
        repository=request.repository,
    )
    if request.POST:
        form = forms.PreSubmissionStartForm(
            request.POST,
            repository=request.repository,
        )
        if form.is_valid():
            submission_type = form.cleaned_data["submission_type"]
            organisation_unit = form.cleaned_data.get("organisation_unit")

            url = reverse("repository_info")
            params = f"?submission_type={submission_type.slug}"

            if organisation_unit:
                params += f"&ou={organisation_unit.code}"

            return redirect(f"{url}{params}")

    template = "admin/repository/submit/start.html"
    context = {
        "form": form,
    }
    return render(request, template, context)


@submission_authorised
def repository_info(request, preprint_id=None):
    """
    Handles initial steps of generating a preprints submission.
    :param request: HttpRequest
    :param preprint_id: int Pk for a preprint object
    :return: HttpResponse or HttpRedirect
    """
    if preprint_id:
        preprint = get_object_or_404(
            models.Preprint,
            pk=preprint_id,
            date_submitted__isnull=True,
            repository=request.repository,
        )
    else:
        preprint = None

    if preprint and preprint.submission_type:
        # Resuming an existing draft: the submission type and organisation
        # unit are already stored on the preprint, so use those rather than
        # requiring them in the query string.
        submission_type = preprint.submission_type
        organisation_unit = preprint.organisation_units.first()
    else:
        result = repository_logic.get_submission_type_or_redirect(request)
        if isinstance(result, HttpResponseRedirect):
            return result
        submission_type = result
        organisation_unit = getattr(request, "organisation_unit", None)

    form = forms.PreprintInfo(
        instance=preprint,
        request=request,
        submission_type_slug=submission_type.slug,
    )

    if request.POST:
        form = forms.PreprintInfo(
            request.POST,
            instance=preprint,
            request=request,
            submission_type_slug=submission_type.slug,
        )

        if form.is_valid():
            preprint = form.save(commit=False)
            preprint.submission_type = submission_type
            if organisation_unit:
                preprint.organisation_units.add(organisation_unit)

            preprint.save()

            return redirect(
                reverse(
                    "repository_authors",
                    kwargs={"preprint_id": preprint.pk},
                ),
            )

    template = "admin/repository/submit/info.html"
    context = {
        "form": form,
        "preprint": preprint,
        "additional_fields": request.repository.type_additional_submission_fields(
            submission_type_slug=submission_type.slug,
        ),
    }

    return render(request, template, context)


@submission_authorised
def repository_files(request, preprint_id):
    """
    Allows authors to upload files to their preprint.
    Files are stored against the press in /files/preprints/
    File submission can be limited to PDF only.
    :param request: HttpRequest
    :param preprint_id: Preprint object PK
    :return: HttpRedirect or HttpResponse
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
        owner=request.user,
        date_submitted__isnull=True,
    )

    form = forms.FileForm(preprint=preprint)
    supplementary = forms.PreprintSupplementaryFileForm(
        preprint=preprint,
    )

    if request.POST:
        if request.FILES:
            form = forms.FileForm(request.POST, request.FILES, preprint=preprint)
            uploaded_file = request.FILES.get("file")

            # If required, check if the file is a PDF:
            if request.repository.limit_upload_to_pdf:
                if (
                    not files.check_in_memory_mime(
                        in_memory_file=uploaded_file,
                    )
                    == "application/pdf"
                ):
                    form.add_error(None, "You must upload a PDF for your manuscript")

            # Check if the form is valid
            if form.is_valid():
                file = form.save()
                preprint.submission_file = file
                preprint.submission_file.original_filename = request.FILES["file"].name
                preprint.submission_file.save()
                preprint.save()
                messages.add_message(request, messages.INFO, "File saved.")
                return redirect(
                    reverse(
                        "repository_files",
                        kwargs={
                            "preprint_id": preprint.pk,
                        },
                    )
                )

        if "label" and "url" in request.POST:
            supplementary = forms.PreprintSupplementaryFileForm(
                request.POST,
                preprint=preprint,
            )
            if supplementary.is_valid():
                preprint_supplementary, created = preprint.add_supplementary_file(
                    supplementary
                )
                messages.add_message(
                    request, messages.INFO, "Supplementary file link saved."
                )

        if "complete" in request.POST:
            if preprint.submission_file:
                return redirect(
                    reverse(
                        "repository_review",
                        kwargs={"preprint_id": preprint.pk},
                    )
                )
            else:
                messages.add_message(
                    request,
                    messages.WARNING,
                    "You cannot complete this step without uploading a file.",
                )

    template = "admin/repository/submit/files.html"
    context = {
        "preprint": preprint,
        "form": form,
        "supplementary": supplementary,
    }

    return render(request, template, context)


@submission_authorised
def repository_review(request, preprint_id):
    """
    Presents information for the user to review before completing
    the submission process.
    :param request: HttpRequest
    :param preprint_id: Preprint object PK
    :return: HttpRedirect or HttpResponse
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        owner=request.user,
        repository=request.repository,
    )

    if request.POST and "complete" in request.POST:
        if not preprint.frozen_authors().exists():
            messages.add_message(
                request,
                messages.WARNING,
                "You must add at least one author.",
            )
            return redirect(
                reverse("repository_authors", kwargs={"preprint_id": preprint.pk})
            )
        preprint.submit_preprint()
        kwargs = {"request": request, "preprint": preprint}
        event_logic.Events.raise_event(
            event_logic.Events.ON_PREPRINT_SUBMISSION,
            **kwargs,
        )
        messages.add_message(
            request,
            messages.SUCCESS,
            "{object} {title} submitted.".format(
                object=request.repository.object_name, title=preprint.title
            ),
        )
        return redirect(reverse("repository_dashboard"))

    template = "admin/repository/submit/review.html"
    context = {
        "preprint": preprint,
    }

    return render(request, template, context)


@is_repository_moderator
def preprints_manager(request):
    """
    Displays preprint information and management interfaces for them.
    :param request: HttpRequest
    :return: HttpResponse or HttpRedirect
    """
    user_subject_pks = repository_logic.subject_article_pks(request.user)
    unpublished_preprints = repository_logic.get_unpublished_preprints(
        request,
        user_subject_pks,
    )
    published_preprints = repository_logic.get_published_preprints(
        request,
        user_subject_pks,
    )
    incomplete_preprints = models.Preprint.objects.filter(
        date_published__isnull=True,
        date_submitted__isnull=True,
        repository=request.repository,
    )
    rejected_preprints = models.Preprint.objects.filter(
        date_declined__isnull=False,
        repository=request.repository,
    )
    versions = models.VersionQueue.objects.filter(
        date_decision__isnull=True,
        is_draft=False,
        preprint__repository=request.repository,
    )
    subjects = models.Subject.objects.filter(
        repository=request.repository,
        enabled=True,
    )

    comments_awaiting_moderation = models.Comment.objects.filter(
        preprint__repository=request.repository,
        is_reviewed=False,
        review__isnull=True,
    )

    template = "admin/repository/manager.html"
    context = {
        "unpublished_preprints": unpublished_preprints,
        "published_preprints": published_preprints,
        "incomplete_preprints": incomplete_preprints,
        "rejected_preprints": rejected_preprints,
        "version_queue": versions,
        "subjects": subjects,
        "organisation_unit_count": models.RepositoryOrganisationUnit.objects.filter(
            repository=request.repository,
        ).count(),
        "comments_awaiting_moderation": comments_awaiting_moderation,
    }

    return render(request, template, context)


@is_article_preprint_editor
def repository_manager_article(request, preprint_id):
    """
    Displays the metadata associated with the article and presents
    options for the editor to accept or decline the
    preprint, replace its files and set a publication date.
    :param request: HttpRequest object
    :param preprint_id: int, Preprint object PK
    :return: HttpResponse or HttpRedirect if successful POST.
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    file_form = forms.FileForm(preprint=preprint)
    redirect_request, modal = False, None

    if request.POST:
        if "accept" in request.POST:
            # The submitted file becomes version 1 unless a moderator has
            # already made a version.
            if not preprint.make_first_version():
                messages.add_message(
                    request,
                    messages.WARNING,
                    "You must assign at least one galley file.",
                )
                redirect_request = False
            else:
                try:
                    d = datetime.fromisoformat(
                        request.POST.get(
                            "datetime", timezone.now().strftime("%Y-%m-%d %H:%M")
                        )
                    )
                    t = tz.gettz(
                        request.POST.get(
                            "timezone", str(timezone.get_current_timezone())
                        )
                    )

                    date_published = datetime(
                        d.year, d.month, d.day, d.hour, d.minute, tzinfo=t
                    )
                    date_kwargs = {"date_published": date_published}
                    if preprint.date_published:
                        preprint.update_date_published(**date_kwargs)
                    else:
                        preprint.accept(**date_kwargs)
                        event_logic.Events.raise_event(
                            event_logic.Events.ON_PREPRINT_PUBLICATION,
                            **{
                                "request": request,
                                "preprint": preprint,
                            },
                        )
                        return redirect(
                            reverse(
                                "repository_notification",
                                kwargs={"preprint_id": preprint.pk},
                            )
                        )
                    redirect_request = True
                except ValueError:
                    # This is unlikely to happen because the form widget
                    # does not accept invalid dates. If we somehow get a bad
                    # date just send the user back to the accept_preprint modal
                    redirect_request = False
                    modal = "accept_preprint"
                    messages.add_message(
                        request,
                        messages.ERROR,
                        "Invalid publication date selected",
                    )

        if "decline" in request.POST:
            note = request.POST.get("decline_note")
            preprint.decline(note=note)
            return redirect(
                reverse(
                    "repository_notification",
                    kwargs={"preprint_id": preprint.pk},
                )
            )

        if "upload" in request.POST and request.FILES:
            file_form = forms.FileForm(
                request.POST,
                request.FILES,
                preprint=preprint,
            )

            if file_form.is_valid():
                file = file_form.save()
                file.original_filename = request.FILES["file"].name
                file.save()
                redirect_request = True
            else:
                modal = "new_file"

        if "delete_file" in request.POST:
            repository_logic.delete_file(request, preprint)
            redirect_request = True

        if "delete_version" in request.POST:
            repository_logic.handle_delete_version(request, preprint)
            redirect_request = True

        if "reset" in request.POST:
            if preprint.date_published or preprint.date_declined:
                preprint.reset()
                utils_models.LogEntry.add_entry(
                    "Reset",
                    "Decision Reset for {}".format(preprint.title),
                    "Info",
                    request.user,
                    request,
                    preprint,
                )
                messages.add_message(
                    request,
                    messages.INFO,
                    "This preprint has been reset",
                )
                redirect_request = True

        if "make_version" in request.POST:
            file = get_object_or_404(
                models.PreprintFile,
                pk=request.POST.get("make_version"),
                preprint=preprint,
            )
            preprint.make_new_version(file)
            redirect_request = True

        if redirect_request:
            return redirect(
                reverse(
                    "repository_manager_article",
                    kwargs={"preprint_id": preprint.pk},
                )
            )

    template = "admin/repository/article.html"
    context = {
        "preprint": preprint,
        "subjects": models.Subject.objects.filter(enabled=True),
        "file_form": file_form,
        "pending_updates": models.VersionQueue.objects.filter(
            preprint=preprint,
            date_decision__isnull=True,
            is_draft=False,
        ),
        "draft_update": models.VersionQueue.objects.filter(
            preprint=preprint,
            is_draft=True,
        ).first(),
        "modal": modal,
        "comment_count": preprint.comment_set.filter(
            review__isnull=True,
        ).count(),
    }

    return render(request, template, context)


@is_article_preprint_editor
def repository_edit_metadata(request, preprint_id):
    """
    Presents an interface to edit a Preprint and related objects metadata
    :param request: HttpRequest
    :param preprint_id: Preprint PK
    :return: HttpReponse or HttpRedirtect
    """
    preprint = get_object_or_404(
        models.Preprint, pk=preprint_id, repository=request.repository
    )

    metadata_form = forms.PreprintInfo(
        instance=preprint,
        request=request,
        admin=True,
    )

    if request.POST:
        if "metadata" in request.POST:
            metadata_form = forms.PreprintInfo(
                request.POST,
                instance=preprint,
                request=request,
                admin=True,
            )

            if metadata_form.is_valid():
                metadata_form.save()

                return redirect(
                    reverse(
                        "repository_edit_metadata",
                        kwargs={"preprint_id": preprint.pk},
                    )
                )

    template = "admin/repository/edit_metadata.html"
    context = {
        "preprint": preprint,
        "metadata_form": metadata_form,
        "additional_fields": request.repository.type_additional_submission_fields(
            submission_type_slug=preprint.submission_type.slug
            if preprint.submission_type
            else None,
        ),
    }

    return render(request, template, context)


@preprint_editor_or_author_required
def repository_download_file(request, preprint_id, file_id):
    """
    Serves files to preprint editors.
    :param request: HttpRequest
    :param preprint_id: Preprint PK int
    :param file_id: PreprintFile PK int
    :return: StreamingHttpResponse
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )

    file = get_object_or_404(
        models.PreprintFile,
        pk=file_id,
        preprint=preprint,
    )

    return files.serve_any_file(request, file, path_parts=(file.path_parts(),))


@is_article_preprint_editor
def repository_notification(request, preprint_id):
    """
    Presents an interface for the preprint editor to notify an author of a decision.
    :param request: HttpRequest object
    :param preprint_id: int, Preprint object PK
    :return: HttpResponse or HttpRedirect
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
        preprint_decision_notification=False,
    )
    action = repository_logic.determine_action(preprint)
    email_content = repository_logic.get_publication_text(
        request,
        preprint,
        action,
    )

    if request.POST:
        email_content = request.POST.get("email_content", "")
        kwargs = {
            "request": request,
            "preprint": preprint,
            "email_content": email_content,
            "skip": True if "skip" in request.POST else False,
        }
        event_logic.Events.raise_event(
            event_logic.Events.ON_PREPRINT_NOTIFICATION,
            **kwargs,
        )
        return redirect(
            reverse(
                "repository_manager_article",
                kwargs={"preprint_id": preprint.pk},
            )
        )

    template = "admin/repository/notification.html"
    context = {
        "action": action,
        "preprint": preprint,
        "email_content": email_content,
    }

    return render(request, template, context)


@is_article_preprint_editor
def repository_preprint_log(request, preprint_id):
    """
    Displays log entries for a Preprint object.
    :param request: HttpRequest
    :param preprint_id: Preprint object PK
    :return: HttpResponse
    """
    preprint = get_object_or_404(
        models.Preprint, pk=preprint_id, repository=request.repository
    )
    log_entries = utils_logic.get_log_entries(preprint)

    template = "admin/repository/log.html"
    context = {
        "preprint": preprint,
        "log_entries": log_entries,
    }

    return render(request, template, context)


@repository_setting_enabled(
    attr_name="enable_comments",
    error_message="The comment feature is disabled.",
)
@is_repository_moderator
def repository_manager_comment_list(request, preprint_id=None, show_reviewed=False):
    """
    Displays comments for the repository manager. Shows pending comments by
    default; pass show_reviewed=True to show already-reviewed comments instead.
    If preprint_id is provided, filters to that preprint.
    :param request: HttpRequest object
    :param preprint_id: optional PK of a Preprint to filter by
    :param show_reviewed: bool, show reviewed comments instead of pending
    :return: HttpResponse
    """
    preprint = None
    if preprint_id:
        preprint = get_object_or_404(
            models.Preprint,
            pk=preprint_id,
            repository=request.repository,
        )

    comments = models.Comment.objects.filter(
        preprint__repository=request.repository,
        review__isnull=True,
        is_reviewed=show_reviewed,
    )
    if preprint:
        comments = comments.filter(preprint=preprint)

    if request.POST:
        post_preprint = get_object_or_404(
            models.Preprint,
            pk=request.POST.get("preprint_id"),
            repository=request.repository,
        )
        repository_logic.comment_manager_post(request, post_preprint)
        if preprint_id:
            url_name = (
                "repository_manager_comment_list_filtered_reviewed"
                if show_reviewed
                else "repository_manager_comment_list_filtered"
            )
            return redirect(reverse(url_name, kwargs={"preprint_id": preprint_id}))
        url_name = (
            "repository_manager_comment_list_reviewed"
            if show_reviewed
            else "repository_manager_comment_list"
        )
        return redirect(reverse(url_name))

    template = "admin/repository/manager_comments.html"
    context = {
        "comments": comments,
        "preprint": preprint,
        "show_reviewed": show_reviewed,
    }

    return render(request, template, context)


@is_repository_manager
def repository_subjects(request, subject_id=None):
    subject, parent_subject, initial = None, None, {}

    if subject_id:
        subject = get_object_or_404(
            models.Subject,
            pk=subject_id,
            repository=request.repository,
        )

    if request.GET.get("parent"):
        parent_subject = get_object_or_404(
            models.Subject,
            slug=request.GET.get("parent"),
            repository=request.repository,
        )
        initial = {"parent": parent_subject}

    form = forms.SubjectForm(
        instance=subject,
        repository=request.repository,
        initial=initial,
    )

    if request.POST:
        form = forms.SubjectForm(
            request.POST,
            instance=subject,
            repository=request.repository,
        )

        if form.is_valid():
            form.save()
            form.save_m2m()
            utils_shared.clear_cache()
            return redirect(reverse("repository_subjects"))

    top_level_subjects = models.Subject.objects.filter(
        parent__isnull=True,
        repository=request.repository,
    ).prefetch_related("editors")

    template = "admin/repository/subjects.html"
    context = {
        "top_level_subjects": top_level_subjects,
        "form": form,
        "subject": subject,
        "active_users": core_models.Account.objects.filter(is_active=True),
    }

    return render(request, template, context)


@require_POST
@staff_member_required
def repository_delete_subject(request):
    subject_id = request.POST.get("delete")
    subject = get_object_or_404(
        models.Subject,
        pk=subject_id,
        repository=request.repository,
    )
    subject.delete()

    messages.add_message(
        request,
        messages.SUCCESS,
        "Subject deleted. Any associated articles will have been orphaned.",
    )

    return redirect(reverse("repository_subjects"))


def _get_organisation_unit_or_404(request, unit_id):
    """Gets one of this repository's units from a submitted id, or 404."""
    if not str(unit_id).isdigit():
        raise Http404
    return get_object_or_404(
        models.RepositoryOrganisationUnit,
        pk=unit_id,
        repository=request.repository,
    )


@is_repository_manager
def repository_organisation_units(request, unit_id=None):
    """
    Allows repository managers to manage organisational units and the
    settings that control how they are displayed.
    """
    unit, initial = None, {}

    if unit_id:
        unit = get_object_or_404(
            models.RepositoryOrganisationUnit,
            pk=unit_id,
            repository=request.repository,
        )

    if request.GET.get("parent"):
        initial["parent"] = _get_organisation_unit_or_404(
            request,
            request.GET.get("parent"),
        )

    form = forms.OrganisationUnitForm(
        instance=unit,
        repository=request.repository,
        initial=initial,
    )
    settings_form = forms.OrganisationUnitSettingsForm(
        instance=request.repository,
    )

    if request.POST and "save_settings" in request.POST:
        # Bind to a copy so invalid input isn't copied onto request.repository,
        # which the rest of the page uses to show the saved settings.
        settings_form = forms.OrganisationUnitSettingsForm(
            request.POST,
            instance=models.Repository.objects.get(pk=request.repository.pk),
        )
        if settings_form.is_valid():
            settings_form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Settings saved."),
            )
            return redirect(reverse("repository_organisation_units"))

    elif request.POST:
        form = forms.OrganisationUnitForm(
            request.POST,
            instance=unit,
            repository=request.repository,
        )
        if form.is_valid():
            saved_unit = form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("{name} saved.").format(name=saved_unit.name),
            )
            return redirect(reverse("repository_organisation_units"))

    top_level_units = models.RepositoryOrganisationUnit.objects.filter(
        parent__isnull=True,
        repository=request.repository,
    ).order_by("name")

    template = "admin/repository/organisation_units.html"
    context = {
        "top_level_units": top_level_units,
        "form": form,
        "settings_form": settings_form,
        "unit": unit,
    }

    return render(request, template, context)


@require_POST
@is_repository_manager
def repository_delete_organisation_unit(request):
    unit = _get_organisation_unit_or_404(request, request.POST.get("delete"))
    unit.delete()

    messages.add_message(
        request,
        messages.SUCCESS,
        _(
            "{name} and any sub-units deleted. "
            "Submissions are no longer linked to them."
        ).format(name=unit.name),
    )

    return redirect(reverse("repository_organisation_units"))


@is_repository_moderator
def repository_rejected_submissions(request):
    """
    A staff only view that displays a list of preprints that have been
    rejected.
    :param request: HttpRequest object
    :return: HttpResponse
    """
    rejected_preprints = models.Preprint.objects.filter(
        date_declined__isnull=False,
        date_published__isnull=True,
        repository=request.repository,
    )

    template = "admin/repository/rejected_submissions.html"
    context = {
        "rejected_preprints": rejected_preprints,
    }

    return render(request, template, context)


@is_repository_moderator
def orphaned_preprints(request):
    """
    Displays a list of preprints that have bee orphaned from subjects.
    :param request: HttpRequest object
    :return: HttpResponse
    """
    orphaned_preprints = repository_logic.list_articles_without_subjects(
        request.repository,
    )

    template = "admin/repository/orphaned_preprints.html"
    context = {
        "orphaned_preprints": orphaned_preprints,
    }

    return render(request, template, context)


@is_repository_moderator
def version_detail(request, update_id):
    """
    The detail popup for one pending update, loaded when a moderator opens
    it so the queue does not render every update's details up front.
    """
    version = get_object_or_404(
        models.VersionQueue.objects.select_related("preprint", "file"),
        pk=update_id,
        is_draft=False,
        date_decision__isnull=True,
        preprint__repository=request.repository,
    )
    return render(
        request,
        "admin/elements/repository/version_detail.html",
        {
            "version": version,
            "preprint": version.preprint,
            "author_changes": (
                version.author_changes() if version.authors_changed else None
            ),
            "field_changes": (
                version.field_answer_changes() if version.field_answers_changed else []
            ),
            "changed_since_started": [
                version.SECTION_LABELS[section]
                for section in version.sections_changed_since_started()
            ],
        },
    )


@is_repository_moderator
def version_queue(request):
    """
    Displays a list of version update requests.
    :param request: HttpRequest
    :return: HttpResponse or HttpRedirect
    """
    version_queue = (
        models.VersionQueue.objects.filter(
            date_decision__isnull=True,
            is_draft=False,
            preprint__repository=request.repository,
        )
        .select_related("preprint", "preprint__owner", "file")
        .prefetch_related(
            "preprint__repositoryfieldanswer_set__field",
            "repositoryfieldanswer_set__field",
        )
    )
    duplicates = repository_logic.check_duplicates(version_queue)

    if request.POST:
        if "approve" in request.POST:
            return repository_logic.approve_pending_update(request)
        elif "decline" in request.POST:
            return repository_logic.decline_pending_update(request)

    template = "admin/repository/version_queue.html"
    context = {
        "version_queue": version_queue,
        "duplicates": duplicates,
    }

    return render(request, template, context)


@staff_member_required
def repository_wizard(request, short_name=None, step="1"):
    """
    Presents a Wizard for setting up new Repositories.
    :param request: HttpRequest
    :param short_name: str Repository object short_name
    :param step: String Number from 1-4
    :return: HttpResponse or HttpRedirect on POST
    """
    if short_name:
        repository = get_object_or_404(
            models.Repository,
            short_name=short_name,
        )
    elif request.repository:
        repository = request.repository
    else:
        repository = None

    if step == "1":
        form_type = forms.RepositoryInitial
    elif step == "2":
        form_type = forms.RepositorySite
    elif step == "3":
        form_type = forms.RepositorySubmission
    elif step == "4":
        form_type = forms.RepositoryEmails
    elif step == "5":
        form_type = forms.RepositoryLiveForm
    else:
        raise Http404

    form = form_type(instance=repository, press=request.press)

    if request.POST:
        form = form_type(
            request.POST,
            request.FILES,
            instance=repository,
            press=request.press,
        )

        if form.is_valid():
            updated_repository = form.save()

            # If we reach step 4, redirect to the Repo home page.
            if step == "5":
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "{} has been setup.".format(updated_repository.name),
                )
                return redirect(reverse("core_manager_index"))

            kwargs = {
                "short_name": updated_repository.short_name,
                "step": step,
            }

            if "next" in request.POST:
                kwargs["step"] = str(int(step) + 1)

            return redirect(
                reverse(
                    "repository_wizard_with_id",
                    kwargs=kwargs,
                )
            )

    template = "admin/repository/wizard.html"
    context = {
        "repository": repository,
        "form": form,
        "step": step,
        "help_template": "admin/elements/repository/{step}_help.html".format(
            step=step,
        ),
    }

    return render(request, template, context)


@is_repository_manager
def repository_fields(request, field_id=None):
    """
    Allows repository managers to manage additional fields.
    """
    if field_id:
        field = get_object_or_404(
            models.RepositoryField,
            repository=request.repository,
            pk=field_id,
        )
    else:
        field = None

    form = forms.RepositoryFieldForm(
        instance=field,
        repository=request.repository,
    )

    if request.POST:
        form = forms.RepositoryFieldForm(
            request.POST,
            instance=field,
            repository=request.repository,
        )

        if form.is_valid():
            form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                "Field Saved.",
            )

            return redirect(
                reverse(
                    "repository_fields",
                )
            )

    template = "admin/repository/fields.html"
    context = {
        "field": field,
        "form": form,
        "fields": request.repository.all_additional_submission_fields(),
    }

    return render(request, template, context)


@require_POST
@is_repository_manager
def repository_delete_field(request):
    """
    Deletes a Repositories field.
    """
    field_id = request.POST.get("field_to_delete")
    field = get_object_or_404(
        models.RepositoryField,
        repository=request.repository,
        pk=field_id,
    )
    field.delete()
    messages.add_message(request, messages.WARNING, "Field Deleted.")

    return redirect(reverse("repository_fields"))


@require_POST
@is_repository_manager
def repository_order_fields(request):
    ids = [int(_id) for _id in request.POST.getlist("fields[]")]

    for field in request.repository.additional_submission_fields():
        field.order = ids.index(field.pk)
        field.save()

    return HttpResponse("Ok")


@preprint_editor_or_author_required
def manage_supplementary_files(request, preprint_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    form = forms.PreprintSupplementaryFileForm(
        preprint=preprint,
    )
    template = "admin/repository/manage_supp_files.html"
    if preprint.owner == request.user and not request.user.is_repository_moderator(
        request.repository
    ):
        template = "admin/repository/author_supp_files.html"
    context = {
        "preprint": preprint,
        "supplementary_files": preprint.supplementaryfiles,
        "form": form,
    }
    return render(request, template, context)


@require_POST
@preprint_editor_or_author_required
def new_supplementary_file(request, preprint_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    if "form" in request.POST:
        form = forms.PreprintSupplementaryFileForm(
            request.POST,
            preprint=preprint,
        )
        if form.is_valid():
            preprint.add_supplementary_file(
                form,
            )
            messages.add_message(
                request,
                messages.SUCCESS,
                "New Supplementary File Created",
            )
        else:
            messages.add_message(
                request,
                messages.WARNING,
                " ".join([" ".join(x for x in l) for l in list(form.errors.values())]),
            )
    else:
        messages.add_message(
            request,
            messages.INFO,
            "No form supplied.",
        )
    return redirect(
        reverse(
            "repository_manage_supplementary_files",
            kwargs={"preprint_id": preprint.pk},
        )
    )


@require_POST
@preprint_editor_or_author_required
def order_supplementary_files(request, preprint_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    if "contact[]" in request.POST:
        ids = [int(_id) for _id in request.POST.getlist("contact[]")]

        for file in preprint.supplementaryfiles:
            file.order = ids.index(file.pk)
            file.save()

    return HttpResponse("Ok")


@require_POST
@preprint_editor_or_author_required
def delete_supplementary_file(request, preprint_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    try:
        id_to_delete = int(request.POST.get("delete", 0))
    except ValueError:
        raise ValueError(
            "The Supplementary File ID must be an integer.",
        )

    file_to_delete = get_object_or_404(
        models.PreprintSupplementaryFile,
        pk=id_to_delete,
        preprint=preprint,
    )
    file_to_delete.delete()
    messages.add_message(
        request,
        messages.SUCCESS,
        "Supplementary file deleted",
    )
    return redirect(
        reverse(
            "repository_manage_supplementary_files",
            kwargs={"preprint_id": preprint.pk},
        )
    )


@is_repository_moderator
def send_preprint_to_journal(request, preprint_id, journal_id=None):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    if journal_id:
        journal = get_object_or_404(
            journal_models.Journal,
            pk=journal_id,
        )
    else:
        journal = None

    form = forms.PreprinttoArticleForm(
        journal=journal,
    )

    if request.POST:
        form = forms.PreprinttoArticleForm(
            request.POST,
            journal=journal,
        )
        if form.is_valid():
            article = preprint.create_article(
                journal=journal,
                workflow_stage=form.cleaned_data.get("stage"),
                journal_license=form.cleaned_data.get("license"),
                journal_section=form.cleaned_data.get("section"),
                force=form.cleaned_data.get("force"),
            )
            if article:
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "Article {} created in journal {}".format(
                        article.pk,
                        journal.name,
                    ),
                )
            else:
                messages.add_message(
                    request,
                    messages.WARNING,
                    "No article created.",
                )

            return redirect(
                reverse(
                    "repository_manager_article",
                    kwargs={"preprint_id": preprint.pk},
                )
            )

    template = "repository/send_preprint_to_journal.html"
    context = {
        "preprint": preprint,
        "journal": journal,
        "form": form,
        "journals": journal_models.Journal.objects.all().order_by("code"),
    }
    return render(
        request,
        template,
        context,
    )


# Repository Review
@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def list_reviews(request, preprint_id):
    """
    For a given preprint list active reviews.
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    active_reviews = models.Review.objects.filter(
        preprint=preprint,
    ).exclude(status__in=["declined", "withdrawn"])
    inactive_reviews = models.Review.objects.filter(
        preprint=preprint, status__in=["declined", "withdrawn"]
    )
    template = "repository/review/list_reviews.html"
    context = {
        "preprint": preprint,
        "active_reviews": active_reviews,
        "inactive_reviews": inactive_reviews,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def review_detail(request, preprint_id, review_id):
    """
    Displays detailed information about a review.
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    review = get_object_or_404(
        models.Review,
        pk=review_id,
        preprint=preprint,
    )
    form = forms.ReviewDueDateForm(instance=review)

    if request.POST:
        fire_redirect = True
        if "reset" in request.POST:
            review.reset(user=request.user)
            messages.add_message(request, messages.SUCCESS, "Review reset.")
        if "withdraw" in request.POST:
            reason = request.POST.get("withdraw_reason", "No reason supplied.")
            review.withdraw(reason, request)
            messages.add_message(request, messages.SUCCESS, "Review withdrawn")
        if "accept" in request.POST:
            review.accept(request)
            messages.add_message(request, messages.SUCCESS, "Marked as Accepted")
        if "publish" in request.POST:
            review.publish(user=request.user)
            messages.add_message(request, messages.SUCCESS, "Review comment published")
        if "unpublish" in request.POST:
            review.unpublish(user=request.user)
            messages.add_message(
                request, messages.SUCCESS, "Review comment unpublished"
            )
        if "edit" in request.POST:
            form = forms.ReviewDueDateForm(
                request.POST,
                instance=review,
            )
            if form.is_valid():
                form.save()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "Due Date updated.",
                )
            else:
                fire_redirect = False

        if fire_redirect:
            return redirect(
                reverse(
                    "repository_review_detail",
                    kwargs={
                        "preprint_id": preprint_id,
                        "review_id": review.pk,
                    },
                )
            )

    template = "repository/review/review_detail.html"
    context = {
        "review": review,
        "preprint": preprint,
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def manage_review(request, preprint_id):
    """
    Allows an editor to create and edit a review.
    """
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    form = forms.ReviewForm(
        preprint=preprint,
        manager=request.user,
    )
    if request.POST:
        form = forms.ReviewForm(
            request.POST,
            preprint=preprint,
            manager=request.user,
        )
        if form.is_valid():
            review = form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                "Review saved.",
            )
            return redirect(
                reverse(
                    "repository_notify_reviewer",
                    kwargs={
                        "preprint_id": preprint.pk,
                        "review_id": review.pk,
                    },
                )
            )

    template = "repository/review/manage_review.html"
    context = {
        "form": form,
        "preprint": preprint,
        "reviewers": request.repository.reviewer_accounts(),
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def notify_reviewer(request, preprint_id, review_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    review = get_object_or_404(
        models.Review,
        pk=review_id,
        preprint=preprint,
    )
    message = repository_logic.get_review_notification(request, preprint, review)
    if request.POST:
        message = request.POST.get("message")
        event_logic.Events.raise_event(
            event_logic.Events.ON_PREPRINT_REVIEW_NOTIFICATION,
            **{
                "request": request,
                "preprint": preprint,
                "review": review,
                "message": message,
                "skip": True if "skip" in request.POST else False,
            },
        )
        messages.add_message(
            request,
            messages.SUCCESS,
            "Invited review notification sent.",
        )
        if "skip" not in request.POST:
            review.notification_sent = True
            review.save()
        return redirect(
            reverse(
                "repository_list_reviews",
                kwargs={"preprint_id": preprint.pk},
            )
        )

    template = "repository/review/notify_reviewer.html"
    context = {
        "preprint": preprint,
        "review": review,
        "message": message,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
def submit_review(request, review_id, access_code):
    """
    Allows a reviewer to submit their review.
    """
    # Fetch a review where review_id and access code match and the review is
    # currently new or accepted.
    review = get_object_or_404(
        models.Review,
        pk=review_id,
        access_code=access_code,
        status__in=["new", "accepted"],
    )
    form = forms.ReviewCommentForm(
        review=review,
    )
    if request.POST:
        fire_redirect = True
        if "accept" in request.POST:
            review.accept(request)
        if "decline" in request.POST:
            review.decline(request)
            messages.add_message(
                request,
                messages.INFO,
                "Thanks for letting us know you cannot add a review comment.",
            )
        else:
            form = forms.ReviewCommentForm(
                request.POST,
                review=review,
            )
            if form.is_valid():
                form.save()
                review.complete(request)
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "Review saved. Thank you for your contribution",
                )
            else:
                fire_redirect = False

        if fire_redirect:
            if request.user.is_authenticated:
                return redirect(
                    reverse(
                        "repository_dashboard",
                    )
                )
            return redirect(
                reverse(
                    "website_index",
                )
            )
    template = "repository/review/submit_review.html"
    context = {
        "review": review,
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
def download_review_file(request, review_id, access_code):
    """
    Returns the latest version file for a given preprint.
    """
    review = get_object_or_404(
        models.Review,
        pk=review_id,
        access_code=access_code,
        status__in=["new", "accepted"],
    )
    file = review.preprint.current_version.file
    return files.serve_any_file(request, file, path_parts=(file.path_parts(),))


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def edit_review_comment(request, preprint_id, review_id):
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )
    review = get_object_or_404(
        models.Review,
        pk=review_id,
        preprint=preprint,
    )
    form = forms.ReviewCommentForm(
        review=review,
    )
    if request.POST:
        form = forms.ReviewCommentForm(
            request.POST,
            review=review,
        )
        if form.is_valid():
            form.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                "Review comment saved.",
            )
            return redirect(
                reverse(
                    "repository_review_detail",
                    kwargs={
                        "preprint_id": preprint.pk,
                        "review_id": review.pk,
                    },
                )
            )
    template = "repository/review/edit_review_comment.html"
    context = {
        "preprint": preprint,
        "review": review,
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_moderator
def manage_reviewers(request):
    role = core_models.Role.objects.get(slug="reviewer")
    user_search = []
    first_name = request.GET.get("first_name", "")
    last_name = request.GET.get("last_name", "")
    email = request.GET.get("email", "")

    if first_name or last_name or email:
        filters = {}
        if first_name and len(first_name) >= 2:
            filters["first_name__icontains"] = first_name
        if last_name and len(last_name) >= 2:
            filters["last_name__icontains"] = last_name
        if email and len(email) >= 2:
            filters["email__icontains"] = email

        user_search = core_models.Account.objects.filter(
            **filters,
            is_active=True,
        ).exclude(
            pk__in=request.repository.reviewer_accounts().values("id"),
        )

    if request.POST and (
        "add_reviewer" in request.POST or "remove_reviewer" in request.POST
    ):
        if "add_reviewer" in request.POST:
            account_id = request.POST.get("add_reviewer")
            account = get_object_or_404(
                core_models.Account,
                pk=account_id,
                is_active=True,
            )
            role, created = models.RepositoryRole.objects.get_or_create(
                repository=request.repository,
                user=account,
                role=role,
            )
            messages.add_message(
                request,
                messages.SUCCESS,
                "{} now has the Reviewer role.".format(
                    account.full_name(),
                ),
            )
        if "remove_reviewer" in request.POST:
            account_id = request.POST.get("remove_reviewer")
            account = get_object_or_404(
                core_models.Account,
                pk=account_id,
                is_active=True,
            )
            roles = models.RepositoryRole.objects.filter(
                repository=request.repository,
                user=account,
                role=role,
            ).delete()
            messages.add_message(
                request,
                messages.SUCCESS,
                "{} no longer has the reviewer role.".format(
                    account.full_name(),
                ),
            )
        return redirect(
            reverse(
                "repository_manage_reviewers",
            )
        )

    template = "repository/review/manage_reviewers.html"
    context = {
        "reviewers": request.repository.reviewer_accounts(),
        "user_search": user_search,
        "first_name": first_name,
        "last_name": last_name,
        "email": email,
    }
    return render(
        request,
        template,
        context,
    )


@is_repository_manager
def repository_moderators(request):
    """
    Allows repository managers to choose the repository's moderators.
    """
    form = forms.RepositoryModeratorsForm(instance=request.repository)
    if request.POST:
        form = forms.RepositoryModeratorsForm(
            request.POST,
            instance=request.repository,
        )
        if form.is_valid():
            form.save()
            messages.add_message(request, messages.SUCCESS, "Moderators saved.")
            return redirect(reverse("repository_moderators"))
    template = "admin/repository/moderators.html"
    context = {
        "form": form,
    }
    return render(request, template, context)


@is_repository_manager
def repository_licenses(request):
    """
    Allows a repository manage to select the active licenses from the Press set.
    """
    form = forms.ActiveLicenseForm(
        instance=request.repository,
    )
    if request.POST:
        form = forms.ActiveLicenseForm(
            request.POST,
            instance=request.repository,
        )
        if form.is_valid():
            form.save()
            messages.add_message(request, messages.SUCCESS, "Active Licenses Saved.")
            return redirect(
                reverse(
                    "repository_licenses",
                )
            )
    template = "admin/repository/licenses.html"
    context = {
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


@is_repository_moderator
def send_user_email(request, user_id, preprint_id):
    user = get_object_or_404(core_models.Account, pk=user_id)
    form = core_forms.EmailForm(
        initial={"body": "<br/ >{signature}".format(signature=request.user.signature)},
    )
    close, article, preprint = False, None, None
    preprint = get_object_or_404(
        models.Preprint,
        pk=preprint_id,
        repository=request.repository,
    )

    if request.POST and "send" in request.POST:
        form = core_forms.EmailForm(request.POST)

        if form.is_valid():
            core_email.send_email(
                user,
                form.as_dataclass(),
                request,
                article,
                preprint,
            )
            close = True

    template = "admin/journal/send_user_email.html"
    context = {
        "user": user,
        "close": close,
        "form": form,
        "article": article,
    }
    return render(request, template, context)


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_manager
def list_review_recommendations(request):
    recommendations = models.ReviewRecommendation.objects.filter(
        repository=request.repository,
    )
    if request.POST and "delete" in request.POST:
        recommendation_id = request.POST.get("delete")
        try:
            recommendation = models.ReviewRecommendation.objects.get(
                pk=recommendation_id,
                repository=request.repository,
            )
            if not recommendation.review_set.exists():
                recommendation.delete()
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    "Recommendation deleted.",
                )
            else:
                messages.add_message(
                    request,
                    messages.INFO,
                    "Recommendation is linked to reviews. You can mark it as"
                    " inactive if you no longer wish to use it.",
                )
        except models.ReviewRecommendation.DoesNotExist:
            messages.add_message(
                request,
                messages.WARNING,
                "No recommendation found with that ID.",
            )
        return redirect(reverse("repository_list_review_recommendations"))
    template = "admin/repository/review/list_review_recommendations.html"
    context = {
        "recommendations": recommendations,
    }
    return render(
        request,
        template,
        context,
    )


@repository_setting_enabled(
    attr_name="enable_invited_comments",
    error_message="The invited comments feature is disabled.",
)
@is_repository_manager
def manage_review_recommendation(request, recommendation_id=None):
    recommendation = None
    if recommendation_id:
        recommendation = get_object_or_404(
            models.ReviewRecommendation,
            pk=recommendation_id,
            repository=request.repository,
        )
    form = forms.RecommendationForm(
        instance=recommendation,
        repository=request.repository,
    )
    if request.POST:
        form = forms.RecommendationForm(
            request.POST,
            instance=recommendation,
            repository=request.repository,
        )
        if form.is_valid():
            form.save()
            return redirect(reverse("repository_list_review_recommendations"))
    template = "admin/repository/review/manage_review_recommendation.html"
    context = {
        "recommendation": recommendation,
        "form": form,
    }
    return render(
        request,
        template,
        context,
    )


def preprints_by_rou(request, rou_code):
    if not request.repository.has_organisation_units:
        raise Http404

    # Get the selected ROU
    rou = get_object_or_404(
        models.RepositoryOrganisationUnit,
        repository=request.repository,
        code=rou_code,
    )

    # Get all descendant ROUs
    descendant_rous = rou.get_descendants()
    relevant_rous = [rou] + descendant_rous

    # Fetch preprints associated with the selected ROU and its sub-units
    preprints = (
        models.Preprint.objects.filter(
            organisation_units__in=relevant_rous,
            date_published__lte=timezone.now(),
            stage=models.STAGE_PREPRINT_PUBLISHED,
        )
        .distinct()
        .order_by(
            "-date_published",
        )
    )

    # Pagination setup
    paginator = Paginator(preprints, 10)  # Show 10 preprints per page
    page = request.GET.get("page", 1)  # Default to page 1

    try:
        preprints_page = paginator.page(page)
    except PageNotAnInteger:
        preprints_page = paginator.page(1)
    except EmptyPage:
        preprints_page = paginator.page(paginator.num_pages)

    # Render the template
    return render(
        request,
        "repository/list.html",
        {
            "preprints": preprints_page,
            "rou": rou,
        },
    )


def _published(preprints):
    """Limits a preprint queryset to those publicly visible."""
    return preprints.filter(
        stage=models.STAGE_PREPRINT_PUBLISHED,
        date_published__lte=timezone.now(),
    )


def build_hierarchy(units):
    """Recursively builds a nested dictionary structure for hierarchy"""
    hierarchy = []
    for unit in units:
        hierarchy.append(
            {
                "unit": unit,
                "preprint_count": _published(unit.preprints).count(),
                "children": build_hierarchy(unit.children.all()),
            }
        )
    return hierarchy


def rou_hierarchy_view(request):
    """Overview of a repository's organisational units, linking to each
    unit's own page."""
    repository = request.repository
    if not repository.has_organisation_units:
        raise Http404

    # Build hierarchy from the top level down
    top_level_units = models.RepositoryOrganisationUnit.objects.filter(
        repository=repository,
        parent__isnull=True,
    )
    hierarchy = build_hierarchy(top_level_units)

    return render(
        request,
        "repository/hierarchy.html",
        {
            "repository": repository,
            "hierarchy": hierarchy,
            "page_text": repository.render_setting(repository.rou_struct_page_text),
        },
    )


@is_repository_manager
def submission_type_list(request):
    types = models.RepositorySubmissionType.objects.filter(
        repository=request.repository,
    ).annotate(preprint_count=Count("preprint"))
    return render(
        request,
        "repository/submission_type_list.html",
        {
            "submission_types": types,
        },
    )


@is_repository_manager
@require_POST
def delete_submission_type(request, pk):
    obj = get_object_or_404(
        models.RepositorySubmissionType,
        pk=pk,
        repository=request.repository,
    )
    obj.delete()
    return redirect("submission_type_list")


@is_repository_manager
def edit_submission_type(request, pk=None):
    if pk:
        submission_type = get_object_or_404(models.RepositorySubmissionType, pk=pk)
    else:
        submission_type = None

    if request.method == "POST":
        form = forms.RepositorySubmissionTypeForm(
            request.POST,
            instance=submission_type,
        )
        if form.is_valid():
            obj = form.save(commit=False)
            obj.repository = request.repository  # assumes middleware provides this
            obj.save()
            return redirect("submission_type_list")
    else:
        form = forms.RepositorySubmissionTypeForm(instance=submission_type)

    return render(
        request,
        "repository/submission_type_form.html",
        {
            "form": form,
            "editing": submission_type is not None,
            "submission_type": submission_type,
        },
    )
