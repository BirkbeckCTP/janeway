import logging
import mimetypes
import os.path

from django.core.exceptions import ValidationError
from django.template import Template
from django.template.exceptions import TemplateSyntaxError
from django.utils.translation import gettext_lazy as _

logger = logging.getLogger(__name__)


class FileTypeValidator(object):
    """Validates file against given lists of extensions and mimetypes
    :param extensions: iterable object (ideally a set)
    :param mimetypes: iterable object (ideally a set)
    """

    error_messages = {
        "ext": _(
            "Extension {extension} is not allowed. "
            "Allowed extensions are: {validator.extensions}"
        ),
        "mime": _(
            "MIME type {mimetype} is not valid. Valid types are: {validator.mimetypes}"
        ),
    }

    def __init__(self, extensions=None, mimetypes=None):
        self.extensions = extensions
        self.mimetypes = mimetypes

    def __call__(self, file_):
        if self.extensions:
            self.validate_extension(file_.name)
        if self.mimetypes:
            self.validate_mimetype(file_.name)

    def validate_extension(self, file_name):
        _, extension = os.path.splitext(file_name)
        if extension not in self.extensions:
            message = self.error_messages["ext"].format(
                extension=extension,
                validator=self,
            )

            raise ValidationError(message, code="invalid_extension")

    def validate_mimetype(self, file_name):
        mimetype, _ = mimetypes.guess_type(file_name)
        if mimetype not in self.mimetypes:
            message = self.error_messages["mime"].format(
                mimetype=mimetype,
                validator=self,
            )

            raise ValidationError(message, code="invalidi_mimetype")


def validate_email_setting(value):
    try:
        template = Template(value)
    except TemplateSyntaxError as error:
        raise ValidationError(str(error))


# Journal.code and Repository.short_name both occupy the single path segment
# which may clash with press-level routes.
RESERVED_URL_PREFIXES = frozenset(
    {
        "404",
        "500",
        "__debug__",
        "__reload__",
        "accessibility",
        "admin",
        "alt-text",
        "api",
        "api-auth",
        "article",
        "articles",
        "authors",
        "cms",
        "collection",
        "collections",
        "conferences",
        "contact",
        "control_user",
        "copyediting",
        "cover",
        "cron",
        "dashboard",
        "discussion",
        "doi_manager",
        "download",
        "edit",
        "editorialteam",
        "email",
        "feed",
        "homepage",
        "i18n",
        "identifiers",
        "install",
        "issue",
        "issues",
        "journals",
        "jsi18n",
        "kanban",
        "keywords",
        "login",
        "logout",
        "manage",
        "manager",
        "media",
        "metrics",
        "news",
        "note",
        "oidc",
        "permission",
        "plugins",
        "press",
        "preview",
        "production",
        "profile",
        "proofing",
        "publish",
        "register",
        "reports",
        "repository",
        "reset",
        "review",
        "reviewer",
        "robots.txt",
        "rss",
        "search",
        "set-timezone",
        "site",
        "sitemap.xml",
        "static",
        "subject",
        "submissions",
        "submit",
        "summernote",
        "transform",
        "typesetting",
        "user",
        "utils",
        "volume",
        "workflow",
    }
)


def _normalise(value):
    return (value or "").strip().lower()


def is_reserved(value):
    return bool(value) and _normalise(value) in RESERVED_URL_PREFIXES


def validate_code(value, kind, max_length, exclude_pk=None):
    # Reserved words and cross-model collisions protect the press-level URL
    # namespace. Without a Press no site is served (the site middleware
    # redirects every request), so there's nothing to protect. This only
    # arises when journals are created outside a running site, e.g. in
    # tests or scripts.
    from press.models import Press

    if not Press.objects.exists():
        return

    journal_codes, repository_codes = _existing_codes(kind, exclude_pk)
    taken = journal_codes | repository_codes

    if is_reserved(value):
        raise ValidationError(
            _code_error_message(
                "reserved",
                value,
                kind,
                _find_available_code(value, kind, max_length, taken),
            ),
            code="reserved",
        )

    held_by = _held_by(value, journal_codes, repository_codes)
    if held_by:
        raise ValidationError(
            _code_error_message(
                held_by,
                value,
                kind,
                _find_available_code(value, kind, max_length, taken),
            ),
            code=held_by,
        )


def _held_by(value, journal_codes, repository_codes):
    """Returns "journal" or "repository" — whichever set already holds
    `value` (case-insensitively) — or None if it's in neither.
    The sets are expected to be normalised, as _existing_codes() returns them.
    """
    value = _normalise(value)
    if value in journal_codes:
        return "journal"
    if value in repository_codes:
        return "repository"
    return None


def _existing_codes(kind, exclude_pk):
    """(journal_codes, repository_codes) — every Journal.code and every
    Repository.short_name currently in use, normalised to lowercase, as two
    sets. Fetched once per validate_code() call and reused.
    """
    # Deferred imports: core.validators must not import journal/repository
    # models at module load time (those apps import core.validators).
    from journal.models import Journal
    from repository.models import Repository

    journal_qs = Journal.objects.all()
    repository_qs = Repository.objects.all()
    if exclude_pk:
        if kind == "journal":
            journal_qs = journal_qs.exclude(pk=exclude_pk)
        else:
            repository_qs = repository_qs.exclude(pk=exclude_pk)

    return (
        {_normalise(code) for code in journal_qs.values_list("code", flat=True)},
        {
            _normalise(code)
            for code in repository_qs.values_list("short_name", flat=True)
        },
    )


def _find_available_code(value, kind, max_length, taken):
    """
    "journal" or "repository" — determines the prefix/suffix letter ("j"/"r").
    Returns None (never raises) if no available candidate can be found (highly unlikely edgecase)
    """
    letter = "j" if kind == "journal" else "r"
    base = _normalise(value)

    def available(candidate):
        candidate = candidate[:max_length]
        if not candidate or is_reserved(candidate) or candidate in taken:
            return None
        return candidate

    for candidate in (
        (letter + base)[:max_length],
        (base + letter)[:max_length],
    ):
        result = available(candidate)
        if result:
            return result

    # Fallback: number the code (cms2, cms3, ...), trimming the base so the
    # number always fits within max_length
    for number in range(2, 1000):
        suffix = str(number)
        result = available(base[: max_length - len(suffix)] + suffix)
        if result:
            return result

    # Practically unreachable. Log it for diagnosis, but the user never sees a
    # failed-suggestion state; callers just omit the clause.
    logger.warning(
        "Could not generate an available %s code suggestion for %r.",
        kind,
        value,
    )
    return None


def _code_error_message(error_type, value, kind, suggestion):
    """
    Builds the user-facing message for a validate_code() failure.
    `error_type`/`suggestion` are validate_code()'s own findings; `kind` is
    the caller's own kind, needed only to phrase "another repository" (the
    value's own model held it) vs "a repository" (the other model did).
    """
    if error_type == "reserved":
        if suggestion:
            return _(
                "'%(value)s' can't be used because it conflicts with a "
                "built-in Janeway system page (a code of '%(value)s' would "
                "collide with the site's /%(value)s/ area). Try "
                "'%(suggestion)s' instead, or choose your own alternative."
            ) % {"value": value, "suggestion": suggestion}
        return _(
            "'%(value)s' can't be used because it conflicts with a built-in "
            "Janeway system page (a code of '%(value)s' would collide with "
            "the site's /%(value)s/ area). Please choose a different code."
        ) % {"value": value}

    # Whole phrases, so each can be translated as a unit
    taken_by_phrases = {
        ("journal", True): _("another journal"),
        ("journal", False): _("a journal"),
        ("repository", True): _("another repository"),
        ("repository", False): _("a repository"),
    }
    taken_by = taken_by_phrases[(error_type, error_type == kind)]
    if suggestion:
        return _(
            "'%(value)s' is already in use by %(taken_by)s. Try "
            "'%(suggestion)s' instead, or choose your own alternative."
        ) % {"value": value, "taken_by": taken_by, "suggestion": suggestion}
    return _(
        "'%(value)s' is already in use by %(taken_by)s. Please choose a different code."
    ) % {"value": value, "taken_by": taken_by}
