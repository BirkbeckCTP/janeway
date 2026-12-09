__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"


from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.utils.safestring import mark_safe
from django.template.defaultfilters import truncatewords
from django.conf import settings

from utils import admin_utils
from core import models, forms
from journal import models as journal_models
from repository import models as repository_models


class AccountRoleAdmin(admin.ModelAdmin):
    list_display = ("user", "role", "journal")
    list_filter = ("journal", "role")
    search_fields = (
        "user__first_name",
        "user__last_name",
        "user__email",
        "user__orcid",
        "role__slug",
        "role__name",
        "journal__code",
    )
    raw_id_fields = ("user",)


class SettingAdmin(admin.ModelAdmin):
    """Displays Setting objects in the Django admin interface."""

    list_display = ("pk", "name", "pretty_name", "group", "types", "is_translatable")
    list_filter = ("group", "types", "is_translatable")
    search_fields = ("name", "pretty_name", "description")
    list_display_links = (
        "name",
        "pretty_name",
    )

    inlines = [admin_utils.SettingValueInline]


class AccountAdmin(UserAdmin):
    """Displays Account objects in the Django admin interface."""

    list_display = (
        "id",
        "email",
        "orcid",
        "first_name",
        "middle_name",
        "last_name",
        "_roles_in",
        "last_login",
    )
    list_display_links = ("id", "email")
    list_filter = (
        "accountrole__journal",
        "repositoryrole__repository__short_name",
        "is_active",
        "is_staff",
        "is_admin",
        "is_superuser",
        "last_login",
    )
    search_fields = (
        "id",
        "username",
        "email",
        "first_name",
        "middle_name",
        "last_name",
        "orcid",
        "controlledaffiliation__organization__labels__value",
        "controlledaffiliation__organization__acronyms__value",
        "controlledaffiliation__organization__custom_label__value",
        "biography",
        "signature",
    )

    fieldsets = UserAdmin.fieldsets + (
        (
            None,
            {
                "fields": (
                    "name_prefix",
                    "middle_name",
                    "orcid",
                    "orcid_token",
                    "orcid_token_expiration",
                    "date_orcid_requested",
                    "twitter",
                    "linkedin",
                    "facebook",
                    "github",
                    "website",
                    "biography",
                    "enable_public_profile",
                    "signature",
                    "profile_image",
                    "interest",
                    "preferred_timezone",
                )
            },
        ),
    )

    add_form = forms.UserCreationFormExtended
    add_fieldsets = (
        (
            None,
            {
                "classes": ("wide",),
                "fields": (
                    "email",
                    "first_name",
                    "last_name",
                    "password1",
                    "password2",
                ),
            },
        ),
    )

    raw_id_fields = ("interest",)

    inlines = [
        admin_utils.ControlledAffiliationInline,
        admin_utils.AccountRoleInline,
        admin_utils.RepositoryRoleInline,
        admin_utils.EditorialGroupMemberInline,
        admin_utils.StaffGroupMemberInline,
        admin_utils.ContactPersonInline,
        admin_utils.PasswordResetInline,
    ]

    actions = ["remove_orcid"]

    @admin.action(description="Remove ORCID iD (and revoke token)")
    def remove_orcid(self, request, queryset):
        for account in queryset:
            account.remove_orcid()
        self.message_user(
            request, f"Removed ORCID iD from {queryset.count()} accounts."
        )

    def get_readonly_fields(self, request, obj=None):
        ro_fields = ["orcid_token", "orcid_token_expiration", "date_orcid_requested"]
        if settings.ENABLE_ORCID:
            ro_fields.append("orcid")
        return ro_fields

    def _roles_in(self, obj):
        if obj:
            journals = journal_models.Journal.objects.filter(
                accountrole__user=obj,
            ).distinct()
            repositories = repository_models.Repository.objects.filter(
                repositoryrole__user=obj,
            ).distinct()
            return ", ".join(
                [str(journal) for journal in journals]
                + [repository.short_name for repository in repositories]
            )
        else:
            return ""


class RoleAdmin(admin.ModelAdmin):
    """Displays Role objects in the Django admin interface."""

    list_display = ("slug", "name")
    search_fields = (
        "slug",
        "name",
    )


class PasswordResetAdmin(admin.ModelAdmin):
    """Displays Password Reset Data"""

    list_display = ("account", "expiry", "expired")
    search_fields = (
        "account__first_name",
        "account__last_name",
        "account__orcid",
        "account__email",
    )
    list_filter = ("expired", "expiry")
    raw_id_fields = ("account",)
    date_hierarchy = "expiry"


class SettingValueAdmin(admin.ModelAdmin):
    list_display = ("_setting_name", "value", "journal")
    list_filter = (
        "journal",
        "setting__types",
    )
    search_fields = (
        "setting__name",
        "setting__pretty_name",
        "setting__group__name",
        "setting__types",
        "value",
    )
    raw_id_fields = (
        "setting",
        "journal",
    )

    @staticmethod
    def apply_select_related(self, qs):
        return qs.prefetch_related("journal", "setting")

    def _setting_name(self, obj):
        return obj.setting.name if obj else ""


class CountryAdmin(admin.ModelAdmin):
    list_display = ("code", "name")
    search_fields = ("code", "name")


class HomepageElementAdmin(admin.ModelAdmin):
    """Displays Setting objects in the Django admin interface."""

    list_display = (
        "name",
        "active",
        "object",
        "sequence",
        "configure_url",
        "template_path",
        "available_to_press",
        "has_config",
    )
    list_filter = (
        admin_utils.GenericRelationJournalFilter,
        admin_utils.GenericRelationPressFilter,
        "name",
        "active",
        "has_config",
        "configure_url",
        "template_path",
    )
    search_fields = ("name",)


class FileAdmin(admin.ModelAdmin):
    """displays files"""

    list_display = (
        "id",
        "original_filename",
        "last_modified",
        "label",
        "owner",
        "article_pk",
        "_journal",
    )
    list_display_links = ("original_filename",)
    list_filter = (
        admin_utils.ArticleIDJournalFilter,
        "last_modified",
        "date_uploaded",
        "mime_type",
        "is_galley",
    )
    search_fields = (
        "original_filename",
        "uuid_filename",
        "article_id",
        "label",
        "description",
        "owner__email",
        "owner__first_name",
        "owner__last_name",
    )
    raw_id_fields = ("owner", "history", "text")
    readonly_fields = ["article_id"]

    def article_pk(self, obj):
        if obj and obj.article_id:
            link = '<a href="/admin/submission/article/{pk}/change/">{pk}</a>'.format(
                pk=obj.article_id
            )
            return mark_safe(link)
        else:
            return "-"

    def _journal(self, obj):
        if obj and obj.article_id:
            return journal_models.Journal.objects.get(article__pk=obj.article_id).code


class FileHistoryAdmin(admin.ModelAdmin):
    """displays file history objects"""

    list_display = (
        "id",
        "original_filename",
        "label",
        "owner",
        "history_seq",
        "article_id",
    )
    list_filter = ("mime_type",)
    search_fields = (
        "original_filename",
        "uuid_filename",
        "article_id",
        "label",
        "description",
        "owner__first_name",
        "owner__last_name",
        "owner__email",
    )
    raw_id_fields = ("owner",)


class XSLFileAdmin(admin.ModelAdmin):
    """Displays Setting objects in the Django admin interface."""

    list_display = (
        "label",
        "date_uploaded",
        "file",
        "original_filename",
        "journal",
        "_comments",
    )
    list_filter = ("journal", "date_uploaded", "label")
    search_fields = ("label", "original_filename", "comments")
    date_hierarchy = "date_uploaded"

    def _comments(self, obj):
        return truncatewords(obj.comments, 10) if obj else ""


class SupplementaryFileAdmin(admin.ModelAdmin):
    list_display = (
        "label",
        "file",
        "_date_uploaded",
        "_last_modified",
        "doi",
        "mime_type",
        "_journal",
    )
    list_filter = (
        admin_utils.FileArticleIDJournalFilter,
        "file__date_uploaded",
        "file__last_modified",
        "file__mime_type",
    )
    search_fields = ("file__label", "doi", "file__original_filename")

    def _date_uploaded(self, obj):
        return obj.file.date_uploaded if obj else ""

    def _last_modified(self, obj):
        return obj.file.last_modified if obj else ""

    def _journal(self, obj):
        if obj and obj.file.article_id:
            return journal_models.Journal.objects.get(
                article__pk=obj.file.article_id
            ).code


class InterestAdmin(admin.ModelAdmin):
    list_display = ("pk", "name", "_journals")
    list_display_links = (
        "pk",
        "name",
    )
    list_filter = ("account__accountrole__journal",)
    search_fields = (
        "pk",
        "name",
    )

    def _journals(self, obj):
        if obj and obj.account_set:
            journals = journal_models.Journal.objects.filter(
                accountrole__user__interest=obj,
            ).distinct()
            return ", ".join([journal.code for journal in journals])
        else:
            return ""

    inlines = [
        admin_utils.AccountInterestInline,
    ]


class TaskAdmin(admin.ModelAdmin):
    list_display = (
        "pk",
        "title",
        "object",
        "completed_by",
        "created",
        "due",
        "completed",
    )
    list_display_links = (
        "pk",
        "title",
    )
    list_filter = (
        admin_utils.GenericRelationArticleJournalFilter,
        admin_utils.GenericRelationPreprintRepositoryFilter,
        "title",
        "created",
        "due",
        "completed",
    )
    search_fields = (
        "pk",
        "title",
        "link",
        "completed_by__first_name",
        "completed_by__last_name",
        "completed_by__email",
    )


class TaskCompleteEventsAdmin(admin.ModelAdmin):
    list_display = (
        "pk",
        "event_name",
    )
    list_display_links = (
        "pk",
        "event_name",
    )


class WorkflowAdmin(admin.ModelAdmin):
    list_display = ("journal",)
    raw_id_fields = ("elements",)


class WorkflowElementAdmin(admin.ModelAdmin):
    list_display = (
        "element_name",
        "journal",
        "handshake_url",
        "jump_url",
        "stage",
        "order",
    )
    list_filter = ("journal", "element_name", "stage")
    search_fields = ("journal__code", "element_name", "stage")


class WorkflowLogAdmin(admin_utils.ArticleFKModelAdmin):
    list_display = (
        "pk",
        "_article",
        "_journal",
        "_workflow_element",
        "_stage",
        "timestamp",
    )
    list_filter = (
        "element__journal",
        "element__element_name",
        "timestamp",
    )
    search_fields = (
        "article__title",
        "element__element_name",
        "element__stage",
        "element__journal__code",
    )
    date_hierarchy = "timestamp"
    raw_id_fields = ("article", "user")

    def _stage(self, obj):
        return obj.element.stage if obj else ""

    def _workflow_element(self, obj):
        return obj.element.element_name if obj else ""


class OrcidTokenAdmin(admin.ModelAdmin):
    list_display = ("token", "orcid", "expiry")
    list_filter = ("expiry",)
    search_fields = ("orcid",)
    date_hierarchy = "expiry"


class SettingGroupAdmin(admin.ModelAdmin):
    list_display = ("pk", "name", "enabled")
    list_filter = ("enabled",)
    search_fields = ("name",)
    list_display_links = ("name",)


class GalleyAdmin(admin.ModelAdmin):
    list_display = (
        "pk",
        "label",
        "last_modified",
        "type",
        "article_pk",
        "file_link",
        "file",
        "_journal",
    )
    list_filter = (
        admin_utils.ArticleIDJournalFilter,
        "last_modified",
        "type",
        "is_remote",
        "public",
    )
    search_fields = (
        "label",
        "article__title",
        "file__original_filename",
        "article__id",
    )
    raw_id_fields = ("article", "file", "css_file")
    filter_horizontal = ("images",)
    date_hierarchy = "last_modified"

    def article_pk(self, obj):
        if obj and obj.article_id:
            link = '<a href="/admin/submission/article/{pk}/change/">{pk}</a>'.format(
                pk=obj.article_id
            )
            return mark_safe(link)
        else:
            return "-"

    def file_link(self, obj):
        if obj and obj.file:
            link = '<a href="/admin/core/file/{pk}/change/">{pk}</a>'.format(
                pk=obj.file.pk
            )
            return mark_safe(link)
        else:
            return "-"

    def _journal(self, obj):
        if obj and obj.article_id:
            return journal_models.Journal.objects.get(article__pk=obj.article_id).code


class EditorialGroupAdmin(admin.ModelAdmin):
    list_display = ("name", "journal", "press", "sequence", "display_profile_images")
    list_filter = ("journal", "press")
    search_fields = ("name",)

    inlines = [admin_utils.EditorialGroupMemberInline]


class EditorialMemberAdmin(admin.ModelAdmin):
    list_display = ("pk", "user", "group", "_journal", "sequence")
    list_filter = ("group__journal", "group")
    raw_id_fields = ("user",)
    search_fields = (
        "pk",
        "user__first_name",
        "user__last_name",
        "user__email",
        "group__name",
        "group__description",
    )

    def _journal(self, obj):
        return obj.group.journal if obj else ""


class ContactPersonAdmin(admin.ModelAdmin):
    list_display = ("_name", "_email", "role", "object", "sequence")
    list_filter = (
        admin_utils.GenericRelationJournalFilter,
        admin_utils.GenericRelationPressFilter,
    )
    search_fields = (
        "account__first_name",
        "account__middle_name",
        "account__last_name",
        "account__email",
        "role",
    )
    raw_id_fields = ("account",)

    def _name(self, obj):
        return obj.account.full_name() if obj and obj.account else ""

    def _email(self, obj):
        return obj.account.email if obj and obj.account else ""


class DomainAliasAdmin(admin.ModelAdmin):
    list_display = ("domain", "redirect", "site_object", "redirect_url")
    list_filter = ("journal", "press")
    search_fields = ("domain",)


class LoginAttemptAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "user_agent", "timestamp")
    list_filter = ("timestamp",)
    search_fields = (
        "ip_address",
        "user_agent",
    )
    date_hierarchy = "timestamp"


class AccessRequestAdmin(admin.ModelAdmin):
    list_display = ("user", "journal", "repository", "role", "requested", "processed")
    list_filter = ("journal", "repository", "role", "processed")
    search_fields = (
        "user__first_name",
        "user__last_name",
        "user__email",
        "journal__code",
        "repository__short_name",
        "role__slug",
        "role__name",
    )
    raw_id_fields = ("user",)
    date_hierarchy = "requested"


class OrganizationAdmin(admin.ModelAdmin):
    list_display = (
        "pk",
        "ror_id",
        "_ror_display",
        "_custom_label",
        "website",
        "_locations",
        "ror_status",
    )
    list_display_links = ("pk", "ror_id")
    list_filter = (
        "ror_status",
        admin_utils.ROROrgNameTypeFilter,
        "locations__country",
    )
    search_fields = (
        "pk",
        "ror_display__value",
        "custom_label__value",
        "labels__value",
        "aliases__value",
        "acronyms__value",
        "website",
        "ror_id",
    )
    raw_id_fields = ("locations",)

    inlines = [
        admin_utils.OrgRORDisplayInline,
        admin_utils.OrgRORLabelInline,
        admin_utils.OrgAliasInline,
        admin_utils.OrgAcronymInline,
        admin_utils.OrgCustomLabelInline,
    ]

    def _ror_display(self, obj):
        return obj.ror_display if obj and obj.ror_display else ""

    def _locations(self, obj):
        return "; ".join([str(l) for l in obj.locations.all()]) if obj else ""

    def _custom_label(self, obj):
        return obj.custom_label if obj and obj.custom_label else ""


class OrganizationNameAdmin(admin.ModelAdmin):
    list_display = ("pk", "value", "language")
    list_display_links = ("pk", "value")
    search_fields = ("pk", "value")
    raw_id_fields = (
        "ror_display_for",
        "custom_label_for",
        "label_for",
        "alias_for",
        "acronym_for",
    )

    def _ror_display(self, obj):
        return obj.ror_display if obj and obj.ror_display else ""

    def _locations(self, obj):
        return "; ".join([str(l) for l in obj.locations.all()]) if obj else ""

    def _custom_label(self, obj):
        return obj.custom_label if obj and obj.custom_label else ""


class LocationAdmin(admin.ModelAdmin):
    list_display = ("pk", "name", "country", "geonames_id")
    list_display_links = ("pk", "name")
    list_filter = ("country",)
    search_fields = ("pk", "name", "country__code", "country__name", "geonames_id")


class ControlledAffiliationAdmin(admin.ModelAdmin):
    list_display = (
        "pk",
        "_person",
        "organization",
        "title",
        "department",
        "start",
        "end",
    )
    list_display_links = ("pk", "_person")
    list_filter = ("start", "end", "organization__locations__country")
    search_fields = (
        "pk",
        "title",
        "department",
        "organization__ror_display__value",
        "organization__custom_label__value",
        "organization__labels__value",
        "organization__aliases__value",
        "organization__acronyms__value",
        "account__first_name",
        "account__last_name",
        "account__email",
        "frozen_author__first_name",
        "frozen_author__last_name",
        "frozen_author__frozen_email",
    )
    raw_id_fields = ("account", "frozen_author", "organization")

    def _person(self, obj):
        if obj:
            return obj.account or obj.frozen_author
        else:
            return ""


class AltTextAdmin(admin.ModelAdmin):
    list_display = (
        "content_type",
        "object_id",
        "file_path",
        "alt_text",
        "created",
        "updated",
    )
    search_fields = (
        "alt_text",
        "file_path",
    )
    list_filter = ("content_type",)


admin_list = [
    (models.AccountRole, AccountRoleAdmin),
    (models.Account, AccountAdmin),
    (
        models.Role,
        RoleAdmin,
    ),
    (models.Setting, SettingAdmin),
    (models.SettingGroup, SettingGroupAdmin),
    (models.SettingValue, SettingValueAdmin),
    (models.File, FileAdmin),
    (models.FileHistory, FileHistoryAdmin),
    (models.XSLFile, XSLFileAdmin),
    (models.SupplementaryFile, SupplementaryFileAdmin),
    (models.Interest, InterestAdmin),
    (models.Task, TaskAdmin),
    (models.TaskCompleteEvents, TaskCompleteEventsAdmin),
    (models.Galley, GalleyAdmin),
    (models.EditorialGroup, EditorialGroupAdmin),
    (models.EditorialGroupMember, EditorialMemberAdmin),
    (models.PasswordResetToken, PasswordResetAdmin),
    (models.OrcidToken, OrcidTokenAdmin),
    (models.DomainAlias, DomainAliasAdmin),
    (models.Country, CountryAdmin),
    (models.WorkflowElement, WorkflowElementAdmin),
    (models.HomepageElement, HomepageElementAdmin),
    (models.Workflow, WorkflowAdmin),
    (models.WorkflowLog, WorkflowLogAdmin),
    (models.LoginAttempt, LoginAttemptAdmin),
    (models.ContactPerson, ContactPersonAdmin),
    (models.AccessRequest, AccessRequestAdmin),
    (models.Organization, OrganizationAdmin),
    (models.OrganizationName, OrganizationNameAdmin),
    (models.Location, LocationAdmin),
    (models.ControlledAffiliation, ControlledAffiliationAdmin),
    (models.AltText, AltTextAdmin),
]

[admin.site.register(*t) for t in admin_list]
