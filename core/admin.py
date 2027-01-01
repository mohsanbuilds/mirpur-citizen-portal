from urllib.parse import quote

from django.conf import settings
from django.contrib import admin
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme

from .models import (
    AssistantCommissioner,
    ComplaintCategory,
    Department,
    OverseasVerificationReviewLog,
    Tehsil,
)

DJANGO_MAINTENANCE_GROUP_NAME = "Django Maintenance Admin"


def is_django_maintenance_admin(user) -> bool:
    """Grant Django /admin/ access only to active, non-archived, staff Django superusers
    explicitly assigned to the 'Django Maintenance Admin' group.

    Routine Portal SUPER_ADMIN accounts (including those with is_superuser=True for
    portal recovery compatibility) are excluded unless explicitly placed in that group.
    """
    if not user or not getattr(user, "is_authenticated", False):
        return False
    if not getattr(user, "is_active", False):
        return False
    if not getattr(user, "is_staff", False):
        return False
    if getattr(user, "is_archived", False):
        return False
    if not getattr(user, "is_superuser", False):
        return False
    return user.groups.filter(name=DJANGO_MAINTENANCE_GROUP_NAME).exists()


def _maintenance_admin_has_permission(request):
    """Restrict Django AdminSite entry strictly to explicitly authorized maintenance admins."""
    return is_django_maintenance_admin(getattr(request, "user", None))


_orig_admin_login = admin.site.login


def _two_factor_enforced_admin_login(request, extra_context=None):
    """Prevent password-only authentication via /admin/login/ when mandatory 2FA is active."""
    if getattr(settings, "OTP_2FA_ENABLED", False) and (
        request.method == "POST" or not getattr(request.user, "is_authenticated", False)
    ):
        next_raw = str(request.GET.get("next") or request.POST.get("next") or "/admin/").strip()
        if not url_has_allowed_host_and_scheme(
            url=next_raw,
            allowed_hosts={request.get_host()},
            require_https=request.is_secure(),
        ):
            next_raw = "/admin/"
        return redirect(f"{reverse('staff_login')}?next={quote(next_raw, safe='/?=&')}")
    return _orig_admin_login(request, extra_context=extra_context)


admin.site.has_permission = _maintenance_admin_has_permission
admin.site.login = _two_factor_enforced_admin_login
admin.site.disable_action("delete_selected")


class _MaintenanceReferenceModelAdmin(admin.ModelAdmin):
    """Hardened ModelAdmin for technical reference data only.

    Restricts all operations to approved Django maintenance admins and disables
    bulk actions and object deletion so Django Admin cannot bypass portal
    audit/archival and workflow controls.
    """

    actions = None

    def has_module_permission(self, request):
        return is_django_maintenance_admin(request.user)

    def has_view_permission(self, request, obj=None):
        return is_django_maintenance_admin(request.user)

    def has_add_permission(self, request):
        return is_django_maintenance_admin(request.user)

    def has_change_permission(self, request, obj=None):
        return is_django_maintenance_admin(request.user)

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AssistantCommissioner)
class AssistantCommissionerAdmin(_MaintenanceReferenceModelAdmin):
    list_display = ("name", "is_active", "tehsil_count", "complaint_count", "created_at")
    list_filter = ("is_active",)
    search_fields = ("name",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(Tehsil)
class TehsilAdmin(_MaintenanceReferenceModelAdmin):
    list_display = ("name", "ac", "is_active", "complaint_count", "created_at")
    list_filter = ("ac", "is_active")
    search_fields = ("name", "ac__name")
    readonly_fields = ("created_at", "updated_at")


@admin.register(ComplaintCategory)
class ComplaintCategoryAdmin(_MaintenanceReferenceModelAdmin):
    list_display = ("name", "default_department", "is_other", "is_active")
    list_filter = ("is_active", "is_other")
    search_fields = ("name",)


@admin.register(Department)
class DepartmentAdmin(_MaintenanceReferenceModelAdmin):
    list_display = ("name", "code", "is_active")
    list_filter = ("is_active",)
    search_fields = ("name", "code")


class OverseasVerificationReviewLogAdmin(admin.ModelAdmin):
    """Unregistered read-only ModelAdmin definition retained for unit-level verification."""

    list_display = (
        "application_ref_snapshot",
        "action",
        "from_status",
        "to_status",
        "submission_round",
        "performed_by_name_snapshot",
        "performed_by_role_snapshot",
        "timestamp",
    )
    list_filter = ("action", "from_status", "to_status", "timestamp")
    search_fields = (
        "application_ref_snapshot",
        "applicant_name_snapshot",
        "performed_by_name_snapshot",
    )
    ordering = ("-timestamp", "-id")
    actions = None
    readonly_fields = (
        "profile",
        "application_ref_snapshot",
        "applicant_name_snapshot",
        "performed_by",
        "performed_by_name_snapshot",
        "performed_by_role_snapshot",
        "action",
        "from_status",
        "to_status",
        "submission_round",
        "public_note",
        "internal_note",
        "ip_address",
        "metadata",
        "timestamp",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
