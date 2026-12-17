from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.core.exceptions import ValidationError
from .models import (
    AssistantCommissioner,
    Complaint,
    ComplaintCategory,
    Department,
    InvestigationReport,
    OverseasApplicantProfile,
    OverseasComplaintDetails,
    OverseasVerificationDocument,
    OverseasVerificationNotification,
    OverseasVerificationReviewLog,
    Tehsil,
    User,
)


def _super_admin_has_permission(request):
    """Restrict Django Admin (including /admin/password_change/) to Super Administrators."""
    user = request.user
    return bool(
        user.is_active
        and user.is_authenticated
        and not getattr(user, "is_archived", False)
        and (getattr(user, "role", None) == User.Role.SUPER_ADMIN or user.is_superuser)
    )


admin.site.has_permission = _super_admin_has_permission


@admin.register(AssistantCommissioner)
class AssistantCommissionerAdmin(admin.ModelAdmin):
    list_display = ("name", "is_active", "tehsil_count", "complaint_count", "created_at")
    list_filter = ("is_active",)
    search_fields = ("name",)


@admin.register(Tehsil)
class TehsilAdmin(admin.ModelAdmin):
    list_display = ("name", "ac", "is_active", "complaint_count", "created_at")
    list_filter = ("ac", "is_active")
    search_fields = ("name", "ac__name")


@admin.register(ComplaintCategory)
class ComplaintCategoryAdmin(admin.ModelAdmin):
    list_display = ("name", "default_department", "is_other", "is_active")
    list_filter = ("is_active", "is_other")
    search_fields = ("name",)


@admin.register(Department)
class DepartmentAdmin(admin.ModelAdmin):
    list_display = ("name", "code", "is_active")
    list_filter = ("is_active",)
    search_fields = ("name", "code")


@admin.register(Complaint)
class ComplaintAdmin(admin.ModelAdmin):
    list_display = (
        "reference_no",
        "submission_channel",
        "subject",
        "category",
        "tehsil",
        "status",
        "dc_approved",
        "created_at",
    )
    list_filter = ("submission_channel", "status", "dc_approved", "category", "tehsil", "created_at")
    search_fields = ("reference_no", "subject", "description", "citizen__full_name", "citizen__cnic")
    ordering = ("-created_at",)
    readonly_fields = ("created_at", "updated_at")

    def save_model(self, request, obj, form, change):
        if obj.tehsil_ref and obj.ac:
            if obj.tehsil_ref.ac_id != obj.ac_id:
                raise ValidationError(
                    f"Tehsil '{obj.tehsil_ref.name}' does not belong to Assistant Commissioner '{obj.ac.name}'."
                )
        if obj.tehsil_ref and not obj.tehsil_ref.is_active:
            raise ValidationError(f"Tehsil '{obj.tehsil_ref.name}' is inactive.")
        if obj.ac and not obj.ac.is_active:
            raise ValidationError(f"Assistant Commissioner '{obj.ac.name}' is inactive.")
        wants_resolve = obj.status == Complaint.Status.RESOLVED or obj.dc_approved
        if wants_resolve:
            current_rep = getattr(obj, "current_report", None)
            has_accepted = current_rep and current_rep.status == InvestigationReport.Status.ACCEPTED
            if not has_accepted:
                raise ValidationError(
                    "Final resolution is unavailable: requires a valid investigation report accepted by the Assistant Commissioner and approved by the Deputy Commissioner."
                )
        super().save_model(request, obj, form, change)


@admin.register(InvestigationReport)
class InvestigationReportAdmin(admin.ModelAdmin):
    list_display = ("complaint", "version", "status", "submitted_by", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("complaint__reference_no", "findings", "summary", "submitted_by__full_name")
    ordering = ("-created_at",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(OverseasComplaintDetails)
class OverseasComplaintDetailsAdmin(admin.ModelAdmin):
    list_display = (
        "complaint",
        "applicant_name",
        "country",
        "city",
        "international_phone",
        "contact_email",
        "created_at",
    )
    list_filter = ("country", "created_at")
    search_fields = (
        "complaint__reference_no",
        "applicant_name",
        "nicop_passport_no",
        "country",
        "city",
        "contact_email",
    )
    ordering = ("-created_at",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(OverseasApplicantProfile)
class OverseasApplicantProfileAdmin(admin.ModelAdmin):
    list_display = (
        "application_ref",
        "user",
        "status",
        "declared_country",
        "declared_city",
        "submission_mode",
        "resubmission_count",
        "submitted_at",
        "reviewed_by",
        "reviewed_at",
    )
    list_filter = ("status", "submission_mode", "declared_country", "submitted_at")
    search_fields = (
        "application_ref",
        "user__full_name",
        "declared_country",
        "declared_city",
    )
    ordering = ("-submitted_at", "-created_at")
    readonly_fields = ("application_ref", "created_at", "updated_at")


@admin.register(OverseasVerificationDocument)
class OverseasVerificationDocumentAdmin(admin.ModelAdmin):
    list_display = (
        "profile",
        "submission_round",
        "document_side",
        "verified_content_type",
        "file_size",
        "scan_status",
        "scan_checked_at",
        "is_active",
        "uploaded_at",
    )
    list_filter = ("document_side", "verified_content_type", "scan_status", "is_active", "uploaded_at")
    search_fields = ("profile__application_ref", "original_filename", "sha256_checksum")
    ordering = ("-uploaded_at",)
    readonly_fields = (
        "file",
        "original_filename",
        "verified_content_type",
        "file_size",
        "sha256_checksum",
        "scan_status",
        "scan_checked_at",
        "scan_engine",
        "scan_detail",
        "uploaded_at",
    )


@admin.register(OverseasVerificationReviewLog)
class OverseasVerificationReviewLogAdmin(admin.ModelAdmin):
    """Read-only Django Admin view enforcing append-only audit history."""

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


@admin.register(OverseasVerificationNotification)
class OverseasVerificationNotificationAdmin(admin.ModelAdmin):
    """Read-only audit listing for Stage 4 Overseas Verification email delivery records."""

    list_display = (
        "profile",
        "event_type",
        "submission_round",
        "status",
        "failure_reason",
        "attempt_count",
        "created_at",
        "sent_at",
    )
    list_filter = ("event_type", "status", "created_at")
    ordering = ("-created_at", "-id")
    actions = None
    readonly_fields = (
        "profile",
        "source_review_log",
        "event_type",
        "submission_round",
        "idempotency_key",
        "recipient_email",
        "status",
        "failure_reason",
        "attempt_count",
        "created_at",
        "sent_at",
        "updated_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display = (
        "cnic",
        "full_name",
        "phone",
        "role",
        "tehsil",
        "is_active",
        "is_archived",
        "is_staff",
        "exclude_from_public_statistics",
    )
    list_filter = ("role", "is_active", "is_archived", "is_staff", "exclude_from_public_statistics", "tehsil")
    search_fields = ("cnic", "full_name", "phone", "email")
    ordering = ("-created_at",)

    fieldsets = (
        (None, {"fields": ("cnic", "password")}),
        ("Personal Info", {"fields": ("full_name", "phone", "email")}),
        ("Role & Jurisdiction", {"fields": ("role", "tehsil", "must_change_password")}),
        ("Permissions", {"fields": ("is_active", "is_archived", "archived_at", "archived_by", "is_staff", "is_superuser", "groups", "user_permissions")}),
        ("Statistics", {"fields": ("exclude_from_public_statistics",)}),
    )

    add_fieldsets = (
        (
            None,
            {
                "classes": ("wide",),
                "fields": (
                    "cnic",
                    "full_name",
                    "phone",
                    "role",
                    "tehsil",
                    "password",
                    "is_active",
                ),
            },
        ),
    )
