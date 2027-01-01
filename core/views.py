import calendar
import json
import logging
import mimetypes
import os
import re
import secrets
import time
from datetime import date, datetime, time as datetime_time, timedelta, timezone as dt_timezone
from zoneinfo import ZoneInfo
from django.conf import settings
from django.contrib import messages
from django.contrib.admin.models import LogEntry
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import PasswordResetView
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Count, Min, Prefetch, Q
from django.db.models.functions import TruncDate
from urllib.parse import urlencode
from django.http import FileResponse, Http404, HttpResponse, HttpResponseForbidden, HttpResponseNotAllowed, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_POST

from .decorators import citizen_required, render_access_denied, role_required, staff_required, super_admin_required
from .jurisdiction import (
    ac_covers_complaint,
    initial_intake_complaint_q,
    is_complaint_in_initial_intake,
    resolve_ac_eligible_tehsil_names,
    resolve_ac_office,
)
from .forms import (
    ACAssignTehsildarForm,
    ACForm,
    ACReviewReportForm,
    AdminChangePasswordForm,
    AdminCnicCorrectionForm,
    AdminEmailChangeForm,
    AdminProfileEditForm,
    CitizenComplaintForm,
    CitizenForgotPasswordForm,
    CitizenLoginForm,
    CitizenLoginOTPForm,
    CitizenPasswordChangeForm,
    CitizenProfileForm,
    CitizenProfilePhotoForm,
    CitizenSetPasswordForm,
    CitizenSignupForm,
    ComplaintCategoryForm,
    ComplaintRoutingForm,
    CorrectPendingEmailForm,
    DCAssignACForm,
    DCRejectComplaintForm,
    DCReviewReportForm,
    DepartmentForm,
    InvestigationReportForm,
    OVERSEAS_COUNTRY_CHOICES,
    OfficerCreateForm,
    OfficerEditForm,
    OfficerPasswordChangeForm,
    OfficerResetPasswordForm,
    OverseasComplaintForm,
    OverseasNicopApplicationForm,
    OverseasVerificationApproveForm,
    OverseasVerificationMoreInfoForm,
    OverseasVerificationRejectForm,
    OverseasVerificationUnderReviewForm,
    PortalStaffPasswordResetForm,
    ResendVerificationEmailForm,
    StaffEnrollConfirmForm,
    StaffLoginForm,
    StaffSecondFactorForm,
    SuperAdminCreateForm,
    SuperAdminForgotPasswordForm,
    SuperAdminSetPasswordForm,
    TehsilForm,
    TehsildarProgressUpdateForm,
)
from .citizen_otp import (
    check_citizen_otp_eligibility,
    get_citizen_otp_expiry_seconds,
    get_citizen_otp_remaining_cooldown_seconds,
    issue_citizen_login_otp,
    resend_citizen_login_otp,
    verify_citizen_login_otp,
)
from .email_service import (
    build_public_portal_url,
    check_password_reset_send_limits,
    evaluate_citizen_reset_token,
    evaluate_super_admin_reset_token,
    get_password_reset_expiry_display,
    hash_security_token,
    invalidate_user_password_reset_tokens,
    is_eligible_for_citizen_password_reset,
    is_eligible_for_super_admin_password_reset,
    issue_and_send_citizen_password_reset_email,
    issue_and_send_super_admin_email_verification,
    issue_and_send_super_admin_password_reset_email,
    record_password_reset_send_attempt,
    send_portal_email,
)
from .email_verification import (
    check_verification_send_limits,
    emails_match,
    get_remaining_cooldown_seconds,
    get_verification_expiry_display,
    get_verified_client_ip,
    hash_verification_token,
    invalidate_user_verification_tokens,
    issue_and_send_verification_email,
    mask_email_address,
    record_neutral_resend_attempt,
)
from .models import (
    AdminAuditLog,
    AdminEmailChangeRequest,
    AssistantCommissioner,
    CitizenLoginOTPChallenge,
    Complaint,
    ComplaintAuditLog,
    ComplaintCategory,
    ComplaintProgressUpdate,
    Department,
    EmailVerificationSendLog,
    EmailVerificationToken,
    EncryptedTOTPDevice,
    InvestigationReport,
    LoginAttempt,
    OverseasApplicantProfile,
    OverseasVerificationAttemptLog,
    OverseasVerificationDocument,
    PasswordResetSendLog,
    PortalNotification,
    CitizenPasswordResetToken,
    Tehsil,
    User,
    normalize_cnic,
    normalize_email_address,
)
from .overseas_verification import (
    OverseasVerificationReviewError,
    OverseasVerificationSubmissionError,
    approve_overseas_profile,
    build_admin_overseas_verification_detail_context,
    build_citizen_verification_context,
    check_overseas_verification_rate_limit,
    mark_overseas_profile_under_review,
    open_overseas_document_for_super_admin,
    record_overseas_verification_attempt,
    reject_overseas_profile,
    request_more_info_overseas_profile,
    save_overseas_nicop_draft,
    submit_overseas_nicop_application,
)
from .otp_crypto import OTPEncryptionError
from .staff_otp import (
    STAFF_RECOVERY_ATTEMPT_PREFIX,
    authorize_staff_enrollment,
    build_qr_data_uri,
    build_staff_two_factor_metadata_map,
    check_staff_totp_eligibility,
    confirm_staff_totp_enrollment,
    get_formatted_manual_totp_secret,
    get_staff_two_factor_state,
    reset_staff_two_factor,
    start_staff_totp_enrollment,
    verify_staff_second_factor,
)
from .storage import (
    has_stored_profile_picture,
    open_private_nicop_file,
    open_private_profile_picture,
    private_storage,
    profile_picture_upload_path,
    safe_delete_private_profile_picture,
    sanitize_original_filename,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Pakistan Timezone (Asia/Karachi) Formatting & Serialization Helpers
# ---------------------------------------------------------------------------

PKT_TZ = ZoneInfo("Asia/Karachi")


def format_pkt_datetime(dt, include_seconds=False, full_month=False):
    """Convert a timezone-aware (or naive UTC) datetime to Asia/Karachi and format with PKT."""
    if dt is None:
        return ""
    aware_dt = timezone.make_aware(dt, dt_timezone.utc) if timezone.is_naive(dt) else dt
    local_dt = timezone.localtime(aware_dt, PKT_TZ)
    month_tok = "%B" if full_month else "%b"
    time_tok = "%I:%M:%S %p" if include_seconds else "%I:%M %p"
    return local_dt.strftime(f"%d {month_tok} %Y, {time_tok} PKT")


def format_pkt_date(dt):
    """Convert a timezone-aware (or naive UTC) datetime to Asia/Karachi calendar date string."""
    if dt is None:
        return ""
    aware_dt = timezone.make_aware(dt, dt_timezone.utc) if timezone.is_naive(dt) else dt
    return timezone.localtime(aware_dt, PKT_TZ).strftime("%d %b %Y")


def to_utc_iso(dt):
    """Serialize a datetime as an explicit UTC ISO-8601 timestamp ending in Z."""
    if dt is None:
        return ""
    aware_dt = timezone.make_aware(dt, dt_timezone.utc) if timezone.is_naive(dt) else dt
    return aware_dt.astimezone(dt_timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Rate limiting helpers
# ---------------------------------------------------------------------------

CITIZEN_LOGIN_ATTEMPT_PREFIX = "citizen_login:"
CITIZEN_LOGIN_INVALID_IDENTIFIER = "citizen_login:invalid"


def _citizen_login_rate_bucket(id_kind: str, normalized_id: str) -> str:
    """Return a scoped, hashed non-PII bucket key for citizen login rate limiting."""
    if not normalized_id:
        return CITIZEN_LOGIN_INVALID_IDENTIFIER
    digest = hash_security_token(f"{id_kind}:{normalized_id}")[:32]
    return f"{CITIZEN_LOGIN_ATTEMPT_PREFIX}{digest}"


def _is_citizen_login_rate_limited(ip: str, bucket: str | None = None) -> bool:
    """Return True if a sliding-window citizen login limit is reached for this IP or identifier bucket."""
    window_seconds = max(60, int(getattr(settings, "CITIZEN_LOGIN_RATE_LIMIT_WINDOW_SECONDS", 900)))
    max_per_identifier = max(1, int(getattr(settings, "CITIZEN_LOGIN_MAX_ATTEMPTS_PER_IDENTIFIER", 5)))
    max_per_ip = max(max_per_identifier, int(getattr(settings, "CITIZEN_LOGIN_MAX_ATTEMPTS_PER_IP", 15)))
    cutoff = timezone.now() - timedelta(seconds=window_seconds)

    base_qs = LoginAttempt.objects.filter(
        ip_address=ip,
        identifier__startswith=CITIZEN_LOGIN_ATTEMPT_PREFIX,
        succeeded=False,
        timestamp__gte=cutoff,
    )
    if bucket and bucket != CITIZEN_LOGIN_INVALID_IDENTIFIER:
        if base_qs.filter(identifier=bucket).count() >= max_per_identifier:
            return True
    return base_qs.count() >= max_per_ip


def _is_rate_limited(ip, window_seconds=900, max_attempts=5):
    """Return True if IP has exceeded max failed staff/recovery attempts (isolated from citizen/2FA recovery)."""
    cutoff = timezone.now() - timedelta(seconds=window_seconds)
    count = (
        LoginAttempt.objects.filter(
            ip_address=ip, succeeded=False, timestamp__gte=cutoff
        )
        .exclude(identifier__startswith=CITIZEN_LOGIN_ATTEMPT_PREFIX)
        .exclude(identifier__startswith=STAFF_RECOVERY_ATTEMPT_PREFIX)
        .count()
    )
    return count >= max_attempts


def _record_attempt(ip, identifier, succeeded):
    LoginAttempt.objects.create(ip_address=ip, identifier=identifier[:255], succeeded=succeeded)
    # Prune old records (keep last 7 days)
    LoginAttempt.objects.filter(timestamp__lt=timezone.now() - timedelta(days=7)).delete()



# ---------------------------------------------------------------------------
# Entry & Public Navigation
# ---------------------------------------------------------------------------

def get_registration_statistics(view="monthly", year=None, month=None, today=None):
    """Return cumulative local-date registration series (monthly or yearly) and lifetime citizen total."""
    current_tz = timezone.get_current_timezone()
    current_day = today or timezone.localdate()
    normalized_view = "yearly" if str(view or "").strip().lower() == "yearly" else "monthly"

    citizens = User.objects.filter(
        role=User.Role.CITIZEN,
        is_staff=False,
        is_superuser=False,
        exclude_from_public_statistics=False,
    ).filter(Q(email_verification_required=False) | Q(is_email_verified=True))
    total = citizens.count()

    earliest_created_at = citizens.aggregate(earliest=Min("created_at"))["earliest"]
    if earliest_created_at is not None:
        earliest_year = timezone.localtime(earliest_created_at, current_tz).year
    else:
        earliest_year = current_day.year
    min_year = min(earliest_year, current_day.year - 4)
    available_years = list(range(current_day.year, min_year - 1, -1))

    selected_year = current_day.year if year is None else int(year)
    if selected_year not in available_years and selected_year <= current_day.year:
        available_years = sorted(set(available_years + [selected_year]), reverse=True)

    dates = []
    labels = []
    tooltip_titles = []
    new_counts = []
    cumulative_counts = []

    if normalized_view == "monthly":
        selected_month = current_day.month if month is None else int(month)
        month_name = calendar.month_name[selected_month]
        month_abbr = calendar.month_abbr[selected_month]
        period_label = f"{month_name} {selected_year}"
        chart_title = f"Cumulative Citizen Registrations — {period_label}"

        month_start_day = date(selected_year, selected_month, 1)
        month_start_at = timezone.make_aware(
            datetime.combine(month_start_day, datetime_time.min), current_tz
        )
        opening_total = citizens.filter(created_at__lt=month_start_at).count()

        if (selected_year, selected_month) > (current_day.year, current_day.month):
            is_future = True
            period_new = 0
        else:
            is_future = False
            days_in_month = calendar.monthrange(selected_year, selected_month)[1]
            if (selected_year, selected_month) == (current_day.year, current_day.month):
                last_recorded_day = current_day.day
            else:
                last_recorded_day = days_in_month

            end_day_exclusive = date(selected_year, selected_month, last_recorded_day) + timedelta(days=1)
            end_at = timezone.make_aware(
                datetime.combine(end_day_exclusive, datetime_time.min), current_tz
            )
            daily_counts = {
                row["local_date"]: row["registrations"]
                for row in (
                    citizens.filter(created_at__gte=month_start_at, created_at__lt=end_at)
                    .annotate(local_date=TruncDate("created_at", tzinfo=current_tz))
                    .values("local_date")
                    .annotate(registrations=Count("pk"))
                )
            }

            running_total = opening_total
            for day_num in range(1, last_recorded_day + 1):
                registration_day = date(selected_year, selected_month, day_num)
                day_new = daily_counts.get(registration_day, 0)
                running_total += day_new
                dates.append(registration_day.isoformat())
                labels.append(f"{month_abbr} {day_num}")
                tooltip_titles.append(f"{month_abbr} {day_num}, {selected_year}")
                new_counts.append(day_new)
                cumulative_counts.append(running_total)
            period_new = sum(new_counts)
    else:
        selected_month = None
        period_label = str(selected_year)
        chart_title = f"Cumulative Citizen Registrations — {period_label}"

        year_start_day = date(selected_year, 1, 1)
        year_start_at = timezone.make_aware(
            datetime.combine(year_start_day, datetime_time.min), current_tz
        )
        opening_total = citizens.filter(created_at__lt=year_start_at).count()

        if selected_year > current_day.year:
            is_future = True
            period_new = 0
        else:
            is_future = False
            if selected_year == current_day.year:
                last_recorded_month = current_day.month
                end_day_exclusive = current_day + timedelta(days=1)
            else:
                last_recorded_month = 12
                end_day_exclusive = date(selected_year + 1, 1, 1)

            end_at = timezone.make_aware(
                datetime.combine(end_day_exclusive, datetime_time.min), current_tz
            )
            monthly_counts = {}
            for row in (
                citizens.filter(created_at__gte=year_start_at, created_at__lt=end_at)
                .annotate(local_date=TruncDate("created_at", tzinfo=current_tz))
                .values("local_date")
                .annotate(registrations=Count("pk"))
            ):
                month_idx = row["local_date"].month
                monthly_counts[month_idx] = monthly_counts.get(month_idx, 0) + row["registrations"]

            running_total = opening_total
            for month_idx in range(1, last_recorded_month + 1):
                month_new = monthly_counts.get(month_idx, 0)
                running_total += month_new
                dates.append(f"{selected_year:04d}-{month_idx:02d}")
                labels.append(calendar.month_abbr[month_idx])
                if selected_year == current_day.year and month_idx == current_day.month:
                    tooltip_titles.append(
                        f"{calendar.month_name[month_idx]} {selected_year} "
                        f"(recorded up to {calendar.month_abbr[month_idx]} {current_day.day})"
                    )
                else:
                    tooltip_titles.append(f"{calendar.month_name[month_idx]} {selected_year}")
                new_counts.append(month_new)
                cumulative_counts.append(running_total)
            period_new = sum(new_counts)

    return {
        "total": total,
        "view": normalized_view,
        "year": selected_year,
        "month": selected_month,
        "period_label": period_label,
        "chart_title": chart_title,
        "opening_total": opening_total,
        "period_new": period_new,
        "is_future": is_future,
        "available_years": available_years,
        "current_year": current_day.year,
        "current_month": current_day.month,
        "dates": dates,
        "labels": labels,
        "tooltip_titles": tooltip_titles,
        "new_counts": new_counts,
        "cumulative": cumulative_counts,
    }


def get_dc_workflow_filters():
    """Mutually exclusive Q filters for the 5 DC dashboard workflow classifications.
    1. Total Complaints: All submitted complaints in the DC's authorised scope, including closed cases.
    2. Unassigned: Open complaints without a current AC office assignment.
    3. Pending Action: Assigned complaints currently awaiting DC review or final decision.
       (Subtitle: "Awaiting your decision")
    4. In Progress: Open complaints being handled by an AC or Tehsildar, including
       awaiting Tehsildar assignment, investigation, and AC review.
    5. Officially Resolved: Complaints formally resolved through the required final DC decision.
    Plus: Rejected/cancelled cases remain in Total Complaints but not Officially Resolved.
    """
    officially_resolved_q = Q(status=Complaint.Status.RESOLVED, dc_approved=True)
    rejected_q = Q(status=Complaint.Status.REJECTED)
    terminal_q = officially_resolved_q | rejected_q

    # Unassigned: no current operational assignment to an AC or Tehsildar
    unassigned_q = ~terminal_q & Q(
        status=Complaint.Status.PENDING,
        assigned_ac__isnull=True,
        assigned_tehsildar__isnull=True,
    )

    # Pending Action: a direct report awaits DC review, or an AC-accepted report awaits DC decision
    pending_action_q = ~terminal_q & ~unassigned_q & (
        Q(status=Complaint.Status.PENDING_DC_REVIEW)
        | Q(status=Complaint.Status.RESOLVED, dc_approved=False)
        | (Q(assignment_route="DIRECT", current_report__status="SUBMITTED", responsible_office=Complaint.ResponsibleOffice.DC))
        | (Q(assignment_route="AC", current_report__status="ACCEPTED"))
    )

    # In Progress: investigation, corrections, or required AC review is ongoing
    in_progress_q = ~terminal_q & ~unassigned_q & ~pending_action_q

    return {
        "officially_resolved": officially_resolved_q,
        "rejected": rejected_q,
        "unassigned": unassigned_q,
        "pending_action": pending_action_q,
        "in_progress": in_progress_q,
    }


def get_dc_complaint_statistics():
    """Return mutually exclusive, district-wide complaint workflow totals.

    Shared by the main DC dashboard summary cards (/dashboard/dc/) and the
    dedicated Complaint Statistics vertical column chart (/dashboard/dc/analytics/).
    """
    complaints = Complaint.objects.all()
    total = complaints.count()
    filters = get_dc_workflow_filters()

    unassigned = complaints.filter(filters["unassigned"]).count()
    pending_action = complaints.filter(filters["pending_action"]).count()
    in_progress = complaints.filter(filters["in_progress"]).count()
    officially_resolved = complaints.filter(filters["officially_resolved"]).count()
    rejected = complaints.filter(filters["rejected"]).count()
    other = max(
        0,
        total - (unassigned + pending_action + in_progress + officially_resolved + rejected),
    )

    chart_categories = [
        {"key": "unassigned", "label": "Unassigned", "count": unassigned},
        {"key": "pending_action", "label": "Pending Action", "count": pending_action},
        {"key": "in_progress", "label": "In Progress", "count": in_progress},
        {
            "key": "officially_resolved",
            "label": "Officially Resolved",
            "count": officially_resolved,
        },
    ]
    if rejected > 0:
        chart_categories.append(
            {"key": "rejected", "label": "Rejected / Closed", "count": rejected}
        )
    if other > 0:
        chart_categories.append({"key": "other", "label": "Other", "count": other})

    return {
        "total": total,
        "unassigned": unassigned,
        "pending_action": pending_action,
        "in_progress": in_progress,
        "officially_resolved": officially_resolved,
        "returned": 0,
        "rejected": rejected,
        "other": other,
        "chart_categories": chart_categories,
    }


def format_dc_audit_log(log):
    """Format an audit log entry for the DC complaint history timeline with PKT timestamps."""
    action_map = {
        ComplaintAuditLog.Action.CREATED: "Complaint submitted",
        ComplaintAuditLog.Action.ASSIGNED_TO_AC: f"Assigned to AC {log.assigned_ac.name if log.assigned_ac else ''}".strip(),
        ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR: f"Assigned to Tehsildar{', ' + log.assigned_tehsil.name if log.assigned_tehsil else ''}",
        ComplaintAuditLog.Action.MARKED_IN_PROGRESS: "Investigation started",
        ComplaintAuditLog.Action.PROGRESS_UPDATED: "Investigation progress updated",
        ComplaintAuditLog.Action.REPORT_SUBMITTED: "Investigation report submitted",
        ComplaintAuditLog.Action.FORWARDED_TO_DC: "Report accepted by AC & forwarded to DC",
        ComplaintAuditLog.Action.REPORT_RETURNED: "Report returned for revision",
        ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR: "Returned to Tehsildar for further action",
        ComplaintAuditLog.Action.RETURNED_TO_AC: "Returned to AC for further action",
        ComplaintAuditLog.Action.RESOLVED: "Resolved by DC",
        ComplaintAuditLog.Action.REJECTED: "Complaint rejected / closed by DC",
        ComplaintAuditLog.Action.REASSIGNED: f"Reassigned to AC {log.assigned_ac.name if log.assigned_ac else ''}".strip(),
        ComplaintAuditLog.Action.NOTE_ADDED: "Administrative directive added",
    }
    title = action_map.get(log.action, log.get_action_display())

    if log.performed_by:
        role_disp = log.performed_by.get_role_display()
        tehsil_disp = f", {log.performed_by.tehsil}" if log.performed_by.tehsil else ""
        performer = f"{log.performed_by.full_name} ({role_disp}{tehsil_disp})"
    else:
        performer = "System / Citizen"

    summary = ""
    secondary_note = ""

    if log.action == ComplaintAuditLog.Action.CREATED:
        summary = "Citizen submitted complaint via portal."
    elif log.action == ComplaintAuditLog.Action.ASSIGNED_TO_AC:
        summary = f"Assigned to Office of the Assistant Commissioner ({log.assigned_ac.name if log.assigned_ac else ''})."
        if log.internal_note and not log.internal_note.startswith("Assigned to AC"):
            secondary_note = log.internal_note
    elif log.action == ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR:
        officer_name = log.assigned_officer.full_name if log.assigned_officer else "concerned Tehsildar"
        summary = f"Assigned to Tehsildar {officer_name}."
        if log.internal_note and not log.internal_note.startswith("Assigned to Tehsildar"):
            secondary_note = log.internal_note
    elif log.action == ComplaintAuditLog.Action.RESOLVED:
        summary = "Officially approved and resolved by Deputy Commissioner."
        if log.internal_note and log.internal_note != "Approved and closed by Deputy Commissioner.":
            secondary_note = log.internal_note
    elif log.action == ComplaintAuditLog.Action.REJECTED:
        summary = f"Case closed without resolution: {log.public_note or log.internal_note}"
        if log.internal_note and log.internal_note != log.public_note:
            secondary_note = log.internal_note
    elif log.action == ComplaintAuditLog.Action.REASSIGNED:
        summary = f"Reassigned to Office of Assistant Commissioner ({log.assigned_ac.name if log.assigned_ac else ''})."
        if log.internal_note:
            secondary_note = log.internal_note
    elif log.action == ComplaintAuditLog.Action.RETURNED_TO_AC:
        summary = "Returned by DC to Assistant Commissioner for further inquiry."
        if log.internal_note:
            secondary_note = log.internal_note
    else:
        summary = log.public_note or log.internal_note or title
        if log.internal_note and log.internal_note != summary:
            secondary_note = log.internal_note

    return {
        "title": title,
        "performer": performer,
        "timestamp_pkt": format_pkt_datetime(log.timestamp),
        "summary": summary,
        "secondary_note": secondary_note,
        "action": log.action,
        "public_note": log.public_note,
        "internal_note": log.internal_note,
    }


def _format_staff_sender_info(user, default_name="System", default_role=""):
    """Return structured sender name, role, and combined display string for staff messages."""
    if user:
        name = user.full_name
        if user.role == User.Role.DC:
            role = "Deputy Commissioner, Mirpur"
        elif user.role == User.Role.AC:
            clean_ac = (user.tehsil or "").replace("AC ", "").strip()
            role = f"Assistant Commissioner, {clean_ac}" if clean_ac else "Assistant Commissioner"
        elif user.role == User.Role.TEHSILDAR:
            role = f"Tehsildar, {user.tehsil}" if user.tehsil else "Tehsildar"
        elif user.role == User.Role.SUPER_ADMIN:
            role = "Portal Super Administrator"
        else:
            role_disp = user.get_role_display()
            role = f"{role_disp}, {user.tehsil}" if user.tehsil else role_disp
        return {
            "name": name,
            "role": role,
            "display": f"{name} ({role})",
        }
    display = f"{default_name} ({default_role})" if default_role else default_name
    return {
        "name": default_name,
        "role": default_role,
        "display": display,
    }


def _format_log_recipient(log, complaint_obj):
    """Determine intended recipient or office label for a workflow audit log."""
    action = log.action
    raw_note = (log.internal_note or "").strip()

    if action == ComplaintAuditLog.Action.NOTE_ADDED:
        if log.assigned_officer:
            off = log.assigned_officer
            t_lbl = f"Tehsildar, {off.tehsil}" if off.tehsil else "Tehsildar"
            return f"{off.full_name} ({t_lbl})"
        if log.assigned_ac:
            return f"AC {log.assigned_ac.name} Office"
        m_dir = re.match(r"^Directive added for (Tehsildar|AC)\s+([^:]+):", raw_note)
        if m_dir:
            kind, target = m_dir.group(1), m_dir.group(2).strip()
            return f"AC {target} Office" if kind == "AC" else f"Tehsildar {target}"

    if (
        action in (ComplaintAuditLog.Action.ASSIGNED_TO_AC, ComplaintAuditLog.Action.RETURNED_TO_AC)
        or (
            action == ComplaintAuditLog.Action.REASSIGNED
            and not log.assigned_officer_id
            and (
                log.assignment_route == Complaint.AssignmentRoute.AC
                or log.assigned_ac_id
            )
        )
    ):
        ac_name = (
            log.assigned_ac.name
            if log.assigned_ac
            else (complaint_obj.ac.name if complaint_obj.ac else "")
        )
        if (
            complaint_obj.assigned_ac
            and complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
            and (not log.assigned_ac_id or complaint_obj.ac_id == log.assigned_ac_id)
        ):
            office_lbl = f"AC {ac_name} Office" if ac_name else "Assistant Commissioner Office"
            return f"{complaint_obj.assigned_ac.full_name} ({office_lbl})"
        return f"AC {ac_name} Office" if ac_name else "Assistant Commissioner Office"

    if (
        action in (
            ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR,
            ComplaintAuditLog.Action.ASSIGNED,
            ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
            ComplaintAuditLog.Action.REPORT_RETURNED,
        )
        or (action == ComplaintAuditLog.Action.REASSIGNED and log.assigned_officer_id)
    ):
        off = log.assigned_officer or complaint_obj.assigned_tehsildar
        if off:
            t_lbl = f"Tehsildar, {off.tehsil}" if off.tehsil else "Tehsildar"
            return f"{off.full_name} ({t_lbl})"
        t_name = log.assigned_tehsil.name if log.assigned_tehsil else complaint_obj.get_tehsil_display()
        return f"Tehsildar Office ({t_name})" if t_name else "Tehsildar Office"

    if action == ComplaintAuditLog.Action.REPORT_SUBMITTED:
        is_dir = (
            log.assignment_route == Complaint.AssignmentRoute.DIRECT
            or (not log.assignment_route and complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT)
        )
        if is_dir:
            return "Deputy Commissioner, Mirpur"
        ac_name = complaint_obj.ac.name if complaint_obj.ac else ""
        return f"AC {ac_name} Office" if ac_name else "Assistant Commissioner Office"

    if action == ComplaintAuditLog.Action.FORWARDED_TO_DC:
        return "Deputy Commissioner, Mirpur"

    return ""


def _parse_audit_log_staff_content(log, complaint_obj):
    """Extract clean user-entered message, reassignment reason, and classification for an audit log."""
    note = (log.internal_note or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    action = log.action
    staff_message = ""
    reassignment_reason = ""
    staff_label = "Staff Remarks"
    is_instruction_event = False
    instruction_tier = ""  # "DC" or "AC"
    resets_subordinate = False

    if action == ComplaintAuditLog.Action.ASSIGNED_TO_AC:
        is_instruction_event = True
        instruction_tier = "DC"
        staff_label = "Instructions from DC"
        resets_subordinate = True
        if not re.match(r"^Assigned to AC .+ by DC .+\.$", note):
            staff_message = note

    elif action in (ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR, ComplaintAuditLog.Action.ASSIGNED):
        from_dc = (
            log.assignment_route == Complaint.AssignmentRoute.DIRECT
            or (
                not log.assignment_route
                and log.performed_by is not None
                and log.performed_by.role == User.Role.DC
            )
        )
        is_instruction_event = True
        instruction_tier = "DC" if from_dc else "AC"
        staff_label = "Instructions from DC" if from_dc else "Instructions from AC"
        if from_dc:
            resets_subordinate = True
        if not (
            re.match(r"^Assigned directly to Tehsildar .+ by DC .+\.$", note)
            or re.match(r"^Assigned to Tehsildar by AC .+\.$", note)
        ):
            staff_message = note

    elif action == ComplaintAuditLog.Action.REASSIGNED:
        from_dc = (
            log.assignment_route == Complaint.AssignmentRoute.DIRECT
            or (log.performed_by is not None and log.performed_by.role == User.Role.DC)
            or (log.assigned_ac_id is not None and not log.assigned_officer_id)
        )
        is_instruction_event = True
        instruction_tier = "DC" if from_dc else "AC"
        staff_label = "Instructions from DC" if from_dc else "Instructions from AC"
        if from_dc:
            resets_subordinate = True

        if " | Directive: " in note:
            left, right = note.split(" | Directive: ", 1)
            staff_message = right.strip()
            m_r = re.search(r"Reason:\s*(.*)$", left, re.DOTALL)
            reassignment_reason = m_r.group(1).strip().rstrip(".") if m_r else left.strip()
        elif ". Directives: " in note:
            left, right = note.split(". Directives: ", 1)
            staff_message = right.strip()
            m_r = re.search(r"Reason:\s*(.*)$", left, re.DOTALL)
            reassignment_reason = m_r.group(1).strip() if m_r else left.strip()
        elif "Reason: " in note:
            m_r = re.search(r"Reason:\s*(.*)$", note, re.DOTALL)
            reassignment_reason = m_r.group(1).strip().rstrip(".") if m_r else ""
            staff_message = ""
        elif note.startswith("Reassigned from "):
            m_rf = re.match(r"^Reassigned from .+? to .+?\.\s*(.*)$", note, re.DOTALL)
            rem = m_rf.group(1).strip() if m_rf else note
            if not re.match(r"^Assigned to Tehsildar by AC .+\.$", rem):
                staff_message = rem
        else:
            staff_message = note

    elif action == ComplaintAuditLog.Action.NOTE_ADDED:
        is_instruction_event = True
        from_ac = log.performed_by is not None and log.performed_by.role == User.Role.AC
        if not from_ac and note.startswith("Directive added for Tehsildar ") and complaint_obj.assignment_route == Complaint.AssignmentRoute.AC:
            if log.performed_by is None:
                from_ac = True
        instruction_tier = "AC" if from_ac else "DC"
        staff_label = "Instructions from AC" if from_ac else "Instructions from DC"
        m_dir = re.match(r"^Directive added for (?:Tehsildar|AC)\s+([^:]+):\s*(.*)$", note, re.DOTALL)
        staff_message = m_dir.group(2).strip() if m_dir else note

    elif action in (ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR, ComplaintAuditLog.Action.REPORT_RETURNED):
        staff_label = "Return Reason & Required Action"
        m_ret = re.match(
            r"^(?:Returned directly to Tehsildar by DC|Returned for further action by AC [^:]+|Corrective instructions forwarded to Tehsildar [^:]+ by AC [^:]+):\s*(.*)$",
            note,
            re.DOTALL,
        )
        staff_message = m_ret.group(1).strip() if m_ret else note

    elif action == ComplaintAuditLog.Action.RETURNED_TO_AC:
        staff_label = "Return Reason & Required Action"
        m_ret = re.match(r"^Returned to AC by DC:\s*(.*)$", note, re.DOTALL)
        staff_message = m_ret.group(1).strip() if m_ret else note

    elif action == ComplaintAuditLog.Action.FORWARDED_TO_DC:
        staff_label = "AC Endorsement & Review Remarks"
        if not re.match(r"^Investigation report reviewed and approved by AC .+\. Forwarded to DC\.$", note):
            staff_message = note

    elif action == ComplaintAuditLog.Action.RESOLVED:
        staff_label = "DC Decision Remarks"
        if note != "Approved and closed by Deputy Commissioner.":
            staff_message = note

    elif action == ComplaintAuditLog.Action.REJECTED:
        staff_label = "Internal Administrative Remarks"
        if not re.match(r"^Complaint rejected by DC .+\. Citizen reason: ", note, re.DOTALL) and note != (log.public_note or "").strip():
            staff_message = note

    elif action == ComplaintAuditLog.Action.PROGRESS_UPDATED:
        staff_label = "Field Progress Note"
        m_prog = re.match(r"^Progress Update:\s*(.*)$", note, re.DOTALL)
        staff_message = m_prog.group(1).strip() if m_prog else note

    elif action in (
        ComplaintAuditLog.Action.MARKED_IN_PROGRESS,
        ComplaintAuditLog.Action.REPORT_SUBMITTED,
        ComplaintAuditLog.Action.CREATED,
    ):
        if not (
            re.match(r"^Marked In Progress by Tehsildar .+\.$", note)
            or re.match(r"^(?:Revised i|I)nvestigation report \(v\d+\) submitted (?:directly to DC )?by Tehsildar .+\.$", note)
            or note == (log.public_note or "").strip()
        ):
            staff_message = note

    else:
        if note and note != (log.public_note or "").strip():
            staff_message = note

    return {
        "staff_message": staff_message,
        "reassignment_reason": reassignment_reason,
        "staff_label": staff_label,
        "is_instruction_event": is_instruction_event,
        "instruction_tier": instruction_tier,
        "resets_subordinate": resets_subordinate,
    }


def _staff_history_event_title(log, complaint_obj):
    """Human-readable event title for staff history across DC, AC, and Tehsildar views."""
    action = log.action
    if action == ComplaintAuditLog.Action.CREATED:
        return "Complaint submitted"
    if action == ComplaintAuditLog.Action.ASSIGNED_TO_AC:
        ac_name = log.assigned_ac.name if log.assigned_ac else (complaint_obj.ac.name if complaint_obj.ac else "")
        return f"Assigned to AC {ac_name}".strip()
    if action in (ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR, ComplaintAuditLog.Action.ASSIGNED):
        from_dc = (
            log.assignment_route == Complaint.AssignmentRoute.DIRECT
            or (not log.assignment_route and log.performed_by is not None and log.performed_by.role == User.Role.DC)
        )
        off_name = log.assigned_officer.full_name if log.assigned_officer else "Tehsildar"
        if from_dc:
            return f"Assigned directly to Tehsildar {off_name}"
        return f"Assigned to Tehsildar {off_name}"
    if action == ComplaintAuditLog.Action.REASSIGNED:
        if log.assignment_route == Complaint.AssignmentRoute.DIRECT and log.assigned_officer:
            return f"Reassigned directly to Tehsildar {log.assigned_officer.full_name}"
        if log.assigned_officer:
            return f"Reassigned to Tehsildar {log.assigned_officer.full_name}"
        if log.assigned_ac:
            return f"Reassigned to AC {log.assigned_ac.name}"
        return "Complaint reassigned"
    if action == ComplaintAuditLog.Action.NOTE_ADDED:
        if log.performed_by and log.performed_by.role == User.Role.AC:
            return "Updated instructions from AC"
        return "Updated instructions from DC"
    if action == ComplaintAuditLog.Action.MARKED_IN_PROGRESS:
        return "Investigation started"
    if action == ComplaintAuditLog.Action.PROGRESS_UPDATED:
        return "Field progress updated"
    if action == ComplaintAuditLog.Action.REPORT_SUBMITTED:
        is_dir = (
            log.assignment_route == Complaint.AssignmentRoute.DIRECT
            or (not log.assignment_route and complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT)
        )
        return "Investigation report submitted directly to DC" if is_dir else "Investigation report submitted to AC"
    if action == ComplaintAuditLog.Action.FORWARDED_TO_DC:
        return "Report endorsed by AC & forwarded to DC"
    if action in (ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR, ComplaintAuditLog.Action.REPORT_RETURNED):
        if log.performed_by and log.performed_by.role == User.Role.DC:
            return "Report returned by DC to Tehsildar for correction"
        return "Report returned by AC to Tehsildar for correction"
    if action == ComplaintAuditLog.Action.RETURNED_TO_AC:
        return "Report returned by DC to AC for correction"
    if action == ComplaintAuditLog.Action.RESOLVED:
        return "Officially approved & resolved by DC"
    if action == ComplaintAuditLog.Action.REJECTED:
        return "Complaint closed / rejected by DC"
    return log.get_action_display()


def _build_instruction_card(src, heading):
    """Build a standardized instruction card dictionary from a parsed audit item."""
    return {
        "heading": heading,
        "message": src["staff_message"],
        "has_message": src["has_message"],
        "reassignment_reason": src["reassignment_reason"],
        "sender_name": src["sender_name"],
        "sender_role": src["sender_role"],
        "sender_display": src["sender_display"],
        "recipient_display": src["recipient_display"],
        "timestamp_pkt": src["timestamp_pkt"],
        "log_id": src["log_id"],
        "history_badge": src.get("history_badge", ""),
    }


def build_complaint_instructions_context(complaint_obj, viewer_role=None):
    """Build structured current instructions, return-for-correction directives, and enriched
    staff activity history for DC, AC, and Tehsildar complaint detail pages.
    """
    chronological_logs = list(
        complaint_obj.audit_logs.select_related(
            "performed_by", "assigned_ac", "assigned_tehsil", "assigned_department", "assigned_officer"
        ).order_by("timestamp", "id")
    )

    parsed_items = []
    latest_dc_idx = None
    latest_dc_reset_idx = -1
    for idx, log in enumerate(chronological_logs):
        parsed = _parse_audit_log_staff_content(log, complaint_obj)
        sender = _format_staff_sender_info(
            log.performed_by,
            default_name="Citizen" if log.action == ComplaintAuditLog.Action.CREATED else "System",
        )
        recipient = _format_log_recipient(log, complaint_obj)
        pkt_str = format_pkt_datetime(log.timestamp)
        item = {
            "log": log,
            "log_id": log.id,
            "action": log.action,
            "title": _staff_history_event_title(log, complaint_obj),
            "sender_name": sender["name"],
            "sender_role": sender["role"],
            "sender_display": sender["display"],
            "recipient_display": recipient,
            "timestamp_pkt": pkt_str,
            "public_note": (log.public_note or "").strip(),
            "staff_label": parsed["staff_label"],
            "staff_message": parsed["staff_message"],
            "has_message": bool(parsed["staff_message"]),
            "reassignment_reason": parsed["reassignment_reason"],
            "is_instruction_event": parsed["is_instruction_event"],
            "instruction_tier": parsed["instruction_tier"],
            "resets_subordinate": parsed["resets_subordinate"],
            "is_current_assignment": False,
            "is_previous_instruction": False,
            "history_badge": "",
        }
        parsed_items.append(item)
        if parsed["is_instruction_event"] and parsed["instruction_tier"] == "DC":
            latest_dc_idx = idx
            if parsed["resets_subordinate"]:
                latest_dc_reset_idx = idx

    latest_ac_idx = None
    if (
        complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
        and complaint_obj.assigned_tehsildar_id
    ):
        for idx, item in enumerate(parsed_items):
            if idx > latest_dc_reset_idx and item["is_instruction_event"] and item["instruction_tier"] == "AC":
                latest_ac_idx = idx

    # Mark current vs previous instructions in history
    for idx, item in enumerate(parsed_items):
        if not item["is_instruction_event"]:
            continue
        if item["instruction_tier"] == "DC":
            if complaint_obj.has_dc_assignment and idx == latest_dc_idx:
                if (
                    complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
                    and latest_ac_idx is not None
                    and viewer_role == User.Role.TEHSILDAR
                ):
                    item["is_previous_instruction"] = True
                    item["history_badge"] = "Earlier DC Instruction"
                else:
                    item["is_current_assignment"] = True
                    item["history_badge"] = "Current DC Assignment" if latest_ac_idx is not None else "Current Assignment"
            else:
                item["is_previous_instruction"] = True
                item["history_badge"] = "Previous Instruction"
        elif item["instruction_tier"] == "AC":
            if idx == latest_ac_idx:
                item["is_current_assignment"] = True
                item["history_badge"] = "Current Assignment"
            else:
                item["is_previous_instruction"] = True
                item["history_badge"] = "Previous Instruction"

    # Build dc_instruction card dict
    dc_instruction = None
    if complaint_obj.has_dc_assignment:
        if latest_dc_idx is not None:
            dc_instruction = _build_instruction_card(parsed_items[latest_dc_idx], "Instructions from DC")
        else:
            # Fallback for records created directly without audit logs (do not invent missing text)
            saved_legacy = ""
            raw_internal = (complaint_obj.internal_notes or "").replace("\r\n", "\n").replace("\r", "\n").strip()
            if raw_internal and (
                complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT
                or not complaint_obj.assigned_tehsildar_id
            ):
                saved_legacy = raw_internal
            if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT and complaint_obj.assigned_tehsildar:
                off = complaint_obj.assigned_tehsildar
                t_lbl = f"Tehsildar, {off.tehsil}" if off.tehsil else "Tehsildar"
                rec_disp = f"{off.full_name} ({t_lbl})"
            elif complaint_obj.assigned_ac:
                ac_nm = complaint_obj.ac.name if complaint_obj.ac else ""
                rec_disp = f"{complaint_obj.assigned_ac.full_name} (AC {ac_nm} Office)" if ac_nm else complaint_obj.assigned_ac.full_name
            elif complaint_obj.ac:
                rec_disp = f"AC {complaint_obj.ac.name} Office"
            else:
                rec_disp = "Assigned Office"
            dc_instruction = {
                "heading": "Instructions from DC",
                "message": saved_legacy,
                "has_message": bool(saved_legacy),
                "reassignment_reason": "",
                "sender_name": "Deputy Commissioner Office",
                "sender_role": "Deputy Commissioner, Mirpur",
                "sender_display": "Office of the Deputy Commissioner, Mirpur",
                "recipient_display": rec_disp,
                "timestamp_pkt": format_pkt_datetime(complaint_obj.updated_at or complaint_obj.created_at),
                "log_id": None,
                "history_badge": "Current Assignment",
            }

    # Build ac_instruction card dict
    ac_instruction = None
    if (
        complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
        and complaint_obj.assigned_tehsildar_id
    ):
        if latest_ac_idx is not None:
            ac_instruction = _build_instruction_card(parsed_items[latest_ac_idx], "Instructions from AC")
        else:
            off = complaint_obj.assigned_tehsildar
            t_lbl = f"Tehsildar, {off.tehsil}" if off.tehsil else "Tehsildar"
            rec_disp = f"{off.full_name} ({t_lbl})"
            if complaint_obj.assigned_ac:
                snd = _format_staff_sender_info(complaint_obj.assigned_ac)
            else:
                ac_nm = complaint_obj.ac.name if complaint_obj.ac else ""
                snd = {
                    "name": f"AC {ac_nm} Office".strip(),
                    "role": "Assistant Commissioner",
                    "display": f"AC {ac_nm} Office" if ac_nm else "Assistant Commissioner Office",
                }
            saved_legacy = ""
            raw_internal = (complaint_obj.internal_notes or "").replace("\r\n", "\n").replace("\r", "\n").strip()
            if raw_internal and latest_dc_idx is None:
                saved_legacy = raw_internal
            ac_instruction = {
                "heading": "Instructions from AC",
                "message": saved_legacy,
                "has_message": bool(saved_legacy),
                "reassignment_reason": "",
                "sender_name": snd["name"],
                "sender_role": snd["role"],
                "sender_display": snd["display"],
                "recipient_display": rec_disp,
                "timestamp_pkt": format_pkt_datetime(complaint_obj.updated_at or complaint_obj.created_at),
                "log_id": None,
                "history_badge": "Current Assignment",
            }

    # Build preserved earlier instructions lists (newest-first)
    earlier_dc_instructions = [
        _build_instruction_card(item, "Instructions from DC")
        for idx, item in reversed(list(enumerate(parsed_items)))
        if item["is_instruction_event"] and item["instruction_tier"] == "DC" and idx != latest_dc_idx
    ]
    earlier_ac_instructions = []
    if (
        complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
        and complaint_obj.assigned_tehsildar_id
    ):
        earlier_ac_instructions = [
            _build_instruction_card(item, "Instructions from AC")
            for idx, item in reversed(list(enumerate(parsed_items)))
            if (
                idx > latest_dc_reset_idx
                and item["is_instruction_event"]
                and item["instruction_tier"] == "AC"
                and idx != latest_ac_idx
            )
        ]

    # Select primary current_instruction for receiving officer view
    if viewer_role == User.Role.TEHSILDAR:
        current_instruction = (
            dc_instruction
            if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT
            else ac_instruction
        )
    elif viewer_role == User.Role.AC:
        current_instruction = dc_instruction
    else:
        current_instruction = dc_instruction

    # Build active_return_directive when complaint is currently in a returned-for-correction state
    active_return_directive = None
    if complaint_obj.status in (
        Complaint.Status.RETURNED_FOR_ACTION,
        Complaint.Status.INVESTIGATION_RETURNED,
    ):
        latest_return_item = None
        for item in reversed(parsed_items):
            if item["action"] in (
                ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
                ComplaintAuditLog.Action.REPORT_RETURNED,
                ComplaintAuditLog.Action.RETURNED_TO_AC,
            ):
                latest_return_item = item
                break

        latest_rep = complaint_obj.latest_report
        if latest_return_item is not None:
            ret_msg = latest_return_item["staff_message"]
            if not ret_msg and latest_rep:
                ret_msg = (latest_rep.return_reason or latest_rep.dc_remarks or latest_rep.ac_remarks or "").strip()
            from_dc_ret = (
                latest_return_item["action"] == ComplaintAuditLog.Action.RETURNED_TO_AC
                or (
                    latest_return_item["log"].performed_by is not None
                    and latest_return_item["log"].performed_by.role == User.Role.DC
                )
            )
            active_return_directive = {
                "heading": "Report Returned for Correction by DC" if from_dc_ret else "Report Returned for Correction by AC",
                "message": ret_msg,
                "has_message": bool(ret_msg),
                "sender_name": latest_return_item["sender_name"],
                "sender_role": latest_return_item["sender_role"],
                "sender_display": latest_return_item["sender_display"],
                "recipient_display": latest_return_item["recipient_display"],
                "timestamp_pkt": latest_return_item["timestamp_pkt"],
            }
        elif latest_rep is not None:
            ret_msg = (latest_rep.return_reason or latest_rep.dc_remarks or latest_rep.ac_remarks or "").strip()
            if latest_rep.dc_reviewed_by_id and (
                complaint_obj.responsible_office == Complaint.ResponsibleOffice.AC
                or complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT
            ):
                snd = _format_staff_sender_info(latest_rep.dc_reviewed_by, "Deputy Commissioner Office", "Deputy Commissioner, Mirpur")
                heading = "Report Returned for Correction by DC"
                ts_pkt = format_pkt_datetime(latest_rep.dc_reviewed_at or latest_rep.updated_at)
            elif latest_rep.ac_reviewed_by_id:
                snd = _format_staff_sender_info(latest_rep.ac_reviewed_by, "Assistant Commissioner Office", "Assistant Commissioner")
                heading = "Report Returned for Correction by AC"
                ts_pkt = format_pkt_datetime(latest_rep.ac_reviewed_at or latest_rep.updated_at)
            else:
                from_dc_fallback = (
                    complaint_obj.responsible_office == Complaint.ResponsibleOffice.AC
                    or complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT
                )
                snd = _format_staff_sender_info(
                    None,
                    "Office of the Deputy Commissioner, Mirpur" if from_dc_fallback else "Assistant Commissioner Office",
                )
                heading = "Report Returned for Correction by DC" if from_dc_fallback else "Report Returned for Correction by AC"
                ts_pkt = format_pkt_datetime(latest_rep.updated_at or latest_rep.created_at)

            if complaint_obj.responsible_office == Complaint.ResponsibleOffice.AC:
                ac_nm = complaint_obj.ac.name if complaint_obj.ac else ""
                rec_disp = f"AC {ac_nm} Office" if ac_nm else "Assistant Commissioner Office"
            elif complaint_obj.assigned_tehsildar:
                off = complaint_obj.assigned_tehsildar
                rec_disp = f"{off.full_name} (Tehsildar, {off.tehsil})" if off.tehsil else f"{off.full_name} (Tehsildar)"
            else:
                rec_disp = "Assigned Officer"

            active_return_directive = {
                "heading": heading,
                "message": ret_msg,
                "has_message": bool(ret_msg),
                "sender_name": snd["name"],
                "sender_role": snd["role"],
                "sender_display": snd["display"],
                "recipient_display": rec_disp,
                "timestamp_pkt": ts_pkt,
            }

    staff_history_entries = list(reversed(parsed_items))
    return {
        "current_instruction": current_instruction,
        "dc_instruction": dc_instruction,
        "ac_instruction": ac_instruction,
        "earlier_dc_instructions": earlier_dc_instructions,
        "earlier_ac_instructions": earlier_ac_instructions,
        "active_return_directive": active_return_directive,
        "staff_history_entries": staff_history_entries,
    }


def home(request):
    """Public landing page with aggregate citizen registration statistics."""
    stats = get_registration_statistics()
    return render(request, "index.html", {"stats": stats})


@require_GET
def public_statistics_api(request):
    """Public endpoint exposing only citizen-registration cumulative totals by period."""
    raw_view = request.GET.get("view", "monthly").strip().lower() or "monthly"
    if raw_view not in ("monthly", "yearly"):
        return JsonResponse({"error": "Invalid view parameter. Expected 'monthly' or 'yearly'."}, status=400)

    raw_year = request.GET.get("year")
    selected_year = None
    if raw_year not in (None, ""):
        try:
            selected_year = int(raw_year)
        except (TypeError, ValueError):
            return JsonResponse({"error": "Invalid year parameter."}, status=400)
        if selected_year < 1970 or selected_year > 9999:
            return JsonResponse({"error": "Year parameter out of supported range."}, status=400)

    raw_month = request.GET.get("month")
    selected_month = None
    if raw_view == "monthly" and raw_month not in (None, ""):
        try:
            selected_month = int(raw_month)
        except (TypeError, ValueError):
            return JsonResponse({"error": "Invalid month parameter."}, status=400)
        if selected_month < 1 or selected_month > 12:
            return JsonResponse({"error": "Month parameter must be between 1 and 12."}, status=400)

    return JsonResponse(
        get_registration_statistics(
            view=raw_view,
            year=selected_year,
            month=selected_month,
        )
    )


def get_administrative_hierarchy_data():
    """Return active ACs and their active Tehsils as a structured list for JSON/frontend."""
    acs = (
        AssistantCommissioner.objects.filter(is_active=True)
        .prefetch_related(
            Prefetch("tehsils", queryset=Tehsil.objects.filter(is_active=True).order_by("name"))
        )
        .order_by("name")
    )

    return [
        {
            "id": ac.id,
            "name": ac.name,
            "tehsils": [{"id": t.id, "name": t.name} for t in ac.tehsils.all()],
        }
        for ac in acs
    ]


def administrative_hierarchy_api(request):
    """API returning active ACs and associated active Tehsils."""
    hierarchy = get_administrative_hierarchy_data()
    return JsonResponse({"acs": hierarchy})


def root(request):
    """Visiting / displays the public landing hero screen directly."""
    return home(request)


def announcements(request):
    """Public announcements.

    When visited by an authenticated citizen, renders in the shared citizen layout
    with the sidebar; public visitors retain the public layout with header and nav.
    Both reuse the exact same announcements data and content include.
    """
    if request.user.is_authenticated and getattr(request.user, "role", None) == User.Role.CITIZEN:
        return render(request, "citizen/announcements.html")
    return render(request, "announcements.html")


def citizen_guidelines_page(request):
    """Important Guidelines for Citizens policy page."""
    return render(request, "citizen_guidelines.html")


# ---------------------------------------------------------------------------
# Citizen Authentication
# ---------------------------------------------------------------------------

CITIZEN_OTP_PENDING_SESSION_KEY = "_citizen_otp_pending"


def _clear_pending_citizen_otp_session(request) -> None:
    """Remove temporary pending citizen 2FA state from the session."""
    request.session.pop(CITIZEN_OTP_PENDING_SESSION_KEY, None)


def _validate_safe_citizen_next_url(request, next_url: str | None) -> str:
    """Return next_url only if it is an allowed same-host redirect target."""
    candidate = str(next_url or "").strip()
    if candidate and url_has_allowed_host_and_scheme(
        url=candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return ""


def _complete_citizen_login_session(
    request,
    user: User,
    *,
    next_url: str | None = "",
    backend: str | None = None,
):
    """Finalize authenticated citizen session timestamps and redirect safely."""
    _clear_pending_citizen_otp_session(request)
    allowed_backends = set(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
    resolved_backend = (
        backend
        if (backend and backend in allowed_backends)
        else getattr(user, "backend", None)
    )
    if resolved_backend and resolved_backend in allowed_backends:
        login(request, user, backend=resolved_backend)
    else:
        login(request, user)
    now = time.time()
    request.session["login_time"] = now
    request.session["last_activity"] = now

    safe_next = _validate_safe_citizen_next_url(request, next_url)
    if safe_next:
        return redirect(safe_next)
    return redirect("citizen_dashboard")


def _establish_citizen_otp_pending_session(
    request,
    user: User,
    *,
    next_url: str | None = "",
):
    """Issue a citizen email OTP, rotate the anonymous session key, and store minimal pending state."""
    safe_next = _validate_safe_citizen_next_url(request, next_url)
    issue_res = issue_citizen_login_otp(user, request=request)

    _clear_pending_citizen_otp_session(request)
    request.session.cycle_key()

    configured_backends = list(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
    selected_backend = getattr(user, "backend", None)
    if not selected_backend or selected_backend not in configured_backends:
        selected_backend = (
            configured_backends[0]
            if configured_backends
            else "core.backends.VerifiedPortalModelBackend"
        )

    now_ts = int(time.time())
    pending_ttl = max(get_citizen_otp_expiry_seconds() + 300, 600)
    request.session[CITIZEN_OTP_PENDING_SESSION_KEY] = {
        "user_id": int(user.pk),
        "challenge_id": int(issue_res.challenge_id) if issue_res.challenge_id is not None else None,
        "backend": str(selected_backend),
        "issued_at": now_ts,
        "expires_at": now_ts + pending_ttl,
        "next": safe_next,
        "flash_error": "" if issue_res.delivered else (issue_res.message or "We could not send your verification code right now."),
        "flash_notice": issue_res.message if issue_res.delivered else "",
    }
    request.session.modified = True
    return redirect("citizen_login_otp_verify")


def _resolve_pending_citizen_otp_context(request):
    """Validate current request/session state for citizen OTP verification or resend.

    Returns (pending_dict, pending_user, early_response). If early_response is not None,
    the caller must return it immediately.
    """
    if request.user.is_authenticated:
        if request.user.role != User.Role.CITIZEN:
            return (
                None,
                None,
                render_access_denied(
                    request,
                    "Access restricted to citizen sign-in verification.",
                    title="Citizen Verification Only",
                ),
            )
        if getattr(request.user, "needs_email_verification", False):
            pending_email = getattr(request.user, "email", "") or ""
            _clear_pending_citizen_otp_session(request)
            logout(request)
            if pending_email:
                request.session["pending_verification_email"] = pending_email
            return (None, None, redirect("/login/?error=unverified"))
        _clear_pending_citizen_otp_session(request)
        return (None, None, redirect("citizen_dashboard"))

    if not getattr(settings, "OTP_2FA_ENABLED", False):
        _clear_pending_citizen_otp_session(request)
        return (None, None, redirect("login"))

    pending = request.session.get(CITIZEN_OTP_PENDING_SESSION_KEY)
    if not isinstance(pending, dict) or not pending.get("user_id"):
        _clear_pending_citizen_otp_session(request)
        if request.method == "POST":
            messages.warning(
                request,
                "Your verification session has expired or could not be found. Please sign in again.",
            )
        return (None, None, redirect("login"))

    try:
        expires_at = float(pending.get("expires_at") or 0)
    except (TypeError, ValueError):
        expires_at = 0
    if time.time() > expires_at:
        _clear_pending_citizen_otp_session(request)
        messages.warning(
            request,
            "Your verification session has expired. Please sign in again.",
        )
        return (None, None, redirect("login"))

    pending_user = User.objects.filter(pk=pending.get("user_id")).first()
    eligible, reason, err_msg = check_citizen_otp_eligibility(pending_user)
    if not eligible:
        _clear_pending_citizen_otp_session(request)
        if reason == "inactive_account":
            return (None, None, redirect("/login/?error=deactivated"))
        if reason == "unverified_email":
            if pending_user and pending_user.email:
                request.session["pending_verification_email"] = pending_user.email
            return (None, None, redirect("/login/?error=unverified"))
        messages.error(request, err_msg)
        return (None, None, redirect("login"))

    challenge_id = pending.get("challenge_id")
    if challenge_id is not None:
        challenge_exists = CitizenLoginOTPChallenge.objects.filter(
            pk=challenge_id,
            user=pending_user,
        ).exists()
        if not challenge_exists:
            _clear_pending_citizen_otp_session(request)
            messages.warning(
                request,
                "Your verification challenge is no longer valid. Please sign in again.",
            )
            return (None, None, redirect("login"))

    return (pending, pending_user, None)


def login_view(request):
    """Citizen login supporting either 13-digit CNIC or unique verified citizen email + password.

    - When OTP_2FA_ENABLED=False, preserves existing direct session login behavior.
    - When OTP_2FA_ENABLED=True, password verification establishes an anonymous pending OTP
      challenge via Citizen Email OTP before any Django login() occurs, and legacy accounts
      without a verified email are routed to email verification/correction without bypass.
    """
    if request.user.is_authenticated:
        if request.user.role == User.Role.CITIZEN:
            if getattr(request.user, "needs_email_verification", False):
                logout(request)
            else:
                return redirect("citizen_dashboard")
        else:
            return redirect("staff_dashboard")

    form = CitizenLoginForm(request.POST or None)
    error_message = None
    show_verification_route = False
    verification_route_query = ""
    otp_2fa_enabled = bool(getattr(settings, "OTP_2FA_ENABLED", False))

    # Handle query param errors (e.g. ?error=expired, ?error=deactivated, ?error=unverified)
    error_param = request.GET.get("error")
    if error_param == "expired" and not error_message:
        error_message = "Your session expired due to inactivity. Please sign in again."
    elif error_param == "deactivated" and not error_message:
        error_message = "Your account has been deactivated. Please contact portal support."
    elif error_param == "unverified" and not error_message:
        error_message = "Please verify your email before signing in."
        show_verification_route = True

    if request.method == "POST":
        _clear_pending_citizen_otp_session(request)
        _clear_pending_staff_otp_session(request)
        client_ip = get_verified_client_ip(request)
        next_url = request.GET.get("next") or request.POST.get("next")
        if _is_citizen_login_rate_limited(client_ip):
            error_message = (
                "Too many failed sign-in attempts. Please wait 15 minutes before trying again."
            )
        elif form.is_valid():
            id_kind, normalized_id = form.parse_identifier()
            rate_bucket = _citizen_login_rate_bucket(id_kind, normalized_id)
            password = form.cleaned_data["password"]

            if _is_citizen_login_rate_limited(client_ip, rate_bucket):
                error_message = (
                    "Too many failed sign-in attempts. Please wait 15 minutes before trying again."
                )
            elif id_kind == "cnic":
                user = authenticate(request, username=normalized_id, password=password)

                if user is not None:
                    if user.role != User.Role.CITIZEN:
                        _record_attempt(client_ip, rate_bucket, succeeded=False)
                        error_message = (
                            "This login is for citizens only. Administrative officers please log in via the Staff Portal."
                        )
                    elif getattr(user, "needs_email_verification", False):
                        _record_attempt(client_ip, rate_bucket, succeeded=False)
                        if user.email:
                            request.session["pending_verification_email"] = user.email
                        error_message = "Please verify your email before signing in."
                        show_verification_route = True
                    elif getattr(user, "is_archived", False):
                        _record_attempt(client_ip, rate_bucket, succeeded=False)
                        error_message = "Your account has been deactivated. Please contact portal support."
                    elif otp_2fa_enabled:
                        user_email = str(getattr(user, "email", "") or "").strip()
                        if not user_email or not getattr(user, "is_email_verified", False):
                            _record_attempt(client_ip, rate_bucket, succeeded=False)
                            if user_email:
                                request.session["pending_verification_email"] = user_email
                                error_message = (
                                    "Please verify your email before signing in. "
                                    "A verified email address is required for two-factor verification."
                                )
                            else:
                                request.session.pop("pending_verification_email", None)
                                error_message = (
                                    "A verified email address is required for two-factor verification. "
                                    "Please add and verify your email address before signing in."
                                )
                                verification_route_query = "?correct=1"
                            show_verification_route = True
                        else:
                            _record_attempt(client_ip, rate_bucket, succeeded=True)
                            return _establish_citizen_otp_pending_session(
                                request,
                                user,
                                next_url=next_url,
                            )
                    else:
                        _record_attempt(client_ip, rate_bucket, succeeded=True)
                        return _complete_citizen_login_session(
                            request,
                            user,
                            next_url=next_url,
                        )
                else:
                    _record_attempt(client_ip, rate_bucket, succeeded=False)
                    candidate = User.objects.filter(cnic=normalized_id).first()
                    if candidate and candidate.check_password(password):
                        if not candidate.is_active or getattr(candidate, "is_archived", False):
                            error_message = "Your account has been deactivated. Please contact portal support."
                        elif getattr(candidate, "needs_email_verification", False):
                            if candidate.email:
                                request.session["pending_verification_email"] = candidate.email
                            error_message = "Please verify your email before signing in."
                            show_verification_route = True
                        else:
                            error_message = "Invalid CNIC or password. Please verify and try again."
                    else:
                        error_message = "Invalid CNIC or password. Please verify and try again."
            else:
                generic_email_error = (
                    "Invalid email or password. If your email is unverified or shared across accounts, "
                    "verify your email or sign in using your CNIC."
                )
                matches = list(User.objects.filter(email__iexact=normalized_id).exclude(email="")[:2])
                candidate = matches[0] if len(matches) == 1 else None
                authenticated_user = None
                if (
                    candidate is not None
                    and candidate.role == User.Role.CITIZEN
                    and candidate.is_active
                    and not getattr(candidate, "is_archived", False)
                    and candidate.is_email_verified
                ):
                    user = authenticate(request, username=candidate.cnic, password=password)
                    if (
                        user is not None
                        and user.role == User.Role.CITIZEN
                        and not getattr(user, "needs_email_verification", False)
                    ):
                        authenticated_user = user

                if authenticated_user is not None:
                    _record_attempt(client_ip, rate_bucket, succeeded=True)
                    if otp_2fa_enabled:
                        return _establish_citizen_otp_pending_session(
                            request,
                            authenticated_user,
                            next_url=next_url,
                        )
                    return _complete_citizen_login_session(
                        request,
                        authenticated_user,
                        next_url=next_url,
                    )
                _record_attempt(client_ip, rate_bucket, succeeded=False)
                error_message = generic_email_error
        elif request.POST.get("identifier") or request.POST.get("cnic"):
            _record_attempt(client_ip, CITIZEN_LOGIN_INVALID_IDENTIFIER, succeeded=False)

    return render(
        request,
        "login.html",
        {
            "form": form,
            "error_message": error_message,
            "show_verification_route": show_verification_route,
            "verification_route_query": verification_route_query,
            "next": request.GET.get("next", ""),
        },
    )


@never_cache
def citizen_login_otp_verify_view(request):
    """Display and verify the citizen's 6-digit email OTP while keeping user anonymous until verified."""
    pending, pending_user, early_response = _resolve_pending_citizen_otp_context(request)
    if early_response is not None:
        return early_response

    form = CitizenLoginOTPForm(request.POST or None)
    error_message = ""
    notice_message = ""

    if request.method == "GET":
        error_message = str(pending.pop("flash_error", "") or "")
        notice_message = str(pending.pop("flash_notice", "") or "")
        if error_message or notice_message:
            request.session[CITIZEN_OTP_PENDING_SESSION_KEY] = pending
            request.session.modified = True
    elif request.method == "POST" and form.is_valid():
        challenge_id = pending.get("challenge_id")
        if challenge_id is None:
            error_message = (
                "No active verification code is available yet. "
                "Please click Resend Verification Code below."
            )
        else:
            ver_res = verify_citizen_login_otp(
                user=pending_user,
                raw_code=form.cleaned_data["otp_code"],
                challenge_id=challenge_id,
            )
            if ver_res.verified:
                verified_user = User.objects.filter(pk=pending_user.pk).first()
                eligible_after, reason_after, err_after = check_citizen_otp_eligibility(verified_user)
                if not eligible_after:
                    _clear_pending_citizen_otp_session(request)
                    if reason_after == "inactive_account":
                        return redirect("/login/?error=deactivated")
                    messages.error(request, err_after)
                    return redirect("login")
                return _complete_citizen_login_session(
                    request,
                    verified_user,
                    next_url=pending.get("next", ""),
                    backend=pending.get("backend"),
                )

            if ver_res.reason in (
                "user_missing",
                "invalid_role",
                "inactive_account",
                "archived_account",
                "missing_email",
                "unverified_email",
                "challenge_not_found",
            ):
                _clear_pending_citizen_otp_session(request)
                messages.error(request, ver_res.message)
                return redirect("login")

            error_message = ver_res.message
            if ver_res.reason == "invalid_code" and ver_res.attempts_remaining > 0:
                suffix = "attempt" if ver_res.attempts_remaining == 1 else "attempts"
                error_message = f"{ver_res.message} ({ver_res.attempts_remaining} {suffix} remaining.)"

    expiry_minutes = max(1, get_citizen_otp_expiry_seconds() // 60)
    cooldown_seconds = get_citizen_otp_remaining_cooldown_seconds(pending_user)
    return render(
        request,
        "login_otp.html",
        {
            "form": form,
            "masked_email": mask_email_address(pending_user.email),
            "expiry_minutes": expiry_minutes,
            "cooldown_seconds": cooldown_seconds,
            "has_active_challenge": pending.get("challenge_id") is not None,
            "error_message": error_message,
            "notice_message": notice_message,
        },
    )


@never_cache
@require_POST
def citizen_login_otp_resend_view(request):
    """CSRF-protected POST endpoint to resend citizen login OTP and update pending challenge ID."""
    pending, pending_user, early_response = _resolve_pending_citizen_otp_context(request)
    if early_response is not None:
        return early_response

    resend_res = resend_citizen_login_otp(pending_user, request=request)
    if resend_res.delivered:
        pending["challenge_id"] = int(resend_res.challenge_id)
        pending["flash_notice"] = resend_res.message
        pending["flash_error"] = ""
    else:
        pending["flash_error"] = resend_res.message
        pending["flash_notice"] = ""
    request.session[CITIZEN_OTP_PENDING_SESSION_KEY] = pending
    request.session.modified = True
    return redirect("citizen_login_otp_verify")


@never_cache
@require_POST
def citizen_login_otp_cancel_view(request):
    """Cancel pending citizen 2FA state and return cleanly to the citizen sign-in page."""
    if request.user.is_authenticated and request.user.role != User.Role.CITIZEN:
        return render_access_denied(
            request,
            "Access restricted to citizen sign-in verification.",
            title="Citizen Verification Only",
        )
    _clear_pending_citizen_otp_session(request)
    return redirect("login")


def register_view(request):
    """Citizen signup: strictly creates pending CITIZEN accounts requiring email verification."""
    if request.user.is_authenticated:
        if request.user.role == User.Role.CITIZEN:
            if getattr(request.user, "needs_email_verification", False):
                logout(request)
            else:
                return redirect("citizen_dashboard")
        else:
            return redirect("staff_dashboard")

    form = CitizenSignupForm(request.POST or None, request.FILES or None)

    if request.method == "POST" and form.is_valid():
        cnic = form.cleaned_data["cnic"]
        normalized_email = form.cleaned_data["email"]
        client_ip = get_verified_client_ip(request)

        for key in (
            "pending_verification_delivery_error",
            "pending_verification_rate_msg",
            "pending_verification_notice",
        ):
            request.session.pop(key, None)

        created_user = None
        cnic_collision = False
        email_collision = False
        try:
            with transaction.atomic():
                cnic_collision = User.objects.filter(cnic=cnic).exists()
                email_collision = User.objects.filter(email__iexact=normalized_email).exclude(email="").exists()
                if not cnic_collision and not email_collision:
                    created_user = form.save()
        except IntegrityError:
            created_user = None
            cnic_collision = User.objects.filter(cnic=cnic).exists()
            email_collision = User.objects.filter(email__iexact=normalized_email).exclude(email="").exists()

        if created_user is None:
            if cnic_collision:
                form.add_error(
                    "cnic",
                    "This CNIC is already registered. Please sign in or recover your existing account.",
                )
            if email_collision:
                form.add_error(
                    "email",
                    "This email address is already in use. Please sign in or use account recovery.",
                )
            if not cnic_collision and not email_collision:
                form.add_error(
                    None,
                    "This registration conflicts with an existing account. Please sign in or recover your existing account.",
                )
            return render(request, "register.html", {"form": form})

        request.session["pending_verification_email"] = created_user.email

        allowed, _retry_after, rate_msg = check_verification_send_limits(
            created_user.email, client_ip, user=created_user
        )
        if allowed:
            sent_ok, err_code = issue_and_send_verification_email(
                created_user,
                request=request,
                event_type=EmailVerificationSendLog.EventType.SIGNUP,
                target_email=created_user.email,
                ip_address=client_ip,
            )
            if not sent_ok:
                request.session["pending_verification_delivery_error"] = err_code or "delivery_failed"
        else:
            request.session["pending_verification_rate_msg"] = rate_msg

        return redirect("verify_email_pending")

    return render(request, "register.html", {"form": form})


_DELIVERY_ERROR_MESSAGES = {
    "missing_smtp_password": (
        "Mail server credentials are not configured yet (missing Gmail App Password). "
        "Please retry sending once email configuration is completed."
    ),
    "missing_smtp_user": (
        "Mail sender account is not configured yet. Please retry sending shortly."
    ),
    "smtp_auth_failed": (
        "Mail server authentication failed. Please retry once the sender credentials are verified."
    ),
    "smtp_connection_failed": (
        "Could not reach the mail server right now. Please check connectivity and try Resend Verification Email in a moment."
    ),
    "smtp_recipient_refused": (
        "The mail server did not accept the recipient email address. Please verify or correct your email address below."
    ),
    "smtp_config_invalid": (
        "Mail server transport settings are misconfigured. Please contact portal administration."
    ),
}

_ADMIN_EMAIL_CHANGE_ERROR_MESSAGES = {
    "missing_smtp_password": (
        "Mail server credentials are not configured yet (missing Gmail App Password). The email change was not saved."
    ),
    "missing_smtp_user": (
        "Mail sender account is not configured yet. Please complete email configuration and try again."
    ),
    "smtp_auth_failed": (
        "Mail server authentication failed. Please verify mail server credentials and try again."
    ),
    "smtp_connection_failed": (
        "Could not reach the mail server right now. Please check connectivity and try again in a moment."
    ),
    "smtp_recipient_refused": (
        "The mail server did not accept one of the email addresses. Please verify the address and try again."
    ),
    "smtp_config_invalid": (
        "Mail server transport settings are misconfigured. Please contact portal administration."
    ),
}


def _render_verify_email_pending(
    request,
    resend_form=None,
    correct_form=None,
    show_correct_form=False,
    rate_limit_message="",
    delivery_error=False,
    notice_message="",
    status=200,
):
    pending_email = str(request.session.get("pending_verification_email", "") or "").strip()
    masked_email = mask_email_address(pending_email) if pending_email else ""
    cooldown_seconds = get_remaining_cooldown_seconds(pending_email) if pending_email else 0
    delivery_error_detail = ""
    if delivery_error:
        code = delivery_error if isinstance(delivery_error, str) else "delivery_failed"
        delivery_error_detail = _DELIVERY_ERROR_MESSAGES.get(
            code,
            "The verification email could not be delivered right now. Please try Resend Verification Email below in a moment.",
        )
    return render(
        request,
        "verify_email_pending.html",
        {
            "masked_email": masked_email,
            "has_pending_email": bool(pending_email),
            "cooldown_seconds": cooldown_seconds,
            "resend_form": resend_form or ResendVerificationEmailForm(),
            "correct_form": correct_form or CorrectPendingEmailForm(),
            "show_correct_form": show_correct_form,
            "rate_limit_message": rate_limit_message,
            "delivery_error": bool(delivery_error),
            "delivery_error_detail": delivery_error_detail,
            "notice_message": notice_message,
            "expiry_display": get_verification_expiry_display(),
        },
        status=status,
    )


def verify_email_pending_view(request):
    """Check Your Email page displaying masked address, spam reminder, resend countdown, and email correction."""
    delivery_error = request.session.pop("pending_verification_delivery_error", False)
    rate_msg = str(request.session.pop("pending_verification_rate_msg", "") or "")
    notice_msg = str(request.session.pop("pending_verification_notice", "") or "")
    show_correct_form = request.GET.get("correct") == "1"
    return _render_verify_email_pending(
        request,
        show_correct_form=show_correct_form,
        rate_limit_message=rate_msg,
        delivery_error=delivery_error,
        notice_message=notice_msg,
    )


def _is_citizen_eligible_for_verification_setup(user: User | None) -> bool:
    """Return True if a citizen still requires email verification or 2FA email setup."""
    if user is None or user.role != User.Role.CITIZEN or not user.is_active:
        return False
    if getattr(user, "needs_email_verification", False):
        return True
    if getattr(settings, "OTP_2FA_ENABLED", False) and not getattr(user, "is_archived", False):
        return (not str(getattr(user, "email", "") or "").strip()) or (not bool(user.is_email_verified))
    return False


@require_POST
def verify_email_resend_view(request):
    """Rate-limited, non-enumerating verification resend endpoint."""
    resend_form = ResendVerificationEmailForm(request.POST)
    client_ip = get_verified_client_ip(request)

    if not resend_form.is_valid():
        return _render_verify_email_pending(request, resend_form=resend_form)

    target_email = (
        resend_form.cleaned_data.get("email")
        or str(request.session.get("pending_verification_email", "") or "").strip()
    )
    if not target_email:
        resend_form.add_error("email", "Please enter your email address.")
        return _render_verify_email_pending(request, resend_form=resend_form)

    try:
        target_email = normalize_email_address(target_email)
    except Exception:
        resend_form.add_error("email", "Please enter a valid email address.")
        return _render_verify_email_pending(request, resend_form=resend_form)

    request.session["pending_verification_email"] = target_email
    candidate_qs = User.objects.filter(
        email__iexact=target_email,
        role=User.Role.CITIZEN,
        is_active=True,
        is_archived=False,
        is_email_verified=False,
    )
    if not getattr(settings, "OTP_2FA_ENABLED", False):
        candidate_qs = candidate_qs.filter(email_verification_required=True)
    candidate = candidate_qs.order_by("-created_at").first()
    limit_user = candidate if _is_citizen_eligible_for_verification_setup(candidate) else None

    allowed, _retry_after, rate_msg = check_verification_send_limits(
        target_email, client_ip, user=limit_user
    )
    if not allowed:
        request.session["pending_verification_rate_msg"] = rate_msg
        return redirect("verify_email_pending")

    if _is_citizen_eligible_for_verification_setup(candidate):
        sent_ok, err_code = issue_and_send_verification_email(
            candidate,
            request=request,
            event_type=EmailVerificationSendLog.EventType.RESEND,
            target_email=candidate.email,
            ip_address=client_ip,
        )
        if not sent_ok:
            request.session["pending_verification_delivery_error"] = err_code or "delivery_failed"
        else:
            request.session["pending_verification_notice"] = (
                "If a pending citizen registration matches that email address, a new verification link has been sent."
            )
    else:
        record_neutral_resend_attempt(target_email, client_ip)
        request.session["pending_verification_notice"] = (
            "If a pending citizen registration matches that email address, a new verification link has been sent."
        )

    return redirect("verify_email_pending")


@require_POST
def verify_email_correct_view(request):
    """Allow correcting or adding an unverified citizen's email after proving CNIC + password control."""
    correct_form = CorrectPendingEmailForm(request.POST)
    client_ip = get_verified_client_ip(request)

    if _is_rate_limited(client_ip):
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
            rate_limit_message="Too many attempts from your connection. Please wait 15 minutes before trying again.",
        )

    if not correct_form.is_valid():
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
        )

    cnic = correct_form.cleaned_data["cnic"]
    password = correct_form.cleaned_data["password"]
    new_email = correct_form.cleaned_data["new_email"]

    pending_user = User.objects.filter(cnic=cnic, role=User.Role.CITIZEN).first()
    if (
        pending_user is None
        or not _is_citizen_eligible_for_verification_setup(pending_user)
        or not pending_user.check_password(password)
    ):
        _record_attempt(client_ip, cnic, succeeded=False)
        correct_form.add_error(
            None,
            "Unable to verify those pending registration details. Please check your CNIC and password.",
        )
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
        )

    _record_attempt(client_ip, cnic, succeeded=True)

    allowed, _retry_after, rate_msg = check_verification_send_limits(
        new_email, client_ip, user=pending_user
    )
    if not allowed:
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
            rate_limit_message=rate_msg,
        )

    if (
        User.objects.filter(email__iexact=new_email)
        .exclude(email="")
        .exclude(pk=pending_user.pk)
        .exists()
    ):
        correct_form.add_error(
            "new_email",
            "Unable to send verification to that email address. Please enter a different email address.",
        )
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
        )

    try:
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=pending_user.pk)
            if not _is_citizen_eligible_for_verification_setup(locked_user):
                correct_form.add_error(None, "This account is not eligible for pending email updates.")
                return _render_verify_email_pending(
                    request,
                    correct_form=correct_form,
                    show_correct_form=True,
                )
            invalidate_user_verification_tokens(locked_user, reason="email_changed")
            locked_user.email = new_email
            locked_user.is_email_verified = False
            locked_user.email_verified_at = None
            locked_user.email_verification_required = True
            locked_user.save(
                update_fields=[
                    "email",
                    "is_email_verified",
                    "email_verified_at",
                    "email_verification_required",
                    "updated_at",
                ]
            )
    except IntegrityError:
        correct_form.add_error(
            "new_email",
            "Unable to send verification to that email address. Please enter a different email address.",
        )
        return _render_verify_email_pending(
            request,
            correct_form=correct_form,
            show_correct_form=True,
        )

    request.session["pending_verification_email"] = new_email
    sent_ok, err_code = issue_and_send_verification_email(
        locked_user,
        request=request,
        event_type=EmailVerificationSendLog.EventType.CORRECT_EMAIL,
        target_email=new_email,
        ip_address=client_ip,
    )
    if not sent_ok:
        request.session["pending_verification_delivery_error"] = err_code or "delivery_failed"
    else:
        request.session["pending_verification_notice"] = (
            "Your email address has been updated and a new verification link has been sent. Previous links are now invalid."
        )
    return redirect("verify_email_pending")


def _evaluate_verification_token_state(token_obj, user_obj=None):
    """Evaluate a verification token without modifying DB state.

    Returns (state_code, explanation_message).
    """
    if token_obj is None:
        return (
            "invalid",
            "This verification link is invalid or unrecognized.",
        )
    target_user = user_obj or token_obj.user
    if token_obj.used_at is not None:
        if (
            target_user.role == User.Role.CITIZEN
            and target_user.is_email_verified
            and emails_match(target_user.email, token_obj.email)
        ):
            return (
                "already_verified",
                "Email already verified. Your email address was previously confirmed and you can sign in.",
            )
        return (
            "invalid",
            "This verification link is no longer valid.",
        )
    if token_obj.superseded_at is not None:
        return (
            "invalid",
            "This verification link has been superseded by a newer verification email or email update.",
        )
    if target_user.role != User.Role.CITIZEN or not emails_match(target_user.email, token_obj.email):
        return (
            "invalid",
            "This verification link does not match the current pending email address for this registration.",
        )
    if token_obj.is_expired:
        return (
            "expired",
            "This verification link has expired. Please request a new verification email.",
        )
    return ("confirm", "")


@never_cache
def verify_email_confirm_view(request, token):
    """Cross-device GET confirmation prompt + CSRF-protected POST atomic single-use email verification."""
    raw_token = str(token or "").strip()
    token_obj = None
    token_hash = ""
    if raw_token and len(raw_token) <= 256:
        token_hash = hash_verification_token(raw_token)
        token_obj = (
            EmailVerificationToken.objects.select_related("user")
            .filter(token_hash=token_hash)
            .first()
        )

    if request.method == "POST":
        if token_obj is None:
            state, msg = _evaluate_verification_token_state(None)
            return render(
                request,
                "verify_email_confirm.html",
                {"state": state, "message": msg, "masked_email": ""},
                status=400,
            )

        with transaction.atomic():
            locked_token = (
                EmailVerificationToken.objects.select_for_update()
                .select_related("user")
                .filter(pk=token_obj.pk)
                .first()
            )
            locked_user = (
                User.objects.select_for_update().get(pk=locked_token.user_id)
                if locked_token
                else None
            )
            state, msg = _evaluate_verification_token_state(locked_token, locked_user)
            if state != "confirm":
                masked = (
                    mask_email_address(locked_token.email)
                    if locked_token and state == "already_verified"
                    else ""
                )
                return render(
                    request,
                    "verify_email_confirm.html",
                    {"state": state, "message": msg, "masked_email": masked},
                )

            now = timezone.now()
            locked_token.used_at = now
            locked_token.save(update_fields=["used_at"])
            invalidate_user_verification_tokens(locked_user, reason="verified")

            # Record verified email and timestamp while never re-enabling suspended accounts.
            locked_user.is_email_verified = True
            locked_user.email_verified_at = now
            locked_user.email = locked_token.email
            locked_user.save(
                update_fields=["is_email_verified", "email_verified_at", "email", "updated_at"]
            )
            verified_email = locked_user.email

        session_pending = str(request.session.get("pending_verification_email", "") or "")
        if session_pending and emails_match(session_pending, verified_email):
            request.session.pop("pending_verification_email", None)

        return render(
            request,
            "verify_email_confirm.html",
            {
                "state": "success",
                "message": "Your email has been verified. You can now sign in.",
                "masked_email": mask_email_address(verified_email),
            },
        )

    state, msg = _evaluate_verification_token_state(token_obj)
    masked = (
        mask_email_address(token_obj.email)
        if token_obj and state in ("confirm", "already_verified")
        else ""
    )
    return render(
        request,
        "verify_email_confirm.html",
        {
            "state": state,
            "message": msg,
            "masked_email": masked,
            "token": raw_token if state == "confirm" else "",
        },
    )


def _invalidate_user_sessions(user, exclude_session_key=None):
    """Invalidate active and pending 2FA database sessions for a user (optionally keeping current)."""
    invalidate_user_sessions(user.pk, exclude_session_key=exclude_session_key)


@never_cache
def citizen_forgot_password_view(request):
    """Rate-limited, non-enumerating citizen password reset request view."""
    form = CitizenForgotPasswordForm(request.POST or None)
    rate_limit_message = ""

    if request.method == "POST" and form.is_valid():
        target_email = form.cleaned_data["email"]
        client_ip = get_verified_client_ip(request)

        allowed, _retry_after, rate_msg = check_password_reset_send_limits(
            target_email,
            client_ip,
            scope=PasswordResetSendLog.Scope.CITIZEN,
        )
        if not allowed:
            rate_limit_message = rate_msg
        else:
            candidates = User.objects.filter(
                email__iexact=target_email,
                role=User.Role.CITIZEN,
            ).order_by("-is_email_verified", "-id")
            candidate = next(
                (u for u in candidates if is_eligible_for_citizen_password_reset(u)),
                None,
            )
            if candidate is not None:
                issue_and_send_citizen_password_reset_email(
                    candidate,
                    request=request,
                    ip_address=client_ip,
                )
            else:
                record_password_reset_send_attempt(
                    target_email,
                    client_ip,
                    user=None,
                    scope=PasswordResetSendLog.Scope.CITIZEN,
                    was_delivered=False,
                )
            return redirect("citizen_forgot_password_done")

    return render(
        request,
        "citizen/forgot_password.html",
        {
            "form": form,
            "rate_limit_message": rate_limit_message,
        },
    )


@never_cache
def citizen_forgot_password_done_view(request):
    """Generic password reset submission confirmation page."""
    return render(
        request,
        "citizen/forgot_password_done.html",
        {
            "expiry_display": get_password_reset_expiry_display(),
        },
    )


@never_cache
def citizen_password_reset_confirm_view(request, token):
    """Validate expiring single-use citizen password reset token and update password."""
    raw_token = str(token or "").strip()
    token_obj = None
    if raw_token and len(raw_token) <= 256:
        token_hash = hash_security_token(raw_token)
        token_obj = (
            CitizenPasswordResetToken.objects.select_related("user")
            .filter(token_hash=token_hash)
            .first()
        )

    if request.method == "POST":
        if token_obj is None:
            _, err_msg = evaluate_citizen_reset_token(None)
            return render(
                request,
                "citizen/password_reset_confirm.html",
                {"validlink": False, "error_message": err_msg},
                status=400,
            )

        with transaction.atomic():
            locked_token = (
                CitizenPasswordResetToken.objects.select_for_update()
                .select_related("user")
                .filter(pk=token_obj.pk)
                .first()
            )
            locked_user = (
                User.objects.select_for_update().get(pk=locked_token.user_id)
                if locked_token
                else None
            )
            state, err_msg = evaluate_citizen_reset_token(locked_token, locked_user)
            if state != "valid":
                return render(
                    request,
                    "citizen/password_reset_confirm.html",
                    {"validlink": False, "error_message": err_msg},
                    status=400,
                )

            form = CitizenSetPasswordForm(locked_user, request.POST)
            if form.is_valid():
                updated_user = form.save()
                locked_token.used_at = timezone.now()
                locked_token.save(update_fields=["used_at"])
                invalidate_user_password_reset_tokens(
                    updated_user,
                    reason="password_reset_completed",
                )
                _invalidate_user_sessions(updated_user)
                return redirect("citizen_password_reset_complete")

        return render(
            request,
            "citizen/password_reset_confirm.html",
            {
                "validlink": True,
                "form": form,
                "token": raw_token,
            },
        )

    state, err_msg = evaluate_citizen_reset_token(
        token_obj,
        getattr(token_obj, "user", None) if token_obj else None,
    )
    if state != "valid":
        return render(
            request,
            "citizen/password_reset_confirm.html",
            {"validlink": False, "error_message": err_msg},
        )

    return render(
        request,
        "citizen/password_reset_confirm.html",
        {
            "validlink": True,
            "form": CitizenSetPasswordForm(token_obj.user),
            "token": raw_token,
        },
    )


@never_cache
def citizen_password_reset_complete_view(request):
    """Confirmation page after successful citizen password reset."""
    return render(request, "citizen/password_reset_complete.html")


class PortalStaffPasswordResetView(PasswordResetView):
    """Staff password-reset view enforcing PORTAL_PUBLIC_BASE_URL links and safe SMTP errors."""

    form_class = PortalStaffPasswordResetForm
    template_name = "staff/password_reset.html"
    email_template_name = "staff/password_reset_email.txt"
    subject_template_name = "staff/password_reset_subject.txt"
    success_url = "/staff/password-reset/sent/"
    extra_context = {"portal_name": "DC Mirpur Staff Portal"}


@never_cache
def super_admin_forgot_password_view(request):
    """Rate-limited, non-enumerating self-service password reset strictly for verified Super Admins."""
    form = SuperAdminForgotPasswordForm(request.POST or None)
    rate_limit_message = ""

    if request.method == "POST" and form.is_valid():
        target_email = form.cleaned_data["email"]
        client_ip = get_verified_client_ip(request)

        allowed, _retry_after, rate_msg = check_password_reset_send_limits(
            target_email,
            client_ip,
            scope=PasswordResetSendLog.Scope.STAFF,
        )
        if not allowed:
            rate_limit_message = rate_msg
        else:
            candidate = User.objects.filter(
                email__iexact=target_email,
                role=User.Role.SUPER_ADMIN,
            ).first()
            if is_eligible_for_super_admin_password_reset(candidate):
                issue_and_send_super_admin_password_reset_email(
                    candidate,
                    request=request,
                    ip_address=client_ip,
                )
            else:
                record_password_reset_send_attempt(
                    target_email,
                    client_ip,
                    user=None,
                    scope=PasswordResetSendLog.Scope.STAFF,
                    was_delivered=False,
                )
            return redirect("super_admin_forgot_password_done")

    return render(
        request,
        "staff/super_admin_forgot_password.html",
        {
            "form": form,
            "rate_limit_message": rate_limit_message,
        },
    )


@never_cache
def super_admin_forgot_password_done_view(request):
    """Generic non-enumerating confirmation page for Super Administrator password recovery."""
    return render(
        request,
        "staff/super_admin_forgot_password_done.html",
        {
            "expiry_display": get_password_reset_expiry_display(),
        },
    )


@never_cache
def super_admin_password_reset_confirm_view(request, token):
    """Validate single-use Super Admin reset token, enforce strong non-CNIC password, and log audit trail."""
    raw_token = str(token or "").strip()
    token_obj = None
    if raw_token and len(raw_token) <= 256:
        token_hash = hash_security_token(raw_token)
        token_obj = (
            CitizenPasswordResetToken.objects.select_related("user")
            .filter(token_hash=token_hash)
            .first()
        )

    if request.method == "POST":
        if token_obj is None:
            _, err_msg = evaluate_super_admin_reset_token(None)
            return render(
                request,
                "staff/super_admin_password_reset_confirm.html",
                {"validlink": False, "error_message": err_msg},
                status=400,
            )

        with transaction.atomic():
            locked_token = (
                CitizenPasswordResetToken.objects.select_for_update()
                .select_related("user")
                .filter(pk=token_obj.pk)
                .first()
            )
            locked_user = (
                User.objects.select_for_update().get(pk=locked_token.user_id)
                if locked_token
                else None
            )
            state, err_msg = evaluate_super_admin_reset_token(locked_token, locked_user)
            if state != "valid":
                return render(
                    request,
                    "staff/super_admin_password_reset_confirm.html",
                    {"validlink": False, "error_message": err_msg},
                    status=400,
                )

            form = SuperAdminSetPasswordForm(locked_user, request.POST)
            if form.is_valid():
                updated_user = form.save()
                locked_token.used_at = timezone.now()
                locked_token.save(update_fields=["used_at"])
                invalidate_user_password_reset_tokens(
                    updated_user,
                    reason="super_admin_reset_completed",
                )
                _invalidate_user_sessions(updated_user)
                AdminAuditLog.objects.create(
                    subject=updated_user,
                    subject_name_snapshot=updated_user.full_name,
                    subject_cnic_snapshot=updated_user.cnic,
                    performed_by=updated_user,
                    performed_by_name_snapshot=updated_user.full_name,
                    event=AdminAuditLog.Event.PASSWORD_RESET,
                    from_value="Self-service Super Admin recovery",
                    to_value="Password updated",
                    note=(
                        "Super Administrator completed self-service password recovery via verified email. "
                        "Active sessions invalidated."
                    ),
                )
                return redirect("super_admin_password_reset_complete")

        return render(
            request,
            "staff/super_admin_password_reset_confirm.html",
            {
                "validlink": True,
                "form": form,
                "token": raw_token,
            },
        )

    state, err_msg = evaluate_super_admin_reset_token(
        token_obj,
        getattr(token_obj, "user", None) if token_obj else None,
    )
    if state != "valid":
        return render(
            request,
            "staff/super_admin_password_reset_confirm.html",
            {"validlink": False, "error_message": err_msg},
        )

    return render(
        request,
        "staff/super_admin_password_reset_confirm.html",
        {
            "validlink": True,
            "form": SuperAdminSetPasswordForm(token_obj.user),
            "token": raw_token,
        },
    )


@never_cache
def super_admin_password_reset_complete_view(request):
    """Confirmation page after successful Super Administrator self-service password reset."""
    return render(request, "staff/super_admin_password_reset_complete.html")


@require_POST
def logout_view(request):
    """Secure POST logout for citizens."""
    _clear_pending_citizen_otp_session(request)
    logout(request)
    return redirect("login")


# ---------------------------------------------------------------------------
# Protected Citizen Service Pages & Profile Management
# ---------------------------------------------------------------------------

@citizen_required
def citizen_dashboard(request):
    """Citizen dashboard showing complaints belonging strictly to the authenticated citizen."""
    user_complaints = Complaint.objects.select_related("overseas_details").filter(citizen=request.user)
    total_count = user_complaints.count()
    in_progress_count = user_complaints.filter(status=Complaint.Status.IN_PROGRESS).count()
    resolved_count = user_complaints.filter(status=Complaint.Status.RESOLVED, dc_approved=True).count()
    pending_count = user_complaints.filter(status=Complaint.Status.PENDING).count()

    return render(
        request,
        "citizen-dashboard.html",
        {
            "user": request.user,
            "complaints": user_complaints[:20],
            "complaints_count": total_count,
            "in_progress_count": in_progress_count,
            "resolved_count": resolved_count,
            "pending_count": pending_count,
        },
    )


def _persist_new_citizen_complaint(
    complaint_obj,
    user,
    attachment_file,
    *,
    submission_channel=Complaint.SubmissionChannel.STANDARD,
    public_note="Complaint submitted by citizen and queued for DC review.",
):
    """Initialize workflow state, attachment metadata, and initial audit trail for a new complaint."""
    complaint_obj.citizen = user
    complaint_obj.submission_channel = submission_channel
    complaint_obj.status = Complaint.Status.PENDING
    complaint_obj.responsible_office = Complaint.ResponsibleOffice.DC
    complaint_obj.assignment_route = Complaint.AssignmentRoute.UNASSIGNED
    complaint_obj.assigned_ac = None
    complaint_obj.assigned_tehsildar = None
    if attachment_file:
        orig_name = getattr(attachment_file, "original_filename", None) or os.path.basename(attachment_file.name)
        complaint_obj.attachment_filename = sanitize_original_filename(orig_name)
    complaint_obj.save()

    # Record initial audit trail entry (no operational officer/AC assigned until DC acts)
    ComplaintAuditLog.objects.create(
        complaint=complaint_obj,
        action=ComplaintAuditLog.Action.CREATED,
        performed_by=user,
        to_status=Complaint.Status.PENDING,
        responsible_office=Complaint.ResponsibleOffice.DC,
        assigned_department=complaint_obj.department,
        public_note=public_note,
    )
    return complaint_obj


@citizen_required
def complaint(request):
    """Citizen complaint submission view.

    - AC and Tehsil dropdowns are dependent and dynamically loaded from the database.
    - Category dropdown loaded from active ComplaintCategory records.
    - If 'Other' category is chosen, an additional required specification field is rendered.
    - Strict server-side validation ensures Tehsil belongs to selected AC.
    - Upon submission, records initial ComplaintAuditLog.
    """
    hierarchy = get_administrative_hierarchy_data()
    categories = ComplaintCategory.objects.filter(is_active=True).ordered_for_display()

    if request.method == "POST":
        form = CitizenComplaintForm(request.POST, request.FILES)
        if form.is_valid():
            with transaction.atomic():
                complaint_obj = form.save(commit=False)
                _persist_new_citizen_complaint(
                    complaint_obj,
                    request.user,
                    form.cleaned_data.get("attachment") or request.FILES.get("attachment"),
                    submission_channel=Complaint.SubmissionChannel.STANDARD,
                    public_note="Complaint submitted by citizen and queued for DC review.",
                )

            messages.success(
                request,
                f"Your complaint has been submitted successfully with Reference No. {complaint_obj.reference_no}.",
            )
            return redirect(f"/track/?ref={complaint_obj.reference_no}")
    else:
        form = CitizenComplaintForm()

    return render(
        request,
        "complaint.html",
        {
            "form": form,
            "hierarchy_json": json.dumps(hierarchy),
            "categories": categories,
        },
    )


def build_citizen_timeline(complaint):
    """Build chronological timeline from actual recorded events (audit logs).
    Internal confidential notes and staff remarks are strictly excluded.
    Returns list of dicts: title, note, timestamp, is_return, is_resolved.
    """
    logs = complaint.audit_logs.select_related(
        "performed_by", "assigned_ac", "assigned_tehsil", "assigned_officer"
    ).order_by("timestamp")
    timeline = []

    for log in logs:
        action = log.action
        if action == ComplaintAuditLog.Action.NOTE_ADDED and not (log.public_note or "").strip():
            continue
        title = "Status updated"
        is_return = False
        is_resolved = False

        if action == ComplaintAuditLog.Action.CREATED:
            title = "Complaint submitted"
            public_note = log.public_note or "Complaint submitted by citizen and queued for DC review."
        elif action in (ComplaintAuditLog.Action.ASSIGNED_TO_AC, ComplaintAuditLog.Action.ASSIGNED):
            title = "Assigned to AC"
            ac_name = (
                log.assigned_ac.name
                if log.assigned_ac
                else (complaint.ac.name if complaint.ac else "Assistant Commissioner")
            )
            public_note = log.public_note or f"Complaint routed to Office of Assistant Commissioner ({ac_name})."
        elif action == ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR:
            title = "Assigned to Tehsildar"
            officer_name = (
                log.assigned_officer.full_name
                if log.assigned_officer
                else (complaint.assigned_tehsildar.full_name if complaint.assigned_tehsildar else "Tehsildar")
            )
            public_note = log.public_note or f"Assigned to {officer_name} for field inquiry and investigation."
        elif action == ComplaintAuditLog.Action.MARKED_IN_PROGRESS:
            title = "Investigation in progress"
            public_note = log.public_note or "Field investigation and verification commenced."
        elif action == ComplaintAuditLog.Action.PROGRESS_UPDATED:
            title = "Investigation in progress"
            public_note = log.public_note or "Field investigation progress update recorded."
        elif action == ComplaintAuditLog.Action.REPORT_SUBMITTED:
            is_direct_report = (
                log.assignment_route == Complaint.AssignmentRoute.DIRECT
                or (not log.assignment_route and complaint.assignment_route == Complaint.AssignmentRoute.DIRECT)
            )
            if is_direct_report:
                title = "Report awaiting DC review"
                public_note = (
                    log.public_note
                    or "Investigation report submitted by field officer directly to Deputy Commissioner for review and decision."
                )
            else:
                title = "Report awaiting AC review"
                public_note = (
                    log.public_note
                    or "Investigation report submitted by field officer; awaiting supervisory review by Assistant Commissioner."
                )
        elif action == ComplaintAuditLog.Action.FORWARDED_TO_DC:
            title = "Report awaiting DC review"
            public_note = (
                log.public_note
                or "Investigation report reviewed by Assistant Commissioner and forwarded for Deputy Commissioner decision."
            )
        elif action in (
            ComplaintAuditLog.Action.REPORT_RETURNED,
            ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
            ComplaintAuditLog.Action.RETURNED_TO_AC,
        ):
            title = "Returned for further action"
            is_return = True
            public_note = log.public_note or "Returned for further field investigation and corrective action."
        elif action == ComplaintAuditLog.Action.RESOLVED:
            title = "Resolved by DC"
            is_resolved = True
            public_note = log.public_note or "Complaint officially approved and resolved by Deputy Commissioner Mirpur."
        elif action == ComplaintAuditLog.Action.REJECTED:
            title = "Returned for further action"
            is_return = True
            public_note = log.public_note or "Closure rejected and case returned for required action."
        else:
            if log.to_status == Complaint.Status.RESOLVED:
                title = "Resolved by DC"
                is_resolved = True
            elif log.to_status in (Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_AC_REVIEW):
                title = "Report awaiting AC review"
            elif log.to_status == Complaint.Status.PENDING_DC_REVIEW:
                title = "Report awaiting DC review"
            elif log.to_status == Complaint.Status.IN_PROGRESS:
                title = "Investigation in progress"
            elif log.to_status in (Complaint.Status.INVESTIGATION_RETURNED, Complaint.Status.RETURNED_FOR_ACTION):
                title = "Returned for further action"
                is_return = True
            public_note = log.public_note or "Administrative progress recorded."

        timeline.append({
            "title": title,
            "note": public_note,
            "timestamp": log.timestamp,
            "is_return": is_return,
            "is_resolved": is_resolved,
        })

    return timeline


@citizen_required
def citizen_complaint_detail(request, complaint_id):
    """Citizen complaint detail and live progress tracking view.

    Ensures strict ownership verification: citizens can only view their own complaints.
    Internal confidential notes, staff remarks, and restricted evidence files are never exposed.
    """
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "department",
            "assigned_officer",
            "assigned_ac",
            "assigned_tehsildar",
            "current_report",
            "overseas_details",
        ),
        id=complaint_id,
    )

    if complaint_obj.citizen_id != request.user.id:
        raise PermissionDenied("Access denied: You do not have permission to view this complaint.")

    timeline_events = build_citizen_timeline(complaint_obj)
    progress_updates = complaint_obj.progress_updates.select_related("author").order_by("-created_at")

    return render(
        request,
        "citizen-complaint-detail.html",
        {
            "complaint": complaint_obj,
            "timeline_events": timeline_events,
            "progress_updates": progress_updates,
        },
    )


@login_required
def citizen_complaint_resolution_report_download(request, complaint_id):
    """Protected endpoint for downloading the official resolution report.

    Restricted strictly to authorized administrative staff on officially resolved cases.
    Citizens are never permitted to download the case report (including via direct URL).
    """
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related("citizen", "ac", "tehsil_ref", "category_ref", "assigned_ac", "assigned_tehsildar"),
        id=complaint_id,
    )
    user = request.user
    if not user.is_active or getattr(user, "is_archived", False):
        return HttpResponseForbidden("Your account is not authorized to access this report.")

    if user.role == User.Role.CITIZEN:
        return HttpResponseForbidden(
            "Access denied: Official case report downloads are restricted to authorized administrative staff."
        )

    authorized = False
    if user.role == User.Role.DC:
        authorized = True
    elif user.role == User.Role.AC:
        authorized = _ac_user_covers_complaint(user, complaint_obj)
    elif user.role == User.Role.TEHSILDAR:
        authorized = _tehsildar_currently_assigned(user, complaint_obj)

    if not authorized:
        return HttpResponseForbidden("Access denied: You do not have permission to download this report.")

    if not complaint_obj.is_officially_resolved:
        return HttpResponseForbidden(
            "Access denied: The complaint has not been officially approved as resolved by the Deputy Commissioner."
        )

    approved_date_str = (
        format_pkt_datetime(complaint_obj.dc_approved_at, full_month=True)
        if complaint_obj.dc_approved_at
        else "Approved"
    )
    content = (
        "OFFICE OF THE DEPUTY COMMISSIONER, MIRPUR (AJ&K)\n"
        "CITIZEN GRIEVANCE REDRESSAL PORTAL\n"
        "OFFICIAL COMPLAINT RESOLUTION REPORT\n"
        "====================================================================\n\n"
        f"Complaint Reference No : {complaint_obj.reference_no}\n"
        f"Subject                : {complaint_obj.subject}\n"
        f"Category               : {complaint_obj.get_category_display()}\n"
        f"Applicant Name         : {complaint_obj.citizen.full_name}\n"
        f"CNIC                   : {complaint_obj.citizen.cnic}\n"
        f"Tehsil                 : {complaint_obj.get_tehsil_display()}\n"
        f"Location               : {complaint_obj.location or 'District Mirpur'}\n"
        f"Date Filed             : {format_pkt_datetime(complaint_obj.created_at, full_month=True)}\n"
        f"Official Status        : RESOLVED (Approved by Deputy Commissioner)\n"
        f"Date of Resolution     : {approved_date_str}\n"
        f"Approval Authority     : Deputy Commissioner, District Mirpur\n\n"
        "--------------------------------------------------------------------\n"
        "FINAL RESOLUTION DETAILS & ACTIONS TAKEN:\n"
        "--------------------------------------------------------------------\n\n"
        f"{complaint_obj.resolution_report or 'The grievance has been formally resolved in accordance with administrative inquiry and executive approval.'}\n\n"
        "====================================================================\n"
        "This is an official resolution record issued by the Mirpur Citizen Portal.\n"
    )

    filename = f"Resolution_Report_{complaint_obj.reference_no}.txt"
    response = HttpResponse(content, content_type="text/plain; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"
    return response


@citizen_required
def track(request):
    """Complaint tracking view.

    Citizens can only track records submitted under their own citizen account.
    Internal confidential notes are strictly excluded from citizen view.
    """
    ref = request.GET.get("ref", "").strip() or request.POST.get("ref", "").strip()
    searched = bool(ref)
    found_complaint = None
    access_denied = False
    not_found = False
    timeline_events = []
    progress_updates = []

    if ref:
        complaint_obj = Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "department",
            "assigned_officer",
            "assigned_ac",
            "assigned_tehsildar",
            "overseas_details",
        ).filter(reference_no__iexact=ref).first()
        if not complaint_obj:
            not_found = True
        elif complaint_obj.citizen != request.user:
            access_denied = True
        else:
            found_complaint = complaint_obj
            timeline_events = build_citizen_timeline(found_complaint)
            progress_updates = found_complaint.progress_updates.select_related("author").order_by("-created_at")

    return render(
        request,
        "track.html",
        {
            "searched": searched,
            "ref": ref,
            "complaint": found_complaint,
            "timeline_events": timeline_events,
            "progress_updates": progress_updates,
            "access_denied": access_denied,
            "not_found": not_found,
        },
    )



def _build_overseas_verification_initial(profile) -> dict:
    """Prefill declaration & upload-mode defaults from an existing citizen profile."""
    if profile is None:
        return {}
    known_countries = {val for val, _label in OVERSEAS_COUNTRY_CHOICES if val and val != "Other"}
    initial = {}
    if profile.declared_country in known_countries:
        initial["declared_country"] = profile.declared_country
    elif profile.declared_country:
        initial["declared_country"] = "Other"
        initial["other_country"] = profile.declared_country
    initial["declared_city"] = profile.declared_city
    initial["submission_mode"] = profile.submission_mode
    return initial


def _resolve_overseas_portal_state(profile) -> str:
    """Map an OverseasApplicantProfile (or None) to the 4 unified portal UI states."""
    if profile is None or profile.status == OverseasApplicantProfile.Status.DRAFT:
        return "NOT_SUBMITTED"
    if profile.status in (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
        OverseasApplicantProfile.Status.UNDER_REVIEW,
    ):
        return "PENDING"
    if profile.status in (
        OverseasApplicantProfile.Status.MORE_INFO_REQUIRED,
        OverseasApplicantProfile.Status.REJECTED,
    ):
        return "REJECTED"
    if profile.status == OverseasApplicantProfile.Status.VERIFIED:
        return "APPROVED"
    return "NOT_SUBMITTED"


def _process_overseas_verification_post(
    request,
    ctx: dict,
    *,
    redirect_on_draft: str,
    redirect_on_submit: str,
):
    """Handle POST submission/draft saving for the citizen NICOP verification form.

    Returns (redirect_response_or_None, bound_or_unbound_form, submission_error, http_status).
    """
    profile = ctx["profile"]
    client_ip = get_verified_client_ip(request)

    if profile is not None and not ctx["status_meta"]["can_apply"]:
        record_overseas_verification_attempt(
            request.user,
            client_ip,
            OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
        )
        return (
            None,
            OverseasNicopApplicationForm(user=request.user),
            "A verification application is already active or verified for your account.",
            409,
        )

    intent = (
        request.POST.get("intent") or request.POST.get("action") or "submit"
    ).strip().lower()
    if intent not in ("submit", "save_draft"):
        intent = "submit"
    is_draft_save = intent == "save_draft"

    allowed, _retry_after, rate_msg = check_overseas_verification_rate_limit(
        request.user, client_ip
    )
    if not allowed:
        record_overseas_verification_attempt(
            request.user,
            client_ip,
            OverseasVerificationAttemptLog.Outcome.RATE_LIMITED,
        )
        form = OverseasNicopApplicationForm(
            request.POST,
            user=request.user,
            existing_docs=ctx["active_documents"],
            draft_mode=is_draft_save,
            allow_retain_existing=profile is not None,
        )
        return None, form, rate_msg, 429

    form = OverseasNicopApplicationForm(
        request.POST,
        request.FILES,
        user=request.user,
        existing_docs=ctx["active_documents"],
        draft_mode=is_draft_save,
        allow_retain_existing=profile is not None,
    )
    if form.is_valid():
        try:
            if is_draft_save:
                saved_profile = save_overseas_nicop_draft(
                    request=request,
                    user=request.user,
                    form=form,
                )
            else:
                saved_profile = submit_overseas_nicop_application(
                    request=request,
                    user=request.user,
                    form=form,
                )
        except OverseasVerificationSubmissionError as exc:
            return None, form, exc.message, exc.http_status

        if is_draft_save:
            messages.success(
                request,
                f"Your Overseas NICOP verification draft ({saved_profile.application_ref}) has been saved. "
                "You may return anytime to complete or submit it.",
            )
            return redirect(redirect_on_draft), form, "", 302

        messages.success(
            request,
            f"Your Overseas NICOP verification application ({saved_profile.application_ref}) "
            "has been received and is awaiting review by the relevant verification authority.",
        )
        return redirect(redirect_on_submit), form, "", 302

    record_overseas_verification_attempt(
        request.user,
        client_ip,
        OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
    )
    return None, form, "", 200


def _build_unified_overseas_context(
    request,
    *,
    ctx: dict,
    verification_form=None,
    complaint_form=None,
    submission_error: str = "",
    verification_form_action: str = "",
) -> dict:
    """Assemble template context for the unified Overseas Kashmiris Portal."""
    profile = ctx["profile"]
    portal_state = _resolve_overseas_portal_state(profile)
    is_overseas_verified = portal_state == "APPROVED"

    if verification_form is None and ctx["status_meta"]["can_apply"]:
        verification_form = OverseasNicopApplicationForm(
            user=request.user,
            initial=_build_overseas_verification_initial(profile),
            existing_docs=ctx["active_documents"],
            allow_retain_existing=profile is not None,
        )

    hierarchy_json = "[]"
    categories = []
    if is_overseas_verified:
        hierarchy_json = json.dumps(get_administrative_hierarchy_data())
        categories = ComplaintCategory.objects.filter(is_active=True).ordered_for_display()
        if complaint_form is None:
            complaint_form = OverseasComplaintForm(user=request.user)

    return {
        **ctx,
        "portal_state": portal_state,
        "is_overseas_verified": is_overseas_verified,
        "can_submit_complaint": is_overseas_verified,
        "verification_form": verification_form,
        "complaint_form": complaint_form,
        "form": complaint_form if is_overseas_verified else verification_form,
        "submission_error": submission_error,
        "verification_form_action": verification_form_action or reverse("overseas"),
        "hierarchy_json": hierarchy_json,
        "categories": categories,
    }


@never_cache
@citizen_required
def overseas(request):
    """Unified Overseas Kashmiris Portal integrating identity verification and complaint submission."""
    ctx = build_citizen_verification_context(request.user)
    profile = ctx["profile"]
    portal_state = _resolve_overseas_portal_state(profile)
    is_overseas_verified = portal_state == "APPROVED"

    verification_form = None
    complaint_form = None
    submission_error = ""
    http_status = 200

    if request.method == "POST":
        form_kind = (request.POST.get("form_kind") or "").strip().lower()
        has_complaint_fields = any(
            k in request.POST
            for k in ("subject", "ac", "tehsil_ref", "nicop_passport_no", "confirmation")
        )
        is_verification_post = form_kind == "verification" or (
            form_kind != "complaint"
            and request.POST.get("intent") in ("submit", "save_draft")
            and not has_complaint_fields
        )

        if is_overseas_verified:
            if is_verification_post:
                record_overseas_verification_attempt(
                    request.user,
                    get_verified_client_ip(request),
                    OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
                )
                submission_error = (
                    "Your overseas identity is already verified. You can submit overseas complaints below."
                )
                http_status = 409
            else:
                complaint_form = OverseasComplaintForm(
                    request.POST, request.FILES, user=request.user
                )
                if complaint_form.is_valid():
                    with transaction.atomic():
                        complaint_obj = complaint_form.save(commit=False)
                        _persist_new_citizen_complaint(
                            complaint_obj,
                            request.user,
                            complaint_form.cleaned_data.get("attachment")
                            or request.FILES.get("attachment"),
                            submission_channel=Complaint.SubmissionChannel.OVERSEAS,
                            public_note=(
                                "Complaint submitted via Overseas Kashmiris Portal and queued for DC review."
                            ),
                        )
                        complaint_form.save_overseas_details(complaint_obj)

                    messages.success(
                        request,
                        f"Your overseas complaint has been submitted successfully with Reference No. {complaint_obj.reference_no}.",
                    )
                    return redirect(f"/track/?ref={complaint_obj.reference_no}")
        else:
            if is_verification_post:
                redir_resp, verification_form, submission_error, http_status = (
                    _process_overseas_verification_post(
                        request,
                        ctx,
                        redirect_on_draft="overseas",
                        redirect_on_submit="overseas",
                    )
                )
                if redir_resp is not None:
                    return redir_resp
            else:
                submission_error = (
                    "Overseas identity verification must be approved before you can submit an overseas complaint."
                )
                http_status = 403

    return render(
        request,
        "overseas.html",
        _build_unified_overseas_context(
            request,
            ctx=ctx,
            verification_form=verification_form,
            complaint_form=complaint_form,
            submission_error=submission_error,
            verification_form_action=reverse("overseas"),
        ),
        status=http_status,
    )


@never_cache
@citizen_required
def overseas_verification_status(request):
    """Compatibility route rendering the citizen's current unified Overseas Portal section."""
    ctx = build_citizen_verification_context(request.user)
    return render(
        request,
        "overseas.html",
        _build_unified_overseas_context(
            request,
            ctx=ctx,
            verification_form_action=reverse("overseas_verification_apply"),
        ),
    )


@never_cache
@citizen_required
def overseas_verification_apply(request):
    """Compatibility route for NICOP verification application/resubmission inside unified portal."""
    ctx = build_citizen_verification_context(request.user)
    profile = ctx["profile"]
    verification_form = None
    submission_error = ""
    http_status = 200

    if profile is not None and not ctx["status_meta"]["can_apply"]:
        if request.method == "POST":
            record_overseas_verification_attempt(
                request.user,
                get_verified_client_ip(request),
                OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
            )
            return render(
                request,
                "overseas.html",
                _build_unified_overseas_context(
                    request,
                    ctx=ctx,
                    submission_error=(
                        "A verification application is already active or verified for your account."
                    ),
                    verification_form_action=reverse("overseas_verification_apply"),
                ),
                status=409,
            )
        messages.info(request, ctx["status_meta"]["guidance"])
        return redirect("overseas_verification_status")

    if request.method == "POST":
        redir_resp, verification_form, submission_error, http_status = (
            _process_overseas_verification_post(
                request,
                ctx,
                redirect_on_draft="overseas_verification_apply",
                redirect_on_submit="overseas_verification_status",
            )
        )
        if redir_resp is not None:
            return redir_resp

    return render(
        request,
        "overseas.html",
        _build_unified_overseas_context(
            request,
            ctx=ctx,
            verification_form=verification_form,
            submission_error=submission_error,
            verification_form_action=reverse("overseas_verification_apply"),
        ),
        status=http_status,
    )


@never_cache
@citizen_required
def overseas_verification_document_download(request, doc_id):
    """Citizen-only self-download endpoint for active NICOP verification documents."""
    doc = get_object_or_404(
        OverseasVerificationDocument.objects.select_related("profile", "profile__user"),
        id=doc_id,
    )
    if doc.profile.user_id != request.user.id:
        return HttpResponseForbidden(
            "Access denied: You do not have permission to view or download this verification document."
        )
    if not doc.is_active:
        raise Http404("Verification document not found.")
    if doc.scan_status in (
        OverseasVerificationDocument.ScanStatus.INFECTED,
        OverseasVerificationDocument.ScanStatus.FAILED,
    ):
        return HttpResponse(
            "Verification document is quarantined.",
            status=409,
        )

    try:
        handle = open_private_nicop_file(doc.file)
    except (FileNotFoundError, ValidationError) as exc:
        raise Http404("Verification document not found.") from exc

    filename = _UNSAFE_FILENAME_CHARS.sub("", os.path.basename(doc.original_filename or doc.file.name)).strip() or "nicop_document"
    response = FileResponse(
        handle,
        as_attachment=True,
        filename=filename,
        content_type=doc.verified_content_type or "application/octet-stream",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, private"
    return response


def _resolve_avatar_content_type(filename: str) -> str:
    """Return strict image content type for stored citizen profile pictures."""
    lower_name = str(filename or "").lower()
    if lower_name.endswith(".jpg") or lower_name.endswith(".jpeg"):
        return "image/jpeg"
    if lower_name.endswith(".png"):
        return "image/png"
    guessed, _ = mimetypes.guess_type(lower_name)
    if guessed in ("image/jpeg", "image/png"):
        return guessed
    return "application/octet-stream"


def _cleanup_unreferenced_profile_picture(storage, old_name: str) -> None:
    """Delete an obsolete profile picture only if no user still references it."""
    if not old_name:
        return
    if User.objects.filter(profile_picture=old_name).exists():
        return
    safe_delete_private_profile_picture(storage, old_name)


def _build_citizen_profile_context(user, form=None, photo_form=None):
    """Build consistent template context for the citizen profile page."""
    raw_name = getattr(getattr(user, "profile_picture", None), "name", "") or ""
    photo_exists = has_stored_profile_picture(user)
    return {
        "user": user,
        "form": form if form is not None else CitizenProfileForm(user=user),
        "photo_form": photo_form if photo_form is not None else CitizenProfilePhotoForm(),
        "photo_exists": photo_exists,
        "photo_reference_missing": bool(raw_name and not photo_exists),
    }


@never_cache
@citizen_required
@require_GET
def citizen_profile_avatar(request):
    """Serve only the currently authenticated citizen's private profile picture."""
    pic = getattr(request.user, "profile_picture", None)
    if not pic or not getattr(pic, "name", ""):
        raise Http404("Profile picture not found.")

    try:
        handle = open_private_profile_picture(pic)
    except (FileNotFoundError, ValidationError) as exc:
        raise Http404("Profile picture not found.") from exc

    content_type = _resolve_avatar_content_type(pic.name)

    response = FileResponse(handle, as_attachment=False, content_type=content_type)
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, private"
    response["Pragma"] = "no-cache"
    response["Expires"] = "0"
    response["Content-Security-Policy"] = "default-src 'none'"
    return response


@never_cache
@citizen_required
def citizen_profile(request):
    """Protected Citizen Profile view:

    - Displays profile photograph controls, read-only CNIC, read-only registered email, and editable phone/name.
    - Authenticated user is strictly the profile owner (ignores any external user IDs).
    - Whitelists editable contact fields: full_name, phone.
    - Rejects attempts to modify email, CNIC, roles, permissions, verification status, or other accounts.
    - Requires current password to confirm phone number changes.
    - Does not alter historical complaints or trigger verification emails.
    """
    form = CitizenProfileForm(request.POST or None, user=request.user)

    if request.method == "POST":
        if form.is_valid():
            form.save()
            messages.success(request, "Your profile has been updated successfully.")
            return redirect("citizen_profile")

    return render(
        request,
        "citizen/profile.html",
        _build_citizen_profile_context(request.user, form=form),
    )


@never_cache
@citizen_required
@require_POST
def citizen_profile_photo_upload(request):
    """Validate, sanitize, and store/replace the authenticated citizen's private profile photograph."""
    photo_form = CitizenProfilePhotoForm(request.POST, request.FILES)
    if not photo_form.is_valid():
        return render(
            request,
            "citizen/profile.html",
            _build_citizen_profile_context(request.user, photo_form=photo_form),
        )

    sanitized_file = photo_form.cleaned_data["profile_picture"]
    old_name = ""
    new_saved_name = ""
    try:
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=request.user.pk)
            old_name = getattr(locked_user.profile_picture, "name", "") or ""
            target_name = profile_picture_upload_path(locked_user, sanitized_file.name)
            new_saved_name = private_storage.save(target_name, sanitized_file)
            if not new_saved_name or not private_storage.exists(new_saved_name):
                raise OSError("Saved profile picture could not be verified in private storage.")
            locked_user.profile_picture = new_saved_name
            locked_user.save(update_fields=["profile_picture", "updated_at"])
            if old_name and old_name != new_saved_name:
                transaction.on_commit(
                    lambda: _cleanup_unreferenced_profile_picture(private_storage, old_name)
                )
    except Exception:
        logger.exception("Profile photograph save failed for citizen user_id=%s.", request.user.pk)
        if new_saved_name and new_saved_name != old_name:
            _cleanup_unreferenced_profile_picture(private_storage, new_saved_name)
        photo_form.add_error(
            "profile_picture",
            "We could not save your profile photograph right now. Your previous photograph was preserved.",
        )
        return render(
            request,
            "citizen/profile.html",
            _build_citizen_profile_context(request.user, photo_form=photo_form),
        )

    messages.success(request, "Your profile photograph has been updated successfully.")
    return redirect("citizen_profile")


@never_cache
@citizen_required
@require_POST
def citizen_profile_photo_remove(request):
    """Safely clear the authenticated citizen's profile photograph and remove the old file after commit."""
    had_reference = False
    try:
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=request.user.pk)
            old_name = getattr(locked_user.profile_picture, "name", "") or ""
            had_reference = bool(old_name)
            if old_name:
                locked_user.profile_picture = ""
                locked_user.save(update_fields=["profile_picture", "updated_at"])
                transaction.on_commit(
                    lambda: _cleanup_unreferenced_profile_picture(private_storage, old_name)
                )
    except Exception:
        logger.exception("Profile photograph removal failed for citizen user_id=%s.", request.user.pk)
        messages.error(request, "We could not remove your profile photograph right now. Please try again.")
        return redirect("citizen_profile")

    if had_reference:
        messages.success(request, "Your profile photograph has been removed.")
    else:
        messages.info(request, "No profile photograph was set on your account.")
    return redirect("citizen_profile")


@citizen_required
def citizen_change_password(request):
    """Separate password change view for citizens.

    - Uses CitizenPasswordChangeForm with unified citizen composition, similarity, and common validators.
    - Safely preserves current session while invalidating other existing sessions.
    - Never displays or logs passwords.
    """
    form = CitizenPasswordChangeForm(user=request.user, data=request.POST or None)

    if request.method == "POST":
        if form.is_valid():
            user = form.save()

            # Invalidate all other database sessions and outstanding reset tokens
            invalidate_user_password_reset_tokens(user, reason="password_changed")
            _invalidate_user_sessions(user, exclude_session_key=request.session.session_key)

            # Maintain the current session with updated auth hash
            update_session_auth_hash(request, user)
            messages.success(request, "Your password has been changed successfully.")
            return redirect("citizen_profile")

    return render(
        request,
        "citizen/change_password.html",
        {
            "form": form,
        },
    )


# ---------------------------------------------------------------------------
# Citizen Session Management APIs (Polling-safe status & CSRF-protected refresh)
# ---------------------------------------------------------------------------

def citizen_session_status_api(request):
    """Polling-safe API returning session validity and remaining time in seconds.

    Crucial: DOES NOT update last_activity, so background polling cannot keep
    an unattended session alive indefinitely.
    """
    if not request.user.is_authenticated:
        return JsonResponse({"authenticated": False, "is_citizen": False, "expired": False}, status=200)

    if request.user.role != User.Role.CITIZEN:
        return JsonResponse(
            {
                "authenticated": True,
                "is_citizen": False,
                "switched_role": True,
                "role": request.user.role,
                "role_display": request.user.get_role_display(),
                "expired": False,
            },
            status=200,
        )

    now = time.time()
    login_time = request.session.get("login_time")
    last_activity = request.session.get("last_activity")

    inactivity_timeout = getattr(settings, "CITIZEN_SESSION_INACTIVITY_TIMEOUT", 1800)
    absolute_timeout = getattr(settings, "CITIZEN_SESSION_ABSOLUTE_TIMEOUT", 28800)
    warning_before = getattr(settings, "CITIZEN_SESSION_WARNING_BEFORE", 120)

    if login_time is None or last_activity is None:
        return JsonResponse({"authenticated": True, "is_citizen": True, "remaining_seconds": inactivity_timeout})

    is_absolute_expired = (now - login_time) > absolute_timeout
    is_inactivity_expired = (now - last_activity) > inactivity_timeout

    if is_absolute_expired or is_inactivity_expired:
        logout(request)
        return JsonResponse(
            {
                "authenticated": False,
                "is_citizen": False,
                "expired": True,
                "message": "Session has expired.",
                "login_url": "/login/?error=expired",
            },
            status=401,
        )

    inactivity_remaining = max(0, int(inactivity_timeout - (now - last_activity)))
    absolute_remaining = max(0, int(absolute_timeout - (now - login_time)))
    remaining = min(inactivity_remaining, absolute_remaining)

    return JsonResponse(
        {
            "authenticated": True,
            "is_citizen": True,
            "expired": False,
            "remaining_seconds": remaining,
            "warning": remaining <= warning_before,
            "warning_threshold": warning_before,
            "inactivity_remaining": inactivity_remaining,
            "absolute_remaining": absolute_remaining,
        }
    )


@require_POST
def citizen_session_refresh_api(request):
    """Throttled, authenticated, CSRF-protected endpoint to refresh citizen activity.

    - Called when user clicks 'Stay signed in' or interacts meaningfully (e.g. typing in form).
    - NEVER revives an already expired session.
    """
    if not request.user.is_authenticated:
        return JsonResponse({"error": "unauthorized", "expired": True, "message": "Session has expired."}, status=401)

    if request.user.role != User.Role.CITIZEN:
        return JsonResponse(
            {
                "success": False,
                "switched_role": True,
                "role": request.user.role,
                "role_display": request.user.get_role_display(),
                "message": "Active session belongs to official staff member.",
            },
            status=200,
        )

    now = time.time()
    login_time = request.session.get("login_time", now)
    last_activity = request.session.get("last_activity", now)

    inactivity_timeout = getattr(settings, "CITIZEN_SESSION_INACTIVITY_TIMEOUT", 1800)
    absolute_timeout = getattr(settings, "CITIZEN_SESSION_ABSOLUTE_TIMEOUT", 28800)

    # Strictly check if session is ALREADY expired: never revive expired sessions!
    is_absolute_expired = (now - login_time) > absolute_timeout
    is_inactivity_expired = (now - last_activity) > inactivity_timeout

    if is_absolute_expired or is_inactivity_expired:
        logout(request)
        return JsonResponse(
            {
                "success": False,
                "expired": True,
                "message": "Session has already expired and cannot be revived. Please log in again.",
            },
            status=401,
        )

    # Active session: refresh last_activity
    request.session["last_activity"] = now
    request.session.modified = True

    inactivity_remaining = max(0, int(inactivity_timeout))
    absolute_remaining = max(0, int(absolute_timeout - (now - login_time)))

    return JsonResponse(
        {
            "success": True,
            "remaining_seconds": min(inactivity_remaining, absolute_remaining),
        }
    )



# ---------------------------------------------------------------------------
# Separate Staff Authentication
# ---------------------------------------------------------------------------

STAFF_OTP_PENDING_SESSION_KEY = "_staff_otp_pending"


def _clear_pending_staff_otp_session(request) -> None:
    """Remove temporary pending staff 2FA state from the session."""
    request.session.pop(STAFF_OTP_PENDING_SESSION_KEY, None)


def _validate_safe_staff_next_url(request, next_url: str | None) -> str:
    """Return next_url only if it passes Django's host/scheme safety check."""
    candidate = str(next_url or "").strip()
    if candidate and url_has_allowed_host_and_scheme(
        url=candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return ""


def _resolve_staff_post_login_destination(request, user: User, *, next_url: str | None = "") -> str:
    """Compute final staff destination URL or named URL while enforcing Super Admin password change."""
    if user.role == User.Role.SUPER_ADMIN and user.must_change_password:
        return "staff_change_password"
    safe_next = _validate_safe_staff_next_url(request, next_url)
    if safe_next:
        return safe_next
    return "staff_dashboard"


def _complete_staff_login_session(
    request,
    user: User,
    *,
    next_url: str | None = "",
    backend: str | None = None,
    perform_redirect: bool = True,
):
    """Finalize authenticated staff session strictly after second-factor or legacy login."""
    _clear_pending_staff_otp_session(request)
    allowed_backends = set(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
    resolved_backend = (
        backend
        if (backend and backend in allowed_backends)
        else getattr(user, "backend", None)
    )
    if resolved_backend and resolved_backend in allowed_backends:
        login(request, user, backend=resolved_backend)
    else:
        login(request, user)

    if user.role != User.Role.SUPER_ADMIN and user.must_change_password:
        user.must_change_password = False
        user.save(update_fields=["must_change_password"])

    dest = _resolve_staff_post_login_destination(request, user, next_url=next_url)
    if perform_redirect:
        return redirect(dest)
    return reverse(dest) if dest in ("staff_change_password", "staff_dashboard") else dest


def _establish_staff_otp_pending_session(
    request,
    user: User,
    *,
    mode: str,
    device_id: int | None = None,
    next_url: str | None = "",
):
    """Rotate anonymous session key and store minimal pending staff 2FA state (never secrets)."""
    safe_next = _validate_safe_staff_next_url(request, next_url)
    _clear_pending_staff_otp_session(request)
    request.session.cycle_key()

    configured_backends = list(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
    selected_backend = getattr(user, "backend", None)
    if not selected_backend or selected_backend not in configured_backends:
        selected_backend = (
            configured_backends[0]
            if configured_backends
            else "core.backends.VerifiedPortalModelBackend"
        )

    now_ts = int(time.time())
    ttl = 600 if mode == "enroll" else 300
    request.session[STAFF_OTP_PENDING_SESSION_KEY] = {
        "user_id": int(user.pk),
        "mode": mode,
        "device_id": int(device_id) if device_id is not None else None,
        "backend": str(selected_backend),
        "issued_at": now_ts,
        "expires_at": now_ts + ttl,
        "next": safe_next,
    }
    request.session.modified = True
    if mode == "enroll":
        return redirect("staff_login_totp_enroll")
    return redirect("staff_login_totp_verify")


def _resolve_pending_staff_otp_context(request, *, expected_mode: str):
    """Validate anonymous pending staff 2FA session state without authenticating the user."""
    if request.user.is_authenticated:
        if request.user.role == User.Role.CITIZEN:
            return (
                None,
                None,
                render_access_denied(
                    request,
                    "Access denied: Staff two-factor verification is restricted to official staff accounts.",
                    title="Staff Portal Restricted",
                ),
            )
        _clear_pending_staff_otp_session(request)
        return (None, None, redirect("staff_dashboard"))

    if not getattr(settings, "OTP_2FA_ENABLED", False):
        _clear_pending_staff_otp_session(request)
        return (None, None, redirect("staff_login"))

    pending = request.session.get(STAFF_OTP_PENDING_SESSION_KEY)
    if not isinstance(pending, dict) or not pending.get("user_id") or pending.get("mode") != expected_mode:
        _clear_pending_staff_otp_session(request)
        if request.method == "POST":
            messages.warning(
                request,
                "Your verification session has expired or could not be found. Please sign in again.",
            )
        return (None, None, redirect("staff_login"))

    try:
        expires_at = float(pending.get("expires_at") or 0)
    except (TypeError, ValueError):
        expires_at = 0
    if time.time() > expires_at:
        _clear_pending_staff_otp_session(request)
        messages.warning(
            request,
            "Your staff two-factor verification session expired. Please sign in again.",
        )
        return (None, None, redirect("staff_login"))

    pending_user = User.objects.filter(pk=pending.get("user_id")).first()
    eligible, reason, err_msg = check_staff_totp_eligibility(pending_user)
    if not eligible:
        _clear_pending_staff_otp_session(request)
        if reason == "archived_account":
            return (None, None, redirect("/staff/login/?error=archived"))
        if reason == "inactive_account":
            return (None, None, redirect("/staff/login/?error=deactivated"))
        messages.error(request, err_msg)
        return (None, None, redirect("staff_login"))

    state = get_staff_two_factor_state(pending_user)
    if expected_mode == "verify":
        if not state.is_enrolled:
            _clear_pending_staff_otp_session(request)
            messages.warning(
                request,
                "Your authenticator status changed and requires fresh enrollment. Please sign in again.",
            )
            return (None, None, redirect("staff_login"))
    elif expected_mode == "enroll":
        if state.is_enrolled or not state.is_authorized:
            _clear_pending_staff_otp_session(request)
            messages.warning(
                request,
                "Enrollment authorization changed. Please sign in again.",
            )
            return (None, None, redirect("staff_login"))
        device_id = pending.get("device_id")
        device_exists = (
            device_id is not None
            and EncryptedTOTPDevice.objects.filter(
                pk=device_id,
                user=pending_user,
                confirmed=False,
            ).exists()
        )
        if not device_exists:
            _clear_pending_staff_otp_session(request)
            messages.warning(
                request,
                "Your enrollment setup expired or was reset. Please sign in again.",
            )
            return (None, None, redirect("staff_login"))

    return (pending, pending_user, None)


def staff_login_view(request):
    """Dedicated official staff sign-in using CNIC OR email and password.

    - When OTP_2FA_ENABLED=False, preserves existing direct staff login behavior.
    - When OTP_2FA_ENABLED=True, never calls login() after password verification alone;
      routes enrolled staff to TOTP/recovery verification, authorized un-enrolled staff to
      restricted QR enrollment, and blocks unauthorized un-enrolled staff without login.
    """
    if request.user.is_authenticated:
        if not request.user.is_active or getattr(request.user, "is_archived", False):
            logout(request)
        elif request.user.role != User.Role.CITIZEN:
            return redirect("staff_dashboard")
        else:
            logout(request)

    form = StaffLoginForm(request.POST or None)
    error_message = None
    is_citizen_error = False
    otp_2fa_enabled = bool(getattr(settings, "OTP_2FA_ENABLED", False))

    if request.method == "GET":
        err_param = request.GET.get("error", "").strip().lower()
        if err_param == "archived":
            error_message = "This officer account has been archived and cannot sign in. Contact the Super Administrator."
        elif err_param == "deactivated":
            error_message = "Your official account has been deactivated. Contact the Super Administrator."

    if request.method == "POST":
        _clear_pending_staff_otp_session(request)
        _clear_pending_citizen_otp_session(request)
        ip = get_verified_client_ip(request)
        next_url = request.GET.get("next") or request.POST.get("next")
        # Check rate limit before processing
        if _is_rate_limited(ip):
            error_message = (
                "Too many failed login attempts. Access is locked for 15 minutes. "
                "Please wait 15 minutes and try again."
            )
        elif form.is_valid():
            identifier = form.cleaned_data["identifier"]
            password = form.cleaned_data["password"]

            # Resolve user from CNIC or email
            user_candidate = form.resolve_user()

            if user_candidate is not None and getattr(user_candidate, "is_archived", False):
                user = None
            elif user_candidate is not None:
                # Authenticate using CNIC (the USERNAME_FIELD)
                user = authenticate(request, username=user_candidate.cnic, password=password)
            else:
                user = None

            if user is not None:
                _record_attempt(ip, identifier, succeeded=True)
                if user.role == User.Role.CITIZEN:
                    is_citizen_error = True
                    error_message = (
                        "This portal is restricted to authorized administrative officers. "
                        "Citizens please sign in at the Citizen Portal."
                    )
                elif otp_2fa_enabled:
                    state = get_staff_two_factor_state(user)
                    if state.is_enrolled:
                        return _establish_staff_otp_pending_session(
                            request,
                            user,
                            mode="verify",
                            next_url=next_url,
                        )
                    if state.is_authorized:
                        try:
                            device = start_staff_totp_enrollment(user)
                        except OTPEncryptionError:
                            logger.error(
                                "Staff TOTP enrollment failed due to encryption configuration error (user_id=%s)",
                                user.pk,
                            )
                            error_message = (
                                "Two-factor encryption configuration is unavailable. "
                                "Please contact your portal system administrator."
                            )
                        else:
                            return _establish_staff_otp_pending_session(
                                request,
                                user,
                                mode="enroll",
                                device_id=device.pk,
                                next_url=next_url,
                            )
                    else:
                        if user.role == User.Role.SUPER_ADMIN:
                            error_message = (
                                "Two-factor authenticator enrollment is required before signing in. "
                                "Contact the portal owner to authorize initial Super Administrator enrollment via the server CLI."
                            )
                        else:
                            error_message = (
                                "Two-factor authenticator enrollment has not been authorized for your account yet. "
                                "Please contact your Super Administrator to authorize enrollment."
                            )
                else:
                    return _complete_staff_login_session(
                        request,
                        user,
                        next_url=next_url,
                    )
            else:
                _record_attempt(ip, identifier, succeeded=False)
                if user_candidate and getattr(user_candidate, "is_archived", False):
                    error_message = "This officer account has been archived and cannot sign in. Contact the Super Administrator."
                elif user_candidate and not user_candidate.is_active:
                    error_message = "Your official account has been deactivated. Contact the Super Administrator."
                else:
                    error_message = "Invalid credentials. Please verify your CNIC or email and password."

    return render(
        request,
        "staff/login.html",
        {
            "form": form,
            "error_message": error_message,
            "is_citizen_error": is_citizen_error,
            "next": request.GET.get("next", ""),
        },
    )


@never_cache
def staff_login_totp_verify_view(request):
    """Display and verify staff TOTP or single-use recovery code while keeping user anonymous until verified."""
    pending, pending_user, early_response = _resolve_pending_staff_otp_context(
        request,
        expected_mode="verify",
    )
    if early_response is not None:
        return early_response

    form = StaffSecondFactorForm(request.POST or None)
    error_message = ""

    if request.method == "POST" and form.is_valid():
        client_ip = get_verified_client_ip(request)
        try:
            res = verify_staff_second_factor(
                user=pending_user,
                raw_code=form.cleaned_data["code"],
                ip_address=client_ip,
            )
        except OTPEncryptionError:
            logger.error(
                "Staff TOTP verification failed due to encryption configuration error (user_id=%s)",
                pending_user.pk,
            )
            error_message = (
                "Two-factor encryption configuration is unavailable. "
                "Please contact your portal system administrator."
            )
        else:
            if res.verified:
                verified_user = User.objects.filter(pk=pending_user.pk).first()
                eligible_after, _, err_after = check_staff_totp_eligibility(verified_user)
                if not eligible_after:
                    _clear_pending_staff_otp_session(request)
                    messages.error(request, err_after)
                    return redirect("staff_login")
                if res.method == "recovery_code":
                    messages.warning(
                        request,
                        "You signed in using a one-time recovery code. Each recovery code works once; "
                        "contact your Super Administrator if you need to reset or replace your authenticator device.",
                    )
                return _complete_staff_login_session(
                    request,
                    verified_user,
                    next_url=pending.get("next", ""),
                    backend=pending.get("backend"),
                )

            if res.reason in ("user_missing", "invalid_role", "inactive_account", "archived_account", "device_missing"):
                _clear_pending_staff_otp_session(request)
                messages.error(request, res.message)
                return redirect("staff_login")

            error_message = res.message

    return render(
        request,
        "staff/login_verify_totp.html",
        {
            "form": form,
            "staff_role_display": pending_user.get_role_display(),
            "masked_cnic": f"*****-*******-{pending_user.cnic[-1]}" if len(pending_user.cnic) == 13 else "*************",
            "error_message": error_message,
        },
    )


@never_cache
def staff_login_totp_enroll_view(request):
    """Restricted anonymous enrollment view: renders QR code once and completes login only on TOTP confirmation."""
    pending, pending_user, early_response = _resolve_pending_staff_otp_context(
        request,
        expected_mode="enroll",
    )
    if early_response is not None:
        return early_response

    form = StaffEnrollConfirmForm(request.POST or None)
    error_message = ""
    device = EncryptedTOTPDevice.objects.filter(
        pk=pending.get("device_id"),
        user=pending_user,
        confirmed=False,
    ).first()
    if device is None:
        _clear_pending_staff_otp_session(request)
        messages.warning(request, "Your enrollment session expired or was reset. Please sign in again.")
        return redirect("staff_login")

    if request.method == "POST" and form.is_valid():
        try:
            res, recovery_codes = confirm_staff_totp_enrollment(
                user=pending_user,
                device_id=device.pk,
                raw_code=form.cleaned_data["otp_code"],
            )
        except OTPEncryptionError:
            logger.error(
                "Staff TOTP enrollment confirmation failed due to encryption config error (user_id=%s)",
                pending_user.pk,
            )
            error_message = (
                "Two-factor encryption configuration is unavailable. "
                "Please contact your portal system administrator."
            )
        else:
            if res.verified:
                verified_user = User.objects.filter(pk=pending_user.pk).first()
                eligible_after, _, err_after = check_staff_totp_eligibility(verified_user)
                if not eligible_after:
                    _clear_pending_staff_otp_session(request)
                    messages.error(request, err_after)
                    return redirect("staff_login")

                continue_url = _complete_staff_login_session(
                    request,
                    verified_user,
                    next_url=pending.get("next", ""),
                    backend=pending.get("backend"),
                    perform_redirect=False,
                )
                return render(
                    request,
                    "staff/enroll_recovery_codes.html",
                    {
                        "staff_name": verified_user.full_name,
                        "staff_role_display": verified_user.get_role_display(),
                        "recovery_codes": recovery_codes,
                        "continue_url": continue_url,
                    },
                )

            if res.reason in (
                "user_missing",
                "invalid_role",
                "inactive_account",
                "archived_account",
                "not_authorized",
                "already_enrolled",
                "device_missing",
            ):
                _clear_pending_staff_otp_session(request)
                messages.error(request, res.message)
                return redirect("staff_login")

            error_message = res.message

    try:
        otpauth_uri = device.config_url
        qr_data_uri = build_qr_data_uri(otpauth_uri)
        manual_secret = get_formatted_manual_totp_secret(device)
    except OTPEncryptionError:
        _clear_pending_staff_otp_session(request)
        messages.error(
            request,
            "Two-factor encryption configuration is unavailable. Please contact your portal system administrator.",
        )
        return redirect("staff_login")
    finally:
        otpauth_uri = ""

    return render(
        request,
        "staff/login_enroll_totp.html",
        {
            "form": form,
            "staff_name": pending_user.full_name,
            "staff_role_display": pending_user.get_role_display(),
            "qr_data_uri": qr_data_uri,
            "manual_secret": manual_secret,
            "error_message": error_message,
        },
    )


@never_cache
@require_POST
def staff_login_totp_cancel_view(request):
    """Clear anonymous pending staff 2FA state and return to /staff/login/."""
    if request.user.is_authenticated and request.user.role == User.Role.CITIZEN:
        return render_access_denied(
            request,
            "Access denied: Staff two-factor verification is restricted to official staff accounts.",
            title="Staff Portal Restricted",
        )
    _clear_pending_staff_otp_session(request)
    return redirect("staff_login")


@require_POST
def staff_logout_view(request):
    """Secure POST logout for administrative staff."""
    _clear_pending_staff_otp_session(request)
    logout(request)
    return redirect("staff_login")


@staff_required
def staff_dashboard_router(request):
    """Directs authenticated staff to their designated dashboard by database role."""
    role = request.user.role
    if role == User.Role.SUPER_ADMIN:
        return redirect("portal_admin_dashboard")
    elif role == User.Role.DC:
        return redirect("dc_dashboard")
    elif role == User.Role.AC:
        return redirect("ac_dashboard")
    elif role == User.Role.TEHSILDAR:
        return redirect("tehsildar_dashboard")
    else:
        return HttpResponseForbidden("Unassigned staff role.")


@super_admin_required
def staff_change_password_view(request):
    """Administrator-only password change endpoint for the Super Administrator."""
    form = OfficerPasswordChangeForm(request.user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        user = form.save()
        update_session_auth_hash(request, user)
        messages.success(request, "Your password has been successfully updated. Welcome!")
        return redirect("staff_dashboard")

    return render(
        request,
        "staff/change_password.html",
        {
            "form": form,
            "must_change": request.user.must_change_password,
        },
    )


# ---------------------------------------------------------------------------
# Staff Dashboards (Role-Restricted on Server)
# ---------------------------------------------------------------------------

@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
def dc_dashboard(request):
    """DC Administrator Dashboard for reviewing and routing complaints."""
    stats = get_dc_complaint_statistics()
    filters = get_dc_workflow_filters()

    stage_filter = request.GET.get("stage", "all").strip().lower()
    channel_filter = request.GET.get("channel", "all").strip().lower()
    complaints_qs = (
        Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "assigned_ac",
            "assigned_tehsildar",
            "overseas_details",
        )
        .all()
        .order_by("-created_at")
    )
    if request.user.role == User.Role.SUPER_ADMIN:
        complaints_qs = complaints_qs.filter(initial_intake_complaint_q())

    stage_titles = {
        "all": "All Complaints",
        "unassigned": "Unassigned",
        "pending_action": "Pending Action",
        "in_progress": "In Progress",
        "officially_resolved": "Officially Resolved",
        "rejected": "Rejected / Closed",
    }

    if stage_filter in filters:
        complaints_qs = complaints_qs.filter(filters[stage_filter])
        selected_stage = stage_filter
        selected_stage_title = stage_titles.get(stage_filter, stage_filter.replace("_", " ").title())
    else:
        selected_stage = "all"
        selected_stage_title = "All Complaints"

    if channel_filter == "overseas":
        complaints_qs = complaints_qs.filter(submission_channel=Complaint.SubmissionChannel.OVERSEAS)
        selected_channel = "overseas"
    elif channel_filter == "standard":
        complaints_qs = complaints_qs.filter(submission_channel=Complaint.SubmissionChannel.STANDARD)
        selected_channel = "standard"
    else:
        selected_channel = "all"

    overseas_count = Complaint.objects.filter(
        submission_channel=Complaint.SubmissionChannel.OVERSEAS
    ).count()

    # Server-side pagination (15 per page)
    paginator = Paginator(complaints_qs, 15)
    page_number = request.GET.get("page", 1)
    page_obj = paginator.get_page(page_number)

    return render(
        request,
        "dc-dashboard.html",
        {
            "officer": request.user,
            "complaints": page_obj.object_list,
            "page_obj": page_obj,
            "stats": stats,
            "selected_stage": selected_stage,
            "selected_stage_title": selected_stage_title,
            "selected_channel": selected_channel,
            "overseas_count": overseas_count,
            "active_tab": "dashboard",
        },
    )


@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
def dc_complaint_analytics(request):
    """Dedicated DC Complaint Statistics page with vertical workflow column chart."""
    stats = get_dc_complaint_statistics()
    return render(
        request,
        "dc-complaint-analytics.html",
        {
            "officer": request.user,
            "stats": stats,
            "active_tab": "analytics",
        },
    )


@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
@require_GET
def dc_complaint_statistics_api(request):
    """Authenticated district-wide complaint statistics for the DC dashboard."""
    return JsonResponse(get_dc_complaint_statistics())


@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
def dc_complaint_detail(request, complaint_id):
    """Dedicated complaint detail view for Deputy Commissioner (or Super Admin initial intake triage only)."""
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "department",
            "assigned_officer",
            "assigned_ac",
            "assigned_tehsildar",
            "current_report",
            "overseas_details",
        ),
        id=complaint_id,
    )
    is_super_admin_intake = request.user.role == User.Role.SUPER_ADMIN
    if is_super_admin_intake and not is_complaint_in_initial_intake(complaint_obj):
        raise PermissionDenied("Super Admin complaint access is restricted to unassigned initial intake cases.")

    reports = (
        complaint_obj.investigation_reports.none()
        if is_super_admin_intake
        else complaint_obj.investigation_reports.select_related(
            "submitted_by", "reviewed_by", "ac_reviewed_by", "dc_reviewed_by"
        ).order_by("-version")
    )
    progress_updates = (
        complaint_obj.progress_updates.none()
        if is_super_admin_intake
        else complaint_obj.progress_updates.select_related("author").order_by("-created_at")
    )
    raw_audit_logs = complaint_obj.audit_logs.select_related(
        "performed_by", "assigned_ac", "assigned_tehsil", "assigned_department", "assigned_officer"
    ).order_by("-timestamp")

    # Format history entries with PKT timestamps and non-redundant summaries
    audit_logs = [format_dc_audit_log(log) for log in raw_audit_logs]
    instructions_ctx = build_complaint_instructions_context(complaint_obj, viewer_role=User.Role.DC)

    # Active AC offices
    active_acs = list(AssistantCommissioner.objects.filter(is_active=True).order_by("name"))

    # Active Tehsildars for direct assignment
    tehsil_name = complaint_obj.tehsil_ref.name if complaint_obj.tehsil_ref else complaint_obj.tehsil
    active_tehsildars_qs = User.objects.filter(
        role=User.Role.TEHSILDAR, is_active=True, is_archived=False
    ).order_by("full_name")
    if tehsil_name:
        active_tehsildars = list(active_tehsildars_qs.filter(Q(tehsil=tehsil_name) | Q(tehsil="")))
        if not active_tehsildars:
            active_tehsildars = list(active_tehsildars_qs)
    else:
        active_tehsildars = list(active_tehsildars_qs)

    is_terminal = complaint_obj.is_officially_resolved or complaint_obj.status == Complaint.Status.REJECTED
    is_unassigned = complaint_obj.dc_workflow_group == "unassigned"

    can_assign = not is_terminal and is_unassigned
    can_reassign = (not is_super_admin_intake) and (not is_terminal) and (not is_unassigned)
    if is_super_admin_intake:
        can_review = False
    elif complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
        can_review = (
            not is_terminal
            and (
                complaint_obj.status == Complaint.Status.PENDING_DC_REVIEW
                or (
                    complaint_obj.current_report
                    and complaint_obj.current_report.status == InvestigationReport.Status.SUBMITTED
                    and complaint_obj.responsible_office == Complaint.ResponsibleOffice.DC
                )
                or (complaint_obj.status == Complaint.Status.RESOLVED and not complaint_obj.dc_approved)
            )
        )
    else:
        can_review = (
            not is_terminal
            and (
                complaint_obj.status in (Complaint.Status.PENDING_DC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW)
                or (
                    complaint_obj.current_report
                    and complaint_obj.current_report.status == InvestigationReport.Status.ACCEPTED
                )
                or (complaint_obj.status == Complaint.Status.RESOLVED and not complaint_obj.dc_approved)
            )
        )
    can_reject = (not is_super_admin_intake) and (not is_terminal)

    initial_ac = complaint_obj.ac.name if complaint_obj.ac else ""
    initial_tehsildar = complaint_obj.assigned_tehsildar_id or ""
    dc_assign_form = DCAssignACForm(
        initial={
            "route": complaint_obj.assignment_route or Complaint.AssignmentRoute.AC,
            "ac": initial_ac,
            "tehsildar": initial_tehsildar,
        },
        complaint=complaint_obj,
    )
    dc_review_form = DCReviewReportForm()
    dc_reject_form = DCRejectComplaintForm()

    return render(
        request,
        "dc-complaint-detail.html",
        {
            "officer": request.user,
            "complaint": complaint_obj,
            "reports": reports,
            "progress_updates": progress_updates,
            "audit_logs": audit_logs,
            "active_acs": active_acs,
            "active_tehsildars": active_tehsildars,
            "dc_assign_form": dc_assign_form,
            "dc_review_form": dc_review_form,
            "dc_reject_form": dc_reject_form,
            "can_assign": can_assign,
            "can_reassign": can_reassign,
            "can_review": can_review,
            "can_reject": can_reject,
            "is_terminal": is_terminal,
            "submission_pkt": format_pkt_datetime(complaint_obj.created_at),
            "approved_pkt": format_pkt_datetime(complaint_obj.dc_approved_at) if complaint_obj.dc_approved_at else "",
            "active_tab": "dashboard",
            **instructions_ctx,
        },
    )


@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
@require_POST
def dc_assign_ac(request, complaint_id):
    """Assign or reassign complaint via AC office or directly to Tehsildar with validation and audit trail."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    is_super_admin_intake = request.user.role == User.Role.SUPER_ADMIN
    if is_super_admin_intake and not is_complaint_in_initial_intake(complaint_obj):
        raise PermissionDenied("Super Admin complaint routing is restricted strictly to unassigned initial intake cases.")
    if complaint_obj.is_officially_resolved or complaint_obj.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
        messages.error(request, "Cannot assign: this complaint has already reached a terminal outcome.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    form = DCAssignACForm(request.POST, complaint=complaint_obj)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Assignment submission failed: {err_msg}")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    route = form.cleaned_data.get("route") or Complaint.AssignmentRoute.AC
    ac_name = form.cleaned_data.get("ac", "")
    tehsildar = form.cleaned_data.get("tehsildar")
    instructions = (form.cleaned_data.get("assignment_instructions") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    reassignment_reason = (form.cleaned_data.get("reassignment_reason") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    confirm_reassignment = form.cleaned_data.get("confirm_reassignment")

    VALID_AC_TEHSILS = {
        "Mirpur": ["Mirpur", "Khari"],
        "Dadyal": ["Dadyal"],
        "Islamgarh": ["Islamgarh", "Chakswari"],
    }
    tehsil_name = complaint_obj.tehsil_ref.name if complaint_obj.tehsil_ref else complaint_obj.tehsil

    if route == Complaint.AssignmentRoute.DIRECT:
        if not tehsildar:
            messages.error(request, "Direct assignment failed: Please select an active Tehsildar.")
            return redirect("dc_complaint_detail", complaint_id=complaint_id)

        if not tehsildar.is_active or tehsildar.is_archived or tehsildar.role != User.Role.TEHSILDAR:
            messages.error(request, "The selected Tehsildar is inactive or ineligible.")
            return redirect("dc_complaint_detail", complaint_id=complaint_id)

        if tehsil_name and tehsildar.tehsil and tehsildar.tehsil != tehsil_name:
            messages.error(
                request,
                f"Invalid assignment: Tehsildar '{tehsildar.full_name}' belongs to Tehsil '{tehsildar.tehsil}', but this complaint is for Tehsil '{tehsil_name}'. Direct assignments must strictly adhere to administrative boundaries."
            )
            return redirect("dc_complaint_detail", complaint_id=complaint_id)

        # Retain geographical AC office without creating an AC review requirement
        geo_ac = None
        if complaint_obj.tehsil_ref and complaint_obj.tehsil_ref.ac:
            geo_ac = complaint_obj.tehsil_ref.ac
        elif tehsil_name:
            for ac_k, t_list in VALID_AC_TEHSILS.items():
                if tehsil_name in t_list:
                    geo_ac = AssistantCommissioner.objects.filter(name=ac_k, is_active=True).first()
                    break
        if not geo_ac:
            geo_ac = complaint_obj.ac

        # Unchanged check
        if (
            complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT
            and complaint_obj.assigned_tehsildar_id == tehsildar.id
            and complaint_obj.status != Complaint.Status.PENDING
        ):
            if instructions:
                with transaction.atomic():
                    locked = Complaint.objects.select_for_update().get(id=complaint_id)
                    locked.internal_notes = (
                        f"DC Directive ({format_pkt_date(timezone.now())}): {instructions}\n" + (locked.internal_notes or "")
                    ).strip()
                    locked.save()
                    ComplaintAuditLog.objects.create(
                        complaint=locked,
                        action=ComplaintAuditLog.Action.NOTE_ADDED,
                        performed_by=request.user,
                        responsible_office="TEHSILDAR",
                        assignment_route="DIRECT",
                        assigned_officer=tehsildar,
                        internal_note=f"Directive added for Tehsildar {tehsildar.full_name}: {instructions}",
                        public_note="",
                    )
                    PortalNotification.objects.create(
                        recipient=tehsildar,
                        complaint=locked,
                        title=f"Updated Instructions from DC: {locked.reference_no}",
                        message=f"DC has added instructions for complaint {locked.reference_no} ('{locked.subject}'): {instructions}",
                    )
                messages.success(request, f"Directive added for Tehsildar {tehsildar.full_name}. Assignment remains unchanged.")
            else:
                messages.info(request, f"Complaint is already directly assigned to Tehsildar {tehsildar.full_name}. No changes were made.")
            return redirect("dc_complaint_detail", complaint_id=complaint_id)

        is_reassignment = bool(
            complaint_obj.has_dc_assignment
            and (
                complaint_obj.assignment_route != Complaint.AssignmentRoute.DIRECT
                or complaint_obj.assigned_tehsildar_id != tehsildar.id
            )
        )
        if is_reassignment:
            if not reassignment_reason:
                messages.error(request, "Reassignment failed: A mandatory reason explaining why this complaint is being reassigned is required.")
                return redirect("dc_complaint_detail", complaint_id=complaint_id)
            if not confirm_reassignment:
                messages.error(request, "Reassignment failed: Please check the confirmation checkbox to confirm reassignment.")
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

        with transaction.atomic():
            locked = Complaint.objects.select_for_update().get(id=complaint_id)
            if is_super_admin_intake and not is_complaint_in_initial_intake(locked):
                raise PermissionDenied("Super Admin complaint routing is restricted strictly to unassigned initial intake cases.")
            prev_status = locked.status
            prev_tehsildar = locked.assigned_tehsildar
            prev_ac = locked.assigned_ac

            locked.assignment_route = Complaint.AssignmentRoute.DIRECT
            locked.ac = geo_ac
            locked.assigned_ac = None
            locked.assigned_tehsildar = tehsildar
            locked.status = Complaint.Status.ASSIGNED_TO_TEHSILDAR
            locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR

            if is_reassignment:
                locked.current_report = None
                note_content = f"DC Reassignment Directive ({format_pkt_date(timezone.now())}): Direct assignment to Tehsildar {tehsildar.full_name} ({tehsildar.tehsil or 'Tehsildar'}). Reason: {reassignment_reason}"
                if instructions:
                    note_content += f" | Instructions: {instructions}"
                locked.internal_notes = (note_content + "\n" + (locked.internal_notes or "")).strip()
                locked.save()

                ComplaintAuditLog.objects.create(
                    complaint=locked,
                    action=ComplaintAuditLog.Action.REASSIGNED,
                    performed_by=request.user,
                    from_status=prev_status,
                    to_status=locked.status,
                    responsible_office="TEHSILDAR",
                    assignment_route="DIRECT",
                    assigned_officer=tehsildar,
                    internal_note=f"Reassigned directly to Tehsildar {tehsildar.full_name}. Reason: {reassignment_reason}" + (f" | Directive: {instructions}" if instructions else ""),
                    public_note=f"Case reassigned directly by Deputy Commissioner to Tehsildar {tehsildar.full_name} for inquiry.",
                )

                PortalNotification.objects.create(
                    recipient=tehsildar,
                    complaint=locked,
                    title=f"Direct Assignment from DC: {locked.reference_no}",
                    message=f"DC has directly reassigned complaint {locked.reference_no} ('{locked.subject}') to you. Reason: {reassignment_reason}",
                )
                if prev_tehsildar and prev_tehsildar.id != tehsildar.id and prev_tehsildar.is_active and not prev_tehsildar.is_archived:
                    PortalNotification.objects.create(
                        recipient=prev_tehsildar,
                        complaint=locked,
                        title=f"Case Reassigned: {locked.reference_no}",
                        message=f"Complaint {locked.reference_no} has been reassigned directly to Tehsildar {tehsildar.full_name}.",
                    )
                if prev_ac and prev_ac.is_active and not prev_ac.is_archived:
                    PortalNotification.objects.create(
                        recipient=prev_ac,
                        complaint=locked,
                        title=f"Case Transferred to Direct DC Route: {locked.reference_no}",
                        message=f"Complaint {locked.reference_no} has been transferred from AC supervision to direct DC assignment with Tehsildar {tehsildar.full_name}.",
                    )

                messages.success(request, f"Complaint {locked.reference_no} successfully reassigned directly to Tehsildar {tehsildar.full_name}.")
            else:
                if instructions:
                    locked.internal_notes = (
                        f"DC Directive ({format_pkt_date(timezone.now())}): {instructions}\n" + (locked.internal_notes or "")
                    ).strip()
                locked.save()

                ComplaintAuditLog.objects.create(
                    complaint=locked,
                    action=ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR,
                    performed_by=request.user,
                    from_status=prev_status,
                    to_status=locked.status,
                    responsible_office="TEHSILDAR",
                    assignment_route="DIRECT",
                    assigned_officer=tehsildar,
                    internal_note=instructions or f"Assigned directly to Tehsildar {tehsildar.full_name} by DC {request.user.full_name}.",
                    public_note=f"Assigned directly by Deputy Commissioner to Tehsildar {tehsildar.full_name} for inquiry.",
                )

                PortalNotification.objects.create(
                    recipient=tehsildar,
                    complaint=locked,
                    title=f"New Direct Assignment from DC: {locked.reference_no}",
                    message=f"DC has assigned complaint {locked.reference_no} ('{locked.subject}') directly to you for field investigation. Instructions: {instructions or 'Please conduct inquiry and submit report directly to DC.'}",
                )

                messages.success(request, f"Complaint {locked.reference_no} successfully assigned directly to Tehsildar {tehsildar.full_name}.")
        if is_super_admin_intake:
            return redirect("dc_dashboard")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    # Route: AC
    try:
        ac_office = AssistantCommissioner.objects.get(name=ac_name, is_active=True)
    except AssistantCommissioner.DoesNotExist:
        messages.error(request, f"Assistant Commissioner office '{ac_name}' is not found or is currently inactive.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    if tehsil_name and tehsil_name not in VALID_AC_TEHSILS.get(ac_name, []):
        proper_ac = None
        for ac_k, t_list in VALID_AC_TEHSILS.items():
            if tehsil_name in t_list:
                proper_ac = f"AC {ac_k}"
                break
        messages.error(
            request,
            f"Invalid assignment: Tehsil '{tehsil_name}' falls under the jurisdiction of {proper_ac or 'another AC office'}, not AC {ac_name}. Assignments must strictly adhere to administrative boundaries."
        )
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    clean_ac_name = ac_name.replace("AC ", "").strip()
    ac_officer_q = Q(tehsil=ac_name) | Q(tehsil=clean_ac_name) | Q(tehsil=f"AC {clean_ac_name}")

    # Check for unchanged assignment
    if (
        complaint_obj.assignment_route == Complaint.AssignmentRoute.AC
        and complaint_obj.ac_id == ac_office.id
        and complaint_obj.status != Complaint.Status.PENDING
    ):
        if instructions:
            with transaction.atomic():
                locked = Complaint.objects.select_for_update().get(id=complaint_id)
                locked.internal_notes = (
                    f"DC Directive ({format_pkt_date(timezone.now())}): {instructions}\n" + (locked.internal_notes or "")
                ).strip()
                locked.save()
                ComplaintAuditLog.objects.create(
                    complaint=locked,
                    action=ComplaintAuditLog.Action.NOTE_ADDED,
                    performed_by=request.user,
                    responsible_office="AC",
                    assignment_route="AC",
                    assigned_ac=ac_office,
                    internal_note=f"Directive added for AC {ac_name}: {instructions}",
                    public_note="",
                )
                for ac_user in User.objects.filter(role=User.Role.AC, is_active=True, is_archived=False).filter(ac_officer_q):
                    PortalNotification.objects.create(
                        recipient=ac_user,
                        complaint=locked,
                        title=f"Updated Instructions from DC: {locked.reference_no}",
                        message=f"DC has added instructions for complaint {locked.reference_no} ('{locked.subject}'): {instructions}",
                    )
                if (
                    locked.assigned_tehsildar
                    and locked.assigned_tehsildar.is_active
                    and not locked.assigned_tehsildar.is_archived
                ):
                    PortalNotification.objects.create(
                        recipient=locked.assigned_tehsildar,
                        complaint=locked,
                        title=f"Updated DC Instructions: {locked.reference_no}",
                        message=f"DC has added supervisory instructions for complaint {locked.reference_no} ('{locked.subject}'): {instructions}",
                    )
            messages.success(request, f"Directive added for AC {ac_name}. Assignment remains unchanged.")
        else:
            messages.info(request, f"Complaint is already assigned to AC {ac_name}. No changes were made.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    # Reassignment check
    is_reassignment = bool(
        complaint_obj.has_dc_assignment
        and (
            complaint_obj.assignment_route != Complaint.AssignmentRoute.AC
            or (complaint_obj.ac_id and complaint_obj.ac_id != ac_office.id)
        )
    )
    if is_reassignment:
        if not reassignment_reason:
            messages.error(request, "Reassignment failed: A mandatory reason explaining why this complaint is being transferred to a different AC office is required.")
            return redirect("dc_complaint_detail", complaint_id=complaint_id)
        if not confirm_reassignment:
            messages.error(request, "Reassignment failed: Please check the confirmation checkbox to confirm transfer to a different AC office.")
            return redirect("dc_complaint_detail", complaint_id=complaint_id)

    with transaction.atomic():
        ac_officer = (
            User.objects.select_for_update()
            .filter(role=User.Role.AC, is_active=True, is_archived=False)
            .filter(ac_officer_q)
            .first()
        )
        locked = Complaint.objects.select_for_update().get(id=complaint_id)
        if is_super_admin_intake and not is_complaint_in_initial_intake(locked):
            raise PermissionDenied("Super Admin complaint routing is restricted strictly to unassigned initial intake cases.")
        prev_status = locked.status
        old_ac_name = locked.ac.name if locked.ac else "Unassigned"
        prev_tehsildar = locked.assigned_tehsildar

        locked.assignment_route = Complaint.AssignmentRoute.AC
        locked.ac = ac_office
        locked.assigned_ac = ac_officer
        locked.status = Complaint.Status.ASSIGNED_TO_AC
        locked.responsible_office = Complaint.ResponsibleOffice.AC

        if is_reassignment:
            locked.assigned_tehsildar = None
            locked.current_report = None
            note_content = f"DC Reassignment Directive ({format_pkt_date(timezone.now())}): Transfer to AC {ac_name}. Reason: {reassignment_reason}"
            if instructions:
                note_content += f" | Instructions: {instructions}"
            locked.internal_notes = (note_content + "\n" + (locked.internal_notes or "")).strip()
            locked.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.REASSIGNED,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="AC",
                assignment_route="AC",
                assigned_ac=locked.ac,
                internal_note=f"Reassigned to AC {ac_name}. Reason: {reassignment_reason}" + (f" | Directive: {instructions}" if instructions else ""),
                public_note=f"Case transferred to Office of the Assistant Commissioner {ac_name} for executive inquiry.",
            )

            for ac_user in User.objects.filter(role=User.Role.AC, is_active=True, is_archived=False).filter(ac_officer_q):
                PortalNotification.objects.create(
                    recipient=ac_user,
                    complaint=locked,
                    title=f"Complaint Reassigned to Your Office: {locked.reference_no}",
                    message=f"DC has reassigned complaint {locked.reference_no} ('{locked.subject}') to AC {ac_name}. Reason: {reassignment_reason}",
                )
            if prev_tehsildar and prev_tehsildar.is_active and not prev_tehsildar.is_archived:
                PortalNotification.objects.create(
                    recipient=prev_tehsildar,
                    complaint=locked,
                    title=f"Case Transferred to Another Office: {locked.reference_no}",
                    message=f"Complaint {locked.reference_no} has been transferred to AC {ac_name}. It is no longer assigned to your tehsil.",
                )

            messages.success(request, f"Complaint {locked.reference_no} successfully reassigned from AC {old_ac_name} to AC {ac_name}.")
        else:
            if instructions:
                locked.internal_notes = (
                    f"DC Directive ({format_pkt_date(timezone.now())}): {instructions}\n" + (locked.internal_notes or "")
                ).strip()
            locked.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.ASSIGNED_TO_AC,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="AC",
                assignment_route="AC",
                assigned_ac=locked.ac,
                internal_note=instructions or f"Assigned to AC {ac_name} by DC {request.user.full_name}.",
                public_note=f"Assigned to Office of the Assistant Commissioner {ac_name} for executive action.",
            )

            for ac_user in User.objects.filter(role=User.Role.AC, is_active=True, is_archived=False).filter(ac_officer_q):
                PortalNotification.objects.create(
                    recipient=ac_user,
                    complaint=locked,
                    title=f"New Complaint Assigned: {locked.reference_no}",
                    message=f"DC has assigned complaint {locked.reference_no} ('{locked.subject}') to your office. Instructions: {instructions or 'Please review and assign to concerned Tehsildar.'}",
                )

            messages.success(request, f"Complaint {locked.reference_no} successfully assigned to AC {ac_name}.")

    if is_super_admin_intake:
        return redirect("dc_dashboard")
    return redirect("dc_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.DC)
@require_POST
def dc_review_report(request, complaint_id):
    """DC reviews the Tehsildar's report together with AC remarks:
    - Mark as Officially Resolved
    - Return to AC for Further Action (with mandatory remarks)
    """
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    if complaint_obj.is_officially_resolved or complaint_obj.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
        messages.error(request, "Cannot review: this complaint has already reached a terminal outcome.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    form = DCReviewReportForm(request.POST)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Review submission failed: {err_msg}")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    action = form.cleaned_data["action"]
    remarks = (form.cleaned_data.get("remarks") or "").replace("\r\n", "\n").replace("\r", "\n").strip()

    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)
        current_rep = locked.current_report
        prev_status = locked.status

        if action == "resolve":
            if locked.assignment_route == Complaint.AssignmentRoute.DIRECT:
                if not current_rep or current_rep.status not in (InvestigationReport.Status.SUBMITTED, InvestigationReport.Status.ACCEPTED):
                    messages.error(
                        request,
                        "Cannot resolve: Final resolution requires a valid investigation report submitted by the assigned Tehsildar.",
                    )
                    return redirect("dc_complaint_detail", complaint_id=complaint_id)
            else:
                if not current_rep or current_rep.status != InvestigationReport.Status.ACCEPTED:
                    messages.error(
                        request,
                        "Cannot resolve: Final resolution requires a valid investigation report accepted and forwarded by the Assistant Commissioner.",
                    )
                    return redirect("dc_complaint_detail", complaint_id=complaint_id)

            if locked.status not in (Complaint.Status.PENDING_DC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.RESOLVED):
                messages.error(request, "Cannot resolve: The complaint is not in a stage awaiting DC review.")
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

            locked.status = Complaint.Status.RESOLVED
            locked.dc_approved = True
            locked.dc_approved_at = timezone.now()
            locked.dc_notes = remarks
            locked.responsible_office = Complaint.ResponsibleOffice.NONE
            locked.save()

            if current_rep:
                current_rep.status = InvestigationReport.Status.ACCEPTED
                current_rep.dc_remarks = remarks
                current_rep.dc_reviewed_by = request.user
                current_rep.dc_reviewed_at = timezone.now()
                current_rep.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.RESOLVED,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="NONE",
                assignment_route=locked.assignment_route,
                internal_note=remarks or "Approved and closed by Deputy Commissioner.",
                public_note="Complaint officially approved and resolved by Deputy Commissioner Mirpur.",
            )

            # In-app notifications
            if locked.assigned_ac and locked.assigned_ac.is_active and not locked.assigned_ac.is_archived:
                PortalNotification.objects.create(
                    recipient=locked.assigned_ac,
                    complaint=locked,
                    title=f"Complaint Resolved: {locked.reference_no}",
                    message=f"DC Mirpur has approved resolution for complaint {locked.reference_no} ('{locked.subject}').",
                )
            if locked.assigned_tehsildar and locked.assigned_tehsildar.is_active and not locked.assigned_tehsildar.is_archived:
                PortalNotification.objects.create(
                    recipient=locked.assigned_tehsildar,
                    complaint=locked,
                    title=f"Case Closed: {locked.reference_no}",
                    message=f"DC Mirpur has officially approved and closed complaint {locked.reference_no}.",
                )
            PortalNotification.objects.create(
                recipient=locked.citizen,
                complaint=locked,
                title=f"Complaint Resolved: {locked.reference_no}",
                message=f"Your complaint {locked.reference_no} has been officially approved and resolved by the Deputy Commissioner.",
            )

            messages.success(
                request,
                f"Complaint {locked.reference_no} has been officially approved and resolved.",
            )

        elif action == "return_tehsildar":
            if locked.assignment_route != Complaint.AssignmentRoute.DIRECT:
                messages.error(
                    request,
                    "Cannot return to Tehsildar: This complaint is routed through the Assistant Commissioner.",
                )
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

            if not remarks:
                messages.error(
                    request,
                    "Returning a complaint to the Tehsildar requires mandatory correction reasons/directives explaining what revisions are needed.",
                )
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

            locked.status = Complaint.Status.RETURNED_FOR_ACTION
            locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
            locked.save()

            if current_rep:
                current_rep.status = InvestigationReport.Status.RETURNED
                current_rep.return_reason = remarks
                current_rep.dc_remarks = remarks
                current_rep.dc_reviewed_by = request.user
                current_rep.dc_reviewed_at = timezone.now()
                current_rep.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="TEHSILDAR",
                assignment_route="DIRECT",
                assigned_officer=locked.assigned_tehsildar,
                internal_note=f"Returned directly to Tehsildar by DC: {remarks}",
                public_note="Complaint review returned by DC to Tehsildar for further investigation/corrections.",
            )

            if locked.assigned_tehsildar and locked.assigned_tehsildar.is_active and not locked.assigned_tehsildar.is_archived:
                PortalNotification.objects.create(
                    recipient=locked.assigned_tehsildar,
                    complaint=locked,
                    title=f"Report Returned by DC: {locked.reference_no}",
                    message=f"DC has returned complaint {locked.reference_no} for corrections with directives: {remarks}",
                )

            messages.warning(
                request,
                f"Complaint {locked.reference_no} returned to Tehsildar for further action.",
            )

        elif action == "return_ac":
            if locked.assignment_route == Complaint.AssignmentRoute.DIRECT:
                messages.error(
                    request,
                    "Cannot return to Assistant Commissioner: This complaint is assigned directly to the Tehsildar.",
                )
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

            if not remarks:
                messages.error(request, "Returning a complaint to the Assistant Commissioner requires mandatory directives/remarks explaining what further inquiry or action is needed.")
                return redirect("dc_complaint_detail", complaint_id=complaint_id)

            locked.status = Complaint.Status.RETURNED_FOR_ACTION
            locked.responsible_office = Complaint.ResponsibleOffice.AC
            locked.save()

            if current_rep:
                current_rep.status = InvestigationReport.Status.RETURNED
                current_rep.return_reason = remarks
                current_rep.dc_remarks = remarks
                current_rep.dc_reviewed_by = request.user
                current_rep.dc_reviewed_at = timezone.now()
                current_rep.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.RETURNED_TO_AC,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="AC",
                assignment_route=locked.assignment_route or Complaint.AssignmentRoute.AC,
                assigned_ac=locked.ac,
                internal_note=f"Returned to AC by DC: {remarks}",
                public_note="Complaint review returned by DC to Assistant Commissioner for further action.",
            )

            recipients = []
            if locked.assigned_ac and locked.assigned_ac.is_active and not locked.assigned_ac.is_archived:
                recipients.append(locked.assigned_ac)
            elif locked.ac:
                clean_ac = locked.ac.name.replace("AC ", "").strip()
                recipients.extend(
                    User.objects.filter(role=User.Role.AC, is_active=True, is_archived=False).filter(
                        Q(tehsil=locked.ac.name) | Q(tehsil=clean_ac) | Q(tehsil=f"AC {clean_ac}")
                    )
                )

            for ac_officer in set(recipients):
                PortalNotification.objects.create(
                    recipient=ac_officer,
                    complaint=locked,
                    title=f"Complaint Returned by DC: {locked.reference_no}",
                    message=f"DC has returned complaint {locked.reference_no} for further action with remarks: {remarks}",
                )

            messages.warning(
                request,
                f"Complaint {locked.reference_no} returned to Assistant Commissioner for further action.",
            )

    return redirect("dc_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.DC)
@require_POST
def dc_reject_complaint(request, complaint_id):
    """DC-only closure/rejection of an active complaint with mandatory citizen explanation and confirmation."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    if complaint_obj.is_officially_resolved or complaint_obj.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
        messages.error(request, "Cannot reject: this complaint has already reached a terminal outcome.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    citizen_reason = request.POST.get("citizen_reason", "").strip()
    internal_notes = request.POST.get("internal_notes", "").strip()
    confirm_rejection = request.POST.get("confirm_rejection")

    if not citizen_reason:
        messages.error(request, "Rejection failed: You must provide a mandatory explanation for the citizen explaining why the complaint is being closed.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    if not confirm_rejection:
        messages.error(request, "Rejection failed: Please confirm that you want to reject/close this complaint.")
        return redirect("dc_complaint_detail", complaint_id=complaint_id)

    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)
        prev_status = locked.status
        locked.status = Complaint.Status.REJECTED
        locked.responsible_office = Complaint.ResponsibleOffice.NONE
        locked.public_status_note = citizen_reason
        if internal_notes:
            locked.internal_notes = (f"DC Rejection Directive ({format_pkt_date(timezone.now())}): {internal_notes}\n" + (locked.internal_notes or "")).strip()
        locked.save()

        # Update report status if one was in review
        if locked.current_report:
            rep = locked.current_report
            rep.status = InvestigationReport.Status.REJECTED
            rep.dc_remarks = internal_notes or citizen_reason
            rep.dc_reviewed_by = request.user
            rep.dc_reviewed_at = timezone.now()
            rep.save()

        ComplaintAuditLog.objects.create(
            complaint=locked,
            action=ComplaintAuditLog.Action.REJECTED,
            performed_by=request.user,
            from_status=prev_status,
            to_status=locked.status,
            responsible_office="NONE",
            internal_note=internal_notes or f"Complaint rejected by DC {request.user.full_name}. Citizen reason: {citizen_reason}",
            public_note=citizen_reason,
        )

        # Notify citizen
        PortalNotification.objects.create(
            recipient=locked.citizen,
            complaint=locked,
            title=f"Complaint Closed: {locked.reference_no}",
            message=f"Your complaint {locked.reference_no} ('{locked.subject}') has been closed by the DC Office. Decision explanation: {citizen_reason}",
        )

        # Notify assigned officers if any
        if locked.assigned_ac and locked.assigned_ac.is_active and not locked.assigned_ac.is_archived:
            PortalNotification.objects.create(
                recipient=locked.assigned_ac,
                complaint=locked,
                title=f"Complaint Closed by DC: {locked.reference_no}",
                message=f"DC has closed complaint {locked.reference_no}. Explanation: {citizen_reason}",
            )
        if locked.assigned_tehsildar and locked.assigned_tehsildar.is_active and not locked.assigned_tehsildar.is_archived:
            PortalNotification.objects.create(
                recipient=locked.assigned_tehsildar,
                complaint=locked,
                title=f"Complaint Closed by DC: {locked.reference_no}",
                message=f"DC has closed complaint {locked.reference_no}. Explanation: {citizen_reason}",
            )

    messages.warning(request, f"Complaint {complaint_obj.reference_no} has been closed/rejected.")
    return redirect("dc_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.DC)
@require_POST
def dc_route_complaint(request, complaint_id):
    """Assign or reassign complaint routing, department, and status."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    if complaint_obj.is_officially_resolved or complaint_obj.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
        messages.error(request, "Cannot assign: this complaint has already reached a terminal outcome.")
        return redirect("dc_dashboard")

    prev_status = complaint_obj.status
    prev_ac_id = complaint_obj.ac_id
    prev_tehsildar = complaint_obj.assigned_tehsildar
    prev_route = complaint_obj.assignment_route

    form = ComplaintRoutingForm(request.POST, instance=complaint_obj)
    if form.is_valid():
        is_reassignment = bool(form.cleaned_data.get("is_reassignment"))
        reassignment_reason = form.cleaned_data.get("reassignment_reason", "")
        confirm_reassignment = bool(form.cleaned_data.get("confirm_reassignment"))
        if is_reassignment:
            if not reassignment_reason:
                messages.error(request, "Reassignment failed: A mandatory reason explaining why this complaint is being reassigned is required.")
                return redirect("dc_dashboard")
            if not confirm_reassignment:
                messages.error(request, "Reassignment failed: Please check the confirmation checkbox to confirm reassignment.")
                return redirect("dc_dashboard")

        with transaction.atomic():
            selected_officer = form.cleaned_data.get("assigned_officer")
            if selected_officer is not None:
                locked_officer = User.objects.select_for_update().filter(pk=selected_officer.pk).first()
                if locked_officer is None or locked_officer.is_archived:
                    messages.error(
                        request,
                        "Routing update failed: The selected officer account is archived and cannot receive new assignments.",
                    )
                    return redirect("dc_dashboard")
                if not locked_officer.is_active:
                    messages.error(
                        request,
                        "Routing update failed: The selected officer account is inactive and cannot receive new assignments.",
                    )
                    return redirect("dc_dashboard")

            locked_complaint = Complaint.objects.select_for_update().get(id=complaint_id)
            if locked_complaint.is_officially_resolved or locked_complaint.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
                messages.error(request, "Cannot assign: this complaint has already reached a terminal outcome.")
                return redirect("dc_dashboard")

            updated = form.save(commit=False)

            # --- Workflow guard: resolution requires prior valid investigation report ---
            wants_resolve = (
                form.cleaned_data.get("dc_approved")
                or updated.status == Complaint.Status.RESOLVED
            )
            current_rep = getattr(locked_complaint, "current_report", None)
            if locked_complaint.assignment_route == Complaint.AssignmentRoute.DIRECT:
                has_valid_report = current_rep and current_rep.status in (
                    InvestigationReport.Status.SUBMITTED,
                    InvestigationReport.Status.ACCEPTED,
                )
            else:
                has_valid_report = current_rep and current_rep.status == InvestigationReport.Status.ACCEPTED
            if wants_resolve and not has_valid_report:
                messages.error(
                    request,
                    "Cannot approve resolution: requires a valid investigation report accepted by the Assistant Commissioner "
                    "and authorized by the Deputy Commissioner. Final closure remains unavailable until the AC review stage is implemented.",
                )
                return redirect("dc_dashboard")
            # --- End guard ---

            # Handle DC approval
            if form.cleaned_data.get("dc_approved"):
                updated.dc_approved = True
                updated.dc_approved_at = timezone.now()
                updated.status = Complaint.Status.RESOLVED
                updated.responsible_office = Complaint.ResponsibleOffice.NONE
            elif updated.status == Complaint.Status.RESOLVED and not updated.dc_approved:
                updated.dc_approved = True
                updated.dc_approved_at = timezone.now()
                updated.responsible_office = Complaint.ResponsibleOffice.NONE

            if is_reassignment and not wants_resolve:
                if selected_officer and selected_officer.role == User.Role.TEHSILDAR:
                    updated.assignment_route = Complaint.AssignmentRoute.DIRECT
                    updated.assigned_ac = None
                    updated.assigned_tehsildar = selected_officer
                    updated.current_report = None
                    updated.status = Complaint.Status.ASSIGNED_TO_TEHSILDAR
                    updated.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
                elif updated.ac_id and (updated.ac_id != prev_ac_id or prev_route == Complaint.AssignmentRoute.DIRECT):
                    clean_ac_name = updated.ac.name.replace("AC ", "").strip()
                    ac_officer_q = Q(tehsil=updated.ac.name) | Q(tehsil=clean_ac_name) | Q(tehsil=f"AC {clean_ac_name}")
                    ac_officer = (
                        User.objects.select_for_update()
                        .filter(role=User.Role.AC, is_active=True, is_archived=False)
                        .filter(ac_officer_q)
                        .first()
                    )
                    updated.assignment_route = Complaint.AssignmentRoute.AC
                    updated.assigned_ac = ac_officer
                    updated.assigned_tehsildar = None
                    updated.current_report = None
                    updated.status = Complaint.Status.ASSIGNED_TO_AC
                    updated.responsible_office = Complaint.ResponsibleOffice.AC
                    if prev_tehsildar and prev_tehsildar.is_active and not prev_tehsildar.is_archived:
                        PortalNotification.objects.create(
                            recipient=prev_tehsildar,
                            complaint=updated,
                            title=f"Case Transferred to Another Office: {updated.reference_no}",
                            message=f"Complaint {updated.reference_no} has been transferred to AC {updated.ac.name}. It is no longer assigned to your tehsil.",
                        )
                directive_line = f"DC Reassignment Directive ({format_pkt_date(timezone.now())}): Reason: {reassignment_reason}"
                updated.internal_notes = (directive_line + "\n" + (updated.internal_notes or "")).strip()
            elif updated.status != Complaint.Status.PENDING and not updated.assignment_route and updated.ac_id:
                updated.assignment_route = Complaint.AssignmentRoute.AC

            updated.save()

            # Action type
            action_type = (
                ComplaintAuditLog.Action.REASSIGNED
                if (is_reassignment or prev_status != Complaint.Status.PENDING)
                else ComplaintAuditLog.Action.ASSIGNED
            )
            if updated.is_officially_resolved:
                action_type = ComplaintAuditLog.Action.RESOLVED

            internal_note = form.cleaned_data.get("internal_notes", "")
            if is_reassignment and reassignment_reason and reassignment_reason not in internal_note:
                internal_note = f"Reassigned. Reason: {reassignment_reason}" + (f" | Directive: {internal_note}" if internal_note else "")
            public_note = form.cleaned_data.get("public_status_note", "")
            if not public_note:
                if updated.is_officially_resolved:
                    public_note = "Complaint officially approved and closed by Deputy Commissioner Mirpur."
                elif updated.department:
                    public_note = f"Forwarded to {updated.department.name} for official action."
                elif updated.ac:
                    public_note = f"Assigned to Assistant Commissioner {updated.ac.name} jurisdiction."
                else:
                    public_note = f"Complaint status updated to {updated.get_status_display()}."

            ComplaintAuditLog.objects.create(
                complaint=updated,
                action=action_type,
                performed_by=request.user,
                from_status=prev_status,
                to_status=updated.status,
                assigned_ac=updated.ac,
                assigned_tehsil=updated.tehsil_ref,
                assigned_department=updated.department,
                assigned_officer=updated.assigned_officer,
                internal_note=internal_note,
                public_note=public_note,
            )

        messages.success(
            request,
            f"Complaint {updated.reference_no} updated and routed successfully.",
        )
    else:
        err_msg = "; ".join([f"{f}: {e[0]}" for f, e in form.errors.items()])
        messages.error(request, f"Routing update failed: {err_msg}")

    return redirect("dc_dashboard")



@role_required(User.Role.SUPER_ADMIN)
def dc_settings(request):
    """Super Admin Portal Setup page for AC Offices, Tehsils, and Complaint Categories."""
    # Active tab parameter
    active_tab = request.GET.get("tab", "ac").strip().lower()
    if active_tab not in {"ac", "tehsil", "categories"}:
        active_tab = "ac"

    # 1. AC Offices query and ordering: Mirpur, Dadyal, Islamgarh
    acs_qs = (
        AssistantCommissioner.objects.prefetch_related("tehsils")
        .annotate(
            num_complaints=Count("complaints", distinct=True),
            num_tehsils=Count("tehsils", distinct=True),
        )
    )
    ac_order = {"Mirpur": 1, "Dadyal": 2, "Islamgarh": 3}
    acs = sorted(list(acs_qs), key=lambda a: ac_order.get(a.name, 99))
    tehsil_order = {
        ("Mirpur", "Mirpur"): 1,
        ("Mirpur", "Khari"): 2,
        ("Dadyal", "Dadyal"): 3,
        ("Islamgarh", "Islamgarh"): 4,
        ("Islamgarh", "Chakswari"): 5,
    }
    for ac_item in acs:
        ordered_tehsils = sorted(
            list(ac_item.tehsils.all()),
            key=lambda t: tehsil_order.get((ac_item.name, t.name), 99),
        )
        tehsil_names = [t.name for t in ordered_tehsils]
        ac_item.tehsils_display = ", ".join(tehsil_names) if tehsil_names else "None configured"

    # Agreed structure comparison and discrepancy detection
    agreed_structure = {
        "Mirpur": ["Mirpur", "Khari"],
        "Dadyal": ["Dadyal"],
        "Islamgarh": ["Islamgarh", "Chakswari"],
    }
    discrepancies = []
    configured_ac_map = {ac.name: [t.name for t in ac.tehsils.all()] for ac in acs}
    for expected_ac, expected_tehsils in agreed_structure.items():
        if expected_ac not in configured_ac_map:
            discrepancies.append(
                f"Missing AC Office: AC {expected_ac} (expected to cover: {', '.join(expected_tehsils)})."
            )
        else:
            actual_tehsils = set(configured_ac_map[expected_ac])
            expected_set = set(expected_tehsils)
            if actual_tehsils != expected_set:
                discrepancies.append(
                    f"AC {expected_ac} covers [{', '.join(sorted(actual_tehsils))}], but agreed structure specifies [{', '.join(expected_tehsils)}]."
                )
    for ac_name, tehsils_list in configured_ac_map.items():
        if ac_name not in agreed_structure:
            discrepancies.append(
                f"Additional AC Office in database: AC {ac_name} covering [{', '.join(tehsils_list)}]."
            )

    # 2. Tehsils query and consistent grouping:
    # Mirpur and Khari under AC Mirpur; Dadyal under AC Dadyal; Islamgarh and Chakswari under AC Islamgarh.
    tehsils_qs = (
        Tehsil.objects.select_related("ac")
        .annotate(num_complaints=Count("complaints", distinct=True))
    )
    tehsil_order = {
        ("Mirpur", "Mirpur"): 1,
        ("Mirpur", "Khari"): 2,
        ("Dadyal", "Dadyal"): 3,
        ("Islamgarh", "Islamgarh"): 4,
        ("Islamgarh", "Chakswari"): 5,
    }
    tehsils = sorted(list(tehsils_qs), key=lambda t: tehsil_order.get((t.ac.name, t.name), 99))

    # 3. Complaint Categories query
    categories = (
        ComplaintCategory.objects.annotate(num_complaints=Count("complaints", distinct=True))
        .order_by("name")
    )

    total_acs = len(acs)
    total_tehsils = len(tehsils)
    total_categories = categories.count()

    # Determine redirect destination preserving whichever URL was accessed
    redirect_target = "admin_locations" if request.path.startswith("/portal-admin/") else "dc_settings"

    # Handle POST Actions
    if request.method == "POST":
        action = request.POST.get("action")

        # Deletion is strictly disabled within Portal Setup
        if action in {"delete_category", "delete_ac", "delete_tehsil", "delete_department"}:
            messages.error(request, "Deletion operations are not permitted in Portal Setup.")
            return redirect(f"{reverse(redirect_target)}?tab=categories")

        # Block direct mutation requests for read-only AC and Tehsil locations
        location_mutation_actions = {"add_ac", "edit_ac", "toggle_ac", "add_tehsil", "edit_tehsil", "toggle_tehsil"}
        if action in location_mutation_actions:
            messages.error(
                request,
                "Office and area jurisdictions are read-only in Portal Setup. Assign officers to existing offices under Officers.",
            )
            return redirect(f"{reverse(redirect_target)}?tab={active_tab}")

        # Block direct mutation requests for removed department controls
        department_mutation_actions = {"add_department", "edit_department", "toggle_department"}
        if action in department_mutation_actions:
            messages.error(request, "Department configuration controls have been removed from this page.")
            return redirect(f"{reverse(redirect_target)}?tab={active_tab}")

        # --- Complaint Category Actions ---
        if action == "add_category":
            form = ComplaintCategoryForm(request.POST)
            if form.is_valid():
                cat = form.save()
                AdminAuditLog.objects.create(
                    subject=None,
                    subject_name_snapshot=cat.name,
                    subject_cnic_snapshot="PORTAL_SETUP",
                    performed_by=request.user,
                    performed_by_name_snapshot=request.user.full_name,
                    event=getattr(AdminAuditLog.Event, "CATEGORY_CREATED", AdminAuditLog.Event.PROFILE_UPDATED),
                    from_value="",
                    to_value=cat.name,
                    note=f"Created complaint category '{cat.name}' (status: {'Active' if cat.is_active else 'Inactive'}).",
                )
                messages.success(request, f"Complaint category '{cat.name}' added successfully.")
            else:
                err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
                messages.error(request, f"Failed to add complaint category: {err_msg}")
            return redirect(f"{reverse(redirect_target)}?tab=categories")

        elif action == "edit_category":
            cat_id = request.POST.get("category_id")
            cat_obj = get_object_or_404(ComplaintCategory, id=cat_id)
            old_name = cat_obj.name
            old_active = cat_obj.is_active
            form = ComplaintCategoryForm(request.POST, instance=cat_obj)
            if form.is_valid():
                cat = form.save()
                AdminAuditLog.objects.create(
                    subject=None,
                    subject_name_snapshot=cat.name,
                    subject_cnic_snapshot="PORTAL_SETUP",
                    performed_by=request.user,
                    performed_by_name_snapshot=request.user.full_name,
                    event=getattr(AdminAuditLog.Event, "CATEGORY_UPDATED", AdminAuditLog.Event.PROFILE_UPDATED),
                    from_value=f"{old_name} (active: {old_active})",
                    to_value=f"{cat.name} (active: {cat.is_active})",
                    note=f"Updated complaint category '{cat.name}'.",
                )
                messages.success(request, f"Complaint category '{cat.name}' updated successfully.")
            else:
                err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
                messages.error(request, f"Failed to update complaint category: {err_msg}")
            return redirect(f"{reverse(redirect_target)}?tab=categories")

        elif action == "toggle_category":
            cat_id = request.POST.get("category_id")
            cat_obj = get_object_or_404(ComplaintCategory, id=cat_id)
            cat_obj.is_active = not cat_obj.is_active
            cat_obj.save(update_fields=["is_active", "updated_at"])
            state_label = "Active" if cat_obj.is_active else "Inactive"
            AdminAuditLog.objects.create(
                subject=None,
                subject_name_snapshot=cat_obj.name,
                subject_cnic_snapshot="PORTAL_SETUP",
                performed_by=request.user,
                performed_by_name_snapshot=request.user.full_name,
                event=getattr(
                    AdminAuditLog.Event,
                    "CATEGORY_REACTIVATED" if cat_obj.is_active else "CATEGORY_DEACTIVATED",
                    AdminAuditLog.Event.REACTIVATED if cat_obj.is_active else AdminAuditLog.Event.DEACTIVATED,
                ),
                from_value="Inactive" if cat_obj.is_active else "Active",
                to_value=state_label,
                note=f"Changed complaint category '{cat_obj.name}' status to '{state_label}'.",
            )
            state_verb = "activated" if cat_obj.is_active else "deactivated"
            messages.success(request, f"Complaint category '{cat_obj.name}' {state_verb} successfully.")
            return redirect(f"{reverse(redirect_target)}?tab=categories")

    return render(
        request,
        "staff/admin_settings.html",
        {
            "acs": acs,
            "tehsils": tehsils,
            "categories": categories,
            "total_acs": total_acs,
            "total_tehsils": total_tehsils,
            "total_categories": total_categories,
            "active_tab": active_tab,
            "category_form": ComplaintCategoryForm(),
            "discrepancies": discrepancies,
        },
    )


@role_required(User.Role.DC, User.Role.SUPER_ADMIN)
def dc_affected_complaints_api(request):
    """API returning complaints affected by a given AC, Tehsil, or Category."""
    entity_type = request.GET.get("type", "")
    entity_id = request.GET.get("id", "")

    qs = Complaint.objects.select_related("citizen", "ac", "tehsil_ref", "category_ref").all()
    if request.user.role == User.Role.SUPER_ADMIN:
        qs = qs.filter(initial_intake_complaint_q())
    if entity_type == "ac":
        qs = qs.filter(ac_id=entity_id)
    elif entity_type == "tehsil":
        qs = qs.filter(tehsil_ref_id=entity_id)
    elif entity_type == "category":
        qs = qs.filter(category_ref_id=entity_id)
    elif entity_type == "department":
        qs = qs.filter(department_id=entity_id)
    else:
        return JsonResponse({"error": "Invalid entity type"}, status=400)

    items = [
        {
            "id": c.id,
            "ref": c.reference_no,
            "subject": c.subject,
            "applicant": c.citizen.full_name,
            "cnic": c.citizen.cnic,
            "status": c.get_status_display(),
            "date": format_pkt_date(c.created_at),
            "created_at_iso": to_utc_iso(c.created_at),
        }
        for c in qs[:50]
    ]

    return JsonResponse({"count": qs.count(), "complaints": items})

    return JsonResponse({"count": qs.count(), "complaints": items})



@role_required(User.Role.AC)
def ac_dashboard(request):
    """AC inbox — shows complaints routed to this AC's office with real DB counts.

    Scoping rule:
      An AC user sees only complaints within their active canonical AssistantCommissioner
      jurisdiction routed through the AC workflow.
    """
    ac_user = request.user

    ac_office = resolve_ac_office(ac_user)
    if ac_office is None:
        base_qs = Complaint.objects.none()
    else:
        base_qs = Complaint.objects.filter(
            ac=ac_office,
            ac__is_active=True,
        ).filter(
            Q(tehsil_ref__isnull=True)
            | Q(tehsil_ref__ac=ac_office, tehsil_ref__is_active=True)
        )

    # Exclude PENDING — those have not yet been routed by DC, so not actionable
    # Direct DC assignments bypass AC entirely and must be excluded from AC workload counts
    routed_qs = base_qs.filter(assignment_route=Complaint.AssignmentRoute.AC).exclude(status=Complaint.Status.PENDING)

    stats = {
        "total": routed_qs.count(),
        "total_routed": routed_qs.count(),
        "unassigned": routed_qs.filter(
            assigned_tehsildar__isnull=True
        ).exclude(status=Complaint.Status.RESOLVED).count(),
        "awaiting_assignment": routed_qs.filter(
            assigned_tehsildar__isnull=True
        ).exclude(status=Complaint.Status.RESOLVED).count(),
        "in_progress": routed_qs.filter(
            status__in=[
                Complaint.Status.IN_PROGRESS,
                Complaint.Status.ASSIGNED_TO_TEHSILDAR,
                Complaint.Status.PENDING_AC_REVIEW,
                Complaint.Status.PENDING_DC_REVIEW,
                Complaint.Status.AWAITING_AC_REVIEW,
                Complaint.Status.RETURNED_FOR_ACTION,
                Complaint.Status.INVESTIGATION_RETURNED,
            ]
        ).exclude(status=Complaint.Status.RESOLVED).count(),
        "under_investigation": routed_qs.filter(
            assigned_tehsildar__isnull=False,
            status__in=[Complaint.Status.IN_PROGRESS, Complaint.Status.ASSIGNED_TO_TEHSILDAR],
        ).count(),
        "pending": routed_qs.filter(
            Q(responsible_office=Complaint.ResponsibleOffice.AC)
            | Q(status__in=[Complaint.Status.ASSIGNED_TO_AC, Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW])
        ).exclude(status=Complaint.Status.RESOLVED).count(),
        "awaiting_review": routed_qs.filter(
            status__in=[Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW]
        ).count(),
        "returned": routed_qs.filter(
            status__in=[Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED]
        ).count(),
        "resolved": routed_qs.filter(
            status=Complaint.Status.RESOLVED, dc_approved=True
        ).count(),
    }

    # Optional status filter
    selected_status = request.GET.get("status", "").strip()
    q = request.GET.get("q", "").strip()

    complaints_qs = (
        routed_qs
        .select_related("citizen", "ac", "tehsil_ref", "category_ref", "department", "assigned_tehsildar", "current_report")
        .order_by("-created_at")
    )
    if selected_status:
        complaints_qs = complaints_qs.filter(status=selected_status)
    if q:
        complaints_qs = complaints_qs.filter(
            Q(reference_no__icontains=q)
            | Q(subject__icontains=q)
            | Q(citizen__full_name__icontains=q)
            | Q(location__icontains=q)
        )

    return render(
        request,
        "ac-dashboard.html",
        {
            "officer": ac_user,
            "complaints": complaints_qs,
            "stats": stats,
            "status_choices": Complaint.Status.choices,
            "selected_status": selected_status,
            "search_query": q,
        },
    )


@role_required(User.Role.AC)
def ac_complaint_detail(request, complaint_id):
    """AC complaint detail — shows full complaint info, submitted reports, and assignment form."""
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "department",
            "assigned_officer",
            "assigned_ac",
            "assigned_tehsildar",
            "current_report",
            "overseas_details",
        ),
        id=complaint_id,
    )

    # Jurisdiction scope enforcement
    if request.user.role == User.Role.AC and not ac_covers_complaint(request.user, complaint_obj):
        if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
            raise PermissionDenied("This complaint is under Direct DC assignment and not in AC jurisdiction.")
        if not complaint_obj.has_dc_assignment or complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
            raise PermissionDenied("This complaint has not been assigned to your AC office by the DC yet.")
        raise PermissionDenied("This complaint is outside your active AC office jurisdiction.")

    # Block access to unrouted (PENDING) complaints
    if complaint_obj.status == Complaint.Status.PENDING:
        raise PermissionDenied(
            "This complaint has not been routed by the DC yet and is not yet actionable."
        )

    audit_logs = complaint_obj.audit_logs.select_related(
        "performed_by", "assigned_ac", "assigned_tehsil", "assigned_department", "assigned_officer"
    ).order_by("-timestamp")

    reports = complaint_obj.investigation_reports.select_related(
        "submitted_by", "reviewed_by", "ac_reviewed_by", "dc_reviewed_by"
    ).order_by("-version")

    progress_updates = complaint_obj.progress_updates.select_related("author").order_by("-created_at")

    assign_form = ACAssignTehsildarForm(ac_user=request.user, complaint=complaint_obj)

    # Check whether there are any eligible Tehsildars for this office
    no_eligible_tehsildars = not assign_form.fields["tehsildar"].queryset.exists()

    can_assign = (
        not complaint_obj.is_officially_resolved
        and complaint_obj.status != Complaint.Status.RESOLVED
    )
    can_review = (
        not complaint_obj.is_officially_resolved
        and (
            complaint_obj.status in (Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW)
            or (complaint_obj.current_report and complaint_obj.current_report.status == InvestigationReport.Status.SUBMITTED)
        )
    )
    can_address_dc_return = (
        not complaint_obj.is_officially_resolved
        and complaint_obj.status in (Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED)
        and complaint_obj.responsible_office == Complaint.ResponsibleOffice.AC
    )

    return_dispatch_form = None
    if can_address_dc_return:
        return_dispatch_form = ACAssignTehsildarForm(
            ac_user=request.user,
            complaint=complaint_obj,
            allow_current_tehsildar=True,
            initial={"tehsildar": complaint_obj.assigned_tehsildar_id or ""},
        )

    review_form = ACReviewReportForm()
    instructions_ctx = build_complaint_instructions_context(complaint_obj, viewer_role=User.Role.AC)

    return render(
        request,
        "ac-complaint-detail.html",
        {
            "officer": request.user,
            "complaint": complaint_obj,
            "audit_logs": audit_logs,
            "reports": reports,
            "progress_updates": progress_updates,
            "assign_form": assign_form,
            "return_dispatch_form": return_dispatch_form,
            "review_form": review_form,
            "can_assign": can_assign,
            "can_review": can_review,
            "can_address_dc_return": can_address_dc_return,
            "no_eligible_tehsildars": no_eligible_tehsildars,
            **instructions_ctx,
        },
    )


@role_required(User.Role.AC)
@require_POST
def ac_assign_tehsildar(request, complaint_id):
    """Atomically assign a complaint to an eligible Tehsildar with jurisdiction enforcement."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)

    # --- Guard 1: Jurisdiction ---
    if request.user.role == User.Role.AC:
        if not ac_covers_complaint(request.user, complaint_obj):
            if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
                raise PermissionDenied("Cannot assign: This complaint is assigned directly by the Deputy Commissioner.")
            if not complaint_obj.has_dc_assignment or complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
                raise PermissionDenied("Cannot assign: This complaint has not been assigned to an AC office by the Deputy Commissioner.")
            raise PermissionDenied("This complaint is outside your active AC office jurisdiction.")
    else:
        if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
            raise PermissionDenied("Cannot assign: This complaint is assigned directly by the Deputy Commissioner.")
        if not complaint_obj.has_dc_assignment or complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
            raise PermissionDenied("Cannot assign: This complaint has not been assigned to an AC office by the Deputy Commissioner.")

    # --- Guard 2: Workflow state ---
    if complaint_obj.status == Complaint.Status.PENDING:
        messages.error(
            request,
            "Cannot assign: this complaint has not been routed by the DC yet.",
        )
        return redirect("ac_complaint_detail", complaint_id=complaint_id)

    if complaint_obj.is_officially_resolved or complaint_obj.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
        messages.error(
            request,
            f"Cannot assign: complaint {complaint_obj.reference_no} has already been resolved or closed.",
        )
        return redirect("ac_complaint_detail", complaint_id=complaint_id)

    form = ACAssignTehsildarForm(request.POST, ac_user=request.user, complaint=complaint_obj)
    if not form.is_valid():
        err_msg = "; ".join(
            [" ".join(errs) for errs in form.errors.values()]
        )
        messages.error(request, f"Assignment failed: {err_msg}")
        return redirect("ac_complaint_detail", complaint_id=complaint_id)

    tehsildar = form.cleaned_data["tehsildar"]
    assignment_note = (form.cleaned_data.get("assignment_note") or "").replace("\r\n", "\n").replace("\r", "\n").strip()

    with transaction.atomic():
        tehsildar = User.objects.select_for_update().filter(pk=tehsildar.pk).first()
        if tehsildar is None or tehsildar.is_archived:
            messages.error(request, "The selected officer account is archived and cannot receive new assignments.")
            return redirect("ac_complaint_detail", complaint_id=complaint_id)
        if not tehsildar.is_active:
            messages.error(request, "The selected officer has been deactivated. Please choose another.")
            return redirect("ac_complaint_detail", complaint_id=complaint_id)

        locked = Complaint.objects.select_for_update().get(id=complaint_id)

        if locked.status == Complaint.Status.PENDING:
            messages.error(
                request,
                "Cannot assign: complaint state changed before your request was processed.",
            )
            return redirect("ac_complaint_detail", complaint_id=complaint_id)

        if locked.is_officially_resolved or locked.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
            messages.error(
                request,
                "Cannot assign: this complaint was resolved or closed before your request was processed.",
            )
            return redirect("ac_complaint_detail", complaint_id=complaint_id)

        if request.user.role == User.Role.AC:
            if not ac_covers_complaint(request.user, locked):
                raise PermissionDenied("This complaint is outside your active AC office jurisdiction.")
            eligible_tehsil_names = resolve_ac_eligible_tehsil_names(request.user)
            if not eligible_tehsil_names or tehsildar.tehsil not in eligible_tehsil_names:
                raise PermissionDenied(
                    "Unauthorized: The selected officer is not in an active tehsil under your AC office. Cross-region assignments are strictly prohibited."
                )

        is_dc_return_dispatch = (
            locked.status in (Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED)
            and locked.responsible_office == Complaint.ResponsibleOffice.AC
        )
        if is_dc_return_dispatch:
            prev_status = locked.status
            prev_tehsildar = locked.assigned_tehsildar
            locked.assigned_tehsildar = tehsildar
            locked.status = Complaint.Status.RETURNED_FOR_ACTION
            locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
            locked.assigned_ac = request.user
            if prev_tehsildar is not None and prev_tehsildar.pk != tehsildar.pk and tehsildar.tehsil:
                matching_tehsil = Tehsil.objects.filter(name=tehsildar.tehsil).first()
                if matching_tehsil:
                    locked.tehsil_ref = matching_tehsil
                    locked.tehsil = matching_tehsil.name
            current_rep = locked.current_report
            dc_return_note = (
                (current_rep.dc_remarks or current_rep.return_reason or "").strip()
                if current_rep
                else ""
            )
            if not dc_return_note:
                last_dc_ret = (
                    locked.audit_logs.filter(action=ComplaintAuditLog.Action.RETURNED_TO_AC)
                    .order_by("-timestamp", "-id")
                    .first()
                )
                if last_dc_ret and last_dc_ret.internal_note:
                    m_ret = re.match(r"^Returned to AC by DC:\s*(.*)$", last_dc_ret.internal_note.strip(), re.DOTALL)
                    dc_return_note = m_ret.group(1).strip() if m_ret else last_dc_ret.internal_note.strip()
            if assignment_note and dc_return_note and dc_return_note not in assignment_note:
                effective_return_note = f"{assignment_note}\n\nDC Return Remarks: {dc_return_note}"
            else:
                effective_return_note = (
                    assignment_note
                    or dc_return_note
                    or "Returned for further field investigation and corrective action."
                )
            if assignment_note:
                locked.internal_notes = (
                    f"AC Corrective Directive ({format_pkt_date(timezone.now())}): {assignment_note}\n"
                    + (locked.internal_notes or "")
                ).strip()
            locked.save()

            if current_rep:
                current_rep.status = InvestigationReport.Status.RETURNED
                current_rep.return_reason = effective_return_note
                if assignment_note:
                    current_rep.ac_remarks = assignment_note
                    current_rep.ac_reviewed_by = request.user
                    current_rep.ac_reviewed_at = timezone.now()
                current_rep.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="TEHSILDAR",
                assignment_route=Complaint.AssignmentRoute.AC,
                assigned_ac=locked.ac,
                assigned_officer=tehsildar,
                internal_note=f"Returned for further action by AC {request.user.full_name}: {effective_return_note}",
                public_note="Complaint returned to field officer for additional inquiry and action.",
            )

            PortalNotification.objects.create(
                recipient=tehsildar,
                complaint=locked,
                title=f"Complaint Returned for Action: {locked.reference_no}",
                message=(
                    f"AC {request.user.full_name} has forwarded corrective instructions for complaint "
                    f"{locked.reference_no}: {effective_return_note}"
                ),
            )
            if (
                prev_tehsildar is not None
                and prev_tehsildar.pk != tehsildar.pk
                and prev_tehsildar.is_active
                and not prev_tehsildar.is_archived
            ):
                PortalNotification.objects.create(
                    recipient=prev_tehsildar,
                    complaint=locked,
                    title=f"Returned Case Reassigned: {locked.reference_no}",
                    message=(
                        f"Complaint {locked.reference_no} has been reassigned by AC {request.user.full_name} "
                        f"to Tehsildar {tehsildar.full_name} for corrective follow-up."
                    ),
                )
            messages.success(
                request,
                f"Complaint {locked.reference_no} dispatched to Tehsildar {tehsildar.full_name} for corrective action.",
            )
            return redirect("ac_complaint_detail", complaint_id=complaint_id)

        if locked.assigned_tehsildar_id == tehsildar.pk:

            if assignment_note:
                locked.internal_notes = (
                    f"AC Directive ({format_pkt_date(timezone.now())}): {assignment_note}\n"
                    + (locked.internal_notes or "")
                ).strip()
                locked.save()
                ComplaintAuditLog.objects.create(
                    complaint=locked,
                    action=ComplaintAuditLog.Action.NOTE_ADDED,
                    performed_by=request.user,
                    responsible_office="TEHSILDAR",
                    assignment_route=Complaint.AssignmentRoute.AC,
                    assigned_ac=locked.ac,
                    assigned_officer=tehsildar,
                    internal_note=f"Directive added for Tehsildar {tehsildar.full_name}: {assignment_note}",
                    public_note="",
                )
                PortalNotification.objects.create(
                    recipient=tehsildar,
                    complaint=locked,
                    title=f"Updated Instructions from AC: {locked.reference_no}",
                    message=f"AC {request.user.full_name} has added instructions for complaint {locked.reference_no}: {assignment_note}",
                )
                messages.success(
                    request,
                    f"Instructions added for Tehsildar {tehsildar.full_name}. Assignment remains unchanged.",
                )
                return redirect("ac_complaint_detail", complaint_id=complaint_id)

            messages.info(
                request,
                f"Complaint {locked.reference_no} is already assigned to {tehsildar.full_name} — no change made.",
            )
            return redirect("ac_complaint_detail", complaint_id=complaint_id)

        prev_tehsildar = locked.assigned_tehsildar
        action_type = (
            ComplaintAuditLog.Action.REASSIGNED
            if prev_tehsildar is not None
            else ComplaintAuditLog.Action.ASSIGNED
        )

        prev_status = locked.status
        locked.assigned_tehsildar = tehsildar
        locked.assigned_ac = request.user
        if prev_status == Complaint.Status.IN_PROGRESS:
            locked.status = Complaint.Status.IN_PROGRESS
        else:
            locked.status = Complaint.Status.ASSIGNED_TO_TEHSILDAR
        locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR

        if tehsildar.tehsil:
            matching_tehsil = Tehsil.objects.filter(name=tehsildar.tehsil).first()
            if matching_tehsil:
                locked.tehsil_ref = matching_tehsil
                locked.tehsil = matching_tehsil.name

        if prev_tehsildar and prev_tehsildar != tehsildar:
            locked.current_report = None

        if assignment_note:
            locked.internal_notes = (
                f"AC Directive ({format_pkt_date(timezone.now())}): {assignment_note}\n" + (locked.internal_notes or "")
            ).strip()

        locked.save()

        prev_name = prev_tehsildar.full_name if prev_tehsildar else "Unassigned"
        if prev_tehsildar:
            reassignment_reason = (form.cleaned_data.get("reassignment_reason") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
            if reassignment_reason:
                internal_note = f"Reassigned from {prev_name} to {tehsildar.full_name}. Reason: {reassignment_reason}"
                if assignment_note:
                    internal_note += f" | Directive: {assignment_note}"
            else:
                internal_note = (
                    f"Reassigned from {prev_name} to {tehsildar.full_name}. "
                    + (assignment_note or f"Assigned to Tehsildar by AC {request.user.full_name} ({request.user.tehsil or 'District'}).")
                )
        else:
            internal_note = (
                assignment_note
                or f"Assigned to Tehsildar by AC {request.user.full_name} ({request.user.tehsil or 'District'})."
            )

        ComplaintAuditLog.objects.create(
            complaint=locked,
            action=action_type,
            performed_by=request.user,
            from_status=prev_status,
            to_status=locked.status,
            responsible_office="TEHSILDAR",
            assignment_route=Complaint.AssignmentRoute.AC,
            assigned_ac=locked.ac,
            assigned_officer=tehsildar,
            internal_note=internal_note,
            public_note=f"Case forwarded to field investigation team ({tehsildar.tehsil} Tehsil office) for on-ground inquiry.",
        )

        # Notify assigned Tehsildar
        PortalNotification.objects.create(
            recipient=tehsildar,
            complaint=locked,
            title=f"New Complaint Assigned: {locked.reference_no}",
            message=f"AC {request.user.full_name} has assigned complaint {locked.reference_no} ('{locked.subject}') to your office. Instructions: {assignment_note or 'Please investigate and submit report.'}",
        )

    messages.success(
        request,
        f"Complaint {complaint_obj.reference_no} successfully assigned to "
        f"Tehsildar {tehsildar.full_name} ({tehsildar.tehsil}).",
    )
    return redirect("ac_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.AC)
@require_POST
def ac_review_report(request, complaint_id):
    """AC reviews the Tehsildar's investigation report:
    - Approve and Forward to DC (status -> PENDING_DC_REVIEW, responsible_office -> DC)
    - Return for Further Action (status -> RETURNED_FOR_ACTION, responsible_office -> TEHSILDAR, mandatory remarks)
    """
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)

    # Jurisdiction check
    if request.user.role == User.Role.AC:
        if not ac_covers_complaint(request.user, complaint_obj):
            if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
                raise PermissionDenied("Cannot review: This complaint is under Direct DC assignment.")
            if not complaint_obj.has_dc_assignment or complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
                raise PermissionDenied("Cannot review: This complaint is not routed through an AC office.")
            raise PermissionDenied("This complaint is outside your active AC office jurisdiction.")
    else:
        if complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT:
            raise PermissionDenied("Cannot review: This complaint is under Direct DC assignment.")
        if not complaint_obj.has_dc_assignment or complaint_obj.assignment_route != Complaint.AssignmentRoute.AC:
            raise PermissionDenied("Cannot review: This complaint is not routed through an AC office.")

    if complaint_obj.is_officially_resolved or complaint_obj.status == Complaint.Status.RESOLVED:
        messages.error(request, "This complaint has already been officially resolved.")
        return redirect("ac_complaint_detail", complaint_id=complaint_id)

    form = ACReviewReportForm(request.POST)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Review submission failed: {err_msg}")
        return redirect("ac_complaint_detail", complaint_id=complaint_id)

    action = form.cleaned_data["action"]
    remarks = (form.cleaned_data.get("remarks") or "").replace("\r\n", "\n").replace("\r", "\n").strip()

    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)
        current_rep = locked.current_report
        prev_status = locked.status

        if action == "approve_forward":
            if not current_rep:
                messages.error(request, "Cannot forward: no investigation report has been submitted.")
                return redirect("ac_complaint_detail", complaint_id=complaint_id)

            current_rep.status = InvestigationReport.Status.ACCEPTED
            current_rep.ac_remarks = remarks
            current_rep.ac_reviewed_by = request.user
            current_rep.ac_reviewed_at = timezone.now()
            current_rep.save()

            locked.status = Complaint.Status.PENDING_DC_REVIEW
            locked.responsible_office = Complaint.ResponsibleOffice.DC
            locked.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.FORWARDED_TO_DC,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="DC",
                assignment_route=Complaint.AssignmentRoute.AC,
                assigned_ac=locked.ac,
                assigned_officer=locked.assigned_tehsildar,
                internal_note=remarks or f"Investigation report reviewed and approved by AC {request.user.full_name}. Forwarded to DC.",
                public_note="Investigation report endorsed by Assistant Commissioner and forwarded to Deputy Commissioner for final review.",
            )

            # Notify DC officers
            for dc_user in User.objects.filter(role=User.Role.DC, is_active=True, is_archived=False):
                PortalNotification.objects.create(
                    recipient=dc_user,
                    complaint=locked,
                    title=f"Report Awaiting DC Approval: {locked.reference_no}",
                    message=f"AC {request.user.full_name} has approved and forwarded investigation report for complaint {locked.reference_no} ('{locked.subject}') for your final review and resolution.",
                )

            messages.success(
                request,
                f"Report for complaint {locked.reference_no} approved and forwarded to Deputy Commissioner.",
            )

        elif action == "return_tehsildar":
            if current_rep:
                current_rep.status = InvestigationReport.Status.RETURNED
                current_rep.return_reason = remarks
                current_rep.ac_remarks = remarks
                current_rep.ac_reviewed_by = request.user
                current_rep.ac_reviewed_at = timezone.now()
                current_rep.save()

            locked.status = Complaint.Status.RETURNED_FOR_ACTION
            locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
            locked.save()

            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR,
                performed_by=request.user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="TEHSILDAR",
                assignment_route=Complaint.AssignmentRoute.AC,
                assigned_ac=locked.ac,
                assigned_officer=locked.assigned_tehsildar,
                internal_note=f"Returned for further action by AC {request.user.full_name}: {remarks}",
                public_note="Complaint returned to field officer for additional inquiry and action.",
            )

            if locked.assigned_tehsildar and locked.assigned_tehsildar.is_active and not locked.assigned_tehsildar.is_archived:
                PortalNotification.objects.create(
                    recipient=locked.assigned_tehsildar,
                    complaint=locked,
                    title=f"Complaint Returned for Action: {locked.reference_no}",
                    message=f"AC {request.user.full_name} has returned complaint {locked.reference_no} for further action: {remarks}",
                )

            messages.warning(
                request,
                f"Complaint {locked.reference_no} returned to Tehsildar for further action.",
            )

    return redirect("ac_complaint_detail", complaint_id=complaint_id)


# ---------------------------------------------------------------------------
# Tehsildar Investigation Workflow
# ---------------------------------------------------------------------------

@role_required(User.Role.TEHSILDAR)
def tehsildar_dashboard(request):
    """Tehsildar complaint inbox with route tabs (All / From AC / Direct from DC),
    correct mutually-exclusive stage cards, search, status filter, and pagination.
    """
    user = request.user

    # ── Base queryset scoped to this officer ──────────────────────────────────
    user_tehsil = _resolve_recognized_user_tehsil(user)
    if not user_tehsil:
        base_qs = Complaint.objects.none()
    else:
        base_qs = Complaint.objects.filter(assigned_tehsildar=user).filter(
            Q(tehsil_ref__name=user_tehsil)
            | Q(tehsil_ref__isnull=True, tehsil=user_tehsil)
        )

    # ── Route tab ─────────────────────────────────────────────────────────────
    active_tab = request.GET.get("tab", "all").strip().lower()
    if active_tab not in ("all", "ac", "direct"):
        active_tab = "all"

    if active_tab == "ac":
        tab_qs = base_qs.filter(assignment_route=Complaint.AssignmentRoute.AC)
    elif active_tab == "direct":
        tab_qs = base_qs.filter(assignment_route=Complaint.AssignmentRoute.DIRECT)
    else:
        tab_qs = base_qs

    # ── Tab-level counts (shown in nav badges) ────────────────────────────────
    tab_counts = {
        "all":    base_qs.count(),
        "ac":     base_qs.filter(assignment_route=Complaint.AssignmentRoute.AC).count(),
        "direct": base_qs.filter(assignment_route=Complaint.AssignmentRoute.DIRECT).count(),
    }

    # ── Stage cards (mutually exclusive, computed on tab_qs) ──────────────────
    # Awaiting Start   : assigned but investigation not started (ASSIGNED_TO_TEHSILDAR)
    # In Progress      : investigation underway with Tehsildar (IN_PROGRESS)
    # Awaiting Review  : submitted report awaiting AC or DC review
    # Returned         : report returned for correction, action required from Tehsildar
    # Officially Resolved : DC has issued final resolution
    awaiting_start_qs   = tab_qs.filter(status=Complaint.Status.ASSIGNED_TO_TEHSILDAR)
    in_progress_qs      = tab_qs.filter(status=Complaint.Status.IN_PROGRESS)
    awaiting_review_qs  = tab_qs.filter(
        status__in=[
            Complaint.Status.AWAITING_AC_REVIEW,
            Complaint.Status.PENDING_DC_REVIEW,
        ]
    )
    returned_qs         = tab_qs.filter(
        status__in=[
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        ]
    )
    resolved_qs         = tab_qs.filter(
        status=Complaint.Status.RESOLVED,
        dc_approved=True,
    )

    stats = {
        # Total for selected tab
        "total":            tab_qs.count(),
        # Stage cards (mutually exclusive)
        "awaiting_start":   awaiting_start_qs.count(),
        "in_progress":      in_progress_qs.count(),
        "awaiting_review":  awaiting_review_qs.count(),
        "returned":         returned_qs.count(),
        "resolved":         resolved_qs.count(),
        # Breakdown of awaiting-review (for display)
        "awaiting_ac_review": tab_qs.filter(
            status__in=[Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_AC_REVIEW]
        ).count(),
        "awaiting_dc_review": tab_qs.filter(status=Complaint.Status.PENDING_DC_REVIEW).count(),
        # Legacy keys kept so existing tests do not break
        "total_assigned":        base_qs.count(),
        "investigation":         tab_qs.filter(status__in=[Complaint.Status.IN_PROGRESS, Complaint.Status.ASSIGNED_TO_TEHSILDAR]).count(),
        "under_investigation":   tab_qs.filter(status__in=[Complaint.Status.IN_PROGRESS, Complaint.Status.ASSIGNED_TO_TEHSILDAR]).count(),
        "pending":               tab_qs.filter(responsible_office=Complaint.ResponsibleOffice.TEHSILDAR).count(),
        "pending_ac_review":     tab_qs.filter(status__in=[Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW]).count(),
        "pending_dc_review":     tab_qs.filter(status=Complaint.Status.PENDING_DC_REVIEW).count(),
        "returned_for_action":   tab_qs.filter(status__in=[Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED]).count(),
        "awaiting_ac_review_legacy": tab_qs.filter(status__in=[Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW]).count(),
    }

    # ── Status card filter: clicking a card sets the ?card= param ─────────────
    card_filter = request.GET.get("card", "").strip().lower()
    complaints_qs = (
        tab_qs
        .select_related("citizen", "ac", "tehsil_ref", "category_ref", "department", "assigned_ac", "current_report")
        .order_by("-created_at")
    )
    if card_filter == "awaiting_start":
        complaints_qs = complaints_qs.filter(status=Complaint.Status.ASSIGNED_TO_TEHSILDAR)
    elif card_filter == "in_progress":
        complaints_qs = complaints_qs.filter(status=Complaint.Status.IN_PROGRESS)
    elif card_filter == "awaiting_review":
        complaints_qs = complaints_qs.filter(
            status__in=[Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_DC_REVIEW]
        )
    elif card_filter == "returned":
        complaints_qs = complaints_qs.filter(
            status__in=[Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED]
        )
    elif card_filter == "resolved":
        complaints_qs = complaints_qs.filter(status=Complaint.Status.RESOLVED, dc_approved=True)

    # ── Status dropdown filter (legacy, kept for backward compat with tests) ──
    selected_status = request.GET.get("status", "").strip()
    # Reset pagination when filters change but only apply if no card_filter
    if selected_status and not card_filter:
        status_filter_map = {
            "INVESTIGATION":          Complaint.Status.IN_PROGRESS,
            "IN_PROGRESS":            Complaint.Status.IN_PROGRESS,
            "ASSIGNED":               Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            "ASSIGNED_TO_TEHSILDAR":  Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            "AWAITING_REVIEW":        "AWAITING_REVIEW_ALL",
            "AWAITING_AC_REVIEW":     Complaint.Status.AWAITING_AC_REVIEW,
            "PENDING_AC_REVIEW":      Complaint.Status.AWAITING_AC_REVIEW,
            "PENDING_DC_REVIEW":      Complaint.Status.PENDING_DC_REVIEW,
            "RETURNED":               Complaint.Status.RETURNED_FOR_ACTION,
            "INVESTIGATION_RETURNED": Complaint.Status.RETURNED_FOR_ACTION,
            "RETURNED_FOR_ACTION":    Complaint.Status.RETURNED_FOR_ACTION,
            "RESOLVED":               Complaint.Status.RESOLVED,
        }
        if selected_status in status_filter_map:
            target_st = status_filter_map[selected_status]
            if target_st == "AWAITING_REVIEW_ALL":
                complaints_qs = complaints_qs.filter(
                    status__in=[
                        Complaint.Status.PENDING_AC_REVIEW,
                        Complaint.Status.PENDING_DC_REVIEW,
                        Complaint.Status.AWAITING_AC_REVIEW,
                    ]
                )
            elif target_st == Complaint.Status.AWAITING_AC_REVIEW:
                complaints_qs = complaints_qs.filter(
                    status__in=[Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW]
                )
            elif target_st == Complaint.Status.RETURNED_FOR_ACTION:
                complaints_qs = complaints_qs.filter(
                    status__in=[Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED]
                )
            else:
                complaints_qs = complaints_qs.filter(status=target_st)
        else:
            complaints_qs = complaints_qs.filter(status=selected_status)

    # ── Full-text search ──────────────────────────────────────────────────────
    q = request.GET.get("q", "").strip()
    if q:
        complaints_qs = complaints_qs.filter(
            Q(reference_no__icontains=q)
            | Q(subject__icontains=q)
            | Q(citizen__full_name__icontains=q)
            | Q(location__icontains=q)
        )

    # ── Pagination (reset to page 1 when filters change) ─────────────────────
    paginator = Paginator(complaints_qs, 10)
    page_number = request.GET.get("page", "1")
    page_obj = paginator.get_page(page_number)

    # Officer display label: "Full Name — Tehsildar, Tehsil"
    if user.tehsil:
        officer_display = f"{user.full_name} — Tehsildar, {user.tehsil}"
    else:
        officer_display = f"{user.full_name} — Tehsildar"

    return render(
        request,
        "tehsildar-dashboard.html",
        {
            "officer": user,
            "officer_display": officer_display,
            "complaints": page_obj,
            "page_obj": page_obj,
            "stats": stats,
            "tab_counts": tab_counts,
            "active_tab": active_tab,
            "card_filter": card_filter,
            "selected_status": selected_status,
            "search_query": q,
            "status_choices": [
                ("ASSIGNED_TO_TEHSILDAR", "Awaiting Start"),
                ("IN_PROGRESS",           "In Progress"),
                ("PENDING_AC_REVIEW",     "Pending AC Review"),
                ("PENDING_DC_REVIEW",     "Pending DC Review"),
                ("RETURNED_FOR_ACTION",   "Returned for Correction"),
                ("RESOLVED",              "Officially Resolved"),
            ],
        },
    )


@role_required(User.Role.TEHSILDAR)
def tehsildar_complaint_detail(request, complaint_id):
    """Investigation detail page for assigned Tehsildar."""
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related(
            "citizen",
            "ac",
            "tehsil_ref",
            "category_ref",
            "department",
            "assigned_tehsildar",
            "assigned_ac",
            "current_report",
            "overseas_details",
        ),
        id=complaint_id,
    )

    user = request.user
    if not _tehsildar_currently_assigned(user, complaint_obj):
        raise PermissionDenied("This complaint is not currently assigned to your authorized tehsil jurisdiction.")

    reports = complaint_obj.investigation_reports.select_related(
        "submitted_by", "reviewed_by", "ac_reviewed_by", "dc_reviewed_by"
    ).order_by("-version")
    audit_logs = complaint_obj.audit_logs.select_related(
        "performed_by", "assigned_ac", "assigned_tehsil", "assigned_department", "assigned_officer"
    ).order_by("-timestamp")
    progress_updates = complaint_obj.progress_updates.select_related("author").order_by("-created_at")
    instructions_ctx = build_complaint_instructions_context(complaint_obj, viewer_role=User.Role.TEHSILDAR)

    can_mark_in_progress = (
        not complaint_obj.is_officially_resolved
        and complaint_obj.status in (
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
    )

    can_add_progress = (
        not complaint_obj.is_officially_resolved
        and complaint_obj.status in (
            Complaint.Status.IN_PROGRESS,
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
    )

    can_submit = (
        not complaint_obj.is_officially_resolved
        and complaint_obj.status in (
            Complaint.Status.IN_PROGRESS,
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
    )

    form = InvestigationReportForm() if can_submit else None
    progress_form = TehsildarProgressUpdateForm()

    return_reason = ""
    if complaint_obj.status in (Complaint.Status.RETURNED_FOR_ACTION, Complaint.Status.INVESTIGATION_RETURNED):
        latest = complaint_obj.latest_report
        if latest:
            return_reason = latest.return_reason or latest.ac_remarks or latest.dc_remarks or ""

    # Determine "assigned by" for assignment summary panel
    is_direct = (complaint_obj.assignment_route == Complaint.AssignmentRoute.DIRECT)
    if is_direct:
        assigned_by_display = "Office of the Deputy Commissioner, Mirpur"
        report_goes_to = "Deputy Commissioner, Mirpur"
        report_recipient_short = "DC"
        submit_button_label = "Submit Report to DC"
    else:
        if complaint_obj.assigned_ac:
            assigned_by_display = f"{complaint_obj.assigned_ac.full_name} — AC {complaint_obj.ac.name if complaint_obj.ac else ''}"
        elif complaint_obj.ac:
            assigned_by_display = f"AC {complaint_obj.ac.name}"
        else:
            assigned_by_display = "Assistant Commissioner Office"
        ac_name = complaint_obj.ac.name if complaint_obj.ac else "Mirpur"
        report_goes_to = f"Assistant Commissioner {ac_name}"
        report_recipient_short = f"AC {ac_name}"
        submit_button_label = f"Submit Report to AC {ac_name}"

    # Next-step sentence from model property (already handles all states)
    next_step = complaint_obj.next_step_display

    # Officer display label: "Full Name — Tehsildar, Tehsil"
    if user.tehsil:
        officer_display = f"{user.full_name} — Tehsildar, {user.tehsil}"
    else:
        officer_display = f"{user.full_name} — Tehsildar"

    # Preserve dashboard back-link with filters
    back_params = request.GET.get("back", "")

    return render(
        request,
        "tehsildar-complaint-detail.html",
        {
            "officer": user,
            "officer_display": officer_display,
            "complaint": complaint_obj,
            "reports": reports,
            "audit_logs": audit_logs,
            "progress_updates": progress_updates,
            "can_mark_in_progress": can_mark_in_progress,
            "can_add_progress": can_add_progress,
            "can_submit": can_submit,
            "form": form,
            "progress_form": progress_form,
            "return_reason": return_reason,
            "is_direct": is_direct,
            "assigned_by_display": assigned_by_display,
            "report_goes_to": report_goes_to,
            "report_recipient_short": report_recipient_short,
            "submit_button_label": submit_button_label,
            "next_step": next_step,
            "back_params": back_params,
            **instructions_ctx,
        },
    )


@role_required(User.Role.TEHSILDAR)
@require_POST
def tehsildar_mark_in_progress(request, complaint_id):
    """Mark assigned complaint as In Progress."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    user = request.user
    if not _tehsildar_currently_assigned(user, complaint_obj):
        raise PermissionDenied("This complaint is not currently assigned to your authorized tehsil jurisdiction.")

    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)

        if not _tehsildar_currently_assigned(user, locked):
            messages.error(request, "Action rejected: complaint assignment or tehsil jurisdiction is no longer valid for your account.")
            return redirect("tehsildar_dashboard")

        if locked.status in (Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_DC_REVIEW):
            messages.error(request, "An investigation report has already been submitted and is currently awaiting review.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        if locked.is_officially_resolved or locked.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
            messages.error(request, "Action rejected: closed or terminal complaints cannot be marked in progress.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        allowed_mark_in_progress_statuses = (
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
        if locked.status not in allowed_mark_in_progress_statuses:
            messages.error(request, f"Action rejected: complaint is already in {locked.get_status_display()} stage.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        prev_status = locked.status
        locked.status = Complaint.Status.IN_PROGRESS
        locked.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
        locked.save()

        ComplaintAuditLog.objects.create(
            complaint=locked,
            action=ComplaintAuditLog.Action.MARKED_IN_PROGRESS,
            performed_by=request.user,
            from_status=prev_status,
            to_status=locked.status,
            responsible_office="TEHSILDAR",
            assignment_route=locked.assignment_route,
            assigned_officer=request.user,
            internal_note=f"Marked In Progress by Tehsildar {request.user.full_name}.",
            public_note="Field investigation and inquiry officially commenced.",
        )

    messages.success(request, f"Complaint {complaint_obj.reference_no} marked In Progress.")
    return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.TEHSILDAR)
@require_POST
def tehsildar_add_progress_update(request, complaint_id):
    """Record dated progress update notes for an ongoing investigation."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    user = request.user
    if not _tehsildar_currently_assigned(user, complaint_obj):
        raise PermissionDenied("This complaint is not currently assigned to your authorized tehsil jurisdiction.")

    form = TehsildarProgressUpdateForm(request.POST)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Progress update failed: {err_msg}")
        return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

    notes = (form.cleaned_data["notes"] or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)

        if not _tehsildar_currently_assigned(user, locked):
            messages.error(request, "Progress update rejected: complaint assignment or tehsil jurisdiction is no longer valid for your account.")
            return redirect("tehsildar_dashboard")

        if locked.status in (Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_DC_REVIEW):
            messages.error(request, "Progress update rejected: an investigation report has already been submitted and is currently awaiting review.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        if locked.is_officially_resolved or locked.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED):
            messages.error(request, "Progress update rejected: closed or terminal complaints cannot receive progress updates.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        allowed_progress_statuses = (
            Complaint.Status.IN_PROGRESS,
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
        if locked.status not in allowed_progress_statuses:
            messages.error(request, f"Progress update rejected: complaint is in {locked.get_status_display()} stage.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        ComplaintProgressUpdate.objects.create(
            complaint=locked,
            author=request.user,
            notes=notes,
        )
        ComplaintAuditLog.objects.create(
            complaint=locked,
            action=ComplaintAuditLog.Action.PROGRESS_UPDATED,
            performed_by=request.user,
            from_status=locked.status,
            to_status=locked.status,
            responsible_office="TEHSILDAR",
            assignment_route=locked.assignment_route,
            assigned_officer=request.user,
            internal_note=f"Progress Update: {notes}",
            public_note="Progress update recorded by field investigation officer.",
        )

    messages.success(request, "Progress update recorded successfully.")
    return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)


@role_required(User.Role.TEHSILDAR)
@require_POST
def tehsildar_submit_report(request, complaint_id):
    """Atomically submit or resubmit an investigation report for a complaint."""
    complaint_obj = get_object_or_404(Complaint, id=complaint_id)
    user = request.user

    # Pre-check authorization
    if not _tehsildar_currently_assigned(user, complaint_obj):
        raise PermissionDenied("This complaint is not currently assigned to your authorized tehsil jurisdiction.")

    form = InvestigationReportForm(request.POST, request.FILES)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Report submission failed: {err_msg}")
        return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

    findings = form.cleaned_data["findings"]
    summary = form.cleaned_data["summary"]
    attachment = form.cleaned_data.get("attachment")

    with transaction.atomic():
        locked = Complaint.objects.select_for_update().get(id=complaint_id)

        # 1. Recheck assignment and tehsil jurisdiction inside row lock
        if not _tehsildar_currently_assigned(user, locked):
            messages.error(request, "Submission rejected: complaint assignment or tehsil jurisdiction is no longer valid for your account.")
            return redirect("tehsildar_dashboard")

        # 3. Recheck workflow stage
        if locked.status in (Complaint.Status.PENDING_AC_REVIEW, Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_DC_REVIEW):
            messages.error(request, "An investigation report has already been submitted and is currently awaiting review.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        if locked.status in (Complaint.Status.RESOLVED, Complaint.Status.REJECTED) or locked.is_officially_resolved:
            messages.error(request, "Submission rejected: closed or terminal complaints cannot receive report submissions.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        allowed_submission_statuses = (
            Complaint.Status.IN_PROGRESS,
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            Complaint.Status.RETURNED_FOR_ACTION,
            Complaint.Status.INVESTIGATION_RETURNED,
        )
        if locked.status not in allowed_submission_statuses:
            messages.error(request, f"Submission rejected: complaint is in {locked.get_status_display()} stage.")
            return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)

        # Determine version
        latest_report = locked.investigation_reports.order_by("-version").first()
        next_version = (latest_report.version + 1) if latest_report else 1

        # Create report version
        attachment_display_name = ""
        if attachment:
            raw_att_name = getattr(attachment, "original_filename", None) or os.path.basename(attachment.name)
            attachment_display_name = sanitize_original_filename(raw_att_name)
        report = InvestigationReport.objects.create(
            complaint=locked,
            version=next_version,
            findings=findings,
            summary=summary,
            status=InvestigationReport.Status.SUBMITTED,
            submitted_by=user,
            attachment=attachment,
            attachment_filename=attachment_display_name,
        )

        prev_status = locked.status
        locked.current_report = report
        is_direct = (locked.assignment_route == Complaint.AssignmentRoute.DIRECT)

        if is_direct:
            locked.status = Complaint.Status.PENDING_DC_REVIEW
            locked.responsible_office = Complaint.ResponsibleOffice.DC
            locked.resolution_report = f"{findings}\n\nActions Taken / Recommendation:\n{summary}"
            locked.resolution_submitted_at = timezone.now()
            locked.public_status_note = "Investigation report submitted directly to Deputy Commissioner for review."
            locked.save()

            is_resubmission = next_version > 1
            note_text = (
                f"Revised investigation report (v{next_version}) submitted directly to DC by Tehsildar {user.full_name} ({user.tehsil or 'Tehsildar'})."
                if is_resubmission
                else f"Investigation report (v{next_version}) submitted directly to DC by Tehsildar {user.full_name} ({user.tehsil or 'Tehsildar'})."
            )
            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.REPORT_SUBMITTED,
                performed_by=user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="DC",
                assignment_route="DIRECT",
                assigned_officer=user,
                internal_note=note_text,
                public_note="Investigation report submitted directly to Deputy Commissioner for review.",
            )

            for dc_user in User.objects.filter(role=User.Role.DC, is_active=True, is_archived=False):
                PortalNotification.objects.create(
                    recipient=dc_user,
                    complaint=locked,
                    title=f"Direct Report Submitted: {locked.reference_no}",
                    message=f"Tehsildar {user.full_name} has submitted an investigation report directly to you for complaint {locked.reference_no} ('{locked.subject}').",
                )

            messages.success(
                request,
                f"Investigation report (v{next_version}) submitted successfully directly to Deputy Commissioner. Awaiting DC review.",
            )
        else:
            locked.status = Complaint.Status.PENDING_AC_REVIEW
            locked.responsible_office = Complaint.ResponsibleOffice.AC
            locked.resolution_report = f"{findings}\n\nActions Taken / Recommendation:\n{summary}"
            locked.resolution_submitted_at = timezone.now()
            locked.public_status_note = "Investigation report submitted for review."
            locked.save()

            is_resubmission = next_version > 1
            note_text = (
                f"Revised investigation report (v{next_version}) submitted by Tehsildar {user.full_name} ({user.tehsil or 'Tehsildar'})."
                if is_resubmission
                else f"Investigation report (v{next_version}) submitted by Tehsildar {user.full_name} ({user.tehsil or 'Tehsildar'})."
            )
            ComplaintAuditLog.objects.create(
                complaint=locked,
                action=ComplaintAuditLog.Action.REPORT_SUBMITTED,
                performed_by=user,
                from_status=prev_status,
                to_status=locked.status,
                responsible_office="AC",
                assignment_route="AC",
                assigned_officer=user,
                internal_note=note_text,
                public_note="Investigation report submitted for review.",
            )

            ac_recipients = []
            if locked.assigned_ac and locked.assigned_ac.is_active and not locked.assigned_ac.is_archived:
                ac_recipients.append(locked.assigned_ac)
            elif locked.ac:
                clean_tehsil = locked.ac.name.replace("AC ", "").strip()
                ac_recipients.extend(
                    User.objects.filter(
                        role=User.Role.AC,
                        is_active=True,
                        is_archived=False,
                    ).filter(
                        Q(tehsil=locked.ac.name) | Q(tehsil=clean_tehsil) | Q(tehsil=f"AC {clean_tehsil}")
                    )
                )

            for ac_officer in set(ac_recipients):
                PortalNotification.objects.create(
                    recipient=ac_officer,
                    complaint=locked,
                    title=f"Report Submitted: {locked.reference_no}",
                    message=f"Tehsildar {user.full_name} has submitted an investigation report for complaint {locked.reference_no} ('{locked.subject}') for your review.",
                )

            messages.success(
                request,
                f"Investigation report (v{next_version}) submitted successfully for Complaint {complaint_obj.reference_no}. Awaiting AC review.",
            )
        return redirect("tehsildar_complaint_detail", complaint_id=complaint_id)


# ---------------------------------------------------------------------------
# Private file access: citizen complaint attachments & investigation evidence
# ---------------------------------------------------------------------------

_UNSAFE_FILENAME_CHARS = re.compile(r"[\x00-\x1f\x7f\"\\/]")


def _account_may_access_private_files(user) -> bool:
    return bool(
        user.is_authenticated
        and user.is_active
        and not getattr(user, "is_archived", False)
    )


def _ac_user_covers_complaint(user, complaint_obj) -> bool:
    """Delegate AC supervisory file/complaint access to canonical DB-backed jurisdiction check."""
    return ac_covers_complaint(user, complaint_obj)


def _resolve_recognized_user_tehsil(user) -> str:
    """Return user's configured Tehsil name if non-empty and backed by a recognized Tehsil record."""
    raw_tehsil = (getattr(user, "tehsil", "") or "").strip()
    if not raw_tehsil:
        return ""
    if not Tehsil.objects.filter(name=raw_tehsil).exists():
        return ""
    return raw_tehsil


def _complaint_effective_tehsil(complaint_obj) -> str:
    """Return the complaint's authoritative Tehsil name (preferring tehsil_ref over legacy tehsil text)."""
    if getattr(complaint_obj, "tehsil_ref_id", None) and complaint_obj.tehsil_ref:
        return (complaint_obj.tehsil_ref.name or "").strip()
    return (getattr(complaint_obj, "tehsil", "") or "").strip()


def _tehsildar_currently_assigned(user, complaint_obj) -> bool:
    """Authorize a Tehsildar only when authenticated, active, non-archived, holding TEHSILDAR role,
    currently assigned to the complaint, and matched against a non-empty recognized Tehsil.
    A former assignment or authorship of an earlier report never grants access."""
    if not _account_may_access_private_files(user):
        return False
    if getattr(user, "role", None) != User.Role.TEHSILDAR:
        return False
    if complaint_obj.assigned_tehsildar_id != user.id:
        return False
    user_tehsil = _resolve_recognized_user_tehsil(user)
    if not user_tehsil:
        return False
    complaint_tehsil = _complaint_effective_tehsil(complaint_obj)
    return bool(complaint_tehsil and complaint_tehsil == user_tehsil)


def can_download_complaint_attachment(user, complaint_obj) -> bool:
    """Citizen supporting attachment: owner citizen, DC, Super Admin (only in unassigned initial
    intake), current AC (Through-AC route), or currently assigned in-jurisdiction Tehsildar."""
    if not _account_may_access_private_files(user):
        return False
    if user.role == User.Role.DC:
        return True
    if user.role == User.Role.SUPER_ADMIN:
        return is_complaint_in_initial_intake(complaint_obj)
    if user.role == User.Role.CITIZEN:
        return complaint_obj.citizen_id == user.id
    if user.role == User.Role.AC:
        return _ac_user_covers_complaint(user, complaint_obj)
    if user.role == User.Role.TEHSILDAR:
        return _tehsildar_currently_assigned(user, complaint_obj)
    return False


def can_download_investigation_evidence(user, report) -> bool:
    """Raw investigation evidence: DC, authorized AC, or currently assigned Tehsildar only.
    Citizens and Super Admin are never permitted."""
    if not _account_may_access_private_files(user):
        return False
    complaint_obj = report.complaint
    if user.role == User.Role.DC:
        return True
    if user.role == User.Role.AC:
        return _ac_user_covers_complaint(user, complaint_obj)
    if user.role == User.Role.TEHSILDAR:
        return _tehsildar_currently_assigned(user, complaint_obj)
    return False


def _private_file_response(field_file, download_name=""):
    """Stream a private upload strictly from PRIVATE_MEDIA_ROOT as an attachment."""
    name = getattr(field_file, "name", "") or ""
    if not name or ".." in name.replace("\\", "/").split("/"):
        raise Http404("Attachment file not found.")
    storage = field_file.storage
    if not storage.exists(name):
        raise Http404("Attachment file not found.")
    try:
        handle = storage.open(name, "rb")
    except FileNotFoundError as exc:
        raise Http404("Attachment file not found.") from exc

    content_type, _ = mimetypes.guess_type(name)
    filename = _UNSAFE_FILENAME_CHARS.sub("", os.path.basename(download_name or name)).strip() or "attachment"
    response = FileResponse(
        handle,
        as_attachment=True,
        filename=filename,
        content_type=content_type or "application/octet-stream",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, private"
    return response


@login_required
def complaint_attachment_download(request, complaint_id):
    """Download the supporting attachment submitted by the citizen."""
    complaint_obj = get_object_or_404(
        Complaint.objects.select_related("ac", "tehsil_ref"), id=complaint_id
    )
    if not can_download_complaint_attachment(request.user, complaint_obj):
        return HttpResponseForbidden("Access denied: You do not have permission to view or download this attachment.")
    if not complaint_obj.attachment:
        raise Http404("No supporting attachment found for this complaint.")
    return _private_file_response(complaint_obj.attachment, complaint_obj.attachment_filename)


@login_required
def portal_notifications_api(request):
    """Return latest notifications and unread count for current user."""
    notifs = PortalNotification.objects.filter(recipient=request.user).order_by("-created_at", "-id")[:15]
    unread_count = PortalNotification.objects.filter(recipient=request.user, is_read=False).count()
    data = [
        {
            "id": n.id,
            "title": n.title,
            "message": n.message,
            "complaint_ref": n.complaint.reference_no if n.complaint else "",
            "complaint_id": n.complaint_id,
            "created_at": format_pkt_datetime(n.created_at, include_seconds=False),
            "created_at_iso": to_utc_iso(n.created_at),
            "is_read": n.is_read,
        }
        for n in notifs
    ]
    return JsonResponse({"unread_count": unread_count, "notifications": data})


@login_required
@require_POST
def portal_notification_mark_read(request, notification_id):
    """Mark a portal notification as read."""
    notif = get_object_or_404(PortalNotification, id=notification_id, recipient=request.user)
    notif.is_read = True
    notif.save(update_fields=["is_read"])
    return JsonResponse({"status": "ok"})


@login_required
def investigation_evidence_download(request, report_id):
    """Server-side protected download endpoint for investigation report attachments."""
    report = get_object_or_404(
        InvestigationReport.objects.select_related(
            "complaint", "complaint__ac", "complaint__tehsil_ref", "complaint__assigned_tehsildar"
        ),
        id=report_id,
    )
    if not can_download_investigation_evidence(request.user, report):
        return HttpResponseForbidden("Access denied: You do not have permission to view or download this evidence attachment.")
    if not report.attachment:
        raise Http404("This report does not contain an evidence attachment.")
    return _private_file_response(report.attachment, report.attachment_filename)


@login_required
def protected_media_evidence_redirect(request, filepath):
    """Intercept legacy /media/investigation_evidence/... links and enforce permissions."""
    return _serve_private_upload_by_name(request, f"investigation_evidence/{filepath}")


@login_required
def protected_media_attachment_redirect(request, filepath):
    """Intercept legacy /media/complaint_attachments/... links and enforce permissions."""
    return _serve_private_upload_by_name(request, f"complaint_attachments/{filepath}")


@login_required
def protected_private_file(request, filepath):
    """Serve PRIVATE_MEDIA_URL (/protected-files/...) through the object-level permission checks."""
    return _serve_private_upload_by_name(request, filepath)


def _serve_private_upload_by_name(request, name):
    """Resolve a stored file name to its owning record (exact match) and delegate to the
    permission-checked download view. Unknown names return 404."""
    if ".." in name.replace("\\", "/").split("/"):
        raise Http404("File not found.")
    if name.startswith("complaint_attachments/"):
        complaint_obj = Complaint.objects.filter(attachment=name).only("id").first()
        if complaint_obj:
            return complaint_attachment_download(request, complaint_obj.id)
    elif name.startswith("investigation_evidence/"):
        report = InvestigationReport.objects.filter(attachment=name).only("id").first()
        if report:
            return investigation_evidence_download(request, report.id)
    elif name.startswith("overseas_nicop_docs/"):
        doc = OverseasVerificationDocument.objects.filter(file=name).only("id").first()
        if doc:
            return overseas_verification_document_download(request, doc.id)
    raise Http404("File not found.")


# ---------------------------------------------------------------------------
# Super-Admin: Officer Account Management
# ---------------------------------------------------------------------------

DELETE_BLOCKED_HISTORY_MESSAGE = (
    "This officer has complaint history and cannot be permanently deleted. "
    "Use Archive Officer to preserve their records."
)


ORDERED_STAFF_ROLES = (
    (User.Role.DC, "Deputy Commissioner"),
    (User.Role.AC, "Assistant Commissioner"),
    (User.Role.TEHSILDAR, "Tehsildar"),
    (User.Role.SUPER_ADMIN, "Super Administrator"),
)

STAFF_ACCOUNT_ROLES = tuple(role for role, _ in ORDERED_STAFF_ROLES)


def _serialize_recent_audit_log(log):
    """Serialize an AdminAuditLog record with preserved snapshots and UTC/PKT timestamps."""
    subject_name = log.subject_name_snapshot or (log.subject.full_name if log.subject else "Unknown Officer")
    subject_cnic = log.subject_cnic_snapshot or (log.subject.cnic if log.subject else "")
    actor_name = log.performed_by_name_snapshot or (log.performed_by.full_name if log.performed_by else "System")
    if log.subject_id is None:
        subject_state = "deleted"
    elif getattr(log.subject, "is_archived", False):
        subject_state = "archived"
    elif not getattr(log.subject, "is_active", True):
        subject_state = "deactivated"
    else:
        subject_state = "active"

    return {
        "id": log.id,
        "event": log.event,
        "event_label": log.get_event_display(),
        "subject_name": subject_name,
        "subject_cnic": subject_cnic,
        "subject_state": subject_state,
        "performed_by_name": actor_name,
        "timestamp_iso": to_utc_iso(log.timestamp),
        "timestamp_pkt": format_pkt_datetime(log.timestamp, include_seconds=False),
    }


def get_admin_overview_statistics():
    """Shared backend logic for Super Administration Overview statistics and recent activity."""
    staff_qs = User.objects.filter(role__in=STAFF_ACCOUNT_ROLES)

    agg = staff_qs.aggregate(
        total_staff_accounts=Count("id"),
        active_accounts=Count("id", filter=Q(is_archived=False, is_active=True)),
        deactivated_accounts=Count("id", filter=Q(is_archived=False, is_active=False)),
        archived_accounts=Count("id", filter=Q(is_archived=True)),
    )

    total_staff_accounts = int(agg.get("total_staff_accounts") or 0)
    active_accounts = int(agg.get("active_accounts") or 0)
    deactivated_accounts = int(agg.get("deactivated_accounts") or 0)
    archived_accounts = int(agg.get("archived_accounts") or 0)

    by_role_map = {
        row["role"]: row
        for row in (
            staff_qs.values("role").annotate(
                total=Count("id"),
                active=Count("id", filter=Q(is_archived=False, is_active=True)),
                deactivated=Count("id", filter=Q(is_archived=False, is_active=False)),
                archived=Count("id", filter=Q(is_archived=True)),
            )
        )
    }

    role_summary = []
    for role_code, role_label in ORDERED_STAFF_ROLES:
        row = by_role_map.get(role_code, {})
        role_summary.append(
            {
                "role": role_code,
                "label": role_label,
                "total": int(row.get("total") or 0),
                "active": int(row.get("active") or 0),
                "deactivated": int(row.get("deactivated") or 0),
                "archived": int(row.get("archived") or 0),
            }
        )

    total_acs = AssistantCommissioner.objects.count()
    active_acs = AssistantCommissioner.objects.filter(is_active=True).count()
    total_tehsils = Tehsil.objects.count()
    active_tehsils = Tehsil.objects.filter(is_active=True).count()

    available_categories = ComplaintCategory.objects.filter(is_active=True).count()
    total_categories = ComplaintCategory.objects.count()
    available_departments = Department.objects.filter(is_active=True).count()
    total_departments = Department.objects.count()

    recent_audit_qs = list(
        AdminAuditLog.objects.select_related("subject", "performed_by")
        .order_by("-timestamp", "-id")[:10]
    )
    now_utc = timezone.now()

    return {
        "total_staff_accounts": total_staff_accounts,
        "active_accounts": active_accounts,
        "deactivated_accounts": deactivated_accounts,
        "archived_accounts": archived_accounts,
        "role_summary": role_summary,
        "total_acs": total_acs,
        "active_acs": active_acs,
        "total_tehsils": total_tehsils,
        "active_tehsils": active_tehsils,
        "available_categories": available_categories,
        "total_categories": total_categories,
        "available_departments": available_departments,
        "total_departments": total_departments,
        "recent_audit": recent_audit_qs,
        "recent_audit_serialized": [_serialize_recent_audit_log(log) for log in recent_audit_qs],
        "generated_at_iso": to_utc_iso(now_utc),
        "generated_at_pkt": format_pkt_datetime(now_utc, include_seconds=False),
    }


@never_cache
@super_admin_required
def portal_admin_dashboard(request):
    """Super Admin Overview: staff account counts, ordered role breakdown, config counts, and recent audit activity."""
    stats = get_admin_overview_statistics()
    return render(
        request,
        "staff/admin_overview.html",
        {
            "officer": request.user,
            **stats,
        },
    )


@never_cache
@super_admin_required
@require_GET
def portal_admin_overview_stats_api(request):
    """Lightweight JSON endpoint for ~60s background refresh on /portal-admin/."""
    stats = get_admin_overview_statistics()
    response = JsonResponse(
        {
            "ok": True,
            "total_staff_accounts": stats["total_staff_accounts"],
            "active_accounts": stats["active_accounts"],
            "deactivated_accounts": stats["deactivated_accounts"],
            "archived_accounts": stats["archived_accounts"],
            "role_summary": stats["role_summary"],
            "total_acs": stats["total_acs"],
            "active_acs": stats["active_acs"],
            "total_tehsils": stats["total_tehsils"],
            "active_tehsils": stats["active_tehsils"],
            "available_categories": stats["available_categories"],
            "total_categories": stats["total_categories"],
            "available_departments": stats["available_departments"],
            "total_departments": stats["total_departments"],
            "recent_audit": stats["recent_audit_serialized"],
            "generated_at_iso": stats["generated_at_iso"],
            "generated_at_pkt": stats["generated_at_pkt"],
        }
    )
    response["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0, private"
    response["Pragma"] = "no-cache"
    return response


def _open_complaints_queryset():
    """Return all complaints that are still open (neither officially resolved by DC nor rejected)."""
    return Complaint.objects.exclude(
        Q(status=Complaint.Status.RESOLVED, dc_approved=True)
        | Q(status=Complaint.Status.REJECTED)
    )


def _get_officer_open_assignments(officer: User) -> dict:
    """Return outstanding open complaints linked to an officer and a reassignment explanation."""
    qs = (
        _open_complaints_queryset()
        .filter(
            Q(assigned_ac=officer)
            | Q(assigned_tehsildar=officer)
            | Q(assigned_officer=officer)
            | Q(
                investigation_reports__submitted_by=officer,
                investigation_reports__status=InvestigationReport.Status.SUBMITTED,
            )
        )
        .order_by("-created_at")
        .distinct()
    )
    count = qs.count()
    sample_rows = list(
        qs.values(
            "reference_no",
            "status",
            "assigned_ac_id",
            "assigned_tehsildar_id",
            "assigned_officer_id",
        )[:5]
    )
    refs = [row["reference_no"] for row in sample_rows]
    status_labels = dict(Complaint.Status.choices)

    formatted_items = []
    needs_dc_reassign = False
    needs_ac_reassign = False
    for row in sample_rows:
        roles = []
        if row["assigned_ac_id"] == officer.id:
            roles.append("AC assignment")
            needs_dc_reassign = True
        if row["assigned_tehsildar_id"] == officer.id:
            roles.append("Tehsildar investigation")
            needs_ac_reassign = True
        if row["assigned_officer_id"] == officer.id and not roles:
            roles.append("Designated officer")
            needs_dc_reassign = True
        if not roles:
            roles.append("Pending report review")
        st_label = status_labels.get(row["status"], row["status"])
        formatted_items.append(f"{row['reference_no']} [{', '.join(roles)} — {st_label}]")

    explanation = ""
    if count > 0:
        more_suffix = f" and {count - len(formatted_items)} more" if count > len(formatted_items) else ""
        if needs_dc_reassign and needs_ac_reassign:
            workflow_hint = (
                "Reassign AC-level cases from the DC dashboard and Tehsildar cases from the AC dashboard "
                "(or complete official DC closure) before archiving this officer."
            )
        elif needs_ac_reassign:
            workflow_hint = (
                "Reassign these complaints to an active Tehsildar through the Assistant Commissioner workflow "
                "(or complete official DC closure) before archiving this officer."
            )
        else:
            workflow_hint = (
                "Reassign these complaints to an active officer through the Deputy Commissioner workflow "
                "(or complete official DC closure) before archiving this officer."
            )
        explanation = (
            f"Cannot archive {officer.full_name}: {count} open complaint(s) still require action or reassignment "
            f"({'; '.join(formatted_items)}{more_suffix}). {workflow_hint}"
        )

    return {
        "count": count,
        "refs": refs,
        "explanation": explanation,
    }


def _get_officer_operational_history(officer: User) -> dict:
    """Check whether an officer has any operational records requiring permanent identity retention.

    Note: Administrative account audit entries (AdminAuditLog) are stored independently with
    name/CNIC snapshots and on_delete=SET_NULL, so account creation/lifecycle audit logs
    alone do NOT block deleting an otherwise unused officer account.
    """
    has_complaint_link = Complaint.objects.filter(
        Q(assigned_ac=officer)
        | Q(assigned_tehsildar=officer)
        | Q(assigned_officer=officer)
        | Q(citizen=officer)
    ).exists()
    has_progress_updates = ComplaintProgressUpdate.objects.filter(author=officer).exists()
    has_investigation_reports = InvestigationReport.objects.filter(
        Q(submitted_by=officer)
        | Q(reviewed_by=officer)
        | Q(ac_reviewed_by=officer)
        | Q(dc_reviewed_by=officer)
    ).exists()
    has_complaint_audit_activity = ComplaintAuditLog.objects.filter(
        Q(performed_by=officer) | Q(assigned_officer=officer)
    ).exists()
    has_admin_log_entries = LogEntry.objects.filter(user_id=officer.id).exists()

    has_history = (
        has_complaint_link
        or has_progress_updates
        or has_investigation_reports
        or has_complaint_audit_activity
        or has_admin_log_entries
    )
    return {
        "has_history": has_history,
        "has_complaint_link": has_complaint_link,
        "has_progress_updates": has_progress_updates,
        "has_investigation_reports": has_investigation_reports,
        "has_complaint_audit_activity": has_complaint_audit_activity,
        "has_admin_log_entries": has_admin_log_entries,
    }


def _attach_officer_display_metadata(officers_list):
    """Attach structured jurisdiction display labels, open-assignment summaries, and history flags to officer rows."""
    if not officers_list:
        return officers_list

    acs = AssistantCommissioner.objects.prefetch_related(
        Prefetch("tehsils", queryset=Tehsil.objects.filter(is_active=True).order_by("name"))
    ).order_by("name")
    ac_map = {ac.name.strip().lower(): ac for ac in acs}
    tehsils = Tehsil.objects.select_related("ac").order_by("name")
    tehsil_map = {t.name.strip().lower(): t for t in tehsils}

    officer_ids = [o.id for o in officers_list]
    open_complaints = (
        _open_complaints_queryset()
        .filter(
            Q(assigned_ac_id__in=officer_ids)
            | Q(assigned_tehsildar_id__in=officer_ids)
            | Q(assigned_officer_id__in=officer_ids)
        )
        .values("id", "reference_no", "assigned_ac_id", "assigned_tehsildar_id", "assigned_officer_id")
        .order_by("-created_at")
    )

    refs_by_officer = {oid: [] for oid in officer_ids}
    seen_by_officer = {oid: set() for oid in officer_ids}
    for row in open_complaints:
        cid = row["id"]
        ref = row["reference_no"]
        for field_name in ("assigned_ac_id", "assigned_tehsildar_id", "assigned_officer_id"):
            oid = row[field_name]
            if oid in seen_by_officer and cid not in seen_by_officer[oid]:
                seen_by_officer[oid].add(cid)
                refs_by_officer[oid].append(ref)

    pending_report_rows = (
        InvestigationReport.objects.filter(
            submitted_by_id__in=officer_ids,
            status=InvestigationReport.Status.SUBMITTED,
            complaint__in=_open_complaints_queryset(),
        )
        .values("submitted_by_id", "complaint_id", "complaint__reference_no")
    )
    for row in pending_report_rows:
        oid = row["submitted_by_id"]
        cid = row["complaint_id"]
        ref = row["complaint__reference_no"]
        if oid in seen_by_officer and cid not in seen_by_officer[oid]:
            seen_by_officer[oid].add(cid)
            refs_by_officer[oid].append(ref)

    # Bulk check operational history across the displayed page of officers
    history_ids = set()
    for row in Complaint.objects.filter(
        Q(assigned_ac_id__in=officer_ids)
        | Q(assigned_tehsildar_id__in=officer_ids)
        | Q(assigned_officer_id__in=officer_ids)
        | Q(citizen_id__in=officer_ids)
    ).values("assigned_ac_id", "assigned_tehsildar_id", "assigned_officer_id", "citizen_id"):
        for k in ("assigned_ac_id", "assigned_tehsildar_id", "assigned_officer_id", "citizen_id"):
            if row[k] in refs_by_officer:
                history_ids.add(row[k])

    history_ids.update(
        ComplaintProgressUpdate.objects.filter(author_id__in=officer_ids).values_list("author_id", flat=True)
    )
    for row in InvestigationReport.objects.filter(
        Q(submitted_by_id__in=officer_ids)
        | Q(reviewed_by_id__in=officer_ids)
        | Q(ac_reviewed_by_id__in=officer_ids)
        | Q(dc_reviewed_by_id__in=officer_ids)
    ).values("submitted_by_id", "reviewed_by_id", "ac_reviewed_by_id", "dc_reviewed_by_id"):
        for k in ("submitted_by_id", "reviewed_by_id", "ac_reviewed_by_id", "dc_reviewed_by_id"):
            if row[k] in refs_by_officer:
                history_ids.add(row[k])

    for row in ComplaintAuditLog.objects.filter(
        Q(performed_by_id__in=officer_ids) | Q(assigned_officer_id__in=officer_ids)
    ).values("performed_by_id", "assigned_officer_id"):
        for k in ("performed_by_id", "assigned_officer_id"):
            if row[k] in refs_by_officer:
                history_ids.add(row[k])

    history_ids.update(
        LogEntry.objects.filter(user_id__in=officer_ids).values_list("user_id", flat=True)
    )

    mfa_meta_map = build_staff_two_factor_metadata_map(officer_ids)

    for off in officers_list:
        raw_j = (off.tehsil or "").strip()
        j_key = raw_j.lower()

        if off.role == User.Role.DC:
            off.jurisdiction_primary = "District Mirpur"
            off.jurisdiction_secondary = "District-wide"
        elif off.role == User.Role.SUPER_ADMIN:
            off.jurisdiction_primary = "District Mirpur"
            off.jurisdiction_secondary = "Portal Administration"
        elif off.role == User.Role.AC:
            ac_obj = ac_map.get(j_key) or ac_map.get(j_key.replace("ac ", "").strip())
            if ac_obj:
                covered = [t.name for t in ac_obj.tehsils.all()]
                off.jurisdiction_primary = f"AC {ac_obj.name}"
                off.jurisdiction_secondary = f"Tehsils: {', '.join(covered)}" if covered else "No active tehsils"
            else:
                off.jurisdiction_primary = raw_j or "Unassigned"
                off.jurisdiction_secondary = ""
        elif off.role == User.Role.TEHSILDAR:
            t_obj = tehsil_map.get(j_key) or tehsil_map.get(j_key.replace("tehsil ", "").strip())
            if t_obj:
                off.jurisdiction_primary = f"Tehsil {t_obj.name}"
                off.jurisdiction_secondary = f"AC {t_obj.ac.name}"
            else:
                off.jurisdiction_primary = raw_j or "Unassigned"
                off.jurisdiction_secondary = ""
        else:
            off.jurisdiction_primary = raw_j or "District Mirpur"
            off.jurisdiction_secondary = ""

        all_refs = refs_by_officer.get(off.id, [])
        off.open_assignments_count = len(all_refs)
        off.open_assignment_refs = all_refs[:5]
        off.open_assignment_refs_csv = ", ".join(all_refs[:5])
        off.has_operational_history = off.id in history_ids

        mfa_meta = mfa_meta_map.get(off.id, {})
        off.mfa_is_enrolled = mfa_meta.get("is_enrolled", False)
        off.mfa_is_authorized = mfa_meta.get("is_authorized", False)
        off.mfa_needs_enrollment = mfa_meta.get("needs_enrollment", True)
        off.mfa_reset_required = mfa_meta.get("reset_required", False)
        off.mfa_status_code = mfa_meta.get("status_code", "not_authorized")
        off.mfa_status_label = mfa_meta.get("status_label", "Needs Enrollment")

    return officers_list


@super_admin_required
def officers_management_view(request):
    """Super Admin Officer Account Management: provision, search, filter, paginate, and manage officers."""
    q = request.GET.get("q", "").strip()
    filter_role = request.GET.get("role", "").strip()
    filter_status = request.GET.get("status", "").strip().lower()
    filter_jurisdiction = request.GET.get("jurisdiction", "").strip() or request.GET.get("tehsil", "").strip()

    all_officers_qs = User.objects.exclude(role=User.Role.CITIZEN).order_by("-created_at", "-id")
    default_officers_qs = all_officers_qs.filter(is_archived=False)
    total_officers_count = default_officers_qs.count()
    archived_officers_count = all_officers_qs.filter(is_archived=True).count()

    if filter_status == "":
        officers_qs = default_officers_qs
    elif filter_status == "active":
        officers_qs = default_officers_qs.filter(is_active=True)
    elif filter_status == "inactive":
        officers_qs = default_officers_qs.filter(is_active=False)
    elif filter_status == "archived":
        officers_qs = all_officers_qs.filter(is_archived=True)
    else:
        officers_qs = all_officers_qs.none()

    if q:
        search_q = Q(full_name__icontains=q) | Q(cnic__icontains=q) | Q(email__icontains=q)
        if re.fullmatch(r"[\d\s\-]+", q):
            q_digits = re.sub(r"\D", "", q)
            if q_digits:
                search_q = search_q | Q(cnic__icontains=q_digits)
        officers_qs = officers_qs.filter(search_q)

    valid_staff_roles = {
        User.Role.DC,
        User.Role.AC,
        User.Role.TEHSILDAR,
        User.Role.SUPER_ADMIN,
    }
    if filter_role:
        if filter_role in valid_staff_roles:
            officers_qs = officers_qs.filter(role=filter_role)
        else:
            officers_qs = officers_qs.none()

    if filter_jurisdiction:
        officers_qs = officers_qs.filter(tehsil__iexact=filter_jurisdiction)

    if request.method == "POST":
        create_form = OfficerCreateForm(request.POST)
        if create_form.is_valid():
            with transaction.atomic():
                officer = create_form.save()
                AdminAuditLog.objects.create(
                    subject=officer,
                    subject_name_snapshot=officer.full_name,
                    subject_cnic_snapshot=officer.cnic,
                    performed_by=request.user,
                    performed_by_name_snapshot=request.user.full_name,
                    event=AdminAuditLog.Event.ACCOUNT_CREATED,
                    to_value=(
                        f"Role: {officer.get_role_display()}, "
                        f"Jurisdiction: {officer.tehsil or 'District Mirpur'}"
                    ),
                    note=f"Officer account provisioned by Super Administrator {request.user.full_name}.",
                )
            messages.success(
                request,
                f"Officer account for {officer.full_name} ({officer.get_role_display()}) created successfully.",
            )
            return redirect("officers_management")
    else:
        create_form = OfficerCreateForm()

    filtered_count = officers_qs.count()
    paginator = Paginator(officers_qs, 10)
    page_obj = paginator.get_page(request.GET.get("page"))
    officers_page = _attach_officer_display_metadata(list(page_obj.object_list))
    page_obj.object_list = officers_page

    filter_params = {}
    if q:
        filter_params["q"] = q
    if filter_role:
        filter_params["role"] = filter_role
    if filter_status:
        filter_params["status"] = filter_status
    if filter_jurisdiction:
        filter_params["jurisdiction"] = filter_jurisdiction
    filter_querystring = urlencode(filter_params)

    officer_role_choices = [
        ("", "All Roles"),
        (User.Role.DC, "Deputy Commissioner (DC)"),
        (User.Role.AC, "Assistant Commissioner (AC)"),
        (User.Role.TEHSILDAR, "Tehsildar"),
        (User.Role.SUPER_ADMIN, "Super Admin"),
    ]

    staff_login_url = request.build_absolute_uri(reverse("staff_login"))
    active_super_admins_count = default_officers_qs.filter(role=User.Role.SUPER_ADMIN, is_active=True).count()

    return render(
        request,
        "staff/officers.html",
        {
            "officer": request.user,
            "officers": page_obj,
            "page_obj": page_obj,
            "paginator": paginator,
            "filtered_count": filtered_count,
            "total_officers_count": total_officers_count,
            "archived_officers_count": archived_officers_count,
            "has_active_filters": bool(q or filter_role or filter_status or filter_jurisdiction),
            "filter_querystring": filter_querystring,
            "create_form": create_form,
            "q": q,
            "filter_role": filter_role,
            "filter_status": filter_status,
            "filter_jurisdiction": filter_jurisdiction,
            "officer_role_choices": officer_role_choices,
            "staff_login_url": staff_login_url,
            "hierarchy_data": get_administrative_hierarchy_data(),
            "active_super_admins_count": active_super_admins_count,
            "delete_blocked_history_message": DELETE_BLOCKED_HISTORY_MESSAGE,
        },
    )


@super_admin_required
def officer_edit_view(request, user_id):
    """Edit an officer's profile (name, role, phone, email, jurisdiction, status)."""
    officer = get_object_or_404(User, id=user_id)
    if officer.role == User.Role.CITIZEN:
        return HttpResponseForbidden("Cannot edit citizen accounts from the officer management page.")

    if request.method == "POST":
        with transaction.atomic():
            officer = get_object_or_404(User.objects.select_for_update(), id=user_id)
            if officer.role == User.Role.CITIZEN:
                return HttpResponseForbidden("Cannot edit citizen accounts from the officer management page.")

            prev_role = officer.role
            prev_tehsil = officer.tehsil
            prev_status = officer.is_active
            prev_email = (officer.email or "").strip().lower()
            prev_name = officer.full_name
            prev_phone = officer.phone
            submitted_active = request.POST.get("is_active") in {"on", "true", "True", "1"}

            if officer.is_archived and submitted_active:
                messages.error(
                    request,
                    "Archived officer accounts cannot be activated directly. Restore the account first (as Inactive), then activate it.",
                )
                return redirect("officer_edit", user_id=user_id)

            # Administrator self-protection checks before binding form
            if officer.id == request.user.id:
                submitted_role = (request.POST.get("role") or "").strip()
                if submitted_role and submitted_role != prev_role:
                    messages.error(request, "Officers cannot change their own administrative role.")
                    return redirect("officer_edit", user_id=user_id)
                if not submitted_active and prev_status:
                    messages.error(request, "You cannot deactivate your own administrative account.")
                    return redirect("officer_edit", user_id=user_id)

            form = OfficerEditForm(request.POST, instance=officer)
            if form.is_valid():
                if (
                    not form.cleaned_data.get("is_active")
                    and prev_role == User.Role.SUPER_ADMIN
                    and prev_status
                    and User.objects.filter(role=User.Role.SUPER_ADMIN, is_active=True, is_archived=False).exclude(id=officer.id).count() == 0
                ):
                    messages.error(request, "Cannot deactivate the only active Super Administrator account.")
                    return redirect("officer_edit", user_id=user_id)

                open_summary = _get_officer_open_assignments(officer)
                updated = form.save()

                role_changed = updated.role != prev_role
                jurisdiction_changed = updated.tehsil != prev_tehsil
                email_changed = (updated.email or "").strip().lower() != prev_email
                status_changed = updated.is_active != prev_status
                profile_changed = (updated.full_name != prev_name) or (updated.phone != prev_phone)

                impact_note = ""
                if open_summary["count"] > 0 and (
                    role_changed or jurisdiction_changed or (status_changed and not updated.is_active)
                ):
                    impact_note = (
                        f" {open_summary['count']} open complaint assignment(s) "
                        f"({', '.join(open_summary['refs'])}) preserved."
                    )

                any_specific_event = False
                if role_changed:
                    any_specific_event = True
                    AdminAuditLog.objects.create(
                        subject=updated,
                        subject_name_snapshot=updated.full_name,
                        subject_cnic_snapshot=updated.cnic,
                        performed_by=request.user,
                        performed_by_name_snapshot=request.user.full_name,
                        event=AdminAuditLog.Event.ROLE_CHANGED,
                        from_value=prev_role,
                        to_value=updated.role,
                        note=("Role updated by Super Administrator." + impact_note).strip(),
                    )
                if jurisdiction_changed:
                    any_specific_event = True
                    AdminAuditLog.objects.create(
                        subject=updated,
                        subject_name_snapshot=updated.full_name,
                        subject_cnic_snapshot=updated.cnic,
                        performed_by=request.user,
                        performed_by_name_snapshot=request.user.full_name,
                        event=AdminAuditLog.Event.JURISDICTION_CHANGED,
                        from_value=prev_tehsil or "District Mirpur",
                        to_value=updated.tehsil or "District Mirpur",
                        note=("Jurisdiction updated by Super Administrator." + impact_note).strip(),
                    )
                if email_changed:
                    any_specific_event = True
                    AdminAuditLog.objects.create(
                        subject=updated,
                        subject_name_snapshot=updated.full_name,
                        subject_cnic_snapshot=updated.cnic,
                        performed_by=request.user,
                        performed_by_name_snapshot=request.user.full_name,
                        event=AdminAuditLog.Event.EMAIL_CHANGED,
                        from_value=prev_email or "(unset)",
                        to_value=updated.email or "(unset)",
                    )
                if status_changed:
                    any_specific_event = True
                    AdminAuditLog.objects.create(
                        subject=updated,
                        subject_name_snapshot=updated.full_name,
                        subject_cnic_snapshot=updated.cnic,
                        performed_by=request.user,
                        performed_by_name_snapshot=request.user.full_name,
                        event=(
                            AdminAuditLog.Event.DEACTIVATED
                            if not updated.is_active
                            else AdminAuditLog.Event.REACTIVATED
                        ),
                        from_value="Active" if prev_status else "Inactive",
                        to_value="Inactive" if not updated.is_active else "Active",
                        note=(
                            ("Account deactivated by Super Administrator." + impact_note).strip()
                            if not updated.is_active
                            else "Account reactivated by Super Administrator."
                        ),
                    )
                if profile_changed or not any_specific_event:
                    AdminAuditLog.objects.create(
                        subject=updated,
                        subject_name_snapshot=updated.full_name,
                        subject_cnic_snapshot=updated.cnic,
                        performed_by=request.user,
                        performed_by_name_snapshot=request.user.full_name,
                        event=AdminAuditLog.Event.PROFILE_UPDATED,
                        note="Officer profile details updated.",
                    )

                if status_changed and not updated.is_active:
                    invalidate_user_sessions(updated.id)
                elif (role_changed or jurisdiction_changed) and updated.id != request.user.id:
                    invalidate_user_sessions(updated.id)

        if form.is_valid():
            messages.success(request, f"Officer {updated.full_name} updated successfully.")
            if open_summary["count"] > 0 and (
                role_changed or jurisdiction_changed or (status_changed and not updated.is_active)
            ):
                messages.warning(
                    request,
                    f"{updated.full_name} currently has {open_summary['count']} open complaint assignment(s) "
                    f"({', '.join(open_summary['refs'])}). Historical complaint records were preserved; "
                    "review or reassign active cases if needed.",
                )
            return redirect("officers_management")
    else:
        form = OfficerEditForm(instance=officer)

    open_summary = _get_officer_open_assignments(officer)
    is_self = officer.id == request.user.id
    is_last_super_admin = (
        officer.role == User.Role.SUPER_ADMIN
        and officer.is_active
        and not officer.is_archived
        and User.objects.filter(role=User.Role.SUPER_ADMIN, is_active=True, is_archived=False).exclude(id=officer.id).count() == 0
    )

    return render(
        request,
        "staff/officer_edit.html",
        {
            "officer": request.user,
            "edit_officer": officer,
            "form": form,
            "acs": AssistantCommissioner.objects.filter(is_active=True).order_by("name"),
            "tehsils": Tehsil.objects.filter(is_active=True).order_by("name"),
            "hierarchy_data": get_administrative_hierarchy_data(),
            "open_assignments_count": open_summary["count"],
            "open_assignment_refs": open_summary["refs"],
            "is_self": is_self,
            "is_last_super_admin": is_last_super_admin,
        },
    )


@super_admin_required
@require_POST
def officer_toggle_status_view(request, user_id):
    """Toggle officer active/inactive status. Archived officers must be restored first."""
    with transaction.atomic():
        officer = get_object_or_404(User.objects.select_for_update(), id=user_id)
        if officer.role == User.Role.CITIZEN:
            return HttpResponseForbidden("Cannot modify citizen accounts from the officer management page.")

        if officer.is_archived:
            messages.error(
                request,
                f"Officer {officer.full_name} is archived and cannot be activated directly. "
                "Restore the account first (as Inactive), then activate it.",
            )
            return redirect("officers_management")

        if officer.id == request.user.id:
            messages.error(request, "You cannot deactivate your own Super Administrator account.")
            return redirect("officers_management")

        if officer.is_active and officer.role == User.Role.SUPER_ADMIN:
            remaining_active = (
                User.objects.select_for_update()
                .filter(role=User.Role.SUPER_ADMIN, is_active=True, is_archived=False)
                .exclude(id=officer.id)
                .count()
            )
            if remaining_active == 0:
                messages.error(request, "Cannot deactivate the only active Super Administrator account.")
                return redirect("officers_management")

        open_summary = _get_officer_open_assignments(officer)
        prev_status = officer.is_active
        officer.is_active = not prev_status
        officer.save(update_fields=["is_active", "updated_at"])
        status_str = "activated" if officer.is_active else "deactivated"

        if not officer.is_active:
            invalidate_user_sessions(officer.id)

        audit_note = (
            f"Account deactivated by Super Administrator; {open_summary['count']} open complaint assignment(s) "
            f"({', '.join(open_summary['refs'])}) preserved."
            if (not officer.is_active and open_summary["count"] > 0)
            else f"Account {status_str} by Super Administrator."
        )

        AdminAuditLog.objects.create(
            subject=officer,
            subject_name_snapshot=officer.full_name,
            subject_cnic_snapshot=officer.cnic,
            performed_by=request.user,
            performed_by_name_snapshot=request.user.full_name,
            event=AdminAuditLog.Event.REACTIVATED if officer.is_active else AdminAuditLog.Event.DEACTIVATED,
            from_value="Active" if prev_status else "Inactive",
            to_value="Active" if officer.is_active else "Inactive",
            note=audit_note,
        )

    messages.success(request, f"Officer {officer.full_name} has been {status_str}.")
    if not officer.is_active and open_summary["count"] > 0:
        messages.warning(
            request,
            f"{officer.full_name} had {open_summary['count']} open complaint assignment(s) "
            f"({', '.join(open_summary['refs'])}). Complaint records and history were preserved; "
            "please review or reassign active cases.",
        )
    return redirect("officers_management")


@super_admin_required
@require_POST
def officer_archive_view(request, user_id):
    """Archive a transferred or retired officer account after verifying no outstanding work remains."""
    with transaction.atomic():
        officer = get_object_or_404(User.objects.select_for_update(), id=user_id)
        if officer.role == User.Role.CITIZEN:
            return HttpResponseForbidden("Cannot archive citizen accounts from the officer management page.")

        if officer.id == request.user.id:
            messages.error(request, "You cannot archive your own Super Administrator account.")
            return redirect("officers_management")

        if officer.is_archived:
            messages.info(request, f"Officer {officer.full_name} is already archived.")
            return redirect("officers_management")

        if (
            officer.role == User.Role.SUPER_ADMIN
            and officer.is_active
            and User.objects.filter(role=User.Role.SUPER_ADMIN, is_active=True, is_archived=False).exclude(id=officer.id).count() == 0
        ):
            messages.error(request, "Cannot archive the only active Super Administrator account.")
            return redirect("officers_management")

        # Recheck outstanding work inside row lock so concurrent assignments cannot be missed
        outstanding = _get_officer_open_assignments(officer)
        if outstanding["count"] > 0:
            messages.error(request, outstanding["explanation"])
            return redirect("officers_management")

        prev_state = "Active" if officer.is_active else "Inactive"
        officer.is_archived = True
        officer.is_active = False
        officer.archived_at = timezone.now()
        officer.archived_by = request.user
        officer.save(update_fields=["is_archived", "is_active", "archived_at", "archived_by", "updated_at"])

        invalidate_user_sessions(officer.id)

        AdminAuditLog.objects.create(
            subject=officer,
            subject_name_snapshot=officer.full_name,
            subject_cnic_snapshot=officer.cnic,
            performed_by=request.user,
            performed_by_name_snapshot=request.user.full_name,
            event=AdminAuditLog.Event.ARCHIVED,
            from_value=prev_state,
            to_value="Archived",
            note=(
                f"Officer account archived by Super Administrator {request.user.full_name}. "
                "Access stopped and historical records preserved."
            ),
        )

    messages.success(
        request,
        f"Officer {officer.full_name} ({officer.get_role_display()}) has been archived. "
        "Sign-in access has been revoked and all historical records remain preserved.",
    )
    return redirect("officers_management")


@super_admin_required
@require_POST
def officer_restore_view(request, user_id):
    """Restore an archived officer account to the normal officer list as Inactive."""
    with transaction.atomic():
        officer = get_object_or_404(User.objects.select_for_update(), id=user_id)
        if officer.role == User.Role.CITIZEN:
            return HttpResponseForbidden("Cannot restore citizen accounts from the officer management page.")

        if not officer.is_archived:
            messages.info(request, f"Officer {officer.full_name} is not archived.")
            return redirect("officers_management")

        officer.is_archived = False
        officer.is_active = False
        officer.archived_at = None
        officer.archived_by = None
        officer.save(update_fields=["is_archived", "is_active", "archived_at", "archived_by", "updated_at"])

        invalidate_user_sessions(officer.id)

        AdminAuditLog.objects.create(
            subject=officer,
            subject_name_snapshot=officer.full_name,
            subject_cnic_snapshot=officer.cnic,
            performed_by=request.user,
            performed_by_name_snapshot=request.user.full_name,
            event=AdminAuditLog.Event.RESTORED,
            from_value="Archived",
            to_value="Inactive",
            note=(
                f"Archived officer account restored to normal list as Inactive by {request.user.full_name}. "
                "A separate Activate action is required before sign-in."
            ),
        )

    messages.success(
        request,
        f"Officer {officer.full_name} ({officer.get_role_display()}) has been restored to the officer list as Inactive. "
        "Use Activate when ready to restore sign-in access.",
    )
    return redirect("officers_management")


@super_admin_required
@require_POST
def officer_delete_view(request, user_id):
    """Permanently delete an unused officer account after CNIC confirmation and operational history recheck."""
    with transaction.atomic():
        officer = get_object_or_404(User.objects.select_for_update(), id=user_id)
        if officer.role == User.Role.CITIZEN:
            return HttpResponseForbidden("Cannot delete citizen accounts from the officer management page.")

        if officer.id == request.user.id:
            messages.error(request, "You cannot permanently delete your own Super Administrator account.")
            return redirect("officers_management")

        if (
            officer.role == User.Role.SUPER_ADMIN
            and officer.is_active
            and not officer.is_archived
            and User.objects.filter(role=User.Role.SUPER_ADMIN, is_active=True, is_archived=False).exclude(id=officer.id).count() == 0
        ):
            messages.error(request, "Cannot delete the only active Super Administrator account.")
            return redirect("officers_management")

        # Recheck operational history inside row lock so a concurrent assignment cannot be missed
        history = _get_officer_operational_history(officer)
        if history["has_history"]:
            messages.error(request, DELETE_BLOCKED_HISTORY_MESSAGE)
            return redirect("officers_management")

        # Require typing the officer's CNIC (formatted XXXXX-XXXXXXX-X or 13 digits) to confirm
        raw_confirm = (request.POST.get("confirm_cnic") or "").strip()
        is_valid_format = bool(re.fullmatch(r"\d{13}|\d{5}-\d{7}-\d", raw_confirm))
        normalized_confirm = re.sub(r"\D", "", raw_confirm) if is_valid_format else ""
        if not is_valid_format or normalized_confirm != officer.cnic:
            messages.error(
                request,
                f"Permanent deletion cancelled: type {officer.full_name}'s exact CNIC ({officer.formatted_cnic}) to confirm deletion.",
            )
            return redirect("officers_management")

        deleted_id = officer.id
        deleted_name = officer.full_name
        deleted_cnic = officer.cnic
        deleted_role_label = officer.get_role_display()
        deleted_jurisdiction = officer.tehsil or "District Mirpur"
        prev_state = "Archived" if officer.is_archived else ("Active" if officer.is_active else "Inactive")

        invalidate_user_sessions(deleted_id)
        officer.delete()

        AdminAuditLog.objects.create(
            subject=None,
            subject_name_snapshot=deleted_name,
            subject_cnic_snapshot=deleted_cnic,
            performed_by=request.user,
            performed_by_name_snapshot=request.user.full_name,
            event=AdminAuditLog.Event.ACCOUNT_DELETED,
            from_value=f"Role: {deleted_role_label}, Status: {prev_state}, Jurisdiction: {deleted_jurisdiction}",
            to_value="Permanently Deleted",
            note=(
                f"Unused officer account permanently deleted by Super Administrator {request.user.full_name} "
                "after CNIC confirmation."
            ),
        )

    messages.success(
        request,
        f"Unused officer account for {deleted_name} ({deleted_role_label}) has been permanently deleted.",
    )
    return redirect("officers_management")


def invalidate_user_sessions(user_id, exclude_session_key=None):
    """Terminate all active and pending 2FA sessions for a specific user ID."""
    try:
        active_sessions = Session.objects.filter(expire_date__gte=timezone.now())
        session_keys_to_delete = []
        uid_int = int(user_id)
        uid_str = str(uid_int)
        for s in active_sessions:
            if exclude_session_key and s.session_key == exclude_session_key:
                continue
            try:
                data = s.get_decoded()
                pending_cit = data.get(CITIZEN_OTP_PENDING_SESSION_KEY)
                pending_staff = data.get(STAFF_OTP_PENDING_SESSION_KEY)
                if (
                    str(data.get("_auth_user_id")) == uid_str
                    or (isinstance(pending_cit, dict) and pending_cit.get("user_id") == uid_int)
                    or (isinstance(pending_staff, dict) and pending_staff.get("user_id") == uid_int)
                ):
                    session_keys_to_delete.append(s.session_key)
            except Exception:
                continue
        if session_keys_to_delete:
            Session.objects.filter(session_key__in=session_keys_to_delete).delete()
    except Exception:
        pass


@super_admin_required
@require_POST
def officer_reset_password_view(request, user_id):
    """Reset officer password using Django password hashing and validators.

    - Validates matching New Password and Confirm New Password using AUTH_PASSWORD_VALIDATORS.
    - Invalidates all existing active sessions for the target officer.
    - Officer passwords remain strictly managed by the Super Administrator (must_change_password=False).
    - Never stores or logs plaintext passwords.
    """
    officer = get_object_or_404(User, id=user_id)
    if officer.role == User.Role.CITIZEN:
        return HttpResponseForbidden("Cannot reset citizen passwords from the officer management page.")

    form = OfficerResetPasswordForm(officer, request.POST)
    if not form.is_valid():
        err_msg = "; ".join([" ".join(errs) for errs in form.errors.values()])
        messages.error(request, f"Password reset for {officer.full_name} failed: {err_msg}")
        return redirect("officers_management")

    new_pw = form.cleaned_data["new_password"]

    with transaction.atomic():
        locked_officer = User.objects.select_for_update().get(id=user_id)
        if locked_officer.role == User.Role.CITIZEN:
            return HttpResponseForbidden("Cannot reset citizen passwords from the officer management page.")

        locked_officer.set_password(new_pw)
        require_first_login_change = (
            locked_officer.role == User.Role.SUPER_ADMIN and locked_officer.id != request.user.id
        )
        locked_officer.must_change_password = require_first_login_change
        locked_officer.save(update_fields=["password", "must_change_password", "updated_at"])

        invalidate_user_sessions(locked_officer.id)
        if locked_officer.id == request.user.id:
            configured_backends = list(getattr(settings, "AUTHENTICATION_BACKENDS", []) or [])
            auth_backend = (
                configured_backends[0]
                if configured_backends
                else "core.backends.VerifiedPortalModelBackend"
            )
            login(request, locked_officer, backend=auth_backend)

        AdminAuditLog.objects.create(
            subject=locked_officer,
            subject_name_snapshot=locked_officer.full_name,
            subject_cnic_snapshot=locked_officer.cnic,
            performed_by=request.user,
            performed_by_name_snapshot=request.user.full_name,
            event=AdminAuditLog.Event.PASSWORD_RESET,
            note="Password reset by Super Administrator. Active sessions invalidated.",
        )

    if form.generated_password:
        messages.success(
            request,
            f"Random temporary password issued for {locked_officer.full_name} ({locked_officer.get_role_display()}). "
            f"Temporary password (shown once): {form.generated_password} — Existing sessions were invalidated.",
        )
    else:
        messages.success(
            request,
            f"Password for {locked_officer.full_name} ({locked_officer.get_role_display()}) has been reset "
            "and existing sessions were invalidated.",
        )
    return redirect("officers_management")


@super_admin_required
@require_POST
def officer_authorize_2fa_view(request, user_id):
    """Authorize staff two-factor enrollment for an officer without viewing or creating secrets."""
    target = get_object_or_404(User, id=user_id)
    if target.role == User.Role.CITIZEN:
        return HttpResponseForbidden("Cannot authorize staff two-factor enrollment for citizen accounts.")
    if target.id == request.user.id:
        return HttpResponseForbidden(
            "Super Administrators cannot authorize their own two-factor enrollment from the web dashboard."
        )

    ok, msg, _ = authorize_staff_enrollment(
        target_user_id=target.id,
        performed_by=request.user,
    )
    if ok:
        messages.success(request, msg)
    else:
        messages.warning(request, msg)
    return redirect("officers_management")


@super_admin_required
@require_POST
def officer_reset_2fa_view(request, user_id):
    """Reset an officer's authenticator after verification; blocks self and Super Admin web resets."""
    target = get_object_or_404(User, id=user_id)
    if target.role == User.Role.CITIZEN:
        return HttpResponseForbidden("Cannot reset staff two-factor authenticators for citizen accounts.")
    if target.id == request.user.id or target.role == User.Role.SUPER_ADMIN:
        return HttpResponseForbidden(
            "Super Administrator authenticators cannot be reset through the web dashboard. "
            "Use the owner-controlled server CLI procedure."
        )

    reason = (request.POST.get("reason") or "").strip()[:240]
    ok, msg, _, _ = reset_staff_two_factor(
        target_user_id=target.id,
        performed_by=request.user,
        authorize_reenrollment=True,
        reason=reason,
    )
    if ok:
        messages.success(request, msg)
    else:
        messages.error(request, msg)
    return redirect("officers_management")


@super_admin_required
@require_POST
def create_super_admin_view(request):
    """Provisions a separate, replacement Super Administrator account for handover.

    Strictly restricted to active, authenticated Super Administrators.
    Does not replace, overwrite, or delete the previous administrator account.
    """
    form = SuperAdminCreateForm(request.POST)
    if form.is_valid():
        with transaction.atomic():
            new_admin = form.save()
            AdminAuditLog.objects.create(
                subject=new_admin,
                subject_name_snapshot=new_admin.full_name,
                subject_cnic_snapshot=new_admin.cnic,
                performed_by=request.user,
                performed_by_name_snapshot=request.user.full_name,
                event=AdminAuditLog.Event.ACCOUNT_CREATED,
                to_value="Role: Super Admin, Jurisdiction: Mirpur District Administration",
                note=(
                    f"Super Administrator account provisioned for {new_admin.full_name} ({new_admin.cnic}) "
                    f"by {request.user.full_name} for administration handover."
                ),
            )
        messages.success(
            request,
            f"Super Administrator account for {new_admin.full_name} has been provisioned successfully. "
            f"Initial credentials are active. The new administrator can sign in with CNIC {new_admin.cnic} "
            "and update their password via My Account.",
        )
        return redirect("officers_management")
    else:
        err_msgs = []
        for field, errors in form.errors.items():
            field_name = form.fields[field].label if field in form.fields else field
            for err in errors:
                err_msgs.append(f"{field_name}: {err}")
        messages.error(request, "Failed to provision Super Administrator: " + " ".join(err_msgs))
        return redirect("officers_management")


@super_admin_required
def admin_confirm_email_change(request, token):
    """Handles verification links for Super Administrator email changes.

    Requires confirmations from BOTH existing and proposed email addresses
    before applying the change. Rejects expired, superseded, reused, or foreign tokens.
    """
    token_str = str(token or "").strip()
    change_req = AdminEmailChangeRequest.objects.filter(
        Q(old_email_token=token_str) | Q(new_email_token=token_str)
    ).first()

    if not change_req:
        messages.error(request, "This confirmation link is invalid or does not exist.")
        return redirect("admin_my_account")

    if change_req.user_id != request.user.id:
        messages.error(request, "This confirmation link belongs to another administrator account.")
        return redirect("admin_my_account")

    if change_req.status == AdminEmailChangeRequest.Status.SUPERSEDED:
        messages.error(request, "This confirmation link has been superseded by a more recent email change request.")
        return redirect("admin_my_account")

    if change_req.status == AdminEmailChangeRequest.Status.COMPLETED:
        messages.error(request, "This confirmation link has already been used.")
        return redirect("admin_my_account")

    if change_req.status != AdminEmailChangeRequest.Status.PENDING or change_req.is_expired:
        if change_req.status == AdminEmailChangeRequest.Status.PENDING and change_req.is_expired:
            change_req.status = AdminEmailChangeRequest.Status.EXPIRED
            change_req.save(update_fields=["status"])
        messages.error(request, "This confirmation link has expired. Please submit a new email change request.")
        return redirect("admin_my_account")

    is_old = (token_str == change_req.old_email_token)
    is_new = (token_str == change_req.new_email_token)

    with transaction.atomic():
        if is_old:
            if change_req.old_email_confirmed:
                messages.info(request, "Your current email address was already confirmed.")
            else:
                change_req.old_email_confirmed = True
                change_req.old_email_confirmed_at = timezone.now()
                change_req.save(update_fields=["old_email_confirmed", "old_email_confirmed_at"])
        elif is_new:
            if change_req.new_email_confirmed:
                messages.info(request, "The proposed email address was already confirmed.")
            else:
                change_req.new_email_confirmed = True
                change_req.new_email_confirmed_at = timezone.now()
                change_req.save(update_fields=["new_email_confirmed", "new_email_confirmed_at"])

        # Check if dual confirmation is complete
        if change_req.old_email_confirmed and change_req.new_email_confirmed:
            if User.objects.filter(email__iexact=change_req.new_email).exclude(pk=request.user.pk).exists():
                change_req.status = AdminEmailChangeRequest.Status.CANCELLED
                change_req.save(update_fields=["status"])
                messages.error(request, f"The email {change_req.new_email} is already in use by another account. Change cancelled.")
                return redirect("admin_my_account")

            old_email_val = request.user.email
            request.user.email = change_req.new_email
            request.user.is_email_verified = True
            request.user.email_verification_required = False
            request.user.save(
                update_fields=[
                    "email",
                    "is_email_verified",
                    "email_verification_required",
                    "updated_at",
                ]
            )

            change_req.status = AdminEmailChangeRequest.Status.COMPLETED
            change_req.save(update_fields=["status"])

            AdminAuditLog.objects.create(
                subject=request.user,
                subject_name_snapshot=request.user.full_name,
                subject_cnic_snapshot=request.user.cnic,
                performed_by=request.user,
                performed_by_name_snapshot=request.user.full_name,
                event=AdminAuditLog.Event.EMAIL_CHANGED,
                from_value=f"Email: {old_email_val}",
                to_value=f"Email: {request.user.email}",
                note="Super Administrator email verified and updated via dual confirmations (existing and proposed addresses).",
            )
            messages.success(request, f"Your email address has been successfully verified and changed to {request.user.email}.")
        else:
            if not change_req.old_email_confirmed:
                messages.info(
                    request,
                    f"Confirmation received for proposed email ({change_req.new_email}). "
                    f"Please also click the confirmation link sent to your existing address ({change_req.old_email}) to complete verification."
                )
            else:
                messages.info(
                    request,
                    f"Confirmation received for current email ({change_req.old_email}). "
                    f"Please also click the confirmation link sent to your proposed address ({change_req.new_email}) to complete verification."
                )

    return redirect("admin_my_account")


@super_admin_required
@never_cache
def admin_confirm_recovery_email_view(request, token):
    """Verify Super Administrator's current official recovery email via single-use hashed token."""
    raw_token = str(token or "").strip()
    token_obj = None
    if raw_token and len(raw_token) <= 256:
        token_obj = (
            EmailVerificationToken.objects.select_related("user")
            .filter(token_hash=hash_security_token(raw_token))
            .first()
        )

    if not token_obj:
        messages.error(request, "This recovery-email verification link is invalid.")
        return redirect("admin_my_account")

    if token_obj.user_id != request.user.id:
        messages.error(request, "This verification link belongs to another administrator account.")
        return redirect("admin_my_account")

    with transaction.atomic():
        locked_token = (
            EmailVerificationToken.objects.select_for_update()
            .filter(pk=token_obj.pk)
            .first()
        )
        locked_user = User.objects.select_for_update().get(pk=request.user.pk)
        if not locked_token or locked_token.used_at is not None or locked_token.superseded_at is not None:
            messages.error(request, "This verification link has already been used or superseded.")
            return redirect("admin_my_account")
        if locked_token.is_expired:
            messages.error(request, "This verification link has expired. Please request a new one.")
            return redirect("admin_my_account")
        if normalize_email_address(locked_user.email) != normalize_email_address(locked_token.email):
            messages.error(request, "Your official email address changed after this link was issued.")
            return redirect("admin_my_account")

        now = timezone.now()
        locked_token.used_at = now
        locked_token.save(update_fields=["used_at"])
        EmailVerificationToken.objects.filter(
            user=locked_user,
            used_at__isnull=True,
            superseded_at__isnull=True,
        ).exclude(pk=locked_token.pk).update(
            superseded_at=now,
            invalidated_reason="recovery_email_verified",
        )
        locked_user.is_email_verified = True
        locked_user.email_verification_required = False
        locked_user.save(update_fields=["is_email_verified", "email_verification_required", "updated_at"])

        AdminAuditLog.objects.create(
            subject=locked_user,
            subject_name_snapshot=locked_user.full_name,
            subject_cnic_snapshot=locked_user.cnic,
            performed_by=locked_user,
            performed_by_name_snapshot=locked_user.full_name,
            event=AdminAuditLog.Event.EMAIL_CHANGED,
            from_value=f"Unverified email: {locked_user.email}",
            to_value=f"Verified recovery email: {locked_user.email}",
            note="Super Administrator verified official recovery email address.",
        )

    messages.success(
        request,
        f"Your official recovery email ({locked_user.email}) is now verified for self-service recovery.",
    )
    return redirect("admin_my_account")


@super_admin_required
def admin_my_account(request):
    """My Account page for Super Admin: contact profile edit, email verification, CNIC correction, password change."""
    user = request.user
    pw_form = AdminChangePasswordForm(user)
    profile_form = AdminProfileEditForm(user)
    email_form = AdminEmailChangeForm(user)
    cnic_form = AdminCnicCorrectionForm(user)
    edit_mode = False

    # Check for active pending email change request
    pending_email_change = (
        AdminEmailChangeRequest.objects.filter(
            user=user,
            status=AdminEmailChangeRequest.Status.PENDING,
            expires_at__gt=timezone.now(),
        )
        .order_by("-created_at")
        .first()
    )

    if request.method == "POST":
        action = request.POST.get("action", "").strip()

        # 1. Profile Update action
        if action == "update_profile" or ("full_name" in request.POST and "current_password" not in request.POST and "cnic" not in request.POST):
            profile_form = AdminProfileEditForm(user, request.POST)
            if profile_form.is_valid():
                old_name = user.full_name
                old_phone = user.phone
                with transaction.atomic():
                    updated_user = profile_form.save()
                    AdminAuditLog.objects.create(
                        subject=updated_user,
                        subject_name_snapshot=updated_user.full_name,
                        subject_cnic_snapshot=updated_user.cnic,
                        performed_by=user,
                        performed_by_name_snapshot=user.full_name,
                        event=AdminAuditLog.Event.PROFILE_UPDATED,
                        from_value=f"Name: {old_name}, Phone: {old_phone}",
                        to_value=f"Name: {updated_user.full_name}, Phone: {updated_user.phone}",
                        note="Super Administrator updated contact profile via My Account.",
                    )
                messages.success(request, "Your profile has been updated successfully.")
                return redirect("admin_my_account")
            else:
                edit_mode = "profile"

        # 2. Email Change action
        elif action == "change_email":
            email_form = AdminEmailChangeForm(user, request.POST)
            if email_form.is_valid():
                new_email = email_form.cleaned_data["new_email"]
                with transaction.atomic():
                    # Supersede any previous pending requests
                    AdminEmailChangeRequest.objects.filter(
                        user=user,
                        status=AdminEmailChangeRequest.Status.PENDING,
                    ).update(status=AdminEmailChangeRequest.Status.SUPERSEDED)

                    old_token = secrets.token_urlsafe(32)
                    new_token = secrets.token_urlsafe(32)
                    req_obj = AdminEmailChangeRequest.objects.create(
                        user=user,
                        old_email=user.email,
                        new_email=new_email,
                        old_email_token=old_token,
                        new_email_token=new_token,
                        expires_at=timezone.now() + timedelta(hours=24),
                    )

                    old_confirm_url = build_public_portal_url(
                        reverse("admin_confirm_email_change", kwargs={"token": old_token}),
                        request=request,
                    )
                    new_confirm_url = build_public_portal_url(
                        reverse("admin_confirm_email_change", kwargs={"token": new_token}),
                        request=request,
                    )

                    old_sent, old_err = send_portal_email(
                        subject="Confirm Super Administrator Email Change - Mirpur Citizen Portal",
                        text_body=(
                            f"Dear {user.full_name},\n\n"
                            f"A request has been initiated to change the official email address for your Super Administrator account "
                            f"from {user.email} to {new_email}.\n\n"
                            f"Because this account holds administrative privileges, confirmation is required from BOTH your existing "
                            f"and proposed email addresses before the change is finalized.\n\n"
                            f"To confirm this request from your current email address, please use the link below:\n"
                            f"{old_confirm_url}\n\n"
                            "This confirmation link expires in 24 hours and can be used once only.\n\n"
                            "If you did not request this change, please sign in and change your password immediately."
                        ),
                        recipient_list=[user.email],
                        from_email=settings.DEFAULT_FROM_EMAIL,
                        scope="Admin email change (current address)",
                        log_label=f"user_id={user.pk}",
                    )

                    if old_sent:
                        new_sent, new_err = send_portal_email(
                            subject="Verify Proposed Super Administrator Email - Mirpur Citizen Portal",
                            text_body=(
                                f"Dear {user.full_name},\n\n"
                                f"This address ({new_email}) has been designated as the proposed new contact email for your "
                                "Super Administrator account on the Mirpur Citizen Portal.\n\n"
                                f"To verify and confirm this address, please use the link below:\n"
                                f"{new_confirm_url}\n\n"
                                "This confirmation link expires in 24 hours and can be used once only.\n\n"
                                "Once confirmations from both your existing and proposed addresses are completed, your email will be updated."
                            ),
                            recipient_list=[new_email],
                            from_email=settings.DEFAULT_FROM_EMAIL,
                            scope="Admin email change (proposed address)",
                            log_label=f"user_id={user.pk}",
                        )
                    else:
                        new_sent, new_err = False, old_err

                    if not (old_sent and new_sent):
                        transaction.set_rollback(True)
                        failed_code = old_err if not old_sent else new_err
                        email_change_error = _ADMIN_EMAIL_CHANGE_ERROR_MESSAGES.get(
                            failed_code,
                            "Unable to send email-change confirmation right now. Please verify mail configuration and try again.",
                        )
                    else:
                        email_change_error = None

                if email_change_error:
                    email_form.add_error(None, email_change_error)
                    edit_mode = "email"
                else:
                    messages.success(
                        request,
                        f"Email change initiated. Expiring confirmation links have been sent to both your current address "
                        f"({user.email}) and proposed address ({new_email}). Both confirmations are required to finalize the change."
                    )
                    return redirect("admin_my_account")
            else:
                edit_mode = "email"

        # 2b. Verify Existing Recovery Email action
        elif action == "verify_recovery_email":
            if not (user.email or "").strip():
                messages.error(request, "No email address is currently configured on your account.")
                return redirect("admin_my_account")
            if user.is_email_verified:
                messages.info(request, "Your official recovery email address is already verified.")
                return redirect("admin_my_account")
            sent_ok, err_code = issue_and_send_super_admin_email_verification(user, request=request)
            if sent_ok:
                messages.success(
                    request,
                    f"A single-use recovery-email verification link has been sent to {user.email}.",
                )
            else:
                messages.error(
                    request,
                    _ADMIN_EMAIL_CHANGE_ERROR_MESSAGES.get(
                        err_code,
                        "Unable to send verification link right now. Please check SMTP configuration.",
                    ),
                )
            return redirect("admin_my_account")

        # 3. Cancel Email Change action
        elif action == "cancel_email_change":
            with transaction.atomic():
                AdminEmailChangeRequest.objects.filter(
                    user=user,
                    status=AdminEmailChangeRequest.Status.PENDING,
                ).update(status=AdminEmailChangeRequest.Status.CANCELLED)
            messages.info(request, "Pending email change request has been cancelled.")
            return redirect("admin_my_account")

        # 4. Correct CNIC action
        elif action == "correct_cnic":
            cnic_form = AdminCnicCorrectionForm(user, request.POST)
            if cnic_form.is_valid():
                with transaction.atomic():
                    old_cnic, new_cnic, reason = cnic_form.save()
                    AdminAuditLog.objects.create(
                        subject=user,
                        subject_name_snapshot=user.full_name,
                        subject_cnic_snapshot=new_cnic,
                        performed_by=user,
                        performed_by_name_snapshot=user.full_name,
                        event=AdminAuditLog.Event.CNIC_CORRECTED,
                        from_value=f"CNIC: {old_cnic}",
                        to_value=f"CNIC: {new_cnic}",
                        note=f"Super Administrator corrected their CNIC. Reason: {reason}",
                    )
                formatted_new = f"{new_cnic[:5]}-{new_cnic[5:12]}-{new_cnic[12:]}"
                messages.success(
                    request,
                    f"Your CNIC has been successfully corrected to {formatted_new}. "
                    "Please use this updated CNIC for all future sign-ins.",
                )
                return redirect("admin_my_account")
            else:
                edit_mode = "cnic"

        # 5. Password Change action
        elif action == "change_password" or "new_password" in request.POST:
            pw_form = AdminChangePasswordForm(user, request.POST)
            if pw_form.is_valid():
                with transaction.atomic():
                    saved_user = pw_form.save()
                    # Invalidate other active and pending 2FA sessions
                    invalidate_user_sessions(user.pk, exclude_session_key=request.session.session_key)

                    AdminAuditLog.objects.create(
                        subject=saved_user,
                        subject_name_snapshot=saved_user.full_name,
                        subject_cnic_snapshot=saved_user.cnic,
                        performed_by=user,
                        performed_by_name_snapshot=user.full_name,
                        event=AdminAuditLog.Event.PASSWORD_RESET,
                        from_value="[PROTECTED]",
                        to_value="[PROTECTED]",
                        note="Super Administrator updated their own password via My Account self-service.",
                    )
                update_session_auth_hash(request, saved_user)
                messages.success(request, "Your password has been updated successfully.")
                return redirect("admin_my_account")

    # Consistently format timestamps in Asia/Karachi with visible PKT label
    created_at_pkt = format_pkt_datetime(user.created_at) if getattr(user, "created_at", None) else "Not recorded"
    last_login_pkt = format_pkt_datetime(user.last_login) if getattr(user, "last_login", None) else "First Session"

    return render(
        request,
        "staff/admin_my_account.html",
        {
            "officer": user,
            "profile_form": profile_form,
            "email_form": email_form,
            "cnic_form": cnic_form,
            "pw_form": pw_form,
            "edit_mode": edit_mode,
            "pending_email_change": pending_email_change,
            "created_at_pkt": created_at_pkt,
            "last_login_pkt": last_login_pkt,
        },
    )


AUDIT_LOGS_PER_PAGE = 25


@never_cache
@super_admin_required
def admin_audit_history(request):
    """Server-filtered, server-paginated administrative audit history (restricted to Super Admin)."""
    filter_event = request.GET.get("event", "").strip()
    filter_subject = request.GET.get("subject", "").strip()
    filter_from_date = request.GET.get("from_date", "").strip()
    filter_to_date = request.GET.get("to_date", "").strip()

    filter_error = ""
    parsed_from = None
    parsed_to = None

    if filter_from_date:
        try:
            parsed_from = datetime.strptime(filter_from_date, "%Y-%m-%d").date()
        except ValueError:
            filter_error = "Please enter a valid From Date in YYYY-MM-DD format."

    if filter_to_date and not filter_error:
        try:
            parsed_to = datetime.strptime(filter_to_date, "%Y-%m-%d").date()
        except ValueError:
            filter_error = "Please enter a valid To Date in YYYY-MM-DD format."

    if parsed_from and parsed_to and parsed_from > parsed_to:
        filter_error = "From Date cannot exceed To Date. Please choose a valid date range."

    logs_qs = AdminAuditLog.objects.select_related("subject", "performed_by")

    if filter_error:
        logs_qs = AdminAuditLog.objects.none()
    else:
        if filter_event:
            logs_qs = logs_qs.filter(event=filter_event)

        if filter_subject:
            subject_q = (
                Q(subject_name_snapshot__icontains=filter_subject)
                | Q(subject__full_name__icontains=filter_subject)
                | Q(subject_cnic_snapshot__icontains=filter_subject)
                | Q(subject__cnic__icontains=filter_subject)
            )
            normalized_digits = re.sub(r"[\s\-]+", "", filter_subject)
            if normalized_digits and normalized_digits.isdigit() and normalized_digits != filter_subject:
                subject_q |= (
                    Q(subject_cnic_snapshot__icontains=normalized_digits)
                    | Q(subject__cnic__icontains=normalized_digits)
                )
            logs_qs = logs_qs.filter(subject_q)

        if parsed_from is not None:
            start_pkt = timezone.make_aware(datetime.combine(parsed_from, datetime_time.min), PKT_TZ)
            logs_qs = logs_qs.filter(timestamp__gte=start_pkt)

        if parsed_to is not None:
            end_exclusive_pkt = timezone.make_aware(
                datetime.combine(parsed_to + timedelta(days=1), datetime_time.min),
                PKT_TZ,
            )
            logs_qs = logs_qs.filter(timestamp__lt=end_exclusive_pkt)

    logs_qs = logs_qs.order_by("-timestamp", "-id")

    paginator = Paginator(logs_qs, AUDIT_LOGS_PER_PAGE)
    raw_page = request.GET.get("page", "1")
    try:
        page_num = int(raw_page)
    except (TypeError, ValueError):
        page_num = 1
    if page_num < 1:
        page_num = 1
    elif paginator.num_pages > 0 and page_num > paginator.num_pages:
        page_num = paginator.num_pages

    page_obj = paginator.get_page(page_num)
    elided_page_range = list(
        paginator.get_elided_page_range(number=page_obj.number, on_each_side=2, on_ends=1)
    )

    active_filter_params = {}
    if filter_event:
        active_filter_params["event"] = filter_event
    if filter_subject:
        active_filter_params["subject"] = filter_subject
    if filter_from_date:
        active_filter_params["from_date"] = filter_from_date
    if filter_to_date:
        active_filter_params["to_date"] = filter_to_date

    filter_querystring = urlencode(active_filter_params)
    has_active_filters = bool(active_filter_params)

    return render(
        request,
        "staff/admin_audit.html",
        {
            "officer": request.user,
            "logs": page_obj.object_list,
            "page_obj": page_obj,
            "paginator": paginator,
            "elided_page_range": elided_page_range,
            "ellipsis_symbol": paginator.ELLIPSIS,
            "total_records": paginator.count,
            "showing_start": page_obj.start_index() if paginator.count > 0 else 0,
            "showing_end": page_obj.end_index() if paginator.count > 0 else 0,
            "event_choices": AdminAuditLog.Event.choices,
            "filter_event": filter_event,
            "filter_subject": filter_subject,
            "filter_from_date": filter_from_date,
            "filter_to_date": filter_to_date,
            "filter_error": filter_error,
            "filter_querystring": filter_querystring,
            "has_active_filters": has_active_filters,
        },
    )


OVERSEAS_ADMIN_QUEUE_PER_PAGE = 20


def _get_admin_overseas_profile_or_404(profile_id: int) -> OverseasApplicantProfile:
    return get_object_or_404(
        OverseasApplicantProfile.objects.select_related("user", "reviewed_by").prefetch_related(
            "documents", "review_logs", "review_logs__performed_by"
        ),
        id=profile_id,
    )


def _render_admin_overseas_verification_detail(
    request,
    profile: OverseasApplicantProfile,
    *,
    under_review_form=None,
    approve_form=None,
    reject_form=None,
    more_info_form=None,
    review_error: str = "",
    http_status: int = 200,
):
    ctx = build_admin_overseas_verification_detail_context(profile, request.user)
    ctx.update(
        {
            "under_review_form": under_review_form or OverseasVerificationUnderReviewForm(),
            "approve_form": approve_form or OverseasVerificationApproveForm(),
            "reject_form": reject_form or OverseasVerificationRejectForm(),
            "more_info_form": more_info_form or OverseasVerificationMoreInfoForm(),
            "review_error": review_error,
        }
    )
    return render(
        request,
        "staff/overseas_verification_detail.html",
        ctx,
        status=http_status,
    )


@never_cache
@super_admin_required
def admin_overseas_verification_queue(request):
    """Super Admin-only Overseas NICOP Verification queue with status filters, search, and pagination."""
    raw_status = request.GET.get("status", "").strip().upper()
    search_query = " ".join(request.GET.get("q", "").split())[:100]

    submitted_status_choices = [
        choice
        for choice in OverseasApplicantProfile.Status.choices
        if choice[0] != OverseasApplicantProfile.Status.DRAFT
    ]
    valid_statuses = {val for val, _label in submitted_status_choices}
    filter_error = ""
    if raw_status and raw_status not in valid_statuses:
        filter_error = "Invalid verification status filter selected."

    submitted_base_qs = OverseasApplicantProfile.objects.exclude(
        status=OverseasApplicantProfile.Status.DRAFT
    )
    status_counts = submitted_base_qs.aggregate(
        total=Count("id"),
        pending=Count("id", filter=Q(status=OverseasApplicantProfile.Status.PENDING_REVIEW)),
        under_review=Count("id", filter=Q(status=OverseasApplicantProfile.Status.UNDER_REVIEW)),
        more_info=Count("id", filter=Q(status=OverseasApplicantProfile.Status.MORE_INFO_REQUIRED)),
        verified=Count("id", filter=Q(status=OverseasApplicantProfile.Status.VERIFIED)),
        rejected=Count("id", filter=Q(status=OverseasApplicantProfile.Status.REJECTED)),
    )

    if filter_error:
        profiles_qs = OverseasApplicantProfile.objects.none()
    else:
        profiles_qs = submitted_base_qs.select_related(
            "user", "reviewed_by"
        ).annotate(
            active_doc_count=Count("documents", filter=Q(documents__is_active=True))
        )
        if raw_status:
            profiles_qs = profiles_qs.filter(status=raw_status)
        if search_query:
            profiles_qs = profiles_qs.filter(
                Q(application_ref__icontains=search_query)
                | Q(user__full_name__icontains=search_query)
            )
        profiles_qs = profiles_qs.order_by("-submitted_at", "-created_at", "-id")

    paginator = Paginator(profiles_qs, OVERSEAS_ADMIN_QUEUE_PER_PAGE)
    raw_page = request.GET.get("page", "1")
    try:
        page_num = int(raw_page)
    except (TypeError, ValueError):
        page_num = 1
    if page_num < 1:
        page_num = 1
    elif paginator.num_pages > 0 and page_num > paginator.num_pages:
        page_num = paginator.num_pages

    page_obj = paginator.get_page(page_num)
    elided_page_range = list(
        paginator.get_elided_page_range(number=page_obj.number, on_each_side=2, on_ends=1)
    )

    active_filter_params = {}
    if raw_status and not filter_error:
        active_filter_params["status"] = raw_status
    if search_query:
        active_filter_params["q"] = search_query

    return render(
        request,
        "staff/overseas_verification_queue.html",
        {
            "officer": request.user,
            "profiles": page_obj.object_list,
            "page_obj": page_obj,
            "paginator": paginator,
            "elided_page_range": elided_page_range,
            "ellipsis_symbol": paginator.ELLIPSIS,
            "total_records": paginator.count,
            "showing_start": page_obj.start_index() if paginator.count > 0 else 0,
            "showing_end": page_obj.end_index() if paginator.count > 0 else 0,
            "status_choices": submitted_status_choices,
            "status_counts": status_counts,
            "filter_status": raw_status,
            "search_query": search_query,
            "filter_error": filter_error,
            "filter_querystring": urlencode(active_filter_params),
            "has_active_filters": bool(raw_status or search_query),
        },
    )


@never_cache
@super_admin_required
def admin_overseas_verification_detail(request, profile_id):
    """Super Admin-only application review detail page."""
    profile = _get_admin_overseas_profile_or_404(profile_id)
    return _render_admin_overseas_verification_detail(request, profile)


@never_cache
@super_admin_required
@require_POST
def admin_overseas_verification_mark_under_review(request, profile_id):
    """Transition an application from PENDING_REVIEW to UNDER_REVIEW."""
    profile = _get_admin_overseas_profile_or_404(profile_id)
    form = OverseasVerificationUnderReviewForm(request.POST)
    if not form.is_valid():
        err = next(iter(form.errors.values()))[0] if form.errors else "Invalid review input."
        return _render_admin_overseas_verification_detail(
            request,
            profile,
            under_review_form=form,
            review_error=err,
            http_status=400,
        )

    try:
        updated = mark_overseas_profile_under_review(
            request=request,
            reviewer=request.user,
            profile_id=profile.id,
            internal_remarks=form.cleaned_data.get("internal_remarks", ""),
        )
    except OverseasVerificationReviewError as exc:
        refreshed = _get_admin_overseas_profile_or_404(profile_id)
        return _render_admin_overseas_verification_detail(
            request,
            refreshed,
            under_review_form=form,
            review_error=exc.message,
            http_status=exc.http_status,
        )

    messages.success(
        request,
        f"Application {updated.application_ref} has been marked Under Review.",
    )
    return redirect("admin_overseas_verification_detail", profile_id=updated.id)


@never_cache
@super_admin_required
@require_POST
def admin_overseas_verification_approve(request, profile_id):
    """Approve an Overseas NICOP application (PENDING_REVIEW or UNDER_REVIEW -> VERIFIED)."""
    profile = _get_admin_overseas_profile_or_404(profile_id)
    form = OverseasVerificationApproveForm(request.POST)
    if not form.is_valid():
        err = next(iter(form.errors.values()))[0] if form.errors else "Invalid approval input."
        return _render_admin_overseas_verification_detail(
            request,
            profile,
            approve_form=form,
            review_error=err,
            http_status=400,
        )

    try:
        updated = approve_overseas_profile(
            request=request,
            reviewer=request.user,
            profile_id=profile.id,
            internal_remarks=form.cleaned_data.get("internal_remarks", ""),
        )
    except OverseasVerificationReviewError as exc:
        refreshed = _get_admin_overseas_profile_or_404(profile_id)
        return _render_admin_overseas_verification_detail(
            request,
            refreshed,
            approve_form=form,
            review_error=exc.message,
            http_status=exc.http_status,
        )

    messages.success(
        request,
        f"Application {updated.application_ref} has been verified by Super Administrator.",
    )
    return redirect("admin_overseas_verification_detail", profile_id=updated.id)


@never_cache
@super_admin_required
@require_POST
def admin_overseas_verification_reject(request, profile_id):
    """Reject an Overseas NICOP application with mandatory citizen-visible reason."""
    profile = _get_admin_overseas_profile_or_404(profile_id)
    form = OverseasVerificationRejectForm(request.POST)
    if not form.is_valid():
        err = next(iter(form.errors.values()))[0] if form.errors else "Citizen-visible rejection reason is required."
        return _render_admin_overseas_verification_detail(
            request,
            profile,
            reject_form=form,
            review_error=err,
            http_status=400,
        )

    try:
        updated = reject_overseas_profile(
            request=request,
            reviewer=request.user,
            profile_id=profile.id,
            public_rejection_reason=form.cleaned_data["public_rejection_reason"],
            internal_remarks=form.cleaned_data.get("internal_remarks", ""),
        )
    except OverseasVerificationReviewError as exc:
        refreshed = _get_admin_overseas_profile_or_404(profile_id)
        return _render_admin_overseas_verification_detail(
            request,
            refreshed,
            reject_form=form,
            review_error=exc.message,
            http_status=exc.http_status,
        )

    messages.warning(
        request,
        f"Application {updated.application_ref} has been rejected with citizen-visible feedback.",
    )
    return redirect("admin_overseas_verification_detail", profile_id=updated.id)


@never_cache
@super_admin_required
@require_POST
def admin_overseas_verification_request_info(request, profile_id):
    """Request clarification or clearer NICOP documents from the citizen applicant."""
    profile = _get_admin_overseas_profile_or_404(profile_id)
    form = OverseasVerificationMoreInfoForm(request.POST)
    if not form.is_valid():
        err = next(iter(form.errors.values()))[0] if form.errors else "Citizen-visible correction instructions are required."
        return _render_admin_overseas_verification_detail(
            request,
            profile,
            more_info_form=form,
            review_error=err,
            http_status=400,
        )

    try:
        updated = request_more_info_overseas_profile(
            request=request,
            reviewer=request.user,
            profile_id=profile.id,
            public_note=form.cleaned_data["public_note"],
            internal_remarks=form.cleaned_data.get("internal_remarks", ""),
        )
    except OverseasVerificationReviewError as exc:
        refreshed = _get_admin_overseas_profile_or_404(profile_id)
        return _render_admin_overseas_verification_detail(
            request,
            refreshed,
            more_info_form=form,
            review_error=exc.message,
            http_status=exc.http_status,
        )

    messages.info(
        request,
        f"More information requested for application {updated.application_ref}.",
    )
    return redirect("admin_overseas_verification_detail", profile_id=updated.id)


@never_cache
@super_admin_required
@require_GET
def admin_overseas_verification_document_download(request, profile_id, doc_id):
    """Dedicated Super Admin-only NICOP document access endpoint with audit logging."""
    disposition = request.GET.get("mode", "attachment")
    try:
        _profile, doc, file_handle, is_inline = open_overseas_document_for_super_admin(
            request=request,
            reviewer=request.user,
            profile_id=profile_id,
            doc_id=doc_id,
            disposition=disposition,
        )
    except OverseasVerificationReviewError as exc:
        if exc.http_status == 404:
            raise Http404(exc.message)
        if exc.http_status == 403:
            return HttpResponseForbidden(exc.message)
        return HttpResponse(exc.message, status=exc.http_status)

    safe_name = (
        _UNSAFE_FILENAME_CHARS.sub("", os.path.basename(doc.original_filename or doc.file.name)).strip()
        or "nicop_document"
    )
    response = FileResponse(
        file_handle,
        as_attachment=not is_inline,
        filename=safe_name,
        content_type=doc.verified_content_type or "application/octet-stream",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, private"
    response["Pragma"] = "no-cache"
    response["Expires"] = "0"
    response["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return response


def csrf_failure_view(request, reason=""):
    """Custom CSRF failure view providing clear recovery guidance and security notice.

    - HTTP 403 response with clean green-and-white government theme.
    - Never logs passwords, cookies, or secrets.
    - Provides a safe one-click reload button to refresh with a new token.
    """
    is_api = (
        request.path.startswith("/api/")
        or request.headers.get("x-requested-with") == "XMLHttpRequest"
        or "application/json" in request.headers.get("Accept", "")
    )
    if is_api:
        return JsonResponse(
            {
                "success": False,
                "error": "csrf_verification_failed",
                "message": "Security verification token expired or invalid. Please reload the page.",
                "reason": reason if settings.DEBUG else "token_mismatch",
            },
            status=403,
        )

    return render(
        request,
        "403_csrf.html",
        {
            "reason": reason,
        },
        status=403,
    )
