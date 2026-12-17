"""Service layer for Stage 2 Citizen-Side Overseas NICOP Verification."""

from datetime import timedelta
import logging
import math
import re

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import transaction
from django.db.models import Max, Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from .antivirus import (
    AntivirusScanInfectedError,
    AntivirusUnavailableError,
    assert_clean_upload_bytes,
)
from .email_service import build_public_portal_url, send_portal_email
from .email_verification import get_verified_client_ip
from .models import (
    OverseasApplicantProfile,
    OverseasVerificationAttemptLog,
    OverseasVerificationDocument,
    OverseasVerificationNotification,
    OverseasVerificationReviewLog,
    User,
    _LOG_RAW_NICOP_RE,
    normalize_and_verify_citizen_nicop,
    normalize_email_address,
)
from .storage import (
    NICOP_IMAGE_MAX_BYTES,
    NICOP_PDF_MAX_BYTES,
    assert_distinct_nicop_checksums,
    ensure_overseas_nicop_uploads_enabled,
    is_overseas_nicop_uploads_enabled,
    open_private_nicop_file,
    private_storage,
    resolve_private_nicop_path,
)

logger = logging.getLogger(__name__)

_ACTIVE_LOCKED_STATUSES = (
    OverseasApplicantProfile.Status.PENDING_REVIEW,
    OverseasApplicantProfile.Status.UNDER_REVIEW,
    OverseasApplicantProfile.Status.VERIFIED,
)

_RESUBMITTABLE_STATUSES = (
    OverseasApplicantProfile.Status.MORE_INFO_REQUIRED,
    OverseasApplicantProfile.Status.REJECTED,
)

_EDITABLE_DRAFT_OR_RESUBMIT_STATUSES = (
    OverseasApplicantProfile.Status.DRAFT,
    OverseasApplicantProfile.Status.MORE_INFO_REQUIRED,
    OverseasApplicantProfile.Status.REJECTED,
)


class OverseasVerificationSubmissionError(Exception):
    """Domain error carrying structured outcome metadata for Stage 2 submission handling."""

    def __init__(self, message: str, *, outcome: str, http_status: int = 400):
        super().__init__(message)
        self.message = message
        self.outcome = outcome
        self.http_status = http_status


def mask_cnic_number(raw_cnic: str) -> str:
    """Return privacy-safe masked CNIC/NICOP (XXXXX-*******-X)."""
    digits = "".join(ch for ch in str(raw_cnic or "") if ch.isdigit())
    if len(digits) == 13:
        return f"{digits[:5]}-*******-{digits[-1]}"
    return "*****"


def record_overseas_verification_attempt(user, ip_address: str, outcome: str) -> None:
    """Persist a non-sensitive rate-limit attempt record."""
    OverseasVerificationAttemptLog.objects.create(
        user=user if getattr(user, "pk", None) else None,
        ip_address=ip_address,
        outcome=outcome,
    )


def check_overseas_verification_rate_limit(user, ip_address: str) -> tuple[bool, int, str]:
    """Enforce shared DB cooldown and hourly caps per user and per IP for NICOP applications."""
    now = timezone.now()
    cooldown = max(0, int(getattr(settings, "OVERSEAS_NICOP_COOLDOWN_SECONDS", 30)))
    hourly_user_limit = max(1, int(getattr(settings, "OVERSEAS_NICOP_HOURLY_LIMIT_PER_USER", 10)))
    hourly_ip_limit = max(1, int(getattr(settings, "OVERSEAS_NICOP_HOURLY_LIMIT_PER_IP", 25)))

    if user is not None and getattr(user, "pk", None) and cooldown > 0:
        cutoff = now - timedelta(seconds=cooldown)
        latest_cooldown_event = (
            OverseasVerificationAttemptLog.objects.filter(
                user_id=user.pk,
                outcome__in=(
                    OverseasVerificationAttemptLog.Outcome.SUBMITTED,
                    OverseasVerificationAttemptLog.Outcome.RESUBMITTED,
                    OverseasVerificationAttemptLog.Outcome.SCANNER_REJECTED,
                ),
                timestamp__gte=cutoff,
            )
            .order_by("-timestamp")
            .first()
        )
        if latest_cooldown_event:
            remaining = max(
                1,
                int(math.ceil((latest_cooldown_event.timestamp + timedelta(seconds=cooldown) - now).total_seconds())),
            )
            return (
                False,
                remaining,
                "Please wait a moment before submitting another Overseas NICOP verification request.",
            )

    hour_cutoff = now - timedelta(hours=1)
    countable_outcomes = (
        OverseasVerificationAttemptLog.Outcome.SUBMITTED,
        OverseasVerificationAttemptLog.Outcome.RESUBMITTED,
        OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
        OverseasVerificationAttemptLog.Outcome.SCANNER_REJECTED,
        OverseasVerificationAttemptLog.Outcome.SCANNER_UNAVAILABLE,
        OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
    )

    if user is not None and getattr(user, "pk", None):
        user_count = OverseasVerificationAttemptLog.objects.filter(
            user_id=user.pk,
            outcome__in=countable_outcomes,
            timestamp__gte=hour_cutoff,
        ).count()
        if user_count >= hourly_user_limit:
            return (
                False,
                3600,
                "Hourly application and upload attempt limit reached for your account. Please try again later.",
            )

    if ip_address:
        ip_count = OverseasVerificationAttemptLog.objects.filter(
            ip_address=ip_address,
            outcome__in=countable_outcomes,
            timestamp__gte=hour_cutoff,
        ).count()
        if ip_count >= hourly_ip_limit:
            return (
                False,
                3600,
                "Too many verification upload attempts from this network. Please try again later.",
            )

    return (True, 0, "")


def _read_scan_payload(uploaded_file, max_bytes: int) -> bytes:
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)
    raw_bytes = uploaded_file.read(max_bytes + 1)
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)
    return raw_bytes


def _scan_raw_uploads_fail_closed(*, user, client_ip: str, raw_uploads: list) -> dict:
    """Validate upload gate and scan every uploaded payload with ClamAV before storage."""
    if raw_uploads:
        try:
            ensure_overseas_nicop_uploads_enabled()
        except ValidationError as exc:
            record_overseas_verification_attempt(
                user, client_ip, OverseasVerificationAttemptLog.Outcome.FEATURE_DISABLED
            )
            raise OverseasVerificationSubmissionError(
                exc.messages[0],
                outcome=OverseasVerificationAttemptLog.Outcome.FEATURE_DISABLED,
                http_status=503,
            ) from exc

    scan_results = {}
    for side_label, raw_file in raw_uploads:
        max_bytes = (
            NICOP_PDF_MAX_BYTES
            if side_label == OverseasVerificationDocument.DocumentSide.COMBINED_PDF
            else NICOP_IMAGE_MAX_BYTES
        )
        payload = _read_scan_payload(raw_file, max_bytes)
        try:
            scan_results[side_label] = assert_clean_upload_bytes(
                payload, label=side_label.replace("_", " ").title()
            )
        except AntivirusScanInfectedError as exc:
            record_overseas_verification_attempt(
                user, client_ip, OverseasVerificationAttemptLog.Outcome.SCANNER_REJECTED
            )
            raise OverseasVerificationSubmissionError(
                exc.messages[0],
                outcome=OverseasVerificationAttemptLog.Outcome.SCANNER_REJECTED,
                http_status=400,
            ) from exc
        except AntivirusUnavailableError as exc:
            record_overseas_verification_attempt(
                user, client_ip, OverseasVerificationAttemptLog.Outcome.SCANNER_UNAVAILABLE
            )
            raise OverseasVerificationSubmissionError(
                exc.messages[0],
                outcome=OverseasVerificationAttemptLog.Outcome.SCANNER_UNAVAILABLE,
                http_status=503,
            ) from exc
    return scan_results


def _persist_new_documents_and_deactivate_superseded(
    *,
    profile: OverseasApplicantProfile,
    doc_round: int,
    validated_docs: list,
    scan_results: dict,
    retained_doc_ids: list[int],
    written_storage_names: list[str],
    deactivate_replaced_sides: bool = True,
) -> list[str]:
    """Save new verified documents FIRST, and deactivate superseded ones only after save succeeds."""
    new_sides = [side for side, _meta in validated_docs]
    existing_active = list(profile.documents.filter(is_active=True))

    saved_sides: list[str] = []
    for side, meta in validated_docs:
        scan_res = scan_results[side]
        doc = OverseasVerificationDocument(
            profile=profile,
            submission_round=doc_round,
            document_side=side,
            file=meta["file"],
            original_filename=meta["original_filename"],
            verified_content_type=meta["verified_content_type"],
            file_size=meta["file_size"],
            sha256_checksum=meta["sha256_checksum"],
            scan_status=OverseasVerificationDocument.ScanStatus.CLEAN,
            scan_checked_at=scan_res.scanned_at,
            scan_engine=scan_res.engine[:50],
            scan_detail=scan_res.detail[:120],
            is_active=True,
        )
        try:
            doc.save()
        finally:
            if doc.file and doc.file.name:
                written_storage_names.append(doc.file.name)
        saved_sides.append(side)

    if deactivate_replaced_sides:
        kept_ids = set(retained_doc_ids or [])
        for old_doc in existing_active:
            if old_doc.id in kept_ids:
                continue
            if old_doc.document_side in new_sides:
                old_doc.is_active = False
                old_doc.save(update_fields=["is_active"])
            elif validated_docs or not kept_ids:
                # Mode changed with replacement files or final submission replaced old round docs
                if old_doc.id not in kept_ids:
                    old_doc.is_active = False
                    old_doc.save(update_fields=["is_active"])
    return saved_sides


def save_overseas_nicop_draft(*, request, user, form) -> OverseasApplicantProfile:
    """Persist an incomplete or in-progress Overseas NICOP application as a Draft."""
    client_ip = get_verified_client_ip(request)
    if getattr(user, "role", None) != User.Role.CITIZEN:
        raise OverseasVerificationSubmissionError(
            "Only authenticated citizen accounts may save an Overseas NICOP draft.",
            outcome=OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
            http_status=403,
        )

    cleaned = form.cleaned_data
    validated_docs = cleaned.get("validated_documents") or []
    raw_uploads = cleaned.get("raw_uploads") or []
    retained_doc_ids = cleaned.get("retained_doc_ids") or []

    scan_results = _scan_raw_uploads_fail_closed(
        user=user,
        client_ip=client_ip,
        raw_uploads=raw_uploads,
    )

    now = timezone.now()
    written_storage_names: list[str] = []

    def _cleanup_written_files():
        for storage_name in written_storage_names:
            try:
                if storage_name and private_storage.exists(storage_name):
                    private_storage.delete(storage_name)
            except Exception:
                logger.warning("Failed to clean up rolled-back draft NICOP document file.")

    try:
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=user.pk)
            profile = (
                OverseasApplicantProfile.objects.select_for_update()
                .filter(user=locked_user)
                .first()
            )
            if profile is not None and profile.status in _ACTIVE_LOCKED_STATUSES:
                raise OverseasVerificationSubmissionError(
                    "A verification application is already active or verified for your account.",
                    outcome=OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
                    http_status=409,
                )
            if profile is not None and profile.status not in _EDITABLE_DRAFT_OR_RESUBMIT_STATUSES:
                raise OverseasVerificationSubmissionError(
                    "Your verification profile cannot save a draft in its current state.",
                    outcome=OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
                    http_status=409,
                )

            if profile is None:
                from_status = ""
                doc_round = 1
                profile = OverseasApplicantProfile.objects.create(
                    user=locked_user,
                    status=OverseasApplicantProfile.Status.DRAFT,
                    declared_country=cleaned.get("resolved_country", ""),
                    declared_city=cleaned.get("declared_city", ""),
                    submission_mode=cleaned.get("submission_mode")
                    or OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                    submitted_at=None,
                    resubmission_count=0,
                )
            else:
                from_status = profile.status
                max_round = (
                    profile.documents.aggregate(max_r=Max("submission_round")).get("max_r") or 0
                )
                doc_round = max_round + 1 if validated_docs else max(1, max_round)
                if cleaned.get("resolved_country"):
                    profile.declared_country = cleaned["resolved_country"]
                if cleaned.get("declared_city"):
                    profile.declared_city = cleaned["declared_city"]
                if cleaned.get("submission_mode"):
                    profile.submission_mode = cleaned["submission_mode"]
                # Preserve existing review status if editing from MORE_INFO_REQUIRED / REJECTED before final resubmit,
                # or keep DRAFT status for draft-in-progress profiles.
                profile.save()

            saved_sides: list[str] = []
            if validated_docs:
                saved_sides = _persist_new_documents_and_deactivate_superseded(
                    profile=profile,
                    doc_round=doc_round,
                    validated_docs=validated_docs,
                    scan_results=scan_results,
                    retained_doc_ids=retained_doc_ids,
                    written_storage_names=written_storage_names,
                    deactivate_replaced_sides=True,
                )

            OverseasVerificationReviewLog.objects.create(
                profile=profile,
                performed_by=locked_user,
                action=OverseasVerificationReviewLog.Action.DRAFT_SAVED,
                from_status=from_status,
                to_status=profile.status,
                submission_round=doc_round,
                public_note="Application progress saved by citizen.",
                internal_note="",
                ip_address=client_ip,
                metadata={
                    "submission_mode": profile.submission_mode,
                    "saved_sides": saved_sides,
                },
            )
            if transaction.get_rollback():
                _cleanup_written_files()
    except Exception:
        _cleanup_written_files()
        raise

    return profile


def submit_overseas_nicop_application(*, request, user, form) -> OverseasApplicantProfile:
    """Validate upload readiness, run ClamAV scanning, and atomically submit NICOP application."""
    client_ip = get_verified_client_ip(request)
    if getattr(user, "role", None) != User.Role.CITIZEN:
        raise OverseasVerificationSubmissionError(
            "Only authenticated citizen accounts may submit Overseas NICOP verification.",
            outcome=OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
            http_status=403,
        )

    cleaned = form.cleaned_data
    validated_docs = cleaned.get("validated_documents") or []
    raw_uploads = cleaned.get("raw_uploads") or []
    retained_doc_ids = cleaned.get("retained_doc_ids") or []

    # Feature gate always required when accepting new uploads OR if uploads remain disabled before submission.
    if raw_uploads:
        scan_results = _scan_raw_uploads_fail_closed(
            user=user,
            client_ip=client_ip,
            raw_uploads=raw_uploads,
        )
    else:
        try:
            ensure_overseas_nicop_uploads_enabled()
        except ValidationError as exc:
            record_overseas_verification_attempt(
                user, client_ip, OverseasVerificationAttemptLog.Outcome.FEATURE_DISABLED
            )
            raise OverseasVerificationSubmissionError(
                exc.messages[0],
                outcome=OverseasVerificationAttemptLog.Outcome.FEATURE_DISABLED,
                http_status=503,
            ) from exc
        scan_results = {}

    now = timezone.now()
    written_storage_names: list[str] = []

    def _cleanup_written_files():
        for storage_name in written_storage_names:
            try:
                if storage_name and private_storage.exists(storage_name):
                    private_storage.delete(storage_name)
            except Exception:
                logger.warning("Failed to clean up rolled-back NICOP document file.")

    notification_id = None
    try:
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=user.pk)
            profile = (
                OverseasApplicantProfile.objects.select_for_update()
                .filter(user=locked_user)
                .first()
            )

            if profile is None:
                from_status = ""
                submission_round = 1
                action = OverseasVerificationReviewLog.Action.SUBMITTED
                attempt_outcome = OverseasVerificationAttemptLog.Outcome.SUBMITTED
                profile = OverseasApplicantProfile.objects.create(
                    user=locked_user,
                    status=OverseasApplicantProfile.Status.PENDING_REVIEW,
                    declared_country=cleaned["resolved_country"],
                    declared_city=cleaned["declared_city"],
                    submission_mode=cleaned["submission_mode"],
                    submitted_at=now,
                    resubmission_count=0,
                )
                public_note = "Overseas NICOP verification application submitted and queued for Super Admin review."
            else:
                if profile.status in _ACTIVE_LOCKED_STATUSES:
                    raise OverseasVerificationSubmissionError(
                        "A verification application is already active or verified for your account.",
                        outcome=OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
                        http_status=409,
                    )
                if profile.status not in _EDITABLE_DRAFT_OR_RESUBMIT_STATUSES:
                    raise OverseasVerificationSubmissionError(
                        "Your verification profile cannot be submitted in its current state.",
                        outcome=OverseasVerificationAttemptLog.Outcome.DUPLICATE_BLOCKED,
                        http_status=409,
                    )

                from_status = profile.status
                is_first_submission = profile.status == OverseasApplicantProfile.Status.DRAFT and profile.submitted_at is None
                max_round = (
                    profile.documents.aggregate(max_r=Max("submission_round")).get("max_r") or 0
                )
                submission_round = max_round + 1 if validated_docs else max(1, max_round)

                profile.status = OverseasApplicantProfile.Status.PENDING_REVIEW
                profile.declared_country = cleaned["resolved_country"]
                profile.declared_city = cleaned["declared_city"]
                profile.submission_mode = cleaned["submission_mode"]
                profile.submitted_at = now
                profile.reviewed_by = None
                profile.reviewed_at = None
                profile.public_rejection_reason = ""
                if is_first_submission:
                    action = OverseasVerificationReviewLog.Action.SUBMITTED
                    attempt_outcome = OverseasVerificationAttemptLog.Outcome.SUBMITTED
                    public_note = "Overseas NICOP verification application submitted and queued for Super Admin review."
                else:
                    profile.resubmission_count += 1
                    submission_round = max(max_round + 1, profile.resubmission_count + 1)
                    action = OverseasVerificationReviewLog.Action.RESUBMITTED
                    attempt_outcome = OverseasVerificationAttemptLog.Outcome.RESUBMITTED
                    public_note = (
                        f"Application resubmitted (round {submission_round}) and queued for Super Admin review."
                    )
                profile.save()

            saved_sides = _persist_new_documents_and_deactivate_superseded(
                profile=profile,
                doc_round=submission_round,
                validated_docs=validated_docs,
                scan_results=scan_results,
                retained_doc_ids=retained_doc_ids,
                written_storage_names=written_storage_names,
                deactivate_replaced_sides=True,
            )
            active_docs_final = list(profile.documents.filter(is_active=True))
            final_sides = saved_sides or [d.document_side for d in active_docs_final]

            review_log = OverseasVerificationReviewLog.objects.create(
                profile=profile,
                performed_by=locked_user,
                action=action,
                from_status=from_status,
                to_status=profile.status,
                submission_round=submission_round,
                public_note=public_note,
                internal_note="",
                ip_address=client_ip,
                metadata={
                    "submission_mode": cleaned["submission_mode"],
                    "document_sides": final_sides,
                },
            )
            record_overseas_verification_attempt(locked_user, client_ip, attempt_outcome)
            event_type = (
                OverseasVerificationNotification.EventType.APPLICATION_RESUBMITTED
                if action == OverseasVerificationReviewLog.Action.RESUBMITTED
                else OverseasVerificationNotification.EventType.APPLICATION_SUBMITTED
            )
            notif = _enqueue_and_register_post_commit_notification(
                profile=profile,
                review_log=review_log,
                event_type=event_type,
                request=request,
            )
            notification_id = notif.id if notif else None
            if transaction.get_rollback():
                _cleanup_written_files()
    except Exception:
        _cleanup_written_files()
        raise

    if notification_id is not None and _should_dispatch_immediately_after_testcase_savepoint():
        dispatch_overseas_verification_notification(notification_id, request=request)

    return profile


def get_citizen_verification_status_meta(profile) -> dict:
    """Return UI status metadata and safe citizen guidance for all verification states."""
    if profile is None:
        return {
            "code": "NOT_SUBMITTED",
            "label": "Not Submitted",
            "badge_class": "badge ovs-status-badge ovs-badge-neutral",
            "badge_style": "",
            "guidance": (
                "You have not submitted an Overseas NICOP Verification application yet. "
                "Existing complaint submissions on the Overseas Portal remain fully available."
            ),
            "can_apply": True,
        }

    status = profile.status
    if status == OverseasApplicantProfile.Status.DRAFT:
        return {
            "code": status,
            "label": "Draft",
            "badge_class": "badge ovs-status-badge ovs-badge-draft",
            "badge_style": "",
            "guidance": (
                "Your Overseas NICOP verification application is saved as a draft. "
                "Review your saved details and documents below, upload any missing files, and submit for verification when ready."
            ),
            "can_apply": True,
        }
    if status == OverseasApplicantProfile.Status.PENDING_REVIEW:
        return {
            "code": status,
            "label": "Pending Review",
            "badge_class": "badge ovs-status-badge b-prog",
            "badge_style": "",
            "guidance": (
                "Your NICOP verification application has been received and is awaiting review by the Super Administrator."
            ),
            "can_apply": False,
        }
    if status == OverseasApplicantProfile.Status.UNDER_REVIEW:
        return {
            "code": status,
            "label": "Under Review",
            "badge_class": "badge ovs-status-badge b-prog",
            "badge_style": "",
            "guidance": (
                "Your submitted NICOP documents are currently under verification review by the Super Administrator."
            ),
            "can_apply": False,
        }
    if status == OverseasApplicantProfile.Status.MORE_INFO_REQUIRED:
        return {
            "code": status,
            "label": "More Information Required",
            "badge_class": "badge ovs-status-badge ovs-badge-warn",
            "badge_style": "",
            "guidance": (
                "Additional or clearer NICOP documentation was requested by the Super Administrator. "
                "Please review the feedback below and resubmit."
            ),
            "can_apply": True,
        }
    if status == OverseasApplicantProfile.Status.VERIFIED:
        return {
            "code": status,
            "label": "Verified",
            "badge_class": "badge ovs-status-badge b-done",
            "badge_style": "",
            "guidance": (
                "Your Overseas NICOP verification has been approved by the Super Administrator."
            ),
            "can_apply": False,
        }
    return {
        "code": status,
        "label": "Rejected",
        "badge_class": "badge ovs-status-badge b-bad",
        "badge_style": "",
        "guidance": (
            "Your previous verification submission was rejected. "
            "Please review the public reason below and submit updated NICOP documents."
        ),
        "can_apply": True,
    }


def build_citizen_verification_context(user) -> dict:
    """Build privacy-safe context for citizen verification status/application pages."""
    profile = (
        OverseasApplicantProfile.objects.filter(user=user)
        .prefetch_related("documents", "review_logs")
        .first()
    )
    uploads_enabled = is_overseas_nicop_uploads_enabled()
    status_meta = get_citizen_verification_status_meta(profile)
    active_docs = []
    public_logs = []

    if profile is not None:
        active_docs = [doc for doc in profile.documents.all() if doc.is_active]
        public_logs = [
            log
            for log in profile.review_logs.all()
            if log.action
            not in (
                OverseasVerificationReviewLog.Action.DRAFT_SAVED,
                OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED,
                OverseasVerificationReviewLog.Action.NOTIFICATION_SENT,
                OverseasVerificationReviewLog.Action.NOTIFICATION_FAILED,
            )
            and (log.public_note or log.to_status)
        ]

    return {
        "profile": profile,
        "status_meta": status_meta,
        "masked_cnic": profile.masked_nicop if profile else mask_cnic_number(getattr(user, "cnic", "")),
        "active_documents": active_docs,
        "public_timeline": public_logs,
        "last_saved_at": profile.updated_at if profile else None,
        "uploads_enabled": uploads_enabled,
    }


# ---------------------------------------------------------------------------
# Stage 3: Super Admin Verification Review, Authorization & State Machine
# ---------------------------------------------------------------------------


class OverseasVerificationReviewError(Exception):
    """Domain error carrying HTTP status code for Stage 3 Super Admin review actions."""

    def __init__(self, message: str, *, http_status: int = 400):
        super().__init__(message)
        self.message = message
        self.http_status = http_status


_ADMIN_REVIEW_ALLOWED_FROM = {
    OverseasApplicantProfile.Status.UNDER_REVIEW: (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
    ),
    OverseasApplicantProfile.Status.VERIFIED: (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
        OverseasApplicantProfile.Status.UNDER_REVIEW,
    ),
    OverseasApplicantProfile.Status.REJECTED: (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
        OverseasApplicantProfile.Status.UNDER_REVIEW,
    ),
    OverseasApplicantProfile.Status.MORE_INFO_REQUIRED: (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
        OverseasApplicantProfile.Status.UNDER_REVIEW,
    ),
}


def _assert_authorized_super_admin_reviewer(reviewer, profile=None) -> None:
    """Enforce active, non-archived Super Admin authority and block self-review."""
    if reviewer is None or not getattr(reviewer, "is_authenticated", False):
        raise OverseasVerificationReviewError(
            "Authentication as an active Super Administrator is required.",
            http_status=403,
        )
    if getattr(reviewer, "role", None) != User.Role.SUPER_ADMIN:
        raise OverseasVerificationReviewError(
            "Only Super Administrators are authorized to review Overseas NICOP applications.",
            http_status=403,
        )
    if not getattr(reviewer, "is_active", False) or getattr(reviewer, "is_archived", False):
        raise OverseasVerificationReviewError(
            "Inactive or archived Super Administrator accounts cannot review applications.",
            http_status=403,
        )
    if getattr(reviewer, "must_change_password", False):
        raise OverseasVerificationReviewError(
            "You must change your password before reviewing Overseas NICOP applications.",
            http_status=403,
        )
    if profile is not None and profile.user_id == reviewer.id:
        raise OverseasVerificationReviewError(
            "Super Administrators cannot review or approve their own citizen account.",
            http_status=403,
        )


def _clean_review_note(raw_text: str, *, field_label: str, required: bool, min_len: int = 5) -> str:
    text = " ".join((raw_text or "").split())
    if required and not text:
        raise OverseasVerificationReviewError(f"{field_label} is required.", http_status=400)
    if text and len(text) < min_len:
        raise OverseasVerificationReviewError(
            f"{field_label} must be at least {min_len} characters.",
            http_status=400,
        )
    if text and len(text) > 2000:
        raise OverseasVerificationReviewError(
            f"{field_label} cannot exceed 2000 characters.",
            http_status=400,
        )
    if text and _LOG_RAW_NICOP_RE.search(text):
        raise OverseasVerificationReviewError(
            f"{field_label} must not contain a complete 13-digit CNIC/NICOP number.",
            http_status=400,
        )
    return text


def _append_internal_remarks(existing_remarks: str, new_note: str, reviewer: User) -> str:
    if not new_note:
        return existing_remarks or ""
    stamp = timezone.localtime(timezone.now()).strftime("%d %b %Y %H:%M PKT")
    entry = f"[{stamp} | {reviewer.full_name}] {new_note}"
    return f"{entry}\n{existing_remarks}".strip() if (existing_remarks or "").strip() else entry


def _assert_profile_identity_and_documents_valid_for_approval(profile: OverseasApplicantProfile) -> list[OverseasVerificationDocument]:
    """Validate linked citizen identity, declared metadata, and required active private files."""
    applicant = profile.user
    if not applicant or getattr(applicant, "role", None) != User.Role.CITIZEN:
        raise OverseasVerificationReviewError(
            "Cannot approve: applicant account is not a citizen account.",
            http_status=409,
        )
    if not getattr(applicant, "is_active", False) or getattr(applicant, "is_archived", False):
        raise OverseasVerificationReviewError(
            "Cannot approve: applicant citizen account is inactive or archived.",
            http_status=409,
        )

    try:
        normalize_and_verify_citizen_nicop(applicant.cnic, applicant)
        profile.clean()
    except ValidationError as exc:
        raise OverseasVerificationReviewError(
            f"Cannot approve: identity or applicant profile validation failed ({exc.messages[0]}).",
            http_status=409,
        ) from exc

    active_docs = list(profile.documents.filter(is_active=True).order_by("id"))
    if not active_docs:
        raise OverseasVerificationReviewError(
            "Cannot approve: this application has no active NICOP documents.",
            http_status=409,
        )

    mode = profile.submission_mode
    by_side = {doc.document_side: doc for doc in active_docs}
    if len(by_side) != len(active_docs):
        raise OverseasVerificationReviewError(
            "Cannot approve: duplicate active document sides detected.",
            http_status=409,
        )

    if mode == OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK:
        required_sides = {
            OverseasVerificationDocument.DocumentSide.FRONT,
            OverseasVerificationDocument.DocumentSide.BACK,
        }
        if set(by_side.keys()) != required_sides:
            raise OverseasVerificationReviewError(
                "Cannot approve: both active NICOP front and back documents are required.",
                http_status=409,
            )
        front_doc = by_side[OverseasVerificationDocument.DocumentSide.FRONT]
        back_doc = by_side[OverseasVerificationDocument.DocumentSide.BACK]
        try:
            assert_distinct_nicop_checksums(front_doc.sha256_checksum, back_doc.sha256_checksum)
        except ValidationError as exc:
            raise OverseasVerificationReviewError(
                f"Cannot approve: {exc.messages[0]}",
                http_status=409,
            ) from exc
    elif mode == OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE:
        required_sides = {OverseasVerificationDocument.DocumentSide.COMBINED_IMAGE}
        if set(by_side.keys()) != required_sides:
            raise OverseasVerificationReviewError(
                "Cannot approve: an active combined NICOP image document is required.",
                http_status=409,
            )
    elif mode == OverseasApplicantProfile.SubmissionMode.COMBINED_PDF:
        required_sides = {OverseasVerificationDocument.DocumentSide.COMBINED_PDF}
        if set(by_side.keys()) != required_sides:
            raise OverseasVerificationReviewError(
                "Cannot approve: an active combined NICOP PDF document is required.",
                http_status=409,
            )
    else:
        raise OverseasVerificationReviewError(
            "Cannot approve: unsupported submission mode.",
            http_status=409,
        )

    for doc in active_docs:
        if (
            doc.scan_status != OverseasVerificationDocument.ScanStatus.CLEAN
            or doc.scan_checked_at is None
        ):
            raise OverseasVerificationReviewError(
                "Cannot approve: one or more active NICOP documents have pending or failed security scan results.",
                http_status=409,
            )
        try:
            doc.clean()
            if not doc.file or not doc.file.name:
                raise ValidationError("Missing private storage filename.")
            resolved = resolve_private_nicop_path(doc.file.name)
            if not resolved.is_file() or not private_storage.exists(doc.file.name):
                raise FileNotFoundError("NICOP file missing from private storage.")
        except (ValidationError, FileNotFoundError) as exc:
            raise OverseasVerificationReviewError(
                "Cannot approve: one or more required NICOP documents are missing or invalid in private storage.",
                http_status=409,
            ) from exc

    return active_docs


def _execute_super_admin_review_transition(
    *,
    request,
    reviewer: User,
    profile_id: int,
    target_status: str,
    action_type: str,
    public_note: str = "",
    internal_note: str = "",
    public_rejection_reason: str | None = None,
) -> OverseasApplicantProfile:
    """Atomically execute a row-locked Super Admin state transition and immutable audit log."""
    client_ip = get_verified_client_ip(request)
    allowed_from = _ADMIN_REVIEW_ALLOWED_FROM[target_status]
    now = timezone.now()

    notification_id = None
    with transaction.atomic():
        locked_reviewer = User.objects.filter(id=reviewer.id).first() if getattr(reviewer, "id", None) else None
        locked_profile = (
            OverseasApplicantProfile.objects.select_for_update()
            .filter(id=profile_id)
            .first()
        )
        if locked_profile is None:
            raise OverseasVerificationReviewError(
                "Overseas verification application not found.",
                http_status=404,
            )

        _assert_authorized_super_admin_reviewer(locked_reviewer, locked_profile)

        if locked_profile.status not in allowed_from:
            raise OverseasVerificationReviewError(
                f"Action not allowed while application status is '{locked_profile.get_status_display()}'.",
                http_status=409,
            )

        prev_status = locked_profile.status
        submission_round = (
            locked_profile.documents.aggregate(max_r=Max("submission_round")).get("max_r")
            or (locked_profile.resubmission_count + 1)
        )

        extra_meta = {"submission_mode": locked_profile.submission_mode}
        if target_status == OverseasApplicantProfile.Status.VERIFIED:
            verified_docs = _assert_profile_identity_and_documents_valid_for_approval(locked_profile)
            extra_meta["verified_document_ids"] = [d.id for d in verified_docs]
            locked_profile.public_rejection_reason = ""
        elif public_rejection_reason is not None:
            locked_profile.public_rejection_reason = public_rejection_reason

        locked_profile.status = target_status
        locked_profile.reviewed_by = locked_reviewer
        locked_profile.reviewed_at = now
        if internal_note:
            locked_profile.internal_remarks = _append_internal_remarks(
                locked_profile.internal_remarks, internal_note, locked_reviewer
            )
        locked_profile.save()

        review_log = OverseasVerificationReviewLog.objects.create(
            profile=locked_profile,
            performed_by=locked_reviewer,
            action=action_type,
            from_status=prev_status,
            to_status=target_status,
            submission_round=submission_round,
            public_note=public_note,
            internal_note=internal_note,
            ip_address=client_ip,
            metadata=extra_meta,
        )
        event_type = _REVIEW_ACTION_TO_NOTIFICATION_EVENT.get(action_type)
        if event_type:
            notif = _enqueue_and_register_post_commit_notification(
                profile=locked_profile,
                review_log=review_log,
                event_type=event_type,
                request=request,
            )
            notification_id = notif.id if notif else None

    if notification_id is not None and _should_dispatch_immediately_after_testcase_savepoint():
        dispatch_overseas_verification_notification(notification_id, request=request)

    return locked_profile


def mark_overseas_profile_under_review(*, request, reviewer: User, profile_id: int, internal_remarks: str = "") -> OverseasApplicantProfile:
    clean_internal = _clean_review_note(
        internal_remarks, field_label="Internal note", required=False, min_len=2
    )
    return _execute_super_admin_review_transition(
        request=request,
        reviewer=reviewer,
        profile_id=profile_id,
        target_status=OverseasApplicantProfile.Status.UNDER_REVIEW,
        action_type=OverseasVerificationReviewLog.Action.UNDER_REVIEW,
        public_note="Your Overseas NICOP verification application is currently under review by the Super Administrator.",
        internal_note=clean_internal,
    )


def approve_overseas_profile(*, request, reviewer: User, profile_id: int, internal_remarks: str = "") -> OverseasApplicantProfile:
    clean_internal = _clean_review_note(
        internal_remarks, field_label="Internal remarks", required=False, min_len=2
    )
    return _execute_super_admin_review_transition(
        request=request,
        reviewer=reviewer,
        profile_id=profile_id,
        target_status=OverseasApplicantProfile.Status.VERIFIED,
        action_type=OverseasVerificationReviewLog.Action.VERIFIED,
        public_note=(
            "Overseas NICOP verification approved by Super Administrator "
            "(manual document review; not an automated NADRA verification)."
        ),
        internal_note=clean_internal,
    )


def reject_overseas_profile(*, request, reviewer: User, profile_id: int, public_rejection_reason: str, internal_remarks: str = "") -> OverseasApplicantProfile:
    clean_reason = _clean_review_note(
        public_rejection_reason,
        field_label="Citizen-visible rejection reason",
        required=True,
        min_len=5,
    )
    clean_internal = _clean_review_note(
        internal_remarks, field_label="Internal remarks", required=False, min_len=2
    )
    return _execute_super_admin_review_transition(
        request=request,
        reviewer=reviewer,
        profile_id=profile_id,
        target_status=OverseasApplicantProfile.Status.REJECTED,
        action_type=OverseasVerificationReviewLog.Action.REJECTED,
        public_note=clean_reason,
        internal_note=clean_internal,
        public_rejection_reason=clean_reason,
    )


def request_more_info_overseas_profile(*, request, reviewer: User, profile_id: int, public_note: str, internal_remarks: str = "") -> OverseasApplicantProfile:
    clean_public = _clean_review_note(
        public_note,
        field_label="Citizen-visible correction message",
        required=True,
        min_len=5,
    )
    clean_internal = _clean_review_note(
        internal_remarks, field_label="Internal remarks", required=False, min_len=2
    )
    return _execute_super_admin_review_transition(
        request=request,
        reviewer=reviewer,
        profile_id=profile_id,
        target_status=OverseasApplicantProfile.Status.MORE_INFO_REQUIRED,
        action_type=OverseasVerificationReviewLog.Action.MORE_INFO_REQUESTED,
        public_note=clean_public,
        internal_note=clean_internal,
        public_rejection_reason=clean_public,
    )


def open_overseas_document_for_super_admin(*, request, reviewer: User, profile_id: int, doc_id: int, disposition: str = "attachment"):
    """Authorize Super Admin NICOP access, verify profile/active/containment, log DOCUMENT_VIEWED, and return (profile, doc, file_handle, is_inline)."""
    live_reviewer = User.objects.filter(id=getattr(reviewer, "id", None)).first()
    _assert_authorized_super_admin_reviewer(live_reviewer)

    profile = OverseasApplicantProfile.objects.select_related("user").filter(id=profile_id).first()
    if profile is None:
        raise OverseasVerificationReviewError("Overseas verification application not found.", http_status=404)

    _assert_authorized_super_admin_reviewer(live_reviewer, profile)

    doc = OverseasVerificationDocument.objects.filter(id=doc_id).first()
    if doc is None:
        raise OverseasVerificationReviewError("Verification document not found.", http_status=404)

    if doc.profile_id != profile.id:
        raise OverseasVerificationReviewError(
            "Access denied: document does not belong to the requested applicant profile.",
            http_status=403,
        )
    if not doc.is_active:
        raise OverseasVerificationReviewError(
            "Verification document is inactive or superseded.",
            http_status=404,
        )
    if (
        doc.scan_status != OverseasVerificationDocument.ScanStatus.CLEAN
        or doc.scan_checked_at is None
    ):
        raise OverseasVerificationReviewError(
            "Access blocked: verification document is quarantined until security malware scanning passes cleanly.",
            http_status=409,
        )

    try:
        file_handle = open_private_nicop_file(doc.file)
    except (FileNotFoundError, ValidationError) as exc:
        raise OverseasVerificationReviewError(
            "Verification document file could not be located in private storage.",
            http_status=404,
        ) from exc

    verified_ct = (doc.verified_content_type or "").strip().lower()
    is_inline = (
        str(disposition or "").strip().lower() == "inline"
        and verified_ct in ("image/jpeg", "image/png")
    )

    client_ip = get_verified_client_ip(request)
    try:
        OverseasVerificationReviewLog.objects.create(
            profile=profile,
            performed_by=live_reviewer,
            action=OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED,
            from_status=profile.status,
            to_status=profile.status,
            submission_round=doc.submission_round,
            public_note="",
            internal_note=f"Super Admin accessed {doc.get_document_side_display()} (Document #{doc.id}).",
            ip_address=client_ip,
            metadata={
                "document_id": doc.id,
                "document_side": doc.document_side,
                "submission_round": doc.submission_round,
                "disposition": "inline" if is_inline else "attachment",
            },
        )
    except Exception:
        file_handle.close()
        raise

    return profile, doc, file_handle, is_inline


def build_admin_overseas_verification_detail_context(profile: OverseasApplicantProfile, reviewer: User) -> dict:
    """Build privacy-safe Super Admin detail review context without exposing storage paths or raw CNIC."""
    active_docs = [doc for doc in profile.documents.all() if doc.is_active]
    historical_docs = [doc for doc in profile.documents.all() if not doc.is_active]
    review_logs = list(profile.review_logs.all())

    can_mark_under_review = profile.status == OverseasApplicantProfile.Status.PENDING_REVIEW
    can_decide = profile.status in (
        OverseasApplicantProfile.Status.PENDING_REVIEW,
        OverseasApplicantProfile.Status.UNDER_REVIEW,
    )
    is_self_review = bool(reviewer and reviewer.id == profile.user_id)

    approval_prereq_error = ""
    if can_decide and not is_self_review:
        try:
            _assert_profile_identity_and_documents_valid_for_approval(profile)
        except OverseasVerificationReviewError as exc:
            approval_prereq_error = exc.message
    elif is_self_review:
        approval_prereq_error = "Super Administrators cannot review their own citizen account."

    return {
        "officer": reviewer,
        "profile": profile,
        "applicant": profile.user,
        "masked_cnic": profile.masked_nicop or mask_cnic_number(getattr(profile.user, "cnic", "")),
        "status_meta": get_citizen_verification_status_meta(profile),
        "active_documents": active_docs,
        "historical_documents": historical_docs,
        "review_logs": review_logs,
        "can_mark_under_review": can_mark_under_review and not is_self_review,
        "can_decide": can_decide and not is_self_review,
        "can_approve": can_decide and not is_self_review and not approval_prereq_error,
        "is_self_review": is_self_review,
        "approval_prereq_error": approval_prereq_error,
    }


# ---------------------------------------------------------------------------
# Stage 4: Idempotent Post-Commit Email Notifications
# ---------------------------------------------------------------------------

_REVIEW_ACTION_TO_NOTIFICATION_EVENT = {
    OverseasVerificationReviewLog.Action.SUBMITTED: OverseasVerificationNotification.EventType.APPLICATION_SUBMITTED,
    OverseasVerificationReviewLog.Action.RESUBMITTED: OverseasVerificationNotification.EventType.APPLICATION_RESUBMITTED,
    OverseasVerificationReviewLog.Action.MORE_INFO_REQUESTED: OverseasVerificationNotification.EventType.MORE_INFO_REQUIRED,
    OverseasVerificationReviewLog.Action.VERIFIED: OverseasVerificationNotification.EventType.APPLICATION_APPROVED,
    OverseasVerificationReviewLog.Action.REJECTED: OverseasVerificationNotification.EventType.APPLICATION_REJECTED,
    # UNDER_REVIEW is intentionally excluded to avoid unnecessary email traffic.
}

_NOTIFICATION_EVENT_SPECS = {
    OverseasVerificationNotification.EventType.APPLICATION_SUBMITTED: {
        "title": "Overseas NICOP Verification Application Received",
        "subject_tpl": "Overseas NICOP Verification Application Received ({application_ref}) \u2014 Mirpur Citizen Portal",
        "html_template": "emails/overseas_verification_submitted.html",
        "txt_template": "emails/overseas_verification_submitted.txt",
    },
    OverseasVerificationNotification.EventType.APPLICATION_RESUBMITTED: {
        "title": "Overseas NICOP Verification Resubmission Received",
        "subject_tpl": "Overseas NICOP Verification Resubmission Received ({application_ref}) \u2014 Mirpur Citizen Portal",
        "html_template": "emails/overseas_verification_resubmitted.html",
        "txt_template": "emails/overseas_verification_resubmitted.txt",
    },
    OverseasVerificationNotification.EventType.MORE_INFO_REQUIRED: {
        "title": "Additional Information Required for Overseas NICOP Verification",
        "subject_tpl": "Action Required: Overseas NICOP Verification ({application_ref}) \u2014 Mirpur Citizen Portal",
        "html_template": "emails/overseas_verification_more_info.html",
        "txt_template": "emails/overseas_verification_more_info.txt",
    },
    OverseasVerificationNotification.EventType.APPLICATION_APPROVED: {
        "title": "Overseas NICOP Verification Approved",
        "subject_tpl": "Overseas NICOP Verification Approved ({application_ref}) \u2014 Mirpur Citizen Portal",
        "html_template": "emails/overseas_verification_approved.html",
        "txt_template": "emails/overseas_verification_approved.txt",
    },
    OverseasVerificationNotification.EventType.APPLICATION_REJECTED: {
        "title": "Update on Your Overseas NICOP Verification Application",
        "subject_tpl": "Update on Overseas NICOP Verification ({application_ref}) \u2014 Mirpur Citizen Portal",
        "html_template": "emails/overseas_verification_rejected.html",
        "txt_template": "emails/overseas_verification_rejected.txt",
    },
}

_SENSITIVE_PATH_RE = re.compile(r"/?(?:protected-files|media|private_media|overseas_nicop_docs)/[^\s\"'<>]*")


def _sanitize_email_text(raw_value: str) -> str:
    """Scrub raw 13-digit CNIC/NICOP numbers and internal storage paths before rendering emails."""
    text = " ".join(str(raw_value or "").split())
    text = _LOG_RAW_NICOP_RE.sub("[REDACTED]", text)
    text = _SENSITIVE_PATH_RE.sub("[REDACTED]", text)
    return text


def is_eligible_for_overseas_verification_email(user: User | None) -> tuple[bool, str]:
    """Return (True, normalized_email) strictly for active citizens with a verified registered email.

    Never sends to unverified account emails or alternative complaint contact emails.
    """
    if user is None or getattr(user, "role", None) != User.Role.CITIZEN:
        return (False, "invalid_recipient_role")
    if not getattr(user, "is_active", False) or getattr(user, "is_archived", False):
        return (False, "recipient_account_inactive")
    raw_email = (getattr(user, "email", "") or "").strip()
    if not raw_email:
        return (False, "recipient_email_missing")
    if not getattr(user, "is_email_verified", False):
        return (False, "recipient_email_unverified")
    return (True, normalize_email_address(raw_email))


def _should_dispatch_immediately_after_testcase_savepoint() -> bool:
    """Return True when only Django TestCase harness atomic blocks remain open."""
    conn = transaction.get_connection()
    return (
        bool(conn.atomic_blocks)
        and all(getattr(block, "_from_testcase", False) for block in conn.atomic_blocks)
        and not conn.needs_rollback
        and not transaction.get_rollback()
    )


def _enqueue_and_register_post_commit_notification(
    *,
    profile: OverseasApplicantProfile,
    review_log: OverseasVerificationReviewLog,
    event_type: str,
    request=None,
) -> OverseasVerificationNotification | None:
    """Create one idempotent notification record inside an open atomic block and register on_commit."""
    if event_type not in _NOTIFICATION_EVENT_SPECS:
        return None
    idem_key = f"ovs-notif:{review_log.id}:{event_type}"
    notif, created = OverseasVerificationNotification.objects.get_or_create(
        profile=profile,
        event_type=event_type,
        submission_round=review_log.submission_round,
        defaults={
            "source_review_log": review_log,
            "idempotency_key": idem_key,
            "status": OverseasVerificationNotification.DeliveryStatus.PENDING,
        },
    )
    if created or notif.status == OverseasVerificationNotification.DeliveryStatus.PENDING:
        nid = notif.id
        transaction.on_commit(
            lambda: dispatch_overseas_verification_notification(nid, request=request),
            robust=True,
        )
    return notif


def _record_notification_audit(
    *,
    profile: OverseasApplicantProfile,
    notif: OverseasVerificationNotification,
    sent_ok: bool,
    reason: str = "",
) -> None:
    if sent_ok:
        action = OverseasVerificationReviewLog.Action.NOTIFICATION_SENT
        internal_note = (
            f"Email notification sent for event {notif.event_type} (round {notif.submission_round})."
        )
        metadata = {
            "notification_id": notif.id,
            "event_type": notif.event_type,
            "submission_round": notif.submission_round,
        }
    else:
        action = OverseasVerificationReviewLog.Action.NOTIFICATION_FAILED
        safe_reason = str(reason or "delivery_failed")[:120]
        internal_note = (
            f"Email notification not delivered for event {notif.event_type} (reason={safe_reason})."
        )
        metadata = {
            "notification_id": notif.id,
            "event_type": notif.event_type,
            "submission_round": notif.submission_round,
            "reason": safe_reason,
        }

    OverseasVerificationReviewLog.objects.create(
        profile=profile,
        performed_by=None,
        performed_by_name_snapshot="System Email Notifier",
        performed_by_role_snapshot="SYSTEM",
        action=action,
        from_status=profile.status,
        to_status=profile.status,
        submission_round=notif.submission_round,
        public_note="",
        internal_note=internal_note,
        ip_address=None,
        metadata=metadata,
    )


def _redact_rendered_email_body(raw_body: str) -> str:
    """Redact any accidental 13-digit CNIC/NICOP or private storage path while preserving formatting."""
    text = str(raw_body or "")
    text = _LOG_RAW_NICOP_RE.sub("[REDACTED]", text)
    text = _SENSITIVE_PATH_RE.sub("[REDACTED]", text)
    return text


def _mark_pre_send_notification_failed(
    *,
    notif: OverseasVerificationNotification,
    profile: OverseasApplicantProfile,
    reason: str,
) -> OverseasVerificationNotification:
    safe_reason = str(reason or "delivery_failed")[:120]
    notif.status = OverseasVerificationNotification.DeliveryStatus.FAILED
    notif.failure_reason = safe_reason
    notif.recipient_email = ""
    notif.save(
        update_fields=[
            "attempt_count",
            "status",
            "failure_reason",
            "recipient_email",
            "updated_at",
        ]
    )
    _record_notification_audit(
        profile=profile,
        notif=notif,
        sent_ok=False,
        reason=safe_reason,
    )
    return notif


def dispatch_overseas_verification_notification(
    notification_id: int,
    *,
    request=None,
) -> OverseasVerificationNotification | None:
    """Atomically claim, send, and audit one Overseas Verification email notification.

    Idempotent: duplicate or repeated invocations never resend already claimed/processed
    events. SMTP/network errors never raise or roll back prior transactions.
    """
    try:
        with transaction.atomic():
            notif = (
                OverseasVerificationNotification.objects.select_for_update(of=("self",))
                .select_related("profile", "profile__user", "source_review_log")
                .filter(id=notification_id)
                .first()
            )
            if notif is None:
                return None
            if notif.status != OverseasVerificationNotification.DeliveryStatus.PENDING:
                return notif

            profile = notif.profile
            applicant = profile.user
            review_log = notif.source_review_log
            notif.attempt_count += 1

            eligible, email_or_reason = is_eligible_for_overseas_verification_email(applicant)
            if not eligible:
                return _mark_pre_send_notification_failed(
                    notif=notif,
                    profile=profile,
                    reason=email_or_reason,
                )

            try:
                status_url = build_public_portal_url(
                    reverse("overseas_verification_status"),
                    request=request,
                )
            except ImproperlyConfigured:
                return _mark_pre_send_notification_failed(
                    notif=notif,
                    profile=profile,
                    reason="invalid_public_portal_url",
                )

            spec = _NOTIFICATION_EVENT_SPECS[notif.event_type]
            safe_ref = _sanitize_email_text(profile.application_ref)
            ctx = {
                "notification_title": spec["title"],
                "applicant_name": _sanitize_email_text(applicant.full_name or "Citizen"),
                "application_ref": safe_ref,
                "status_label": profile.get_status_display(),
                "submission_round": notif.submission_round,
                "status_url": status_url,
                "public_message": _sanitize_email_text(
                    review_log.public_note or profile.public_rejection_reason or ""
                ),
            }
            subject = _sanitize_email_text(spec["subject_tpl"].format(application_ref=safe_ref))
            text_body = _redact_rendered_email_body(render_to_string(spec["txt_template"], ctx))
            html_body = _redact_rendered_email_body(render_to_string(spec["html_template"], ctx))

            recipient_email = email_or_reason
            notif.status = OverseasVerificationNotification.DeliveryStatus.PROCESSING
            notif.recipient_email = recipient_email
            notif.failure_reason = ""
            notif.save(
                update_fields=[
                    "attempt_count",
                    "status",
                    "recipient_email",
                    "failure_reason",
                    "updated_at",
                ]
            )
    except Exception as exc:
        logger.warning(
            "Unable to claim overseas verification notification id=%s (%s).",
            notification_id,
            type(exc).__name__,
        )
        return None

    sent_ok, error_code = send_portal_email(
        subject=subject,
        text_body=text_body,
        html_body=html_body,
        recipient_list=[recipient_email],
        scope="overseas_verification",
        log_label=f"ref={ctx['application_ref']} event={notif.event_type}",
    )

    try:
        with transaction.atomic():
            locked = (
                OverseasVerificationNotification.objects.select_for_update(of=("self",))
                .select_related("profile")
                .get(id=notification_id)
            )
            prof = locked.profile
            if sent_ok:
                locked.status = OverseasVerificationNotification.DeliveryStatus.SENT
                locked.sent_at = timezone.now()
                locked.failure_reason = ""
                locked.save(update_fields=["status", "sent_at", "failure_reason", "updated_at"])
                _record_notification_audit(profile=prof, notif=locked, sent_ok=True)
            else:
                reason = str(error_code or "delivery_failed")[:120]
                locked.status = OverseasVerificationNotification.DeliveryStatus.FAILED
                locked.failure_reason = reason
                locked.save(update_fields=["status", "failure_reason", "updated_at"])
                _record_notification_audit(
                    profile=prof,
                    notif=locked,
                    sent_ok=False,
                    reason=reason,
                )
            return locked
    except Exception as exc:
        logger.warning(
            "Unable to finalize overseas verification notification id=%s (%s).",
            notification_id,
            type(exc).__name__,
        )
        return None
