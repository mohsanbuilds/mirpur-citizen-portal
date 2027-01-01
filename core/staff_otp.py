"""Stage 4 Staff TOTP Authenticator and Recovery Code service engine.

Manages:
- Staff eligibility checks across the 4 official roles (TEHSILDAR, AC, DC, SUPER_ADMIN)
- Non-secret enrollment/reset metadata for Super Admin management views
- Super Admin enrollment authorization (non-self) and authenticator resets (non-Super-Admin)
- Encrypted TOTP device provisioning & in-memory SVG/base64 QR generation (no secrets in logs/URLs)
- Enrollment confirmation + single-use PBKDF2-hashed recovery code generation
- Single-use recovery code consumption + Django-OTP exponential TOTP throttling
- Active and pending staff session invalidation on reset
"""

from __future__ import annotations

import base64
import hashlib
import io
import logging
import secrets
from dataclasses import dataclass
from datetime import timedelta

import qrcode
from django.conf import settings
from django.contrib.sessions.models import Session
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone
from django_otp.oath import TOTP

from .email_service import hash_security_token
from .models import (
    AdminAuditLog,
    EncryptedTOTPDevice,
    LoginAttempt,
    StaffRecoveryCode,
    StaffTwoFactorConfig,
    User,
)
from .otp_crypto import OTPEncryptionError, decrypt_totp_secret

logger = logging.getLogger(__name__)

STAFF_ROLES = frozenset(
    {
        User.Role.TEHSILDAR,
        User.Role.AC,
        User.Role.DC,
        User.Role.SUPER_ADMIN,
    }
)
STAFF_RECOVERY_ATTEMPT_PREFIX = "staff_2fa_rec:"
DEFAULT_RECOVERY_CODE_COUNT = 8
_RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


@dataclass(frozen=True)
class StaffTwoFactorState:
    eligible: bool
    is_enrolled: bool
    is_authorized: bool
    needs_enrollment: bool
    reset_required: bool
    status_code: str
    status_label: str
    unused_recovery_codes_count: int = 0
    reason: str = ""


@dataclass(frozen=True)
class StaffTOTPVerifyResult:
    verified: bool
    method: str = ""
    reason: str = ""
    message: str = ""
    retry_after_seconds: int = 0


def check_staff_totp_eligibility(user: User | None) -> tuple[bool, str, str]:
    """Return (eligible, reason_code, user_message) for active, non-archived official staff."""
    if user is None or not getattr(user, "pk", None):
        return (False, "user_missing", "Staff account could not be verified.")
    if getattr(user, "role", None) not in STAFF_ROLES:
        return (False, "invalid_role", "Staff authenticator verification is restricted to official staff accounts.")
    if not getattr(user, "is_active", False):
        return (False, "inactive_account", "Your official account has been deactivated. Contact the Super Administrator.")
    if getattr(user, "is_archived", False):
        return (False, "archived_account", "This officer account has been archived and cannot sign in.")
    return (True, "", "")


def get_confirmed_totp_device(user: User) -> EncryptedTOTPDevice | None:
    """Return the active confirmed EncryptedTOTPDevice for a staff user, if any."""
    if user is None or not getattr(user, "pk", None):
        return None
    return (
        EncryptedTOTPDevice.objects.filter(user=user, confirmed=True)
        .order_by("-last_used_at", "-created_at", "-id")
        .first()
    )


def get_staff_two_factor_state(user: User | None) -> StaffTwoFactorState:
    """Return non-secret 2FA status summary for routing and Super Admin display."""
    eligible, reason, _ = check_staff_totp_eligibility(user)
    if not eligible:
        return StaffTwoFactorState(
            eligible=False,
            is_enrolled=False,
            is_authorized=False,
            needs_enrollment=False,
            reset_required=False,
            status_code="ineligible",
            status_label="Unavailable",
            reason=reason,
        )

    config = StaffTwoFactorConfig.objects.filter(user=user).first()
    confirmed_device = get_confirmed_totp_device(user)
    is_enrolled = confirmed_device is not None
    is_authorized = bool(config and config.enrollment_authorized)
    reset_required = bool(config and config.last_reset_at is not None and not is_enrolled)
    unused_recovery_count = StaffRecoveryCode.objects.filter(user=user, used_at__isnull=True).count()

    if is_enrolled:
        code = "enrolled"
        label = "Enrolled"
    elif reset_required and is_authorized:
        code = "reset_authorized"
        label = "Reset Required (Authorized)"
    elif reset_required:
        code = "reset_required"
        label = "Reset Required"
    elif is_authorized:
        code = "authorized_pending"
        label = "Enrollment Authorized"
    else:
        code = "not_authorized"
        label = "Needs Enrollment"

    return StaffTwoFactorState(
        eligible=True,
        is_enrolled=is_enrolled,
        is_authorized=is_authorized,
        needs_enrollment=not is_enrolled,
        reset_required=reset_required,
        status_code=code,
        status_label=label,
        unused_recovery_codes_count=unused_recovery_count,
    )


def build_staff_two_factor_metadata_map(user_ids: list[int]) -> dict[int, dict]:
    """Bulk-load non-secret 2FA metadata for officer tables without leaking secrets or codes."""
    if not user_ids:
        return {}
    configs = {
        cfg.user_id: cfg
        for cfg in StaffTwoFactorConfig.objects.filter(user_id__in=user_ids)
    }
    enrolled_ids = set(
        EncryptedTOTPDevice.objects.filter(user_id__in=user_ids, confirmed=True)
        .values_list("user_id", flat=True)
    )
    meta: dict[int, dict] = {}
    for uid in user_ids:
        cfg = configs.get(uid)
        is_enrolled = uid in enrolled_ids
        is_authorized = bool(cfg and cfg.enrollment_authorized)
        reset_required = bool(cfg and cfg.last_reset_at is not None and not is_enrolled)
        if is_enrolled:
            status_code = "enrolled"
            status_label = "Enrolled"
        elif reset_required and is_authorized:
            status_code = "reset_authorized"
            status_label = "Reset Required (Authorized)"
        elif reset_required:
            status_code = "reset_required"
            status_label = "Reset Required"
        elif is_authorized:
            status_code = "authorized_pending"
            status_label = "Enrollment Authorized"
        else:
            status_code = "not_authorized"
            status_label = "Needs Enrollment"
        meta[uid] = {
            "is_enrolled": is_enrolled,
            "is_authorized": is_authorized,
            "needs_enrollment": not is_enrolled,
            "reset_required": reset_required,
            "status_code": status_code,
            "status_label": status_label,
        }
    return meta


def invalidate_staff_sessions_including_pending(user_id: int) -> int:
    """Terminate all active authenticated sessions AND pending staff 2FA sessions for user_id."""
    removed = 0
    uid_int = int(user_id)
    uid_str = str(uid_int)
    keys_to_delete = []
    for session_obj in Session.objects.filter(expire_date__gte=timezone.now()):
        try:
            data = session_obj.get_decoded()
        except Exception:
            continue
        pending = data.get("_staff_otp_pending")
        matches_auth = str(data.get("_auth_user_id")) == uid_str
        matches_pending = isinstance(pending, dict) and pending.get("user_id") == uid_int
        if matches_auth or matches_pending:
            keys_to_delete.append(session_obj.session_key)
    if keys_to_delete:
        removed, _ = Session.objects.filter(session_key__in=keys_to_delete).delete()
    return removed


def _generate_recovery_code_plaintext() -> str:
    """Return a CSPRNG 12-character grouped recovery code XXXX-XXXX-XXXX."""
    chars = [secrets.choice(_RECOVERY_ALPHABET) for _ in range(12)]
    return f"{''.join(chars[:4])}-{''.join(chars[4:8])}-{''.join(chars[8:12])}"


def build_qr_data_uri(otpauth_uri: str) -> str:
    """Render an inline base64 PNG QR data URI in memory without writing to disk or URLs."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f5a2c", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{encoded}"


def get_formatted_manual_totp_secret(device: EncryptedTOTPDevice) -> str:
    """Decrypt in memory strictly for initial unconfirmed enrollment display."""
    if device.confirmed:
        raise PermissionDenied("TOTP secret cannot be viewed after device confirmation.")
    hex_secret = decrypt_totp_secret(device.encrypted_key)
    b32 = base64.b32encode(bytes.fromhex(hex_secret)).decode("ascii")
    return " ".join(b32[i : i + 4] for i in range(0, len(b32), 4))


def authorize_staff_enrollment(
    *,
    target_user_id: int,
    performed_by: User | None = None,
    note: str = "",
) -> tuple[bool, str, User]:
    """Authorize two-factor enrollment for an eligible staff user and write an AdminAuditLog entry."""
    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=target_user_id)
        if locked_user.role not in STAFF_ROLES:
            raise PermissionDenied("Two-factor enrollment authorization applies only to staff accounts.")
        if not locked_user.is_active or getattr(locked_user, "is_archived", False):
            return (
                False,
                f"Cannot authorize two-factor enrollment for inactive or archived account {locked_user.full_name}.",
                locked_user,
            )

        if performed_by is not None:
            if (
                performed_by.role != User.Role.SUPER_ADMIN
                or not performed_by.is_active
                or getattr(performed_by, "is_archived", False)
            ):
                raise PermissionDenied("Only active Super Administrators may authorize staff enrollment.")
            if performed_by.pk == locked_user.pk:
                return (
                    False,
                    "Super Administrators cannot authorize their own two-factor enrollment from the web dashboard.",
                    locked_user,
                )

        if get_confirmed_totp_device(locked_user) is not None:
            return (
                False,
                f"{locked_user.full_name} already has a confirmed authenticator. Use Reset Authenticator if re-enrollment is needed.",
                locked_user,
            )

        now = timezone.now()
        config, _created = StaffTwoFactorConfig.objects.select_for_update().get_or_create(
            user=locked_user,
            defaults={"enrollment_required": True},
        )
        prev_state = "Reset Required" if config.last_reset_at is not None else "Needs Enrollment"
        config.enrollment_required = True
        config.enrollment_authorized = True
        config.enrollment_authorized_at = now
        config.enrollment_authorized_by = performed_by
        config.save(
            update_fields=[
                "enrollment_required",
                "enrollment_authorized",
                "enrollment_authorized_at",
                "enrollment_authorized_by",
                "updated_at",
            ]
        )

        actor_name = performed_by.full_name if performed_by is not None else "Owner CLI Operator"
        default_note = (
            f"Staff 2FA authenticator enrollment authorized by {performed_by.full_name}."
            if performed_by is not None
            else "Super Administrator 2FA enrollment authorized via owner-controlled CLI."
        )
        AdminAuditLog.objects.create(
            subject=locked_user,
            subject_name_snapshot=locked_user.full_name,
            subject_cnic_snapshot=locked_user.cnic,
            performed_by=performed_by,
            performed_by_name_snapshot=actor_name,
            event=AdminAuditLog.Event.MFA_ENROLL_AUTHORIZED,
            from_value=prev_state,
            to_value="Enrollment Authorized",
            note=(note or default_note).strip(),
        )
        return (
            True,
            f"Two-factor authenticator enrollment authorized for {locked_user.full_name} ({locked_user.get_role_display()}).",
            locked_user,
        )


def reset_staff_two_factor(
    *,
    target_user_id: int,
    performed_by: User | None = None,
    authorize_reenrollment: bool = True,
    reason: str = "",
) -> tuple[bool, str, User, int]:
    """Revoke TOTP devices & unused recovery codes, kill all sessions, require fresh enrollment, and audit."""
    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=target_user_id)
        if locked_user.role not in STAFF_ROLES:
            raise PermissionDenied("Two-factor reset applies only to staff accounts.")

        if performed_by is not None:
            if (
                performed_by.role != User.Role.SUPER_ADMIN
                or not performed_by.is_active
                or getattr(performed_by, "is_archived", False)
            ):
                raise PermissionDenied("Only active Super Administrators may reset officer authenticators.")
            if performed_by.pk == locked_user.pk:
                return (
                    False,
                    "Super Administrators cannot reset their own authenticator from the web dashboard. "
                    "Use the owner-controlled server CLI procedure.",
                    locked_user,
                    0,
                )
            if locked_user.role == User.Role.SUPER_ADMIN:
                return (
                    False,
                    "Super Administrator authenticator recovery must be performed via the owner-controlled server CLI procedure.",
                    locked_user,
                    0,
                )

        now = timezone.now()
        had_confirmed_device = EncryptedTOTPDevice.objects.filter(
            user=locked_user,
            confirmed=True,
        ).exists()

        # Revoke all old TOTP devices (confirmed and unconfirmed)
        EncryptedTOTPDevice.objects.filter(user=locked_user).delete()

        # Revoke all unused recovery codes so none remain usable
        StaffRecoveryCode.objects.filter(user=locked_user, used_at__isnull=True).update(
            used_at=now
        )

        config, _created = StaffTwoFactorConfig.objects.select_for_update().get_or_create(
            user=locked_user,
            defaults={"enrollment_required": True},
        )
        prev_state = (
            "Enrolled"
            if had_confirmed_device
            else ("Enrollment Authorized" if config.enrollment_authorized else "Unenrolled")
        )
        config.enrollment_required = True
        config.enrollment_authorized = bool(authorize_reenrollment)
        if authorize_reenrollment:
            config.enrollment_authorized_at = now
            config.enrollment_authorized_by = performed_by
        config.enrolled_at = None
        config.last_reset_at = now
        config.last_reset_by = performed_by
        config.save(
            update_fields=[
                "enrollment_required",
                "enrollment_authorized",
                "enrollment_authorized_at",
                "enrollment_authorized_by",
                "enrolled_at",
                "last_reset_at",
                "last_reset_by",
                "updated_at",
            ]
        )

        revoked_sessions = invalidate_staff_sessions_including_pending(locked_user.pk)

        actor_name = performed_by.full_name if performed_by is not None else "Owner CLI Operator"
        default_reason = (
            f"Staff 2FA authenticator and recovery codes revoked by {actor_name}; "
            f"active sessions invalidated ({revoked_sessions}); fresh enrollment required."
        )
        clean_reason = (reason or "").strip()
        audit_note = f"{clean_reason} ({default_reason})" if clean_reason else default_reason

        AdminAuditLog.objects.create(
            subject=locked_user,
            subject_name_snapshot=locked_user.full_name,
            subject_cnic_snapshot=locked_user.cnic,
            performed_by=performed_by,
            performed_by_name_snapshot=actor_name,
            event=AdminAuditLog.Event.MFA_RESET,
            from_value=prev_state,
            to_value="Reset Required (Enrollment Authorized)" if authorize_reenrollment else "Reset Required",
            note=audit_note,
        )
        return (
            True,
            f"Two-factor authenticator reset for {locked_user.full_name} ({locked_user.get_role_display()}). "
            f"Old authenticator and recovery codes were revoked, {revoked_sessions} session(s) ended, and fresh enrollment is required.",
            locked_user,
            revoked_sessions,
        )


def start_staff_totp_enrollment(user: User) -> EncryptedTOTPDevice:
    """Create or rotate an unconfirmed EncryptedTOTPDevice for an authorized un-enrolled staff user."""
    eligible, reason, msg = check_staff_totp_eligibility(user)
    if not eligible:
        raise PermissionDenied(msg or reason)

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=user.pk)
        if get_confirmed_totp_device(locked_user) is not None:
            raise ValidationError("Staff user already has a confirmed authenticator device.")
        config = StaffTwoFactorConfig.objects.select_for_update().filter(user=locked_user).first()
        if config is None or not config.enrollment_authorized:
            raise PermissionDenied("Two-factor enrollment is not authorized for this account.")

        EncryptedTOTPDevice.objects.filter(user=locked_user, confirmed=False).delete()
        return EncryptedTOTPDevice.create_for_user(
            user=locked_user,
            name="Authenticator",
            confirmed=False,
        )


def confirm_staff_totp_enrollment(
    *,
    user: User,
    device_id: int,
    raw_code: str,
) -> tuple[StaffTOTPVerifyResult, list[str]]:
    """Verify the first 6-digit TOTP code on an unconfirmed device, activate it, and mint recovery codes."""
    eligible, reason, msg = check_staff_totp_eligibility(user)
    if not eligible:
        return (StaffTOTPVerifyResult(verified=False, reason=reason, message=msg), [])

    cleaned_code = str(raw_code or "").strip()

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=user.pk)
        config = StaffTwoFactorConfig.objects.select_for_update().filter(user=locked_user).first()
        if config is None or not config.enrollment_authorized:
            return (
                StaffTOTPVerifyResult(
                    verified=False,
                    reason="not_authorized",
                    message="Two-factor enrollment is not authorized for this account.",
                ),
                [],
            )
        if get_confirmed_totp_device(locked_user) is not None:
            return (
                StaffTOTPVerifyResult(
                    verified=False,
                    reason="already_enrolled",
                    message="Your authenticator has already been enrolled. Please sign in and enter your authenticator code.",
                ),
                [],
            )

        device = (
            EncryptedTOTPDevice.objects.select_for_update()
            .filter(pk=device_id, user=locked_user, confirmed=False)
            .first()
        )
        if device is None:
            return (
                StaffTOTPVerifyResult(
                    verified=False,
                    reason="device_missing",
                    message="Your enrollment session expired or was reset. Please sign in again.",
                ),
                [],
            )

        allowed, throttle_info = device.verify_is_allowed()
        if not allowed:
            locked_until = (throttle_info or {}).get("locked_until")
            retry_after = (
                max(1, int((locked_until - timezone.now()).total_seconds()))
                if locked_until is not None
                else 5
            )
            return (
                StaffTOTPVerifyResult(
                    verified=False,
                    reason="throttled",
                    message=f"Too many incorrect attempts. Please wait {retry_after} seconds and try again.",
                    retry_after_seconds=retry_after,
                ),
                [],
            )

        if not device.verify_token(cleaned_code):
            return (
                StaffTOTPVerifyResult(
                    verified=False,
                    reason="invalid_totp",
                    message="Invalid 6-digit authenticator code. Confirm your device clock is synchronized and try again.",
                ),
                [],
            )

        now = timezone.now()
        device.confirmed = True
        device.save(update_fields=["confirmed"])
        EncryptedTOTPDevice.objects.filter(user=locked_user, confirmed=False).exclude(pk=device.pk).delete()

        # Revoke any leftover unused recovery codes and mint a fresh set
        StaffRecoveryCode.objects.filter(user=locked_user, used_at__isnull=True).update(used_at=now)
        plaintext_codes: list[str] = []
        for _ in range(DEFAULT_RECOVERY_CODE_COUNT):
            raw_rec = _generate_recovery_code_plaintext()
            StaffRecoveryCode.create_with_code(user=locked_user, raw_code=raw_rec)
            plaintext_codes.append(raw_rec)

        config.enrollment_required = True
        config.enrollment_authorized = True
        config.enrolled_at = now
        config.last_verified_at = now
        config.save(
            update_fields=[
                "enrollment_required",
                "enrollment_authorized",
                "enrolled_at",
                "last_verified_at",
                "updated_at",
            ]
        )

        AdminAuditLog.objects.create(
            subject=locked_user,
            subject_name_snapshot=locked_user.full_name,
            subject_cnic_snapshot=locked_user.cnic,
            performed_by=locked_user,
            performed_by_name_snapshot=locked_user.full_name,
            event=AdminAuditLog.Event.MFA_ENROLLED,
            from_value="Enrollment Authorized",
            to_value="Authenticator Enrolled",
            note="Staff member completed authenticator QR enrollment and generated one-time recovery codes.",
        )

    return (
        StaffTOTPVerifyResult(
            verified=True,
            method="totp_enroll",
            reason="enrolled",
            message="Authenticator enrolled successfully.",
        ),
        plaintext_codes,
    )


def _recovery_attempt_bucket(user_id: int) -> str:
    digest = hash_security_token(f"staff_2fa_rec:{int(user_id)}")[:32]
    return f"{STAFF_RECOVERY_ATTEMPT_PREFIX}{digest}"


def _is_staff_recovery_rate_limited(ip_address: str, user_id: int) -> bool:
    window_seconds = max(60, int(getattr(settings, "STAFF_2FA_RECOVERY_WINDOW_SECONDS", 900)))
    max_attempts = max(1, int(getattr(settings, "STAFF_2FA_RECOVERY_MAX_ATTEMPTS", 5)))
    cutoff = timezone.now() - timedelta(seconds=window_seconds)
    bucket = _recovery_attempt_bucket(user_id)
    user_failures = LoginAttempt.objects.filter(
        identifier=bucket,
        succeeded=False,
        timestamp__gte=cutoff,
    ).count()
    ip_failures = LoginAttempt.objects.filter(
        ip_address=ip_address,
        identifier__startswith=STAFF_RECOVERY_ATTEMPT_PREFIX,
        succeeded=False,
        timestamp__gte=cutoff,
    ).count()
    return user_failures >= max_attempts or ip_failures >= max_attempts * 2


def verify_staff_second_factor(
    *,
    user: User,
    raw_code: str,
    ip_address: str = "127.0.0.1",
) -> StaffTOTPVerifyResult:
    """Verify an enrolled staff member's 6-digit TOTP code OR single-use recovery code."""
    eligible, reason, msg = check_staff_totp_eligibility(user)
    if not eligible:
        return StaffTOTPVerifyResult(verified=False, reason=reason, message=msg)

    raw_input = str(raw_code or "").strip()
    compact = StaffRecoveryCode.normalize_code(raw_input)
    is_six_digit_totp = raw_input.isascii() and raw_input.isdigit() and len(raw_input) == 6

    if not raw_input:
        return StaffTOTPVerifyResult(
            verified=False,
            reason="empty_code",
            message="Please enter a 6-digit authenticator code or an unused recovery code.",
        )

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=user.pk)
        eligible_locked, reason_locked, msg_locked = check_staff_totp_eligibility(locked_user)
        if not eligible_locked:
            return StaffTOTPVerifyResult(verified=False, reason=reason_locked, message=msg_locked)

        device = (
            EncryptedTOTPDevice.objects.select_for_update()
            .filter(user=locked_user, confirmed=True)
            .order_by("-last_used_at", "-created_at", "-id")
            .first()
        )
        if device is None:
            return StaffTOTPVerifyResult(
                verified=False,
                reason="device_missing",
                message="No active authenticator is configured for this account. Please contact your Super Administrator.",
            )

        now = timezone.now()

        # Case 1: 6-digit TOTP verification
        if is_six_digit_totp:
            allowed, throttle_info = device.verify_is_allowed()
            if not allowed:
                locked_until = (throttle_info or {}).get("locked_until")
                retry_after = (
                    max(1, int((locked_until - now).total_seconds()))
                    if locked_until is not None
                    else 5
                )
                return StaffTOTPVerifyResult(
                    verified=False,
                    reason="throttled",
                    message=(
                        f"Too many incorrect authenticator attempts. Please wait {retry_after} seconds "
                        "or enter an unused recovery code."
                    ),
                    retry_after_seconds=retry_after,
                )

            if device.verify_token(raw_input):
                StaffTwoFactorConfig.objects.filter(user=locked_user).update(
                    last_verified_at=now,
                    updated_at=now,
                )
                return StaffTOTPVerifyResult(
                    verified=True,
                    method="totp",
                    reason="verified",
                    message="Authenticator code verified.",
                )

            return StaffTOTPVerifyResult(
                verified=False,
                reason="invalid_totp",
                message="Invalid or expired 6-digit authenticator code. Please try again with the current code.",
            )

        # Case 2: One-time recovery code verification (alphanumeric >= 8 chars)
        if len(compact) < 8:
            # Ambiguous short/malformed input -> increment device throttle gently and reject
            device.throttle_increment(commit=True)
            return StaffTOTPVerifyResult(
                verified=False,
                reason="invalid_format",
                message="Enter a valid 6-digit authenticator code or an unused 12-character recovery code.",
            )

        if _is_staff_recovery_rate_limited(ip_address, locked_user.pk):
            return StaffTOTPVerifyResult(
                verified=False,
                reason="recovery_throttled",
                message="Too many failed recovery code attempts. Please wait 15 minutes before trying again.",
                retry_after_seconds=900,
            )

        bucket = _recovery_attempt_bucket(locked_user.pk)
        unused_codes = list(
            StaffRecoveryCode.objects.select_for_update()
            .filter(user=locked_user, used_at__isnull=True)
            .order_by("created_at", "id")
        )
        matched_code = None
        for candidate in unused_codes:
            if candidate.matches_code(raw_input):
                matched_code = candidate
                break

        if matched_code is not None:
            matched_code.used_at = now
            matched_code.save(update_fields=["used_at"])
            device.throttle_reset(commit=True)
            StaffTwoFactorConfig.objects.filter(user=locked_user).update(
                last_verified_at=now,
                updated_at=now,
            )
            LoginAttempt.objects.create(
                ip_address=ip_address,
                identifier=bucket,
                succeeded=True,
            )
            remaining = max(0, len(unused_codes) - 1)
            AdminAuditLog.objects.create(
                subject=locked_user,
                subject_name_snapshot=locked_user.full_name,
                subject_cnic_snapshot=locked_user.cnic,
                performed_by=locked_user,
                performed_by_name_snapshot=locked_user.full_name,
                event=AdminAuditLog.Event.MFA_RECOVERY_CODE_USED,
                from_value="Unused Recovery Code",
                to_value=f"Consumed ({remaining} remaining)",
                note="Staff member signed in using a single-use 2FA recovery code.",
            )
            return StaffTOTPVerifyResult(
                verified=True,
                method="recovery_code",
                reason="verified",
                message="Recovery code accepted.",
            )

        LoginAttempt.objects.create(
            ip_address=ip_address,
            identifier=bucket,
            succeeded=False,
        )
        return StaffTOTPVerifyResult(
            verified=False,
            reason="invalid_recovery_code",
            message="Invalid or already-used recovery code. Please check your saved codes and try again.",
        )

