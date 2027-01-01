"""Stage 2 Citizen Email OTP service engine.

Implements CSPRNG 6-digit OTP generation, keyed HMAC-SHA256 digest persistence,
citizen eligibility checks, atomic pre-SMTP send-attempt reservations,
PostgreSQL-serialized cooldown & hourly resend/abuse caps, HTML/text email
delivery via send_portal_email(), and atomic single-use verification.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
import secrets
from dataclasses import dataclass
from datetime import timedelta

from django.conf import settings
from django.db import connection, transaction
from django.db.models import Q
from django.template.loader import render_to_string
from django.utils import timezone

from .email_service import send_portal_email
from .email_verification import get_verified_client_ip, mask_email_address
from .models import CitizenLoginOTPChallenge, CitizenLoginOTPSendLog, User
from .otp_crypto import _get_email_otp_hmac_key

logger = logging.getLogger(__name__)

CITIZEN_LOGIN_OTP_EMAIL_SUBJECT = "Your Login Verification Code \u2014 Mirpur Citizen Portal"
_SIX_DIGIT_RE = re.compile(r"^[0-9]{6}$")

_OTP_DELIVERY_ERROR_MESSAGES = {
    "missing_smtp_password": (
        "Mail server credentials are not configured yet. Please try requesting a new code shortly."
    ),
    "missing_smtp_user": (
        "Mail sender account is not configured yet. Please try requesting a new code shortly."
    ),
    "smtp_auth_failed": (
        "Email delivery is temporarily unavailable due to mail authentication. Please try again shortly."
    ),
    "smtp_connection_failed": (
        "Could not reach the mail server right now. Please try resending your verification code in a moment."
    ),
    "smtp_recipient_refused": (
        "Your registered email address could not accept the verification code right now. Please try again shortly."
    ),
    "smtp_config_invalid": (
        "Email delivery settings are unavailable. Please contact portal support."
    ),
}


@dataclass(frozen=True)
class CitizenOTPIssueResult:
    delivered: bool
    challenge_id: int | None = None
    reason: str = ""
    error_code: str | None = None
    message: str = ""
    retry_after_seconds: int = 0
    expires_at: object = None


@dataclass(frozen=True)
class CitizenOTPVerifyResult:
    verified: bool
    reason: str = ""
    message: str = ""
    challenge_id: int | None = None
    attempts_remaining: int = 0


def get_citizen_otp_expiry_seconds() -> int:
    return max(60, int(getattr(settings, "OTP_EMAIL_EXPIRY_SECONDS", 300) or 300))


def get_citizen_otp_max_attempts() -> int:
    return max(1, int(getattr(settings, "OTP_EMAIL_MAX_ATTEMPTS", 5) or 5))


def get_citizen_otp_cooldown_seconds() -> int:
    return max(0, int(getattr(settings, "OTP_EMAIL_RESEND_COOLDOWN_SECONDS", 60) or 60))


def get_citizen_otp_hourly_resend_limit() -> int:
    return max(1, int(getattr(settings, "OTP_EMAIL_HOURLY_RESEND_LIMIT", 3) or 3))


def get_citizen_otp_hourly_ip_limit() -> int:
    base = get_citizen_otp_hourly_resend_limit()
    return max(base, int(getattr(settings, "OTP_EMAIL_HOURLY_IP_LIMIT", 15) or 15))


def get_citizen_otp_hourly_failure_limit() -> int:
    base = get_citizen_otp_hourly_resend_limit()
    return max(base * 2, int(getattr(settings, "OTP_EMAIL_HOURLY_FAILURE_LIMIT", 6) or 6))


def get_citizen_otp_pending_stale_seconds() -> int:
    email_timeout = max(5, int(getattr(settings, "EMAIL_TIMEOUT", 15) or 15))
    return max(
        email_timeout + 30,
        int(getattr(settings, "OTP_EMAIL_PENDING_STALE_SECONDS", 60) or 60),
    )


def get_citizen_otp_remaining_cooldown_seconds(user: User | None) -> int:
    """Return read-only remaining resend cooldown seconds for an eligible user."""
    if user is None or not getattr(user, "pk", None):
        return 0
    cooldown = get_citizen_otp_cooldown_seconds()
    if cooldown <= 0:
        return 0
    now = timezone.now()
    cooldown_cutoff = now - timedelta(seconds=cooldown)
    latest_sent = (
        CitizenLoginOTPSendLog.objects.filter(
            user=user,
            was_delivered=True,
            created_at__gte=cooldown_cutoff,
        )
        .order_by("-created_at", "-id")
        .first()
    )
    if latest_sent is None:
        return 0
    remaining = (latest_sent.created_at + timedelta(seconds=cooldown) - now).total_seconds()
    return max(0, int(math.ceil(remaining)))


def _acquire_ip_advisory_lock(ip_address: str) -> None:
    """Acquire a transaction-scoped PostgreSQL advisory lock for IP-level rate limiting.

    Must always be acquired BEFORE locking User rows to maintain a single global
    lock order (IP advisory lock -> User row lock) and prevent deadlocks.
    """
    if not ip_address or connection.vendor != "postgresql":
        return
    digest = hashlib.sha256(f"citizen_login_otp_ip:{ip_address}".encode("utf-8")).digest()
    lock_id = int.from_bytes(digest[:8], byteorder="big", signed=True)
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [lock_id])


def generate_six_digit_otp() -> str:
    """Return a cryptographically random 6-digit numeric string preserving leading zeros."""
    digits = int(getattr(settings, "OTP_EMAIL_DIGITS", 6) or 6)
    bound = 10**digits
    return f"{secrets.randbelow(bound):0{digits}d}"


def check_citizen_otp_eligibility(user: User | None) -> tuple[bool, str, str]:
    """Verify user is an active, non-archived CITIZEN with a non-empty verified email."""
    if user is None:
        return (False, "user_missing", "Citizen account is not eligible for email OTP verification.")
    if getattr(user, "role", None) != User.Role.CITIZEN:
        return (False, "invalid_role", "Email login OTP is restricted to citizen accounts.")
    if not getattr(user, "is_active", False):
        return (False, "inactive_account", "Your account has been deactivated. Please contact portal support.")
    if getattr(user, "is_archived", False):
        return (False, "archived_account", "Your account is archived and cannot sign in.")
    email = str(getattr(user, "email", "") or "").strip()
    if not email:
        return (
            False,
            "missing_email",
            "A registered verified email address is required for two-factor verification.",
        )
    if not getattr(user, "is_email_verified", False):
        return (
            False,
            "unverified_email",
            "Please verify your email address before completing email OTP verification.",
        )
    return (True, "", "")


def _counted_send_q() -> Q:
    """Rows counted toward delivered/reserved hourly quotas (DELIVERED + PENDING)."""
    return Q(status=CitizenLoginOTPSendLog.Status.DELIVERED) | Q(
        status=CitizenLoginOTPSendLog.Status.PENDING
    ) | Q(was_delivered=True)


def check_citizen_otp_send_limits(
    user: User,
    ip_address: str,
    *,
    enforce_cooldown: bool = True,
) -> tuple[bool, int, str, str]:
    """Check in-flight pending send, cooldown, hourly per-account, IP, and failure caps.

    Returns (allowed, retry_after_seconds, reason_code, user_message).
    """
    now = timezone.now()
    cooldown = get_citizen_otp_cooldown_seconds()
    hourly_limit = get_citizen_otp_hourly_resend_limit()
    hourly_ip_limit = get_citizen_otp_hourly_ip_limit()
    hourly_failure_limit = get_citizen_otp_hourly_failure_limit()
    pending_stale_seconds = get_citizen_otp_pending_stale_seconds()

    # 1. Active in-flight reservation check blocks parallel sends for the same user
    #    (both initial issuance and resend) so out-of-order emails cannot race.
    in_flight_cutoff = now - timedelta(seconds=pending_stale_seconds)
    in_flight = (
        CitizenLoginOTPSendLog.objects.filter(
            user=user,
            status=CitizenLoginOTPSendLog.Status.PENDING,
            was_delivered=False,
            created_at__gte=in_flight_cutoff,
        )
        .order_by("-created_at", "-id")
        .first()
    )
    if in_flight is not None:
        remaining = max(
            1,
            int(
                math.ceil(
                    (in_flight.created_at + timedelta(seconds=pending_stale_seconds) - now).total_seconds()
                )
            ),
        )
        return (
            False,
            remaining,
            "send_in_progress",
            "A verification code is already being sent. Please wait a moment before trying again.",
        )

    # 2. Resend cooldown (applies to delivered sends within cooldown window)
    if enforce_cooldown and cooldown > 0:
        cooldown_cutoff = now - timedelta(seconds=cooldown)
        latest_sent = (
            CitizenLoginOTPSendLog.objects.filter(
                user=user,
                was_delivered=True,
                created_at__gte=cooldown_cutoff,
            )
            .order_by("-created_at", "-id")
            .first()
        )
        if latest_sent is not None:
            remaining = max(
                1,
                int(math.ceil((latest_sent.created_at + timedelta(seconds=cooldown) - now).total_seconds())),
            )
            return (
                False,
                remaining,
                "cooldown_active",
                f"Please wait {remaining} seconds before requesting another verification code.",
            )

    # 3. Hourly per-account quota counts DELIVERED and PENDING reservations (incl. stale PENDING)
    hour_cutoff = now - timedelta(hours=1)
    recent_user_sends = CitizenLoginOTPSendLog.objects.filter(
        _counted_send_q(),
        user=user,
        created_at__gte=hour_cutoff,
    ).order_by("created_at", "id")
    if recent_user_sends.count() >= hourly_limit:
        oldest = recent_user_sends.first()
        retry_after = (
            max(60, int(math.ceil((oldest.created_at + timedelta(hours=1) - now).total_seconds())))
            if oldest
            else 3600
        )
        return (
            False,
            retry_after,
            "hourly_limit_reached",
            "Maximum verification code limit reached for this hour. Please wait before trying again.",
        )

    # 4. Hourly per-account FAILED delivery retry cap
    recent_user_failures = CitizenLoginOTPSendLog.objects.filter(
        user=user,
        status=CitizenLoginOTPSendLog.Status.FAILED,
        was_delivered=False,
        created_at__gte=hour_cutoff,
    ).count()
    if recent_user_failures >= hourly_failure_limit:
        return (
            False,
            300,
            "delivery_retry_limit_reached",
            "Too many failed email delivery attempts. Please wait a few minutes before trying again.",
        )

    # 5. Hourly per-IP quotas (DELIVERED + PENDING, and FAILED cap)
    if ip_address:
        recent_ip_sends = CitizenLoginOTPSendLog.objects.filter(
            _counted_send_q(),
            ip_address=ip_address,
            created_at__gte=hour_cutoff,
        ).order_by("created_at", "id")
        if recent_ip_sends.count() >= hourly_ip_limit:
            oldest_ip = recent_ip_sends.first()
            retry_after = (
                max(60, int(math.ceil((oldest_ip.created_at + timedelta(hours=1) - now).total_seconds())))
                if oldest_ip
                else 3600
            )
            return (
                False,
                retry_after,
                "ip_hourly_limit_reached",
                "Too many verification code requests from your connection. Please try again later.",
            )

        recent_ip_failures = CitizenLoginOTPSendLog.objects.filter(
            ip_address=ip_address,
            status=CitizenLoginOTPSendLog.Status.FAILED,
            was_delivered=False,
            created_at__gte=hour_cutoff,
        ).count()
        if recent_ip_failures >= max(hourly_ip_limit * 2, 30):
            return (
                False,
                300,
                "ip_failure_limit_reached",
                "Too many failed verification code requests from your connection. Please try again shortly.",
            )

    return (True, 0, "", "")


def _render_and_send_citizen_otp_email(user: User, raw_code: str, expiry_seconds: int) -> tuple[bool, str | None]:
    """Render minimal-PII HTML/text OTP emails and deliver synchronously via send_portal_email()."""
    expiry_minutes = max(1, expiry_seconds // 60)
    context = {
        "full_name": user.full_name,
        "masked_email": mask_email_address(user.email),
        "otp_code": raw_code,
        "expiry_minutes": expiry_minutes,
    }
    text_body = render_to_string("emails/citizen_login_otp.txt", context)
    html_body = render_to_string("emails/citizen_login_otp.html", context)
    return send_portal_email(
        subject=CITIZEN_LOGIN_OTP_EMAIL_SUBJECT,
        text_body=text_body,
        html_body=html_body,
        recipient_list=[str(user.email).strip().lower()],
        scope="Citizen login OTP",
        log_label=f"user_id={user.pk}",
    )


def _mark_reservation_failed(reservation_id: int) -> None:
    CitizenLoginOTPSendLog.objects.filter(pk=reservation_id).update(
        status=CitizenLoginOTPSendLog.Status.FAILED,
        was_delivered=False,
        updated_at=timezone.now(),
    )


def _dispatch_citizen_login_otp(
    user: User,
    *,
    request=None,
    ip_address: str | None = None,
    enforce_cooldown: bool,
) -> CitizenOTPIssueResult:
    """Reserve a send slot atomically, release DB locks before SMTP I/O, then commit challenge."""
    user_pk = getattr(user, "pk", None)
    if not user_pk:
        eligible, reason, msg = check_citizen_otp_eligibility(None)
        return CitizenOTPIssueResult(delivered=False, reason=reason, message=msg)

    # Ensure HMAC key is configured before reserving a slot or attempting SMTP delivery.
    prelim_user = User.objects.filter(pk=user_pk).first()
    eligible, reason, msg = check_citizen_otp_eligibility(prelim_user)
    if not eligible:
        return CitizenOTPIssueResult(delivered=False, reason=reason, message=msg)
    _get_email_otp_hmac_key()

    resolved_ip = (ip_address or (get_verified_client_ip(request) if request is not None else "") or "127.0.0.1").strip()

    # Phase 1: Short atomic reservation transaction (IP advisory lock -> User row lock).
    # Commits a PENDING send-log slot and immediately releases ALL DB locks before SMTP I/O.
    with transaction.atomic():
        _acquire_ip_advisory_lock(resolved_ip)
        locked_user = User.objects.select_for_update().filter(pk=user_pk).first()
        eligible, reason, msg = check_citizen_otp_eligibility(locked_user)
        if not eligible:
            return CitizenOTPIssueResult(delivered=False, reason=reason, message=msg)

        allowed, retry_after, limit_reason, limit_msg = check_citizen_otp_send_limits(
            locked_user,
            resolved_ip,
            enforce_cooldown=enforce_cooldown,
        )
        if not allowed:
            return CitizenOTPIssueResult(
                delivered=False,
                reason=limit_reason,
                message=limit_msg,
                retry_after_seconds=retry_after,
            )

        reservation = CitizenLoginOTPSendLog.objects.create(
            user=locked_user,
            ip_address=resolved_ip,
            status=CitizenLoginOTPSendLog.Status.PENDING,
            was_delivered=False,
        )
        target_user = locked_user
        reservation_id = reservation.pk

    # Phase 2: SMTP network I/O runs completely OUTSIDE any DB transaction or row lock.
    expiry_seconds = get_citizen_otp_expiry_seconds()
    raw_code = generate_six_digit_otp()
    try:
        try:
            sent_ok, err_code = _render_and_send_citizen_otp_email(target_user, raw_code, expiry_seconds)
        except Exception:
            _mark_reservation_failed(reservation_id)
            raise

        now = timezone.now()
        if not sent_ok:
            _mark_reservation_failed(reservation_id)
            logger.warning(
                "Citizen login OTP email delivery failed (user_id=%s code=%s)",
                target_user.pk,
                err_code or "delivery_failed",
            )
            return CitizenOTPIssueResult(
                delivered=False,
                reason="delivery_failed",
                error_code=err_code or "delivery_failed",
                message=_OTP_DELIVERY_ERROR_MESSAGES.get(
                    err_code or "",
                    "We could not deliver your verification code email right now. Please try again in a moment.",
                ),
            )

        # Phase 3: Short atomic commit transaction supersedes older active challenges,
        # persists the HMAC digest of the delivered code, and marks reservation DELIVERED.
        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=target_user.pk)
            recheck_ok, recheck_reason, recheck_msg = check_citizen_otp_eligibility(locked_user)
            if not recheck_ok:
                CitizenLoginOTPSendLog.objects.filter(pk=reservation_id).update(
                    status=CitizenLoginOTPSendLog.Status.DELIVERED,
                    was_delivered=True,
                    updated_at=now,
                )
                return CitizenOTPIssueResult(delivered=False, reason=recheck_reason, message=recheck_msg)

            # Guard against a hung pre-stale reservation waking up after a newer send completed.
            newer_delivered_exists = CitizenLoginOTPSendLog.objects.filter(
                user=locked_user,
                status=CitizenLoginOTPSendLog.Status.DELIVERED,
                pk__gt=reservation_id,
            ).exists()
            if newer_delivered_exists:
                CitizenLoginOTPSendLog.objects.filter(pk=reservation_id).update(
                    status=CitizenLoginOTPSendLog.Status.DELIVERED,
                    was_delivered=True,
                    updated_at=now,
                )
                return CitizenOTPIssueResult(
                    delivered=False,
                    reason="superseded",
                    message="A newer verification code was already sent. Please use the latest email.",
                )

            CitizenLoginOTPChallenge.objects.select_for_update().filter(
                user=locked_user,
                used_at__isnull=True,
                superseded_at__isnull=True,
                locked_at__isnull=True,
            ).update(superseded_at=now)

            challenge = CitizenLoginOTPChallenge.create_challenge(
                user=locked_user,
                raw_code=raw_code,
                expires_at=now + timedelta(seconds=expiry_seconds),
                request_ip=resolved_ip,
            )
            CitizenLoginOTPSendLog.objects.filter(pk=reservation_id).update(
                status=CitizenLoginOTPSendLog.Status.DELIVERED,
                was_delivered=True,
                updated_at=now,
            )

        return CitizenOTPIssueResult(
            delivered=True,
            challenge_id=challenge.pk,
            reason="sent",
            message=f"A 6-digit verification code has been sent to {mask_email_address(locked_user.email)}.",
            retry_after_seconds=get_citizen_otp_cooldown_seconds(),
            expires_at=challenge.expires_at,
        )
    finally:
        raw_code = ""


def issue_citizen_login_otp(
    user: User,
    *,
    request=None,
    ip_address: str | None = None,
) -> CitizenOTPIssueResult:
    """Create and send an initial 6-digit citizen login OTP without superseding prior valid codes until delivered."""
    return _dispatch_citizen_login_otp(
        user,
        request=request,
        ip_address=ip_address,
        enforce_cooldown=False,
    )


def resend_citizen_login_otp(
    user: User,
    *,
    request=None,
    ip_address: str | None = None,
) -> CitizenOTPIssueResult:
    """Resend a replacement 6-digit citizen login OTP subject to 60s cooldown and hourly limits."""
    return _dispatch_citizen_login_otp(
        user,
        request=request,
        ip_address=ip_address,
        enforce_cooldown=True,
    )


def verify_citizen_login_otp(
    *,
    user: User,
    raw_code: str,
    challenge_id: int | None = None,
) -> CitizenOTPVerifyResult:
    """Atomically verify a citizen login OTP without logging the user in or mutating session auth state."""
    if user is None or not getattr(user, "pk", None):
        return CitizenOTPVerifyResult(
            verified=False,
            reason="user_missing",
            message="Invalid citizen account.",
        )

    max_attempts = get_citizen_otp_max_attempts()
    cleaned_code = str(raw_code or "").strip()

    with transaction.atomic():
        locked_user = User.objects.select_for_update().filter(pk=user.pk).first()
        eligible, reason, msg = check_citizen_otp_eligibility(locked_user)
        if not eligible:
            return CitizenOTPVerifyResult(verified=False, reason=reason, message=msg)

        qs = CitizenLoginOTPChallenge.objects.select_for_update().filter(user=locked_user)
        if challenge_id is not None:
            challenge = qs.filter(pk=challenge_id).first()
        else:
            challenge = (
                qs.filter(
                    used_at__isnull=True,
                    superseded_at__isnull=True,
                )
                .order_by("-created_at", "-id")
                .first()
                or qs.order_by("-created_at", "-id").first()
            )

        if challenge is None:
            return CitizenOTPVerifyResult(
                verified=False,
                reason="challenge_not_found",
                message="No verification challenge was found. Please request a new verification code.",
            )

        if challenge.used_at is not None:
            return CitizenOTPVerifyResult(
                verified=False,
                reason="already_used",
                message="This verification code has already been used. Please request a new code.",
                challenge_id=challenge.pk,
            )

        if challenge.superseded_at is not None:
            return CitizenOTPVerifyResult(
                verified=False,
                reason="superseded",
                message="A newer verification code was sent. Please enter the most recent code.",
                challenge_id=challenge.pk,
            )

        now = timezone.now()
        if challenge.locked_at is not None or challenge.failed_attempts >= max_attempts:
            if challenge.locked_at is None:
                challenge.locked_at = now
                challenge.save(update_fields=["locked_at"])
            return CitizenOTPVerifyResult(
                verified=False,
                reason="locked",
                message="Too many incorrect verification attempts. Please request a new verification code.",
                challenge_id=challenge.pk,
                attempts_remaining=0,
            )

        if now > challenge.expires_at:
            return CitizenOTPVerifyResult(
                verified=False,
                reason="expired",
                message="This verification code has expired. Please request a new verification code.",
                challenge_id=challenge.pk,
                attempts_remaining=max(0, max_attempts - challenge.failed_attempts),
            )

        if _SIX_DIGIT_RE.match(cleaned_code) and challenge.matches_code(cleaned_code):
            challenge.used_at = now
            challenge.save(update_fields=["used_at"])
            return CitizenOTPVerifyResult(
                verified=True,
                reason="verified",
                message="Verification code confirmed.",
                challenge_id=challenge.pk,
                attempts_remaining=max(0, max_attempts - challenge.failed_attempts),
            )

        challenge.failed_attempts += 1
        update_fields = ["failed_attempts"]
        if challenge.failed_attempts >= max_attempts:
            challenge.locked_at = now
            update_fields.append("locked_at")
            reason_code = "locked"
            err_msg = "Too many incorrect verification attempts. Please request a new verification code."
        else:
            reason_code = "invalid_code"
            err_msg = "Invalid verification code. Please check the 6-digit code sent to your email."
        challenge.save(update_fields=update_fields)

        return CitizenOTPVerifyResult(
            verified=False,
            reason=reason_code,
            message=err_msg,
            challenge_id=challenge.pk,
            attempts_remaining=max(0, max_attempts - challenge.failed_attempts),
        )
