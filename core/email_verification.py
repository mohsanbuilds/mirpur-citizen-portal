import ipaddress
import logging
import math
import secrets
from datetime import timedelta

from django.conf import settings
from django.core.mail import EmailMultiAlternatives  # noqa: F401 (re-exported for test patching compatibility)
from django.db import transaction
from django.db.models import Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from .email_service import (
    build_public_portal_url,
    hash_security_token,
    send_portal_email,
)
from .models import (
    EmailVerificationSendLog,
    EmailVerificationToken,
    User,
    normalize_email_address,
)

logger = logging.getLogger(__name__)

VERIFICATION_EMAIL_SUBJECT = "Verify your email \u2014 Mirpur Citizen Portal"
LOCAL_DEV_HOSTS = {"127.0.0.1", "localhost", "testserver"}


def get_verified_client_ip(request) -> str:
    """Return validated REMOTE_ADDR, honoring X-Forwarded-For only from configured trusted proxies."""
    remote_raw = str(request.META.get("REMOTE_ADDR", "") or "").strip()
    try:
        remote_ip = str(ipaddress.ip_address(remote_raw))
    except ValueError:
        remote_ip = "127.0.0.1"

    trusted_proxies = set(getattr(settings, "TRUSTED_PROXY_IPS", []) or [])
    if remote_ip in trusted_proxies:
        xff = str(request.META.get("HTTP_X_FORWARDED_FOR", "") or "")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            for candidate in reversed(parts):
                try:
                    parsed = str(ipaddress.ip_address(candidate))
                except ValueError:
                    break
                if parsed not in trusted_proxies:
                    return parsed
    return remote_ip


def emails_match(email_a: str, email_b: str) -> bool:
    """Consistent case-insensitive email comparison preserving local-part dots and plus-tags."""
    a = str(email_a or "").strip().lower()
    b = str(email_b or "").strip().lower()
    return bool(a and b and a == b)


def mask_email_address(email: str) -> str:
    """Return a masked version of an email address (e.g. a***n@example.com)."""
    cleaned = str(email or "").strip()
    if "@" not in cleaned:
        return ""
    local_part, domain_part = cleaned.rsplit("@", 1)
    if len(local_part) <= 1:
        masked_local = f"{local_part}***"
    elif len(local_part) == 2:
        masked_local = f"{local_part[0]}*"
    else:
        masked_local = f"{local_part[0]}***{local_part[-1]}"
    return f"{masked_local}@{domain_part.lower()}"


def hash_verification_token(raw_token: str) -> str:
    """Return SHA-256 hex digest for storing and looking up single-use verification tokens."""
    return hash_security_token(raw_token)


def get_verification_expiry_seconds() -> int:
    return max(60, int(getattr(settings, "EMAIL_VERIFICATION_TIMEOUT", 86400)))


def get_verification_expiry_display() -> str:
    """Return a readable expiry window label (e.g. '24 hours')."""
    seconds = get_verification_expiry_seconds()
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    minutes = max(1, seconds // 60)
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def build_verification_url(raw_token: str, request=None) -> str:
    """Build verification link from configured trusted origin, never trusting arbitrary Host headers."""
    rel_path = reverse("verify_email_confirm", kwargs={"token": raw_token})
    return build_public_portal_url(rel_path, request=request)


def get_remaining_cooldown_seconds(email: str, user=None) -> int:
    """Return remaining cooldown seconds for resend countdown without modifying logs."""
    cooldown = max(0, int(getattr(settings, "EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS", 60)))
    if cooldown <= 0:
        return 0
    lookup_email = str(email or "").strip().lower()
    query = Q()
    if lookup_email:
        query |= Q(email__iexact=lookup_email)
    if user is not None and getattr(user, "pk", None):
        query |= Q(user_id=user.pk)
    if not query:
        return 0

    now = timezone.now()
    cutoff = now - timedelta(seconds=cooldown)
    latest = (
        EmailVerificationSendLog.objects.filter(
            query,
            Q(was_delivered=True) | Q(user__isnull=True),
            timestamp__gte=cutoff,
        )
        .order_by("-timestamp")
        .first()
    )
    if not latest:
        return 0
    remaining = (latest.timestamp + timedelta(seconds=cooldown) - now).total_seconds()
    return max(0, int(math.ceil(remaining)))


def check_verification_send_limits(email: str, ip_address: str, user=None):
    """Enforce cooldown and hourly caps independently per email/account and IP.

    Returns (allowed: bool, retry_after_seconds: int, message: str).
    """
    now = timezone.now()
    cooldown = max(0, int(getattr(settings, "EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS", 60)))
    hourly_email_limit = max(1, int(getattr(settings, "EMAIL_VERIFICATION_HOURLY_LIMIT_PER_EMAIL", 5)))
    hourly_ip_limit = max(1, int(getattr(settings, "EMAIL_VERIFICATION_HOURLY_LIMIT_PER_IP", 15)))

    lookup_email = str(email or "").strip().lower()
    email_or_user_q = Q()
    if lookup_email:
        email_or_user_q |= Q(email__iexact=lookup_email)
    if user is not None and getattr(user, "pk", None):
        email_or_user_q |= Q(user_id=user.pk)

    if email_or_user_q and cooldown > 0:
        remaining = get_remaining_cooldown_seconds(lookup_email, user=user)
        if remaining > 0:
            return (
                False,
                remaining,
                f"Please wait {remaining} seconds before requesting another verification email.",
            )

    hour_cutoff = now - timedelta(hours=1)
    throttled_request_q = Q(was_delivered=True) | Q(user__isnull=True)
    if email_or_user_q:
        recent_email_logs = EmailVerificationSendLog.objects.filter(
            email_or_user_q, throttled_request_q, timestamp__gte=hour_cutoff
        ).order_by("timestamp")
        if recent_email_logs.count() >= hourly_email_limit:
            oldest = recent_email_logs.first()
            retry_after = max(
                60,
                int(math.ceil((oldest.timestamp + timedelta(hours=1) - now).total_seconds())),
            ) if oldest else 3600
            return (
                False,
                retry_after,
                "Hourly verification email limit reached for this email address. Please try again later.",
            )

    if ip_address:
        recent_ip_logs = EmailVerificationSendLog.objects.filter(
            throttled_request_q, ip_address=ip_address, timestamp__gte=hour_cutoff
        ).order_by("timestamp")
        if recent_ip_logs.count() >= hourly_ip_limit:
            oldest_ip = recent_ip_logs.first()
            retry_after = max(
                60,
                int(math.ceil((oldest_ip.timestamp + timedelta(hours=1) - now).total_seconds())),
            ) if oldest_ip else 3600
            return (
                False,
                retry_after,
                "Too many verification requests from your network connection. Please wait before trying again.",
            )

        # Also guard against unlimited provider-error retries from a single IP
        failed_ip_count = EmailVerificationSendLog.objects.filter(
            ip_address=ip_address, user__isnull=False, was_delivered=False, timestamp__gte=hour_cutoff
        ).count()
        if failed_ip_count >= max(hourly_ip_limit * 2, 30):
            return (
                False,
                60,
                "Too many verification retry attempts from your network connection. Please try again shortly.",
            )

    return (True, 0, "")


def invalidate_user_verification_tokens(user, reason: str = "superseded") -> None:
    """Mark all pending verification tokens for user as superseded."""
    EmailVerificationToken.objects.filter(
        user=user,
        used_at__isnull=True,
        superseded_at__isnull=True,
    ).update(
        superseded_at=timezone.now(),
        invalidated_reason=reason[:40],
    )


def issue_and_send_verification_email(
    user: User,
    request=None,
    event_type: str = EmailVerificationSendLog.EventType.RESEND,
    target_email: str | None = None,
    ip_address: str = "127.0.0.1",
):
    """Create a fresh hashed verification token (superseding prior ones) and send HTML + text email.

    Never raises SMTP exceptions out to lose the pending user; records failure safely without
    logging credentials, raw tokens, or full verification URLs.
    Returns (sent_ok: bool, error_code: str | None).
    """
    resolved_email = normalize_email_address(target_email if target_email is not None else user.email)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_verification_token(raw_token)
    now = timezone.now()
    expiry_seconds = get_verification_expiry_seconds()

    with transaction.atomic():
        invalidate_reason = (
            "email_changed"
            if event_type == EmailVerificationSendLog.EventType.CORRECT_EMAIL
            else "superseded"
        )
        invalidate_user_verification_tokens(user, reason=invalidate_reason)
        EmailVerificationToken.objects.create(
            user=user,
            email=resolved_email,
            token_hash=token_hash,
            expires_at=now + timedelta(seconds=expiry_seconds),
        )

    verification_url = build_verification_url(raw_token, request=request)
    expiry_display = get_verification_expiry_display()
    context = {
        "full_name": user.full_name,
        "verification_url": verification_url,
        "expiry_display": expiry_display,
        "masked_email": mask_email_address(resolved_email),
    }
    text_body = render_to_string("emails/verify_email.txt", context)
    html_body = render_to_string("emails/verify_email.html", context)

    sent_ok, error_code = send_portal_email(
        subject=VERIFICATION_EMAIL_SUBJECT,
        text_body=text_body,
        html_body=html_body,
        recipient_list=[resolved_email],
        from_email=settings.DEFAULT_FROM_EMAIL,
        scope="Verification",
        log_label=f"user_id={user.pk} event={event_type}",
    )

    if not sent_ok:
        EmailVerificationSendLog.objects.create(
            user=user,
            email=resolved_email.lower(),
            ip_address=ip_address,
            event_type=event_type,
            was_delivered=False,
        )
        return (False, error_code)

    EmailVerificationSendLog.objects.create(
        user=user,
        email=resolved_email.lower(),
        ip_address=ip_address,
        event_type=event_type,
        was_delivered=True,
    )
    return (True, None)


def record_neutral_resend_attempt(email: str, ip_address: str) -> None:
    """Record a non-enumerating resend attempt without falsely marking an unsent email as delivered."""
    cleaned_email = str(email or "").strip().lower()
    if cleaned_email and ip_address:
        EmailVerificationSendLog.objects.create(
            user=None,
            email=cleaned_email,
            ip_address=ip_address,
            event_type=EmailVerificationSendLog.EventType.RESEND,
            was_delivered=False,
        )
