import hashlib
import logging
import math
import secrets
import smtplib
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import DisallowedHost, ImproperlyConfigured
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.db.models import Q
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone

from .models import (
    CitizenPasswordResetToken,
    EmailVerificationToken,
    PasswordResetSendLog,
    User,
    normalize_email_address,
)

logger = logging.getLogger(__name__)

LOCAL_DEV_HOSTS = {"127.0.0.1", "localhost", "testserver"}
CITIZEN_RESET_EMAIL_SUBJECT = "Reset your password \u2014 Mirpur Citizen Portal"
SUPER_ADMIN_RESET_EMAIL_SUBJECT = "Super Administrator Password Reset \u2014 Mirpur Citizen Portal"
SUPER_ADMIN_VERIFY_EMAIL_SUBJECT = "Verify Super Administrator Recovery Email \u2014 Mirpur Citizen Portal"


def hash_security_token(raw_token: str) -> str:
    """Return SHA-256 hex digest for storing and looking up single-use security tokens."""
    return hashlib.sha256(str(raw_token or "").encode("utf-8")).hexdigest()


def build_public_portal_url(rel_path: str, request=None) -> str:
    """Build a public portal URL from PORTAL_PUBLIC_BASE_URL without trusting arbitrary Host headers.

    In production (DEBUG=False and IS_TESTING=False), PORTAL_PUBLIC_BASE_URL is mandatory and
    must use https://. In local development or test runs without PORTAL_PUBLIC_BASE_URL, only
    explicit local hostnames are honored before falling back to http://127.0.0.1:8000.
    """
    configured_base = str(getattr(settings, "PORTAL_PUBLIC_BASE_URL", "") or "").strip().rstrip("/")
    is_testing = bool(getattr(settings, "IS_TESTING", False))
    is_debug = bool(getattr(settings, "DEBUG", False))

    if configured_base:
        if not is_debug and not is_testing and not configured_base.startswith("https://"):
            raise ImproperlyConfigured("PORTAL_PUBLIC_BASE_URL must use https:// in production.")
        if not configured_base.startswith(("https://", "http://")):
            raise ImproperlyConfigured("PORTAL_PUBLIC_BASE_URL must start with https:// or http://.")
        return f"{configured_base}{rel_path}"

    if not is_debug and not is_testing:
        raise ImproperlyConfigured(
            "PORTAL_PUBLIC_BASE_URL must be configured to build public portal links in production."
        )

    if request is not None:
        try:
            raw_host = str(request.get_host() or "").strip()
        except DisallowedHost:
            raw_host = ""
        hostname = raw_host.split(":")[0].lower()
        if hostname in LOCAL_DEV_HOSTS:
            scheme = "https" if request.is_secure() else "http"
            return f"{scheme}://{raw_host}{rel_path}"

    return f"http://127.0.0.1:8000{rel_path}"


def get_public_origin_parts(request=None) -> tuple[str, str]:
    """Return (scheme, netloc) derived strictly from build_public_portal_url for Django reset emails."""
    base_url = build_public_portal_url("", request=request)
    parsed = urlsplit(base_url)
    return (parsed.scheme or "http", parsed.netloc or "127.0.0.1:8000")


def send_portal_email(
    *,
    subject: str,
    text_body: str,
    recipient_list: list[str],
    html_body: str | None = None,
    from_email: str | None = None,
    scope: str = "portal_email",
    log_label: str = "",
) -> tuple[bool, str | None]:
    """Send an email using the configured backend while handling SMTP errors safely.

    Checks SMTP configuration when SMTP delivery is active and never logs passwords,
    verification tokens, reset tokens, or raw authentication payloads.
    """
    is_smtp = settings.EMAIL_BACKEND == "django.core.mail.backends.smtp.EmailBackend"
    ctx_suffix = f" ({log_label})" if log_label else ""

    if is_smtp:
        if bool(getattr(settings, "EMAIL_USE_TLS", False)) and bool(
            getattr(settings, "EMAIL_USE_SSL", False)
        ):
            logger.warning(
                "%s email blocked: incompatible EMAIL_USE_TLS and EMAIL_USE_SSL settings%s",
                scope,
                ctx_suffix,
            )
            return (False, "smtp_config_invalid")
        if not str(getattr(settings, "EMAIL_HOST", "") or "").strip():
            logger.warning("%s email blocked: missing EMAIL_HOST%s", scope, ctx_suffix)
            return (False, "smtp_config_invalid")
        if not str(getattr(settings, "EMAIL_HOST_USER", "") or "").strip():
            logger.warning("%s email blocked: missing EMAIL_HOST_USER%s", scope, ctx_suffix)
            return (False, "missing_smtp_user")
        if not str(getattr(settings, "EMAIL_HOST_PASSWORD", "") or "").strip():
            logger.warning("%s email blocked: missing EMAIL_HOST_PASSWORD%s", scope, ctx_suffix)
            return (False, "missing_smtp_password")

    resolved_from = from_email or settings.DEFAULT_FROM_EMAIL
    try:
        msg = EmailMultiAlternatives(
            subject=subject,
            body=text_body,
            from_email=resolved_from,
            to=list(recipient_list),
        )
        if html_body:
            msg.attach_alternative(html_body, "text/html")
        msg.send(fail_silently=False)
        return (True, None)
    except smtplib.SMTPAuthenticationError as exc:
        logger.warning(
            "%s email SMTP auth failed (code=%s)%s",
            scope,
            getattr(exc, "smtp_code", "unknown"),
            ctx_suffix,
        )
        return (False, "smtp_auth_failed")
    except smtplib.SMTPRecipientsRefused:
        logger.warning("%s email recipient refused%s", scope, ctx_suffix)
        return (False, "smtp_recipient_refused")
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected) as exc:
        logger.warning(
            "%s email SMTP connection error (%s)%s",
            scope,
            type(exc).__name__,
            ctx_suffix,
        )
        return (False, "smtp_connection_failed")
    except smtplib.SMTPException as exc:
        logger.warning(
            "%s email SMTP exception (%s code=%s)%s",
            scope,
            type(exc).__name__,
            getattr(exc, "smtp_code", "unknown"),
            ctx_suffix,
        )
        return (False, "smtp_error")
    except (TimeoutError, OSError) as exc:
        logger.warning(
            "%s email network/OS connection error (%s)%s",
            scope,
            type(exc).__name__,
            ctx_suffix,
        )
        return (False, "smtp_connection_failed")
    except Exception as exc:
        logger.warning(
            "%s email delivery failed (%s)%s",
            scope,
            type(exc).__name__,
            ctx_suffix,
        )
        return (False, "delivery_failed")


def get_password_reset_expiry_seconds() -> int:
    return max(60, int(getattr(settings, "PASSWORD_RESET_TIMEOUT", 86400)))


def get_password_reset_expiry_display() -> str:
    seconds = get_password_reset_expiry_seconds()
    if seconds % 3600 == 0:
        hours = seconds // 3600
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    minutes = max(1, seconds // 60)
    return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"


def is_eligible_for_citizen_password_reset(user: User | None) -> bool:
    """Only active, non-archived citizens who do not require pending email verification can reset password."""
    return bool(
        user is not None
        and user.role == User.Role.CITIZEN
        and user.is_active
        and not getattr(user, "is_archived", False)
        and bool((user.email or "").strip())
        and not user.needs_email_verification
    )


def invalidate_user_password_reset_tokens(user: User, reason: str = "superseded") -> None:
    """Mark all pending citizen password-reset tokens for user as superseded."""
    CitizenPasswordResetToken.objects.filter(
        user=user,
        used_at__isnull=True,
        superseded_at__isnull=True,
    ).update(
        superseded_at=timezone.now(),
        invalidated_reason=reason[:40],
    )


def check_password_reset_send_limits(
    email: str,
    ip_address: str,
    *,
    scope: str = PasswordResetSendLog.Scope.CITIZEN,
):
    """Enforce shared DB cooldown and hourly caps per email and per IP without enumerating accounts."""
    now = timezone.now()
    cooldown = max(0, int(getattr(settings, "PASSWORD_RESET_COOLDOWN_SECONDS", 60)))
    hourly_email_limit = max(1, int(getattr(settings, "PASSWORD_RESET_HOURLY_LIMIT_PER_EMAIL", 5)))
    hourly_ip_limit = max(1, int(getattr(settings, "PASSWORD_RESET_HOURLY_LIMIT_PER_IP", 15)))

    lookup_email = str(email or "").strip().lower()
    throttled_request_q = Q(was_delivered=True) | Q(user__isnull=True)
    if lookup_email and cooldown > 0:
        cutoff = now - timedelta(seconds=cooldown)
        latest = (
            PasswordResetSendLog.objects.filter(
                throttled_request_q,
                scope=scope,
                email__iexact=lookup_email,
                timestamp__gte=cutoff,
            )
            .order_by("-timestamp")
            .first()
        )
        if latest:
            remaining = max(1, int(math.ceil((latest.timestamp + timedelta(seconds=cooldown) - now).total_seconds())))
            return (
                False,
                remaining,
                "Please wait a moment before requesting another password reset email.",
            )

    hour_cutoff = now - timedelta(hours=1)
    if lookup_email:
        recent_email_logs = PasswordResetSendLog.objects.filter(
            throttled_request_q,
            scope=scope,
            email__iexact=lookup_email,
            timestamp__gte=hour_cutoff,
        ).order_by("timestamp")
        if recent_email_logs.count() >= hourly_email_limit:
            oldest = recent_email_logs.first()
            retry_after = (
                max(60, int(math.ceil((oldest.timestamp + timedelta(hours=1) - now).total_seconds())))
                if oldest
                else 3600
            )
            return (
                False,
                retry_after,
                "Too many password reset requests for this email address. Please try again later.",
            )

    if ip_address:
        recent_ip_logs = PasswordResetSendLog.objects.filter(
            throttled_request_q,
            scope=scope,
            ip_address=ip_address,
            timestamp__gte=hour_cutoff,
        ).order_by("timestamp")
        if recent_ip_logs.count() >= hourly_ip_limit:
            oldest_ip = recent_ip_logs.first()
            retry_after = (
                max(60, int(math.ceil((oldest_ip.timestamp + timedelta(hours=1) - now).total_seconds())))
                if oldest_ip
                else 3600
            )
            return (
                False,
                retry_after,
                "Too many password reset requests from your connection. Please try again later.",
            )

        failed_ip_count = PasswordResetSendLog.objects.filter(
            scope=scope,
            ip_address=ip_address,
            user__isnull=False,
            was_delivered=False,
            timestamp__gte=hour_cutoff,
        ).count()
        if failed_ip_count >= max(hourly_ip_limit * 2, 30):
            return (
                False,
                60,
                "Too many password reset attempts from your connection. Please try again later.",
            )

    return (True, 0, "")


def record_password_reset_send_attempt(
    email: str,
    ip_address: str,
    *,
    user=None,
    scope: str = PasswordResetSendLog.Scope.CITIZEN,
    was_delivered: bool = True,
) -> None:
    """Persist a rate-limiting audit row; neutral (user=None) attempts are never logged as delivered."""
    cleaned_email = str(email or "").strip().lower()
    if cleaned_email and ip_address:
        PasswordResetSendLog.objects.create(
            user=user,
            email=cleaned_email,
            ip_address=ip_address,
            scope=scope,
            was_delivered=bool(was_delivered) if user is not None else False,
        )


def issue_and_send_citizen_password_reset_email(
    user: User,
    *,
    request=None,
    ip_address: str = "127.0.0.1",
) -> tuple[bool, str | None]:
    """Issue a single-use hashed password reset token for a citizen and send reset email safely."""
    resolved_email = normalize_email_address(user.email)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_security_token(raw_token)
    now = timezone.now()
    expiry_seconds = get_password_reset_expiry_seconds()

    with transaction.atomic():
        invalidate_user_password_reset_tokens(user, reason="superseded")
        CitizenPasswordResetToken.objects.create(
            user=user,
            email=resolved_email,
            token_hash=token_hash,
            expires_at=now + timedelta(seconds=expiry_seconds),
        )

    rel_path = reverse("citizen_password_reset_confirm", kwargs={"token": raw_token})
    reset_url = build_public_portal_url(rel_path, request=request)
    expiry_display = get_password_reset_expiry_display()

    context = {
        "full_name": user.full_name,
        "reset_url": reset_url,
        "expiry_display": expiry_display,
    }
    text_body = render_to_string("emails/citizen_password_reset.txt", context)
    html_body = render_to_string("emails/citizen_password_reset.html", context)

    sent_ok, error_code = send_portal_email(
        subject=CITIZEN_RESET_EMAIL_SUBJECT,
        text_body=text_body,
        html_body=html_body,
        recipient_list=[resolved_email],
        from_email=settings.DEFAULT_FROM_EMAIL,
        scope="Citizen password reset",
        log_label=f"user_id={user.pk}",
    )

    record_password_reset_send_attempt(
        resolved_email,
        ip_address,
        user=user,
        scope=PasswordResetSendLog.Scope.CITIZEN,
        was_delivered=sent_ok,
    )
    return (sent_ok, error_code)


def evaluate_citizen_reset_token(token_obj, locked_user=None) -> tuple[str, str]:
    """Validate state of a CitizenPasswordResetToken without side effects."""
    if token_obj is None:
        return (
            "invalid",
            "This password reset link is invalid. Please request a new password reset link.",
        )
    if token_obj.used_at is not None:
        return (
            "used",
            "This password reset link has already been used. Please request a new reset link if needed.",
        )
    if token_obj.superseded_at is not None:
        return (
            "superseded",
            "A newer password reset link was issued, so this older link is no longer valid.",
        )
    if token_obj.is_expired:
        return (
            "expired",
            "This password reset link has expired. Please request a new password reset link.",
        )
    user = locked_user if locked_user is not None else token_obj.user
    if not is_eligible_for_citizen_password_reset(user):
        return (
            "invalid",
            "This password reset link is no longer valid. Please contact portal support if you need assistance.",
        )
    if (user.email or "").strip().lower() != (token_obj.email or "").strip().lower():
        return (
            "invalid",
            "This password reset link is no longer valid because the account email changed.",
        )
    return ("valid", "")


def is_eligible_for_super_admin_password_reset(user: User | None) -> bool:
    """Only active, non-archived Super Administrators with a verified recovery email may use self-service reset."""
    return bool(
        user is not None
        and user.role == User.Role.SUPER_ADMIN
        and user.is_superuser
        and user.is_staff
        and user.is_active
        and not getattr(user, "is_archived", False)
        and user.has_usable_password()
        and bool((user.email or "").strip())
        and bool(getattr(user, "is_email_verified", False))
    )


def issue_and_send_super_admin_password_reset_email(
    user: User,
    *,
    request=None,
    ip_address: str = "127.0.0.1",
) -> tuple[bool, str | None]:
    """Issue a single-use hashed password reset token for a verified Super Admin and send reset email."""
    resolved_email = normalize_email_address(user.email)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_security_token(raw_token)
    now = timezone.now()
    expiry_seconds = get_password_reset_expiry_seconds()

    with transaction.atomic():
        invalidate_user_password_reset_tokens(user, reason="superseded")
        CitizenPasswordResetToken.objects.create(
            user=user,
            email=resolved_email,
            token_hash=token_hash,
            expires_at=now + timedelta(seconds=expiry_seconds),
        )

    rel_path = reverse("super_admin_password_reset_confirm", kwargs={"token": raw_token})
    reset_url = build_public_portal_url(rel_path, request=request)
    expiry_display = get_password_reset_expiry_display()

    context = {
        "full_name": user.full_name,
        "reset_url": reset_url,
        "expiry_display": expiry_display,
    }
    text_body = render_to_string("emails/super_admin_password_reset.txt", context)
    html_body = render_to_string("emails/super_admin_password_reset.html", context)

    sent_ok, error_code = send_portal_email(
        subject=SUPER_ADMIN_RESET_EMAIL_SUBJECT,
        text_body=text_body,
        html_body=html_body,
        recipient_list=[resolved_email],
        from_email=settings.DEFAULT_FROM_EMAIL,
        scope="Super Admin password reset",
        log_label=f"user_id={user.pk}",
    )

    record_password_reset_send_attempt(
        resolved_email,
        ip_address,
        user=user,
        scope=PasswordResetSendLog.Scope.STAFF,
        was_delivered=sent_ok,
    )
    return (sent_ok, error_code)


def evaluate_super_admin_reset_token(token_obj, locked_user=None) -> tuple[str, str]:
    """Validate state of a Super Admin reset token without side effects."""
    if token_obj is None:
        return (
            "invalid",
            "This Super Administrator password reset link is invalid. Please request a new reset link.",
        )
    if token_obj.used_at is not None:
        return (
            "used",
            "This password reset link has already been used. Please request a new reset link if needed.",
        )
    if token_obj.superseded_at is not None:
        return (
            "superseded",
            "A newer password reset link was issued, so this older link is no longer valid.",
        )
    if token_obj.is_expired:
        return (
            "expired",
            "This password reset link has expired. Please request a new password reset link.",
        )
    user = locked_user if locked_user is not None else token_obj.user
    if not is_eligible_for_super_admin_password_reset(user):
        return (
            "invalid",
            "This password reset link is restricted to eligible Super Administrator accounts.",
        )
    if (user.email or "").strip().lower() != (token_obj.email or "").strip().lower():
        return (
            "invalid",
            "This password reset link is no longer valid because the administrator email changed.",
        )
    return ("valid", "")


def issue_and_send_super_admin_email_verification(
    user: User,
    *,
    request=None,
) -> tuple[bool, str | None]:
    """Issue a single-use 24-hour recovery-email verification token for a Super Administrator."""
    resolved_email = normalize_email_address(user.email)
    if not resolved_email:
        return (False, "missing_email")

    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_security_token(raw_token)
    now = timezone.now()

    with transaction.atomic():
        EmailVerificationToken.objects.filter(
            user=user,
            used_at__isnull=True,
            superseded_at__isnull=True,
        ).update(superseded_at=now, invalidated_reason="superseded")
        EmailVerificationToken.objects.create(
            user=user,
            email=resolved_email,
            token_hash=token_hash,
            expires_at=now + timedelta(hours=24),
        )

    rel_path = reverse("admin_confirm_recovery_email", kwargs={"token": raw_token})
    verify_url = build_public_portal_url(rel_path, request=request)
    text_body = (
        f"Dear {user.full_name},\n\n"
        "Please verify your official recovery email address for your Super Administrator account on the Mirpur Citizen Portal.\n\n"
        f"Verification link (valid for 24 hours, single-use):\n{verify_url}\n\n"
        "Once verified, this email address can be used for Super Administrator self-service password recovery.\n\n"
        "If you did not request this verification, please sign in immediately and review your account security."
    )
    return send_portal_email(
        subject=SUPER_ADMIN_VERIFY_EMAIL_SUBJECT,
        text_body=text_body,
        recipient_list=[resolved_email],
        from_email=settings.DEFAULT_FROM_EMAIL,
        scope="Super Admin recovery email verification",
        log_label=f"user_id={user.pk}",
    )
