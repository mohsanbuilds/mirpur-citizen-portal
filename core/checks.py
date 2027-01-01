from django.conf import settings
from django.core.checks import Error, Warning, register

from .otp_crypto import is_valid_fernet_key


@register()
def check_email_configuration(app_configs, **kwargs):
    """Validate SMTP transport and credential safeguards whenever Django checks run."""
    issues = []

    use_tls = bool(getattr(settings, "EMAIL_USE_TLS", False))
    use_ssl = bool(getattr(settings, "EMAIL_USE_SSL", False))
    if use_tls and use_ssl:
        issues.append(
            Error(
                "Incompatible SMTP settings: EMAIL_USE_TLS and EMAIL_USE_SSL cannot both be True.",
                hint="Enable either EMAIL_USE_TLS=True (port 587) or EMAIL_USE_SSL=True (port 465), not both.",
                id="core.E001",
            )
        )

    email_port = int(getattr(settings, "EMAIL_PORT", 0) or 0)
    if email_port <= 0 or email_port > 65535:
        issues.append(
            Error(
                f"Invalid EMAIL_PORT ({email_port}).",
                hint="Set EMAIL_PORT to a valid TCP port (e.g. 587 for STARTTLS or 465 for SSL).",
                id="core.E002",
            )
        )

    email_timeout = getattr(settings, "EMAIL_TIMEOUT", None)
    if email_timeout is not None and int(email_timeout) <= 0:
        issues.append(
            Error(
                "EMAIL_TIMEOUT must be a positive number of seconds.",
                hint="Set EMAIL_TIMEOUT (for example 15 seconds).",
                id="core.E003",
            )
        )

    if getattr(settings, "EMAIL_BACKEND", "") == "django.core.mail.backends.smtp.EmailBackend":
        if not str(getattr(settings, "EMAIL_HOST", "") or "").strip():
            issues.append(
                Error(
                    "EMAIL_HOST is required when using the SMTP email backend.",
                    id="core.E004",
                )
            )
        if not str(getattr(settings, "EMAIL_HOST_USER", "") or "").strip():
            issues.append(
                Warning(
                    "EMAIL_HOST_USER is empty while SMTP email backend is enabled.",
                    hint="Set EMAIL_HOST_USER in .env for authenticated SMTP delivery.",
                    id="core.W001",
                )
            )
        if not str(getattr(settings, "EMAIL_HOST_PASSWORD", "") or "").strip():
            issues.append(
                Warning(
                    "EMAIL_HOST_PASSWORD is empty while SMTP email backend is enabled.",
                    hint="Set EMAIL_HOST_PASSWORD privately in .env so verification and password-reset emails can deliver.",
                    id="core.W002",
                )
            )

    return issues


@register()
def check_otp_2fa_configuration(app_configs, **kwargs):
    """Ensure mandatory 2FA cannot be activated without valid encryption and HMAC keys."""
    issues = []
    two_factor_enabled = bool(getattr(settings, "OTP_2FA_ENABLED", False))
    encryption_key = str(getattr(settings, "OTP_ENCRYPTION_KEY", "") or "").strip()
    email_hash_key = str(getattr(settings, "OTP_EMAIL_HASH_KEY", "") or "").strip()

    if encryption_key and not is_valid_fernet_key(encryption_key):
        issues.append(
            Error(
                "OTP_ENCRYPTION_KEY is not a valid 32-byte URL-safe base64 Fernet key.",
                hint="Generate a Fernet key with cryptography.fernet.Fernet.generate_key().decode() and set OTP_ENCRYPTION_KEY privately in the environment.",
                id="core.E012",
            )
        )

    if two_factor_enabled:
        if not encryption_key:
            issues.append(
                Error(
                    "OTP_2FA_ENABLED is True but OTP_ENCRYPTION_KEY is missing.",
                    hint="Set a strong Fernet key in OTP_ENCRYPTION_KEY before enabling 2FA.",
                    id="core.E010",
                )
            )
        if not email_hash_key or len(email_hash_key) < 16:
            issues.append(
                Error(
                    "OTP_2FA_ENABLED is True but OTP_EMAIL_HASH_KEY is missing or shorter than 16 characters.",
                    hint="Set a high-entropy random secret string in OTP_EMAIL_HASH_KEY before enabling 2FA.",
                    id="core.E011",
                )
            )
        if int(getattr(settings, "OTP_EMAIL_EXPIRY_SECONDS", 0) or 0) <= 0:
            issues.append(
                Error("OTP_EMAIL_EXPIRY_SECONDS must be positive when OTP_2FA_ENABLED is True.", id="core.E013")
            )
        if int(getattr(settings, "OTP_EMAIL_MAX_ATTEMPTS", 0) or 0) <= 0:
            issues.append(
                Error("OTP_EMAIL_MAX_ATTEMPTS must be positive when OTP_2FA_ENABLED is True.", id="core.E014")
            )
        if int(getattr(settings, "OTP_TOTP_THROTTLE_FACTOR", 0) or 0) < 1:
            issues.append(
                Error("OTP_TOTP_THROTTLE_FACTOR must be at least 1 when OTP_2FA_ENABLED is True.", id="core.E015")
            )

    return issues
