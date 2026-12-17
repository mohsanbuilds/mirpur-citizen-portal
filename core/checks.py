from django.conf import settings
from django.core.checks import Error, Warning, register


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
