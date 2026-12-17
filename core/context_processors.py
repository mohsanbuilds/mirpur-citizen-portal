from django.conf import settings


def portal_settings(request):
    """Expose shared public portal configuration values to templates."""
    raw_url = str(getattr(settings, "WHATSAPP_CHANNEL_URL", "") or "").strip()
    safe_url = raw_url if raw_url.startswith(("https://", "http://")) else ""
    return {
        "WHATSAPP_CHANNEL_URL": safe_url,
    }
