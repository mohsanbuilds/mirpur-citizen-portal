import time
from urllib.parse import quote

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.http import JsonResponse
from django.shortcuts import redirect

from .models import User


class CitizenSessionTimeoutMiddleware:
    """Enforces server-side citizen session policies:

    - Configurable inactivity timeout (default 30 minutes).
    - Configurable absolute session lifetime (default 8 hours).
    - Background polling does not keep an unattended session alive.
    - Expired sessions are invalidated and redirected/rejected appropriately.
    - Public homepage (/) is never forced to log out if the session is still valid.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated and getattr(request.user, "role", None) != User.Role.CITIZEN:
            if not request.user.is_active or getattr(request.user, "is_archived", False):
                is_archived = bool(getattr(request.user, "is_archived", False))
                err_code = "archived" if is_archived else "deactivated"
                logout(request)
                is_api = (
                    request.path.startswith(("/api/", "/portal-admin/api/"))
                    or request.headers.get("x-requested-with") == "XMLHttpRequest"
                    or "application/json" in request.headers.get("Accept", "")
                )
                if is_api:
                    return JsonResponse(
                        {
                            "success": False,
                            "error": "account_archived" if is_archived else "account_deactivated",
                            "message": (
                                "This officer account has been archived and cannot access the portal."
                                if is_archived
                                else "Your official account has been deactivated."
                            ),
                            "login_url": f"/staff/login/?error={err_code}",
                        },
                        status=401,
                    )
                if request.path.startswith(("/dashboard/", "/portal-admin/", "/staff/", "/media/investigation_evidence/")) and request.path != "/staff/login/":
                    return redirect(f"/staff/login/?error={err_code}")

        if request.user.is_authenticated and getattr(request.user, "role", None) == User.Role.CITIZEN:
            if not request.user.is_active or getattr(request.user, "needs_email_verification", False):
                is_unverified = request.user.is_active and getattr(request.user, "needs_email_verification", False)
                pending_email = getattr(request.user, "email", "") or ""
                logout(request)
                if is_unverified and pending_email:
                    request.session["pending_verification_email"] = pending_email
                is_api = (
                    request.path.startswith(("/api/", "/portal-admin/api/"))
                    or request.headers.get("x-requested-with") == "XMLHttpRequest"
                    or "application/json" in request.headers.get("Accept", "")
                )
                err_code = "unverified" if is_unverified else "deactivated"
                msg = (
                    "Please verify your email before signing in."
                    if is_unverified
                    else "Your account has been deactivated. Please contact portal support."
                )
                if is_api:
                    return JsonResponse(
                        {
                            "success": False,
                            "error": "email_verification_required" if is_unverified else "account_deactivated",
                            "message": msg,
                            "login_url": f"/login/?error={err_code}",
                        },
                        status=401,
                    )
                protected_prefixes = (
                    "/dashboard/",
                    "/complaint/",
                    "/track/",
                    "/profile/",
                    "/overseas/",
                    "/protected-files/",
                    "/media/complaint_attachments/",
                )
                if any(request.path.startswith(prefix) for prefix in protected_prefixes):
                    return redirect(f"/login/?error={err_code}")
                return self.get_response(request)

            now = time.time()
            login_time = request.session.get("login_time")
            last_activity = request.session.get("last_activity")

            # Initialize timestamps if missing (e.g. pre-existing session)
            if login_time is None or last_activity is None:
                request.session["login_time"] = now
                request.session["last_activity"] = now
                login_time = now
                last_activity = now

            inactivity_timeout = getattr(settings, "CITIZEN_SESSION_INACTIVITY_TIMEOUT", 1800)
            absolute_timeout = getattr(settings, "CITIZEN_SESSION_ABSOLUTE_TIMEOUT", 28800)

            is_absolute_expired = (now - login_time) > absolute_timeout
            is_inactivity_expired = (now - last_activity) > inactivity_timeout

            if is_absolute_expired or is_inactivity_expired:
                if is_absolute_expired:
                    reason = "Your session has reached its maximum duration (8 hours). Please sign in again."
                else:
                    reason = "Your session expired due to 30 minutes of inactivity. Please sign in again."

                # Invalidate server session
                logout(request)

                # Differentiate API / AJAX vs Page requests
                is_api = (
                    request.path.startswith(("/api/", "/portal-admin/api/"))
                    or request.headers.get("x-requested-with") == "XMLHttpRequest"
                    or "application/json" in request.headers.get("Accept", "")
                )
                if is_api:
                    return JsonResponse(
                        {
                            "success": False,
                            "expired": True,
                            "error": "session_expired",
                            "message": reason,
                            "login_url": "/login/?error=expired",
                        },
                        status=401,
                    )

                # Protected citizen routes redirect to login with expiry error and safe next param
                protected_prefixes = (
                    "/dashboard/",
                    "/complaint/",
                    "/track/",
                    "/profile/",
                    "/overseas/",
                    "/protected-files/",
                )
                if any(request.path.startswith(prefix) for prefix in protected_prefixes):
                    messages.warning(request, reason)
                    next_url = quote(request.get_full_path())
                    return redirect(f"/login/?error=expired&next={next_url}")

                # If on a public page (e.g. /, /announcements/), the user is now quietly logged out,
                # allowing the public page to render for an anonymous visitor without error.
            else:
                # Session is valid.
                # Background polling must not keep an unattended session alive:
                # Skip updating last_activity on polling endpoints.
                polling_paths = (
                    "/api/session-status/",
                    "/api/statistics/",
                    "/dashboard/dc/api/complaint-statistics/",
                    "/portal-admin/api/overview-stats/",
                )
                if request.path not in polling_paths:
                    request.session["last_activity"] = now
                    request.session.modified = True

        response = self.get_response(request)
        return response


class NoCacheProtectedMiddleware:
    """Prevents caching on authenticated or protected routes so browser Back after logout

    cannot restore usable authenticated content.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)

        protected_prefixes = (
            "/dashboard/",
            "/complaint/",
            "/track/",
            "/profile/",
            "/overseas/",
            "/login/otp/",
            "/staff/",
            "/portal-admin/",
            "/protected-files/",
            "/media/complaint_attachments/",
            "/media/investigation_evidence/",
        )
        is_protected_path = any(request.path.startswith(p) for p in protected_prefixes)

        if request.user.is_authenticated or is_protected_path:
            response["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, private"
            response["Pragma"] = "no-cache"
            response["Expires"] = "0"

        return response
