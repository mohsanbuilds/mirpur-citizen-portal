from functools import wraps
from urllib.parse import quote
from django.contrib.auth import logout
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from .models import User


def render_access_denied(request, message, title=None, allowed_roles=None):
    """Renders a properly styled 403 Access Denied page matching the portal's green-and-white theme."""
    is_api = (
        request.path.startswith(("/api/", "/portal-admin/api/"))
        or request.headers.get("x-requested-with") == "XMLHttpRequest"
        or "application/json" in request.headers.get("Accept", "")
    )
    if is_api:
        return JsonResponse(
            {
                "success": False,
                "error": "permission_denied",
                "message": message,
                "current_role": getattr(request.user, "role", None) if request.user.is_authenticated else None,
            },
            status=403,
        )

    dashboard_url = "/"
    dashboard_label = "Portal Home"
    if request.user.is_authenticated:
        role = getattr(request.user, "role", None)
        if role == User.Role.CITIZEN:
            dashboard_url = "/dashboard/citizen/"
            dashboard_label = "Citizen Dashboard"
        elif role == User.Role.DC:
            dashboard_url = "/dashboard/dc/"
            dashboard_label = "DC Dashboard"
        elif role == User.Role.AC:
            dashboard_url = "/dashboard/ac/"
            dashboard_label = "AC Dashboard"
        elif role == User.Role.TEHSILDAR:
            dashboard_url = "/dashboard/tehsildar/"
            dashboard_label = "Tehsildar Dashboard"
        elif role == User.Role.SUPER_ADMIN:
            dashboard_url = "/portal-admin/"
            dashboard_label = "Super Admin Portal"

    return render(
        request,
        "403.html",
        {
            "title": title or "Access Denied",
            "message": message,
            "dashboard_url": dashboard_url,
            "dashboard_label": dashboard_label,
            "allowed_roles": allowed_roles,
        },
        status=403,
    )


def citizen_required(view_func):
    """Ensures user is authenticated and has the CITIZEN role.

    Unauthenticated visitors are sent to citizen login with a safe next path.
    Staff members visiting citizen service pages are informed with a styled 403.
    """
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            next_dest = quote(request.get_full_path())
            return redirect(f"/login/?next={next_dest}")
        if request.user.role != User.Role.CITIZEN:
            return render_access_denied(
                request,
                "Access restricted to citizen accounts. Officers please access the official staff portal.",
                title="Citizen Service Only",
            )
        if not request.user.is_active:
            logout(request)
            return redirect("/login/?error=deactivated")
        if getattr(request.user, "needs_email_verification", False):
            pending_email = getattr(request.user, "email", "") or ""
            logout(request)
            if pending_email:
                request.session["pending_verification_email"] = pending_email
            if (
                request.path.startswith("/api/")
                or request.headers.get("x-requested-with") == "XMLHttpRequest"
                or "application/json" in request.headers.get("Accept", "")
            ):
                return JsonResponse(
                    {
                        "success": False,
                        "error": "email_verification_required",
                        "message": "Please verify your email before signing in.",
                        "login_url": "/login/?error=unverified",
                    },
                    status=401,
                )
            return redirect("/login/?error=unverified")
        return view_func(request, *args, **kwargs)

    return _wrapped


def staff_required(view_func):
    """Ensures user is authenticated, has a staff role, is active,

    and has fulfilled password change requirements.
    """
    @wraps(view_func)
    def _wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            next_dest = quote(request.get_full_path())
            return redirect(f"/staff/login/?next={next_dest}")
        if request.user.role == User.Role.CITIZEN:
            return render_access_denied(
                request,
                "Access denied: This section is restricted to authorized administrative officers.",
                title="Staff Portal Restricted",
            )
        if not request.user.is_active or getattr(request.user, "is_archived", False):
            err_code = "archived" if getattr(request.user, "is_archived", False) else "deactivated"
            logout(request)
            return redirect(f"/staff/login/?error={err_code}")
        if (
            request.user.role == User.Role.SUPER_ADMIN
            and request.user.must_change_password
            and request.path not in ("/staff/change-password/", "/portal-admin/my-account/")
        ):
            return redirect("staff_change_password")
        return view_func(request, *args, **kwargs)

    return _wrapped


def role_required(*allowed_roles):
    """Enforces specific officer role access on a view."""
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                next_dest = quote(request.get_full_path())
                return redirect(f"/staff/login/?next={next_dest}")
            if request.user.role == User.Role.CITIZEN:
                return render_access_denied(
                    request,
                    "Access restricted to authorized staff.",
                    title="Staff Portal Restricted",
                )
            if not request.user.is_active or getattr(request.user, "is_archived", False):
                err_code = "archived" if getattr(request.user, "is_archived", False) else "deactivated"
                logout(request)
                return redirect(f"/staff/login/?error={err_code}")
            if (
                request.user.role == User.Role.SUPER_ADMIN
                and request.user.must_change_password
                and request.path not in ("/staff/change-password/", "/portal-admin/my-account/")
            ):
                return redirect("staff_change_password")
            if request.user.role not in allowed_roles:
                return render_access_denied(
                    request,
                    f"Access denied: Your account role ({request.user.get_role_display()}) is not authorized for this dashboard.",
                    title="Role Restricted",
                    allowed_roles=allowed_roles,
                )
            return view_func(request, *args, **kwargs)

        return _wrapped

    return decorator


def super_admin_required(view_func):
    """Restricts view to SUPER_ADMIN role only."""
    return role_required(User.Role.SUPER_ADMIN)(view_func)
