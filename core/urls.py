from django.contrib.auth import views as auth_views
from django.urls import path
from . import views
from .decorators import super_admin_required
from .forms import PortalStaffSetPasswordForm

urlpatterns = [
    # Public Landing Page
    path("", views.home, name="home"),
    path("home/", views.home, name="home_alias"),
    path("announcements/", views.announcements, name="announcements"),
    path("guidelines/", views.citizen_guidelines_page, name="citizen_guidelines"),
    path("api/statistics/", views.public_statistics_api, name="public_statistics_api"),

    # Citizen Authentication
    path("login/", views.login_view, name="login"),
    path("login/otp/", views.citizen_login_otp_verify_view, name="citizen_login_otp_verify"),
    path("login/otp/resend/", views.citizen_login_otp_resend_view, name="citizen_login_otp_resend"),
    path("login/otp/cancel/", views.citizen_login_otp_cancel_view, name="citizen_login_otp_cancel"),
    path("register/", views.register_view, name="register"),
    path("logout/", views.logout_view, name="logout"),
    path("forgot-password/", views.citizen_forgot_password_view, name="citizen_forgot_password"),
    path("forgot-password/sent/", views.citizen_forgot_password_done_view, name="citizen_forgot_password_done"),
    path("reset-password/complete/", views.citizen_password_reset_complete_view, name="citizen_password_reset_complete"),
    path("reset-password/<str:token>/", views.citizen_password_reset_confirm_view, name="citizen_password_reset_confirm"),
    path("verify-email/pending/", views.verify_email_pending_view, name="verify_email_pending"),
    path("verify-email/resend/", views.verify_email_resend_view, name="verify_email_resend"),
    path("verify-email/correct-email/", views.verify_email_correct_view, name="verify_email_correct"),
    path("verify-email/<str:token>/", views.verify_email_confirm_view, name="verify_email_confirm"),

    # Citizen Protected Services & Dashboard
    path("dashboard/citizen/", views.citizen_dashboard, name="citizen_dashboard"),
    path("dashboard/citizen/complaint/<int:complaint_id>/", views.citizen_complaint_detail, name="citizen_complaint_detail"),
    path("dashboard/citizen/complaint/<int:complaint_id>/resolution-report/download/", views.citizen_complaint_resolution_report_download, name="citizen_complaint_resolution_report_download"),
    path("profile/", views.citizen_profile, name="citizen_profile"),
    path("profile/avatar/", views.citizen_profile_avatar, name="citizen_profile_avatar"),
    path("profile/photo/upload/", views.citizen_profile_photo_upload, name="citizen_profile_photo_upload"),
    path("profile/photo/remove/", views.citizen_profile_photo_remove, name="citizen_profile_photo_remove"),
    path("profile/change-password/", views.citizen_change_password, name="citizen_change_password"),
    path("complaint/", views.complaint, name="complaint"),
    path("track/", views.track, name="track"),
    path("overseas/", views.overseas, name="overseas"),
    path("overseas/verification/", views.overseas_verification_status, name="overseas_verification_status"),
    path("overseas/verification/apply/", views.overseas_verification_apply, name="overseas_verification_apply"),
    path(
        "overseas/verification/document/<int:doc_id>/",
        views.overseas_verification_document_download,
        name="overseas_verification_document_download",
    ),

    # Citizen Session Management APIs
    path("api/session-status/", views.citizen_session_status_api, name="citizen_session_status_api"),
    path("api/session-refresh/", views.citizen_session_refresh_api, name="citizen_session_refresh_api"),

    # Staff Authentication & Routing
    path("staff/login/", views.staff_login_view, name="staff_login"),
    path("staff/login/verify/", views.staff_login_totp_verify_view, name="staff_login_totp_verify"),
    path("staff/login/enroll/", views.staff_login_totp_enroll_view, name="staff_login_totp_enroll"),
    path("staff/login/cancel/", views.staff_login_totp_cancel_view, name="staff_login_totp_cancel"),
    path("staff/logout/", views.staff_logout_view, name="staff_logout"),
    path("staff/dashboard/", views.staff_dashboard_router, name="staff_dashboard"),
    path("staff/change-password/", views.staff_change_password_view, name="staff_change_password"),

    # Super Administrator Self-Service Password Recovery (strictly restricted to verified Super Admins)
    path(
        "staff/super-admin/forgot-password/",
        views.super_admin_forgot_password_view,
        name="super_admin_forgot_password",
    ),
    path(
        "staff/super-admin/forgot-password/sent/",
        views.super_admin_forgot_password_done_view,
        name="super_admin_forgot_password_done",
    ),
    path(
        "staff/super-admin/reset-password/complete/",
        views.super_admin_password_reset_complete_view,
        name="super_admin_password_reset_complete",
    ),
    path(
        "staff/super-admin/reset-password/<str:token>/",
        views.super_admin_password_reset_confirm_view,
        name="super_admin_password_reset_confirm",
    ),

    # Staff / Officer password-reset email flow (restricted to Super Administrator)
    path(
        "staff/password-reset/",
        super_admin_required(views.PortalStaffPasswordResetView.as_view()),
        name="staff_password_reset",
    ),
    path(
        "staff/password-reset/sent/",
        super_admin_required(
            auth_views.PasswordResetDoneView.as_view(
                template_name="staff/password_reset_done.html",
            )
        ),
        name="password_reset_done",
    ),
    path(
        "staff/password-reset/confirm/<uidb64>/<token>/",
        super_admin_required(
            auth_views.PasswordResetConfirmView.as_view(
                form_class=PortalStaffSetPasswordForm,
                template_name="staff/password_reset_confirm.html",
                success_url="/staff/password-reset/complete/",
            )
        ),
        name="password_reset_confirm",
    ),
    path(
        "staff/password-reset/complete/",
        super_admin_required(
            auth_views.PasswordResetCompleteView.as_view(
                template_name="staff/password_reset_complete.html",
            )
        ),
        name="password_reset_complete",
    ),

    # Administrative Hierarchy API
    path("api/administrative-hierarchy/", views.administrative_hierarchy_api, name="administrative_hierarchy_api"),

    # Officer Role-Restricted Dashboards & Administrative Settings
    path("dashboard/dc/", views.dc_dashboard, name="dc_dashboard"),
    path("dashboard/dc/analytics/", views.dc_complaint_analytics, name="dc_complaint_analytics"),
    path("dashboard/dc/api/complaint-statistics/", views.dc_complaint_statistics_api, name="dc_complaint_statistics_api"),
    path("dashboard/dc/complaint/<int:complaint_id>/", views.dc_complaint_detail, name="dc_complaint_detail"),
    path("dashboard/dc/complaint/<int:complaint_id>/assign/", views.dc_assign_ac, name="dc_assign_ac"),
    path("dashboard/dc/complaint/<int:complaint_id>/review/", views.dc_review_report, name="dc_review_report"),
    path("dashboard/dc/complaint/<int:complaint_id>/reject/", views.dc_reject_complaint, name="dc_reject_complaint"),
    path("dashboard/dc/route/<int:complaint_id>/", views.dc_route_complaint, name="dc_route_complaint"),
    path("dashboard/dc/settings/", views.dc_settings, name="dc_settings"),
    path("dashboard/dc/settings/affected-complaints/", views.dc_affected_complaints_api, name="dc_affected_complaints_api"),
    path("dashboard/ac/", views.ac_dashboard, name="ac_dashboard"),
    path("dashboard/ac/complaint/<int:complaint_id>/", views.ac_complaint_detail, name="ac_complaint_detail"),
    path("dashboard/ac/complaint/<int:complaint_id>/assign/", views.ac_assign_tehsildar, name="ac_assign_tehsildar"),
    path("dashboard/ac/complaint/<int:complaint_id>/review/", views.ac_review_report, name="ac_review_report"),
    path("dashboard/tehsildar/", views.tehsildar_dashboard, name="tehsildar_dashboard"),
    path("dashboard/tehsildar/complaint/<int:complaint_id>/", views.tehsildar_complaint_detail, name="tehsildar_complaint_detail"),
    path("dashboard/tehsildar/complaint/<int:complaint_id>/mark-in-progress/", views.tehsildar_mark_in_progress, name="tehsildar_mark_in_progress"),
    path("dashboard/tehsildar/complaint/<int:complaint_id>/progress-update/", views.tehsildar_add_progress_update, name="tehsildar_add_progress_update"),
    path("dashboard/tehsildar/complaint/<int:complaint_id>/submit-report/", views.tehsildar_submit_report, name="tehsildar_submit_report"),
    path("dashboard/complaint/<int:complaint_id>/attachment/", views.complaint_attachment_download, name="complaint_attachment_download"),
    path("dashboard/investigation/evidence/<int:report_id>/download/", views.investigation_evidence_download, name="investigation_evidence_download"),
    path("media/complaint_attachments/<path:filepath>", views.protected_media_attachment_redirect, name="protected_media_attachment"),
    path("media/investigation_evidence/<path:filepath>", views.protected_media_evidence_redirect, name="protected_media_evidence"),
    path("protected-files/<path:filepath>", views.protected_private_file, name="protected_private_file"),
    path("api/notifications/", views.portal_notifications_api, name="portal_notifications_api"),
    path("api/notifications/<int:notification_id>/read/", views.portal_notification_mark_read, name="portal_notification_mark_read"),

    # Super-Admin Portal: Overview, Officers, Locations (reuses dc_settings), My Account, Audit
    path("portal-admin/", views.portal_admin_dashboard, name="portal_admin_dashboard"),
    path("portal-admin/api/overview-stats/", views.portal_admin_overview_stats_api, name="portal_admin_overview_stats_api"),
    path("portal-admin/officers/", views.officers_management_view, name="officers_management"),
    path("portal-admin/officers/create-super-admin/", views.create_super_admin_view, name="create_super_admin"),
    path("portal-admin/officers/<int:user_id>/edit/", views.officer_edit_view, name="officer_edit"),
    path("portal-admin/officers/<int:user_id>/toggle-status/", views.officer_toggle_status_view, name="officer_toggle_status"),
    path("portal-admin/officers/<int:user_id>/reset-password/", views.officer_reset_password_view, name="officer_reset_password"),
    path("portal-admin/officers/<int:user_id>/authorize-2fa/", views.officer_authorize_2fa_view, name="officer_authorize_2fa"),
    path("portal-admin/officers/<int:user_id>/reset-2fa/", views.officer_reset_2fa_view, name="officer_reset_2fa"),
    path("portal-admin/officers/<int:user_id>/archive/", views.officer_archive_view, name="officer_archive"),
    path("portal-admin/officers/<int:user_id>/restore/", views.officer_restore_view, name="officer_restore"),
    path("portal-admin/officers/<int:user_id>/delete/", views.officer_delete_view, name="officer_delete"),
    path("portal-admin/locations/", views.dc_settings, name="admin_locations"),
    path("portal-admin/my-account/", views.admin_my_account, name="admin_my_account"),
    path("portal-admin/my-account/confirm-email/<str:token>/", views.admin_confirm_email_change, name="admin_confirm_email_change"),
    path("portal-admin/my-account/verify-email/<str:token>/", views.admin_confirm_recovery_email_view, name="admin_confirm_recovery_email"),
    path("portal-admin/audit/", views.admin_audit_history, name="admin_audit"),
    path("portal-admin/overseas-verification/", views.admin_overseas_verification_queue, name="admin_overseas_verification_queue"),
    path("portal-admin/overseas-verification/<int:profile_id>/", views.admin_overseas_verification_detail, name="admin_overseas_verification_detail"),
    path("portal-admin/overseas-verification/<int:profile_id>/under-review/", views.admin_overseas_verification_mark_under_review, name="admin_overseas_verification_mark_under_review"),
    path("portal-admin/overseas-verification/<int:profile_id>/approve/", views.admin_overseas_verification_approve, name="admin_overseas_verification_approve"),
    path("portal-admin/overseas-verification/<int:profile_id>/reject/", views.admin_overseas_verification_reject, name="admin_overseas_verification_reject"),
    path("portal-admin/overseas-verification/<int:profile_id>/request-info/", views.admin_overseas_verification_request_info, name="admin_overseas_verification_request_info"),
    path("portal-admin/overseas-verification/<int:profile_id>/document/<int:doc_id>/", views.admin_overseas_verification_document_download, name="admin_overseas_verification_document_download"),

    # Legacy officer routes (kept for backward compat)
    path("staff/officers/", views.officers_management_view, name="staff_officers_legacy"),
    path("staff/officers/<int:user_id>/toggle-status/", views.officer_toggle_status_view, name="officer_toggle_status_legacy"),
    path("staff/officers/<int:user_id>/reset-password/", views.officer_reset_password_view, name="officer_reset_password_legacy"),
]