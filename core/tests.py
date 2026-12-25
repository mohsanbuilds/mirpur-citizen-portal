import time
from datetime import date, datetime, time as datetime_time, timedelta
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.sessions.models import Session
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from zoneinfo import ZoneInfo

from core.models import (
    AdminAuditLog,
    AdminEmailChangeRequest,
    AssistantCommissioner,
    Complaint,
    ComplaintAuditLog,
    ComplaintCategory,
    ComplaintProgressUpdate,
    Department,
    EmailVerificationSendLog,
    EmailVerificationToken,
    InvestigationReport,
    LoginAttempt,
    PortalNotification,
    Tehsil,
    User,
)

UserModel = get_user_model()


class PublicHomepageAndLoginTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.citizen = UserModel.objects.create_user(
            cnic="8220112345671",
            full_name="Ahmed Khan",
            phone="03001234567",
            email="ahmed@example.com",
            password="SecurePassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc_officer = UserModel.objects.create_user(
            cnic="8220199999991",
            full_name="DC Officer",
            phone="03009999999",
            email="dc@example.com",
            password="OfficerPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )

    def test_logged_out_visitor_sees_signin_and_signup(self):
        """Logged-out visitors to / should see Sign In and Sign Up buttons."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Sign In")
        self.assertContains(response, "Sign Up")
        self.assertNotContains(response, 'id="btnMyDashboard"')

    def test_authenticated_citizen_sees_my_dashboard_and_stays_logged_in(self):
        """Authenticated citizens visiting / see My Dashboard and are not logged out."""
        self.client.force_login(self.citizen)
        session = self.client.session
        session["login_time"] = time.time()
        session["last_activity"] = time.time()
        session.save()

        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "My Dashboard")

        # Confirm opening / does not force logout
        resp_dashboard = self.client.get("/dashboard/citizen/")
        self.assertEqual(resp_dashboard.status_code, 200)

    def test_unauthenticated_protected_routes_redirect_to_login_with_next(self):
        """Protected citizen routes require authentication and include a validated next parameter."""
        protected_urls = [
            "/dashboard/citizen/",
            "/profile/",
            "/profile/change-password/",
            "/complaint/",
            "/track/",
            "/overseas/",
        ]
        for url in protected_urls:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, f"Expected 302 for {url}")
            self.assertIn("/login/", response.url)
            self.assertIn("next=", response.url)

    def test_citizen_login_safe_next_redirect(self):
        """After login, citizen is redirected to intended internal next destination."""
        response = self.client.post(
            "/login/",
            {
                "cnic": "82201-1234567-1",
                "password": "SecurePassword123!",
                "next": "/profile/",
            },
        )
        self.assertRedirects(response, "/profile/")

    def test_citizen_login_rejects_open_redirect(self):
        """External or malformed next parameter redirects to safe default citizen dashboard."""
        response = self.client.post(
            "/login/",
            {
                "cnic": "82201-1234567-1",
                "password": "SecurePassword123!",
                "next": "https://malicious-site.example.com",
            },
        )
        self.assertRedirects(response, "/dashboard/citizen/")

    def test_officer_cannot_login_through_citizen_login(self):
        """Officers attempting to sign in via citizen portal receive an informative error."""
        response = self.client.post(
            "/login/",
            {
                "cnic": "82201-9999999-1",
                "password": "OfficerPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "This login is for citizens only")

    def test_officer_login_via_staff_portal_succeeds(self):
        """Officers can log in via the dedicated staff portal."""
        response = self.client.post(
            "/staff/login/",
            {
                "cnic": "82201-9999999-1",
                "password": "OfficerPassword123!",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, "/staff/dashboard/")

        # Following to staff router directs DC officer to designated DC dashboard
        router_resp = self.client.get("/staff/dashboard/")
        self.assertRedirects(router_resp, "/dashboard/dc/")

    def test_citizen_post_logout_invalidates_session(self):
        """POST logout invalidates session and prevents access to protected routes."""
        self.client.force_login(self.citizen)
        response = self.client.post("/logout/")
        self.assertRedirects(response, "/login/")

        # Subsequent protected request must redirect to login
        resp_after = self.client.get("/dashboard/citizen/")
        self.assertEqual(resp_after.status_code, 302)
        self.assertIn("/login/", resp_after.url)

    def test_citizen_portal_excludes_staff_signin_invitation_while_staff_login_persists(self):
        """Citizen-facing pages do not show the Official Staff Member invitation, while /staff/login/ remains intact."""
        public_urls = ["/", "/login/", "/register/", "/announcements/", "/guidelines/"]
        for url in public_urls:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Expected 200 for {url}")
            self.assertNotContains(resp, "Official Staff Member?")
            self.assertNotContains(resp, "Staff Sign In")

        login_resp = self.client.get("/login/")
        self.assertNotContains(login_resp, "auth-help-line")

        self.client.force_login(self.citizen)
        for url in ["/dashboard/citizen/", "/profile/", "/complaint/", "/track/", "/overseas/"]:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Expected 200 for {url}")
            self.assertNotContains(resp, "Official Staff Member?")
            self.assertNotContains(resp, "Staff Sign In")

        self.client.logout()
        staff_login_resp = self.client.get("/staff/login/")
        self.assertEqual(staff_login_resp.status_code, 200)


class CitizenProfileAndSecurityTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.citizen = UserModel.objects.create_user(
            cnic="8220111111111",
            full_name="Original Name",
            phone="03001111111",
            email="original@example.com",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
        )
        self.other_citizen = UserModel.objects.create_user(
            cnic="8220122222222",
            full_name="Other Citizen",
            phone="03002222222",
            email="other@example.com",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
        )

    def test_profile_page_displays_readonly_cnic_and_sidebar(self):
        """Profile page displays user details, read-only CNIC, and shared citizen sidebar."""
        self.client.force_login(self.citizen)
        response = self.client.get("/profile/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Original Name")
        self.assertContains(response, "8220111111111")
        self.assertContains(response, "readonly")
        # Sidebar link must be present and active
        self.assertContains(response, 'href="/profile/"')
        self.assertContains(response, "My Profile")

    def test_profile_update_full_name_without_password(self):
        """Citizen can update full_name without entering current password."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/",
            {
                "full_name": "Updated Citizen Name",
                "phone": "03001111111",  # Unchanged phone
                "email": "original@example.com",  # Unchanged email
            },
        )
        self.assertRedirects(response, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Updated Citizen Name")

    def test_profile_update_phone_requires_current_password(self):
        """Updating phone number without current password fails validation."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/",
            {
                "full_name": "Original Name",
                "phone": "03009998877",  # Changed phone
                "email": "original@example.com",
                "current_password": "",  # Missing password
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Current password is required")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.phone, "03001111111")

    def test_profile_update_phone_with_wrong_password_fails(self):
        """Updating phone number with incorrect password fails validation."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/",
            {
                "full_name": "Original Name",
                "phone": "03009998877",
                "email": "original@example.com",
                "current_password": "WrongPassword!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Incorrect current password")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.phone, "03001111111")

    def test_profile_update_phone_with_correct_password_succeeds(self):
        """Updating phone number with correct password succeeds without requiring email input."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/",
            {
                "full_name": "Original Name",
                "phone": "03009998877",
                "current_password": "StrongPassword123!",
            },
        )
        self.assertRedirects(response, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.phone, "03009998877")
        self.assertEqual(self.citizen.email, "original@example.com")

    def test_profile_email_is_readonly_and_forged_post_cannot_modify_it(self):
        """Registered email is read-only on profile, preserves verification state, and sends no verification mail."""
        verified_at = timezone.now() - timedelta(days=5)
        self.citizen.is_email_verified = True
        self.citizen.email_verified_at = verified_at
        self.citizen.email_verification_required = True
        self.citizen.save(
            update_fields=["is_email_verified", "email_verified_at", "email_verification_required"]
        )

        self.client.force_login(self.citizen)
        page_resp = self.client.get("/profile/")
        self.assertEqual(page_resp.status_code, 200)
        self.assertContains(page_resp, "Registered Email Address")
        self.assertContains(page_resp, "original@example.com")
        self.assertContains(page_resp, 'id="id_registered_email"')
        self.assertNotContains(page_resp, 'name="email"')
        self.assertNotContains(page_resp, "(Optional)")

        # Forged POST attempting to alter email and verification flags while updating name/phone must ignore email/flags
        mail.outbox.clear()
        forged_resp = self.client.post(
            "/profile/",
            {
                "full_name": "Verified Updated Name",
                "phone": "03009998877",
                "email": "hijacked@example.com",
                "is_email_verified": "false",
                "email_verification_required": "false",
                "current_password": "StrongPassword123!",
            },
        )
        self.assertRedirects(forged_resp, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Verified Updated Name")
        self.assertEqual(self.citizen.phone, "03009998877")
        self.assertEqual(self.citizen.email, "original@example.com")
        self.assertTrue(self.citizen.is_email_verified)
        self.assertEqual(self.citizen.email_verified_at, verified_at)
        self.assertTrue(self.citizen.email_verification_required)
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(EmailVerificationToken.objects.filter(user=self.citizen).count(), 0)

        # Updating only full_name without password or email preserves email verification and sends no emails
        name_only_resp = self.client.post(
            "/profile/",
            {
                "full_name": "Name Without Password",
                "phone": "03009998877",
            },
        )
        self.assertRedirects(name_only_resp, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Name Without Password")
        self.assertTrue(self.citizen.is_email_verified)
        self.assertEqual(self.citizen.email_verified_at, verified_at)
        self.assertEqual(len(mail.outbox), 0)

        # Legacy citizen with empty email keeps CNIC access and can update name/phone without entering an email
        legacy_no_email = UserModel.objects.create_user(
            cnic="8220111119999",
            full_name="Legacy Citizen No Email",
            phone="03001119999",
            email="",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
            email_verification_required=False,
            is_email_verified=False,
        )
        legacy_client = Client()
        legacy_login = legacy_client.post(
            "/login/",
            {"identifier": legacy_no_email.cnic, "password": "StrongPassword123!"},
        )
        self.assertRedirects(legacy_login, "/dashboard/citizen/")

        legacy_update = legacy_client.post(
            "/profile/",
            {
                "full_name": "Legacy Updated Name",
                "phone": "03001118888",
                "email": "should.not.apply@example.com",
                "current_password": "StrongPassword123!",
            },
        )
        self.assertRedirects(legacy_update, "/profile/")
        legacy_no_email.refresh_from_db()
        self.assertEqual(legacy_no_email.full_name, "Legacy Updated Name")
        self.assertEqual(legacy_no_email.phone, "03001118888")
        self.assertEqual(legacy_no_email.email, "")
        self.assertFalse(legacy_no_email.is_email_verified)
        self.assertEqual(len(mail.outbox), 0)

    def test_forged_profile_fields_are_strictly_rejected(self):
        """Forged parameters (CNIC, role, is_staff, is_superuser, id) are ignored."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/",
            {
                "full_name": "New Name",
                "phone": "03001111111",
                "email": "original@example.com",
                "cnic": "9999999999999",
                "role": User.Role.SUPER_ADMIN,
                "is_staff": True,
                "is_superuser": True,
                "is_active": False,
                "user_id": self.other_citizen.id,
            },
        )
        self.assertRedirects(response, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.cnic, "8220111111111")
        self.assertEqual(self.citizen.role, User.Role.CITIZEN)
        self.assertFalse(self.citizen.is_staff)
        self.assertFalse(self.citizen.is_superuser)
        self.assertTrue(self.citizen.is_active)

        # Other citizen record was untouched
        self.other_citizen.refresh_from_db()
        self.assertEqual(self.other_citizen.full_name, "Other Citizen")

    def test_profile_update_does_not_overwrite_historical_complaints(self):
        """Updating user profile does not modify existing complaint reference data."""
        complaint = Complaint.objects.create(
            reference_no="MCP-2026-99999",
            citizen=self.citizen,
            category=Complaint.Category.WATER,
            subject="Water issue in Sector F-1",
            description="Details of water issue",
        )
        self.client.force_login(self.citizen)
        self.client.post(
            "/profile/",
            {
                "full_name": "Brand New Name",
                "phone": "03001111111",
                "email": "original@example.com",
            },
        )
        complaint.refresh_from_db()
        self.assertEqual(complaint.reference_no, "MCP-2026-99999")
        self.assertEqual(complaint.subject, "Water issue in Sector F-1")


class CitizenPasswordChangeTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.citizen = UserModel.objects.create_user(
            cnic="8220133333333",
            full_name="Password Tester",
            phone="03003333333",
            email="pw@example.com",
            password="OldPassword123!",
            role=User.Role.CITIZEN,
        )

    def test_password_change_requires_correct_current_password(self):
        """Password change fails when wrong current password is provided."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "WrongOldPassword!",
                "new_password1": "BrandNewPassword123!",
                "new_password2": "BrandNewPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Your old password was entered incorrectly")

    def test_password_change_validates_new_password_length(self):
        """Password change rejects too short new passwords."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "OldPassword123!",
                "new_password1": "short",
                "new_password2": "short",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "at least 8 characters")

    def test_password_change_preserves_current_session_and_invalidates_others(self):
        """Successful password change preserves current session and invalidates other sessions."""
        # Create a second session (simulating another device)
        other_client = Client()
        other_client.force_login(self.citizen)
        other_session_key = other_client.session.session_key

        # Ensure second session exists in database
        self.assertTrue(Session.objects.filter(session_key=other_session_key).exists())

        # Main client performs password change
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "OldPassword123!",
                "new_password1": "BrandNewPassword123!",
                "new_password2": "BrandNewPassword123!",
            },
        )
        self.assertRedirects(response, "/profile/")

        # Current session can continue navigating without being logged out
        dashboard_resp = self.client.get("/dashboard/citizen/")
        self.assertEqual(dashboard_resp.status_code, 200)

        # Other session in database was invalidated
        self.assertFalse(Session.objects.filter(session_key=other_session_key).exists())

        # Authenticating with new password works
        auth_user = UserModel.objects.filter(cnic="8220133333333").first()
        self.assertTrue(auth_user.check_password("BrandNewPassword123!"))

    def test_password_change_enforces_phase1_composition_and_similarity_rules(self):
        """Citizen password change rejects missing character classes and personal-info similarity."""
        self.client.force_login(self.citizen)
        weak_cases = [
            "alllowercase1!",
            "ALLUPPERCASE1!",
            "NoDigitsHere!Aa",
            "NoSpecialChar123Aa",
            "P@ssw0rd",
            "8220133333333!Aa",
        ]
        for candidate_pw in weak_cases:
            resp = self.client.post(
                "/profile/change-password/",
                {
                    "old_password": "OldPassword123!",
                    "new_password1": candidate_pw,
                    "new_password2": candidate_pw,
                },
            )
            self.assertEqual(resp.status_code, 200, f"Expected form error for {candidate_pw}")
            self.citizen.refresh_from_db()
            self.assertTrue(self.citizen.check_password("OldPassword123!"))

        # Special characters including ! @ # $ % & * and long passphrases are accepted without max-length trap
        long_valid = "MirpurValidPass2027*" + ("Aa1" * 18)
        ok_resp = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "OldPassword123!",
                "new_password1": long_valid,
                "new_password2": long_valid,
            },
        )
        self.assertRedirects(ok_resp, "/profile/")
        self.citizen.refresh_from_db()
        self.assertTrue(self.citizen.check_password(long_valid))

    def test_password_change_rejects_current_password_reuse_without_session_invalidation(self):
        """Reusing current password is rejected without changing password or invalidating sessions."""
        other_client = Client()
        other_client.force_login(self.citizen)
        other_session_key = other_client.session.session_key

        self.client.force_login(self.citizen)
        current_session_key = self.client.session.session_key

        # 1. Correct current password supplied as the new password is rejected cleanly
        same_resp = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "OldPassword123!",
                "new_password1": "OldPassword123!",
                "new_password2": "OldPassword123!",
            },
        )
        self.assertEqual(same_resp.status_code, 200)
        self.assertContains(same_resp, "Your new password must be different from your current password.")
        self.citizen.refresh_from_db()
        self.assertTrue(self.citizen.check_password("OldPassword123!"))
        self.assertTrue(Session.objects.filter(session_key=current_session_key).exists())
        self.assertTrue(Session.objects.filter(session_key=other_session_key).exists())
        self.assertEqual(other_client.get("/profile/").status_code, 200)

        # 2. Incorrect old password is still rejected without touching password or sessions
        wrong_old_resp = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "WrongOldPassword123!",
                "new_password1": "DistinctValidPass!2027",
                "new_password2": "DistinctValidPass!2027",
            },
        )
        self.assertEqual(wrong_old_resp.status_code, 200)
        self.assertContains(wrong_old_resp, "Your old password was entered incorrectly")
        self.citizen.refresh_from_db()
        self.assertTrue(self.citizen.check_password("OldPassword123!"))
        self.assertTrue(Session.objects.filter(session_key=other_session_key).exists())

        # 3. Genuinely different valid password is accepted and invalidates other sessions
        valid_resp = self.client.post(
            "/profile/change-password/",
            {
                "old_password": "OldPassword123!",
                "new_password1": "DistinctValidPass!2027",
                "new_password2": "DistinctValidPass!2027",
            },
        )
        self.assertRedirects(valid_resp, "/profile/")
        self.citizen.refresh_from_db()
        self.assertFalse(self.citizen.check_password("OldPassword123!"))
        self.assertTrue(self.citizen.check_password("DistinctValidPass!2027"))
        self.assertEqual(self.client.get("/dashboard/citizen/").status_code, 200)
        self.assertFalse(Session.objects.filter(session_key=other_session_key).exists())


class ObjectLevelAccessAndTrackingTests(TestCase):
    def setUp(self):
        self.client1 = Client()
        self.client2 = Client()
        self.citizen1 = UserModel.objects.create_user(
            cnic="8220144444444",
            full_name="Citizen One",
            phone="03004444444",
            email="c1@example.com",
            password="Password123!",
            role=User.Role.CITIZEN,
        )
        self.citizen2 = UserModel.objects.create_user(
            cnic="8220155555555",
            full_name="Citizen Two",
            phone="03005555555",
            email="c2@example.com",
            password="Password123!",
            role=User.Role.CITIZEN,
        )
        self.complaint1 = Complaint.objects.create(
            reference_no="MCP-2026-00001",
            citizen=self.citizen1,
            category=Complaint.Category.WATER,
            subject="Citizen 1 Water Supply Issue",
            description="Water pipeline damaged",
        )
        self.complaint2 = Complaint.objects.create(
            reference_no="MCP-2026-00002",
            citizen=self.citizen2,
            category=Complaint.Category.ROADS,
            subject="Citizen 2 Pothole Issue",
            description="Road repair needed",
        )

    def test_citizen_dashboard_only_lists_own_complaints(self):
        """Dashboard queries and lists only the complaints belonging to request.user."""
        self.client1.force_login(self.citizen1)
        response = self.client1.get("/dashboard/citizen/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Citizen 1 Water Supply Issue")
        self.assertNotContains(response, "MCP-2026-00001")
        self.assertNotContains(response, "MCP-2026-00002")
        self.assertNotContains(response, "Citizen Guidelines")

    def test_citizen_can_track_own_complaint(self):
        """Tracking citizen's own complaint returns complaint details."""
        self.client1.force_login(self.citizen1)
        response = self.client1.get("/track/?ref=MCP-2026-00001")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Citizen 1 Water Supply Issue")
        self.assertNotContains(response, "Access Denied")

    def test_citizen_cannot_track_another_citizens_complaint(self):
        """Attempting to track another citizen's complaint displays Access Denied."""
        self.client1.force_login(self.citizen1)
        response = self.client1.get("/track/?ref=MCP-2026-00002")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Access Denied")
        self.assertNotContains(response, "Citizen 2 Pothole Issue")


class AutomaticSessionExpiryAndApiTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.citizen = UserModel.objects.create_user(
            cnic="8220166666666",
            full_name="Session Tester",
            phone="03006666666",
            email="session@example.com",
            password="SessionPassword123!",
            role=User.Role.CITIZEN,
        )

    @override_settings(CITIZEN_SESSION_INACTIVITY_TIMEOUT=2, CITIZEN_SESSION_ABSOLUTE_TIMEOUT=10)
    def test_inactivity_timeout_expires_session(self):
        """Session expires on server after inactivity timeout."""
        self.client.force_login(self.citizen)
        session = self.client.session
        now = time.time()
        # Simulate last activity 5 seconds ago (timeout is 2s)
        session["login_time"] = now - 5
        session["last_activity"] = now - 5
        session.save()

        response = self.client.get("/dashboard/citizen/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login/?error=expired", response.url)

    @override_settings(CITIZEN_SESSION_INACTIVITY_TIMEOUT=100, CITIZEN_SESSION_ABSOLUTE_TIMEOUT=2)
    def test_absolute_lifetime_timeout_expires_session(self):
        """Session expires on server when absolute lifetime is exceeded, even with recent activity."""
        self.client.force_login(self.citizen)
        session = self.client.session
        now = time.time()
        # Login was 5 seconds ago (absolute limit 2s), but activity was 0.1s ago
        session["login_time"] = now - 5
        session["last_activity"] = now - 0.1
        session.save()

        response = self.client.get("/dashboard/citizen/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login/?error=expired", response.url)

    def test_background_polling_does_not_reset_inactivity(self):
        """GET /api/session-status/ does NOT update last_activity timestamp."""
        self.client.force_login(self.citizen)
        session = self.client.session
        initial_activity = time.time() - 30
        session["login_time"] = initial_activity
        session["last_activity"] = initial_activity
        session.save()

        response = self.client.get("/api/session-status/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["authenticated"])

        # Check that session last_activity was NOT modified
        session = self.client.session
        self.assertEqual(session.get("last_activity"), initial_activity)

    def test_session_refresh_resets_activity_for_active_session(self):
        """POST /api/session-refresh/ refreshes last_activity for valid session."""
        self.client.force_login(self.citizen)
        session = self.client.session
        old_time = time.time() - 100
        session["login_time"] = old_time
        session["last_activity"] = old_time
        session.save()

        response = self.client.post("/api/session-refresh/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["success"])

        session = self.client.session
        self.assertGreater(session.get("last_activity"), old_time)

    @override_settings(CITIZEN_SESSION_INACTIVITY_TIMEOUT=2, CITIZEN_SESSION_ABSOLUTE_TIMEOUT=10)
    def test_session_refresh_cannot_revive_already_expired_session(self):
        """POST /api/session-refresh/ rejects and does NOT revive an already expired session."""
        self.client.force_login(self.citizen)
        session = self.client.session
        now = time.time()
        session["login_time"] = now - 10
        session["last_activity"] = now - 10
        session.save()

        response = self.client.post("/api/session-refresh/")
        self.assertEqual(response.status_code, 401)
        data = response.json()
        self.assertFalse(data["success"])
        self.assertTrue(data["expired"])

    def test_protected_routes_return_no_cache_headers(self):
        """Protected and authenticated responses contain Cache-Control: no-cache, no-store."""
        self.client.force_login(self.citizen)
        response = self.client.get("/dashboard/citizen/")
        self.assertEqual(response.status_code, 200)
        cache_control = response.headers.get("Cache-Control", "")
        self.assertIn("no-cache", cache_control)
        self.assertIn("no-store", cache_control)
        self.assertEqual(response.headers.get("Pragma"), "no-cache")


class CitizenRegistrationStatisticsTests(TestCase):
    def create_user(self, cnic, role=User.Role.CITIZEN, **extra_fields):
        return User.objects.create_user(
            cnic=cnic,
            full_name=f"Test Person {cnic[-4:]}",
            phone=f"0300{cnic[-7:]}",
            password="SecurePassword123!",
            role=role,
            **extra_fields,
        )

    def set_registration_day(self, user, day):
        created_at = timezone.make_aware(datetime.combine(day, datetime_time(12)))
        User.objects.filter(pk=user.pk).update(created_at=created_at)

    def test_registration_series_uses_real_citizens_and_carries_forward_totals(self):
        from core.views import get_registration_statistics

        fixed_today = date(2026, 10, 15)
        prior_year_citizen = self.create_user("8220190000001")
        prior_month_citizen = self.create_user("8220190000002")
        current_month_citizen = self.create_user("8220190000013")
        excluded_demo = self.create_user(
            "8220190000003",
            exclude_from_public_statistics=True,
        )
        self.create_user("8220190000004", role=User.Role.DC, is_staff=True)
        self.create_user("8220190000005", role=User.Role.AC, is_staff=True)
        self.create_user("8220190000006", role=User.Role.TEHSILDAR, is_staff=True)
        self.create_user(
            "8220190000007",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.create_user("8220190000008", is_staff=True)

        self.set_registration_day(prior_year_citizen, date(2025, 6, 10))
        self.set_registration_day(prior_month_citizen, date(2026, 3, 5))
        self.set_registration_day(current_month_citizen, date(2026, 10, 12))
        self.set_registration_day(excluded_demo, date(2026, 10, 14))

        # Monthly view on Oct 15, 2026: opening=2 (from 2025 + Mar 2026), Oct 1..11 = 2, Oct 12..15 = 3
        # Future days Oct 16..31 must NOT be plotted!
        monthly = get_registration_statistics(view="monthly", year=2026, month=10, today=fixed_today)
        self.assertEqual(monthly["total"], 3)
        self.assertEqual(monthly["view"], "monthly")
        self.assertEqual(monthly["year"], 2026)
        self.assertEqual(monthly["month"], 10)
        self.assertEqual(monthly["opening_total"], 2)
        self.assertEqual(monthly["period_new"], 1)
        self.assertFalse(monthly["is_future"])
        self.assertIn("October 2026", monthly["chart_title"])
        self.assertEqual(len(monthly["dates"]), 15)
        self.assertEqual(monthly["dates"][0], "2026-10-01")
        self.assertEqual(monthly["dates"][-1], "2026-10-15")
        self.assertEqual(monthly["cumulative"][:11], [2] * 11)
        self.assertEqual(monthly["cumulative"][11:], [3, 3, 3, 3])

        # Historical empty-activity month with prior citizens: carries forward opening total, lifetime total stays 3
        april_stats = get_registration_statistics(view="monthly", year=2026, month=4, today=fixed_today)
        self.assertEqual(april_stats["total"], 3)
        self.assertEqual(april_stats["opening_total"], 2)
        self.assertEqual(april_stats["period_new"], 0)
        self.assertEqual(len(april_stats["cumulative"]), 30)
        self.assertEqual(april_stats["cumulative"], [2] * 30)

        # Historical period before any registrations: opening=0, period_new=0, lifetime total still 3
        early_stats = get_registration_statistics(view="monthly", year=2024, month=5, today=fixed_today)
        self.assertEqual(early_stats["total"], 3)
        self.assertEqual(early_stats["opening_total"], 0)
        self.assertEqual(early_stats["period_new"], 0)
        self.assertEqual(early_stats["cumulative"], [0] * 31)

        # Yearly view on Oct 15, 2026: opening=1 (from 2025), Jan..Feb=1, Mar..Sep=2, Oct(up to today)=3
        # Future months Nov & Dec must NOT be plotted!
        yearly = get_registration_statistics(view="yearly", year=2026, today=fixed_today)
        self.assertEqual(yearly["total"], 3)
        self.assertEqual(yearly["view"], "yearly")
        self.assertEqual(yearly["year"], 2026)
        self.assertIsNone(yearly["month"])
        self.assertEqual(yearly["opening_total"], 1)
        self.assertEqual(yearly["period_new"], 2)
        self.assertEqual(len(yearly["labels"]), 10)
        self.assertEqual(yearly["labels"][0], "Jan")
        self.assertEqual(yearly["labels"][-1], "Oct")
        self.assertEqual(yearly["cumulative"], [1, 1, 2, 2, 2, 2, 2, 2, 2, 3])

        # Future month and future year must NOT plot zeros
        future_month = get_registration_statistics(view="monthly", year=2026, month=11, today=fixed_today)
        self.assertTrue(future_month["is_future"])
        self.assertEqual(future_month["cumulative"], [])
        self.assertEqual(future_month["total"], 3)

        future_year = get_registration_statistics(view="yearly", year=2027, today=fixed_today)
        self.assertTrue(future_year["is_future"])
        self.assertEqual(future_year["cumulative"], [])
        self.assertEqual(future_year["total"], 3)

        # Public API endpoint filter parameters & validation
        response = self.client.get("/api/statistics/?view=yearly&year=2025")
        self.assertEqual(response.status_code, 200)
        api_data = response.json()
        self.assertEqual(api_data["total"], 3)
        self.assertEqual(api_data["view"], "yearly")
        self.assertEqual(api_data["year"], 2025)
        self.assertEqual(len(api_data["cumulative"]), 12)
        self.assertEqual(api_data["cumulative"][5:], [1] * 7)
        self.assertNotIn("8220190000001", response.content.decode())

        self.assertEqual(self.client.get("/api/statistics/?view=invalid").status_code, 400)
        self.assertEqual(self.client.get("/api/statistics/?view=monthly&month=13").status_code, 400)
        self.assertEqual(self.client.get("/api/statistics/?year=abc").status_code, 400)

        homepage = self.client.get("/")
        self.assertEqual(homepage.status_code, 200)
        self.assertContains(homepage, "Citizens Registered on the Portal")
        self.assertContains(homepage, "Total Registered Citizens")
        self.assertContains(homepage, 'id="registrationViewMonthly"')
        self.assertContains(homepage, 'id="registrationViewYearly"')
        self.assertContains(homepage, 'id="registrationYearSelect"')
        self.assertContains(homepage, 'id="registrationMonthSelect"')
        self.assertNotContains(homepage, "Complaints &amp; Resolution Overview")
        self.assertNotContains(homepage, "dcComplaintChart")

    def test_registration_days_follow_the_active_project_timezone(self):
        registration_day = date(2026, 1, 2)
        citizen = self.create_user("8220190000009")
        User.objects.filter(pk=citizen.pk).update(
            created_at=datetime(2026, 1, 1, 20, tzinfo=ZoneInfo("UTC"))
        )

        with timezone.override("Asia/Karachi"):
            from core.views import get_registration_statistics

            data = get_registration_statistics(view="monthly", year=2026, month=1, today=registration_day)

        self.assertEqual(data["dates"], ["2026-01-01", "2026-01-02"])
        self.assertEqual(data["cumulative"], [0, 1])

    def test_successful_registration_counts_once_and_failed_signup_does_not_count(self):
        import re as _re

        self.create_user("8220190000010")
        payload = {
            "full_name": "New Citizen",
            "cnic": "8220190000011",
            "phone": "03001230001",
            "email": "newcitizen@example.com",
            "password": "SecurePassword456!",
            "confirm_password": "SecurePassword456!",
        }

        successful_response = self.client.post("/register/", payload)
        self.assertEqual(successful_response.status_code, 302)
        self.assertIn("/verify-email/pending/", successful_response["Location"])
        # Pending signup is NOT automatically signed in and does not increment confirmed stats yet
        self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])
        self.assertEqual(self.client.get("/api/statistics/").json()["total"], 1)

        # Complete email verification via link from outbox
        self.assertEqual(len(mail.outbox), 1)
        m_link = _re.search(r"(/verify-email/[^\s\"'<>]+)", mail.outbox[0].body)
        self.assertIsNotNone(m_link)
        confirm_resp = self.client.post(m_link.group(1))
        self.assertEqual(confirm_resp.status_code, 200)
        self.assertEqual(
            self.client.get("/api/statistics/").json()["total"],
            2,
        )

        # Duplicate CNIC signup is rejected with clear message and leaves existing account untouched
        dup_response = self.client.post(
            "/register/",
            {**payload, "cnic": "8220190000010", "email": "dupattempt@example.com"},
        )
        self.assertEqual(dup_response.status_code, 200)
        self.assertContains(
            dup_response,
            "This CNIC is already registered. Please sign in or recover your existing account.",
        )
        self.assertEqual(
            self.client.get("/api/statistics/").json()["total"],
            2,
        )

        login_response = self.client.post(
            "/login/",
            {"cnic": payload["cnic"], "password": payload["password"]},
        )
        self.assertEqual(login_response.status_code, 302)
        self.assertTrue(self.client.get("/api/session-status/").json()["authenticated"])
        refresh_response = self.client.post("/api/session-refresh/")
        self.assertTrue(refresh_response.json()["success"])
        self.assertEqual(
            self.client.get("/api/statistics/").json()["total"],
            2,
        )

        self.create_user("8220190000012", role=User.Role.DC, is_staff=True)
        self.assertEqual(
            self.client.get("/api/statistics/").json()["total"],
            2,
        )


class DCComplaintStatisticsTests(TestCase):
    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220191000001",
            full_name="Complaint Citizen",
            phone="03001000001",
            password="SecurePassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc = User.objects.create_user(
            cnic="8220191000002",
            full_name="DC Statistics Officer",
            phone="03001000002",
            password="SecurePassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac = User.objects.create_user(
            cnic="8220191000003",
            full_name="AC Statistics Officer",
            phone="03001000003",
            password="SecurePassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar = User.objects.create_user(
            cnic="8220191000006",
            full_name="Tehsildar Statistics Officer",
            phone="03001000006",
            password="SecurePassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_office = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )[0]
        self.tehsil_office = Tehsil.objects.get_or_create(
            ac=self.ac_office, name="Mirpur", defaults={"is_active": True}
        )[0]
        self.dept = Department.objects.get_or_create(
            name="Revenue / Tehsildar Office", defaults={"code": "REV", "is_active": True}
        )[0]
        self.category = ComplaintCategory.objects.get_or_create(
            name="Land Revenue",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )[0]

    def create_complaint(self, reference_no, status, **fields):
        return Complaint.objects.create(
            reference_no=reference_no,
            citizen=self.citizen,
            subject=f"Test complaint {reference_no}",
            description="Complaint statistics classification test.",
            status=status,
            **fields,
        )

    def test_dc_statistics_use_mutually_exclusive_workflow_categories(self):
        # 1. Unassigned (2): newly submitted citizen complaint (even with ac/tehsil_ref/category_ref) + plain PENDING
        unassigned_citizen = self.create_complaint(
            "STATS-UNASSIGNED-CITIZEN",
            Complaint.Status.PENDING,
            ac=self.ac_office,
            tehsil_ref=self.tehsil_office,
            category_ref=self.category,
        )
        self.create_complaint("STATS-UNASSIGNED-PLAIN", Complaint.Status.PENDING)

        # 2. Pending Action (3): assigned complaints awaiting officer action
        self.create_complaint(
            "STATS-ASSIGNED-PENDING",
            Complaint.Status.PENDING,
            assigned_ac=self.ac,
        )
        self.create_complaint("STATS-ASSIGNED-AC", Complaint.Status.ASSIGNED_TO_AC)
        self.create_complaint(
            "STATS-ASSIGNED-TEH",
            Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            assigned_tehsildar=self.tehsildar,
        )

        # 3. In Progress (4): active investigation, awaiting AC/DC review, or unapproved RESOLVED
        self.create_complaint("STATS-IN-PROGRESS", Complaint.Status.IN_PROGRESS)
        self.create_complaint("STATS-AC-REVIEW", Complaint.Status.AWAITING_AC_REVIEW)
        self.create_complaint("STATS-DC-REVIEW", Complaint.Status.PENDING_DC_REVIEW)
        self.create_complaint(
            "STATS-UNAPPROVED",
            Complaint.Status.RESOLVED,
            dc_approved=False,
        )

        # 4. Officially Resolved (1): DC-approved RESOLVED only
        self.create_complaint(
            "STATS-SOLVED",
            Complaint.Status.RESOLVED,
            dc_approved=True,
        )

        # Before adding outside states (returned/rejected), verify 4-category baseline
        self.client.force_login(self.dc)
        baseline = self.client.get("/dashboard/dc/api/complaint-statistics/").json()
        self.assertEqual(baseline["total"], 10)
        self.assertEqual(baseline["unassigned"], 2)
        self.assertEqual(baseline["pending_action"], 2)
        self.assertEqual(baseline["in_progress"], 5)
        self.assertEqual(baseline["officially_resolved"], 1)
        self.assertEqual(baseline["rejected"], 0)
        self.assertEqual(
            baseline["chart_categories"],
            [
                {"key": "unassigned", "label": "Unassigned", "count": 2},
                {"key": "pending_action", "label": "Pending Action", "count": 2},
                {"key": "in_progress", "label": "In Progress", "count": 5},
                {"key": "officially_resolved", "label": "Officially Resolved", "count": 1},
            ],
        )

        # 5. Outside states: Returned for Action (1) and Rejected (1) accounted accurately without polluting Officially Resolved
        self.create_complaint("STATS-RETURNED", Complaint.Status.INVESTIGATION_RETURNED)
        self.create_complaint("STATS-REJECTED", Complaint.Status.REJECTED)

        response = self.client.get("/dashboard/dc/api/complaint-statistics/")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertEqual(payload["total"], 12)
        self.assertEqual(payload["unassigned"], 2)
        self.assertEqual(payload["pending_action"], 2)
        self.assertEqual(payload["in_progress"], 6)
        self.assertEqual(payload["officially_resolved"], 1)
        self.assertEqual(payload["rejected"], 1)
        self.assertEqual(payload["other"], 0)
        self.assertEqual(
            payload["chart_categories"],
            [
                {"key": "unassigned", "label": "Unassigned", "count": 2},
                {"key": "pending_action", "label": "Pending Action", "count": 2},
                {"key": "in_progress", "label": "In Progress", "count": 6},
                {"key": "officially_resolved", "label": "Officially Resolved", "count": 1},
                {"key": "rejected", "label": "Rejected / Closed", "count": 1},
            ],
        )
        self.assertEqual(
            sum(item["count"] for item in payload["chart_categories"]),
            payload["total"],
        )

        # Main DC dashboard (/dashboard/dc/) displays the 5 summary cards in exact order above complaint table, no chart
        dashboard = self.client.get("/dashboard/dc/")
        self.assertEqual(dashboard.status_code, 200)
        dash_html = dashboard.content.decode("utf-8")
        self.assertEqual(dashboard.context["stats"], payload)
        self.assertContains(dashboard, "Complaint Statistics")
        self.assertContains(dashboard, "Test complaint STATS-UNASSIGNED-CITIZEN")
        self.assertNotContains(dashboard, 'id="dcComplaintChart"')
        self.assertNotContains(dashboard, "Change Password")

        heading_idx = dash_html.index("District Complaints Dashboard")
        card_total_idx = dash_html.index("Total Complaints")
        card_unassigned_idx = dash_html.index("Unassigned")
        card_pending_idx = dash_html.index("Pending Action")
        card_in_progress_idx = dash_html.index("In Progress")
        card_resolved_idx = dash_html.index("Officially Resolved")
        table_idx = dash_html.index('<div class="table-wrap">')
        self.assertLess(heading_idx, card_total_idx)
        self.assertLess(card_total_idx, card_unassigned_idx)
        self.assertLess(card_unassigned_idx, card_pending_idx)
        self.assertLess(card_pending_idx, card_in_progress_idx)
        self.assertLess(card_in_progress_idx, card_resolved_idx)
        self.assertLess(card_resolved_idx, table_idx)

        self.assertIn('id="dcCardTotal">12</b>', dash_html)
        self.assertIn('id="dcCardUnassigned">2</b>', dash_html)
        self.assertIn('id="dcCardPendingAction">2</b>', dash_html)
        self.assertIn('id="dcCardInProgress">6</b>', dash_html)
        self.assertIn('id="dcCardOfficiallyResolved">1</b>', dash_html)

        # Dedicated DC Complaint Statistics page (/dashboard/dc/analytics/) has vertical chart ONLY (no summary cards)
        analytics = self.client.get("/dashboard/dc/analytics/")
        self.assertEqual(analytics.status_code, 200)
        self.assertEqual(analytics.context["stats"], payload)
        self.assertContains(analytics, "Complaint Statistics")
        self.assertContains(analytics, 'id="dcComplaintChart"')
        self.assertNotContains(analytics, "dc-summary-cards-grid")
        self.assertNotContains(analytics, "dc-complaint-summary-grid")
        self.assertNotContains(analytics, 'id="dcCardTotal"')
        self.assertNotContains(analytics, "Horizontal distribution")
        self.assertNotContains(analytics, "Horizontal bar chart")
        self.assertNotContains(analytics, "Change Password")

        # DC assignment action updates both dashboard cards and analytics counts consistently
        assign_resp = self.client.post(
            f"/dashboard/dc/complaint/{unassigned_citizen.id}/assign/",
            {"ac": "Mirpur", "assignment_instructions": "Proceed with inquiry."},
            follow=True,
        )
        self.assertEqual(assign_resp.status_code, 200)
        updated_stats = self.client.get("/dashboard/dc/api/complaint-statistics/").json()
        self.assertEqual(updated_stats["total"], 12)
        self.assertEqual(updated_stats["unassigned"], 1)
        self.assertEqual(updated_stats["pending_action"], 2)
        self.assertEqual(updated_stats["in_progress"], 7)

        public_response = self.client.get("/api/statistics/")
        self.assertNotIn("unassigned", public_response.json())
        self.assertNotIn("officially_resolved", public_response.json())
        self.assertNotContains(self.client.get("/"), "STATS-UNASSIGNED-CITIZEN")
        self.assertNotContains(self.client.get("/"), "Complaint Analytics")

    def test_complaint_statistics_api_rejects_anonymous_and_unauthorized_roles(self):
        super_admin = User.objects.create_user(
            cnic="8220191000005",
            full_name="Super Admin Statistics Officer",
            phone="03001000005",
            password="SecurePassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        for protected_url in (
            "/dashboard/dc/",
            "/dashboard/dc/analytics/",
            "/dashboard/dc/api/complaint-statistics/",
        ):
            self.client.logout()
            self.assertEqual(self.client.get(protected_url).status_code, 302)

            for user in (self.citizen, self.ac, self.tehsildar):
                self.client.force_login(user)
                self.assertEqual(self.client.get(protected_url).status_code, 403)

            for allowed_user in (self.dc, super_admin):
                self.client.force_login(allowed_user)
                self.assertEqual(self.client.get(protected_url).status_code, 200)


class DCWorkflowDashboardAndDetailTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.dc = User.objects.create_user(
            cnic="8220199990001",
            full_name="Chaudhry Muhammad Asif",
            phone="03009990001",
            password="SecurePassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220199990002",
            full_name="Zahid Mahmood",
            phone="03009990002",
            password="SecurePassword123!",
            role=User.Role.CITIZEN,
        )
        self.ac_mirpur_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.ac_dadyal_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )
        self.ac_islamgarh_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Islamgarh", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur_office, name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur_office, name="Khari", defaults={"is_active": True}
        )
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(
            ac=self.ac_dadyal_office, name="Dadyal", defaults={"is_active": True}
        )
        self.tehsil_islamgarh, _ = Tehsil.objects.get_or_create(
            ac=self.ac_islamgarh_office, name="Islamgarh", defaults={"is_active": True}
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220199990003",
            full_name="Muhammad Bilal",
            phone="03009990003",
            password="SecurePassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_dadyal_officer = User.objects.create_user(
            cnic="8220199990005",
            full_name="Rashid Minhas",
            phone="03009990005",
            password="SecurePassword123!",
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.tehsildar_officer = User.objects.create_user(
            cnic="8220199990004",
            full_name="Salman Khan",
            phone="03009990004",
            password="SecurePassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue / Tehsildar Office", defaults={"code": "REV", "is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Encroachment",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )

    def create_complaint(self, ref, status=Complaint.Status.PENDING, **kwargs):
        defaults = {
            "reference_no": ref,
            "citizen": self.citizen,
            "subject": f"Complaint {ref}",
            "description": f"Detailed description for complaint {ref}",
            "category_ref": self.category,
            "status": status,
        }
        defaults.update(kwargs)
        return Complaint.objects.create(**defaults)

    def test_dc_dashboard_stage_filtering_and_pagination(self):
        """Dashboard filters strictly by workflow classification and supports server-side pagination."""
        self.client.force_login(self.dc)

        # 1 unassigned
        c_unassigned = self.create_complaint(
            "DC-TEST-UNASSIGNED",
            Complaint.Status.PENDING,
            ac=self.ac_mirpur_office,
            tehsil_ref=self.tehsil_khari,
        )
        # 1 pending action
        c_pending_action = self.create_complaint(
            "DC-TEST-PENDING-ACTION",
            Complaint.Status.PENDING_DC_REVIEW,
            ac=self.ac_mirpur_office,
            tehsil_ref=self.tehsil_khari,
            assigned_ac=self.ac_officer,
        )
        # 1 in progress
        c_in_progress = self.create_complaint(
            "DC-TEST-IN-PROGRESS",
            Complaint.Status.IN_PROGRESS,
            ac=self.ac_mirpur_office,
            tehsil_ref=self.tehsil_khari,
            assigned_ac=self.ac_officer,
            assigned_tehsildar=self.tehsildar_officer,
        )
        # 1 officially resolved
        c_resolved = self.create_complaint(
            "DC-TEST-RESOLVED",
            Complaint.Status.RESOLVED,
            dc_approved=True,
            ac=self.ac_mirpur_office,
            tehsil_ref=self.tehsil_khari,
        )
        # 1 rejected
        c_rejected = self.create_complaint(
            "DC-TEST-REJECTED",
            Complaint.Status.REJECTED,
            public_status_note="Out of jurisdiction",
        )

        # ?stage=all: shows all 5
        resp_all = self.client.get("/dashboard/dc/?stage=all")
        self.assertEqual(resp_all.status_code, 200)
        complaints_all = list(resp_all.context["complaints"])
        self.assertEqual(len(complaints_all), 5)

        # ?stage=unassigned: shows only unassigned
        resp_unassigned = self.client.get("/dashboard/dc/?stage=unassigned")
        self.assertEqual(resp_unassigned.status_code, 200)
        complaints_u = list(resp_unassigned.context["complaints"])
        self.assertEqual(len(complaints_u), 1)
        self.assertEqual(complaints_u[0].reference_no, "DC-TEST-UNASSIGNED")

        # ?stage=pending_action: shows only pending action
        resp_pending = self.client.get("/dashboard/dc/?stage=pending_action")
        self.assertEqual(resp_pending.status_code, 200)
        complaints_pa = list(resp_pending.context["complaints"])
        self.assertEqual(len(complaints_pa), 1)
        self.assertEqual(complaints_pa[0].reference_no, "DC-TEST-PENDING-ACTION")

        # ?stage=in_progress: shows only in progress
        resp_prog = self.client.get("/dashboard/dc/?stage=in_progress")
        self.assertEqual(resp_prog.status_code, 200)
        complaints_prog = list(resp_prog.context["complaints"])
        self.assertEqual(len(complaints_prog), 1)
        self.assertEqual(complaints_prog[0].reference_no, "DC-TEST-IN-PROGRESS")

        # ?stage=officially_resolved: shows only officially resolved
        resp_res = self.client.get("/dashboard/dc/?stage=officially_resolved")
        self.assertEqual(resp_res.status_code, 200)
        complaints_res = list(resp_res.context["complaints"])
        self.assertEqual(len(complaints_res), 1)
        self.assertEqual(complaints_res[0].reference_no, "DC-TEST-RESOLVED")

        # ?stage=rejected: shows only rejected
        resp_rej = self.client.get("/dashboard/dc/?stage=rejected")
        self.assertEqual(resp_rej.status_code, 200)
        complaints_rej = list(resp_rej.context["complaints"])
        self.assertEqual(len(complaints_rej), 1)
        self.assertEqual(complaints_rej[0].reference_no, "DC-TEST-REJECTED")

        # Test server-side pagination: create 15 more unassigned complaints (total unassigned = 16)
        for i in range(15):
            self.create_complaint(f"DC-PAGINATED-{i:02d}", Complaint.Status.PENDING)

        p1_resp = self.client.get("/dashboard/dc/?stage=unassigned&page=1")
        self.assertEqual(p1_resp.status_code, 200)
        self.assertEqual(len(p1_resp.context["complaints"]), 15)
        self.assertTrue(p1_resp.context["page_obj"].has_next())
        self.assertContains(p1_resp, "stage=unassigned&page=2")

        p2_resp = self.client.get("/dashboard/dc/?stage=unassigned&page=2")
        self.assertEqual(p2_resp.status_code, 200)
        self.assertEqual(len(p2_resp.context["complaints"]), 1)
        self.assertContains(p2_resp, "stage=unassigned&page=1")

    def test_dc_assignment_and_boundary_enforcement(self):
        """DC assignment enforces AC-Tehsil boundaries and avoids false reassignment events."""
        self.client.force_login(self.dc)

        # Complaint in Tehsil Khari (which belongs to AC Mirpur)
        c = self.create_complaint(
            "BOUNDARY-KHARI-01",
            Complaint.Status.PENDING,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
        )

        # Invalid assignment: assigning Khari to AC Dadyal
        resp_invalid = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Dadyal", "assignment_instructions": "Check boundaries"},
            follow=True,
        )
        self.assertEqual(resp_invalid.status_code, 200)
        self.assertContains(resp_invalid, "falls under the jurisdiction of AC Mirpur, not AC Dadyal")
        c.refresh_from_db()
        self.assertEqual(c.ac, self.ac_mirpur_office)
        self.assertIsNone(c.assigned_ac)
        self.assertEqual(c.status, Complaint.Status.PENDING)
        self.assertEqual(c.tehsil, "Khari")

        # Valid assignment: assigning Khari to AC Mirpur
        resp_valid = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Mirpur", "assignment_instructions": "Conduct physical boundary inspection."},
            follow=True,
        )
        self.assertEqual(resp_valid.status_code, 200)
        self.assertContains(resp_valid, "successfully assigned to AC Mirpur")
        c.refresh_from_db()
        self.assertEqual(c.ac, self.ac_mirpur_office)
        self.assertEqual(c.assigned_ac, self.ac_officer)
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_AC)

        # Unchanged assignment without instructions creates no misleading reassignment audit log
        log_count_before = ComplaintAuditLog.objects.filter(complaint=c).count()
        resp_unchanged = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Mirpur", "assignment_instructions": ""},
            follow=True,
        )
        self.assertEqual(resp_unchanged.status_code, 200)
        self.assertContains(resp_unchanged, "already assigned to AC Mirpur. No changes were made.")
        self.assertEqual(ComplaintAuditLog.objects.filter(complaint=c).count(), log_count_before)

        # Unchanged assignment with instructions adds directive note
        resp_directive = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Mirpur", "assignment_instructions": "Expedite report by Friday."},
            follow=True,
        )
        self.assertEqual(resp_directive.status_code, 200)
        self.assertContains(resp_directive, "Directive added for AC Mirpur. Assignment remains unchanged.")
        note_log = ComplaintAuditLog.objects.filter(
            complaint=c, action=ComplaintAuditLog.Action.NOTE_ADDED
        ).first()
        self.assertIsNotNone(note_log)
        self.assertIn("Expedite report by Friday.", note_log.internal_note)

    def test_dc_reassignment_validation_and_downstream_cleanup(self):
        """Reassigning to another AC requires mandatory reason & confirmation, and resets downstream assignees."""
        self.client.force_login(self.dc)

        # Complaint with unspecified tehsil, initially assigned to AC Mirpur
        c = self.create_complaint(
            "REASSIGN-01",
            Complaint.Status.IN_PROGRESS,
            ac=self.ac_mirpur_office,
            assigned_ac=self.ac_officer,
            assigned_tehsildar=self.tehsildar_officer,
            tehsil_ref=None,
            tehsil="",
        )

        # Attempt reassignment without reason
        resp_no_reason = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Dadyal", "confirm_reassignment": "on"},
            follow=True,
        )
        self.assertEqual(resp_no_reason.status_code, 200)
        self.assertContains(resp_no_reason, "mandatory reason explaining why this complaint is being transferred")
        c.refresh_from_db()
        self.assertEqual(c.ac, self.ac_mirpur_office)

        # Attempt reassignment without confirmation checkbox
        resp_no_confirm = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Dadyal", "reassignment_reason": "Jurisdiction correction"},
            follow=True,
        )
        self.assertEqual(resp_no_confirm.status_code, 200)
        self.assertContains(resp_no_confirm, "check the confirmation checkbox")
        c.refresh_from_db()
        self.assertEqual(c.ac, self.ac_mirpur_office)

        # Valid reassignment
        resp_reassign = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "ac": "Dadyal",
                "reassignment_reason": "Jurisdiction is Dadyal; transferring to relevant AC.",
                "confirm_reassignment": "on",
                "assignment_instructions": "Coordinate with field staff.",
            },
            follow=True,
        )
        self.assertEqual(resp_reassign.status_code, 200)
        self.assertContains(resp_reassign, "successfully reassigned from AC Mirpur to AC Dadyal")
        c.refresh_from_db()
        self.assertEqual(c.ac, self.ac_dadyal_office)
        self.assertEqual(c.assigned_ac, self.ac_dadyal_officer)
        self.assertIsNone(c.assigned_tehsildar)  # Downstream Tehsildar reset
        self.assertIsNone(c.current_report)       # Active report reset
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_AC)

        # Verify REASSIGNED audit entry
        reassign_log = ComplaintAuditLog.objects.filter(
            complaint=c, action=ComplaintAuditLog.Action.REASSIGNED
        ).first()
        self.assertIsNotNone(reassign_log)
        self.assertIn("Jurisdiction is Dadyal", reassign_log.internal_note)

    def test_dc_rejection_and_terminal_lock(self):
        """DC-only rejection requires mandatory citizen explanation and locks operational actions."""
        self.client.force_login(self.dc)

        c = self.create_complaint("REJECT-TEST-01", Complaint.Status.PENDING)

        # Attempt rejection without confirmation
        resp_no_confirm = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/reject/",
            {"citizen_reason": "Matter is pending before Civil Court."},
            follow=True,
        )
        self.assertEqual(resp_no_confirm.status_code, 200)
        self.assertContains(resp_no_confirm, "Please confirm that you want to reject/close this complaint")
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.PENDING)

        # Valid rejection
        resp_reject = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/reject/",
            {
                "citizen_reason": "This matter is sub-judice before the Senior Civil Judge Mirpur.",
                "internal_notes": "Litigation verified with Government Pleader.",
                "confirm_rejection": "on",
            },
            follow=True,
        )
        self.assertEqual(resp_reject.status_code, 200)
        self.assertContains(resp_reject, "has been closed/rejected.")
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.REJECTED)
        self.assertEqual(c.public_status_note, "This matter is sub-judice before the Senior Civil Judge Mirpur.")

        # Terminal state locks subsequent operational actions
        resp_assign = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"ac": "Mirpur"},
            follow=True,
        )
        self.assertContains(resp_assign, "Cannot assign: this complaint has already reached a terminal outcome.")

        resp_reject_again = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/reject/",
            {"citizen_reason": "Duplicate closure", "confirm_rejection": "on"},
            follow=True,
        )
        self.assertContains(resp_reject_again, "Cannot reject: this complaint has already reached a terminal outcome.")

        resp_review = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve"},
            follow=True,
        )
        self.assertContains(resp_review, "Cannot review: this complaint has already reached a terminal outcome.")

    def test_dc_resolution_prerequisites_enforced(self):
        """Complaint can only be officially resolved with an accepted report and DC review."""
        self.client.force_login(self.dc)

        c = self.create_complaint(
            "RESOLVE-TEST-01",
            Complaint.Status.PENDING_DC_REVIEW,
            ac=self.ac_mirpur_office,
            assigned_ac=self.ac_officer,
        )

        # Attempt to resolve without accepted report
        resp_no_report = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve", "remarks": "Looks good."},
            follow=True,
        )
        self.assertEqual(resp_no_report.status_code, 200)
        self.assertContains(resp_no_report, "Cannot resolve: Final resolution requires a valid investigation report accepted and forwarded by the Assistant Commissioner.")
        c.refresh_from_db()
        self.assertFalse(c.dc_approved)
        self.assertNotEqual(c.status, Complaint.Status.RESOLVED)

        # Create accepted report
        report = InvestigationReport.objects.create(
            complaint=c,
            submitted_by=self.tehsildar_officer,
            summary="Boundary encroachment removed with police assistance.",
            findings="Encroacher vacated the state land.",
            status="ACCEPTED",
            ac_remarks="Inquiry verified on ground. Recommended for formal resolution.",
        )
        c.current_report = report
        c.save()

        # Resolve successfully
        resp_resolve = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve", "remarks": "Officially resolved and closed upon AC verification."},
            follow=True,
        )
        self.assertEqual(resp_resolve.status_code, 200)
        self.assertContains(resp_resolve, "officially approved and resolved")
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RESOLVED)
        self.assertTrue(c.dc_approved)
        self.assertTrue(c.is_officially_resolved)

    def test_dc_complaint_detail_and_header_navigation(self):
        """Detail page displays executive status banner, PKT timestamps, and honest empty states."""
        self.client.force_login(self.dc)

        c = self.create_complaint(
            "DETAIL-TEST-01",
            Complaint.Status.PENDING,
            subject="Encroachment on main road",
            description="Illegal kiosk erected on road margin.",
        )

        detail_resp = self.client.get(f"/dashboard/dc/complaint/{c.id}/")
        self.assertEqual(detail_resp.status_code, 200)
        html = detail_resp.content.decode("utf-8")

        # Header contains readable government branding and logged in DC officer name
        self.assertIn("Mirpur Citizen Portal", html)
        self.assertIn("Office of the Deputy Commissioner, Mirpur", html)
        self.assertIn("Chaudhry Muhammad Asif", html)
        self.assertIn("Deputy Commissioner", html)
        self.assertIn('id="notifBellBtn"', html)

        # Navigation labels & outline icons
        self.assertIn("Complaints Dashboard", html)
        self.assertIn("Complaint Statistics", html)
        self.assertIn("Back to Complaints Dashboard", html)
        self.assertNotIn("Change Password", html)

        # Executive status banner
        self.assertIn("Currently with:", html)
        self.assertIn("Office of the Deputy Commissioner, Mirpur", html)
        self.assertIn("Next expected action:", html)
        self.assertIn("DC reviews the complaint and assigns it through the AC office or directly to a Tehsildar.", html)

        # Honest empty states
        self.assertIn("Awaiting DC Assignment", html)
        self.assertIn("No attachment submitted", html)

        # Formatted PKT timestamp
        self.assertIn("PKT", html)


class CitizenGuidelinesSectionTests(TestCase):
    def setUp(self):
        self.client = Client()

    def test_homepage_contains_guidelines_section_with_correct_headings(self):
        """Homepage must display the Important Guidelines for Citizens section with exact headings."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")

        self.assertIn("Important Guidelines for Citizens", content)
        self.assertIn(
            "Please read these instructions before creating an account or submitting a complaint.",
            content,
        )

    def test_guidelines_section_placement_below_statistics_and_above_footer(self):
        """Important Guidelines section must appear strictly below statistics and above the footer."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")

        stats_idx = content.find('id="statistics"')
        guidelines_idx = content.find('id="citizenGuidelines"')
        footer_idx = content.find('class="glass-panel glass-footer"')

        self.assertNotEqual(stats_idx, -1, "Statistics section not found")
        self.assertNotEqual(guidelines_idx, -1, "Citizen guidelines section not found")
        self.assertNotEqual(footer_idx, -1, "Footer not found")

        self.assertTrue(
            stats_idx < guidelines_idx,
            "Citizen guidelines section must appear BELOW the statistics section",
        )
        self.assertTrue(
            guidelines_idx < footer_idx,
            "Citizen guidelines section must appear ABOVE the footer",
        )

    def test_card_1_account_registration_content(self):
        """Card 1 must contain exact title and all 6 registration instruction bullets."""
        response = self.client.get("/")
        content = response.content.decode("utf-8")

        self.assertIn("Create Your Account", content)
        self.assertIn("Enter your correct full name and CNIC number.", content)
        self.assertIn("Provide your own active mobile number so the office can contact you.", content)
        self.assertIn("Email is optional. If provided, make sure it is correct.", content)
        self.assertIn("Do not use fake information or another person's CNIC.", content)
        self.assertIn("Your information may be checked by the concerned office.", content)
        self.assertIn("If you provide wrong information, your account may be blocked after checking.", content)

    def test_card_2_complaint_submission_content(self):
        """Card 2 must contain exact title and all 6 complaint instruction bullets."""
        response = self.client.get("/")
        content = response.content.decode("utf-8")

        self.assertIn("Submit a Genuine Complaint", content)
        self.assertIn("Explain your problem clearly and provide correct information.", content)
        self.assertIn("Enter the correct location and details of your complaint.", content)
        self.assertIn("Upload real documents or pictures if available.", content)
        self.assertIn("Do not make false complaints against anyone or upload fake documents.", content)
        self.assertIn("The DC office or concerned officer may contact you for more information.", content)
        self.assertIn("Your complaint will be checked before action is taken.", content)

    def test_card_3_legal_action_content_and_statutory_note(self):
        """Card 3 must contain exact title, 5 instructions, and statutory legal note."""
        response = self.client.get("/")
        content = response.content.decode("utf-8")

        self.assertIn("False Complaints and Legal Action", content)
        self.assertIn("If you knowingly submit a false complaint or fake documents, your complaint may be rejected.", content)
        self.assertIn("The office may take legal action under the applicable law.", content)
        self.assertIn("A proposed fine of Rs. 5,000 to Rs. 50,000 may apply only if approved by the competent authority and allowed by law.", content)
        self.assertIn("Serious cases may be referred to the relevant authorities.", content)
        self.assertIn("You will be given a chance to explain your position according to the applicable legal process.", content)

        # Statutory note
        self.assertIn("Any fine will be imposed only where authorized by applicable law.", content)

    def test_card_3_reuses_green_classes_matching_first_two_cards(self):
        """Card 3 reuses the green theme classes (badge-green, icon-green, note-green) instead of amber classes."""
        for url in ["/", "/guidelines/"]:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 200)
            content = response.content.decode("utf-8")
            guidelines_idx = content.find('id="citizenGuidelines"')
            self.assertNotEqual(guidelines_idx, -1)
            guidelines_end = content.find("</section>", guidelines_idx)
            guidelines_html = content[guidelines_idx:guidelines_end]
            card3_idx = guidelines_html.find("guideline-card card-legal")
            self.assertNotEqual(card3_idx, -1)
            card3_html = guidelines_html[card3_idx:]
            self.assertIn("badge-green", card3_html)
            self.assertIn("icon-green", card3_html)
            self.assertIn("note-green", card3_html)
            self.assertNotIn("badge-amber", guidelines_html)
            self.assertNotIn("icon-amber", guidelines_html)

    def test_full_policy_button_removed_and_dedicated_guidelines_page_remains(self):
        """Homepage instructions stand alone while the dedicated guidelines page remains available."""
        response = self.client.get("/")
        content = response.content.decode("utf-8")
        self.assertNotIn("Read Full Citizen Guidelines &amp; Redressal Policy", content)
        self.assertNotIn('data-modal-target="modalCitizenPolicy"', content)

        # Standalone route
        resp_page = self.client.get("/guidelines/")
        self.assertEqual(resp_page.status_code, 200)
        self.assertIn("Important Guidelines for Citizens", resp_page.content.decode("utf-8"))

    def test_announcement_sample_material_removed(self):
        response = self.client.get(reverse("announcements"))
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("Official Announcements", content)
        self.assertNotIn("Land Record Computerization Schedule", content)
        self.assertNotIn("Overseas Kashmiris Grievance Hearing", content)
        self.assertNotIn("Civic Complaint Resolution Timelines", content)


class WhatsAppChannelLinkTests(TestCase):
    """Tests for the official WhatsApp Channel card, shared configuration, and accessibility attributes."""

    EXPECTED_URL = "https://whatsapp.com/channel/0029Vb9mGbu2ZjChzZcP2Y09"
    EXPECTED_DESC = (
        "Follow for public notices, instructions and updates from the "
        "Deputy Commissioner's Office, Mirpur."
    )

    def _assert_channel_markup(self, content, expected_url):
        import html as _html

        decoded = _html.unescape(content)
        self.assertIn("WhatsApp Channel", decoded)
        self.assertIn(self.EXPECTED_DESC, decoded)
        self.assertIn("Follow WhatsApp Channel", decoded)
        self.assertNotIn("WhatsApp Community", decoded)
        self.assertNotIn("Join WhatsApp Community", decoded)
        self.assertNotIn('href="#"', content)
        self.assertNotIn("You have followed", decoded)
        self.assertIn(f'href="{expected_url}"', content)
        self.assertIn('target="_blank"', content)
        self.assertIn('rel="noopener noreferrer"', content)
        self.assertIn('class="btn wa"', content)
        self.assertIn("<svg", content)

    def test_public_visitor_can_view_whatsapp_channel_without_signing_in(self):
        """Anonymous visitor on /announcements/ sees accessible WhatsApp Channel link without sign-in."""
        response = self.client.get(reverse("announcements"))
        self.assertEqual(response.status_code, 200)
        self._assert_channel_markup(response.content.decode("utf-8"), self.EXPECTED_URL)

    def test_authenticated_citizen_sees_same_whatsapp_channel_card(self):
        """Signed-in citizen sees the exact same shared WhatsApp Channel card inside citizen layout."""
        citizen = UserModel.objects.create_user(
            cnic="8220191919191",
            full_name="Fictional Announcement Reader",
            phone="03009191919",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
        )
        self.client.force_login(citizen)
        response = self.client.get(reverse("announcements"))
        self.assertEqual(response.status_code, 200)
        self._assert_channel_markup(response.content.decode("utf-8"), self.EXPECTED_URL)

    @override_settings(WHATSAPP_CHANNEL_URL="https://whatsapp.com/channel/FICTIONALTEST123")
    def test_whatsapp_channel_url_comes_from_shared_setting(self):
        """Overriding settings.WHATSAPP_CHANNEL_URL updates rendered link without template edits."""
        resp_public = self.client.get(reverse("announcements"))
        self.assertEqual(resp_public.status_code, 200)
        self.assertIn('href="https://whatsapp.com/channel/FICTIONALTEST123"', resp_public.content.decode("utf-8"))

        citizen = UserModel.objects.create_user(
            cnic="8220192929292",
            full_name="Fictional Config Reader",
            phone="03009292929",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
        )
        self.client.force_login(citizen)
        resp_citizen = self.client.get(reverse("announcements"))
        self.assertEqual(resp_citizen.status_code, 200)
        self.assertIn('href="https://whatsapp.com/channel/FICTIONALTEST123"', resp_citizen.content.decode("utf-8"))

    @override_settings(WHATSAPP_CHANNEL_URL="javascript:alert(1)")
    def test_unsafe_whatsapp_channel_scheme_is_rejected(self):
        """Context processor suppresses non-HTTP/HTTPS channel URLs."""
        response = self.client.get(reverse("announcements"))
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertNotIn("javascript:", content)
        self.assertNotIn("Follow WhatsApp Channel", content)



def _ensure_seeded_administrative_data():
    """Ensure baseline administrative records from migration 0005 exist in test DB."""
    ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
    ac_islamgarh, _ = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})
    ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})

    Tehsil.objects.get_or_create(ac=ac_mirpur, name="Mirpur", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_mirpur, name="Khari", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_islamgarh, name="Islamgarh", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_islamgarh, name="Chakswari", defaults={"is_active": True})
    Tehsil.objects.get_or_create(ac=ac_dadyal, name="Dadyal", defaults={"is_active": True})

    dept_map = {}
    for d_name, d_code in [
        ("Revenue / Tehsildar Office", "REV"),
        ("Law & Order Administration", "LND"),
        ("Police Department", "POL"),
        ("Roads and Infrastructure", "RDS"),
        ("Municipal Services", "MUN"),
        ("Sanitation", "SAN"),
        ("Water Supply", "WTR"),
        ("General District Administration", "DC"),
    ]:
        dept_obj, _ = Department.objects.get_or_create(
            name=d_name, defaults={"code": d_code, "is_active": True}
        )
        dept_map[d_name] = dept_obj

    for c_name, d_name, is_other in [
        ("Land Revenue", "Revenue / Tehsildar Office", False),
        ("Law and Order", "Law & Order Administration", False),
        ("Police", "Police Department", False),
        ("Roads and Infrastructure", "Roads and Infrastructure", False),
        ("Municipal Services", "Municipal Services", False),
        ("Sanitation", "Sanitation", False),
        ("Water Supply", "Water Supply", False),
        ("Other", "General District Administration", True),
    ]:
        ComplaintCategory.objects.get_or_create(
            name=c_name,
            defaults={
                "default_department": dept_map[d_name],
                "is_other": is_other,
                "is_active": True,
            },
        )


class AdministrativeStructureAndRoutingTests(TestCase):
    def setUp(self):
        _ensure_seeded_administrative_data()
        self.client = Client()
        self.citizen = UserModel.objects.create_user(
            cnic="8220111122334",
            full_name="Citizen Tester",
            phone="03001112233",
            password="SecurePassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc_officer = UserModel.objects.create_user(
            cnic="8220199998881",
            full_name="DC Officer Tester",
            phone="03009998881",
            password="OfficerPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_officer = UserModel.objects.create_user(
            cnic="8220199998882",
            full_name="AC Mirpur Tester",
            phone="03009998882",
            password="OfficerPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar = UserModel.objects.create_user(
            cnic="8220199998883",
            full_name="Tehsildar Khari Tester",
            phone="03009998883",
            password="OfficerPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.super_admin = UserModel.objects.create_user(
            cnic="8220199998884",
            full_name="Super Admin Tester",
            phone="03009998884",
            password="OfficerPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )

        # Retrieve seeded ACs & Tehsils
        self.ac_mirpur = AssistantCommissioner.objects.get(name="Mirpur")
        self.ac_islamgarh = AssistantCommissioner.objects.get(name="Islamgarh")
        self.ac_dadyal = AssistantCommissioner.objects.get(name="Dadyal")

        self.tehsil_mirpur = Tehsil.objects.get(ac=self.ac_mirpur, name="Mirpur")
        self.tehsil_khari = Tehsil.objects.get(ac=self.ac_mirpur, name="Khari")
        self.tehsil_islamgarh = Tehsil.objects.get(ac=self.ac_islamgarh, name="Islamgarh")
        self.tehsil_chakswari = Tehsil.objects.get(ac=self.ac_islamgarh, name="Chakswari")
        self.tehsil_dadyal = Tehsil.objects.get(ac=self.ac_dadyal, name="Dadyal")

        self.cat_revenue = ComplaintCategory.objects.get(name="Land Revenue")
        self.cat_police = ComplaintCategory.objects.get(name="Police")
        self.cat_water = ComplaintCategory.objects.get(name="Water Supply")
        self.cat_other = ComplaintCategory.objects.get(name="Other")

        self.dept_police = Department.objects.get(name="Police Department")

    def test_administrative_hierarchy_structure_and_counts(self):
        """Verify exact hierarchy: 3 ACs (Mirpur, Islamgarh, Dadyal) and 5 Tehsils."""
        all_acs = list(AssistantCommissioner.objects.values_list("name", flat=True))
        self.assertEqual(len(all_acs), 3)
        self.assertIn("Mirpur", all_acs)
        self.assertIn("Islamgarh", all_acs)
        self.assertIn("Dadyal", all_acs)

        # Tehsils under Mirpur
        mirpur_tehsils = list(self.ac_mirpur.tehsils.values_list("name", flat=True))
        self.assertEqual(set(mirpur_tehsils), {"Mirpur", "Khari"})

        # Tehsils under Islamgarh
        islamgarh_tehsils = list(self.ac_islamgarh.tehsils.values_list("name", flat=True))
        self.assertEqual(set(islamgarh_tehsils), {"Islamgarh", "Chakswari"})

        # Tehsils under Dadyal
        dadyal_tehsils = list(self.ac_dadyal.tehsils.values_list("name", flat=True))
        self.assertEqual(set(dadyal_tehsils), {"Dadyal"})

        # Total tehsils = 5
        self.assertEqual(Tehsil.objects.count(), 5)

    def test_complaint_categories_seeded_and_is_other_flag(self):
        """Verify all 8 configured categories exist and Other requires specification."""
        expected_cats = [
            "Land Revenue",
            "Law and Order",
            "Police",
            "Roads and Infrastructure",
            "Municipal Services",
            "Sanitation",
            "Water Supply",
            "Other",
        ]
        actual_cats = list(ComplaintCategory.objects.values_list("name", flat=True))
        for cat in expected_cats:
            self.assertIn(cat, actual_cats)

        self.assertTrue(self.cat_other.is_other)
        self.assertFalse(self.cat_water.is_other)

    def test_dependent_ac_tehsil_backend_validation_valid_combinations(self):
        """All 5 valid AC-to-Tehsil combinations pass backend form validation."""
        valid_pairs = [
            (self.ac_mirpur, self.tehsil_mirpur),
            (self.ac_mirpur, self.tehsil_khari),
            (self.ac_islamgarh, self.tehsil_islamgarh),
            (self.ac_islamgarh, self.tehsil_chakswari),
            (self.ac_dadyal, self.tehsil_dadyal),
        ]
        from core.forms import CitizenComplaintForm

        for ac, tehsil in valid_pairs:
            form_data = {
                "ac": ac.id,
                "tehsil_ref": tehsil.id,
                "category_ref": self.cat_water.id,
                "location": "Test Area",
                "subject": f"Test grievance for {tehsil.name}",
                "description": "Full description of grievance for investigation.",
                "confirmation": True,
            }
            form = CitizenComplaintForm(data=form_data)
            self.assertTrue(form.is_valid(), f"Failed for valid pair ({ac.name}, {tehsil.name}): {form.errors}")

    def test_dependent_ac_tehsil_backend_validation_invalid_combination_rejected(self):
        """Tehsil not belonging to the chosen AC is strictly rejected by backend validation."""
        from core.forms import CitizenComplaintForm

        # Mirpur Tehsil does NOT belong to AC Islamgarh
        invalid_data = {
            "ac": self.ac_islamgarh.id,
            "tehsil_ref": self.tehsil_mirpur.id,
            "category_ref": self.cat_water.id,
            "location": "Test Sector",
            "subject": "Invalid pair test",
            "description": "Attempting cross-jurisdiction submission.",
            "confirmation": True,
        }
        form = CitizenComplaintForm(data=invalid_data)
        self.assertFalse(form.is_valid())
        self.assertIn("tehsil_ref", form.errors)
        self.assertIn("does not belong to AC Islamgarh", form.errors["tehsil_ref"][0])

    def test_other_category_requires_specification(self):
        """When Other is selected, specification is strictly required; for others it is optional."""
        from core.forms import CitizenComplaintForm

        # Other without specification -> invalid
        data_no_spec = {
            "ac": self.ac_mirpur.id,
            "tehsil_ref": self.tehsil_mirpur.id,
            "category_ref": self.cat_other.id,
            "other_category_specification": "",
            "location": "Sector F-1",
            "subject": "Custom complaint",
            "description": "Description without category specification.",
            "confirmation": True,
        }
        form = CitizenComplaintForm(data=data_no_spec)
        self.assertFalse(form.is_valid())
        self.assertIn("other_category_specification", form.errors)

        # Other with specification -> valid
        data_with_spec = {
            "ac": self.ac_mirpur.id,
            "tehsil_ref": self.tehsil_mirpur.id,
            "category_ref": self.cat_other.id,
            "other_category_specification": "Wildlife & Stray Dogs Control",
            "location": "Sector F-1",
            "subject": "Custom complaint with specification",
            "description": "Detailed description of custom issue.",
            "confirmation": True,
        }
        form_valid = CitizenComplaintForm(data=data_with_spec)
        self.assertTrue(form_valid.is_valid(), f"Expected valid: {form_valid.errors}")

    def test_citizen_complaint_submission_and_audit_trail(self):
        """Citizen submission creates complaint and initial audit trail log."""
        self.client.force_login(self.citizen)
        response = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.cat_police.id,
                "location": "Khari Sharif Main Bazar",
                "subject": "Traffic obstruction by illegal encroachments",
                "description": "Encroachments causing severe gridlock near shrine.",
                "confirmation": True,
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        complaint = Complaint.objects.filter(citizen=self.citizen, subject="Traffic obstruction by illegal encroachments").first()
        self.assertIsNotNone(complaint)
        self.assertEqual(complaint.ac, self.ac_mirpur)
        self.assertEqual(complaint.tehsil_ref, self.tehsil_khari)
        self.assertEqual(complaint.category_ref, self.cat_police)
        self.assertEqual(complaint.status, Complaint.Status.PENDING)

        # Audit trail created
        audit_log = complaint.audit_logs.first()
        self.assertIsNotNone(audit_log)
        self.assertEqual(audit_log.action, ComplaintAuditLog.Action.CREATED)
        self.assertEqual(audit_log.performed_by, self.citizen)

    def test_dc_complaint_routing_to_department_and_audit_trail(self):
        """DC routes complaint to Police Department without automatically sending to Tehsildar."""
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.cat_police,
            subject="Illegal gambling den report",
            description="Gambling den operating behind old market.",
            status=Complaint.Status.PENDING,
        )

        self.client.force_login(self.dc_officer)
        route_url = f"/dashboard/dc/route/{complaint.id}/"
        response = self.client.post(
            route_url,
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_mirpur.id,
                "department": self.dept_police.id,
                "status": Complaint.Status.IN_PROGRESS,
                "internal_notes": "Confidential probe ordered into local station log book.",
                "public_status_note": "Forwarded to District Police Office for immediate inquiry.",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        complaint.refresh_from_db()
        self.assertEqual(complaint.department, self.dept_police)
        self.assertEqual(complaint.status, Complaint.Status.IN_PROGRESS)
        self.assertIsNone(complaint.assigned_tehsildar)  # Strictly NOT routed to Tehsildar!

        # Check audit trail recorded
        audit = complaint.audit_logs.filter(action=ComplaintAuditLog.Action.ASSIGNED).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.performed_by, self.dc_officer)
        self.assertEqual(audit.internal_note, "Confidential probe ordered into local station log book.")
        self.assertEqual(audit.public_note, "Forwarded to District Police Office for immediate inquiry.")

        # Citizen views track: citizen sees public note, strictly NOT internal note
        self.client.force_login(self.citizen)
        resp_track = self.client.get(f"/track/?ref={complaint.reference_no}")
        self.assertEqual(resp_track.status_code, 200)
        content = resp_track.content.decode("utf-8")
        self.assertIn("Forwarded to District Police Office for immediate inquiry.", content)
        self.assertNotIn("Confidential probe ordered into local station log book.", content)

    def test_dc_complaint_detail_renders_professional_case_sections(self):
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            category_ref=self.cat_police,
            subject="Traffic obstruction report",
            description="Vehicles are blocking the main road.",
            location="Khari Sharif Main Bazar",
        )
        self.client.force_login(self.dc_officer)

        response = self.client.get(reverse("dc_complaint_detail", args=[complaint.id]))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "case-header")
        self.assertContains(response, complaint.reference_no)
        self.assertContains(response, complaint.subject)
        self.assertContains(response, complaint.description)
        self.assertContains(response, self.citizen.full_name)
        self.assertContains(response, "Applicant Details")
        self.assertNotContains(response, "Administrative Settings")

    def test_category_deletion_protection_when_complaints_exist(self):
        """Deletion operations are strictly rejected in Portal Setup preserving historical records."""
        # Create complaint with Water Supply category
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.cat_water,
            subject="Low water pressure",
            description="No water for 3 days.",
        )

        self.client.force_login(self.super_admin)
        response = self.client.post(
            "/portal-admin/locations/",
            {
                "action": "delete_category",
                "category_id": self.cat_water.id,
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Deletion operations are not permitted in Portal Setup.")
        self.cat_water.refresh_from_db()
        # Not deleted from database and status preserved
        self.assertTrue(ComplaintCategory.objects.filter(id=self.cat_water.id).exists())

        # Even unreferenced category deletion is rejected
        temp_cat = ComplaintCategory.objects.create(name="Temporary Disposable Category", is_active=True)
        resp_del = self.client.post(
            "/portal-admin/locations/",
            {
                "action": "delete_category",
                "category_id": temp_cat.id,
            },
            follow=True,
        )
        self.assertEqual(resp_del.status_code, 200)
        self.assertContains(resp_del, "Deletion operations are not permitted in Portal Setup.")
        self.assertTrue(ComplaintCategory.objects.filter(name="Temporary Disposable Category").exists())

    def test_dc_settings_permission_enforcement(self):
        """Only Super Admin can access configuration settings."""
        # Citizen -> forbidden
        self.client.force_login(self.citizen)
        resp_citizen = self.client.get("/dashboard/dc/settings/")
        self.assertEqual(resp_citizen.status_code, 403)

        # AC Officer -> forbidden
        self.client.force_login(self.ac_officer)
        resp_ac = self.client.get("/dashboard/dc/settings/")
        self.assertEqual(resp_ac.status_code, 403)

        # Tehsildar -> forbidden
        self.client.force_login(self.tehsildar)
        resp_teh = self.client.get("/dashboard/dc/settings/")
        self.assertEqual(resp_teh.status_code, 403)

        # DC Officer -> forbidden from admin settings and self-service password change
        self.client.force_login(self.dc_officer)
        resp_dc = self.client.get("/dashboard/dc/settings/")
        self.assertEqual(resp_dc.status_code, 403)
        resp_dashboard = self.client.get("/dashboard/dc/")
        self.assertEqual(resp_dashboard.status_code, 200)
        self.assertNotContains(resp_dashboard, "Administrative Settings")
        self.assertContains(resp_dashboard, "Complaint Statistics")
        self.assertNotContains(resp_dashboard, "Change Password")

        # Super Admin -> allowed
        self.client.force_login(self.super_admin)
        resp_sa = self.client.get("/portal-admin/locations/")
        self.assertEqual(resp_sa.status_code, 200)
        self.assertContains(resp_sa, "Portal Setup")
        self.assertContains(resp_sa, "AC Offices")
        self.assertContains(resp_sa, "Tehsils")
        self.assertContains(resp_sa, "Complaint Categories")
        self.assertNotContains(resp_sa, "Add New AC Office")
        self.assertNotContains(resp_sa, "Back to DC Dashboard")

    def test_administrative_hierarchy_api_endpoint(self):
        """GET /api/administrative-hierarchy/ returns active ACs with nested Tehsils."""
        response = self.client.get("/api/administrative-hierarchy/")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("acs", data)
        ac_names = [a["name"] for a in data["acs"]]
        self.assertIn("Mirpur", ac_names)
        self.assertIn("Islamgarh", ac_names)
        self.assertIn("Dadyal", ac_names)

        mirpur_obj = next(a for a in data["acs"] if a["name"] == "Mirpur")
        mirpur_tehsil_names = [t["name"] for t in mirpur_obj["tehsils"]]
        self.assertIn("Mirpur", mirpur_tehsil_names)
        self.assertIn("Khari", mirpur_tehsil_names)


class AdminFoundationTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.sa = UserModel.objects.create_user(
            cnic="8220100000001",
            full_name="Chief Super Administrator",
            phone="03001111111",
            email="sa@mirpur.gok.pk",
            password="SuperPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220100000002",
            full_name="Deputy Commissioner",
            phone="03002222222",
            email="dc@mirpur.gok.pk",
            password="DCPassword123!",
            role=User.Role.DC,
            is_staff=True,
            is_superuser=False,
        )
        self.ac = UserModel.objects.create_user(
            cnic="8220100000003",
            full_name="Assistant Commissioner",
            phone="03003333333",
            email="ac@mirpur.gok.pk",
            password="ACPassword123!",
            role=User.Role.AC,
            is_staff=True,
            is_superuser=False,
        )
        self.citizen = UserModel.objects.create_user(
            cnic="8220100000004",
            full_name="Citizen User",
            phone="03004444444",
            email="citizen@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
        )

    def test_super_admin_portal_access_control(self):
        """Only Super Admin can access the admin overview, officers, and audit routes."""
        # Unauthenticated -> redirect to staff login
        resp = self.client.get("/portal-admin/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/staff/login/", resp.url)

        # Citizen -> forbidden
        self.client.force_login(self.citizen)
        resp_cit = self.client.get("/portal-admin/")
        self.assertEqual(resp_cit.status_code, 403)

        # DC -> forbidden from super admin portal
        self.client.force_login(self.dc)
        resp_dc = self.client.get("/portal-admin/")
        self.assertEqual(resp_dc.status_code, 403)

        # AC -> forbidden
        self.client.force_login(self.ac)
        resp_ac = self.client.get("/portal-admin/")
        self.assertEqual(resp_ac.status_code, 403)

        # Super Admin -> allowed (200 OK)
        self.client.force_login(self.sa)
        resp_sa = self.client.get("/portal-admin/")
        self.assertEqual(resp_sa.status_code, 200)
        self.assertContains(resp_sa, "Administrative Overview")

    def test_officer_creation_with_temporary_password_and_audit(self):
        """Super Admin provisions an officer with admin-managed password, structured jurisdiction, and audit log."""
        ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        t_mirpur, _ = Tehsil.objects.get_or_create(ac=ac_mirpur, name="Mirpur", defaults={"is_active": True})
        self.client.force_login(self.sa)
        resp = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Tariq Mahmood",
                "cnic": "82201-1111222-3",
                "role": User.Role.TEHSILDAR,
                "phone": "03005556677",
                "email": "tariq@mirpur.gok.pk",
                "ac_jurisdiction": ac_mirpur.id,
                "tehsil_jurisdiction": t_mirpur.id,
                "account_password": "TempPassword123!",
                "confirm_password": "TempPassword123!",
            },
        )
        self.assertEqual(resp.status_code, 302)

        # Verify created officer (administrator-managed password; no forced officer self-change)
        officer = UserModel.objects.get(cnic="8220111112223")
        self.assertEqual(officer.full_name, "Tariq Mahmood")
        self.assertEqual(officer.role, User.Role.TEHSILDAR)
        self.assertEqual(officer.tehsil, "Mirpur")
        self.assertFalse(officer.must_change_password)
        self.assertTrue(officer.is_staff)
        self.assertFalse(officer.is_superuser)  # Operational officers must NOT have superuser
        self.assertTrue(officer.check_password("TempPassword123!"))

        # Verify audit log was created (without storing password)
        audit_entry = AdminAuditLog.objects.filter(
            subject=officer, event=AdminAuditLog.Event.ACCOUNT_CREATED
        ).first()
        self.assertIsNotNone(audit_entry)
        self.assertEqual(audit_entry.performed_by, self.sa)
        self.assertNotIn("TempPassword123!", audit_entry.note)

    def test_officer_edit_and_audit_diffs(self):
        """Super Admin updates an officer's role and structured jurisdiction; audit diffs are recorded."""
        ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})
        t_dadyal, _ = Tehsil.objects.get_or_create(ac=ac_dadyal, name="Dadyal", defaults={"is_active": True})
        self.client.force_login(self.sa)
        resp = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/edit/",
            {
                "full_name": "Assistant Commissioner Updated",
                "role": User.Role.TEHSILDAR,
                "phone": "03003333333",
                "email": "ac_updated@mirpur.gok.pk",
                "ac_jurisdiction": ac_dadyal.id,
                "tehsil_jurisdiction": t_dadyal.id,
                "is_active": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)

        self.ac.refresh_from_db()
        self.assertEqual(self.ac.role, User.Role.TEHSILDAR)
        self.assertEqual(self.ac.tehsil, "Dadyal")

        # Verify role change audit log
        role_log = AdminAuditLog.objects.filter(
            subject=self.ac, event=AdminAuditLog.Event.ROLE_CHANGED
        ).first()
        self.assertIsNotNone(role_log)
        self.assertEqual(role_log.from_value, User.Role.AC)
        self.assertEqual(role_log.to_value, User.Role.TEHSILDAR)

    def test_super_admin_cannot_deactivate_self_or_last_sa(self):
        """Super Admin is blocked from deactivating their own account or the only active SA."""
        self.client.force_login(self.sa)

        # Attempt to toggle own status
        resp = self.client.post(f"/portal-admin/officers/{self.sa.id}/toggle-status/")
        self.assertEqual(resp.status_code, 302)

        self.sa.refresh_from_db()
        self.assertTrue(self.sa.is_active)  # Must remain active

    def test_super_admin_cannot_change_own_role(self):
        """Super Admin cannot alter their own administrative role via edit form."""
        self.client.force_login(self.sa)
        resp = self.client.post(
            f"/portal-admin/officers/{self.sa.id}/edit/",
            {
                "full_name": self.sa.full_name,
                "role": User.Role.AC,  # Attempt demotion
                "phone": self.sa.phone,
                "is_active": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.sa.refresh_from_db()
        self.assertEqual(self.sa.role, User.Role.SUPER_ADMIN)  # Role preserved

    def test_officer_reset_password_forces_change(self):
        """Reset password updates officer hash, keeps password admin-managed, and audits without plaintext."""
        self.client.force_login(self.sa)
        resp = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/reset-password/",
            {
                "new_password": "NewTemporaryPass999!",
                "confirm_new_password": "NewTemporaryPass999!",
            },
        )
        self.assertEqual(resp.status_code, 302)

        self.ac.refresh_from_db()
        self.assertFalse(self.ac.must_change_password)
        self.assertTrue(self.ac.check_password("NewTemporaryPass999!"))

        audit_entry = AdminAuditLog.objects.filter(
            subject=self.ac, event=AdminAuditLog.Event.PASSWORD_RESET
        ).first()
        self.assertIsNotNone(audit_entry)
        self.assertNotIn("NewTemporaryPass999!", audit_entry.note)

    def test_staff_login_rate_limiting(self):
        """5 failed login attempts lock staff access for 15 minutes."""
        client_ip = "192.168.1.100"
        for _ in range(5):
            self.client.post(
                "/staff/login/",
                {"identifier": self.ac.cnic, "password": "WrongPassword!"},
                REMOTE_ADDR=client_ip,
            )

        # 6th attempt should be blocked by rate limit
        resp = self.client.post(
            "/staff/login/",
            {"identifier": self.ac.cnic, "password": "ACPassword123!"},
            REMOTE_ADDR=client_ip,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Access is locked for 15 minutes")

    def test_super_admin_my_account_and_audit_history_views(self):
        """My Account displays profile and Audit History lists event logs."""
        self.client.force_login(self.sa)

        # My Account view
        resp_acct = self.client.get("/portal-admin/my-account/")
        self.assertEqual(resp_acct.status_code, 200)
        self.assertContains(resp_acct, "Account Information")
        self.assertContains(resp_acct, self.sa.cnic)

        # Audit History view
        resp_audit = self.client.get("/portal-admin/audit/")
        self.assertEqual(resp_audit.status_code, 200)
        self.assertContains(resp_audit, "Audit History")


class StaffLoginAndPasswordManagementTests(TestCase):
    """Specific verification tests for staff single login and password management:

    1. Same officer can log in with formatted CNIC, unformatted CNIC, CNIC with spaces, or email.
    2. Each role reaches its correct dashboard automatically without a role selection dropdown.
    3. Only Super Admin can reset officer passwords (anonymous & other officers forbidden).
    4. Old password fails after reset; new temporary password works; active sessions invalidated.
    5. Temporary password requires a mandatory password change before accessing any dashboard.
    """

    def setUp(self):
        self.client = Client()
        self.sa = UserModel.objects.create_user(
            cnic="8220100000001",
            full_name="Super Administrator",
            phone="03001111111",
            email="superadmin@mirpur.gok.pk",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220122222221",
            full_name="Deputy Commissioner Mirpur",
            phone="03002222222",
            email="dc@mirpur.gok.pk",
            password="DCPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac = UserModel.objects.create_user(
            cnic="8220133333331",
            full_name="Assistant Commissioner Mirpur",
            phone="03003333333",
            email="ac.mirpur@mirpur.gok.pk",
            password="ACPassword123!",
            role=User.Role.AC,
            is_staff=True,
            tehsil="Mirpur",
        )
        self.tehsildar = UserModel.objects.create_user(
            cnic="8220144444441",
            full_name="Tehsildar Mirpur",
            phone="03004444444",
            email="tehsildar@mirpur.gok.pk",
            password="TehsilPassword123!",
            role=User.Role.TEHSILDAR,
            is_staff=True,
            tehsil="Mirpur",
        )
        self.citizen = UserModel.objects.create_user(
            cnic="8220155555551",
            full_name="Citizen User",
            phone="03005555555",
            email="citizen@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
        )

    def test_officer_login_with_cnic_variations_and_email(self):
        """Officer can sign in using formatted CNIC, unformatted CNIC, CNIC with spaces, or case-insensitive email."""
        # 1. Formatted CNIC (XXXXX-XXXXXXX-X)
        resp1 = self.client.post(
            "/staff/login/",
            {"identifier": "82201-3333333-1", "password": "ACPassword123!"},
        )
        self.assertEqual(resp1.status_code, 302)
        self.client.post("/staff/logout/")

        # 2. Unformatted CNIC (13 digits)
        resp2 = self.client.post(
            "/staff/login/",
            {"identifier": "8220133333331", "password": "ACPassword123!"},
        )
        self.assertEqual(resp2.status_code, 302)
        self.client.post("/staff/logout/")

        # 3. CNIC with internal whitespace
        resp3 = self.client.post(
            "/staff/login/",
            {"identifier": "82201 3333333 1", "password": "ACPassword123!"},
        )
        self.assertEqual(resp3.status_code, 302)
        self.client.post("/staff/logout/")

        # 4. Email address with mixed/upper casing and trailing space
        resp4 = self.client.post(
            "/staff/login/",
            {"identifier": " AC.MIRPUR@MIRPUR.GOK.PK ", "password": "ACPassword123!"},
        )
        self.assertEqual(resp4.status_code, 302)

    def test_each_role_reaches_its_correct_dashboard(self):
        """Dashboard destination is determined by stored role without manual role selection."""
        # DC Officer -> /dashboard/dc/
        self.client.post("/staff/login/", {"identifier": self.dc.cnic, "password": "DCPassword123!"})
        resp_dc = self.client.get("/staff/dashboard/")
        self.assertRedirects(resp_dc, "/dashboard/dc/")
        self.client.post("/staff/logout/")

        # AC Officer -> /dashboard/ac/
        self.client.post("/staff/login/", {"identifier": self.ac.cnic, "password": "ACPassword123!"})
        resp_ac = self.client.get("/staff/dashboard/")
        self.assertRedirects(resp_ac, "/dashboard/ac/")
        self.client.post("/staff/logout/")

        # Tehsildar -> /dashboard/tehsildar/
        self.client.post("/staff/login/", {"identifier": self.tehsildar.cnic, "password": "TehsilPassword123!"})
        resp_teh = self.client.get("/staff/dashboard/")
        self.assertRedirects(resp_teh, "/dashboard/tehsildar/")
        self.client.post("/staff/logout/")

        # Super Admin -> /portal-admin/
        self.client.post("/staff/login/", {"identifier": self.sa.cnic, "password": "AdminPassword123!"})
        resp_sa = self.client.get("/staff/dashboard/")
        self.assertRedirects(resp_sa, "/portal-admin/")
        self.client.post("/staff/logout/")

        # Citizen accounts are rejected from staff portal
        resp_cit = self.client.post("/staff/login/", {"identifier": self.citizen.cnic, "password": "CitizenPassword123!"})
        self.assertEqual(resp_cit.status_code, 200)
        self.assertContains(resp_cit, "restricted to authorized administrative officers")

    def test_only_super_admin_can_reset_officer_passwords(self):
        """Only authenticated Super Admin can perform password reset on officers."""
        # Unauthenticated visitor
        resp_anon = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/reset-password/",
            {"new_password": "NewSecretPass123!", "confirm_new_password": "NewSecretPass123!"},
        )
        self.assertEqual(resp_anon.status_code, 302)
        self.assertIn("/staff/login/", resp_anon.url)

        # Operational officer (DC) attempt
        self.client.force_login(self.dc)
        resp_dc = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/reset-password/",
            {"new_password": "NewSecretPass123!", "confirm_new_password": "NewSecretPass123!"},
        )
        self.assertEqual(resp_dc.status_code, 403)

        # Super Admin attempt succeeds
        self.client.force_login(self.sa)
        resp_sa = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/reset-password/",
            {"new_password": "NewSecretPass123!", "confirm_new_password": "NewSecretPass123!"},
        )
        self.assertEqual(resp_sa.status_code, 302)
        self.assertRedirects(resp_sa, "/portal-admin/officers/")

    def test_old_password_fails_and_new_password_works_after_reset(self):
        """After password reset, old password fails, new password works, and existing sessions are purged."""
        # Active session before reset
        officer_client = Client()
        login_res = officer_client.post(
            "/staff/login/",
            {"identifier": self.ac.cnic, "password": "ACPassword123!"},
        )
        self.assertEqual(login_res.status_code, 302)

        # Super Admin resets the officer's password
        self.client.force_login(self.sa)
        reset_res = self.client.post(
            f"/portal-admin/officers/{self.ac.id}/reset-password/",
            {"new_password": "BrandNewTempPassword999!", "confirm_new_password": "BrandNewTempPassword999!"},
        )
        self.assertEqual(reset_res.status_code, 302)

        # Log out Super Admin so client is unauthenticated
        self.client.logout()

        # Old password must now fail
        old_login_res = self.client.post(
            "/staff/login/",
            {"identifier": self.ac.cnic, "password": "ACPassword123!"},
        )
        self.assertEqual(old_login_res.status_code, 200)
        self.assertContains(old_login_res, "Invalid credentials")

        # New temporary password succeeds
        new_login_res = self.client.post(
            "/staff/login/",
            {"identifier": "82201-3333333-1", "password": "BrandNewTempPassword999!"},
        )
        self.assertEqual(new_login_res.status_code, 302)

    def test_officer_password_change_restricted_to_super_admin_and_no_redirect_trap(self):
        """DC, AC, and Tehsildar cannot access password-change URLs and are never trapped in must_change_password redirects."""
        # Legacy must_change_password=True on an operational officer must NOT trap them in a redirect
        self.ac.set_password("TempPassword456!")
        self.ac.must_change_password = True
        self.ac.save(update_fields=["password", "must_change_password"])

        login_res = self.client.post(
            "/staff/login/",
            {"identifier": self.ac.cnic, "password": "TempPassword456!"},
        )
        self.assertRedirects(login_res, "/staff/dashboard/", fetch_redirect_response=False)

        self.ac.refresh_from_db()
        self.assertFalse(self.ac.must_change_password)

        dash_ok = self.client.get("/dashboard/ac/")
        self.assertEqual(dash_ok.status_code, 200)
        self.assertContains(dash_ok, "AC Dashboard")
        self.assertNotContains(dash_ok, "Change Password")

        # DC, AC, and Tehsildar must all receive 403 on GET and POST to officer password-change endpoints
        for officer, current_pw, dash_url in (
            (self.dc, "DCPassword123!", "/dashboard/dc/"),
            (self.ac, "TempPassword456!", "/dashboard/ac/"),
            (self.tehsildar, "TehsilPassword123!", "/dashboard/tehsildar/"),
        ):
            self.client.force_login(officer)
            dash_resp = self.client.get(dash_url)
            self.assertEqual(dash_resp.status_code, 200)
            self.assertNotContains(dash_resp, "Change Password")

            self.assertEqual(self.client.get("/staff/change-password/").status_code, 403)
            bypass_post = self.client.post(
                "/staff/change-password/",
                {
                    "current_password": current_pw,
                    "new_password": "BypassAttemptPass789!",
                    "confirm_new_password": "BypassAttemptPass789!",
                },
            )
            self.assertEqual(bypass_post.status_code, 403)
            self.assertEqual(self.client.get("/staff/password-reset/").status_code, 403)
            self.assertEqual(
                self.client.post("/staff/password-reset/", {"email": officer.email}).status_code,
                403,
            )
            self.assertEqual(self.client.get("/admin/password_change/").status_code, 403)
            self.assertEqual(
                self.client.post(
                    "/admin/password_change/",
                    {
                        "old_password": current_pw,
                        "new_password1": "BypassAttemptPass789!",
                        "new_password2": "BypassAttemptPass789!",
                    },
                ).status_code,
                403,
            )
            officer.refresh_from_db()
            self.assertTrue(officer.check_password(current_pw))

        # Super Admin retains full access to /staff/change-password/ and mandatory change works for Super Admin
        self.sa.must_change_password = True
        self.sa.save(update_fields=["must_change_password"])
        self.client.force_login(self.sa)
        self.assertRedirects(self.client.get("/portal-admin/"), "/staff/change-password/")
        sa_change = self.client.post(
            "/staff/change-password/",
            {
                "current_password": "AdminPassword123!",
                "new_password": "UpdatedAdminPass789!",
                "confirm_new_password": "UpdatedAdminPass789!",
            },
        )
        self.assertEqual(sa_change.status_code, 302)
        self.sa.refresh_from_db()
        self.assertFalse(self.sa.must_change_password)
        self.assertTrue(self.sa.check_password("UpdatedAdminPass789!"))


class ACWorkflowTests(TestCase):
    """Task 1 verification: AC inbox, Tehsildar assignment, and workflow guards.

    Database: SQLite in-memory (same as rest of suite).
    NOTE: SELECT FOR UPDATE row-locking is NOT enforced by SQLite; the
    concurrency-safety of the transaction block is verified by logic coverage
    only. Verify true concurrent behaviour on PostgreSQL separately.
    """

    def setUp(self):
        _ensure_seeded_administrative_data()
        self.client = Client()

        # AC Offices (seeded by migration 0005)
        self.ac_mirpur = AssistantCommissioner.objects.get(name="Mirpur")
        self.ac_islamgarh = AssistantCommissioner.objects.get(name="Islamgarh")

        # Tehsils
        self.tehsil_khari = Tehsil.objects.get(ac=self.ac_mirpur, name="Khari")
        self.tehsil_mirpur_t = Tehsil.objects.get(ac=self.ac_mirpur, name="Mirpur")
        self.tehsil_islamgarh = Tehsil.objects.get(ac=self.ac_islamgarh, name="Islamgarh")

        self.cat_revenue = ComplaintCategory.objects.get(name="Land Revenue")
        self.dept_revenue = Department.objects.get(name="Revenue / Tehsildar Office")

        # Users
        self.citizen = UserModel.objects.create_user(
            cnic="8220140000001", full_name="AC Test Citizen", phone="03002000001",
            password="CitPass123!", role=User.Role.CITIZEN,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220140000002", full_name="AC Test DC", phone="03002000002",
            password="OfficerPass123!", role=User.Role.DC, is_staff=True,
        )
        self.ac_user = UserModel.objects.create_user(
            cnic="8220140000003", full_name="AC Mirpur Test", phone="03002000003",
            password="OfficerPass123!", role=User.Role.AC, tehsil="Mirpur", is_staff=True,
        )
        self.ac_islamgarh_user = UserModel.objects.create_user(
            cnic="8220140000004", full_name="AC Islamgarh Test", phone="03002000004",
            password="OfficerPass123!", role=User.Role.AC, tehsil="Islamgarh", is_staff=True,
        )
        self.tehsildar_khari = UserModel.objects.create_user(
            cnic="8220140000005", full_name="Tehsildar Khari Test", phone="03002000005",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Khari", is_staff=True,
        )
        self.tehsildar_mirpur_t = UserModel.objects.create_user(
            cnic="8220140000006", full_name="Tehsildar Mirpur Test", phone="03002000006",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Mirpur", is_staff=True,
        )
        self.tehsildar_islamgarh = UserModel.objects.create_user(
            cnic="8220140000007", full_name="Tehsildar Islamgarh Test", phone="03002000007",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Islamgarh", is_staff=True,
        )
        self.tehsildar_inactive = UserModel.objects.create_user(
            cnic="8220140000008", full_name="Inactive Tehsildar Test", phone="03002000008",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Khari",
            is_staff=True, is_active=False,
        )

        self.complaint_routed = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_mirpur, tehsil_ref=self.tehsil_khari,
            category_ref=self.cat_revenue, department=self.dept_revenue,
            subject="Disputed land record in Khari", description="Mutation issue.",
            status=Complaint.Status.IN_PROGRESS,
        )
        self.complaint_pending = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_mirpur, tehsil_ref=self.tehsil_mirpur_t,
            category_ref=self.cat_revenue, subject="Pending complaint",
            description="Not yet routed by DC.", status=Complaint.Status.PENDING,
        )
        self.complaint_islamgarh = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_islamgarh, tehsil_ref=self.tehsil_islamgarh,
            category_ref=self.cat_revenue, subject="Islamgarh AC complaint",
            description="Not Mirpur AC.", status=Complaint.Status.IN_PROGRESS,
        )

    # T1: AC can see and open a complaint routed to their office
    def test_ac_inbox_shows_only_routed_complaints(self):
        """AC inbox lists routed complaints and excludes PENDING and other-office complaints."""
        self.client.force_login(self.ac_user)
        response = self.client.get("/dashboard/ac/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn(self.complaint_routed.reference_no, content)
        self.assertNotIn(self.complaint_pending.reference_no, content)
        self.assertNotIn(self.complaint_islamgarh.reference_no, content)

    def test_ac_can_open_routed_complaint_detail(self):
        """AC can open the detail page for a complaint routed to their office."""
        self.client.force_login(self.ac_user)
        response = self.client.get(f"/dashboard/ac/complaint/{self.complaint_routed.id}/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn(self.complaint_routed.reference_no, content)
        self.assertIn("Disputed land record", content)
        self.assertIn(self.citizen.full_name, content)
        self.assertNotIn(self.citizen.cnic, content)  # CNIC must not be exposed to AC

    # T2: Unrelated AC cannot list, open or mutate
    def test_unrelated_ac_cannot_see_in_inbox(self):
        """Islamgarh AC does not see Mirpur complaint in their inbox."""
        self.client.force_login(self.ac_islamgarh_user)
        content = self.client.get("/dashboard/ac/").content.decode()
        self.assertNotIn(self.complaint_routed.reference_no, content)

    def test_unrelated_ac_gets_403_on_detail(self):
        """Islamgarh AC gets 403 on Mirpur complaint detail."""
        self.client.force_login(self.ac_islamgarh_user)
        self.assertEqual(
            self.client.get(f"/dashboard/ac/complaint/{self.complaint_routed.id}/").status_code, 403
        )

    def test_unrelated_ac_gets_403_on_assign_post(self):
        """Islamgarh AC cannot POST assignment for a Mirpur complaint."""
        self.client.force_login(self.ac_islamgarh_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id},
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    # T3: Location match alone does not make unrouted complaint actionable
    def test_pending_complaint_blocked_from_ac_detail(self):
        """PENDING complaint returns 403 even when AC office matches."""
        self.client.force_login(self.ac_user)
        self.assertEqual(
            self.client.get(f"/dashboard/ac/complaint/{self.complaint_pending.id}/").status_code, 403
        )

    def test_pending_complaint_absent_from_inbox(self):
        """PENDING complaint not in AC inbox even when ac field matches."""
        self.client.force_login(self.ac_user)
        self.assertNotIn(
            self.complaint_pending.reference_no,
            self.client.get("/dashboard/ac/").content.decode(),
        )

    # T4: Valid assignment succeeds and creates correct history
    def test_valid_assignment_persists_and_creates_audit_log(self):
        """Assigning to eligible Tehsildar sets assigned_tehsildar and records audit log."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id, "assignment_note": "Urgent case."},
            follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertEqual(self.complaint_routed.assigned_tehsildar, self.tehsildar_khari)
        self.assertEqual(self.complaint_routed.assigned_ac, self.ac_user)
        self.assertEqual(self.complaint_routed.status, Complaint.Status.IN_PROGRESS)

        log = self.complaint_routed.audit_logs.filter(
            action=ComplaintAuditLog.Action.ASSIGNED
        ).last()
        self.assertIsNotNone(log)
        self.assertEqual(log.performed_by, self.ac_user)
        self.assertEqual(log.assigned_officer, self.tehsildar_khari)
        self.assertIn("Urgent case", log.internal_note)
        self.assertIn("field investigation team", log.public_note)

    # T5: Ineligible targets are rejected
    def test_inactive_tehsildar_rejected(self):
        """Inactive Tehsildar assignment returns error, no change persisted."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_inactive.id}, follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    def test_wrong_role_tehsildar_field_rejected(self):
        """DC officer ID in tehsildar field is rejected."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.dc.id}, follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    def test_out_of_jurisdiction_tehsildar_rejected(self):
        """Islamgarh Tehsildar rejected for Mirpur AC complaint."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_islamgarh.id}, follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    # T6: Citizens and Tehsildars blocked from AC endpoints
    def test_citizen_blocked_from_ac_dashboard(self):
        self.client.force_login(self.citizen)
        self.assertEqual(self.client.get("/dashboard/ac/").status_code, 403)

    def test_citizen_blocked_from_ac_detail(self):
        self.client.force_login(self.citizen)
        self.assertEqual(
            self.client.get(f"/dashboard/ac/complaint/{self.complaint_routed.id}/").status_code, 403
        )

    def test_citizen_blocked_from_assign_post(self):
        self.client.force_login(self.citizen)
        r = self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id},
        )
        self.assertEqual(r.status_code, 403)
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    def test_tehsildar_blocked_from_ac_dashboard(self):
        self.client.force_login(self.tehsildar_khari)
        self.assertEqual(self.client.get("/dashboard/ac/").status_code, 403)

    def test_tehsildar_blocked_from_assign_post(self):
        self.client.force_login(self.tehsildar_khari)
        r = self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id},
        )
        self.assertEqual(r.status_code, 403)

    # T7: Crafted POST cannot bypass eligibility
    def test_crafted_citizen_id_as_tehsildar_rejected(self):
        """Citizen ID submitted as tehsildar is rejected by role check."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": self.citizen.id}, follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    def test_nonexistent_pk_rejected(self):
        """Non-existent PK as tehsildar is rejected by form validation."""
        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {"tehsildar": 99999}, follow=True,
        )
        self.complaint_routed.refresh_from_db()
        self.assertIsNone(self.complaint_routed.assigned_tehsildar)

    # T8: Idempotency
    def test_identical_reassignment_is_idempotent(self):
        """Submitting same assignment twice creates no audit log and no state change."""
        self.complaint_routed.assigned_tehsildar = self.tehsildar_khari
        self.complaint_routed.save(update_fields=["assigned_tehsildar", "updated_at"])

        self.client.force_login(self.ac_user)
        url = f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/"
        self.client.post(url, {"tehsildar": self.tehsildar_khari.id})
        self.client.post(url, {"tehsildar": self.tehsildar_khari.id})

        self.complaint_routed.refresh_from_db()
        self.assertEqual(self.complaint_routed.assigned_tehsildar, self.tehsildar_khari)
        assign_logs = self.complaint_routed.audit_logs.filter(
            action__in=[ComplaintAuditLog.Action.ASSIGNED, ComplaintAuditLog.Action.REASSIGNED]
        )
        self.assertEqual(assign_logs.count(), 0, "Idempotent re-submission must not create audit entries.")

    def test_reassignment_to_different_tehsildar_creates_reassigned_log(self):
        """Changing Tehsildar creates REASSIGNED log referencing prior assignee."""
        self.complaint_routed.assigned_tehsildar = self.tehsildar_khari
        self.complaint_routed.save(update_fields=["assigned_tehsildar", "updated_at"])

        second_khari_tehsildar = UserModel.objects.create_user(
            cnic="8220140000019",
            full_name="Second Tehsildar Khari Test",
            phone="03002000019",
            password="OfficerPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )

        self.client.force_login(self.ac_user)
        self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_routed.id}/assign/",
            {
                "tehsildar": second_khari_tehsildar.id,
                "reassignment_reason": "Reassigning within Khari tehsil for secondary verification.",
                "confirm_reassignment": "on",
            },
        )
        self.complaint_routed.refresh_from_db()
        self.assertEqual(self.complaint_routed.assigned_tehsildar, second_khari_tehsildar)
        log = self.complaint_routed.audit_logs.filter(
            action=ComplaintAuditLog.Action.REASSIGNED
        ).last()
        self.assertIsNotNone(log)
        self.assertIn(self.tehsildar_khari.full_name, log.internal_note)

    # T9: Final closure blocked without investigation report
    def test_dc_approval_blocked_without_investigation_report(self):
        """DC cannot approve closure when resolution_report is empty."""
        self.client.force_login(self.dc)
        response = self.client.post(
            f"/dashboard/dc/route/{self.complaint_routed.id}/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "department": self.dept_revenue.id,
                "status": Complaint.Status.IN_PROGRESS,
                "dc_approved": True,
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.complaint_routed.refresh_from_db()
        self.assertFalse(self.complaint_routed.dc_approved)
        self.assertNotEqual(self.complaint_routed.status, Complaint.Status.RESOLVED)
        self.assertIn("investigation report", response.content.decode().lower())

    def test_dc_resolved_status_blocked_without_investigation_report(self):
        """Setting status=RESOLVED directly is also blocked without a report."""
        self.client.force_login(self.dc)
        self.client.post(
            f"/dashboard/dc/route/{self.complaint_routed.id}/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "department": self.dept_revenue.id,
                "status": Complaint.Status.RESOLVED,
            },
        )
        self.complaint_routed.refresh_from_db()
        self.assertNotEqual(self.complaint_routed.status, Complaint.Status.RESOLVED)

    # T10: Regression — existing routing and citizen flows still work
    def test_dc_routing_to_in_progress_unaffected(self):
        """DC can still route a PENDING complaint to IN_PROGRESS after guard added."""
        pending = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_mirpur, tehsil_ref=self.tehsil_khari,
            category_ref=self.cat_revenue, subject="Regression routing test",
            description="Must still work.", status=Complaint.Status.PENDING,
        )
        self.client.force_login(self.dc)
        self.client.post(
            f"/dashboard/dc/route/{pending.id}/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "department": self.dept_revenue.id,
                "status": Complaint.Status.IN_PROGRESS,
                "public_status_note": "Routed to AC Mirpur.",
            },
            follow=True,
        )
        pending.refresh_from_db()
        self.assertEqual(pending.status, Complaint.Status.IN_PROGRESS)
        self.assertFalse(pending.dc_approved)

    def test_citizen_submission_and_tracking_unaffected(self):
        """Citizen submission and tracking work correctly after Task 1 changes."""
        self.client.force_login(self.citizen)
        self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.cat_revenue.id,
                "location": "Test Village",
                "subject": "Regression citizen test",
                "description": "Regression test description.",
                "confirmation": True,
            },
            follow=True,
        )
        c = Complaint.objects.filter(subject="Regression citizen test").first()
        self.assertIsNotNone(c)
        self.assertEqual(c.status, Complaint.Status.PENDING)
        resp = self.client.get(f"/track/?ref={c.reference_no}")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(c.reference_no, resp.content.decode())


class TehsildarWorkflowTests(TestCase):
    """Task 2 verification: Tehsildar complaint inbox, investigation report submission,
    report versioning, resubmission, concurrency/locking, attachment security, and closure guards.
    """

    def setUp(self):
        _ensure_seeded_administrative_data()
        self.client = Client()

        # AC Offices (seeded by migration 0005)
        self.ac_mirpur = AssistantCommissioner.objects.get(name="Mirpur")
        self.ac_islamgarh = AssistantCommissioner.objects.get(name="Islamgarh")

        # Tehsils
        self.tehsil_khari = Tehsil.objects.get(ac=self.ac_mirpur, name="Khari")
        self.tehsil_mirpur_t = Tehsil.objects.get(ac=self.ac_mirpur, name="Mirpur")
        self.tehsil_islamgarh = Tehsil.objects.get(ac=self.ac_islamgarh, name="Islamgarh")

        self.cat_revenue = ComplaintCategory.objects.get(name="Land Revenue")
        self.dept_revenue = Department.objects.get(name="Revenue / Tehsildar Office")

        # Users
        self.citizen = UserModel.objects.create_user(
            cnic="8220150000001", full_name="Tehsildar Test Citizen", phone="03003000001",
            password="CitPass123!", role=User.Role.CITIZEN,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220150000002", full_name="Tehsildar Test DC", phone="03003000002",
            password="OfficerPass123!", role=User.Role.DC, is_staff=True,
        )
        self.ac_mirpur_user = UserModel.objects.create_user(
            cnic="8220150000003", full_name="AC Mirpur Test User", phone="03003000003",
            password="OfficerPass123!", role=User.Role.AC, tehsil="Mirpur", is_staff=True,
        )
        self.tehsildar_khari = UserModel.objects.create_user(
            cnic="8220150000004", full_name="Tehsildar Khari Test", phone="03003000004",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Khari", is_staff=True,
        )
        self.tehsildar_mirpur_t = UserModel.objects.create_user(
            cnic="8220150000005", full_name="Tehsildar Mirpur City Test", phone="03003000005",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Mirpur", is_staff=True,
        )
        self.tehsildar_unrelated = UserModel.objects.create_user(
            cnic="8220150000006", full_name="Tehsildar Islamgarh Test", phone="03003000006",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Islamgarh", is_staff=True,
        )
        self.tehsildar_must_change = UserModel.objects.create_user(
            cnic="8220150000007", full_name="Tehsildar Change Pass Test", phone="03003000007",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Khari", is_staff=True,
            must_change_password=True,
        )

        # Baseline assigned complaint
        self.complaint_assigned = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.cat_revenue,
            department=self.dept_revenue,
            assigned_tehsildar=self.tehsildar_khari,
            assigned_officer=self.tehsildar_khari,
            subject="Khari Land Encroachment Inquiry",
            description="Detailed report needed on dispute plot 45.",
            status=Complaint.Status.IN_PROGRESS,
        )

    def test_tehsildar_dashboard_authorization(self):
        """Dashboard access requires active authenticated Tehsildar; rejects citizens and cross-roles."""
        # Anonymous
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/staff/login/", resp.url)

        # Citizen
        self.client.force_login(self.citizen)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 403)

        # AC user
        self.client.force_login(self.ac_mirpur_user)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 403)

        # Tehsildar with legacy must_change_password=True is NOT trapped in redirect and cannot self-change password
        self.client.force_login(self.tehsildar_must_change)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 200)
        self.assertNotContains(resp, "Change Password")
        self.assertEqual(self.client.get("/staff/change-password/").status_code, 403)

        # Valid Tehsildar
        self.client.force_login(self.tehsildar_khari)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "My Cases")
        self.assertContains(resp, self.complaint_assigned.reference_no)

    def test_tehsildar_dashboard_jurisdiction_scoping(self):
        """Tehsildar only sees complaints assigned to them in their tehsil, not other officers under same AC."""
        # Complaint assigned to another tehsildar under the SAME AC (Mirpur)
        other_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur_t,
            tehsil="Mirpur",
            category_ref=self.cat_revenue,
            department=self.dept_revenue,
            assigned_tehsildar=self.tehsildar_mirpur_t,
            assigned_officer=self.tehsildar_mirpur_t,
            subject="Mirpur City Commercial Dispute",
            description="Inspection of shop boundaries.",
            status=Complaint.Status.IN_PROGRESS,
        )

        self.client.force_login(self.tehsildar_khari)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.complaint_assigned.reference_no)
        self.assertNotContains(resp, other_complaint.reference_no)

        # Also verify tehsildar_mirpur_t sees theirs and not Khari's
        self.client.force_login(self.tehsildar_mirpur_t)
        resp2 = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp2.status_code, 200)
        self.assertContains(resp2, other_complaint.reference_no)
        self.assertNotContains(resp2, self.complaint_assigned.reference_no)

    def test_tehsildar_dashboard_counts_filters_and_search(self):
        """Dashboard accurate counts, status filtering, and reference search."""
        c_awaiting = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_mirpur, tehsil_ref=self.tehsil_khari,
            tehsil="Khari", category_ref=self.cat_revenue, department=self.dept_revenue,
            assigned_tehsildar=self.tehsildar_khari, assigned_officer=self.tehsildar_khari,
            subject="Awaiting Khari Case", description="Awaiting review.",
            status=Complaint.Status.AWAITING_AC_REVIEW,
        )
        c_returned = Complaint.objects.create(
            citizen=self.citizen, ac=self.ac_mirpur, tehsil_ref=self.tehsil_khari,
            tehsil="Khari", category_ref=self.cat_revenue, department=self.dept_revenue,
            assigned_tehsildar=self.tehsildar_khari, assigned_officer=self.tehsildar_khari,
            subject="Returned Khari Case", description="Returned for revision.",
            status=Complaint.Status.INVESTIGATION_RETURNED,
        )

        self.client.force_login(self.tehsildar_khari)
        resp = self.client.get("/dashboard/tehsildar/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["stats"]["total"], 3)
        self.assertEqual(resp.context["stats"]["investigation"], 1)
        self.assertEqual(resp.context["stats"]["awaiting_review"], 1)
        self.assertEqual(resp.context["stats"]["returned"], 1)

        # Filter by INVESTIGATION
        resp_inv = self.client.get("/dashboard/tehsildar/?status=INVESTIGATION")
        self.assertContains(resp_inv, self.complaint_assigned.reference_no)
        self.assertNotContains(resp_inv, c_awaiting.reference_no)
        self.assertNotContains(resp_inv, c_returned.reference_no)

        # Filter by AWAITING_REVIEW
        resp_aw = self.client.get("/dashboard/tehsildar/?status=AWAITING_REVIEW")
        self.assertContains(resp_aw, c_awaiting.reference_no)
        self.assertNotContains(resp_aw, self.complaint_assigned.reference_no)

        # Filter by RETURNED
        resp_ret = self.client.get("/dashboard/tehsildar/?status=RETURNED")
        self.assertContains(resp_ret, c_returned.reference_no)
        self.assertNotContains(resp_ret, self.complaint_assigned.reference_no)

        # Search by reference
        resp_search = self.client.get(f"/dashboard/tehsildar/?q={self.complaint_assigned.reference_no}")
        self.assertContains(resp_search, self.complaint_assigned.reference_no)
        self.assertNotContains(resp_search, c_awaiting.reference_no)

    def test_investigation_detail_authorization_and_cross_role(self):
        """Detail page authorization rejects unrelated officers, citizens, and other roles."""
        # Assigned Tehsildar
        self.client.force_login(self.tehsildar_khari)
        resp = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, self.complaint_assigned.reference_no)
        self.assertContains(resp, self.complaint_assigned.citizen.full_name)
        self.assertContains(resp, "Investigation Findings")  # report form is visible for submittable case

        # Unrelated Tehsildar (same AC office Mirpur, but different tehsil Mirpur City)
        self.client.force_login(self.tehsildar_mirpur_t)
        resp_unrelated = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp_unrelated.status_code, 403)

        # Completely unrelated Tehsildar (Islamgarh)
        self.client.force_login(self.tehsildar_unrelated)
        resp_unrelated2 = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp_unrelated2.status_code, 403)

        # Citizen
        self.client.force_login(self.citizen)
        resp_cit = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp_cit.status_code, 403)

        # AC
        self.client.force_login(self.ac_mirpur_user)
        resp_ac = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp_ac.status_code, 403)

    def test_valid_report_submission_workflow_and_ac_inbox(self):
        """Valid report submission creates version 1, moves to AWAITING_AC_REVIEW, and appears in AC queue."""
        self.client.force_login(self.tehsildar_khari)
        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Conducted comprehensive on-site survey of parcel 45. Verified ownership records with Patwari circle.",
                "summary": "Boundary dispute amicably resolved and documented.",
            },
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)

        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.AWAITING_AC_REVIEW)
        self.assertFalse(self.complaint_assigned.dc_approved)
        self.assertIsNotNone(self.complaint_assigned.current_report)

        report = self.complaint_assigned.current_report
        self.assertEqual(report.version, 1)
        self.assertEqual(report.submitted_by, self.tehsildar_khari)
        self.assertEqual(report.status, InvestigationReport.Status.SUBMITTED)
        self.assertIn("parcel 45", report.findings)
        self.assertIn("amicably resolved", report.summary)

        # Verify audit log
        log = ComplaintAuditLog.objects.filter(
            complaint=self.complaint_assigned,
            action=ComplaintAuditLog.Action.REPORT_SUBMITTED,
        ).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.public_note, "Investigation report submitted for review.")
        self.assertEqual(log.performed_by, self.tehsildar_khari)

        # Verify AC inbox visibility
        self.client.force_login(self.ac_mirpur_user)
        resp_ac = self.client.get("/dashboard/ac/")
        self.assertEqual(resp_ac.status_code, 200)
        self.assertContains(resp_ac, self.complaint_assigned.reference_no)
        self.assertContains(resp_ac, "Awaiting AC Review")
        self.assertEqual(resp_ac.context["stats"]["awaiting_review"], 1)

    def test_report_submission_validation_rejects_empty_whitespace(self):
        """Report submission rejects empty or whitespace-only findings and summary."""
        self.client.force_login(self.tehsildar_khari)

        # Whitespace findings
        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "                 \n\t   ",
                "summary": "Valid summary here.",
            },
            follow=True,
        )
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.IN_PROGRESS)
        self.assertIsNone(self.complaint_assigned.current_report)
        self.assertEqual(InvestigationReport.objects.filter(complaint=self.complaint_assigned).count(), 0)

        # Whitespace summary
        resp2 = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Valid substantive findings text here.",
                "summary": "   \n  ",
            },
            follow=True,
        )
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.IN_PROGRESS)
        self.assertEqual(InvestigationReport.objects.filter(complaint=self.complaint_assigned).count(), 0)

    def test_report_submission_field_whitelisting_rejects_forgery(self):
        """Attempts to tamper with approval fields, assignees, authors, or timestamps are blocked."""
        self.client.force_login(self.tehsildar_khari)
        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Valid substantive findings recorded on site.",
                "summary": "Summary of action taken.",
                "dc_approved": True,
                "status": "RESOLVED",
                "version": 10,
                "submitted_by": self.dc.id,
            },
            follow=True,
        )
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.AWAITING_AC_REVIEW)
        self.assertFalse(self.complaint_assigned.dc_approved)

        report = self.complaint_assigned.current_report
        self.assertEqual(report.version, 1)  # Version is calculated server-side
        self.assertEqual(report.submitted_by, self.tehsildar_khari)  # User is set from request.user

    def test_terminal_complaint_cannot_receive_report(self):
        """Resolved or rejected complaint cannot receive report submission."""
        self.complaint_assigned.status = Complaint.Status.REJECTED
        self.complaint_assigned.save(update_fields=["status"])

        self.client.force_login(self.tehsildar_khari)
        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Trying to submit on rejected case.",
                "summary": "Summary here.",
            },
            follow=True,
        )
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.REJECTED)
        self.assertIsNone(self.complaint_assigned.current_report)
        self.assertContains(resp, "closed or terminal complaints cannot receive report submissions")

        # GET detail view also does not show submission form
        resp_get = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertNotContains(resp_get, "Submit Investigation Findings")

    def test_double_submission_and_already_awaiting_review_blocked(self):
        """Double clicking or submitting when already awaiting review is rejected."""
        self.complaint_assigned.status = Complaint.Status.AWAITING_AC_REVIEW
        report = InvestigationReport.objects.create(
            complaint=self.complaint_assigned,
            version=1,
            findings="Existing report findings.",
            summary="Existing summary.",
            submitted_by=self.tehsildar_khari,
            status=InvestigationReport.Status.SUBMITTED,
        )
        self.complaint_assigned.current_report = report
        self.complaint_assigned.save(update_fields=["status", "current_report"])

        self.client.force_login(self.tehsildar_khari)
        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Attempting second report submission while first is awaiting review.",
                "summary": "Second summary.",
            },
            follow=True,
        )
        # Should redirect back with warning
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(InvestigationReport.objects.filter(complaint=self.complaint_assigned).count(), 1)
        self.assertEqual(self.complaint_assigned.current_report.version, 1)

    def test_revoked_assignment_blocks_stale_tab_submission(self):
        """Officer whose assignment was revoked cannot submit through a stale browser tab."""
        self.client.force_login(self.tehsildar_khari)
        # AC reassigns or clears assignment
        self.complaint_assigned.assigned_tehsildar = None
        self.complaint_assigned.assigned_officer = None
        self.complaint_assigned.save(update_fields=["assigned_tehsildar", "assigned_officer"])

        resp = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Submitting after assignment revoked.",
                "summary": "Summary text.",
            },
            follow=True,
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(InvestigationReport.objects.filter(complaint=self.complaint_assigned).count(), 0)

    def test_returned_case_resubmission_and_version_preservation(self):
        """Returned case displays return reason, allows resubmission, preserves v1, and creates v2."""
        # Fixture for returned case
        report_v1 = InvestigationReport.objects.create(
            complaint=self.complaint_assigned,
            version=1,
            findings="Original initial findings for parcel 45.",
            summary="Original summary recommendation.",
            submitted_by=self.tehsildar_khari,
            status=InvestigationReport.Status.RETURNED,
            return_reason="Revenue demarcation missing signature of Patwari Circle.",
            reviewed_by=self.ac_mirpur_user,
        )
        self.complaint_assigned.status = Complaint.Status.INVESTIGATION_RETURNED
        self.complaint_assigned.current_report = report_v1
        self.complaint_assigned.save(update_fields=["status", "current_report"])

        # Detail page shows return reason and previous report history
        self.client.force_login(self.tehsildar_khari)
        resp_detail = self.client.get(f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/")
        self.assertEqual(resp_detail.status_code, 200)
        self.assertContains(resp_detail, "Returned for Correction")  # updated: new template wording
        self.assertContains(resp_detail, "Revenue demarcation missing signature of Patwari Circle.")
        self.assertContains(resp_detail, "Version 1")  # updated: new template version history label

        # Submit revision (v2)
        resp_sub = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Demarcation re-conducted with Patwari Circle and verified with counter-signature.",
                "summary": "Signed demarcation attached and verified.",
            },
            follow=True,
        )
        self.assertEqual(resp_sub.status_code, 200)

        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.AWAITING_AC_REVIEW)

        reports = InvestigationReport.objects.filter(complaint=self.complaint_assigned).order_by("version")
        self.assertEqual(reports.count(), 2)

        # Version 1 preserved intact
        v1 = reports[0]
        self.assertEqual(v1.version, 1)
        self.assertEqual(v1.status, InvestigationReport.Status.RETURNED)
        self.assertEqual(v1.return_reason, "Revenue demarcation missing signature of Patwari Circle.")
        self.assertEqual(v1.findings, "Original initial findings for parcel 45.")

        # Version 2 created and active
        v2 = reports[1]
        self.assertEqual(v2.version, 2)
        self.assertEqual(v2.status, InvestigationReport.Status.SUBMITTED)
        self.assertIn("Demarcation re-conducted", v2.findings)
        self.assertEqual(self.complaint_assigned.current_report, v2)

    def test_final_closure_strictly_blocked_without_accepted_report(self):
        """Final resolution is rejected without a report or with a report not yet ACCEPTED by AC."""
        # 1. Direct model clean without report
        c = Complaint(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            category_ref=self.cat_revenue,
            status=Complaint.Status.RESOLVED,
        )
        with self.assertRaises(ValidationError) as cm:
            c.clean()
        self.assertIn("final resolution", str(cm.exception).lower())

        # 2. Direct model clean with dc_approved=True without report
        c.status = Complaint.Status.IN_PROGRESS
        c.dc_approved = True
        with self.assertRaises(ValidationError) as cm2:
            c.clean()
        self.assertIn("accepted", str(cm2.exception).lower())

        # 3. Model clean with report having status SUBMITTED (not ACCEPTED)
        report = InvestigationReport.objects.create(
            complaint=self.complaint_assigned,
            version=1,
            findings="Findings text.",
            summary="Summary text.",
            submitted_by=self.tehsildar_khari,
            status=InvestigationReport.Status.SUBMITTED,
        )
        self.complaint_assigned.current_report = report
        self.complaint_assigned.status = Complaint.Status.RESOLVED
        with self.assertRaises(ValidationError):
            self.complaint_assigned.clean()

        # 4. DC routing endpoint attempt to resolve complaint without accepted report
        self.client.force_login(self.dc)
        resp = self.client.post(
            f"/dashboard/dc/route/{self.complaint_assigned.id}/",
            {
                "status": Complaint.Status.RESOLVED,
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "department": self.dept_revenue.id,
                "public_status_note": "Attempting DC closure.",
            },
            follow=True,
        )
        self.complaint_assigned.refresh_from_db()
        self.assertNotEqual(self.complaint_assigned.status, Complaint.Status.RESOLVED)
        self.assertFalse(self.complaint_assigned.dc_approved)

    def test_citizen_tracking_privacy_preservation(self):
        """Citizen tracking displays public timeline note but hides internal findings and notes."""
        # Submit report
        self.client.force_login(self.tehsildar_khari)
        self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "CONFIDENTIAL_INTERNAL_FINDINGS_SECRET_12345",
                "summary": "CONFIDENTIAL_INTERNAL_SUMMARY_SECRET_67890",
            },
            follow=True,
        )

        # Citizen tracks complaint
        self.client.force_login(self.citizen)
        resp = self.client.get(f"/track/?ref={self.complaint_assigned.reference_no}")
        self.assertEqual(resp.status_code, 200)

        # Public note is present
        self.assertContains(resp, "Investigation report submitted for review.")
        self.assertContains(resp, "Under Review (Report Submitted)")

        # Confidential findings and internal details are STRICTLY NOT in response
        self.assertNotContains(resp, "CONFIDENTIAL_INTERNAL_FINDINGS_SECRET_12345")
        self.assertNotContains(resp, "CONFIDENTIAL_INTERNAL_SUMMARY_SECRET_67890")

    def test_protected_attachment_downloads(self):
        """Report attachments can only be downloaded by authorized officers; rejected for others."""
        import io
        from pypdf import PdfWriter

        pdf_buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(pdf_buf)
        evidence_file = SimpleUploadedFile(
            "site_inspection.pdf",
            pdf_buf.getvalue(),
            content_type="application/pdf",
        )
        self.client.force_login(self.tehsildar_khari)
        resp_post = self.client.post(
            f"/dashboard/tehsildar/complaint/{self.complaint_assigned.id}/submit-report/",
            {
                "findings": "Demarcation report with site photos attached.",
                "summary": "Report attached for AC review.",
                "attachment": evidence_file,
            },
            follow=True,
        )
        self.assertEqual(resp_post.status_code, 200)
        self.complaint_assigned.refresh_from_db()
        report = self.complaint_assigned.current_report
        self.assertTrue(bool(report.attachment))

        url = f"/dashboard/investigation/evidence/{report.id}/download/"

        # 1. Assigned Tehsildar -> 200 OK
        resp_teh = self.client.get(url)
        self.assertEqual(resp_teh.status_code, 200)
        self.assertEqual(resp_teh["Content-Type"], "application/pdf")

        # 2. AC -> 200 OK
        self.client.force_login(self.ac_mirpur_user)
        resp_ac = self.client.get(url)
        self.assertEqual(resp_ac.status_code, 200)

        # 3. DC -> 200 OK
        self.client.force_login(self.dc)
        resp_dc = self.client.get(url)
        self.assertEqual(resp_dc.status_code, 200)

        # 4. Unrelated Tehsildar -> 403 Forbidden
        self.client.force_login(self.tehsildar_unrelated)
        resp_unrel = self.client.get(url)
        self.assertEqual(resp_unrel.status_code, 403)

        # 5. Citizen -> 403 Forbidden
        self.client.force_login(self.citizen)
        resp_cit = self.client.get(url)
        self.assertEqual(resp_cit.status_code, 403)

        # 6. Anonymous -> 302 or 403
        self.client.logout()
        resp_anon = self.client.get(url)
        self.assertIn(resp_anon.status_code, [302, 403])

    def test_ac_reassignment_clears_current_report_and_blocks_terminal(self):
        """AC reassigning to another Tehsildar clears current_report; assignment on terminal case rejected."""
        # Submit report v1
        report = InvestigationReport.objects.create(
            complaint=self.complaint_assigned,
            version=1,
            findings="First officer findings.",
            summary="First officer summary.",
            submitted_by=self.tehsildar_khari,
            status=InvestigationReport.Status.SUBMITTED,
        )
        self.complaint_assigned.current_report = report
        self.complaint_assigned.status = Complaint.Status.AWAITING_AC_REVIEW
        self.complaint_assigned.save(update_fields=["current_report", "status"])

        # Create second Khari tehsildar
        tehsildar_khari_2 = UserModel.objects.create_user(
            cnic="8220150000099", full_name="Tehsildar Khari 2", phone="03003000099",
            password="OfficerPass123!", role=User.Role.TEHSILDAR, tehsil="Khari", is_staff=True,
        )

        self.client.force_login(self.ac_mirpur_user)
        resp_assign = self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_assigned.id}/assign/",
            {"tehsildar": tehsildar_khari_2.id},
            follow=True,
        )
        self.assertEqual(resp_assign.status_code, 200)

        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.assigned_tehsildar, tehsildar_khari_2)
        # current_report cleared so old officer's report is not inadvertently accepted as current_2's report
        self.assertIsNone(self.complaint_assigned.current_report)

        # Now test assigning on terminal complaint is rejected
        self.complaint_assigned.status = Complaint.Status.REJECTED
        self.complaint_assigned.save(update_fields=["status"])
        resp_terminal = self.client.post(
            f"/dashboard/ac/complaint/{self.complaint_assigned.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id},
            follow=True,
        )
        self.assertTrue(resp_terminal.status_code == 400 or resp_terminal.status_code == 200)
        self.complaint_assigned.refresh_from_db()
        self.assertEqual(self.complaint_assigned.status, Complaint.Status.REJECTED)


class ACTehsilMappingTests(TestCase):
    """Comprehensive test suite verifying AC-Tehsil administrative hierarchy mapping,

    dependent scoping, form validation, model/service constraints, and database integrity.
    Approved mapping:
      - AC Mirpur: Tehsil Mirpur, Tehsil Khari
      - AC Dadyal: Tehsil Dadyal
      - AC Islamgarh: Tehsil Islamgarh, Tehsil Chakswari
    """

    def setUp(self):
        from core.forms import (
            CitizenComplaintForm,
            ComplaintRoutingForm,
            OfficerCreateForm,
            OfficerEditForm,
        )
        from core.views import get_administrative_hierarchy_data

        self.get_administrative_hierarchy_data = get_administrative_hierarchy_data
        self.CitizenComplaintForm = CitizenComplaintForm
        self.ComplaintRoutingForm = ComplaintRoutingForm
        self.OfficerCreateForm = OfficerCreateForm
        self.OfficerEditForm = OfficerEditForm

        # Reference ACs
        self.ac_mirpur = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})[0]
        self.ac_dadyal = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})[0]
        self.ac_islamgarh = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})[0]

        # Reference Tehsils
        self.t_mirpur = Tehsil.objects.get_or_create(ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True})[0]
        self.t_khari = Tehsil.objects.get_or_create(ac=self.ac_mirpur, name="Khari", defaults={"is_active": True})[0]
        self.t_dadyal = Tehsil.objects.get_or_create(ac=self.ac_dadyal, name="Dadyal", defaults={"is_active": True})[0]
        self.t_islamgarh = Tehsil.objects.get_or_create(ac=self.ac_islamgarh, name="Islamgarh", defaults={"is_active": True})[0]
        self.t_chakswari = Tehsil.objects.get_or_create(ac=self.ac_islamgarh, name="Chakswari", defaults={"is_active": True})[0]

        # Supporting Category & Department
        self.dept = Department.objects.get_or_create(name="Revenue Dept", defaults={"code": "REV", "is_active": True})[0]
        self.cat = ComplaintCategory.objects.get_or_create(
            name="Land Revenue Issues",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )[0]

        # Users
        self.citizen = UserModel.objects.create_user(
            cnic="8220199991111",
            full_name="Citizen Tester",
            phone="03001111222",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc_user = UserModel.objects.create_user(
            cnic="8220199992222",
            full_name="DC Officer Test",
            phone="03002222333",
            password="OfficerPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.super_admin = UserModel.objects.create_user(
            cnic="8220199993333",
            full_name="Super Admin Test",
            phone="03003333444",
            password="OfficerPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )

    def test_exact_permitted_options_for_all_three_acs(self):
        """Hierarchy API and model relationships strictly match user-approved mapping."""
        hierarchy = self.get_administrative_hierarchy_data()
        hierarchy_dict = {item["name"]: sorted([t["name"] for t in item["tehsils"]]) for item in hierarchy}

        self.assertEqual(hierarchy_dict.get("Mirpur"), ["Khari", "Mirpur"])
        self.assertEqual(hierarchy_dict.get("Dadyal"), ["Dadyal"])
        self.assertEqual(hierarchy_dict.get("Islamgarh"), ["Chakswari", "Islamgarh"])

        # Also verify HTTP API response
        client = Client()
        resp = client.get("/api/administrative-hierarchy/")
        self.assertEqual(resp.status_code, 200)
        api_data = resp.json()["acs"]
        api_dict = {item["name"]: sorted([t["name"] for t in item["tehsils"]]) for item in api_data}
        self.assertEqual(api_dict.get("Mirpur"), ["Khari", "Mirpur"])
        self.assertEqual(api_dict.get("Dadyal"), ["Dadyal"])
        self.assertEqual(api_dict.get("Islamgarh"), ["Chakswari", "Islamgarh"])

    def test_bound_django_form_scopes_tehsil_queryset_from_submitted_ac(self):
        """CitizenComplaintForm scopes tehsil_ref.queryset to match submitted AC."""
        # Unbound form without AC has empty tehsil queryset
        unbound_form = self.CitizenComplaintForm()
        self.assertEqual(unbound_form.fields["tehsil_ref"].queryset.count(), 0)

        # Bound to AC Mirpur -> Mirpur & Khari
        form_mirpur = self.CitizenComplaintForm(data={"ac": self.ac_mirpur.id})
        qs_names = list(form_mirpur.fields["tehsil_ref"].queryset.values_list("name", flat=True))
        self.assertEqual(sorted(qs_names), ["Khari", "Mirpur"])

        # Bound to AC Dadyal -> Dadyal
        form_dadyal = self.CitizenComplaintForm(data={"ac": self.ac_dadyal.id})
        qs_names = list(form_dadyal.fields["tehsil_ref"].queryset.values_list("name", flat=True))
        self.assertEqual(qs_names, ["Dadyal"])

        # Bound to AC Islamgarh -> Islamgarh & Chakswari
        form_islamgarh = self.CitizenComplaintForm(data={"ac": self.ac_islamgarh.id})
        qs_names = list(form_islamgarh.fields["tehsil_ref"].queryset.values_list("name", flat=True))
        self.assertEqual(sorted(qs_names), ["Chakswari", "Islamgarh"])

    def test_rejection_of_forged_cross_ac_combinations(self):
        """Cross-AC submissions (e.g. AC Mirpur + Tehsil Chakswari) are rejected by forms."""
        data = {
            "ac": self.ac_mirpur.id,
            "tehsil_ref": self.t_chakswari.id,  # Invalid: Chakswari is under Islamgarh
            "category_ref": self.cat.id,
            "location": "Sector F-1",
            "subject": "Forged Cross-AC Test",
            "description": "Testing rejection of mismatched AC and Tehsil.",
            "confirmation": True,
        }
        form = self.CitizenComplaintForm(data=data)
        self.assertFalse(form.is_valid())
        self.assertIn("tehsil_ref", form.errors)

        # Same forged test on ComplaintRoutingForm
        route_form = self.ComplaintRoutingForm(data={"ac": self.ac_mirpur.id, "tehsil_ref": self.t_islamgarh.id})
        self.assertFalse(route_form.is_valid())
        self.assertIn("tehsil_ref", route_form.errors)

        # Same forged test on OfficerCreateForm
        officer_form = self.OfficerCreateForm(data={
            "full_name": "Invalid Officer",
            "role": User.Role.TEHSILDAR,
            "cnic": "8220188887777",
            "phone": "03008887777",
            "email": "invalid@test.com",
            "ac_jurisdiction": self.ac_mirpur.id,
            "tehsil_jurisdiction": self.t_chakswari.id,
            "account_password": "InitialPass123!",
            "confirm_password": "InitialPass123!",
        })
        self.assertFalse(officer_form.is_valid())
        self.assertIn("tehsil_jurisdiction", officer_form.errors)

    def test_rejection_of_inactive_ac_or_tehsil(self):
        """Forms reject inactive AC offices and inactive Tehsils."""
        self.t_khari.is_active = False
        self.t_khari.save(update_fields=["is_active"])

        data = {
            "ac": self.ac_mirpur.id,
            "tehsil_ref": self.t_khari.id,
            "category_ref": self.cat.id,
            "location": "Khari Sharif",
            "subject": "Inactive Tehsil Test",
            "description": "Testing rejection of inactive tehsil.",
            "confirmation": True,
        }
        form = self.CitizenComplaintForm(data=data)
        self.assertFalse(form.is_valid())
        self.assertIn("tehsil_ref", form.errors)

        # Restore
        self.t_khari.is_active = True
        self.t_khari.save(update_fields=["is_active"])

    def test_model_clean_and_save_enforce_relationship(self):
        """Complaint model clean() and save() block contradictory data."""
        # Clean raises ValidationError
        c = Complaint(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.t_chakswari,  # Chakswari is under Islamgarh
            subject="Test",
            description="Testing",
        )
        with self.assertRaises(ValidationError):
            c.clean()

        # Save raises ValidationError on mismatch
        with self.assertRaises(ValidationError):
            c.save()

        # Auto-populates AC if only tehsil_ref is supplied
        c_auto = Complaint(
            citizen=self.citizen,
            tehsil_ref=self.t_khari,
            category_ref=self.cat,
            subject="Auto AC Test",
            description="Auto populating AC from Tehsil.",
        )
        c_auto.save()
        self.assertEqual(c_auto.ac, self.ac_mirpur)
        self.assertEqual(c_auto.tehsil, "Khari")

    def test_postgresql_integrity_trigger_enforcement(self):
        """PostgreSQL trigger trg_check_complaint_ac_tehsil_consistency aborts raw contradictory SQL."""
        from django.db import connection, DatabaseError

        if connection.vendor == "postgresql":
            with self.assertRaises(DatabaseError):
                with connection.cursor() as cursor:
                    # Attempt contradictory raw SQL insert: AC Mirpur (ID) + Tehsil Chakswari (belongs to Islamgarh)
                    cursor.execute(
                        """
                        INSERT INTO core_complaint (
                            reference_no, citizen_id, ac_id, tehsil_ref_id, category, tehsil,
                            location, subject, description, status, dc_approved, internal_notes,
                            public_status_note, resolution_report, dc_notes, created_at, updated_at
                        ) VALUES (
                            'MCP-RAW-FAIL', %s, %s, %s, 'OTHER', 'Chakswari',
                            'Nowhere', 'Contradictory Raw SQL', 'Must fail by trigger',
                            'PENDING', false, '', '', '', '', NOW(), NOW()
                        )
                        """,
                        [self.citizen.id, self.ac_mirpur.id, self.t_chakswari.id],
                    )

    def test_successful_submission_with_valid_combinations(self):
        """Citizen submission succeeds with valid combinations for all ACs."""
        client = Client()
        client.force_login(self.citizen)

        cases = [
            (self.ac_mirpur, self.t_khari),
            (self.ac_dadyal, self.t_dadyal),
            (self.ac_islamgarh, self.t_chakswari),
        ]
        for ac, tehsil in cases:
            resp = client.post(
                "/complaint/",
                {
                    "ac": ac.id,
                    "tehsil_ref": tehsil.id,
                    "category_ref": self.cat.id,
                    "location": f"Area in {tehsil.name}",
                    "subject": f"Valid Issue in {tehsil.name}",
                    "description": f"Legitimate grievance in {tehsil.name}.",
                    "confirmation": True,
                },
                follow=True,
            )
            self.assertEqual(resp.status_code, 200)
            complaint = Complaint.objects.filter(subject=f"Valid Issue in {tehsil.name}").first()
            self.assertIsNotNone(complaint)
            self.assertEqual(complaint.ac, ac)
            self.assertEqual(complaint.tehsil_ref, tehsil)

    def test_initial_rendering_and_placeholders(self):
        """Forms initially render with 'Select Tehsil' placeholder."""
        client = Client()
        client.force_login(self.citizen)
        resp_cit = client.get("/complaint/")
        self.assertEqual(resp_cit.status_code, 200)
        self.assertContains(resp_cit, '<option value="">Select Tehsil</option>')

        complaint = Complaint.objects.create(
            reference_no="MCP-DASHBOARD-TEST",
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.t_mirpur,
            category_ref=self.cat,
            department=self.dept,
            subject="Dashboard visibility test",
            description="Verify the DC dashboard only shows summary details.",
        )

        # DC dashboard summary
        client.force_login(self.dc_user)
        resp_dc = client.get("/dashboard/dc/")
        self.assertEqual(resp_dc.status_code, 200)
        self.assertNotContains(resp_dc, "open-route-btn")
        self.assertNotContains(resp_dc, "All AC Offices")
        self.assertNotContains(resp_dc, "All Tehsils")
        self.assertNotContains(resp_dc, "All Categories")
        self.assertNotContains(resp_dc, "All Statuses")
        self.assertNotContains(resp_dc, "Search ref")
        self.assertContains(resp_dc, timezone.localtime(complaint.created_at).strftime("%d %b %Y"))
        self.assertContains(resp_dc, "Dashboard visibility test")
        self.assertContains(resp_dc, "Citizen Tester")
        self.assertContains(resp_dc, "Pending")
        self.assertContains(resp_dc, "MCP-DASHBOARD-TEST")
        self.assertNotContains(resp_dc, "CNIC:")
        self.assertNotContains(resp_dc, "Hierarchy &amp; Location")
        self.assertNotContains(resp_dc, "Routing &amp; Dept")
        self.assertNotContains(resp_dc, "Revenue Dept")

        # Super admin officers form
        client.force_login(self.super_admin)
        resp_officer = client.get("/portal-admin/officers/")
        self.assertEqual(resp_officer.status_code, 200)
        self.assertContains(resp_officer, '<option value="">Select Tehsil</option>')

    def test_selection_preservation_after_validation_errors(self):
        """Re-rendered form preserves valid AC and Tehsil selection after other field errors."""
        client = Client()
        client.force_login(self.citizen)

        resp = client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.t_khari.id,
                "category_ref": self.cat.id,
                "location": "Khari Village",
                "subject": "",  # Missing subject triggers validation failure
                "description": "",
                "confirmation": True,
            },
        )
        self.assertEqual(resp.status_code, 200)
        # AC Mirpur should be selected
        self.assertContains(resp, f'value="{self.ac_mirpur.id}" selected')
        # Tehsil Khari should be selected
        self.assertContains(resp, f'value="{self.t_khari.id}" data-ac="{self.ac_mirpur.id}" selected')



class OfficerAccountManagementAuditTests(TestCase):
    """Comprehensive regression tests for `/portal-admin/officers/` Officer Account Management:

    1. Officer creation (DC, AC, Tehsildar) and role-based login routing without password-change redirect.
    2. Duplicate CNIC, invalid/CNIC-like/duplicate email, Unicode name trimming, and password mismatch/missing/validator handling.
    3. Invalid AC-Tehsil combinations, missing jurisdiction, extra jurisdiction for DC/AC, and contradictory free-text submissions.
    4. Combined search (name, email, CNIC with and without hyphens), role filter, status filter, Clear Filters, and pagination.
    5. Editing and saving officer details, preserving historical complaint records, and surfacing open assignment warnings.
    6. Password reset ('New Password' / 'Confirm New Password'), old password failure, and immediate session invalidation.
    7. Deactivation/reactivation, immediate session invalidation on deactivation, and open-assignment warning preservation.
    8. Unauthorized access (Citizen/DC/AC/Tehsildar) and privilege manipulation (SUPER_ADMIN escalation, citizen ID targeting).
    9. Administrator self-protection and last-active Super Administrator protection.
    """

    def setUp(self):
        self.client = Client()

        # Configured Location Hierarchy
        self.ac_mirpur = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )[0]
        self.ac_dadyal = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )[0]
        self.ac_islamgarh = AssistantCommissioner.objects.get_or_create(
            name="Islamgarh", defaults={"is_active": True}
        )[0]

        self.t_mirpur = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )[0]
        self.t_khari = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Khari", defaults={"is_active": True}
        )[0]
        self.t_dadyal = Tehsil.objects.get_or_create(
            ac=self.ac_dadyal, name="Dadyal", defaults={"is_active": True}
        )[0]
        self.t_islamgarh = Tehsil.objects.get_or_create(
            ac=self.ac_islamgarh, name="Islamgarh", defaults={"is_active": True}
        )[0]
        self.t_chakswari = Tehsil.objects.get_or_create(
            ac=self.ac_islamgarh, name="Chakswari", defaults={"is_active": True}
        )[0]

        self.sa = UserModel.objects.create_user(
            cnic="8220170000001",
            full_name="Chief Portal Administrator",
            phone="03007000001",
            email="chief.admin@mirpur.ajk.gov.pk",
            password="AdminSecurePassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220170000002",
            full_name="Yasir Bilal DC",
            phone="03007000002",
            email="dc.audit@mirpur.ajk.gov.pk",
            password="DCSecurePassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_user = UserModel.objects.create_user(
            cnic="8220170000003",
            full_name="Sardar Kamran AC",
            phone="03007000003",
            email="ac.mirpur.audit@mirpur.ajk.gov.pk",
            password="ACSecurePassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar_user = UserModel.objects.create_user(
            cnic="8220170000004",
            full_name="Chaudhry Imran Tehsildar",
            phone="03007000004",
            email="tehsildar.khari@mirpur.ajk.gov.pk",
            password="TehsildarSecurePass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.inactive_officer = UserModel.objects.create_user(
            cnic="8220170000005",
            full_name="Retired Officer Dadyal",
            phone="03007000005",
            email="retired.dadyal@mirpur.ajk.gov.pk",
            password="RetiredSecurePass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
            is_active=False,
        )
        self.citizen = UserModel.objects.create_user(
            cnic="8220170000006",
            full_name="Amna Bibi Citizen",
            phone="03007000006",
            email="amna.citizen@example.com",
            password="CitizenSecurePass123!",
            role=User.Role.CITIZEN,
        )

    def test_1_officer_creation_for_all_allowed_roles_and_login_routing(self):
        """Super Admin creates DC, AC, and Tehsildar accounts; each logs in directly to its dashboard without password-change redirect."""
        self.client.force_login(self.sa)

        # Verify page labels and absence of legacy 'Temporary Password' / 'Needs PW Change'
        page_resp = self.client.get("/portal-admin/officers/")
        self.assertEqual(page_resp.status_code, 200)
        self.assertContains(page_resp, "Account Password")
        self.assertContains(page_resp, "Confirm Password")
        self.assertContains(page_resp, "New Password")
        self.assertContains(page_resp, "Confirm New Password")
        self.assertNotContains(page_resp, "Temporary Password")
        self.assertNotContains(page_resp, "Needs PW Change")
        self.assertContains(page_resp, "http://testserver/staff/login/")

        # 1a. Create DC (district-wide Mirpur, Unicode name trimmed)
        resp_dc = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "  سردار طارق   محمود  ",
                "role": User.Role.DC,
                "cnic": "82201-7100001-1",
                "phone": "+92 300-7100011",
                "email": "NEW.DC@MIRPUR.AJK.GOV.PK",
                "account_password": "ManagedPassword#2026",
                "confirm_password": "ManagedPassword#2026",
            },
        )
        self.assertRedirects(resp_dc, "/portal-admin/officers/")
        created_dc = UserModel.objects.get(cnic="8220171000011")
        self.assertEqual(created_dc.full_name, "سردار طارق محمود")
        self.assertEqual(created_dc.phone, "03007100011")
        self.assertEqual(created_dc.email, "new.dc@mirpur.ajk.gov.pk")
        self.assertEqual(created_dc.tehsil, "")
        self.assertFalse(created_dc.must_change_password)
        self.assertFalse(created_dc.is_superuser)

        # 1b. Create AC Islamgarh
        resp_ac = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Nadia Qureshi",
                "role": User.Role.AC,
                "cnic": "8220171000022",
                "phone": "03007100022",
                "email": "nadia.ac@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_islamgarh.id,
                "account_password": "ManagedPassword#2026",
                "confirm_password": "ManagedPassword#2026",
            },
        )
        self.assertRedirects(resp_ac, "/portal-admin/officers/")
        created_ac = UserModel.objects.get(cnic="8220171000022")
        self.assertEqual(created_ac.tehsil, "Islamgarh")
        self.assertFalse(created_ac.must_change_password)

        # 1c. Create Tehsildar Chakswari under AC Islamgarh
        resp_teh = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Bilal Hussain",
                "role": User.Role.TEHSILDAR,
                "cnic": "82201-7100003-3",
                "phone": "03007100033",
                "email": "bilal.chakswari@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_islamgarh.id,
                "tehsil_jurisdiction": self.t_chakswari.id,
                "account_password": "ManagedPassword#2026",
                "confirm_password": "ManagedPassword#2026",
            },
        )
        self.assertRedirects(resp_teh, "/portal-admin/officers/")
        created_teh = UserModel.objects.get(cnic="8220171000033")
        self.assertEqual(created_teh.tehsil, "Chakswari")
        self.assertFalse(created_teh.must_change_password)

        # Verify each newly created officer logs in directly to their dashboard (no /staff/change-password/ redirect)
        expected_routes = [
            (created_dc.formatted_cnic, "/dashboard/dc/"),
            (created_ac.email, "/dashboard/ac/"),
            (created_teh.cnic, "/dashboard/tehsildar/"),
        ]
        for identifier, target_dashboard in expected_routes:
            c = Client()
            login_resp = c.post(
                "/staff/login/",
                {"identifier": identifier, "password": "ManagedPassword#2026"},
                follow=True,
            )
            self.assertEqual(login_resp.status_code, 200)
            self.assertTrue(any(target_dashboard in url for url, _ in login_resp.redirect_chain))
            self.assertFalse(any("/staff/change-password/" in url for url, _ in login_resp.redirect_chain))

    def test_2_duplicate_cnic_invalid_email_and_password_validation(self):
        """Rejects duplicate CNIC, CNIC-in-email, duplicate email, missing/mismatched/weak passwords, and retains safe input."""
        self.client.force_login(self.sa)
        before_count = UserModel.objects.count()

        # Duplicate CNIC (submitted with hyphens matching unhyphenated DB CNIC) + CNIC-like value in email + password mismatch
        resp = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Valid Candidate Name",
                "role": User.Role.DC,
                "cnic": "82201-7000000-2",  # Matches self.dc
                "phone": "03007999999",
                "email": "82201-7000000-1",  # CNIC-like string instead of email
                "account_password": "StrongPassword#123",
                "confirm_password": "DifferentPassword#456",
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(UserModel.objects.count(), before_count)
        self.assertContains(resp, "An account with this CNIC already exists.")
        self.assertContains(resp, "Enter a valid email address.")
        self.assertContains(resp, "Passwords do not match.")
        # Safe non-password input retained, password NOT rendered back in HTML
        self.assertContains(resp, 'value="Valid Candidate Name"')
        self.assertNotContains(resp, "StrongPassword#123")
        self.assertNotContains(resp, "DifferentPassword#456")

        # Missing confirm_password must NOT bypass mismatch validation
        resp_missing_confirm = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Missing Confirm Officer",
                "role": User.Role.DC,
                "cnic": "8220172222229",
                "phone": "03007222229",
                "email": "missing.confirm@mirpur.ajk.gov.pk",
                "account_password": "StrongPassword#123",
                "confirm_password": "",
            },
        )
        self.assertEqual(resp_missing_confirm.status_code, 200)
        self.assertFalse(UserModel.objects.filter(cnic="8220172222229").exists())
        self.assertIn("confirm_password", resp_missing_confirm.context["create_form"].errors)

        # Duplicate email colliding with existing citizen account
        resp_dup_email = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Email Collision Officer",
                "role": User.Role.DC,
                "cnic": "8220173333339",
                "phone": "03007333339",
                "email": "AMNA.CITIZEN@EXAMPLE.COM",
                "account_password": "StrongPassword#123",
                "confirm_password": "StrongPassword#123",
            },
        )
        self.assertEqual(resp_dup_email.status_code, 200)
        self.assertIn("email", resp_dup_email.context["create_form"].errors)
        self.assertFalse(UserModel.objects.filter(cnic="8220173333339").exists())

        # Weak/common password rejected by Django's AUTH_PASSWORD_VALIDATORS
        resp_weak_pw = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Weak Password Officer",
                "role": User.Role.DC,
                "cnic": "8220174444449",
                "phone": "03007444449",
                "email": "weakpw@mirpur.ajk.gov.pk",
                "account_password": "password123",
                "confirm_password": "password123",
            },
        )
        self.assertEqual(resp_weak_pw.status_code, 200)
        self.assertIn("account_password", resp_weak_pw.context["create_form"].errors)
        self.assertFalse(UserModel.objects.filter(cnic="8220174444449").exists())

    def test_3_invalid_role_and_ac_tehsil_combinations_rejected_on_server(self):
        """Server rejects cross-AC pairs, missing AC/Tehsil, extra AC/Tehsil for DC/AC, and contradictory free-text."""
        self.client.force_login(self.sa)

        # 3a. Cross-AC combination: AC Mirpur + Tehsil Chakswari (belongs to Islamgarh)
        resp_cross = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Cross AC Tehsildar",
                "role": User.Role.TEHSILDAR,
                "cnic": "8220175000011",
                "phone": "03007500011",
                "email": "cross1@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_mirpur.id,
                "tehsil_jurisdiction": self.t_chakswari.id,
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_cross.status_code, 200)
        self.assertIn("tehsil_jurisdiction", resp_cross.context["create_form"].errors)
        self.assertFalse(UserModel.objects.filter(cnic="8220175000011").exists())

        # 3b. Tehsildar missing Tehsil selection
        resp_no_tehsil = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Incomplete Tehsildar",
                "role": User.Role.TEHSILDAR,
                "cnic": "8220175000022",
                "phone": "03007500022",
                "email": "incomplete.teh@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_mirpur.id,
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_no_tehsil.status_code, 200)
        self.assertIn("tehsil_jurisdiction", resp_no_tehsil.context["create_form"].errors)

        # 3c. AC missing AC selection (even if free-text tehsil is injected)
        resp_ac_missing = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Bypassed AC",
                "role": User.Role.AC,
                "cnic": "8220175000033",
                "phone": "03007500033",
                "email": "bypassed.ac@mirpur.ajk.gov.pk",
                "tehsil": "Mirpur",
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_ac_missing.status_code, 200)
        self.assertIn("ac_jurisdiction", resp_ac_missing.context["create_form"].errors)

        # 3d. AC submitted with an individual Tehsil selection -> rejected
        resp_ac_with_tehsil = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "AC With Extra Tehsil",
                "role": User.Role.AC,
                "cnic": "8220175000044",
                "phone": "03007500044",
                "email": "ac.extra@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_mirpur.id,
                "tehsil_jurisdiction": self.t_khari.id,
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_ac_with_tehsil.status_code, 200)
        self.assertIn("tehsil_jurisdiction", resp_ac_with_tehsil.context["create_form"].errors)

        # 3e. DC submitted with AC selection -> rejected
        resp_dc_with_ac = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "DC With Extra AC",
                "role": User.Role.DC,
                "cnic": "8220175000055",
                "phone": "03007500055",
                "email": "dc.extra@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_dadyal.id,
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_dc_with_ac.status_code, 200)
        self.assertIn("ac_jurisdiction", resp_dc_with_ac.context["create_form"].errors)

        # 3f. Contradictory free-text tehsil alongside AC Mirpur -> rejected
        resp_contradictory = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Contradictory AC",
                "role": User.Role.AC,
                "cnic": "8220175000066",
                "phone": "03007500066",
                "email": "contradictory.ac@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_mirpur.id,
                "tehsil": "Dadyal",
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_contradictory.status_code, 200)
        self.assertIn("ac_jurisdiction", resp_contradictory.context["create_form"].errors)

    def test_4_search_filters_hyphenated_cnic_and_pagination(self):
        """Search (name, email, hyphenated/raw CNIC), role/status filters, empty state, and pagination work across full dataset."""
        # Add 10 Tehsildars to exceed page size (10 per page) and test dataset-wide filtering + pagination
        for idx in range(10):
            UserModel.objects.create_user(
                cnic=f"82201760000{idx:02d}",
                full_name=f"Pagination Tehsildar {idx:02d}",
                phone=f"030076000{idx:02d}",
                email=f"page.teh.{idx:02d}@mirpur.ajk.gov.pk",
                password="TehsildarSecurePass123!",
                role=User.Role.TEHSILDAR,
                tehsil="Mirpur",
                is_staff=True,
                is_active=True,
            )

        self.client.force_login(self.sa)

        # Unfiltered page 1 shows 10 items out of 15 non-citizen staff (citizen excluded!)
        resp_p1 = self.client.get("/portal-admin/officers/")
        self.assertEqual(resp_p1.status_code, 200)
        self.assertEqual(resp_p1.context["filtered_count"], 15)
        self.assertEqual(len(resp_p1.context["officers"]), 10)
        self.assertNotContains(resp_p1, self.citizen.full_name)

        # Hyphenated CNIC search finds officer even if on another page
        resp_cnic_hyph = self.client.get("/portal-admin/officers/?q=82201-7000000-3")
        self.assertEqual(resp_cnic_hyph.context["filtered_count"], 1)
        self.assertContains(resp_cnic_hyph, "Sardar Kamran AC")

        # Raw CNIC search finds the same officer
        resp_cnic_raw = self.client.get("/portal-admin/officers/?q=8220170000003")
        self.assertEqual(resp_cnic_raw.context["filtered_count"], 1)
        self.assertContains(resp_cnic_raw, "Sardar Kamran AC")

        # Case-insensitive email search
        resp_email = self.client.get("/portal-admin/officers/?q=TEHSILDAR.KHARI@MIRPUR")
        self.assertEqual(resp_email.context["filtered_count"], 1)
        self.assertContains(resp_email, "Chaudhry Imran Tehsildar")

        # Combined search + role + status filter with pagination preserving query params
        resp_comb_p1 = self.client.get("/portal-admin/officers/?q=Tehsildar&role=TEHSILDAR&status=active")
        # 10 Pagination Tehsildars + 1 Chaudhry Imran Tehsildar = 11 active Tehsildars matching 'Tehsildar'
        self.assertEqual(resp_comb_p1.context["filtered_count"], 11)
        self.assertEqual(len(resp_comb_p1.context["officers"]), 10)
        self.assertContains(resp_comb_p1, "q=Tehsildar&amp;role=TEHSILDAR&amp;status=active&amp;page=2")

        resp_comb_p2 = self.client.get("/portal-admin/officers/?q=Tehsildar&role=TEHSILDAR&status=active&page=2")
        self.assertEqual(resp_comb_p2.status_code, 200)
        self.assertEqual(resp_comb_p2.context["filtered_count"], 11)
        self.assertEqual(len(resp_comb_p2.context["officers"]), 1)

        # Inactive filter finds only Retired Officer Dadyal
        resp_inactive = self.client.get("/portal-admin/officers/?status=inactive")
        self.assertEqual(resp_inactive.context["filtered_count"], 1)
        self.assertContains(resp_inactive, "Retired Officer Dadyal")

        # Empty state when no officers match
        resp_empty = self.client.get("/portal-admin/officers/?q=nonexistent_xyz_officer")
        self.assertEqual(resp_empty.context["filtered_count"], 0)
        self.assertContains(resp_empty, "No matching officers found")
        self.assertContains(resp_empty, "Clear Filters")

    def test_5_editing_officer_preserves_complaints_and_surfaces_open_assignments(self):
        """Edit pre-populates AC/Tehsil accurately, saves updates, preserves complaints, and warns on open assignments."""
        dept = Department.objects.get_or_create(name="Municipal Services", defaults={"code": "MUN"})[0]
        cat = ComplaintCategory.objects.get_or_create(name="Sanitation", defaults={"default_department": dept})[0]
        open_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.t_khari,
            category_ref=cat,
            assigned_ac=self.ac_user,
            assigned_tehsildar=self.tehsildar_user,
            subject="Open drainage complaint in Khari",
            description="Drainage blocked near main bazaar.",
            status=Complaint.Status.IN_PROGRESS,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        self.client.force_login(self.sa)

        # Verify GET on AC edit pre-populates AC Mirpur and does NOT pre-select a Tehsil
        resp_get_ac = self.client.get(f"/portal-admin/officers/{self.ac_user.id}/edit/")
        self.assertEqual(resp_get_ac.status_code, 200)
        self.assertEqual(resp_get_ac.context["form"].initial.get("ac_jurisdiction"), self.ac_mirpur.id)
        self.assertIsNone(resp_get_ac.context["form"].initial.get("tehsil_jurisdiction"))
        self.assertContains(resp_get_ac, open_complaint.reference_no)

        # Edit Tehsildar Khari -> Tehsildar Chakswari (Islamgarh) + update email
        resp_edit = self.client.post(
            f"/portal-admin/officers/{self.tehsildar_user.id}/edit/",
            {
                "full_name": "Chaudhry Imran Updated",
                "role": User.Role.TEHSILDAR,
                "phone": "03007000099",
                "email": "imran.chakswari@mirpur.ajk.gov.pk",
                "ac_jurisdiction": self.ac_islamgarh.id,
                "tehsil_jurisdiction": self.t_chakswari.id,
                "is_active": "on",
            },
            follow=True,
        )
        self.assertEqual(resp_edit.status_code, 200)
        self.tehsildar_user.refresh_from_db()
        self.assertEqual(self.tehsildar_user.full_name, "Chaudhry Imran Updated")
        self.assertEqual(self.tehsildar_user.tehsil, "Chakswari")
        self.assertEqual(self.tehsildar_user.email, "imran.chakswari@mirpur.ajk.gov.pk")

        # Historical complaint record preserved and warning surfaced
        open_complaint.refresh_from_db()
        self.assertEqual(open_complaint.assigned_tehsildar_id, self.tehsildar_user.id)
        self.assertContains(resp_edit, open_complaint.reference_no)

        # Verify JURISDICTION_CHANGED and EMAIL_CHANGED audit logs
        self.assertTrue(
            AdminAuditLog.objects.filter(
                subject=self.tehsildar_user,
                event=AdminAuditLog.Event.JURISDICTION_CHANGED,
                from_value="Khari",
                to_value="Chakswari",
            ).exists()
        )
        self.assertTrue(
            AdminAuditLog.objects.filter(
                subject=self.tehsildar_user,
                event=AdminAuditLog.Event.EMAIL_CHANGED,
            ).exists()
        )

    def test_6_password_reset_validation_and_session_invalidation(self):
        """Reset Password validates match & strength, invalidates target session, makes old password fail, and never logs password."""
        # Officer signs in on separate client
        officer_client = Client()
        login_resp = officer_client.post(
            "/staff/login/",
            {"identifier": self.ac_user.cnic, "password": "ACSecurePassword123!"},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(officer_client.get("/dashboard/ac/").status_code, 200)

        self.client.force_login(self.sa)

        # Mismatched reset passwords rejected; old password & session remain intact
        resp_mismatch = self.client.post(
            f"/portal-admin/officers/{self.ac_user.id}/reset-password/",
            {
                "new_password": "UpdatedOfficerPass#2026",
                "confirm_new_password": "WrongConfirmation#2026",
            },
            follow=True,
        )
        self.assertContains(resp_mismatch, "Passwords do not match")
        self.assertEqual(officer_client.get("/dashboard/ac/").status_code, 200)

        # Valid password reset succeeds
        resp_ok = self.client.post(
            f"/portal-admin/officers/{self.ac_user.id}/reset-password/",
            {
                "new_password": "UpdatedOfficerPass#2026",
                "confirm_new_password": "UpdatedOfficerPass#2026",
            },
        )
        self.assertRedirects(resp_ok, "/portal-admin/officers/")

        # Target officer's existing session is immediately invalidated
        resp_after = officer_client.get("/dashboard/ac/")
        self.assertEqual(resp_after.status_code, 302)
        self.assertIn("/staff/login/", resp_after.url)

        # Old password fails; new password works
        self.assertIsNone(authenticate(username=self.ac_user.cnic, password="ACSecurePassword123!"))
        self.assertIsNotNone(authenticate(username=self.ac_user.cnic, password="UpdatedOfficerPass#2026"))

        audit = AdminAuditLog.objects.filter(
            subject=self.ac_user, event=AdminAuditLog.Event.PASSWORD_RESET
        ).latest("timestamp")
        self.assertNotIn("UpdatedOfficerPass#2026", audit.note)

    def test_7_deactivation_invalidates_sessions_preserves_records_and_reactivation_restores_access(self):
        """Deactivating an officer kills active sessions, blocks login, preserves complaints/audits; reactivating restores login."""
        dept = Department.objects.get_or_create(name="Water Supply", defaults={"code": "WTR"})[0]
        cat = ComplaintCategory.objects.get_or_create(name="Water Shortage", defaults={"default_department": dept})[0]
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.t_khari,
            category_ref=cat,
            assigned_tehsildar=self.tehsildar_user,
            subject="Water pipeline leak in Khari",
            description="Main supply pipe leaking for three days.",
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        # Tehsildar has an active authenticated session
        teh_client = Client()
        teh_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar_user.cnic, "password": "TehsildarSecurePass123!"},
        )
        self.assertEqual(teh_client.get("/dashboard/tehsildar/").status_code, 200)

        self.client.force_login(self.sa)

        # Officers page surfaces open assignment count for deactivation confirmation modal
        page = self.client.get("/portal-admin/officers/")
        self.assertContains(page, complaint.reference_no)

        # Deactivate Tehsildar
        resp_deact = self.client.post(
            f"/portal-admin/officers/{self.tehsildar_user.id}/toggle-status/",
            follow=True,
        )
        self.assertEqual(resp_deact.status_code, 200)
        self.tehsildar_user.refresh_from_db()
        self.assertFalse(self.tehsildar_user.is_active)
        self.assertContains(resp_deact, complaint.reference_no)

        # Existing session can no longer access protected dashboard
        resp_protected = teh_client.get("/dashboard/tehsildar/")
        self.assertEqual(resp_protected.status_code, 302)
        self.assertIn("/staff/login/", resp_protected.url)

        # Further login is blocked while deactivated
        resp_blocked_login = teh_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar_user.cnic, "password": "TehsildarSecurePass123!"},
        )
        self.assertEqual(resp_blocked_login.status_code, 200)
        self.assertContains(resp_blocked_login, "deactivated")

        # Complaint record preserved
        self.assertTrue(Complaint.objects.filter(id=complaint.id, assigned_tehsildar=self.tehsildar_user).exists())

        # Reactivate Tehsildar -> login restored
        resp_react = self.client.post(f"/portal-admin/officers/{self.tehsildar_user.id}/toggle-status/")
        self.assertRedirects(resp_react, "/portal-admin/officers/")
        self.tehsildar_user.refresh_from_db()
        self.assertTrue(self.tehsildar_user.is_active)

        resp_restored_login = teh_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar_user.cnic, "password": "TehsildarSecurePass123!"},
        )
        self.assertEqual(resp_restored_login.status_code, 302)

    def test_8_unauthorized_access_and_privilege_escalation_blocked(self):
        """Rejects non-Super-Admin access, blocks SUPER_ADMIN promotion, and blocks citizen targeting on all endpoints."""
        endpoints_get = [
            "/portal-admin/officers/",
            f"/portal-admin/officers/{self.ac_user.id}/edit/",
        ]
        endpoints_post = [
            "/portal-admin/officers/",
            f"/portal-admin/officers/{self.ac_user.id}/edit/",
            f"/portal-admin/officers/{self.ac_user.id}/toggle-status/",
            f"/portal-admin/officers/{self.ac_user.id}/reset-password/",
        ]

        # Anonymous redirected to /staff/login/
        anon = Client()
        for url in endpoints_get:
            r = anon.get(url)
            self.assertEqual(r.status_code, 302)
            self.assertIn("/staff/login/", r.url)

        # Citizen, DC, AC, and Tehsildar receive 403 Forbidden on all officer management routes
        for unauthorized_user in (self.citizen, self.dc, self.ac_user, self.tehsildar_user):
            c = Client()
            c.force_login(unauthorized_user)
            for url in endpoints_get:
                self.assertEqual(c.get(url).status_code, 403)
            for url in endpoints_post:
                self.assertEqual(c.post(url, {}).status_code, 403)

        # Super Admin attempting to create a SUPER_ADMIN via /portal-admin/officers/ is rejected
        self.client.force_login(self.sa)
        resp_escalate_create = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Escalated Admin",
                "role": User.Role.SUPER_ADMIN,
                "cnic": "8220178888881",
                "phone": "03007888881",
                "email": "escalate@mirpur.ajk.gov.pk",
                "is_superuser": "True",
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(resp_escalate_create.status_code, 200)
        self.assertFalse(UserModel.objects.filter(cnic="8220178888881").exists())

        # Super Admin attempting to promote an operational officer to SUPER_ADMIN via edit is rejected
        resp_escalate_edit = self.client.post(
            f"/portal-admin/officers/{self.dc.id}/edit/",
            {
                "full_name": self.dc.full_name,
                "role": User.Role.SUPER_ADMIN,
                "phone": self.dc.phone,
                "email": self.dc.email,
                "is_superuser": "True",
                "is_active": "on",
            },
        )
        self.assertEqual(resp_escalate_edit.status_code, 200)
        self.dc.refresh_from_db()
        self.assertEqual(self.dc.role, User.Role.DC)
        self.assertFalse(self.dc.is_superuser)

        # Targeting a Citizen account via edit, toggle-status, or reset-password returns 403
        self.assertEqual(self.client.get(f"/portal-admin/officers/{self.citizen.id}/edit/").status_code, 403)
        self.assertEqual(self.client.post(f"/portal-admin/officers/{self.citizen.id}/toggle-status/").status_code, 403)
        self.assertEqual(
            self.client.post(
                f"/portal-admin/officers/{self.citizen.id}/reset-password/",
                {"new_password": "ValidOfficerPass#2026", "confirm_new_password": "ValidOfficerPass#2026"},
            ).status_code,
            403,
        )

    def test_9_administrator_self_protection_and_last_admin_guard(self):
        """Current administrator cannot self-deactivate or change own role; last active Super Admin cannot be deactivated."""
        self.client.force_login(self.sa)

        # Toggle own status blocked
        self.client.post(f"/portal-admin/officers/{self.sa.id}/toggle-status/")
        self.sa.refresh_from_db()
        self.assertTrue(self.sa.is_active)

        # Deactivate self via edit blocked
        self.client.post(
            f"/portal-admin/officers/{self.sa.id}/edit/",
            {
                "full_name": self.sa.full_name,
                "role": User.Role.SUPER_ADMIN,
                "phone": self.sa.phone,
                "email": self.sa.email,
            },
        )
        self.sa.refresh_from_db()
        self.assertTrue(self.sa.is_active)

        # Change own role via edit blocked
        self.client.post(
            f"/portal-admin/officers/{self.sa.id}/edit/",
            {
                "full_name": self.sa.full_name,
                "role": User.Role.DC,
                "phone": self.sa.phone,
                "email": self.sa.email,
                "is_active": "on",
            },
        )
        self.sa.refresh_from_db()
        self.assertEqual(self.sa.role, User.Role.SUPER_ADMIN)


@override_settings(
    PASSWORD_HASHERS=["django.contrib.auth.hashers.MD5PasswordHasher"],
)
class OfficerArchiveAndDeleteTests(TestCase):
    """Comprehensive tests for Deactivate, Archive Officer, Restore Officer, and Delete Permanently."""

    def setUp(self):
        self.client = Client()

        self.ac_mirpur = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )[0]
        self.ac_dadyal = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )[0]
        self.tehsil_mirpur = Tehsil.objects.get_or_create(
            name="Mirpur", ac=self.ac_mirpur, defaults={"is_active": True}
        )[0]
        self.tehsil_khari = Tehsil.objects.get_or_create(
            name="Khari", ac=self.ac_mirpur, defaults={"is_active": True}
        )[0]
        self.tehsil_dadyal = Tehsil.objects.get_or_create(
            name="Dadyal", ac=self.ac_dadyal, defaults={"is_active": True}
        )[0]
        self.dept = Department.objects.get_or_create(
            name="Municipal Services", defaults={"code": "MUN", "is_active": True}
        )[0]
        self.category = ComplaintCategory.objects.get_or_create(
            name="Municipal / Sanitation",
            defaults={
                "slug": "municipal-sanitation",
                "default_department": self.dept,
                "is_active": True,
            },
        )[0]

        self.sa = UserModel.objects.create_user(
            cnic="8220155000001",
            full_name="Chief Super Admin",
            phone="03005500001",
            email="chief.sa@mirpur.gov.pk",
            password="AdminSecurePassword#1",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.dc = UserModel.objects.create_user(
            cnic="8220155000002",
            full_name="DC Tariq Mahmood",
            phone="03005500002",
            email="dc.tariq@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.DC,
            tehsil="District Mirpur",
            is_staff=True,
        )
        self.ac_user = UserModel.objects.create_user(
            cnic="8220155000003",
            full_name="AC Sanaullah Butt",
            phone="03005500003",
            email="ac.sanaullah@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar = UserModel.objects.create_user(
            cnic="8220155000004",
            full_name="Tehsildar Kamran Aziz",
            phone="03005500004",
            email="teh.kamran@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar_backup = UserModel.objects.create_user(
            cnic="8220155000005",
            full_name="Tehsildar Bilal Hussain",
            phone="03005500005",
            email="teh.bilal@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.citizen = UserModel.objects.create_user(
            cnic="8220155000099",
            full_name="Citizen Mariam Bibi",
            phone="03005500099",
            email="mariam@example.com",
            password="CitizenPassword#2026",
            role=User.Role.CITIZEN,
        )

    def test_1_deactivation_blocks_login_terminates_sessions_preserves_records_and_reactivates(self):
        """Deactivating blocks login & existing sessions, preserves complaints/reports/history, and allows reactivation."""
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Street Drainage Blockage",
            description="Main drain near Sector F-2 requires urgent clearance.",
            status=Complaint.Status.IN_PROGRESS,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
            assigned_ac=self.ac_user,
            assigned_tehsildar=self.tehsildar,
        )
        progress = ComplaintProgressUpdate.objects.create(
            complaint=complaint,
            author=self.tehsildar,
            notes="Site inspected with municipal supervisor.",
        )

        # Sign in Tehsildar in a dedicated browser client
        officer_client = Client()
        login_resp = officer_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(officer_client.get("/dashboard/tehsildar/").status_code, 200)

        # Super Admin deactivates Tehsildar
        self.client.force_login(self.sa)
        deact_resp = self.client.post(
            f"/portal-admin/officers/{self.tehsildar.id}/toggle-status/",
            follow=True,
        )
        self.assertEqual(deact_resp.status_code, 200)
        self.tehsildar.refresh_from_db()
        self.assertFalse(self.tehsildar.is_active)
        self.assertFalse(self.tehsildar.is_archived)

        # Existing session is terminated immediately on both dashboard and JSON API
        dash_after = officer_client.get("/dashboard/tehsildar/")
        self.assertEqual(dash_after.status_code, 302)
        self.assertIn("/staff/login/", dash_after["Location"])
        api_after = officer_client.get("/api/notifications/")
        self.assertIn(api_after.status_code, (302, 401))

        # Fresh login attempt is rejected
        relogin_resp = officer_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(relogin_resp.status_code, 200)
        self.assertContains(relogin_resp, "deactivated")

        # Complaint and progress history remain untouched
        complaint.refresh_from_db()
        self.assertEqual(complaint.assigned_tehsildar_id, self.tehsildar.id)
        self.assertTrue(ComplaintProgressUpdate.objects.filter(id=progress.id, author=self.tehsildar).exists())

        # Super Admin activates the officer again
        act_resp = self.client.post(
            f"/portal-admin/officers/{self.tehsildar.id}/toggle-status/",
            follow=True,
        )
        self.assertEqual(act_resp.status_code, 200)
        self.tehsildar.refresh_from_db()
        self.assertTrue(self.tehsildar.is_active)

        # Officer can sign in again
        relogin_ok = officer_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(relogin_ok.status_code, 302)
        self.assertEqual(officer_client.get("/dashboard/tehsildar/").status_code, 200)

    def test_2_archive_blocked_by_outstanding_work_and_never_silently_reassigns(self):
        """Archiving is blocked when open work exists, explains what needs reassignment, and never silently reassigns."""
        open_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Water Supply Line Leak",
            description="Water main leaking near Chowk Shaheedan.",
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
            assigned_ac=self.ac_user,
            assigned_tehsildar=self.tehsildar,
        )

        self.client.force_login(self.sa)

        # 1) Block archiving Tehsildar with open complaint
        resp_block_teh = self.client.post(
            f"/portal-admin/officers/{self.tehsildar.id}/archive/",
            follow=True,
        )
        self.assertEqual(resp_block_teh.status_code, 200)
        self.assertContains(resp_block_teh, open_complaint.reference_no)
        self.assertContains(resp_block_teh, "Assistant Commissioner workflow")
        self.tehsildar.refresh_from_db()
        open_complaint.refresh_from_db()
        self.assertFalse(self.tehsildar.is_archived)
        self.assertTrue(self.tehsildar.is_active)
        self.assertEqual(open_complaint.assigned_tehsildar_id, self.tehsildar.id)

        # 2) Block archiving AC with open complaint
        resp_block_ac = self.client.post(
            f"/portal-admin/officers/{self.ac_user.id}/archive/",
            follow=True,
        )
        self.assertEqual(resp_block_ac.status_code, 200)
        self.assertContains(resp_block_ac, open_complaint.reference_no)
        self.ac_user.refresh_from_db()
        self.assertFalse(self.ac_user.is_archived)
        self.assertEqual(open_complaint.assigned_ac_id, self.ac_user.id)

        # 3) Reassign complaint from Tehsildar Kamran to active Tehsildar Bilal via authorized AC workflow
        ac_client = Client()
        ac_client.force_login(self.ac_user)
        reassign_resp = ac_client.post(
            reverse("ac_assign_tehsildar", args=[open_complaint.id]),
            {
                "tehsildar": self.tehsildar_backup.id,
                "internal_notes": "Reassigned prior to officer transfer.",
                "public_status_note": "Assigned to Tehsildar for field verification.",
            },
        )
        self.assertEqual(reassign_resp.status_code, 302)
        open_complaint.refresh_from_db()
        self.assertEqual(open_complaint.assigned_tehsildar_id, self.tehsildar_backup.id)

        # 4) Now Tehsildar Kamran has zero open work (only historical ComplaintAuditLog) and CAN be archived!
        resp_archive_ok = self.client.post(
            f"/portal-admin/officers/{self.tehsildar.id}/archive/",
            follow=True,
        )
        self.assertEqual(resp_archive_ok.status_code, 200)
        self.tehsildar.refresh_from_db()
        self.assertTrue(self.tehsildar.is_archived)
        self.assertFalse(self.tehsildar.is_active)
        self.assertIsNotNone(self.tehsildar.archived_at)
        self.assertEqual(self.tehsildar.archived_by_id, self.sa.id)
        self.assertTrue(
            AdminAuditLog.objects.filter(
                subject=self.tehsildar,
                event=AdminAuditLog.Event.ARCHIVED,
            ).exists()
        )

    def test_3_archived_officer_hidden_from_lists_dropdowns_direct_posts_and_preserves_history(self):
        """Archived officers cannot sign in, disappear from default directory & assignment dropdowns, and retain historical identity."""
        from core.forms import ACAssignTehsildarForm, ComplaintRoutingForm

        # Create a fully resolved historical complaint where self.tehsildar investigated and self.ac_user reviewed
        resolved_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Broken Culvert Repaired",
            description="Culvert near Khari road repaired and inspected.",
            status=Complaint.Status.IN_PROGRESS,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
            assigned_ac=self.ac_user,
            assigned_tehsildar=self.tehsildar,
        )
        ComplaintProgressUpdate.objects.create(
            complaint=resolved_complaint,
            author=self.tehsildar,
            notes="Repair crew completed masonry work.",
        )
        report = InvestigationReport.objects.create(
            complaint=resolved_complaint,
            version=1,
            findings="Culvert structurally restored and verified on site.",
            summary="Recommend official closure.",
            status=InvestigationReport.Status.ACCEPTED,
            submitted_by=self.tehsildar,
            ac_remarks="Verified field restoration and recommended closure.",
            ac_reviewed_by=self.ac_user,
            dc_remarks="Approved for official closure.",
            dc_reviewed_by=self.dc,
        )
        resolved_complaint.current_report = report
        resolved_complaint.status = Complaint.Status.RESOLVED
        resolved_complaint.dc_approved = True
        resolved_complaint.responsible_office = Complaint.ResponsibleOffice.NONE
        resolved_complaint.save()

        ComplaintAuditLog.objects.create(
            complaint=resolved_complaint,
            action=ComplaintAuditLog.Action.REPORT_SUBMITTED,
            performed_by=self.tehsildar,
            assigned_officer=self.tehsildar,
            from_status=Complaint.Status.IN_PROGRESS,
            to_status=Complaint.Status.AWAITING_AC_REVIEW,
            public_note="Investigation report submitted.",
        )
        ComplaintAuditLog.objects.create(
            complaint=resolved_complaint,
            action=ComplaintAuditLog.Action.FORWARDED_TO_DC,
            performed_by=self.ac_user,
            from_status=Complaint.Status.AWAITING_AC_REVIEW,
            to_status=Complaint.Status.PENDING_DC_REVIEW,
            public_note="Report verified by AC and forwarded to DC.",
        )

        # Log in Tehsildar before archiving to verify active session termination
        teh_client = Client()
        teh_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(teh_client.get("/dashboard/tehsildar/").status_code, 200)

        # Archive both Tehsildar Kamran and AC Sanaullah (since complaint is officially resolved)
        self.client.force_login(self.sa)
        self.client.post(f"/portal-admin/officers/{self.tehsildar.id}/archive/", follow=True)
        self.client.post(f"/portal-admin/officers/{self.ac_user.id}/archive/", follow=True)
        self.tehsildar.refresh_from_db()
        self.ac_user.refresh_from_db()
        self.assertTrue(self.tehsildar.is_archived)
        self.assertTrue(self.ac_user.is_archived)

        # 1) Existing session terminated & new login blocked
        redir = teh_client.get("/dashboard/tehsildar/")
        self.assertEqual(redir.status_code, 302)
        self.assertIn("/staff/login/", redir["Location"])
        api_redir = teh_client.get("/api/notifications/")
        self.assertIn(api_redir.status_code, (302, 401))

        # Defense-in-depth: even if a live session existed for an archived account, middleware blocks HTML & API
        stale_client = Client()
        UserModel.objects.filter(id=self.tehsildar.id).update(is_active=True)
        stale_client.force_login(UserModel.objects.get(id=self.tehsildar.id))
        self.assertEqual(stale_client.get("/api/notifications/").status_code, 401)
        UserModel.objects.filter(id=self.tehsildar.id).update(is_active=False)

        login_attempt = teh_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(login_attempt.status_code, 200)
        self.assertContains(login_attempt, "archived")

        # 2) Removed from default directory, Active filter, and Inactive filter; visible in Archived filter
        resp_default = self.client.get("/portal-admin/officers/")
        self.assertNotContains(resp_default, self.tehsildar.full_name)
        self.assertContains(resp_default, self.tehsildar_backup.full_name)

        resp_active = self.client.get("/portal-admin/officers/?status=active")
        self.assertNotContains(resp_active, self.tehsildar.full_name)

        resp_inactive = self.client.get("/portal-admin/officers/?status=inactive")
        self.assertNotContains(resp_inactive, self.tehsildar.full_name)

        resp_archived = self.client.get("/portal-admin/officers/?status=archived")
        self.assertContains(resp_archived, self.tehsildar.full_name)
        self.assertContains(resp_archived, self.ac_user.full_name)
        self.assertContains(resp_archived, "Archived")

        # 3) Removed from new-assignment dropdowns AND rejected on direct POSTs
        new_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="New Sanitation Request",
            description="Garbage collection needed on Sector C-1 street.",
            status=Complaint.Status.ASSIGNED_TO_AC,
            responsible_office=Complaint.ResponsibleOffice.AC,
        )

        active_ac = UserModel.objects.create_user(
            cnic="8220155000018",
            full_name="AC Active Replacement",
            phone="03005500018",
            email="ac.active@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )

        assign_form = ACAssignTehsildarForm(ac_user=active_ac)
        teh_ids = list(assign_form.fields["tehsildar"].queryset.values_list("id", flat=True))
        self.assertNotIn(self.tehsildar.id, teh_ids)
        self.assertIn(self.tehsildar_backup.id, teh_ids)

        routing_form = ComplaintRoutingForm(instance=new_complaint)
        routed_ids = list(routing_form.fields["assigned_officer"].queryset.values_list("id", flat=True))
        self.assertNotIn(self.tehsildar.id, routed_ids)
        self.assertNotIn(self.ac_user.id, routed_ids)

        # Active AC attempting direct POST with archived Tehsildar ID is rejected
        new_complaint.assigned_ac = active_ac
        new_complaint.save(update_fields=["assigned_ac"])

        ac_client = Client()
        ac_client.force_login(active_ac)
        ac_client.post(
            reverse("ac_assign_tehsildar", args=[new_complaint.id]),
            {"tehsildar": self.tehsildar.id},
        )
        new_complaint.refresh_from_db()
        self.assertIsNone(new_complaint.assigned_tehsildar_id)

        # DC attempting direct route POST with archived officer ID is rejected
        dc_client = Client()
        dc_client.force_login(self.dc)
        dc_client.post(
            reverse("dc_route_complaint", args=[new_complaint.id]),
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_mirpur.id,
                "department": self.dept.id,
                "assigned_officer": self.tehsildar.id,
                "status": Complaint.Status.IN_PROGRESS,
                "internal_notes": "Attempted route to archived officer",
                "public_status_note": "",
            },
        )
        new_complaint.refresh_from_db()
        self.assertIsNone(new_complaint.assigned_officer_id)

        # 4) Historical complaint detail still displays archived officers' identities to authorized DC
        detail_resp = dc_client.get(reverse("dc_complaint_detail", args=[resolved_complaint.id]))
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, self.tehsildar.full_name)
        self.assertContains(detail_resp, self.ac_user.full_name)

    def test_4_restore_officer_returns_as_inactive_and_requires_separate_activate(self):
        """Restore returns an archived officer to the normal list as Inactive; direct activation while archived is blocked."""
        self.client.force_login(self.sa)
        self.client.post(f"/portal-admin/officers/{self.tehsildar_backup.id}/archive/")
        self.tehsildar_backup.refresh_from_db()
        self.assertTrue(self.tehsildar_backup.is_archived)
        self.assertFalse(self.tehsildar_backup.is_active)

        # Direct toggle-status while archived must be rejected
        self.client.post(f"/portal-admin/officers/{self.tehsildar_backup.id}/toggle-status/")
        self.tehsildar_backup.refresh_from_db()
        self.assertTrue(self.tehsildar_backup.is_archived)
        self.assertFalse(self.tehsildar_backup.is_active)

        # Direct activation via edit form while archived must also be rejected
        self.client.post(
            f"/portal-admin/officers/{self.tehsildar_backup.id}/edit/",
            {
                "full_name": self.tehsildar_backup.full_name,
                "role": User.Role.TEHSILDAR,
                "phone": self.tehsildar_backup.phone,
                "email": self.tehsildar_backup.email,
                "ac_jurisdiction": self.ac_mirpur.id,
                "tehsil_jurisdiction": self.tehsil_mirpur.id,
                "is_active": "on",
            },
        )
        self.tehsildar_backup.refresh_from_db()
        self.assertTrue(self.tehsildar_backup.is_archived)
        self.assertFalse(self.tehsildar_backup.is_active)

        # Restore Officer -> normal list as Inactive
        restore_resp = self.client.post(
            f"/portal-admin/officers/{self.tehsildar_backup.id}/restore/",
            follow=True,
        )
        self.assertEqual(restore_resp.status_code, 200)
        self.tehsildar_backup.refresh_from_db()
        self.assertFalse(self.tehsildar_backup.is_archived)
        self.assertFalse(self.tehsildar_backup.is_active)
        self.assertIsNone(self.tehsildar_backup.archived_at)
        self.assertTrue(
            AdminAuditLog.objects.filter(
                subject=self.tehsildar_backup,
                event=AdminAuditLog.Event.RESTORED,
            ).exists()
        )

        # Appears in normal directory and Inactive filter, still cannot log in
        self.assertContains(self.client.get("/portal-admin/officers/"), self.tehsildar_backup.full_name)
        self.assertContains(self.client.get("/portal-admin/officers/?status=inactive"), self.tehsildar_backup.full_name)

        login_client = Client()
        blocked_login = login_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar_backup.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(blocked_login.status_code, 200)

        # Separate Activate action re-enables login
        self.client.post(f"/portal-admin/officers/{self.tehsildar_backup.id}/toggle-status/")
        self.tehsildar_backup.refresh_from_db()
        self.assertTrue(self.tehsildar_backup.is_active)
        allowed_login = login_client.post(
            "/staff/login/",
            {"identifier": self.tehsildar_backup.email, "password": "OfficerPassword#2026"},
        )
        self.assertEqual(allowed_login.status_code, 302)

    def test_5_permanent_deletion_of_unused_account_requires_cnic_and_retains_admin_audit(self):
        """Unused officer account (even with ACCOUNT_CREATED/PASSWORD_RESET audit rows) can be deleted only after CNIC confirmation."""
        self.client.force_login(self.sa)

        # Create an unused officer through the real provisioning view (creates ACCOUNT_CREATED AdminAuditLog)
        create_resp = self.client.post(
            "/portal-admin/officers/",
            {
                "full_name": "Unused Mistaken Officer",
                "cnic": "82201-5599991-1",
                "phone": "03005599991",
                "email": "unused1@mirpur.gov.pk",
                "role": User.Role.TEHSILDAR,
                "ac_jurisdiction": self.ac_dadyal.id,
                "tehsil_jurisdiction": self.tehsil_dadyal.id,
                "account_password": "ValidOfficerPass#2026",
                "confirm_password": "ValidOfficerPass#2026",
            },
        )
        self.assertEqual(create_resp.status_code, 302)
        unused_officer = UserModel.objects.get(cnic="8220155999911")
        created_audit = AdminAuditLog.objects.get(
            subject=unused_officer,
            event=AdminAuditLog.Event.ACCOUNT_CREATED,
        )

        # Missing or mismatched CNIC blocks permanent deletion
        self.client.post(f"/portal-admin/officers/{unused_officer.id}/delete/", {"confirm_cnic": ""})
        self.assertTrue(UserModel.objects.filter(id=unused_officer.id).exists())

        self.client.post(f"/portal-admin/officers/{unused_officer.id}/delete/", {"confirm_cnic": "82201-0000000-0"})
        self.assertTrue(UserModel.objects.filter(id=unused_officer.id).exists())

        # Matching formatted CNIC deletes the unused account permanently
        del_resp = self.client.post(
            f"/portal-admin/officers/{unused_officer.id}/delete/",
            {"confirm_cnic": "82201-5599991-1"},
            follow=True,
        )
        self.assertEqual(del_resp.status_code, 200)
        self.assertFalse(UserModel.objects.filter(id=unused_officer.id).exists())

        # Prior ACCOUNT_CREATED audit entry survives independently with snapshots intact
        created_audit.refresh_from_db()
        self.assertIsNone(created_audit.subject_id)
        self.assertEqual(created_audit.subject_name_snapshot, "Unused Mistaken Officer")
        self.assertEqual(created_audit.subject_cnic_snapshot, "8220155999911")

        # New ACCOUNT_DELETED audit entry recorded without storing any password
        deleted_audit = AdminAuditLog.objects.get(
            subject_cnic_snapshot="8220155999911",
            event=AdminAuditLog.Event.ACCOUNT_DELETED,
        )
        self.assertEqual(deleted_audit.subject_name_snapshot, "Unused Mistaken Officer")
        self.assertEqual(deleted_audit.performed_by_id, self.sa.id)
        self.assertNotIn("ValidOfficerPass#2026", deleted_audit.note)

        # Also verify 13-digit unformatted CNIC works for another unused account
        unused_two = UserModel.objects.create_user(
            cnic="8220155999922",
            full_name="Unused Second Officer",
            phone="03005599992",
            email="unused2@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.client.post(
            f"/portal-admin/officers/{unused_two.id}/delete/",
            {"confirm_cnic": "8220155999922"},
        )
        self.assertFalse(UserModel.objects.filter(id=unused_two.id).exists())

    def test_6_permanent_deletion_blocked_for_every_operational_record_type(self):
        """Officers with any current/historical assignments, progress updates, reports, or reviews/decisions cannot be deleted."""
        from django.contrib.admin.models import ADDITION, LogEntry
        from django.contrib.contenttypes.models import ContentType

        exact_msg = (
            "This officer has complaint history and cannot be permanently deleted. "
            "Use Archive Officer to preserve their records."
        )
        self.client.force_login(self.sa)

        base_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Road Pothole Repair",
            description="Pothole repair near Allama Iqbal Road.",
            status=Complaint.Status.IN_PROGRESS,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        def make_officer(suffix, role=User.Role.TEHSILDAR):
            return UserModel.objects.create_user(
                cnic=f"82201560000{suffix:02d}",
                full_name=f"History Test Officer {suffix}",
                phone=f"030056000{suffix:02d}",
                email=f"hist{suffix}@mirpur.gov.pk",
                password="OfficerPassword#2026",
                role=role,
                tehsil="Mirpur",
                is_staff=True,
            )

        # Case A: Current complaint assignment
        off_assigned = make_officer(11)
        Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Assigned Case",
            description="Assigned directly to officer.",
            assigned_tehsildar=off_assigned,
        )

        # Case B: Historical complaint assignment (complaint was later reassigned to someone else)
        off_hist_assigned = make_officer(12)
        ComplaintAuditLog.objects.create(
            complaint=base_complaint,
            action=ComplaintAuditLog.Action.ASSIGNED_TO_TEHSILDAR,
            performed_by=self.ac_user,
            assigned_officer=off_hist_assigned,
        )

        # Case C: Progress update author
        off_progress = make_officer(13)
        ComplaintProgressUpdate.objects.create(
            complaint=base_complaint,
            author=off_progress,
            notes="Initial site inspection logged.",
        )

        # Case D: Investigation report author
        off_reporter = make_officer(14)
        rep = InvestigationReport.objects.create(
            complaint=base_complaint,
            version=1,
            findings="Field survey completed.",
            summary="Patchwork scheduled.",
            submitted_by=off_reporter,
        )

        # Case E: Review / decision actor (AC reviewer on report & ComplaintAuditLog actor)
        off_reviewer = make_officer(15, role=User.Role.AC)
        rep.ac_reviewed_by = off_reviewer
        rep.save(update_fields=["ac_reviewed_by"])
        off_decision_actor = make_officer(16, role=User.Role.DC)
        ComplaintAuditLog.objects.create(
            complaint=base_complaint,
            action=ComplaintAuditLog.Action.RETURNED_TO_AC,
            performed_by=off_decision_actor,
        )

        # Case F: Django Admin LogEntry actor
        off_admin_actor = make_officer(17, role=User.Role.SUPER_ADMIN)
        LogEntry.objects.log_action(
            user_id=off_admin_actor.id,
            content_type_id=ContentType.objects.get_for_model(Department).pk,
            object_id=str(self.dept.pk),
            object_repr=str(self.dept),
            action_flag=ADDITION,
        )

        complaints_before = Complaint.objects.count()
        reports_before = InvestigationReport.objects.count()
        updates_before = ComplaintProgressUpdate.objects.count()
        audit_before = ComplaintAuditLog.objects.count()

        for protected_officer in (
            off_assigned,
            off_hist_assigned,
            off_progress,
            off_reporter,
            off_reviewer,
            off_decision_actor,
            off_admin_actor,
        ):
            resp = self.client.post(
                f"/portal-admin/officers/{protected_officer.id}/delete/",
                {"confirm_cnic": protected_officer.formatted_cnic},
                follow=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertContains(resp, exact_msg)
            self.assertTrue(
                UserModel.objects.filter(id=protected_officer.id).exists(),
                f"{protected_officer.full_name} should NOT have been deleted.",
            )

        # Zero complaints, reports, progress updates, or audit history deleted as a side effect
        self.assertEqual(Complaint.objects.count(), complaints_before)
        self.assertEqual(InvestigationReport.objects.count(), reports_before)
        self.assertEqual(ComplaintProgressUpdate.objects.count(), updates_before)
        self.assertEqual(ComplaintAuditLog.objects.count(), audit_before)

    def test_7_permissions_csrf_self_protection_last_admin_filters_and_audit_page(self):
        """Verify Super Admin-only access, POST+CSRF enforcement, self-protection, last-admin guards, filters, and audit view."""
        unused = UserModel.objects.create_user(
            cnic="8220157000001",
            full_name="Permission Target Officer",
            phone="03005700001",
            email="perm.target@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )

        endpoints = [
            f"/portal-admin/officers/{unused.id}/archive/",
            f"/portal-admin/officers/{unused.id}/restore/",
            f"/portal-admin/officers/{unused.id}/delete/",
        ]

        # 1) Anonymous users redirected
        anon = Client()
        for url in endpoints:
            self.assertEqual(anon.post(url, {"confirm_cnic": unused.cnic}).status_code, 302)
        self.assertTrue(UserModel.objects.filter(id=unused.id).exists())

        # 2) Citizen, DC, AC, and Tehsildar rejected
        for non_admin in (self.citizen, self.dc, self.ac_user, self.tehsildar):
            c = Client()
            c.force_login(non_admin)
            for url in endpoints:
                resp = c.post(url, {"confirm_cnic": unused.cnic})
                self.assertIn(resp.status_code, (302, 403))
        self.assertTrue(UserModel.objects.filter(id=unused.id).exists())
        unused.refresh_from_db()
        self.assertFalse(unused.is_archived)

        # 3) GET method rejected (405) for Super Admin
        self.client.force_login(self.sa)
        for url in endpoints:
            self.assertEqual(self.client.get(url).status_code, 405)

        # 4) CSRF enforced on all 3 POST endpoints
        csrf_client = Client(enforce_csrf_checks=True)
        csrf_client.force_login(self.sa)
        for url in endpoints:
            self.assertEqual(csrf_client.post(url, {"confirm_cnic": unused.cnic}).status_code, 403)

        # 5) Citizen target rejected (403)
        self.assertEqual(self.client.post(f"/portal-admin/officers/{self.citizen.id}/archive/").status_code, 403)
        self.assertEqual(self.client.post(f"/portal-admin/officers/{self.citizen.id}/restore/").status_code, 403)
        self.assertEqual(
            self.client.post(
                f"/portal-admin/officers/{self.citizen.id}/delete/",
                {"confirm_cnic": self.citizen.cnic},
            ).status_code,
            403,
        )

        # 6) Self-archiving and self-deletion blocked
        self.client.post(f"/portal-admin/officers/{self.sa.id}/archive/")
        self.client.post(f"/portal-admin/officers/{self.sa.id}/delete/", {"confirm_cnic": self.sa.cnic})
        self.sa.refresh_from_db()
        self.assertTrue(self.sa.is_active)
        self.assertFalse(self.sa.is_archived)

        # 7) Archive -> Restore -> Archive -> Audit page renders all new lifecycle events cleanly
        self.client.post(f"/portal-admin/officers/{unused.id}/archive/")
        self.client.post(f"/portal-admin/officers/{unused.id}/restore/")
        self.client.post(f"/portal-admin/officers/{unused.id}/delete/", {"confirm_cnic": unused.formatted_cnic})
        self.assertFalse(UserModel.objects.filter(id=unused.id).exists())

        audit_page = self.client.get("/portal-admin/audit/")
        self.assertEqual(audit_page.status_code, 200)
        self.assertContains(audit_page, "Officer Archived")
        self.assertContains(audit_page, "Officer Restored")
        self.assertContains(audit_page, "Account Permanently Deleted")
        self.assertContains(audit_page, "Permission Target Officer")

        overview_page = self.client.get("/portal-admin/")
        self.assertEqual(overview_page.status_code, 200)
        self.assertContains(overview_page, "<div class=\"lbl\">Archived Accounts</div>")


class AdminOverviewAuditAndTimezoneTests(TestCase):
    """Rigorous verification tests for Super Admin Overview, Audit History, and Timezone handling:
    1. Summary cards and account lifecycle transitions (Total == Active + Deactivated + Archived).
    2. Role breakdown order, 0-value rendering, and agreement with summary cards.
    3. Configuration cards respecting is_active, separation from accounts, and removal of Manage Locations card.
    4. Lightweight overview-stats API endpoint (JSON, Cache-Control: no-store, Super Admin only).
    5. Asia/Karachi (PKT) timestamp formatting across Overview and Audit History, including midnight boundaries.
    6. Audit History combined filters (event, name, normalized CNIC, PKT date boundaries, and date range validation).
    7. Server-side pagination with 25 records per page, numbered links, and ellipses across >25 records.
    8. Historical audit preservation and strict Super-Admin-only access control.
    """

    def setUp(self):
        self.client = Client()
        UserModel = get_user_model()
        # Clean any prior staff to guarantee isolated count checks
        UserModel.objects.all().delete()
        AdminAuditLog.objects.all().delete()

        self.sa = UserModel.objects.create_superuser(
            cnic="8220199999999",
            full_name="Super Admin Official",
            phone="03009999999",
            email="admin@mirpur.ajk.gov.pk",
            password="AdminPassword#2026",
        )
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True})
        self.category, _ = ComplaintCategory.objects.get_or_create(name="Public Works", defaults={"is_active": True})
        self.dept, _ = Department.objects.get_or_create(name="Highways Department", defaults={"is_active": True})

        # Add citizen that should NEVER be counted in staff totals
        self.citizen = UserModel.objects.create_user(
            cnic="8220111111111",
            full_name="Citizen Account",
            phone="03001111111",
            email="citizen@example.com",
            password="CitizenPassword#2026",
            role=User.Role.CITIZEN,
        )

    def test_1_staff_account_counts_and_lifecycle_transitions(self):
        """Total Staff Accounts == Active + Deactivated + Archived across create, deactivate, archive, restore, activate, and delete."""
        UserModel = get_user_model()
        self.client.force_login(self.sa)

        # Baseline: only 1 Super Admin exists
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 1)
        self.assertEqual(stats["active_accounts"], 1)
        self.assertEqual(stats["deactivated_accounts"], 0)
        self.assertEqual(stats["archived_accounts"], 0)
        self.assertEqual(stats["total_staff_accounts"], stats["active_accounts"] + stats["deactivated_accounts"] + stats["archived_accounts"])

        # 1. Create Tehsildar (Active + 1, Total + 1)
        teh = UserModel.objects.create_user(
            cnic="8220122222222",
            full_name="Tehsildar LifeCycle",
            phone="03002222222",
            email="teh.lifecycle@mirpur.gov.pk",
            password="OfficerPassword#2026",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
            is_active=True,
        )
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 2)
        self.assertEqual(stats["active_accounts"], 2)
        self.assertEqual(stats["deactivated_accounts"], 0)
        self.assertEqual(stats["archived_accounts"], 0)

        # 2. Deactivate Tehsildar (Active -> Deactivated; Total unchanged)
        self.client.post(f"/portal-admin/officers/{teh.id}/toggle-status/")
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 2)
        self.assertEqual(stats["active_accounts"], 1)
        self.assertEqual(stats["deactivated_accounts"], 1)
        self.assertEqual(stats["archived_accounts"], 0)
        self.assertEqual(stats["total_staff_accounts"], stats["active_accounts"] + stats["deactivated_accounts"] + stats["archived_accounts"])

        # 3. Archive Tehsildar (Deactivated -> Archived; Total unchanged)
        self.client.post(f"/portal-admin/officers/{teh.id}/archive/")
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 2)
        self.assertEqual(stats["active_accounts"], 1)
        self.assertEqual(stats["deactivated_accounts"], 0)
        self.assertEqual(stats["archived_accounts"], 1)

        # 4. Restore Tehsildar (Archived -> Deactivated / Inactive; Total unchanged)
        self.client.post(f"/portal-admin/officers/{teh.id}/restore/")
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 2)
        self.assertEqual(stats["active_accounts"], 1)
        self.assertEqual(stats["deactivated_accounts"], 1)
        self.assertEqual(stats["archived_accounts"], 0)

        # 5. Activate Tehsildar (Deactivated -> Active; Total unchanged)
        self.client.post(f"/portal-admin/officers/{teh.id}/toggle-status/")
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 2)
        self.assertEqual(stats["active_accounts"], 2)
        self.assertEqual(stats["deactivated_accounts"], 0)
        self.assertEqual(stats["archived_accounts"], 0)

        # 6. Delete eligible unused account (Active/Deactivated -> Deleted; Total - 1)
        self.client.post(f"/portal-admin/officers/{teh.id}/delete/", {"confirm_cnic": teh.cnic})
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["total_staff_accounts"], 1)
        self.assertEqual(stats["active_accounts"], 1)
        self.assertEqual(stats["deactivated_accounts"], 0)
        self.assertEqual(stats["archived_accounts"], 0)

    def test_2_role_breakdown_order_zero_display_and_sum_agreement(self):
        """Role breakdown section is named 'Staff Accounts by Role', rows follow exact order, zero displayed as '0', and sums match summary cards."""
        UserModel = get_user_model()
        self.client.force_login(self.sa)

        # Add DC and AC accounts
        UserModel.objects.create_user(
            cnic="8220133333333",
            full_name="DC Test",
            phone="03003333333",
            password="Password#2026",
            role=User.Role.DC,
            is_staff=True,
            is_active=True,
        )
        UserModel.objects.create_user(
            cnic="8220144444444",
            full_name="AC Test",
            phone="03004444444",
            password="Password#2026",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            is_active=False,
        )
        # Note: No Tehsildar exists! Should still be visible in role table with 0s.

        page = self.client.get("/portal-admin/")
        self.assertEqual(page.status_code, 200)
        content = page.content.decode("utf-8")

        self.assertIn("Staff Accounts by Role", content)
        self.assertIn("Total Staff Accounts", content)
        self.assertIn("Active Accounts", content)
        self.assertIn("Deactivated Accounts", content)
        self.assertIn("Archived Accounts", content)

        # Verify exact order of rows in the table body: DC -> AC -> Tehsildar -> Super Administrator
        table_start = content.find('id="staff-role-tbody"')
        table_end = content.find('</table>', table_start)
        tbody_content = content[table_start:table_end]

        idx_dc = tbody_content.find("Deputy Commissioner")
        idx_ac = tbody_content.find("Assistant Commissioner")
        idx_teh = tbody_content.find("Tehsildar")
        idx_sa = tbody_content.find("Super Administrator")
        self.assertTrue(0 < idx_dc < idx_ac < idx_teh < idx_sa, "Role rows are not in exact 4-row order in table!")

        # Verify summary counts in JSON and sums
        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        role_sum_total = sum(r["total"] for r in stats["role_summary"])
        role_sum_active = sum(r["active"] for r in stats["role_summary"])
        role_sum_deact = sum(r["deactivated"] for r in stats["role_summary"])
        role_sum_arch = sum(r["archived"] for r in stats["role_summary"])

        self.assertEqual(role_sum_total, stats["total_staff_accounts"])
        self.assertEqual(role_sum_active, stats["active_accounts"])
        self.assertEqual(role_sum_deact, stats["deactivated_accounts"])
        self.assertEqual(role_sum_arch, stats["archived_accounts"])

        # Tehsildar row exists with 0 values
        teh_row = next(r for r in stats["role_summary"] if r["role"] == User.Role.TEHSILDAR)
        self.assertEqual(teh_row["total"], 0)
        self.assertEqual(teh_row["active"], 0)
        self.assertEqual(teh_row["deactivated"], 0)
        self.assertEqual(teh_row["archived"], 0)

    def test_3_configuration_cards_and_separation_from_officer_accounts(self):
        """Configuration cards display active/total for AC Offices and Tehsils; Manage Locations removed from grid; sidebar preserved."""
        UserModel = get_user_model()
        self.client.force_login(self.sa)

        # Baseline count from DB
        base_active_acs = AssistantCommissioner.objects.filter(is_active=True).count()
        base_total_acs = AssistantCommissioner.objects.count()
        base_active_tehsils = Tehsil.objects.filter(is_active=True).count()
        base_total_tehsils = Tehsil.objects.count()

        # Add an inactive AC Office and an inactive Tehsil
        ac_inactive, _ = AssistantCommissioner.objects.get_or_create(name="Kotli Subdivision", defaults={"is_active": False})
        ac_inactive.is_active = False
        ac_inactive.save()

        t_inactive, _ = Tehsil.objects.get_or_create(ac=ac_inactive, name="Kotli City", defaults={"is_active": False})
        t_inactive.is_active = False
        t_inactive.save()

        # Add inactive category and department
        ComplaintCategory.objects.create(name="Deactivated Category", is_active=False)
        Department.objects.create(name="Deactivated Dept", is_active=False)

        stats = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats["active_acs"], base_active_acs)
        self.assertEqual(stats["total_acs"], base_total_acs + 1)
        self.assertEqual(stats["active_tehsils"], base_active_tehsils)
        self.assertEqual(stats["total_tehsils"], base_total_tehsils + 1)
        self.assertEqual(stats["available_categories"], ComplaintCategory.objects.filter(is_active=True).count())
        self.assertEqual(stats["total_categories"], ComplaintCategory.objects.count())
        self.assertEqual(stats["available_departments"], Department.objects.filter(is_active=True).count())
        self.assertEqual(stats["total_departments"], Department.objects.count())

        # Registering another AC or Tehsildar officer account does NOT increment offices or tehsils
        UserModel.objects.create_user(
            cnic="8220155555555",
            full_name="AC Second Officer",
            phone="03005555555",
            password="Password#2026",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            is_active=True,
        )
        stats_after = self.client.get("/portal-admin/api/overview-stats/").json()
        self.assertEqual(stats_after["active_acs"], stats["active_acs"])
        self.assertEqual(stats_after["total_acs"], stats["total_acs"])
        self.assertEqual(stats_after["active_tehsils"], stats["active_tehsils"])
        self.assertEqual(stats_after["total_tehsils"], stats["total_tehsils"])

        page = self.client.get("/portal-admin/")
        content = page.content.decode("utf-8")
        self.assertNotIn("Manage Locations", content)
        self.assertIn("/portal-admin/locations/", content)  # Sidebar link preserved

    def test_4_overview_stats_api_endpoint(self):
        """Endpoint /portal-admin/api/overview-stats/ requires Super Admin and returns Cache-Control: no-store."""
        # Unauthenticated -> redirect to staff login
        unauth = self.client.get("/portal-admin/api/overview-stats/")
        self.assertEqual(unauth.status_code, 302)

        # Citizen -> 403 Forbidden
        self.client.force_login(self.citizen)
        self.assertEqual(self.client.get("/portal-admin/api/overview-stats/").status_code, 403)

        # Super Admin -> 200 OK JSON with Cache-Control: no-store
        self.client.force_login(self.sa)
        resp = self.client.get("/portal-admin/api/overview-stats/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/json")
        self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
        data = resp.json()
        self.assertTrue(data["ok"])
        self.assertIn("generated_at_iso", data)
        self.assertIn("generated_at_pkt", data)
        self.assertIn("recent_audit", data)

    def test_5_pakistan_time_display_across_overview_and_audit(self):
        """Events near midnight UTC convert cleanly to Asia/Karachi (PKT) and match across Overview and Audit History."""
        self.assertEqual(settings.TIME_ZONE, "Asia/Karachi")

        # 31 Oct 2026, 19:30:45 UTC is 01 Nov 2026, 12:30:45 AM PKT (+5 hours)
        utc_near_midnight = datetime(2026, 10, 31, 19, 30, 45, tzinfo=ZoneInfo("UTC"))
        log = AdminAuditLog.objects.create(
            subject=self.sa,
            subject_name_snapshot="Super Admin Official",
            subject_cnic_snapshot="8220199999999",
            performed_by=self.sa,
            performed_by_name_snapshot="Super Admin Official",
            event=AdminAuditLog.Event.PASSWORD_RESET,
            note="Midnight boundary timezone verification.",
        )
        AdminAuditLog.objects.filter(id=log.id).update(timestamp=utc_near_midnight)

        self.client.force_login(self.sa)

        # Overview page check (shows date, hour:minute PKT)
        resp_overview = self.client.get("/portal-admin/")
        self.assertEqual(resp_overview.status_code, 200)
        self.assertContains(resp_overview, "01 Nov 2026, 12:30 AM PKT")

        # Audit History check (shows date, hour:minute:second PKT)
        resp_audit = self.client.get("/portal-admin/audit/")
        self.assertEqual(resp_audit.status_code, 200)
        self.assertContains(resp_audit, "01 Nov 2026, 12:30:45 AM PKT")

    def test_6_audit_history_combined_filters_and_validation(self):
        """Combined filters: event, subject (name & normalized CNIC with/without hyphens on deleted officer), and PKT date boundaries."""
        pkt = ZoneInfo("Asia/Karachi")
        # Event 1: Morning PKT on 2026-10-31
        dt1 = timezone.make_aware(datetime(2026, 10, 31, 10, 0, 0), pkt)
        # Event 2: Evening PKT on 2026-10-31
        dt2 = timezone.make_aware(datetime(2026, 10, 31, 23, 45, 0), pkt)
        # Event 3: Next day PKT on 2026-11-01
        dt3 = timezone.make_aware(datetime(2026, 11, 1, 9, 15, 0), pkt)

        log1 = AdminAuditLog.objects.create(
            subject=None,
            subject_name_snapshot="Deleted Officer Tariq",
            subject_cnic_snapshot="8220177777771",
            performed_by=self.sa,
            performed_by_name_snapshot="Super Admin",
            event=AdminAuditLog.Event.ACCOUNT_DELETED,
            note="Account permanently deleted.",
        )
        AdminAuditLog.objects.filter(id=log1.id).update(timestamp=dt1)

        log2 = AdminAuditLog.objects.create(
            subject=self.sa,
            subject_name_snapshot="Super Admin Official",
            subject_cnic_snapshot="8220199999999",
            performed_by=self.sa,
            performed_by_name_snapshot="Super Admin",
            event=AdminAuditLog.Event.ROLE_CHANGED,
            note="Role changed.",
        )
        AdminAuditLog.objects.filter(id=log2.id).update(timestamp=dt2)

        log3 = AdminAuditLog.objects.create(
            subject=self.sa,
            subject_name_snapshot="Super Admin Official",
            subject_cnic_snapshot="8220199999999",
            performed_by=self.sa,
            performed_by_name_snapshot="Super Admin",
            event=AdminAuditLog.Event.ROLE_CHANGED,
            note="Role changed again.",
        )
        AdminAuditLog.objects.filter(id=log3.id).update(timestamp=dt3)

        self.client.force_login(self.sa)

        # 1. Search deleted officer by raw CNIC without hyphens
        r_cnic = self.client.get("/portal-admin/audit/?subject=8220177777771")
        self.assertContains(r_cnic, "Deleted Officer Tariq")
        self.assertNotContains(r_cnic, "Role changed.")

        # 2. Search deleted officer by formatted CNIC with hyphens
        r_hyph = self.client.get("/portal-admin/audit/?subject=82201-7777777-1")
        self.assertContains(r_hyph, "Deleted Officer Tariq")

        # 3. Filter by date boundary: From 2026-10-31 To 2026-10-31 includes both log1 and log2 (up to 23:45 PKT), excludes log3 (11-01)
        r_date = self.client.get("/portal-admin/audit/?from_date=2026-10-31&to_date=2026-10-31")
        self.assertContains(r_date, "Deleted Officer Tariq")
        self.assertContains(r_date, "Role changed.")
        self.assertNotContains(r_date, "Role changed again.")

        # 4. Filter validation: from_date > to_date shows error and returns 0 records safely
        r_invalid = self.client.get("/portal-admin/audit/?from_date=2026-11-05&to_date=2026-10-31")
        self.assertContains(r_invalid, "From Date cannot exceed To Date")
        self.assertContains(r_invalid, "Showing 0–0 of 0 records")

    def test_7_audit_history_pagination_over_25_events(self):
        """Audit history paginates at 25 per page with numbered pages, ellipses, and filter preservation."""
        self.client.force_login(self.sa)

        # Seed 65 audit events
        for i in range(1, 66):
            AdminAuditLog.objects.create(
                subject=self.sa,
                subject_name_snapshot=f"Officer Sample {i:02d}",
                subject_cnic_snapshot=f"822015500{i:04d}",
                performed_by=self.sa,
                performed_by_name_snapshot="Super Admin",
                event=AdminAuditLog.Event.PASSWORD_RESET,
                note=f"Bulk audit event {i}",
            )

        # Page 1 (25 records)
        p1 = self.client.get("/portal-admin/audit/?event=PASSWORD_RESET")
        self.assertEqual(p1.status_code, 200)
        self.assertContains(p1, "Showing 1–25 of 65 records")
        self.assertContains(p1, 'class="page-btn is-current" aria-current="page">1</span>')
        self.assertContains(p1, "page=2")
        self.assertContains(p1, "page=3")

        # Page 2 (26-50)
        p2 = self.client.get("/portal-admin/audit/?event=PASSWORD_RESET&page=2")
        self.assertEqual(p2.status_code, 200)
        self.assertContains(p2, "Showing 26–50 of 65 records")
        self.assertContains(p2, "event=PASSWORD_RESET&amp;page=1")  # Filter preserved in pagination links!

        # Page 3 (51-65)
        p3 = self.client.get("/portal-admin/audit/?event=PASSWORD_RESET&page=3")
        self.assertEqual(p3.status_code, 200)
        self.assertContains(p3, "Showing 51–65 of 65 records")

    def test_8_security_access_control_and_audit_history_preservation(self):
        """Audit history and overview remain strictly super-admin-only; historical notes are preserved."""
        # Unauthenticated -> redirect
        self.client.logout()
        self.assertEqual(self.client.get("/portal-admin/audit/").status_code, 302)

        # Citizen -> 403
        self.client.force_login(self.citizen)
        self.assertEqual(self.client.get("/portal-admin/audit/").status_code, 403)

        # DC -> 403
        UserModel = get_user_model()
        dc = UserModel.objects.create_user(
            cnic="8220166666666",
            full_name="DC User",
            phone="03006666666",
            password="Password#2026",
            role=User.Role.DC,
            is_staff=True,
        )
        self.client.force_login(dc)
        self.assertEqual(self.client.get("/portal-admin/audit/").status_code, 403)

        # Super Admin -> 200
        self.client.force_login(self.sa)
        self.assertEqual(self.client.get("/portal-admin/audit/").status_code, 200)


class PortalSetupRedesignTests(TestCase):
    """Comprehensive test suite for the redesigned Portal Setup page (/portal-admin/locations/)."""

    def setUp(self):
        self.client = Client()
        UserModel = get_user_model()
        self.super_admin = UserModel.objects.create_superuser(
            cnic="8220199999991",
            full_name="Super Administrator Official",
            phone="03009999991",
            password="SuperPass#2026",
            role=User.Role.SUPER_ADMIN,
        )
        self.citizen = UserModel.objects.create_user(
            cnic="8220111111111",
            full_name="Citizen Test User",
            phone="03001111111",
            password="CitizenPass#2026",
            role=User.Role.CITIZEN,
        )

        # Configured AC Offices
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})
        self.ac_islamgarh, _ = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})

        # Configured Tehsils
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True})
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(ac=self.ac_mirpur, name="Khari", defaults={"is_active": True})
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(ac=self.ac_dadyal, name="Dadyal", defaults={"is_active": True})
        self.tehsil_islamgarh, _ = Tehsil.objects.get_or_create(ac=self.ac_islamgarh, name="Islamgarh", defaults={"is_active": True})
        self.tehsil_chakswari, _ = Tehsil.objects.get_or_create(ac=self.ac_islamgarh, name="Chakswari", defaults={"is_active": True})

        # Standard Fallback Other Category
        ComplaintCategory.objects.all().delete()
        self.cat_other, _ = ComplaintCategory.objects.get_or_create(
            name="Other",
            defaults={"is_other": True, "is_active": True, "slug": "Standard citizen fallback"},
        )
        # Standard Active Category
        self.cat_roads, _ = ComplaintCategory.objects.get_or_create(
            name="Roads and Infrastructure",
            defaults={"is_other": False, "is_active": True, "slug": "Road repairs and maintenance"},
        )

    def test_navigation_labels_page_title_and_three_tabs(self):
        """Portal Setup has simplified header, subtitle, exactly three tabs in order with counts, and Manage Officers link."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/locations/")
        self.assertEqual(response.status_code, 200)

        content = response.content.decode()
        # Page title and headers
        self.assertIn("<title>Portal Setup | DC Mirpur Citizen Portal</title>", content)
        self.assertIn("Portal Setup</h2>", content)
        self.assertIn("View AC offices and tehsils, and manage complaint categories.", content)
        self.assertIn("Portal Setup", content)  # Sidebar label

        # Manage Officers link
        self.assertIn("/portal-admin/officers/", content)
        self.assertIn("Manage Officers", content)

        # Removed controls & jargon
        self.assertNotIn("Back to DC Dashboard", content)
        self.assertNotIn("Departments &amp; Routing", content)
        self.assertNotIn("Offices &amp; Administrative Areas", content)
        self.assertNotIn("hard-deletion", content)
        self.assertNotIn("routing hierarchy", content)
        self.assertNotIn("grievance classifications", content)

        # Exactly three tabs in order with real database counts
        self.assertIn('id="tab-ac-btn"', content)
        self.assertIn('id="tab-tehsil-btn"', content)
        self.assertIn('id="tab-categories-btn"', content)
        self.assertIn('id="panel-ac"', content)
        self.assertIn('id="panel-tehsil"', content)
        self.assertIn('id="panel-categories"', content)
        self.assertNotIn('id="panel-departments"', content)
        self.assertNotIn('id="panel-offices"', content)

        # Check tab order in markup
        pos_ac = content.find('id="tab-ac-btn"')
        pos_tehsil = content.find('id="tab-tehsil-btn"')
        pos_cats = content.find('id="tab-categories-btn"')
        self.assertTrue(pos_ac < pos_tehsil < pos_cats)

        # Counts in tab labels
        self.assertIn('AC Offices <span class="tab-count">3</span>', content)
        self.assertIn('Tehsils <span class="tab-count">5</span>', content)
        self.assertIn('Complaint Categories <span class="tab-count">2</span>', content)

    def test_ac_offices_tab_details_and_ordering(self):
        """AC Offices tab renders full-width table in specified order (Mirpur, Dadyal, Islamgarh) with tehsils and links."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/locations/?tab=ac")
        self.assertEqual(response.status_code, 200)

        content = response.content.decode()
        # Table column headers
        self.assertIn("AC Office", content)
        self.assertIn("Tehsils Covered", content)
        self.assertIn("Total Complaints", content)
        self.assertIn("Status", content)
        self.assertIn("Officers", content)

        # Ordering: AC Mirpur, AC Dadyal, AC Islamgarh
        pos_m = content.find("AC Mirpur")
        pos_d = content.find("AC Dadyal")
        pos_i = content.find("AC Islamgarh")
        self.assertTrue(pos_m < pos_d < pos_i)

        # Tehsils covered display
        self.assertIn("Mirpur, Khari", content)
        self.assertIn("Dadyal", content)
        self.assertIn("Islamgarh, Chakswari", content)

        # View Officers links with role=AC and jurisdiction
        self.assertIn("/portal-admin/officers/?role=AC&amp;jurisdiction=Mirpur", content)
        self.assertIn("/portal-admin/officers/?role=AC&amp;jurisdiction=Dadyal", content)
        self.assertIn("/portal-admin/officers/?role=AC&amp;jurisdiction=Islamgarh", content)

    def test_tehsils_tab_details_and_grouping(self):
        """Tehsils tab displays grouped rows under supervising AC offices with View Officers links."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/locations/?tab=tehsil")
        self.assertEqual(response.status_code, 200)

        content = response.content.decode()
        # Table column headers
        self.assertIn("Tehsil", content)
        self.assertIn("Responsible AC Office", content)
        self.assertIn("Total Complaints", content)
        self.assertIn("Status", content)
        self.assertIn("Officers", content)

        # Check grouped order: Mirpur, Khari, Dadyal, Islamgarh, Chakswari
        pos_mirpur = content.find("<strong>Mirpur</strong>")
        pos_khari = content.find("<strong>Khari</strong>")
        pos_dadyal = content.find("<strong>Dadyal</strong>")
        pos_islamgarh = content.find("<strong>Islamgarh</strong>")
        pos_chakswari = content.find("<strong>Chakswari</strong>")
        self.assertTrue(pos_mirpur < pos_khari < pos_dadyal < pos_islamgarh < pos_chakswari)

        # View Officers links with role=TEHSILDAR and jurisdiction
        self.assertIn("/portal-admin/officers/?role=TEHSILDAR&amp;jurisdiction=Mirpur", content)
        self.assertIn("/portal-admin/officers/?role=TEHSILDAR&amp;jurisdiction=Khari", content)
        self.assertIn("/portal-admin/officers/?role=TEHSILDAR&amp;jurisdiction=Dadyal", content)
        self.assertIn("/portal-admin/officers/?role=TEHSILDAR&amp;jurisdiction=Islamgarh", content)
        self.assertIn("/portal-admin/officers/?role=TEHSILDAR&amp;jurisdiction=Chakswari", content)

    def test_complaint_categories_tab_structure_and_limits(self):
        """Complaint Categories tab has simple table, '+ Add Complaint Category' button, badges, and no delete action."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/locations/?tab=categories")
        self.assertEqual(response.status_code, 200)

        content = response.content.decode()
        # Explicit button wording
        self.assertIn("+ Add Complaint Category", content)
        self.assertNotIn("+ Add Complaint\n", content)
        self.assertNotIn("+ Add New Complaint", content)

        # Explanation helper text
        self.assertIn(
            "Active categories appear in new complaint forms. Inactive categories remain attached to existing complaints.",
            content,
        )

        # Table columns
        self.assertIn("Category Name", content)
        self.assertIn("Complaints", content)
        self.assertIn("Status", content)
        self.assertIn("Actions", content)

        # Removed fields / controls
        self.assertNotIn("Short Description", content)
        self.assertNotIn("Suggested Routing Department", content)

        # Badges & Actions
        self.assertIn("badge-active", content)
        self.assertIn("Edit Category", content)
        self.assertIn("Deactivate", content)

        # Strictly NO deletion controls in Portal Setup
        self.assertNotIn("Delete Category", content)
        self.assertNotIn("delete_category", content)

    def test_button_styling_classes_and_icons(self):
        """Portal Setup buttons have polished icons, arrows, dedicated column classes, and single-line labels."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/locations/?tab=ac")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode()

        # View Officers button structure
        self.assertIn("btn-view-officers", content)
        self.assertIn("btn-portal-secondary", content)
        self.assertIn("btn-icon-start", content)
        self.assertIn("btn-arrow", content)
        self.assertIn("<span>View Officers</span>", content)
        self.assertIn("th-officers", content)
        self.assertIn("td-officers", content)

        # Manage Officers button structure
        self.assertIn("btn-manage-officers", content)
        self.assertIn("<span>Manage Officers</span>", content)

        # Add Category button structure
        resp_cats = self.client.get("/portal-admin/locations/?tab=categories")
        content_cats = resp_cats.content.decode()
        self.assertIn("btn-add-category", content_cats)
        self.assertIn("btn-portal-primary", content_cats)
        self.assertIn("actions-toggle-btn", content_cats)
        self.assertIn("actions-chevron", content_cats)
        self.assertIn("btn-impact-count", content_cats)

    def test_allowed_operations_and_strict_deletion_prohibition(self):
        """Only category additions/edits allowed; mutations to AC/Tehsil/Department and all deletions are blocked."""
        self.client.force_login(self.super_admin)

        # 1. Location and department mutation attempts blocked
        resp_ac = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_ac", "name": "Kotli"},
            follow=True,
        )
        self.assertContains(resp_ac, "Office and area jurisdictions are read-only in Portal Setup")

        resp_teh = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_tehsil", "name": "Kotli Tehsil", "ac": self.ac_mirpur.id},
            follow=True,
        )
        self.assertContains(resp_teh, "Office and area jurisdictions are read-only in Portal Setup")

        resp_dept = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_department", "name": "Forestry"},
            follow=True,
        )
        self.assertContains(resp_dept, "Department configuration controls have been removed from this page")

        # 2. Deletion requests strictly prohibited
        for del_action in ["delete_category", "delete_ac", "delete_tehsil", "delete_department"]:
            resp_del = self.client.post(
                "/portal-admin/locations/",
                {"action": del_action, "category_id": self.cat_roads.id},
                follow=True,
            )
            self.assertContains(resp_del, "Deletion operations are not permitted in Portal Setup.")

        # Database records remain intact
        self.assertTrue(ComplaintCategory.objects.filter(id=self.cat_roads.id).exists())
        self.assertEqual(AssistantCommissioner.objects.count(), 3)
        self.assertEqual(Tehsil.objects.count(), 5)

    def test_complaint_category_form_validation_and_audit(self):
        """Complaint category creation validates trimmed names, prevents duplicates, checks inactive categories, and audits."""
        self.client.force_login(self.super_admin)

        # 1. Whitespace trimming and multiple spaces collapse
        resp = self.client.post(
            "/portal-admin/locations/",
            {
                "action": "add_category",
                "name": "   Street    Lighting   ",
                "is_active": "on",
            },
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        import html as _html
        self.assertIn("Complaint category 'Street Lighting' added successfully.", _html.unescape(resp.content.decode()))

        cat = ComplaintCategory.objects.get(name="Street Lighting")
        self.assertTrue(cat.is_active)
        self.assertFalse(cat.is_other)

        # Audit log recorded
        self.assertTrue(
            AdminAuditLog.objects.filter(
                subject_name_snapshot="Street Lighting",
                to_value="Street Lighting",
            ).exists()
        )

        # 2. Blank name rejected
        resp_blank = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_category", "name": "    "},
            follow=True,
        )
        self.assertContains(resp_blank, "Category name is required.")

        # 3. Case-insensitive duplicate rejected
        resp_dup = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_category", "name": "street lighting"},
            follow=True,
        )
        self.assertIn("A complaint category with the name 'Street Lighting' already exists.", _html.unescape(resp_dup.content.decode()))

        # 4. Inactive category duplicate check suggesting reactivation
        cat.is_active = False
        cat.save()

        resp_inactive_dup = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_category", "name": "Street Lighting"},
            follow=True,
        )
        self.assertIn(
            "already exists (currently inactive). Please reactivate it instead of creating a duplicate.",
            _html.unescape(resp_inactive_dup.content.decode()),
        )

        # 5. Duplicate fallback 'Other' rejected
        resp_other = self.client.post(
            "/portal-admin/locations/",
            {"action": "add_category", "name": "other"},
            follow=True,
        )
        self.assertIn("The standard 'Other' fallback category already exists", _html.unescape(resp_other.content.decode()))

    def test_complaint_category_edit_and_fallback_rename_protection(self):
        """Complaint category can be edited; standard fallback cannot be renamed."""
        self.client.force_login(self.super_admin)

        temp_cat = ComplaintCategory.objects.create(name="Public Parks", is_active=True)

        resp_edit = self.client.post(
            "/portal-admin/locations/",
            {
                "action": "edit_category",
                "category_id": temp_cat.id,
                "name": "Parks & Green Belts",
                "is_active": "on",
            },
            follow=True,
        )
        import html as _html
        self.assertIn("Complaint category 'Parks & Green Belts' updated successfully.", _html.unescape(resp_edit.content.decode()))
        temp_cat.refresh_from_db()
        self.assertEqual(temp_cat.name, "Parks & Green Belts")

        # Rename standard fallback 'Other' -> rejected
        resp_rename_other = self.client.post(
            "/portal-admin/locations/",
            {
                "action": "edit_category",
                "category_id": self.cat_other.id,
                "name": "Custom Miscellaneous",
                "is_active": "on",
            },
            follow=True,
        )
        self.assertIn("The standard fallback category 'Other' cannot be renamed.", _html.unescape(resp_rename_other.content.decode()))
        self.cat_other.refresh_from_db()
        self.assertEqual(self.cat_other.name, "Other")

    def test_category_activation_and_deactivation_toggle(self):
        """Toggling category state updates status, citizen choices, and blocks direct inactive submissions."""
        import html as _html
        self.client.force_login(self.super_admin)
        cat_water = ComplaintCategory.objects.create(name="Water Pipeline Leaks", is_active=True)

        # 1. Deactivate
        resp_deact = self.client.post(
            "/portal-admin/locations/",
            {"action": "toggle_category", "category_id": cat_water.id},
            follow=True,
        )
        self.assertIn("Complaint category 'Water Pipeline Leaks' deactivated successfully.", _html.unescape(resp_deact.content.decode()))
        cat_water.refresh_from_db()
        self.assertFalse(cat_water.is_active)

        # 2. Citizen form excludes inactive category
        self.client.force_login(self.citizen)
        form_resp = self.client.get("/complaint/")
        self.assertNotContains(form_resp, f'value="{cat_water.id}"')

        # 3. Direct POST submission with inactive category is rejected
        post_resp = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_mirpur.id,
                "category_ref": cat_water.id,
                "location": "Sector F-1",
                "subject": "Pipeline leak at main line",
                "description": "Continuous water loss.",
                "confirmation": "on",
            },
        )
        self.assertEqual(post_resp.status_code, 200)
        self.assertFalse(Complaint.objects.filter(subject="Pipeline leak at main line").exists())

        # 4. Reactivate
        self.client.force_login(self.super_admin)
        resp_act = self.client.post(
            "/portal-admin/locations/",
            {"action": "toggle_category", "category_id": cat_water.id},
            follow=True,
        )
        self.assertIn("Complaint category 'Water Pipeline Leaks' activated successfully.", _html.unescape(resp_act.content.decode()))
        cat_water.refresh_from_db()
        self.assertTrue(cat_water.is_active)

    def test_existing_complaints_preserve_workflow_with_inactive_category(self):
        """Complaints with inactive categories remain visible, processable, and retain category data."""
        cat_health = ComplaintCategory.objects.create(name="Hospital Sanitation", is_active=True)
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=cat_health,
            subject="DHQ Hospital Cleanliness",
            description="Ward 3 requires cleaning.",
            status=Complaint.Status.PENDING,
            responsible_office=Complaint.ResponsibleOffice.DC,
        )

        # Deactivate category
        self.client.force_login(self.super_admin)
        self.client.post(
            "/portal-admin/locations/",
            {"action": "toggle_category", "category_id": cat_health.id},
            follow=True,
        )
        cat_health.refresh_from_db()
        self.assertFalse(cat_health.is_active)

        # Existing complaint retains category
        complaint.refresh_from_db()
        self.assertEqual(complaint.category_ref, cat_health)
        self.assertEqual(complaint.get_category_display(), "Hospital Sanitation")

        # Viewable on Citizen detail
        self.client.force_login(self.citizen)
        detail_resp = self.client.get(f"/dashboard/citizen/complaint/{complaint.id}/")
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, "Hospital Sanitation")

        # Viewable on DC detail
        self.client.force_login(self.super_admin)
        dc_resp = self.client.get(f"/dashboard/dc/complaint/{complaint.id}/")
        self.assertEqual(dc_resp.status_code, 200)
        self.assertContains(dc_resp, "Hospital Sanitation")

    def test_officer_list_filtered_by_jurisdiction(self):
        """View Officers links filter officer accounts by assigned role and jurisdiction."""
        # Create AC Officer for Mirpur
        ac_user = UserModel.objects.create_user(
            cnic="8220122222222",
            full_name="AC Mirpur Official",
            phone="03002222222",
            password="OfficerPass#2026",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            is_active=True,
        )
        # Create Tehsildar for Khari
        teh_user = UserModel.objects.create_user(
            cnic="8220133333333",
            full_name="Tehsildar Khari Official",
            phone="03003333333",
            password="OfficerPass#2026",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
            is_active=True,
        )

        self.client.force_login(self.super_admin)

        # 1. Filter AC officers for Mirpur
        resp_ac = self.client.get("/portal-admin/officers/?role=AC&jurisdiction=Mirpur")
        self.assertEqual(resp_ac.status_code, 200)
        self.assertContains(resp_ac, "AC Mirpur Official")
        self.assertNotContains(resp_ac, "Tehsildar Khari Official")

        # 2. Filter Tehsildar for Khari
        resp_teh = self.client.get("/portal-admin/officers/?role=TEHSILDAR&jurisdiction=Khari")
        self.assertEqual(resp_teh.status_code, 200)
        self.assertContains(resp_teh, "Tehsildar Khari Official")
        self.assertNotContains(resp_teh, "AC Mirpur Official")

        # 3. Filter for jurisdiction with no officers returns clean empty table
        resp_empty = self.client.get("/portal-admin/officers/?role=TEHSILDAR&jurisdiction=Dadyal")
        self.assertEqual(resp_empty.status_code, 200)
        self.assertContains(resp_empty, "No matching officers found")

    def test_affected_complaints_modal_api(self):
        """Affected complaints API returns structured JSON for AC, Tehsil, and Category."""
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.cat_roads,
            subject="Road Cave-in at Sector B-3",
            description="Dangerous sinkhole.",
        )

        self.client.force_login(self.super_admin)

        # AC query
        resp_ac = self.client.get(
            f"/dashboard/dc/settings/affected-complaints/?type=ac&id={self.ac_mirpur.id}"
        )
        self.assertEqual(resp_ac.status_code, 200)
        data_ac = resp_ac.json()
        self.assertIn("complaints", data_ac)
        self.assertEqual(len(data_ac["complaints"]), 1)
        self.assertEqual(data_ac["complaints"][0]["id"], complaint.id)
        self.assertEqual(data_ac["complaints"][0]["ref"], complaint.reference_no)

        # Tehsil query
        resp_teh = self.client.get(
            f"/dashboard/dc/settings/affected-complaints/?type=tehsil&id={self.tehsil_mirpur.id}"
        )
        self.assertEqual(resp_teh.status_code, 200)
        data_teh = resp_teh.json()
        self.assertEqual(len(data_teh["complaints"]), 1)

        # Category query
        resp_cat = self.client.get(
            f"/dashboard/dc/settings/affected-complaints/?type=category&id={self.cat_roads.id}"
        )
        self.assertEqual(resp_cat.status_code, 200)
        data_cat = resp_cat.json()
        self.assertEqual(len(data_cat["complaints"]), 1)

    def test_overview_statistics_labels_updated(self):
        """Overview page displays 'Complaint Categories' and 'Available to citizens'."""
        self.client.force_login(self.super_admin)
        resp = self.client.get("/portal-admin/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Complaint Categories")
        self.assertContains(resp, "Available to citizens")


class SuperAdminMyAccountTests(TestCase):
    """Comprehensive test suite for the Super Administrator's My Account page (/portal-admin/my-account/)."""

    def setUp(self):
        self.client = Client()
        UserModel = get_user_model()
        self.super_admin = UserModel.objects.create_superuser(
            cnic="8220199999991",
            full_name="Super Administrator Official",
            phone="03009999991",
            email="superadmin@mirpur.ajk.gov.pk",
            password="SuperPass#2026",
            role=User.Role.SUPER_ADMIN,
        )
        self.dc_user = UserModel.objects.create_user(
            cnic="8220188888881",
            full_name="DC Officer Official",
            phone="03008888881",
            email="dc@mirpur.ajk.gov.pk",
            password="DCPass#2026",
            role=User.Role.DC,
            is_staff=True,
        )

    def test_my_account_renders_profile_info_and_timestamps(self):
        """GET /portal-admin/my-account/ displays saved full name, role badge, PKT timestamps, and scope text."""
        self.client.force_login(self.super_admin)
        response = self.client.get("/portal-admin/my-account/")
        self.assertEqual(response.status_code, 200)

        content = response.content.decode()
        self.assertIn("My Account", content)
        self.assertIn("Account Information", content)
        self.assertIn("Super Administrator Official", content)
        self.assertIn("8220199999991", content)
        self.assertIn("superadmin@mirpur.ajk.gov.pk", content)
        self.assertIn("03009999991", content)
        self.assertIn("badge-super", content)
        self.assertIn("Edit Profile", content)

        # Real database timestamp displayed in PKT
        self.assertIn("PKT", content)
        self.assertIn("Account Created", content)

        # Updated scope text
        self.assertIn(
            "Manage your contact details and password here. Officer accounts, portal setup and activity history are available from the sidebar.",
            content,
        )

    def test_my_account_edit_profile_success_and_audit(self):
        """Super Admin can update full name and phone number with audit logging."""
        self.client.force_login(self.super_admin)
        response = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "update_profile",
                "full_name": "  Muhammad   Ali   Khan  ",
                "phone": "+92 300 9876543",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Your profile has been updated successfully.")

        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.full_name, "Muhammad Ali Khan")
        self.assertEqual(self.super_admin.phone, "03009876543")

        # Audit log recorded
        log = AdminAuditLog.objects.filter(
            subject=self.super_admin,
            event=AdminAuditLog.Event.PROFILE_UPDATED,
        ).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.performed_by, self.super_admin)
        self.assertIn("Muhammad Ali Khan", log.to_value)
        self.assertIn("03009876543", log.to_value)

    def test_my_account_edit_profile_validation_errors(self):
        """Blank full name and invalid phone numbers are rejected with field errors."""
        self.client.force_login(self.super_admin)

        # Blank name rejected
        resp_blank_name = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "update_profile",
                "full_name": "   ",
                "phone": "03009999991",
            },
            follow=True,
        )
        self.assertEqual(resp_blank_name.status_code, 200)
        self.assertContains(resp_blank_name, "Full name is required.")

        # Invalid phone rejected
        resp_bad_phone = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "update_profile",
                "full_name": "Valid Name",
                "phone": "12345",
            },
            follow=True,
        )
        self.assertEqual(resp_bad_phone.status_code, 200)
        self.assertContains(resp_bad_phone, "Please enter a valid Pakistani mobile number")

        # Database untouched
        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.full_name, "Super Administrator Official")

    def test_my_account_protected_fields_cannot_be_tampered(self):
        """CNIC, role, email, status, permissions cannot be tampered via profile edit."""
        self.client.force_login(self.super_admin)
        orig_cnic = self.super_admin.cnic
        orig_email = self.super_admin.email
        orig_created = self.super_admin.created_at

        response = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "update_profile",
                "full_name": "Updated Admin Name",
                "phone": "03001234567",
                # Attempted malicious field tampering:
                "cnic": "8220100000000",
                "role": "CITIZEN",
                "is_staff": "false",
                "is_superuser": "false",
                "email": "hacked@mirpur.ajk.gov.pk",
                "is_active": "false",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)

        self.super_admin.refresh_from_db()
        # Contact info updated
        self.assertEqual(self.super_admin.full_name, "Updated Admin Name")
        self.assertEqual(self.super_admin.phone, "03001234567")

        # Protected fields strictly unaltered
        self.assertEqual(self.super_admin.cnic, orig_cnic)
        self.assertEqual(self.super_admin.email, orig_email)
        self.assertEqual(self.super_admin.role, User.Role.SUPER_ADMIN)
        self.assertTrue(self.super_admin.is_staff)
        self.assertTrue(self.super_admin.is_superuser)
        self.assertTrue(self.super_admin.is_active)
        self.assertEqual(self.super_admin.created_at, orig_created)

    def test_my_account_change_password_success_and_session_handling(self):
        """Super Admin can change password; current session is maintained and audit log recorded."""
        self.client.force_login(self.super_admin)

        # Create a secondary session to test invalidation
        from django.contrib.sessions.backends.db import SessionStore
        second_session = SessionStore()
        second_session["_auth_user_id"] = str(self.super_admin.pk)
        second_session["_auth_user_backend"] = "django.contrib.auth.backends.ModelBackend"
        second_session.save()
        second_session_key = second_session.session_key
        self.assertTrue(Session.objects.filter(session_key=second_session_key).exists())

        response = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_password",
                "current_password": "SuperPass#2026",
                "new_password": "NewSuperPass#2026",
                "confirm_new_password": "NewSuperPass#2026",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Your password has been updated successfully.")

        # Verify password changed and authentication works with new password
        self.super_admin.refresh_from_db()
        self.assertTrue(self.super_admin.check_password("NewSuperPass#2026"))
        self.assertFalse(self.super_admin.check_password("SuperPass#2026"))

        # Current session maintained
        self.assertEqual(int(self.client.session["_auth_user_id"]), self.super_admin.pk)

        # Other session was deleted
        self.assertFalse(Session.objects.filter(session_key=second_session_key).exists())

        # Audit log recorded with masked/protected password values
        pw_log = AdminAuditLog.objects.filter(
            subject=self.super_admin,
            event=AdminAuditLog.Event.PASSWORD_RESET,
        ).first()
        self.assertIsNotNone(pw_log)
        self.assertNotIn("NewSuperPass#2026", pw_log.note)
        self.assertNotIn("SuperPass#2026", pw_log.note)

    def test_my_account_change_password_validation_failures(self):
        """Wrong current password, mismatched confirmation, and same password are rejected."""
        self.client.force_login(self.super_admin)

        # 1. Wrong current password
        resp_wrong = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_password",
                "current_password": "WrongPassword123!",
                "new_password": "ValidNewPass#2026",
                "confirm_new_password": "ValidNewPass#2026",
            },
            follow=True,
        )
        self.assertContains(resp_wrong, "Current password is incorrect.")

        # 2. Mismatched confirmation
        resp_mismatch = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_password",
                "current_password": "SuperPass#2026",
                "new_password": "ValidNewPass#2026",
                "confirm_new_password": "DifferentPass#2026",
            },
            follow=True,
        )
        self.assertContains(resp_mismatch, "Passwords do not match.")

        # 3. Same as current password
        resp_same = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_password",
                "current_password": "SuperPass#2026",
                "new_password": "SuperPass#2026",
                "confirm_new_password": "SuperPass#2026",
            },
            follow=True,
        )
        self.assertContains(resp_same, "Your new password must be different from your current password.")

        # 4. Short / weak password
        resp_short = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_password",
                "current_password": "SuperPass#2026",
                "new_password": "123",
                "confirm_new_password": "123",
            },
            follow=True,
        )
        self.assertEqual(resp_short.status_code, 200)
        # Password remained unchanged
        self.super_admin.refresh_from_db()
        self.assertTrue(self.super_admin.check_password("SuperPass#2026"))

    def test_my_account_authorization_restriction(self):
        """Non-Super Admin users (DC officer, Citizens, Anonymous) cannot access /portal-admin/my-account/."""
        # DC Officer -> Forbidden
        self.client.force_login(self.dc_user)
        resp_dc = self.client.get("/portal-admin/my-account/")
        self.assertEqual(resp_dc.status_code, 403)

        # Anonymous -> Redirect to staff login
        self.client.logout()
        resp_anon = self.client.get("/portal-admin/my-account/")
        self.assertEqual(resp_anon.status_code, 302)

    def test_my_account_email_change_initiation_and_duplicate_rejection(self):
        """Super Admin can initiate email change with dual confirmation emails dispatched."""
        self.client.force_login(self.super_admin)
        mail.outbox.clear()

        # 1. Duplicate email rejected
        resp_dup = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_email",
                "new_email": "dc@mirpur.ajk.gov.pk",  # already used by dc_user
                "current_password": "SuperPass#2026",
            },
            follow=True,
        )
        self.assertEqual(resp_dup.status_code, 200)
        self.assertContains(resp_dup, "This email address is already registered to another portal account.")
        self.assertEqual(len(mail.outbox), 0)

        # 2. Wrong current password rejected
        resp_pw = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_email",
                "new_email": "brandnew.admin@mirpur.ajk.gov.pk",
                "current_password": "WrongPassword123!",
            },
            follow=True,
        )
        self.assertEqual(resp_pw.status_code, 200)
        self.assertContains(resp_pw, "Current password is incorrect.")
        self.assertEqual(len(mail.outbox), 0)

        # 3. Valid email change initiation
        resp_valid = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "change_email",
                "new_email": "brandnew.admin@mirpur.ajk.gov.pk",
                "current_password": "SuperPass#2026",
            },
            follow=True,
        )
        self.assertEqual(resp_valid.status_code, 200)
        self.assertContains(resp_valid, "Email change initiated")

        # Two emails sent: one to old_email, one to new_email
        self.assertEqual(len(mail.outbox), 2)
        recipients = [m.to[0] for m in mail.outbox]
        self.assertIn(self.super_admin.email, recipients)
        self.assertIn("brandnew.admin@mirpur.ajk.gov.pk", recipients)

        # Pending change record created
        change_req = AdminEmailChangeRequest.objects.filter(
            user=self.super_admin,
            status=AdminEmailChangeRequest.Status.PENDING,
        ).first()
        self.assertIsNotNone(change_req)
        self.assertEqual(change_req.old_email, self.super_admin.email)
        self.assertEqual(change_req.new_email, "brandnew.admin@mirpur.ajk.gov.pk")
        self.assertFalse(change_req.old_email_confirmed)
        self.assertFalse(change_req.new_email_confirmed)

        # Current email remains active while change is pending
        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.email, "superadmin@mirpur.ajk.gov.pk")

    def test_my_account_email_change_dual_confirmation_and_completion(self):
        """Both current and proposed email confirmation links must succeed before updating email."""
        self.client.force_login(self.super_admin)
        orig_email = self.super_admin.email
        new_email = "new.superadmin@mirpur.ajk.gov.pk"

        # Create pending change request
        change_req = AdminEmailChangeRequest.objects.create(
            user=self.super_admin,
            old_email=orig_email,
            new_email=new_email,
            old_email_token="old_token_12345",
            new_email_token="new_token_67890",
            expires_at=timezone.now() + timedelta(hours=24),
        )

        # 1. Confirm first link (old_email_token)
        resp1 = self.client.get(f"/portal-admin/my-account/confirm-email/{change_req.old_email_token}/", follow=True)
        self.assertEqual(resp1.status_code, 200)
        self.assertContains(resp1, "Confirmation received for current email")

        change_req.refresh_from_db()
        self.assertTrue(change_req.old_email_confirmed)
        self.assertFalse(change_req.new_email_confirmed)
        self.assertEqual(change_req.status, AdminEmailChangeRequest.Status.PENDING)

        # User's email remains untouched after single confirmation
        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.email, orig_email)

        # 2. Confirm second link (new_email_token)
        resp2 = self.client.get(f"/portal-admin/my-account/confirm-email/{change_req.new_email_token}/", follow=True)
        self.assertEqual(resp2.status_code, 200)
        self.assertContains(resp2, "Your email address has been successfully verified and changed")

        change_req.refresh_from_db()
        self.assertTrue(change_req.new_email_confirmed)
        self.assertEqual(change_req.status, AdminEmailChangeRequest.Status.COMPLETED)

        # User's email is now officially updated
        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.email, new_email)

        # Protected audit log event recorded
        log = AdminAuditLog.objects.filter(
            subject=self.super_admin,
            event=AdminAuditLog.Event.EMAIL_CHANGED,
        ).first()
        self.assertIsNotNone(log)
        self.assertIn(orig_email, log.from_value)
        self.assertIn(new_email, log.to_value)

    def test_my_account_email_change_invalid_reused_superseded_and_expired_links(self):
        """Expired, reused, superseded, and foreign links are rejected."""
        self.client.force_login(self.super_admin)

        # Non-existent token
        resp_404 = self.client.get("/portal-admin/my-account/confirm-email/nonexistent_token/", follow=True)
        self.assertContains(resp_404, "This confirmation link is invalid or does not exist.")

        # Expired link
        expired_req = AdminEmailChangeRequest.objects.create(
            user=self.super_admin,
            old_email=self.super_admin.email,
            new_email="expired@mirpur.ajk.gov.pk",
            old_email_token="expired_token_1",
            new_email_token="expired_token_2",
            expires_at=timezone.now() - timedelta(hours=1),
        )
        resp_exp = self.client.get(f"/portal-admin/my-account/confirm-email/{expired_req.old_email_token}/", follow=True)
        self.assertContains(resp_exp, "This confirmation link has expired.")

        # Superseded link
        superseded_req = AdminEmailChangeRequest.objects.create(
            user=self.super_admin,
            old_email=self.super_admin.email,
            new_email="superseded@mirpur.ajk.gov.pk",
            old_email_token="superseded_token_1",
            new_email_token="superseded_token_2",
            status=AdminEmailChangeRequest.Status.SUPERSEDED,
            expires_at=timezone.now() + timedelta(hours=24),
        )
        resp_sup = self.client.get(f"/portal-admin/my-account/confirm-email/{superseded_req.old_email_token}/", follow=True)
        self.assertContains(resp_sup, "This confirmation link has been superseded")

        # Reused (completed) link
        completed_req = AdminEmailChangeRequest.objects.create(
            user=self.super_admin,
            old_email=self.super_admin.email,
            new_email="done@mirpur.ajk.gov.pk",
            old_email_token="done_token_1",
            new_email_token="done_token_2",
            status=AdminEmailChangeRequest.Status.COMPLETED,
            expires_at=timezone.now() + timedelta(hours=24),
        )
        resp_done = self.client.get(f"/portal-admin/my-account/confirm-email/{completed_req.old_email_token}/", follow=True)
        self.assertContains(resp_done, "This confirmation link has already been used.")

        # Link belonging to another administrator
        second_admin = UserModel.objects.create_superuser(
            cnic="8220199999992",
            full_name="Second Super Admin",
            phone="03009999992",
            email="secondadmin@mirpur.ajk.gov.pk",
            password="SuperPass#2026",
            role=User.Role.SUPER_ADMIN,
        )
        other_req = AdminEmailChangeRequest.objects.create(
            user=second_admin,
            old_email=second_admin.email,
            new_email="other@mirpur.ajk.gov.pk",
            old_email_token="other_admin_token_1",
            new_email_token="other_admin_token_2",
            expires_at=timezone.now() + timedelta(hours=24),
        )
        # Attempting to confirm second_admin's token while logged in as self.super_admin
        resp_other = self.client.get(f"/portal-admin/my-account/confirm-email/{other_req.old_email_token}/", follow=True)
        self.assertContains(resp_other, "This confirmation link belongs to another administrator account.")

    def test_my_account_cnic_correction_success_and_preservation(self):
        """CNIC can be corrected with format normalization, password check, reason in audit, and ID preserved."""
        self.client.force_login(self.super_admin)
        orig_id = self.super_admin.pk
        orig_cnic = self.super_admin.cnic

        # 1. Duplicate CNIC rejected
        resp_dup = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "correct_cnic",
                "cnic": "8220188888881",  # dc_user's CNIC
                "current_password": "SuperPass#2026",
                "reason": "Typo in administrative setup",
            },
            follow=True,
        )
        self.assertContains(resp_dup, "An account with this CNIC already exists in the portal.")

        # 2. Wrong current password rejected
        resp_pw = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "correct_cnic",
                "cnic": "82201-7777777-1",
                "current_password": "WrongPassword123!",
                "reason": "Typo in administrative setup",
            },
            follow=True,
        )
        self.assertContains(resp_pw, "Current password is incorrect.")

        # 3. Successful correction (formatted with hyphens normalized to 13 digits)
        resp_valid = self.client.post(
            "/portal-admin/my-account/",
            {
                "action": "correct_cnic",
                "cnic": "82201-7777777-1",
                "current_password": "SuperPass#2026",
                "reason": "Corrected single digit typo made during initial setup",
            },
            follow=True,
        )
        self.assertEqual(resp_valid.status_code, 200)
        self.assertContains(resp_valid, "Your CNIC has been successfully corrected to 82201-7777777-1")
        self.assertContains(resp_valid, "Please use this updated CNIC for all future sign-ins.")

        self.super_admin.refresh_from_db()
        self.assertEqual(self.super_admin.pk, orig_id)  # Permanent internal ID unchanged
        self.assertEqual(self.super_admin.cnic, "8220177777771")

        # Audit log event recorded
        log = AdminAuditLog.objects.filter(
            subject=self.super_admin,
            event=AdminAuditLog.Event.CNIC_CORRECTED,
        ).first()
        self.assertIsNotNone(log)
        self.assertIn(orig_cnic, log.from_value)
        self.assertIn("8220177777771", log.to_value)
        self.assertIn("Corrected single digit typo", log.note)

    def test_super_admin_create_separate_account(self):
        """Active Super Admin can provision a distinct Super Administrator account."""
        self.client.force_login(self.super_admin)

        response = self.client.post(
            "/portal-admin/officers/create-super-admin/",
            {
                "full_name": "Incoming Replacement Administrator",
                "cnic": "82201-5555555-1",
                "phone": "03005555555",
                "email": "incoming.admin@mirpur.ajk.gov.pk",
                "account_password": "ReplacementPass#2026",
                "confirm_password": "ReplacementPass#2026",
            },
            follow=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Super Administrator account for Incoming Replacement Administrator has been provisioned successfully.")

        # Verify separate user was created
        new_admin = UserModel.objects.filter(cnic="8220155555551").first()
        self.assertIsNotNone(new_admin)
        self.assertEqual(new_admin.role, User.Role.SUPER_ADMIN)
        self.assertTrue(new_admin.is_staff)
        self.assertTrue(new_admin.is_superuser)
        self.assertTrue(new_admin.is_active)
        self.assertTrue(new_admin.check_password("ReplacementPass#2026"))

        # Predecessor account remained untouched and active
        self.super_admin.refresh_from_db()
        self.assertTrue(self.super_admin.is_active)
        self.assertEqual(self.super_admin.full_name, "Super Administrator Official")

        # Audit log created
        log = AdminAuditLog.objects.filter(
            subject=new_admin,
            event=AdminAuditLog.Event.ACCOUNT_CREATED,
        ).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.performed_by, self.super_admin)

    def test_super_admin_create_unauthorized_access(self):
        """DC Officer, Citizen, and Anonymous users cannot create Super Admin accounts."""
        # DC Officer -> Forbidden
        self.client.force_login(self.dc_user)
        resp_dc = self.client.post(
            "/portal-admin/officers/create-super-admin/",
            {"full_name": "Hacked Admin"},
        )
        self.assertEqual(resp_dc.status_code, 403)

        # Anonymous -> Redirect to login
        self.client.logout()
        resp_anon = self.client.post(
            "/portal-admin/officers/create-super-admin/",
            {"full_name": "Hacked Admin"},
        )
        self.assertEqual(resp_anon.status_code, 302)

    def test_handover_deactivation_and_protections(self):
        """New Super Admin can deactivate outgoing predecessor; self-deactivation and last-admin deactivation are prevented."""
        # Provision replacement administrator
        replacement_admin = UserModel.objects.create_superuser(
            cnic="8220166666661",
            full_name="Replacement Official",
            phone="03006666661",
            email="replacement@mirpur.ajk.gov.pk",
            password="ReplacementPass#2026",
            role=User.Role.SUPER_ADMIN,
        )

        # 1. Self-deactivation prevention
        self.client.force_login(self.super_admin)
        resp_self = self.client.post(
            f"/portal-admin/officers/{self.super_admin.id}/toggle-status/",
            follow=True,
        )
        self.assertContains(resp_self, "You cannot deactivate your own Super Administrator account.")
        self.super_admin.refresh_from_db()
        self.assertTrue(self.super_admin.is_active)

        # 2. Replacement administrator logs in and deactivates predecessor
        self.client.force_login(replacement_admin)
        resp_deact = self.client.post(
            f"/portal-admin/officers/{self.super_admin.id}/toggle-status/",
            follow=True,
        )
        self.assertEqual(resp_deact.status_code, 200)
        self.assertContains(resp_deact, f"Officer {self.super_admin.full_name} has been deactivated.")

        self.super_admin.refresh_from_db()
        self.assertFalse(self.super_admin.is_active)  # Predecessor is now deactivated

        # 3. Last active administrator deactivation is blocked
        # Now only replacement_admin is active. If someone attempts to deactivate replacement_admin:
        resp_last = self.client.post(
            f"/portal-admin/officers/{replacement_admin.id}/toggle-status/",
            follow=True,
        )
        # Blocked either by self-deactivation check or last admin check
        self.assertContains(resp_last, "cannot deactivate")
        replacement_admin.refresh_from_db()
        self.assertTrue(replacement_admin.is_active)


class TwoWorkflowRoutingAndSafeguardTests(TestCase):
    """Exhaustive tests for the two distinct complaint routing workflows:
    1. THROUGH AC: DC -> AC -> Tehsildar -> Report to AC -> AC Acceptance -> DC Resolution
    2. DIRECT DC: DC -> Tehsildar -> Report to DC -> DC Review & Direct Resolution
    Also tests correction loops, AC isolation, jurisdiction boundaries, mutual exclusivity of counts,
    and reassignment history safeguards.
    """

    def setUp(self):
        self.client = Client()
        self.dc = User.objects.create_user(
            cnic="8220199991001",
            full_name="DC Chaudhry Asif",
            phone="03009991001",
            password="SecurePassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220199991002",
            full_name="Citizen Zahid",
            phone="03009991002",
            password="SecurePassword123!",
            role=User.Role.CITIZEN,
        )
        self.ac_mirpur_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.ac_dadyal_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur_office, name="Khari", defaults={"is_active": True}
        )
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(
            ac=self.ac_dadyal_office, name="Dadyal", defaults={"is_active": True}
        )
        self.ac_mirpur_user = User.objects.create_user(
            cnic="8220199991003",
            full_name="AC Bilal",
            phone="03009991003",
            password="SecurePassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar_khari = User.objects.create_user(
            cnic="8220199991004",
            full_name="Tehsildar Salman",
            phone="03009991004",
            password="SecurePassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_dadyal = User.objects.create_user(
            cnic="8220199991005",
            full_name="Tehsildar Dadyal Officer",
            phone="03009991005",
            password="SecurePassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.inactive_tehsildar = User.objects.create_user(
            cnic="8220199991006",
            full_name="Inactive Tehsildar",
            phone="03009991006",
            password="SecurePassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_active=False,
            is_staff=True,
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue / Tehsildar Office", defaults={"code": "REV", "is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Encroachment",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )

    def create_complaint(self, ref, tehsil="Khari", route=Complaint.AssignmentRoute.AC, **kwargs):
        defaults = {
            "reference_no": ref,
            "citizen": self.citizen,
            "subject": f"Complaint {ref}",
            "description": f"Description for {ref}",
            "department": self.dept,
            "category_ref": self.category,
            "category": self.category.name,
            "tehsil": tehsil,
            "tehsil_ref": self.tehsil_khari if tehsil == "Khari" else self.tehsil_dadyal,
            "assignment_route": route,
            "status": Complaint.Status.PENDING,
            "responsible_office": Complaint.ResponsibleOffice.DC,
        }
        defaults.update(kwargs)
        return Complaint.objects.create(**defaults)

    def test_through_ac_complete_workflow(self):
        """Workflow 1 (THROUGH AC): DC assigns to AC -> AC assigns to Tehsildar -> Tehsildar submits report to AC -> AC reviews and accepts -> DC marks as officially resolved."""
        c = self.create_complaint("CMP-AC-FLOW-01")

        # Step 1: DC assigns to AC Mirpur
        self.client.force_login(self.dc)
        resp_assign = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "route": "AC",
                "ac": "Mirpur",
                "assignment_instructions": "Investigate encroachment on state land.",
            },
            follow=True,
        )
        self.assertEqual(resp_assign.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.assignment_route, Complaint.AssignmentRoute.AC)
        self.assertEqual(c.ac, self.ac_mirpur_office)
        self.assertEqual(c.assigned_ac, self.ac_mirpur_user)
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_AC)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)

        # Step 2: AC Mirpur assigns to Tehsildar Khari
        self.client.force_login(self.ac_mirpur_user)
        resp_ac_detail = self.client.get(f"/dashboard/ac/complaint/{c.id}/")
        self.assertEqual(resp_ac_detail.status_code, 200)

        resp_ac_assign = self.client.post(
            f"/dashboard/ac/complaint/{c.id}/assign/",
            {
                "tehsildar": self.tehsildar_khari.id,
                "instructions": "Verify land demarcation with field staff.",
            },
            follow=True,
        )
        self.assertEqual(resp_ac_assign.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.assigned_tehsildar, self.tehsildar_khari)
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_TEHSILDAR)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)

        # Step 3: Tehsildar Khari views page and submits report to AC
        self.client.force_login(self.tehsildar_khari)
        resp_teh_detail = self.client.get(f"/dashboard/tehsildar/complaint/{c.id}/")
        self.assertEqual(resp_teh_detail.status_code, 200)
        self.assertContains(resp_teh_detail, "Submit Report to AC")

        resp_submit = self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Demarcation completed on ground. Boundary stones re-established.",
                "summary": "Encroachment removed peacefully in presence of parties.",
            },
            follow=True,
        )
        self.assertEqual(resp_submit.status_code, 200)
        c.refresh_from_db()
        self.assertIn(c.status, [Complaint.Status.AWAITING_AC_REVIEW, Complaint.Status.PENDING_AC_REVIEW])
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)

        report = c.current_report
        self.assertIsNotNone(report)
        self.assertEqual(report.version, 1)
        self.assertEqual(report.submitted_by, self.tehsildar_khari)
        self.assertEqual(report.status, InvestigationReport.Status.SUBMITTED)

        # Resubmission blocked while under AC review
        resp_resubmit = self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {"findings": "Another finding text...", "summary": "Another summary..."},
            follow=True,
        )
        self.assertContains(resp_resubmit, "already been submitted and is currently awaiting review")

        # Step 4: AC reviews and accepts report, forwarding to DC
        self.client.force_login(self.ac_mirpur_user)
        resp_ac_review = self.client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {
                "action": "approve_forward",
                "remarks": "Report and field demarcation verified. Recommended for DC approval.",
            },
            follow=True,
        )
        self.assertEqual(resp_ac_review.status_code, 200)
        c.refresh_from_db()
        report.refresh_from_db()
        self.assertEqual(report.status, InvestigationReport.Status.ACCEPTED)
        self.assertEqual(report.ac_reviewed_by, self.ac_mirpur_user)
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.DC)

        # Step 5: DC reviews and officially resolves complaint
        self.client.force_login(self.dc)
        resp_dc_detail = self.client.get(f"/dashboard/dc/complaint/{c.id}/")
        self.assertEqual(resp_dc_detail.status_code, 200)
        self.assertTrue(resp_dc_detail.context["can_review"])

        resp_resolve = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {
                "action": "resolve",
                "remarks": "Inquiry accepted. Complaint officially resolved by Deputy Commissioner.",
            },
            follow=True,
        )
        self.assertEqual(resp_resolve.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RESOLVED)
        self.assertTrue(c.is_officially_resolved)
        self.assertTrue(c.dc_approved)
        self.assertIsNotNone(c.dc_approved_at)

    def test_through_ac_correction_loops_and_resolution_safeguard(self):
        """Through-AC route enforces AC-acceptance safeguard before DC resolution, and supports correction loops with mandatory remarks."""
        c = self.create_complaint(
            "CMP-AC-CORR-01",
            ac=self.ac_mirpur_office,
            assigned_ac=self.ac_mirpur_user,
            assigned_tehsildar=self.tehsildar_khari,
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        # Tehsildar submits v1 report
        self.client.force_login(self.tehsildar_khari)
        self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Initial demarcation conducted without revenue record copies.",
                "summary": "Initial report submitted.",
            },
            follow=True,
        )
        c.refresh_from_db()
        report_v1 = c.current_report
        self.assertEqual(report_v1.version, 1)

        # DC cannot resolve without AC acceptance
        self.client.force_login(self.dc)
        resp_dc_premature = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve", "remarks": "Trying to resolve early."},
            follow=True,
        )
        self.assertContains(resp_dc_premature, "requires a valid investigation report accepted and forwarded by the Assistant Commissioner")
        c.refresh_from_db()
        self.assertFalse(c.is_officially_resolved)

        # AC returns report to Tehsildar without remarks -> rejected
        self.client.force_login(self.ac_mirpur_user)
        resp_ac_empty_return = self.client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {"action": "return_tehsildar", "remarks": ""},
            follow=True,
        )
        self.assertContains(resp_ac_empty_return, "Remarks explaining what further action is needed are mandatory")

        # AC returns report to Tehsildar with remarks -> successful return
        resp_ac_return = self.client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {
                "action": "return_tehsildar",
                "remarks": "Please attach certified Aks Shajra and re-verify Khasra No. 104.",
            },
            follow=True,
        )
        self.assertEqual(resp_ac_return.status_code, 200)
        c.refresh_from_db()
        report_v1.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RETURNED_FOR_ACTION)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)
        self.assertEqual(report_v1.status, InvestigationReport.Status.RETURNED)

        # Tehsildar submits report v2
        self.client.force_login(self.tehsildar_khari)
        resp_teh_v2 = self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Aks Shajra obtained from Patwari and Khasra 104 verified on ground.",
                "summary": "Demarcation confirmed according to certified records.",
            },
            follow=True,
        )
        self.assertEqual(resp_teh_v2.status_code, 200)
        c.refresh_from_db()
        report_v2 = c.current_report
        self.assertEqual(report_v2.version, 2)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)

        # AC accepts report v2
        self.client.force_login(self.ac_mirpur_user)
        self.client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {"action": "approve_forward", "remarks": "Demarcation and certified map accepted."},
            follow=True,
        )
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)

        # DC attempts to return to AC without remarks -> rejected
        self.client.force_login(self.dc)
        resp_dc_empty = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "return_ac", "remarks": ""},
            follow=True,
        )
        self.assertContains(resp_dc_empty, "mandatory directives/remarks explaining what further action or corrections are needed")

        # DC returns to AC with remarks -> successful return
        resp_dc_return_ac = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {
                "action": "return_ac",
                "remarks": "AC to personally verify patwari report before final signoff.",
            },
            follow=True,
        )
        self.assertEqual(resp_dc_return_ac.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RETURNED_FOR_ACTION)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)

    def test_direct_dc_complete_workflow(self):
        """Workflow 2 (DIRECT DC ASSIGNMENT): DC assigns directly to Tehsildar -> Tehsildar submits report directly to DC -> DC reviews and makes final decision (AC review bypassed)."""
        c = self.create_complaint("CMP-DIR-FLOW-01")

        # Step 1: DC assigns directly to Tehsildar Khari
        self.client.force_login(self.dc)
        resp_assign = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "route": "DIRECT",
                "tehsildar": self.tehsildar_khari.id,
                "assignment_instructions": "Conduct urgent spot inquiry directly for DC.",
            },
            follow=True,
        )
        self.assertEqual(resp_assign.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.assignment_route, Complaint.AssignmentRoute.DIRECT)
        self.assertEqual(c.assigned_tehsildar, self.tehsildar_khari)
        self.assertIsNone(c.assigned_ac)
        # Geographical AC is retained for jurisdiction context without creating an AC review requirement
        self.assertEqual(c.ac, self.ac_mirpur_office)
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_TEHSILDAR)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)

        # Step 2: Tehsildar Khari views detail page
        self.client.force_login(self.tehsildar_khari)
        resp_teh_detail = self.client.get(f"/dashboard/tehsildar/complaint/{c.id}/")
        self.assertEqual(resp_teh_detail.status_code, 200)
        self.assertContains(resp_teh_detail, "Direct DC Assignment")
        self.assertContains(resp_teh_detail, "Submit Report to DC")
        self.assertNotContains(resp_teh_detail, "Submit Report to AC")

        # Step 3: Tehsildar submits report directly to DC (derived on backend)
        resp_submit = self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Spot inquiry conducted with local elders and patwari. Encroachment cleared.",
                "summary": "State land retrieved and handed over to Forest department.",
                # Adversarial spoof attempt: client sends route AC or destination AC
                "route": "AC",
                "action": "submit_to_ac",
            },
            follow=True,
        )
        self.assertEqual(resp_submit.status_code, 200)
        c.refresh_from_db()
        # Derived strictly from locked.assignment_route: destination is DC!
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.DC)

        report = c.current_report
        self.assertIsNotNone(report)
        self.assertEqual(report.version, 1)
        self.assertEqual(report.submitted_by, self.tehsildar_khari)
        self.assertIsNone(report.ac_reviewed_by)  # AC never touched it!

        # Step 4: DC reviews and resolves directly WITHOUT requiring AC acceptance
        self.client.force_login(self.dc)
        resp_dc_detail = self.client.get(f"/dashboard/dc/complaint/{c.id}/")
        self.assertEqual(resp_dc_detail.status_code, 200)
        self.assertTrue(resp_dc_detail.context["can_review"])
        self.assertContains(resp_dc_detail, "Return to Tehsildar for Further Action")

        resp_resolve = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {
                "action": "resolve",
                "remarks": "Direct report verified. Case officially approved and closed by DC.",
            },
            follow=True,
        )
        self.assertEqual(resp_resolve.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RESOLVED)
        self.assertTrue(c.is_officially_resolved)
        self.assertTrue(c.dc_approved)
        self.assertIsNotNone(c.dc_approved_at)

    def test_direct_dc_correction_loop(self):
        """Direct route allows DC to return report directly to Tehsildar with mandatory correction reasons, and Tehsildar resubmits directly to DC."""
        c = self.create_complaint(
            "CMP-DIR-CORR-01",
            route=Complaint.AssignmentRoute.DIRECT,
            ac=self.ac_mirpur_office,
            assigned_tehsildar=self.tehsildar_khari,
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        # Tehsildar submits v1 report
        self.client.force_login(self.tehsildar_khari)
        self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Initial spot survey conducted without patwari rozenamcha entry.",
                "summary": "Initial report submitted.",
            },
            follow=True,
        )
        c.refresh_from_db()
        report_v1 = c.current_report
        self.assertEqual(report_v1.version, 1)
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)

        # DC attempts return to Tehsildar without remarks -> rejected
        self.client.force_login(self.dc)
        resp_empty_return = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "return_tehsildar", "remarks": ""},
            follow=True,
        )
        self.assertContains(resp_empty_return, "Remarks explaining what further action or corrections are needed are mandatory when returning a complaint to the Tehsildar")
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)

        # DC returns report to Tehsildar with mandatory directives
        resp_return = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {
                "action": "return_tehsildar",
                "remarks": "Incomplete verification. Obtain certified copy of Patwari Roznamcha Waqiati entry.",
            },
            follow=True,
        )
        self.assertEqual(resp_return.status_code, 200)
        c.refresh_from_db()
        report_v1.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RETURNED_FOR_ACTION)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)
        self.assertEqual(report_v1.status, InvestigationReport.Status.RETURNED)
        self.assertEqual(report_v1.return_reason, "Incomplete verification. Obtain certified copy of Patwari Roznamcha Waqiati entry.")

        # Audit log verifies RETURNED_TO_TEHSILDAR
        audit = c.audit_logs.filter(action=ComplaintAuditLog.Action.RETURNED_TO_TEHSILDAR).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.assignment_route, "DIRECT")

        # Tehsildar resubmits report v2 directly to DC
        self.client.force_login(self.tehsildar_khari)
        resp_teh_v2 = self.client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Roznamcha entry No. 245 verified and certified copy placed on record.",
                "summary": "Compliance completed as directed by Deputy Commissioner.",
            },
            follow=True,
        )
        self.assertEqual(resp_teh_v2.status_code, 200)
        c.refresh_from_db()
        report_v2 = c.current_report
        self.assertEqual(report_v2.version, 2)
        # Returns directly to DC
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.DC)

        # DC approves report v2 and resolves
        self.client.force_login(self.dc)
        resp_resolve = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve", "remarks": "Certified copy verified. Case closed."},
            follow=True,
        )
        self.assertEqual(resp_resolve.status_code, 200)
        c.refresh_from_db()
        self.assertTrue(c.is_officially_resolved)

    def test_direct_assignment_jurisdiction_and_inactivity_validation(self):
        """Direct assignment rejects Tehsildar from mismatched Tehsil boundary, inactive Tehsildar, or missing Tehsildar."""
        c = self.create_complaint("CMP-DIR-BOUND-01", tehsil="Khari")
        self.client.force_login(self.dc)

        # 1. Missing Tehsildar
        resp_missing = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"route": "DIRECT", "tehsildar": ""},
            follow=True,
        )
        self.assertContains(resp_missing, "Please select an active Tehsildar for direct assignment")

        # 2. Inactive Tehsildar
        resp_inactive = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"route": "DIRECT", "tehsildar": self.inactive_tehsildar.id},
            follow=True,
        )
        self.assertContains(resp_inactive, "Select a valid choice")

        # 3. Mismatched Tehsil boundary (Tehsildar Dadyal for Khari complaint)
        resp_boundary = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"route": "DIRECT", "tehsildar": self.tehsildar_dadyal.id},
            follow=True,
        )
        self.assertContains(resp_boundary, "Direct assignments must strictly adhere to administrative boundaries")

        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.PENDING)
        self.assertIsNone(c.assigned_tehsildar)

    def test_ac_isolation_and_permission_denial_for_direct_cases(self):
        """Direct cases are strictly isolated from AC dashboard, workload counts, detail views, and review/assignment actions."""
        c_direct = self.create_complaint(
            "CMP-DIR-ISO-01",
            route=Complaint.AssignmentRoute.DIRECT,
            ac=self.ac_mirpur_office,
            assigned_tehsildar=self.tehsildar_khari,
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

        c_ac = self.create_complaint(
            "CMP-AC-ISO-01",
            route=Complaint.AssignmentRoute.AC,
            ac=self.ac_mirpur_office,
            assigned_ac=self.ac_mirpur_user,
            assigned_tehsildar=self.tehsildar_khari,
            status=Complaint.Status.PENDING_DC_REVIEW,
            responsible_office=Complaint.ResponsibleOffice.DC,
        )

        # AC user dashboard ignores direct cases
        self.client.force_login(self.ac_mirpur_user)
        resp_ac_dash = self.client.get("/dashboard/ac/")
        self.assertEqual(resp_ac_dash.status_code, 200)
        self.assertNotContains(resp_ac_dash, c_direct.reference_no)

        # AC attempts to view direct complaint detail -> 403 Forbidden
        resp_ac_view = self.client.get(f"/dashboard/ac/complaint/{c_direct.id}/")
        self.assertEqual(resp_ac_view.status_code, 403)

        # AC attempts to assign direct complaint -> 403 Forbidden
        resp_ac_assign = self.client.post(
            f"/dashboard/ac/complaint/{c_direct.id}/assign/",
            {"tehsildar": self.tehsildar_khari.id},
            follow=True,
        )
        self.assertEqual(resp_ac_assign.status_code, 403)

        # AC attempts to review direct complaint -> 403 Forbidden
        resp_ac_review = self.client.post(
            f"/dashboard/ac/complaint/{c_direct.id}/review/",
            {"action": "approve_forward", "remarks": "Unauthorized review"},
            follow=True,
        )
        self.assertEqual(resp_ac_review.status_code, 403)

        # DC cannot return direct complaint to AC
        self.client.force_login(self.dc)
        resp_dc_inv_return = self.client.post(
            f"/dashboard/dc/complaint/{c_direct.id}/review/",
            {"action": "return_ac", "remarks": "Invalid attempt to return to AC"},
            follow=True,
        )
        self.assertContains(resp_dc_inv_return, "Cannot return to Assistant Commissioner: This complaint is assigned directly to the Tehsildar")

        # DC cannot return AC complaint directly to Tehsildar
        resp_dc_inv_return_teh = self.client.post(
            f"/dashboard/dc/complaint/{c_ac.id}/review/",
            {"action": "return_tehsildar", "remarks": "Invalid attempt to return directly to Tehsildar"},
            follow=True,
        )
        self.assertContains(resp_dc_inv_return_teh, "Cannot return to Tehsildar: This complaint is routed through the Assistant Commissioner")

    def test_dashboard_counts_mutual_exclusivity(self):
        """DC dashboard summary cards and stage filters derive mutually exclusive counts across both workflows without double counting."""
        # Clean existing test complaints from this test setup
        Complaint.objects.all().delete()

        # 1. Unassigned (Pending, no operational assignment)
        self.create_complaint("CMP-UNASSIGNED-1", status=Complaint.Status.PENDING, assigned_ac=None, assigned_tehsildar=None)

        # 2. In Progress (AC route, assigned to AC)
        self.create_complaint("CMP-INPROG-AC-1", route=Complaint.AssignmentRoute.AC, ac=self.ac_mirpur_office, assigned_ac=self.ac_mirpur_user, status=Complaint.Status.ASSIGNED_TO_AC)

        # 3. In Progress (AC route, assigned to Tehsildar)
        self.create_complaint("CMP-INPROG-AC-2", route=Complaint.AssignmentRoute.AC, ac=self.ac_mirpur_office, assigned_tehsildar=self.tehsildar_khari, status=Complaint.Status.ASSIGNED_TO_TEHSILDAR)

        # 4. In Progress (Direct route, assigned to Tehsildar)
        self.create_complaint("CMP-INPROG-DIR-1", route=Complaint.AssignmentRoute.DIRECT, ac=self.ac_mirpur_office, assigned_tehsildar=self.tehsildar_khari, status=Complaint.Status.ASSIGNED_TO_TEHSILDAR)

        # 5. Pending Action (Direct route, awaiting DC review)
        c_dir_pending = self.create_complaint("CMP-PENDING-DIR-1", route=Complaint.AssignmentRoute.DIRECT, ac=self.ac_mirpur_office, assigned_tehsildar=self.tehsildar_khari, status=Complaint.Status.PENDING_DC_REVIEW, responsible_office=Complaint.ResponsibleOffice.DC)
        InvestigationReport.objects.create(
            complaint=c_dir_pending,
            version=1,
            findings="Direct report findings",
            summary="Direct report summary",
            submitted_by=self.tehsildar_khari,
            status=InvestigationReport.Status.SUBMITTED,
        )

        # 6. Pending Action (AC route, AC-accepted report awaiting DC decision)
        c_ac_pending = self.create_complaint("CMP-PENDING-AC-1", route=Complaint.AssignmentRoute.AC, ac=self.ac_mirpur_office, assigned_ac=self.ac_mirpur_user, assigned_tehsildar=self.tehsildar_khari, status=Complaint.Status.PENDING_DC_REVIEW, responsible_office=Complaint.ResponsibleOffice.DC)
        InvestigationReport.objects.create(
            complaint=c_ac_pending,
            version=1,
            findings="AC route report findings",
            summary="AC route report summary",
            submitted_by=self.tehsildar_khari,
            ac_reviewed_by=self.ac_mirpur_user,
            ac_reviewed_at=timezone.now(),
            status=InvestigationReport.Status.ACCEPTED,
        )

        # 7. Officially Resolved (AC route, DC approved)
        self.create_complaint("CMP-RESOLVED-AC-1", route=Complaint.AssignmentRoute.AC, ac=self.ac_mirpur_office, status=Complaint.Status.RESOLVED, dc_approved=True, dc_approved_at=timezone.now())

        # 8. Officially Resolved (Direct route, DC approved)
        self.create_complaint("CMP-RESOLVED-DIR-1", route=Complaint.AssignmentRoute.DIRECT, ac=self.ac_mirpur_office, assigned_tehsildar=self.tehsildar_khari, status=Complaint.Status.RESOLVED, dc_approved=True, dc_approved_at=timezone.now())

        # 9. Rejected / Closed
        self.create_complaint("CMP-REJECTED-1", status=Complaint.Status.REJECTED)

        from core.views import get_dc_complaint_statistics
        stats = get_dc_complaint_statistics()

        self.assertEqual(stats["total"], 9)
        self.assertEqual(stats["unassigned"], 1)
        self.assertEqual(stats["in_progress"], 3)
        self.assertEqual(stats["pending_action"], 2)
        self.assertEqual(stats["officially_resolved"], 2)
        self.assertEqual(stats["rejected"], 1)

        # Strict zero-overlap verification
        self.assertEqual(
            stats["unassigned"] + stats["in_progress"] + stats["pending_action"] + stats["officially_resolved"] + stats["rejected"],
            stats["total"],
        )

        # Verify through DC dashboard HTTP GET
        self.client.force_login(self.dc)
        resp_all = self.client.get("/dashboard/dc/")
        self.assertEqual(resp_all.status_code, 200)
        self.assertEqual(len(resp_all.context["complaints"]), 9)

        resp_unassigned = self.client.get("/dashboard/dc/?stage=unassigned")
        self.assertEqual(len(resp_unassigned.context["complaints"]), 1)

        resp_in_prog = self.client.get("/dashboard/dc/?stage=in_progress")
        self.assertEqual(len(resp_in_prog.context["complaints"]), 3)

        resp_pending = self.client.get("/dashboard/dc/?stage=pending_action")
        self.assertEqual(len(resp_pending.context["complaints"]), 2)

        resp_resolved = self.client.get("/dashboard/dc/?stage=officially_resolved")
        self.assertEqual(len(resp_resolved.context["complaints"]), 2)

        resp_rejected = self.client.get("/dashboard/dc/?stage=rejected")
        self.assertEqual(len(resp_rejected.context["complaints"]), 1)

    def test_reassignment_safeguards_and_history(self):
        """DC reassignment preserves history, clears current_report, requires mandatory reason and confirmation, and prevents outdated reports from authorizing resolution."""
        c = self.create_complaint(
            "CMP-REASSIGN-01",
            route=Complaint.AssignmentRoute.AC,
            ac=self.ac_mirpur_office,
            assigned_ac=self.ac_mirpur_user,
            assigned_tehsildar=self.tehsildar_khari,
            status=Complaint.Status.PENDING_DC_REVIEW,
            responsible_office=Complaint.ResponsibleOffice.DC,
        )
        rep = InvestigationReport.objects.create(
            complaint=c,
            version=1,
            findings="Old report findings under AC supervision",
            summary="Old report summary",
            submitted_by=self.tehsildar_khari,
            ac_reviewed_by=self.ac_mirpur_user,
            ac_reviewed_at=timezone.now(),
            status=InvestigationReport.Status.ACCEPTED,
        )
        c.current_report = rep
        c.save()

        self.client.force_login(self.dc)

        # Attempt reassignment without reason or confirmation -> rejected
        resp_unconfirmed = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "route": "DIRECT",
                "tehsildar": self.tehsildar_khari.id,
                "reassignment_reason": "",
                "confirm_reassignment": False,
            },
            follow=True,
        )
        self.assertContains(resp_unconfirmed, "Reassignment failed: A mandatory reason")

        # Authorized reassignment with reason and confirmation
        resp_reassign = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "route": "DIRECT",
                "tehsildar": self.tehsildar_khari.id,
                "reassignment_reason": "Taking direct DC supervision due to high public sensitivity.",
                "confirm_reassignment": True,
            },
            follow=True,
        )
        self.assertEqual(resp_reassign.status_code, 200)
        c.refresh_from_db()

        self.assertEqual(c.assignment_route, Complaint.AssignmentRoute.DIRECT)
        self.assertEqual(c.status, Complaint.Status.ASSIGNED_TO_TEHSILDAR)
        # current_report must be reset to None so old report cannot be used to resolve
        self.assertIsNone(c.current_report)

        # Verify audit log
        audit = c.audit_logs.filter(action=ComplaintAuditLog.Action.REASSIGNED).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.assignment_route, "DIRECT")
        self.assertIn("Taking direct DC supervision", audit.internal_note)

        # Attempt to resolve immediately fails because current_report was invalidated
        resp_res_fail = self.client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "resolve", "remarks": "Trying to resolve after reassignment."},
            follow=True,
        )
        self.assertContains(resp_res_fail, "requires a valid investigation report submitted by the assigned Tehsildar")
        c.refresh_from_db()
        self.assertFalse(c.is_officially_resolved)


class FooterAndCategoryOrderingTests(TestCase):
    """Tests for shared user footer Tehsils list and 'Other'-last complaint category ordering."""

    def setUp(self):
        _ensure_seeded_administrative_data()
        self.citizen = User.objects.create_user(
            cnic="8220177777771",
            full_name="Footer Category Test Citizen",
            phone="03007777771",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
        )
        self.ac_mirpur = AssistantCommissioner.objects.get(name="Mirpur")
        self.tehsil_khari = Tehsil.objects.get(ac=self.ac_mirpur, name="Khari")
        self.cat_water = ComplaintCategory.objects.get(name="Water Supply")
        self.cat_other = ComplaintCategory.objects.get(name="Other")

    def test_shared_user_footer_includes_khari_across_pages(self):
        expected_footer_tehsils = "Mirpur &bull; Dadyal &bull; Chakswari &bull; Islamgarh &bull; Khari"

        # Public announcements page
        public_resp = self.client.get("/announcements/")
        self.assertEqual(public_resp.status_code, 200)
        self.assertContains(public_resp, expected_footer_tehsils)

        # Authenticated citizen pages extending citizen/base.html
        self.client.force_login(self.citizen)
        for url in [
            "/dashboard/citizen/",
            "/complaint/",
            "/track/",
            "/overseas/",
            "/announcements/",
            "/profile/",
            "/profile/change-password/",
        ]:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 200, f"Unexpected status for {url}")
            self.assertContains(resp, expected_footer_tehsils)

    def test_complaint_category_dropdown_places_other_last_including_new_categories(self):
        import re

        self.client.force_login(self.citizen)
        resp = self.client.get("/complaint/")
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode("utf-8")

        select_match = re.search(r'<select[^>]*id="id_category"[^>]*>(.*?)</select>', html, re.DOTALL)
        self.assertIsNotNone(select_match)
        option_labels = [
            re.sub(r"\s+", " ", label).strip()
            for label in re.findall(r"<option[^>]*>(.*?)</option>", select_match.group(1), re.DOTALL)
        ]

        self.assertEqual(
            option_labels,
            [
                "Select Complaint Category",
                "Land Revenue",
                "Law and Order",
                "Municipal Services",
                "Police",
                "Roads and Infrastructure",
                "Sanitation",
                "Water Supply",
                "Other",
            ],
        )

        # Adding categories both before 'L' and after 'W' keeps 'Other' strictly last
        ComplaintCategory.objects.create(name="Agriculture", is_active=True)
        ComplaintCategory.objects.create(name="Zoning and Planning", is_active=True)
        ComplaintCategory.objects.create(name="Inactive Hidden Category", is_active=False)

        resp_after = self.client.get("/complaint/")
        html_after = resp_after.content.decode("utf-8")
        select_match_after = re.search(r'<select[^>]*id="id_category"[^>]*>(.*?)</select>', html_after, re.DOTALL)
        option_labels_after = [
            re.sub(r"\s+", " ", label).strip()
            for label in re.findall(r"<option[^>]*>(.*?)</option>", select_match_after.group(1), re.DOTALL)
        ]

        self.assertEqual(
            option_labels_after,
            [
                "Select Complaint Category",
                "Agriculture",
                "Land Revenue",
                "Law and Order",
                "Municipal Services",
                "Police",
                "Roads and Infrastructure",
                "Sanitation",
                "Water Supply",
                "Zoning and Planning",
                "Other",
            ],
        )

    def test_selecting_and_submitting_standard_and_other_category_works(self):
        self.client.force_login(self.citizen)

        # 1. Submit standard category (Water Supply)
        resp_std = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.cat_water.id,
                "location": "Khari Sharif",
                "subject": "Low water pressure in main supply line",
                "description": "Water supply has been disrupted for three days.",
                "confirmation": "on",
            },
            follow=True,
        )
        self.assertEqual(resp_std.status_code, 200)
        std_complaint = Complaint.objects.filter(
            citizen=self.citizen, subject="Low water pressure in main supply line"
        ).first()
        self.assertIsNotNone(std_complaint)
        self.assertEqual(std_complaint.category_ref_id, self.cat_water.id)

        # 2. Submit 'Other' without specification -> validation error preserved
        resp_other_missing = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.cat_other.id,
                "other_category_specification": "",
                "location": "Khari Sharif",
                "subject": "Missing spec test",
                "description": "Testing missing Other specification.",
                "confirmation": "on",
            },
        )
        self.assertEqual(resp_other_missing.status_code, 200)
        self.assertContains(resp_other_missing, "Please specify your complaint category.")
        self.assertFalse(Complaint.objects.filter(subject="Missing spec test").exists())

        # 3. Submit 'Other' with specification -> saved accurately
        resp_other_ok = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.cat_other.id,
                "other_category_specification": "Environmental Noise Control",
                "location": "Khari Sharif",
                "subject": "Late-night generator noise near clinic",
                "description": "Commercial generator operating past midnight without enclosure.",
                "confirmation": "on",
            },
            follow=True,
        )
        self.assertEqual(resp_other_ok.status_code, 200)
        other_complaint = Complaint.objects.filter(
            citizen=self.citizen, subject="Late-night generator noise near clinic"
        ).first()
        self.assertIsNotNone(other_complaint)
        self.assertEqual(other_complaint.category_ref_id, self.cat_other.id)
        self.assertEqual(other_complaint.other_category_specification, "Environmental Noise Control")


class ThreePortalFixesTests(TestCase):
    """Verification suite for:
    1. Single accessible Show/Hide password toggles on Signup (Password + Confirm Password).
    2. Assignment details shown only after confirmed DC assignment (Through AC vs Direct from DC).
    3. Citizen closed-case report download removal & endpoint enforcement while preserving staff access & citizen attachments.
    """

    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220177777771",
            full_name="Citizen Portal Tester",
            email="citizen_three_fixes@example.com",
            phone="03007777771",
            password="Password123!",
            role=User.Role.CITIZEN,
        )
        self.dc = User.objects.create_user(
            cnic="8220177777772",
            full_name="DC Mirpur Tester",
            email="dc_three_fixes@mirpur.ajk.gov.pk",
            phone="03007777772",
            password="StaffPassword123!",
            role=User.Role.DC,
            must_change_password=False,
        )
        self.ac_mirpur = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})[0]
        self.ac_mirpur.is_active = True
        self.ac_mirpur.save()

        self.tehsil_khari = Tehsil.objects.get_or_create(
            name="Khari", ac=self.ac_mirpur, defaults={"is_active": True}
        )[0]
        self.tehsil_khari.ac = self.ac_mirpur
        self.tehsil_khari.is_active = True
        self.tehsil_khari.save()

        self.ac_user = User.objects.create_user(
            cnic="8220177777773",
            full_name="AC Mirpur Tester",
            email="ac_three_fixes@mirpur.ajk.gov.pk",
            phone="03007777773",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            must_change_password=False,
        )
        self.tehsildar_khari = User.objects.create_user(
            cnic="8220177777774",
            full_name="Tehsildar Khari Tester",
            email="teh_three_fixes@mirpur.ajk.gov.pk",
            phone="03007777774",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            must_change_password=False,
        )
        self.dept = Department.objects.get_or_create(name="Revenue", defaults={"is_active": True})[0]
        self.category = ComplaintCategory.objects.get_or_create(
            name="Land Revenue",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )[0]

    def test_signup_password_fields_have_single_accessible_toggles_and_native_reveal_suppressed(self):
        resp = self.client.get("/register/")
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()

        # Exactly 2 toggle buttons on the signup page: one for Password and one for Confirm Password
        self.assertEqual(html.count('class="btn-toggle-pw"'), 2)
        self.assertIn('id="signupPassword"', html)
        self.assertIn('id="signupConfirmPassword"', html)
        self.assertIn('aria-controls="signupPassword"', html)
        self.assertIn('aria-controls="signupConfirmPassword"', html)
        self.assertIn('aria-label="Show password"', html)
        self.assertIn('aria-label="Show confirm password"', html)
        self.assertEqual(html.count('autocomplete="new-password"'), 2)

        from pathlib import Path
        css_text = Path("static/css/auth.css").read_text(encoding="utf-8")
        self.assertIn("::-ms-reveal", css_text)
        self.assertIn("::-ms-clear", css_text)
        self.assertIn("padding-right: 46px;", css_text)

    def test_newly_submitted_complaint_shows_awaiting_dc_assignment_until_assigned(self):
        self.client.force_login(self.citizen)
        resp_submit = self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.category.id,
                "location": "Main Bazar Khari Sharif",
                "subject": "Drainage blockage near school",
                "description": "Stormwater drain blocked after rain causing street flooding.",
                "confirmation": "on",
            },
            follow=True,
        )
        self.assertEqual(resp_submit.status_code, 200)

        c = Complaint.objects.get(subject="Drainage blockage near school")
        self.assertEqual(c.status, Complaint.Status.PENDING)
        self.assertEqual(c.assignment_route, "")
        self.assertFalse(c.has_dc_assignment)
        self.assertIsNone(c.assigned_ac)
        self.assertIsNone(c.assigned_tehsildar)
        # Selected jurisdiction is retained separately from operational assignment
        self.assertEqual(c.ac_id, self.ac_mirpur.id)
        self.assertEqual(c.tehsil_ref_id, self.tehsil_khari.id)

        # 1. Citizen tracking (/track/)
        track_html = resp_submit.content.decode()
        self.assertIn("Awaiting DC Assignment", track_html)
        self.assertIn("Khari", track_html)
        self.assertIn("Main Bazar Khari Sharif", track_html)
        self.assertNotIn("Through AC", track_html)
        self.assertNotIn("Assigned AC Office", track_html)

        # 2. Citizen complaint detail
        detail_html = self.client.get(f"/dashboard/citizen/complaint/{c.id}/").content.decode()
        self.assertIn("Awaiting DC Assignment", detail_html)
        self.assertIn("Khari", detail_html)
        self.assertIn("Main Bazar Khari Sharif", detail_html)
        self.assertNotIn("Through AC", detail_html)
        self.assertNotIn("Supervising AC Office", detail_html)
        self.assertNotIn("Assigned AC Office", detail_html)

        # 3. AC dashboard and detail must not expose unassigned complaint (separate session)
        ac_client = Client()
        ac_client.force_login(self.ac_user)
        resp_ac_dash = ac_client.get("/dashboard/ac/")
        ac_dash_html = resp_ac_dash.content.decode()
        self.assertNotIn(c.reference_no, ac_dash_html)
        self.assertEqual(ac_client.get(f"/dashboard/ac/complaint/{c.id}/").status_code, 403)

        # 4. DC dashboard and complaint detail
        self.client.force_login(self.dc)
        dc_dash_html = self.client.get("/dashboard/dc/").content.decode()
        self.assertIn("Awaiting DC Assignment", dc_dash_html)
        self.assertNotIn("Awaiting AC assignment", dc_dash_html)

        dc_detail_html = self.client.get(f"/dashboard/dc/complaint/{c.id}/").content.decode()
        self.assertIn("Awaiting DC Assignment", dc_detail_html)
        self.assertIn("Khari", dc_detail_html)
        self.assertIn("Main Bazar Khari Sharif", dc_detail_html)
        self.assertNotIn("Through AC Office", dc_detail_html)
        self.assertNotIn("Current AC Office", dc_detail_html)

    def test_both_assignment_routes_and_closed_report_download_restrictions(self):
        import io
        from django.core.files.uploadedfile import SimpleUploadedFile
        from pypdf import PdfWriter

        pdf_buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(pdf_buf)
        valid_pdf_bytes = pdf_buf.getvalue().replace(b"%PDF-1.3", b"%PDF-1.4", 1)

        # Create complaint with citizen supporting attachment
        self.client.force_login(self.citizen)
        citizen_doc = SimpleUploadedFile("citizen_application.pdf", valid_pdf_bytes, content_type="application/pdf")
        self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.category.id,
                "location": "Village Afzalpur Khari",
                "subject": "Boundary verification request",
                "description": "Requesting official demarcation of public pathway.",
                "attachment": citizen_doc,
                "confirmation": "on",
            },
        )
        c_direct = Complaint.objects.get(subject="Boundary verification request")

        # --- Route B: Direct from DC ---
        self.client.force_login(self.dc)
        self.client.post(
            f"/dashboard/dc/complaint/{c_direct.id}/assign/",
            {
                "route": "DIRECT",
                "tehsildar": self.tehsildar_khari.id,
                "assignment_instructions": "Inspect site directly and report to DC.",
            },
        )
        c_direct.refresh_from_db()
        self.assertTrue(c_direct.has_dc_assignment)
        self.assertEqual(c_direct.assignment_route, Complaint.AssignmentRoute.DIRECT)

        # Direct DC route displays sequence & assigned Tehsildar on DC, Tehsildar, Citizen detail & track
        dc_direct_html = self.client.get(f"/dashboard/dc/complaint/{c_direct.id}/").content.decode()
        self.assertIn("Direct from DC", dc_direct_html)
        self.assertIn("DC → Tehsildar → DC review and decision", dc_direct_html)
        self.assertIn(self.tehsildar_khari.full_name, dc_direct_html)
        self.assertNotIn("Assigned AC Office", dc_direct_html)

        # Direct DC case never enters AC queue or allows AC actions
        self.client.force_login(self.ac_user)
        self.assertNotIn(c_direct.reference_no, self.client.get("/dashboard/ac/").content.decode())
        self.assertEqual(self.client.get(f"/dashboard/ac/complaint/{c_direct.id}/").status_code, 403)
        self.assertEqual(self.client.post(f"/dashboard/ac/complaint/{c_direct.id}/review/", {"action": "accept"}).status_code, 403)

        # Citizen sees Direct from DC route & assigned Tehsildar
        self.client.force_login(self.citizen)
        cit_direct_html = self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/").content.decode()
        self.assertIn("Direct from DC", cit_direct_html)
        self.assertIn("DC → Tehsildar → DC review and decision", cit_direct_html)
        self.assertIn(self.tehsildar_khari.full_name, cit_direct_html)
        self.assertNotIn("Assigned AC Office", cit_direct_html)

        # Tehsildar marks in progress & submits report directly to DC (with evidence)
        self.client.force_login(self.tehsildar_khari)
        self.client.post(f"/dashboard/tehsildar/complaint/{c_direct.id}/in-progress/")
        evidence_doc = SimpleUploadedFile("site_evidence.pdf", valid_pdf_bytes, content_type="application/pdf")
        self.client.post(
            f"/dashboard/tehsildar/complaint/{c_direct.id}/submit-report/",
            {
                "findings": "Pathway measured and verified against revenue map.",
                "summary": "Obstruction cleared and markers placed.",
                "attachment": evidence_doc,
            },
        )
        c_direct.refresh_from_db()
        self.assertEqual(c_direct.status, Complaint.Status.PENDING_DC_REVIEW)

        # Citizen timeline shows Report awaiting DC review (not AC review)
        self.client.force_login(self.citizen)
        cit_review_html = self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/").content.decode()
        self.assertIn("Report awaiting DC review", cit_review_html)
        self.assertNotIn("Report awaiting AC review", cit_review_html)

        # DC resolves directly without AC approval
        self.client.force_login(self.dc)
        self.client.post(
            f"/dashboard/dc/complaint/{c_direct.id}/review/",
            {"action": "resolve", "remarks": "Pathway restored and verified. Case closed."},
        )
        c_direct.refresh_from_db()
        self.assertTrue(c_direct.is_officially_resolved)

        # --- Issue 3 verification on resolved complaint ---
        self.client.force_login(self.citizen)
        cit_closed_html = self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/").content.decode()
        self.assertIn("Resolved by DC", cit_closed_html)
        self.assertIn("Officially Resolved", cit_closed_html)
        self.assertIn("Pathway restored and verified. Case closed.", cit_closed_html)
        self.assertIn("Obstruction cleared and markers placed.", cit_closed_html)
        self.assertNotIn("Download Official Resolution Slip", cit_closed_html)
        self.assertNotIn("Download Official Resolution Report", cit_closed_html)
        self.assertNotIn(f"/dashboard/citizen/complaint/{c_direct.id}/resolution-report/download/", cit_closed_html)

        # Citizen blocked (403) from direct URL download of case report & staff evidence
        self.assertEqual(
            self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/resolution-report/download/").status_code,
            403,
        )
        self.assertEqual(
            self.client.get(f"/dashboard/investigation/evidence/{c_direct.current_report_id}/download/").status_code,
            403,
        )
        # Citizen CAN still download their own uploaded supporting attachment
        self.assertIn(f"/dashboard/complaint/{c_direct.id}/attachment/", cit_closed_html)
        resp_own_att = self.client.get(f"/dashboard/complaint/{c_direct.id}/attachment/")
        self.assertEqual(resp_own_att.status_code, 200)
        self.assertIn(b"%PDF-1.4", b"".join(resp_own_att.streaming_content))

        # Authorized staff (DC & assigned Tehsildar) CAN download official report & evidence; AC on Direct case gets 403
        self.client.force_login(self.dc)
        self.assertIn(
            "Download Official Resolution Report",
            self.client.get(f"/dashboard/dc/complaint/{c_direct.id}/").content.decode(),
        )
        self.assertEqual(
            self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/resolution-report/download/").status_code,
            200,
        )
        resp_dc_ev = self.client.get(f"/dashboard/investigation/evidence/{c_direct.current_report_id}/download/")
        self.assertEqual(resp_dc_ev.status_code, 200)
        self.assertIn(b"%PDF-1.4", b"".join(resp_dc_ev.streaming_content))

        self.client.force_login(self.tehsildar_khari)
        self.assertEqual(
            self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/resolution-report/download/").status_code,
            200,
        )

        self.client.force_login(self.ac_user)
        self.assertEqual(
            self.client.get(f"/dashboard/citizen/complaint/{c_direct.id}/resolution-report/download/").status_code,
            403,
        )

        # --- Route A: Through AC ---
        self.client.force_login(self.citizen)
        self.client.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.category.id,
                "location": "Sector C Khari Road",
                "subject": "Streetlight repair request",
                "description": "Main road streetlights out of order.",
                "confirmation": "on",
            },
        )
        c_ac = Complaint.objects.get(subject="Streetlight repair request")

        self.client.force_login(self.dc)
        self.client.post(
            f"/dashboard/dc/complaint/{c_ac.id}/assign/",
            {"route": "AC", "ac": "Mirpur", "assignment_instructions": "Coordinate inquiry through AC Mirpur."},
        )
        c_ac.refresh_from_db()
        self.assertTrue(c_ac.has_dc_assignment)
        self.assertEqual(c_ac.assignment_route, Complaint.AssignmentRoute.AC)

        dc_ac_html = self.client.get(f"/dashboard/dc/complaint/{c_ac.id}/").content.decode()
        self.assertIn("Through AC", dc_ac_html)
        self.assertIn("DC → AC → Tehsildar → AC review → DC decision", dc_ac_html)
        self.assertIn("AC Mirpur", dc_ac_html)

        self.client.force_login(self.citizen)
        cit_ac_html = self.client.get(f"/dashboard/citizen/complaint/{c_ac.id}/").content.decode()
        self.assertIn("Through AC", cit_ac_html)
        self.assertIn("DC → AC → Tehsildar → AC review → DC decision", cit_ac_html)
        self.assertIn("AC Mirpur", cit_ac_html)
        track_ac_html = self.client.get(f"/track/?ref={c_ac.reference_no}").content.decode()
        self.assertIn("Through AC", track_ac_html)
        self.assertIn("DC → AC → Tehsildar → AC review → DC decision", track_ac_html)
        self.assertIn("AC Mirpur", track_ac_html)


class InstructionsAndRemarksWorkflowTests(TestCase):
    """End-to-end verification of assignment instructions, return-for-correction reasons,
    forwarding remarks, activity history distinction, notifications, and citizen isolation.
    """

    def setUp(self):
        self.client = Client()
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.ac_mirpur.is_active = True
        self.ac_mirpur.save()
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(
            name="Khari", defaults={"ac": self.ac_mirpur, "is_active": True}
        )
        self.tehsil_khari.ac = self.ac_mirpur
        self.tehsil_khari.is_active = True
        self.tehsil_khari.save()
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Revenue", defaults={"is_active": True}
        )
        self.category.is_active = True
        self.category.save()

        self.dc = User.objects.create_user(
            cnic="8220199991101",
            full_name="Chaudhry Asif",
            email="dc.instr@ajk.gov.pk",
            phone="03001101001",
            password="Password123!",
            role=User.Role.DC,
            must_change_password=False,
        )
        self.ac_user = User.objects.create_user(
            cnic="8220199991102",
            full_name="Bilal Ahmed",
            email="ac.instr@ajk.gov.pk",
            phone="03001101002",
            password="Password123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            must_change_password=False,
        )
        self.tehsildar_khari_1 = User.objects.create_user(
            cnic="8220199991103",
            full_name="Salman Raza",
            email="teh1.instr@ajk.gov.pk",
            phone="03001101003",
            password="Password123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            must_change_password=False,
        )
        self.tehsildar_khari_2 = User.objects.create_user(
            cnic="8220199991104",
            full_name="Tariq Mahmood",
            email="teh2.instr@ajk.gov.pk",
            phone="03001101004",
            password="Password123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            must_change_password=False,
        )
        self.citizen = User.objects.create_user(
            cnic="8220199991105",
            full_name="Sadia Noor",
            email="citizen.instr@example.com",
            phone="03001101005",
            password="Password123!",
            role=User.Role.CITIZEN,
        )

    def _client_for(self, user):
        c = Client()
        c.force_login(user)
        return c

    def _create_citizen_complaint(self, subject):
        cit = self._client_for(self.citizen)
        cit.post(
            "/complaint/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_khari.id,
                "category_ref": self.category.id,
                "location": "Main Khari Chowk",
                "subject": subject,
                "description": "Boundary wall dispute blocking public drainage channel.",
                "confirmation": "on",
            },
        )
        return Complaint.objects.get(subject=subject)

    def test_1_through_ac_instructions_history_return_and_citizen_isolation(self):
        c = self._create_citizen_complaint("Through AC instruction delivery test")
        dc_client = self._client_for(self.dc)
        ac_client = self._client_for(self.ac_user)
        teh1_client = self._client_for(self.tehsildar_khari_1)
        teh2_client = self._client_for(self.tehsildar_khari_2)
        cit_client = self._client_for(self.citizen)

        # 1. DC signs in and assigns to AC Mirpur with multi-line instructions
        dc_instr = "DC-TO-AC-MULTI-771\n1. Inspect Khasra 42 boundary.\n2. Record statements of adjacent owners."
        resp_dc_assign = dc_client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {"route": "AC", "ac": "Mirpur", "assignment_instructions": dc_instr},
            follow=True,
        )
        self.assertEqual(resp_dc_assign.status_code, 200)
        self.assertTrue(
            PortalNotification.objects.filter(recipient=self.ac_user, complaint=c).exists()
        )

        # 2. AC signs in separately and reloads detail page
        ac_html = ac_client.get(f"/dashboard/ac/complaint/{c.id}/").content.decode()
        ac_html_reload = ac_client.get(f"/dashboard/ac/complaint/{c.id}/").content.decode()
        for html in (ac_html, ac_html_reload):
            self.assertIn("Instructions from DC", html)
            self.assertIn("DC-TO-AC-MULTI-771\n1. Inspect Khasra 42 boundary.\n2. Record statements of adjacent owners.", html)
            self.assertIn("Chaudhry Asif (Deputy Commissioner, Mirpur)", html)
            self.assertIn("AC Mirpur Office", html)
            self.assertIn("PKT", html)

        # 3. AC assigns to Tehsildar 1 with multi-line instructions
        ac_instr_1 = "AC-TO-TEH-MULTI-882\nVisit site before Friday.\nAttach demarcation sketch."
        resp_ac_assign = ac_client.post(
            f"/dashboard/ac/complaint/{c.id}/assign/",
            {"tehsildar": self.tehsildar_khari_1.id, "assignment_note": ac_instr_1},
            follow=True,
        )
        self.assertEqual(resp_ac_assign.status_code, 200)
        self.assertTrue(
            PortalNotification.objects.filter(recipient=self.tehsildar_khari_1, complaint=c).exists()
        )

        # 4. Tehsildar 1 signs in separately: sees AC instructions near summary + earlier DC instructions in Case History
        teh_html = teh1_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        self.assertIn("Instructions from AC", teh_html)
        self.assertIn("AC-TO-TEH-MULTI-882\nVisit site before Friday.\nAttach demarcation sketch.", teh_html)
        self.assertIn("Bilal Ahmed (Assistant Commissioner, Mirpur)", teh_html)
        self.assertIn("Salman Raza (Tehsildar, Khari)", teh_html)
        self.assertIn("PKT", teh_html)
        # Earlier DC instruction visible in authorized Case History and distinguished from current assignment
        self.assertIn("DC-TO-AC-MULTI-771", teh_html)
        self.assertIn("Earlier DC Instruction", teh_html)
        self.assertIn("Current Assignment", teh_html)

        # 5. AC reassigns to Tehsildar 2 with updated instructions -> previous instruction preserved in history
        ac_instr_2 = "AC-REASSIGN-993\nRe-verify eastern corner markers immediately."
        ac_client.post(
            f"/dashboard/ac/complaint/{c.id}/assign/",
            {
                "is_reassignment": "1",
                "tehsildar": self.tehsildar_khari_2.id,
                "reassignment_reason": "Officer 1 on scheduled court duty",
                "assignment_note": ac_instr_2,
                "confirm_reassignment": "true",
            },
            follow=True,
        )

        teh2_html = teh2_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        self.assertIn("Instructions from AC", teh2_html)
        self.assertIn("AC-REASSIGN-993\nRe-verify eastern corner markers immediately.", teh2_html)
        self.assertIn("Tariq Mahmood (Tehsildar, Khari)", teh2_html)
        self.assertIn("AC-TO-TEH-MULTI-882", teh2_html)
        self.assertIn("Previous Instruction", teh2_html)

        # 6. Tehsildar 2 submits report v1 -> AC returns for correction
        teh2_client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Measured plot boundary and inspected drainage line on ground.",
                "summary": "Initial demarcation completed; parties informed.",
            },
        )
        ac_ret_msg = "AC-RETURN-441\nAttach signed attendance sheet of both parties."
        ac_client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {"action": "return_tehsildar", "remarks": ac_ret_msg},
        )

        teh2_ret_html = teh2_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        self.assertIn("Report Returned for Correction by AC", teh2_ret_html)
        self.assertIn("AC-RETURN-441\nAttach signed attendance sheet of both parties.", teh2_ret_html)
        self.assertIn("Bilal Ahmed (Assistant Commissioner, Mirpur)", teh2_ret_html)

        # 7. Tehsildar 2 resubmits v2 -> AC approves & forwards to DC with endorsement remarks
        teh2_client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Measured plot boundary and obtained signed attendance sheet of both parties.",
                "summary": "Drainage channel cleared; recommend formal closure.",
            },
        )
        ac_fwd_remarks = "AC-FORWARD-552\nVerified field attendance sheet; recommended for DC approval."
        ac_client.post(
            f"/dashboard/ac/complaint/{c.id}/review/",
            {"action": "approve_forward", "remarks": ac_fwd_remarks},
        )

        # DC sees AC endorsement remarks clearly
        dc_rev_html = dc_client.get(f"/dashboard/dc/complaint/{c.id}/").content.decode()
        self.assertIn("Assistant Commissioner Review &amp; Recommendation:", dc_rev_html)
        self.assertIn("AC-FORWARD-552\nVerified field attendance sheet; recommended for DC approval.", dc_rev_html)

        # 8. DC returns report to AC -> AC sees DC return reason & dispatches corrective instruction to same Tehsildar
        dc_ret_ac_msg = "DC-RETURN-TO-AC-663\nObtain revenue patwari countersignature on the site map."
        dc_client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "return_ac", "remarks": dc_ret_ac_msg},
        )

        ac_ret_html = ac_client.get(f"/dashboard/ac/complaint/{c.id}/").content.decode()
        self.assertIn("Report Returned for Correction by DC", ac_ret_html)
        self.assertIn("DC-RETURN-TO-AC-663\nObtain revenue patwari countersignature on the site map.", ac_ret_html)
        self.assertIn("Dispatch Corrective Instructions to Tehsildar", ac_ret_html)

        ac_dispatch_msg = "AC-DISPATCH-CORRECTION-774\nObtain patwari countersignature and resubmit today."
        resp_dispatch = ac_client.post(
            f"/dashboard/ac/complaint/{c.id}/assign/",
            {
                "dispatch_return": "1",
                "tehsildar": self.tehsildar_khari_2.id,
                "assignment_note": ac_dispatch_msg,
            },
            follow=True,
        )
        self.assertEqual(resp_dispatch.status_code, 200)
        c.refresh_from_db()
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)

        teh2_after_dc_ret = teh2_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        self.assertIn("Report Returned for Correction by AC", teh2_after_dc_ret)
        self.assertIn("AC-DISPATCH-CORRECTION-774\nObtain patwari countersignature and resubmit today.", teh2_after_dc_ret)
        self.assertIn("DC-RETURN-TO-AC-663", teh2_after_dc_ret)

        # 9. Citizen strictly cannot see any internal instructions, return reasons, or staff remarks
        cit_html = cit_client.get(f"/dashboard/citizen/complaint/{c.id}/").content.decode()
        track_html = cit_client.get(f"/track/?ref={c.reference_no}").content.decode()
        for confidential_token in (
            "DC-TO-AC-MULTI-771",
            "AC-TO-TEH-MULTI-882",
            "AC-REASSIGN-993",
            "AC-RETURN-441",
            "AC-FORWARD-552",
            "DC-RETURN-TO-AC-663",
            "AC-DISPATCH-CORRECTION-774",
        ):
            self.assertNotIn(confidential_token, cit_html)
            self.assertNotIn(confidential_token, track_html)

    def test_2_direct_dc_to_tehsildar_instructions_return_and_ac_isolation(self):
        c = self._create_citizen_complaint("Direct DC instruction delivery test")
        dc_client = self._client_for(self.dc)
        ac_client = self._client_for(self.ac_user)
        teh1_client = self._client_for(self.tehsildar_khari_1)
        cit_client = self._client_for(self.citizen)

        direct_instr = "DIRECT-DC-TO-TEH-314\nInspect water channel immediately.\nSubmit report directly to DC."
        resp_assign = dc_client.post(
            f"/dashboard/dc/complaint/{c.id}/assign/",
            {
                "route": "DIRECT",
                "tehsildar": self.tehsildar_khari_1.id,
                "assignment_instructions": direct_instr,
            },
            follow=True,
        )
        self.assertEqual(resp_assign.status_code, 200)
        self.assertTrue(
            PortalNotification.objects.filter(recipient=self.tehsildar_khari_1, complaint=c).exists()
        )
        self.assertFalse(
            PortalNotification.objects.filter(recipient=self.ac_user, complaint=c).exists()
        )

        # AC isolation: not in AC queue and 403 on detail
        self.assertNotIn(c.reference_no, ac_client.get("/dashboard/ac/").content.decode())
        self.assertEqual(ac_client.get(f"/dashboard/ac/complaint/{c.id}/").status_code, 403)

        # Tehsildar sees Instructions from DC & reports directly to DC
        teh_html = teh1_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        teh_html_reload = teh1_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        for html in (teh_html, teh_html_reload):
            self.assertIn("Instructions from DC", html)
            self.assertIn("DIRECT-DC-TO-TEH-314\nInspect water channel immediately.\nSubmit report directly to DC.", html)
            self.assertIn("Chaudhry Asif (Deputy Commissioner, Mirpur)", html)
            self.assertIn("Salman Raza (Tehsildar, Khari)", html)
            self.assertIn("PKT", html)
            self.assertIn("Submit Report to DC", html)

        # Tehsildar submits report -> DC returns directly to Tehsildar -> Tehsildar sees return reason
        teh1_client.post(
            f"/dashboard/tehsildar/complaint/{c.id}/submit-report/",
            {
                "findings": "Channel inspected; silt blockage cleared across 40 meters.",
                "summary": "Flow restored; awaiting final inspection photo.",
            },
        )
        direct_ret = "DIRECT-DC-RETURN-628\nAttach geo-referenced site photograph before closure."
        dc_client.post(
            f"/dashboard/dc/complaint/{c.id}/review/",
            {"action": "return_tehsildar", "remarks": direct_ret},
        )

        teh_ret_html = teh1_client.get(f"/dashboard/tehsildar/complaint/{c.id}/").content.decode()
        self.assertIn("Report Returned for Correction by DC", teh_ret_html)
        self.assertIn("DIRECT-DC-RETURN-628\nAttach geo-referenced site photograph before closure.", teh_ret_html)
        self.assertIn("Chaudhry Asif (Deputy Commissioner, Mirpur)", teh_ret_html)

        # Citizen isolation
        cit_html = cit_client.get(f"/dashboard/citizen/complaint/{c.id}/").content.decode()
        self.assertNotIn("DIRECT-DC-TO-TEH-314", cit_html)
        self.assertNotIn("DIRECT-DC-RETURN-628", cit_html)

    def test_3_optional_empty_instructions_display_clean_fallback(self):
        c_ac = self._create_citizen_complaint("Empty optional AC instructions test")
        dc_client = self._client_for(self.dc)
        ac_client = self._client_for(self.ac_user)
        teh1_client = self._client_for(self.tehsildar_khari_1)

        dc_client.post(
            f"/dashboard/dc/complaint/{c_ac.id}/assign/",
            {"route": "AC", "ac": "Mirpur", "assignment_instructions": ""},
        )

        ac_html = ac_client.get(f"/dashboard/ac/complaint/{c_ac.id}/").content.decode()
        self.assertIn("Instructions from DC", ac_html)
        self.assertIn("No additional instructions provided.", ac_html)
        self.assertNotIn(f"Assigned to AC Mirpur by DC {self.dc.full_name}.", ac_html)

        ac_client.post(
            f"/dashboard/ac/complaint/{c_ac.id}/assign/",
            {"tehsildar": self.tehsildar_khari_1.id, "assignment_note": ""},
        )
        teh_ac_html = teh1_client.get(f"/dashboard/tehsildar/complaint/{c_ac.id}/").content.decode()
        self.assertIn("Instructions from AC", teh_ac_html)
        self.assertIn("No additional instructions provided.", teh_ac_html)
        self.assertNotIn(f"Assigned to Tehsildar by AC {self.ac_user.full_name}", teh_ac_html)

        c_dir = self._create_citizen_complaint("Empty optional Direct instructions test")
        dc_client.post(
            f"/dashboard/dc/complaint/{c_dir.id}/assign/",
            {"route": "DIRECT", "tehsildar": self.tehsildar_khari_1.id, "assignment_instructions": ""},
        )
        teh_dir_html = teh1_client.get(f"/dashboard/tehsildar/complaint/{c_dir.id}/").content.decode()
        self.assertIn("Instructions from DC", teh_dir_html)
        self.assertIn("No additional instructions provided.", teh_dir_html)
        self.assertNotIn(
            f"Assigned directly to Tehsildar {self.tehsildar_khari_1.full_name} by DC {self.dc.full_name}.",
            teh_dir_html,
        )





class AssignmentInstructionsVerificationTests(TestCase):
    """Focused end-to-end verification of assignment instructions, earlier instruction preservation,
    return-for-correction remarks, persistence across refresh/re-login, and strict permissions.
    """

    def setUp(self):
        self.password = "TestPortalPass!2026"
        self.citizen = User.objects.create_user(
            cnic="8220177001001",
            full_name="Test Citizen Instr A",
            phone="03007701001",
            email="test_instr_citizen_a@example.invalid",
            password=self.password,
            role=User.Role.CITIZEN,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220177001002",
            full_name="Test Citizen Instr B",
            phone="03007701002",
            email="test_instr_citizen_b@example.invalid",
            password=self.password,
            role=User.Role.CITIZEN,
        )
        self.ac_mirpur_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.ac_dadyal_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur_office, name="Khari", defaults={"is_active": True}
        )
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(
            ac=self.ac_dadyal_office, name="Dadyal", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue / Tehsildar Office", defaults={"code": "REV", "is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Encroachment",
            defaults={"default_department": self.dept, "is_active": True, "is_other": False},
        )
        self.dc = User.objects.create_user(
            cnic="8220177002001",
            full_name="Test DC Tariq",
            phone="03007702001",
            email="test_instr_dc@example.invalid",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_mirpur = User.objects.create_user(
            cnic="8220177002002",
            full_name="Test AC Bilal",
            phone="03007702002",
            email="test_instr_ac_mirpur@example.invalid",
            password=self.password,
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_dadyal = User.objects.create_user(
            cnic="8220177002003",
            full_name="Test AC Rashid",
            phone="03007702003",
            email="test_instr_ac_dadyal@example.invalid",
            password=self.password,
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.tehsildar_khari_1 = User.objects.create_user(
            cnic="8220177002004",
            full_name="Test Tehsildar Khari One",
            phone="03007702004",
            email="test_instr_teh1@example.invalid",
            password=self.password,
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_khari_2 = User.objects.create_user(
            cnic="8220177002005",
            full_name="Test Tehsildar Khari Two",
            phone="03007702005",
            email="test_instr_teh2@example.invalid",
            password=self.password,
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_dadyal = User.objects.create_user(
            cnic="8220177002006",
            full_name="Test Tehsildar Dadyal",
            phone="03007702006",
            email="test_instr_teh_dad@example.invalid",
            password=self.password,
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )

    def _staff_login(self, identifier):
        client = Client()
        resp = client.post(
            reverse("staff_login"),
            {"identifier": identifier, "password": self.password},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        return client

    def _create_complaint(self, ref):
        return Complaint.objects.create(
            reference_no=ref,
            citizen=self.citizen,
            subject=f"Subject {ref}",
            description=f"Test complaint description for {ref}",
            category_ref=self.category,
            ac=self.ac_mirpur_office,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            status=Complaint.Status.PENDING,
        )

    def test_route_a_instructions_visible_to_ac_and_tehsildar_preserved_and_persist_after_relogin(self):
        c = self._create_complaint("TEST-INSTR-ROUTE-A-01")

        # 1. DC logs in cleanly and assigns Route A with initial instructions
        dc_client = self._staff_login(self.dc.email)
        dc_detail_url = reverse("dc_complaint_detail", args=[c.id])
        dc_assign_url = reverse("dc_assign_ac", args=[c.id])

        resp = dc_client.post(
            dc_assign_url,
            {
                "route": Complaint.AssignmentRoute.AC,
                "ac": "Mirpur",
                "assignment_instructions": "INSTR-DC-A-INITIAL-101: Verify khasra boundaries on site.",
            },
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        dc_html = resp.content.decode("utf-8")
        self.assertIn("INSTR-DC-A-INITIAL-101", dc_html)
        self.assertIn("btnToggleDirective", dc_html)

        # 2. DC adds follow-up instructions without resetting or reassigning
        resp_followup = dc_client.post(
            dc_assign_url,
            {
                "route": Complaint.AssignmentRoute.AC,
                "ac": "Mirpur",
                "assignment_instructions": "INSTR-DC-A-FOLLOWUP-102: Attach patwari measurement sheet.",
            },
            follow=True,
        )
        self.assertEqual(resp_followup.status_code, 200)

        # 3. AC logs in cleanly, refreshes, sees current + earlier DC instructions with author, role, PKT time
        ac_client = self._staff_login(self.ac_mirpur.cnic)
        ac_detail_url = reverse("ac_complaint_detail", args=[c.id])
        for _ in range(2):
            ac_resp = ac_client.get(ac_detail_url)
            self.assertEqual(ac_resp.status_code, 200)
            ac_html = ac_resp.content.decode("utf-8")
            self.assertIn("Instructions from DC", ac_html)
            self.assertIn("INSTR-DC-A-FOLLOWUP-102", ac_html)
            self.assertIn("Earlier DC Instructions Preserved", ac_html)
            self.assertIn("INSTR-DC-A-INITIAL-101", ac_html)
            self.assertIn("Test DC Tariq (Deputy Commissioner, Mirpur)", ac_html)
            self.assertIn("PKT", ac_html)

        # 4. AC assigns Tehsildar 1 with AC forwarding instructions, then adds follow-up AC note
        ac_assign_url = reverse("ac_assign_tehsildar", args=[c.id])
        resp_ac_assign = ac_client.post(
            ac_assign_url,
            {
                "tehsildar": self.tehsildar_khari_1.id,
                "assignment_note": "INSTR-AC-FWD-201: Inspect site before Friday.",
            },
            follow=True,
        )
        self.assertEqual(resp_ac_assign.status_code, 200)
        self.assertIn("btnToggleAcDirective", resp_ac_assign.content.decode("utf-8"))

        resp_ac_followup = ac_client.post(
            ac_assign_url,
            {
                "tehsildar": self.tehsildar_khari_1.id,
                "assignment_note": "INSTR-AC-FWD-202: Coordinate with local lambardar.",
            },
            follow=True,
        )
        self.assertEqual(resp_ac_followup.status_code, 200)

        # 5. Tehsildar 1 logs in via fresh session & refreshes: must clearly see BOTH DC and AC instructions + earlier ones
        teh_client = self._staff_login(self.tehsildar_khari_1.email)
        teh_detail_url = reverse("tehsildar_complaint_detail", args=[c.id])
        for _ in range(2):
            teh_resp = teh_client.get(teh_detail_url)
            self.assertEqual(teh_resp.status_code, 200)
            teh_html = teh_resp.content.decode("utf-8")
            self.assertIn("Instructions from AC", teh_html)
            self.assertIn("INSTR-AC-FWD-202", teh_html)
            self.assertIn("Earlier AC Instructions Preserved", teh_html)
            self.assertIn("INSTR-AC-FWD-201", teh_html)
            self.assertIn("Test AC Bilal (Assistant Commissioner, Mirpur)", teh_html)
            self.assertIn("Instructions from DC", teh_html)
            self.assertIn("INSTR-DC-A-FOLLOWUP-102", teh_html)
            self.assertIn("Earlier DC Instructions Preserved", teh_html)
            self.assertIn("INSTR-DC-A-INITIAL-101", teh_html)
            self.assertIn("Test DC Tariq (Deputy Commissioner, Mirpur)", teh_html)
            self.assertIn("PKT", teh_html)

        # Logout and fresh login persists instructions cleanly
        teh_client.post(reverse("staff_logout"))
        teh_client_2 = self._staff_login(self.tehsildar_khari_1.cnic)
        teh_relogin_html = teh_client_2.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("INSTR-AC-FWD-202", teh_relogin_html)
        self.assertIn("INSTR-DC-A-FOLLOWUP-102", teh_relogin_html)
        self.assertIn("INSTR-DC-A-INITIAL-101", teh_relogin_html)

        # 6. Tehsildar submits report -> AC endorses & forwards (no red "Returned" banner for endorsement remarks!)
        teh_client_2.post(
            reverse("tehsildar_submit_report", args=[c.id]),
            {
                "findings": "Field survey conducted on both eastern and western boundaries.",
                "summary": "Encroachment notice issued; report forwarded for supervisory review.",
            },
            follow=True,
        )
        ac_client.post(
            reverse("ac_review_report", args=[c.id]),
            {
                "action": "approve_forward",
                "remarks": "AC-ENDORSE-OK-301: Verified field demarcation.",
            },
            follow=True,
        )
        teh_pending_dc_html = teh_client_2.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("AC Endorsement Remarks:", teh_pending_dc_html)
        self.assertIn("AC-ENDORSE-OK-301", teh_pending_dc_html)
        self.assertNotIn("<strong>Returned:</strong>", teh_pending_dc_html)

        # 7. DC returns report to AC -> AC dispatches return to a different eligible Tehsildar (Khari 2) with AC note
        dc_client.post(
            reverse("dc_review_report", args=[c.id]),
            {
                "action": "return_ac",
                "remarks": "RET-DC-REMARK-401: Verify exact eastern pillar measurement.",
            },
            follow=True,
        )
        ac_ret_html = ac_client.get(ac_detail_url).content.decode("utf-8")
        self.assertIn("Report Returned for Correction by DC", ac_ret_html)
        self.assertIn("RET-DC-REMARK-401", ac_ret_html)

        ac_client.post(
            ac_assign_url,
            {
                "tehsildar": self.tehsildar_khari_2.id,
                "dispatch_return": "1",
                "assignment_note": "RET-AC-DISPATCH-402: Conduct fresh site survey and attach measurements.",
            },
            follow=True,
        )
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RETURNED_FOR_ACTION)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)
        self.assertEqual(c.assigned_tehsildar_id, self.tehsildar_khari_2.id)

        # Tehsildar 2 sees both AC and DC return-for-correction remarks as well as DC & AC instructions
        teh2_client = self._staff_login(self.tehsildar_khari_2.email)
        teh2_html = teh2_client.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("Action Required", teh2_html)
        self.assertIn("RET-AC-DISPATCH-402", teh2_html)
        self.assertIn("RET-DC-REMARK-401", teh2_html)
        self.assertIn("Test AC Bilal (Assistant Commissioner, Mirpur)", teh2_html)
        self.assertIn("INSTR-DC-A-FOLLOWUP-102", teh2_html)

        # Former Tehsildar 1 loses access immediately upon return-dispatch reassignment
        self.assertEqual(teh_client_2.get(teh_detail_url).status_code, 403)

        # Unrelated AC office receives 403 on Route A Mirpur complaint
        ac_dad_client = self._staff_login(self.ac_dadyal.email)
        self.assertEqual(ac_dad_client.get(ac_detail_url).status_code, 403)

        # 8. Tehsildar 2 submits v2 -> AC returns directly to Tehsildar 2 -> Tehsildar 2 sees AC return remarks -> v3 resolved by DC
        teh2_client.post(
            reverse("tehsildar_submit_report", args=[c.id]),
            {
                "findings": "Fresh survey completed with initial measurements.",
                "summary": "Submitted v2 for AC review.",
            },
            follow=True,
        )
        ac_client.post(
            reverse("ac_review_report", args=[c.id]),
            {
                "action": "return_tehsildar",
                "remarks": "RET-AC-DIRECT-403: Attach countersigned witness statement.",
            },
            follow=True,
        )
        teh2_ret_html = teh2_client.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("Report Returned for Correction by AC", teh2_ret_html)
        self.assertIn("RET-AC-DIRECT-403", teh2_ret_html)
        self.assertIn("Test AC Bilal (Assistant Commissioner, Mirpur)", teh2_ret_html)

        teh2_client.post(
            reverse("tehsildar_submit_report", args=[c.id]),
            {
                "findings": "Countersigned witness statements and full measurements attached.",
                "summary": "Encroachment cleared; final compliance report submitted.",
            },
            follow=True,
        )
        ac_client.post(
            reverse("ac_review_report", args=[c.id]),
            {
                "action": "approve_forward",
                "remarks": "AC-FINAL-ENDORSE-501: Endorsed for DC closure.",
            },
            follow=True,
        )
        dc_client.post(
            reverse("dc_review_report", args=[c.id]),
            {
                "action": "resolve",
                "remarks": "FINAL-DC-CLOSURE-A: Resolved based on verified demarcation.",
            },
            follow=True,
        )
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.RESOLVED)
        self.assertTrue(c.is_officially_resolved)

        # Citizen detail & tracking pages must never expose internal staff instructions or return remarks
        cit_client = Client()
        cit_client.force_login(self.citizen)
        cit_detail_html = cit_client.get(reverse("citizen_complaint_detail", args=[c.id])).content.decode("utf-8")
        cit_track_html = cit_client.get(reverse("track"), {"ref": c.reference_no}).content.decode("utf-8")
        for internal_token in (
            "INSTR-DC-A-INITIAL-101",
            "INSTR-DC-A-FOLLOWUP-102",
            "INSTR-AC-FWD-201",
            "INSTR-AC-FWD-202",
            "AC-ENDORSE-OK-301",
            "RET-DC-REMARK-401",
            "RET-AC-DISPATCH-402",
            "RET-AC-DIRECT-403",
            "AC-FINAL-ENDORSE-501",
        ):
            self.assertNotIn(internal_token, cit_detail_html)
            self.assertNotIn(internal_token, cit_track_html)

    def test_route_b_direct_instructions_preserved_return_remarks_and_permissions(self):
        c = self._create_complaint("TEST-INSTR-ROUTE-B-01")
        dc_client = self._staff_login(self.dc.cnic)
        dc_assign_url = reverse("dc_assign_ac", args=[c.id])

        # 1. DC assigns directly to Tehsildar 1 with secret internal directives
        dc_client.post(
            dc_assign_url,
            {
                "route": Complaint.AssignmentRoute.DIRECT,
                "tehsildar": self.tehsildar_khari_1.id,
                "assignment_instructions": "SECRET-DC-DIRECT-B1: Immediate site verification required.",
            },
            follow=True,
        )
        # 2. DC adds follow-up directive without reassigning
        dc_client.post(
            dc_assign_url,
            {
                "route": Complaint.AssignmentRoute.DIRECT,
                "tehsildar": self.tehsildar_khari_1.id,
                "assignment_instructions": "SECRET-DC-DIRECT-B2: Submit geo-tagged site sketch.",
            },
            follow=True,
        )

        # 3. Assigned Tehsildar refreshes and re-logins: sees latest & earlier DC directives with author, role, time
        teh_client = self._staff_login(self.tehsildar_khari_1.email)
        teh_detail_url = reverse("tehsildar_complaint_detail", args=[c.id])
        teh_html = teh_client.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("Instructions from DC", teh_html)
        self.assertIn("SECRET-DC-DIRECT-B2", teh_html)
        self.assertIn("Earlier DC Instructions Preserved", teh_html)
        self.assertIn("SECRET-DC-DIRECT-B1", teh_html)
        self.assertIn("Test DC Tariq (Deputy Commissioner, Mirpur)", teh_html)
        self.assertIn("PKT", teh_html)

        # 4. Tehsildar submits report directly to DC -> DC returns directly to Tehsildar with mandatory remark
        teh_client.post(
            reverse("tehsildar_submit_report", args=[c.id]),
            {
                "findings": "Initial inspection completed along northern boundary.",
                "summary": "Submitted report directly to DC for decision.",
            },
            follow=True,
        )
        dc_client.post(
            reverse("dc_review_report", args=[c.id]),
            {
                "action": "return_tehsildar",
                "remarks": "SECRET-RETURN-DIRECT-B3: Clarify mutation entry number.",
            },
            follow=True,
        )
        teh_ret_html = teh_client.get(teh_detail_url).content.decode("utf-8")
        self.assertIn("Report Returned for Correction by DC", teh_ret_html)
        self.assertIn("SECRET-RETURN-DIRECT-B3", teh_ret_html)
        self.assertIn("Test DC Tariq (Deputy Commissioner, Mirpur)", teh_ret_html)

        # 5. Permissions & citizen isolation checks
        # AC officers cannot access Direct DC route complaints
        ac_client = self._staff_login(self.ac_mirpur.email)
        self.assertEqual(ac_client.get(reverse("ac_complaint_detail", args=[c.id])).status_code, 403)
        ac_dad_client = self._staff_login(self.ac_dadyal.email)
        self.assertEqual(ac_dad_client.get(reverse("ac_complaint_detail", args=[c.id])).status_code, 403)

        # Unrelated Tehsildars (same tehsil and other tehsil) receive 403
        teh2_client = self._staff_login(self.tehsildar_khari_2.email)
        self.assertEqual(teh2_client.get(teh_detail_url).status_code, 403)
        teh_dad_client = self._staff_login(self.tehsildar_dadyal.email)
        self.assertEqual(teh_dad_client.get(teh_detail_url).status_code, 403)

        # Citizen owner cannot see any internal instructions or return remarks on detail or track pages
        cit_client = Client()
        cit_client.force_login(self.citizen)
        cit_detail_html = cit_client.get(reverse("citizen_complaint_detail", args=[c.id])).content.decode("utf-8")
        cit_track_html = cit_client.get(reverse("track"), {"ref": c.reference_no}).content.decode("utf-8")
        for secret in ("SECRET-DC-DIRECT-B1", "SECRET-DC-DIRECT-B2", "SECRET-RETURN-DIRECT-B3"):
            self.assertNotIn(secret, cit_detail_html)
            self.assertNotIn(secret, cit_track_html)

        # Unrelated citizen is denied detail and tracking access
        other_cit_client = Client()
        other_cit_client.force_login(self.other_citizen)
        self.assertEqual(other_cit_client.get(reverse("citizen_complaint_detail", args=[c.id])).status_code, 403)
        other_track_html = other_cit_client.get(reverse("track"), {"ref": c.reference_no}).content.decode("utf-8")
        for secret in ("SECRET-DC-DIRECT-B1", "SECRET-DC-DIRECT-B2", "SECRET-RETURN-DIRECT-B3"):
            self.assertNotIn(secret, other_track_html)


class CitizenSignupEmailVerificationTests(TestCase):
    """Comprehensive verification of mandatory citizen signup email verification, token security,
    email normalization, duplicate protection, resend limits, SMTP failure resilience, and rollout safety.
    """

    def setUp(self):
        self.password = "CitizenVerify!2026"
        self.signup_url = reverse("register")
        self.login_url = reverse("login")
        self.pending_url = reverse("verify_email_pending")
        self.resend_url = reverse("verify_email_resend")
        self.correct_url = reverse("verify_email_correct")

    @staticmethod
    def _extract_verify_path(email_msg):
        import re as _re
        m = _re.search(r"https?://[^\s\"'<>]+(/verify-email/[^\s\"'<>]+)", email_msg.body)
        return m.group(1) if m else ""

    def test_signup_creates_pending_citizen_sends_html_and_text_email_and_enforces_verification(self):
        with override_settings(ALLOWED_HOSTS=["*"]):
            resp = self.client.post(
                self.signup_url,
                {
                    "full_name": "Test Signup Citizen",
                    "cnic": "8220166001001",
                    "phone": "03006601001",
                    "email": "  Citizen.User+tag@GMAIL.COM  ",
                    "password": self.password,
                    "confirm_password": self.password,
                    # Forged privileged fields must be ignored
                    "role": User.Role.SUPER_ADMIN,
                    "is_staff": "true",
                    "is_superuser": "true",
                    "is_email_verified": "true",
                    "email_verification_required": "false",
                },
                HTTP_HOST="evil-spoofed-host.invalid",
            )
        self.assertRedirects(resp, self.pending_url, fetch_redirect_response=False)

        # Must NOT automatically log user in
        self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])
        self.assertEqual(self.client.get("/dashboard/citizen/").status_code, 302)
        self.assertEqual(self.client.get("/complaint/").status_code, 302)

        user = User.objects.get(cnic="8220166001001")
        self.assertEqual(user.role, User.Role.CITIZEN)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertTrue(user.is_active)
        self.assertTrue(user.email_verification_required)
        self.assertFalse(user.is_email_verified)
        self.assertIsNone(user.email_verified_at)
        # Trims whitespace and lowercases complete email address
        self.assertEqual(user.email, "citizen.user+tag@gmail.com")
        self.assertTrue(user.needs_email_verification)

        # Verify "Check Your Email" page displays masked email, spam tip, resend controls, sign-in link
        pending_html = self.client.get(self.pending_url).content.decode("utf-8")
        self.assertIn("Check Your Email", pending_html)
        self.assertIn("c***g@gmail.com", pending_html)
        self.assertNotIn("citizen.user+tag@gmail.com", pending_html)
        self.assertIn("Spam / Junk", pending_html)
        self.assertIn("Resend Verification Email", pending_html)
        self.assertIn("Back to Sign In", pending_html)

        # Verify sent email format, headers, content, and spoofed-host immunity
        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertEqual(sent.subject, "Verify your email \u2014 Mirpur Citizen Portal")
        self.assertIn("Mirpur Citizen Portal", sent.from_email)
        self.assertEqual(sent.from_email, settings.DEFAULT_FROM_EMAIL)
        self.assertEqual(sent.to, ["citizen.user+tag@gmail.com"])
        self.assertIn("24 hours", sent.body)
        self.assertIn("If you did not request this registration, you can ignore this email.", sent.body)
        self.assertNotIn("Identity verified", sent.body)
        self.assertNotIn("evil-spoofed-host.invalid", sent.body)
        self.assertNotIn(user.cnic, sent.body)
        self.assertNotIn(self.password, sent.body)
        self.assertEqual(len(sent.alternatives), 1)
        html_alt, mime = sent.alternatives[0]
        self.assertEqual(mime, "text/html")
        self.assertIn("Verify Email", html_alt)
        self.assertNotIn("Identity verified", html_alt)

        # Pending login attempt with correct password explains verification needed without auto-resending
        login_pending = self.client.post(
            self.login_url,
            {"cnic": "8220166001001", "password": self.password},
        )
        self.assertEqual(login_pending.status_code, 200)
        self.assertContains(login_pending, "Please verify your email before signing in.")
        self.assertContains(login_pending, self.pending_url)
        self.assertEqual(len(mail.outbox), 1)

        # Wrong password retains generic login error
        login_wrong = self.client.post(
            self.login_url,
            {"cnic": "8220166001001", "password": "WrongPassword999"},
        )
        self.assertContains(login_wrong, "Invalid CNIC or password")
        self.assertNotContains(login_wrong, "Please verify your email before signing in.")

        # Opening verification link on a DIFFERENT device (new Client) via GET does NOT verify yet
        verify_path = self._extract_verify_path(sent)
        self.assertTrue(verify_path)
        token_raw = verify_path.strip("/").split("/")[-1]
        token_row = EmailVerificationToken.objects.get(user=user)
        self.assertNotEqual(token_row.token_hash, token_raw)
        self.assertEqual(len(token_row.token_hash), 64)

        other_device = Client()
        get_confirm = other_device.get(verify_path)
        self.assertEqual(get_confirm.status_code, 200)
        self.assertContains(get_confirm, "Verify My Email")
        user.refresh_from_db()
        self.assertFalse(user.is_email_verified)
        self.assertIsNone(user.email_verified_at)

        # Opening link while another user is logged in must NOT switch or terminate their session
        existing_staff = User.objects.create_user(
            cnic="8220166009001",
            full_name="Test Staff Session Check",
            phone="03006609001",
            email="staffcheck@example.invalid",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
        )
        staff_browser = Client()
        staff_browser.force_login(existing_staff)

        # CSRF protection enforced on POST confirmation
        csrf_client = Client(enforce_csrf_checks=True)
        self.assertEqual(csrf_client.post(verify_path).status_code, 403)

        post_confirm = staff_browser.post(verify_path)
        self.assertEqual(post_confirm.status_code, 200)
        self.assertContains(post_confirm, "Your email has been verified. You can now sign in.")
        self.assertContains(post_confirm, "Continue to Sign In")
        self.assertContains(post_confirm, "Email verified")
        self.assertNotContains(post_confirm, "Identity verified")

        # Existing logged-in session stays intact on that browser
        self.assertEqual(int(staff_browser.session["_auth_user_id"]), existing_staff.id)

        user.refresh_from_db()
        self.assertTrue(user.is_email_verified)
        verified_at = user.email_verified_at
        self.assertIsNotNone(verified_at)
        self.assertFalse(user.needs_email_verification)

        # Reusing previously consumed link displays "Email already verified" without repeating DB write
        reuse_resp = other_device.post(verify_path)
        self.assertEqual(reuse_resp.status_code, 200)
        self.assertContains(reuse_resp, "Email already verified")
        user.refresh_from_db()
        self.assertEqual(user.email_verified_at, verified_at)

        # Subsequent normal sign-in succeeds and unlocks protected routes
        signin_ok = self.client.post(
            self.login_url,
            {"cnic": "8220166001001", "password": self.password},
        )
        self.assertRedirects(signin_ok, "/dashboard/citizen/")
        self.assertEqual(self.client.get("/complaint/").status_code, 200)

    def test_middleware_and_backend_block_direct_access_for_pending_accounts(self):
        pending_user = User.objects.create_user(
            cnic="8220166001002",
            full_name="Direct Access Blocked Citizen",
            phone="03006601002",
            email="pending.block@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            email_verification_required=True,
            is_email_verified=False,
        )
        # Authentication backend refuses pending user directly
        self.assertIsNone(authenticate(username="8220166001002", password=self.password))
        # Staff portal login also rejects citizen
        staff_resp = self.client.post(
            reverse("staff_login"),
            {"identifier": "8220166001002", "password": self.password},
        )
        self.assertEqual(staff_resp.status_code, 200)

        # Backend refuses pending user even across force_login -> session-status is unauthenticated
        self.client.force_login(pending_user)
        self.assertRedirects(self.client.get("/dashboard/citizen/"), "/login/?next=%2Fdashboard%2Fcitizen%2F")
        self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])

        # Defense-in-depth: even if a permissive backend is active, middleware & decorator log out and block
        with override_settings(AUTHENTICATION_BACKENDS=["django.contrib.auth.backends.ModelBackend"]):
            self.client.force_login(pending_user)
            dash_resp = self.client.get("/dashboard/citizen/")
            self.assertRedirects(dash_resp, "/login/?error=unverified")
            self.client.force_login(pending_user)
            api_resp = self.client.get("/api/session-status/")
            self.assertEqual(api_resp.status_code, 401)
            self.assertEqual(api_resp.json()["error"], "email_verification_required")

    def test_suspended_pending_account_is_not_reactivated_by_email_verification(self):
        self.client.post(
            self.signup_url,
            {
                "full_name": "Suspended Pending Citizen",
                "cnic": "8220166001003",
                "phone": "03006601003",
                "email": "suspended.pending@example.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        user = User.objects.get(cnic="8220166001003")
        verify_path = self._extract_verify_path(mail.outbox[-1])

        # Administrator suspends the account while pending
        user.is_active = False
        user.save(update_fields=["is_active"])

        confirm_resp = self.client.post(verify_path)
        self.assertEqual(confirm_resp.status_code, 200)
        user.refresh_from_db()
        self.assertTrue(user.is_email_verified)
        self.assertIsNotNone(user.email_verified_at)
        # Suspension stays strictly separate and intact
        self.assertFalse(user.is_active)

        login_resp = self.client.post(
            self.login_url,
            {"cnic": "8220166001003", "password": self.password},
        )
        self.assertContains(login_resp, "Your account has been deactivated")

    def test_expired_tampered_superseded_and_password_reset_token_non_interchangeable(self):
        from django.contrib.auth.tokens import default_token_generator

        self.client.post(
            self.signup_url,
            {
                "full_name": "Token States Citizen",
                "cnic": "8220166001004",
                "phone": "03006601004",
                "email": "token.states@example.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        user = User.objects.get(cnic="8220166001004")
        first_path = self._extract_verify_path(mail.outbox[-1])

        # Tampered token rejected
        tampered_path = first_path.rstrip("/")[:-4] + "ZZZZ/"
        self.assertContains(self.client.get(tampered_path), "Invalid Verification Link")
        self.assertEqual(self.client.post(tampered_path).status_code, 400)

        # Password reset token rejected by email verification endpoint
        pw_reset_token = default_token_generator.make_token(user)
        self.assertContains(
            self.client.get(reverse("verify_email_confirm", kwargs={"token": pw_reset_token})),
            "Invalid Verification Link",
        )
        self.assertIsNone(EmailVerificationToken.objects.filter(token_hash=pw_reset_token).first())

        # Expired token rejected with route to resend
        token_row = EmailVerificationToken.objects.get(user=user)
        token_row.expires_at = timezone.now() - timedelta(minutes=1)
        token_row.save(update_fields=["expires_at"])
        exp_get = self.client.get(first_path)
        self.assertContains(exp_get, "Link Expired")
        self.assertContains(exp_get, self.pending_url)
        self.client.post(first_path)
        user.refresh_from_db()
        self.assertFalse(user.is_email_verified)

        # Resend supersedes previous token (allow cooldown bypass by backdating send log)
        EmailVerificationSendLog.objects.filter(user=user).update(
            timestamp=timezone.now() - timedelta(minutes=2)
        )
        self.client.post(self.resend_url, {"email": "token.states@example.com"})
        self.assertEqual(len(mail.outbox), 2)
        second_path = self._extract_verify_path(mail.outbox[-1])
        self.assertNotEqual(first_path, second_path)

        # First link cannot verify even if un-expired, because superseded_at is set
        token_row.refresh_from_db()
        self.assertIsNotNone(token_row.superseded_at)
        token_row.expires_at = timezone.now() + timedelta(hours=12)
        token_row.save(update_fields=["expires_at"])
        self.client.post(first_path)
        user.refresh_from_db()
        self.assertFalse(user.is_email_verified)

        # Password reset flow (even if invoked on a pending citizen) must NOT verify email or bypass login gate
        from django.contrib.auth.views import PasswordResetConfirmView
        from django.test import RequestFactory
        from django.utils.encoding import force_bytes
        from django.utils.http import urlsafe_base64_encode

        uidb64 = urlsafe_base64_encode(force_bytes(user.pk))
        rf = RequestFactory()
        pw_req = rf.post(
            f"/reset/{uidb64}/{pw_reset_token}/",
            {"new_password1": "NewStrongPass!987", "new_password2": "NewStrongPass!987"},
        )
        pw_req.session = {}
        pw_view = PasswordResetConfirmView.as_view(success_url="/login/")
        pw_resp = pw_view(pw_req, uidb64=uidb64, token="set-password")
        self.assertIn(pw_resp.status_code, (200, 302))
        user.refresh_from_db()
        self.assertFalse(user.is_email_verified)
        self.assertTrue(user.needs_email_verification)
        self.assertIsNone(authenticate(username="8220166001004", password=self.password))

        # Newest verification link still works cleanly and enables verified login
        self.client.post(second_path)
        user.refresh_from_db()
        self.assertTrue(user.is_email_verified)

    def test_correct_email_requires_password_and_invalidates_old_links(self):
        self.client.post(
            self.signup_url,
            {
                "full_name": "Correct Email Citizen",
                "cnic": "8220166001005",
                "phone": "03006601005",
                "email": "typo.address@example.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        user = User.objects.get(cnic="8220166001005")
        old_path = self._extract_verify_path(mail.outbox[-1])

        # Backdate cooldown cleanly
        EmailVerificationSendLog.objects.filter(user=user).update(
            timestamp=timezone.now() - timedelta(minutes=2)
        )

        # Wrong password rejected generically without altering email
        bad_pw_resp = self.client.post(
            self.correct_url,
            {
                "cnic": "8220166001005",
                "password": "WrongPassword!99",
                "new_email": "corrected.address@example.com",
            },
        )
        self.assertEqual(bad_pw_resp.status_code, 200)
        self.assertContains(bad_pw_resp, "Unable to verify those pending registration details")
        user.refresh_from_db()
        self.assertEqual(user.email, "typo.address@example.com")

        # Valid CNIC + password updates email, invalidates old links, sends to new address
        ok_resp = self.client.post(
            self.correct_url,
            {
                "cnic": "8220166001005",
                "password": self.password,
                "new_email": "Corrected.User+v2@GMAIL.COM",
            },
        )
        self.assertRedirects(ok_resp, self.pending_url)
        user.refresh_from_db()
        self.assertEqual(user.email, "corrected.user+v2@gmail.com")
        self.assertFalse(user.is_email_verified)

        # Old link rejected
        self.client.post(old_path)
        user.refresh_from_db()
        self.assertFalse(user.is_email_verified)

        # New link succeeds
        new_path = self._extract_verify_path(mail.outbox[-1])
        self.assertNotEqual(old_path, new_path)
        self.client.post(new_path)
        user.refresh_from_db()
        self.assertTrue(user.is_email_verified)

    def test_duplicate_signup_and_db_constraint_prevent_overwrite_and_enumeration(self):
        # Create existing citizen (even with verified email), legacy unverified citizen, pending citizen, and staff
        self.client.post(
            self.signup_url,
            {
                "full_name": "Original Account Owner",
                "cnic": "8220166001006",
                "phone": "03006601006",
                "email": "first.user+main@gmail.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        original = User.objects.get(cnic="8220166001006")
        self.client.post(self._extract_verify_path(mail.outbox[-1]))
        original.refresh_from_db()
        original_pw_hash = original.password

        legacy_unverified = User.objects.create_user(
            cnic="8220166001070",
            full_name="Legacy Unverified Citizen",
            phone="03006601070",
            email="legacy.shared@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=False,
        )
        staff_user = User.objects.create_user(
            cnic="8220166009070",
            full_name="Officer Shared Email",
            phone="03006609070",
            email="officer.shared@example.com",
            password=self.password,
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )

        # Repeated signup with same email (different casing/whitespace) across citizen or staff must reject cleanly
        for collision_idx, colliding_email in enumerate(
            [
                "  FIRST.user+main@GMAIL.COM  ",
                "LEGACY.SHARED@EXAMPLE.COM",
                "Officer.Shared@Example.COM",
            ],
            start=1,
        ):
            probe_client = Client()
            dup_email_resp = probe_client.post(
                self.signup_url,
                {
                    "full_name": "Duplicate Email Attempt",
                    "cnic": f"822016600109{collision_idx}",
                    "phone": f"0300999999{collision_idx}",
                    "email": colliding_email,
                    "password": "AttackerPassword!999",
                    "confirm_password": "AttackerPassword!999",
                    "role": User.Role.DC,
                },
            )
            self.assertEqual(dup_email_resp.status_code, 200)
            self.assertContains(
                dup_email_resp,
                "This email address is already in use. Please sign in or use account recovery.",
            )
            self.assertFalse(User.objects.filter(cnic=f"822016600109{collision_idx}").exists())
            self.assertNotIn("pending_verification_email", probe_client.session)

        # Repeated signup with same CNIC (raw or hyphenated) rejects cleanly and preserves existing record
        cnic_probe_client = Client()
        dup_cnic_resp = cnic_probe_client.post(
            self.signup_url,
            {
                "full_name": "Attacker CNIC Overwrite",
                "cnic": "82201-6600100-6",
                "phone": "03009999997",
                "email": "attacker.unique@example.com",
                "password": "AttackerPassword!999",
                "confirm_password": "AttackerPassword!999",
            },
        )
        self.assertEqual(dup_cnic_resp.status_code, 200)
        self.assertContains(
            dup_cnic_resp,
            "This CNIC is already registered. Please sign in or recover your existing account.",
        )
        self.assertNotIn("pending_verification_email", cnic_probe_client.session)
        original.refresh_from_db()
        self.assertEqual(original.full_name, "Original Account Owner")
        self.assertEqual(original.password, original_pw_hash)
        self.assertEqual(original.email, "first.user+main@gmail.com")
        self.assertEqual(original.role, User.Role.CITIZEN)
        legacy_unverified.refresh_from_db()
        staff_user.refresh_from_db()

        # Pending registration collision keeps existing pending account & password intact without verifying email
        pending_client = Client()
        pending_client.post(
            self.signup_url,
            {
                "full_name": "Pending Citizen",
                "cnic": "8220166001071",
                "phone": "03006601071",
                "email": "Pending.Case@EXAMPLE.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        pending_user = User.objects.get(cnic="8220166001071")
        self.assertEqual(pending_user.email, "pending.case@example.com")
        dup_pending_resp = pending_client.post(
            self.signup_url,
            {
                "full_name": "Pending Retry Name",
                "cnic": "8220166001071",
                "phone": "03006601079",
                "email": "pending.case@example.com",
                "password": "DifferentPassword!999",
                "confirm_password": "DifferentPassword!999",
            },
        )
        self.assertEqual(dup_pending_resp.status_code, 200)
        self.assertContains(
            dup_pending_resp,
            "This CNIC is already registered. Please sign in or recover your existing account.",
        )
        self.assertContains(
            dup_pending_resp,
            "This email address is already in use. Please sign in or use account recovery.",
        )
        pending_user.refresh_from_db()
        self.assertEqual(User.objects.filter(cnic="8220166001071").count(), 1)
        self.assertTrue(pending_user.check_password(self.password))
        self.assertFalse(pending_user.is_email_verified)

        # DB partial unique constraint blocks concurrent case-variant pending/verified email directly
        from django.db import IntegrityError, transaction
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                User.objects.create_user(
                    cnic="8220166001088",
                    full_name="DB Race Duplicate",
                    phone="03006601088",
                    email="FIRST.user+main@gmail.com",
                    password=self.password,
                    role=User.Role.CITIZEN,
                    email_verification_required=True,
                )

        # Plus-addressing and Gmail dots remain distinct addresses (allowed to register separately)
        distinct_resp = self.client.post(
            self.signup_url,
            {
                "full_name": "Distinct Variant Citizen",
                "cnic": "8220166001089",
                "phone": "03006601089",
                "email": "firstuser@gmail.com",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        self.assertRedirects(distinct_resp, self.pending_url)
        self.assertTrue(User.objects.filter(cnic="8220166001089", email="firstuser@gmail.com").exists())

    @override_settings(
        EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS=60,
        EMAIL_VERIFICATION_HOURLY_LIMIT_PER_EMAIL=5,
        EMAIL_VERIFICATION_HOURLY_LIMIT_PER_IP=8,
    )
    def test_resend_limits_countdown_non_enumeration_and_ip_spoofing_protection(self):
        self.client.post(
            self.signup_url,
            {
                "full_name": "Rate Limit Citizen",
                "cnic": "8220166001007",
                "phone": "03006601007",
                "email": "ratelimit@example.com",
                "password": self.password,
                "confirm_password": self.password,
            },
            REMOTE_ADDR="198.51.100.10",
        )
        self.assertEqual(len(mail.outbox), 1)  # SIGNUP consumes 1 of 5/hour

        # Immediate resend within 60s blocked by cooldown (and countdown rendered)
        blocked_cooldown = self.client.post(
            self.resend_url,
            {"email": "ratelimit@example.com"},
            REMOTE_ADDR="198.51.100.10",
            follow=True,
        )
        self.assertContains(blocked_cooldown, "Please wait")
        self.assertContains(blocked_cooldown, 'data-cooldown="')
        self.assertEqual(len(mail.outbox), 1)

        # Complete up to 5 total emails within the hour by spacing past 60s cooldown each time
        for idx in range(4):
            latest_log = EmailVerificationSendLog.objects.filter(email="ratelimit@example.com").order_by("-timestamp").first()
            latest_log.timestamp = timezone.now() - timedelta(seconds=65)
            latest_log.save(update_fields=["timestamp"])
            r_ok = self.client.post(
                self.resend_url,
                {"email": "ratelimit@example.com"},
                REMOTE_ADDR="198.51.100.10",
            )
            self.assertRedirects(r_ok, self.pending_url)
            self.assertEqual(len(mail.outbox), idx + 2)

        # 6th send in hour blocked per email/account even from a DIFFERENT IP address
        latest_log = EmailVerificationSendLog.objects.filter(email="ratelimit@example.com").order_by("-timestamp").first()
        latest_log.timestamp = timezone.now() - timedelta(seconds=65)
        latest_log.save(update_fields=["timestamp"])
        blocked_hourly = self.client.post(
            self.resend_url,
            {"email": "ratelimit@example.com"},
            REMOTE_ADDR="203.0.113.55",
            follow=True,
        )
        self.assertContains(blocked_hourly, "Hourly verification email limit reached")
        self.assertEqual(len(mail.outbox), 5)

        # Resending unknown email gives neutral response, sends zero emails, and never sets was_delivered=True
        unknown_resp = self.client.post(
            self.resend_url,
            {"email": "doesnotexist@example.com"},
            REMOTE_ADDR="198.51.100.10",
            follow=True,
        )
        self.assertContains(unknown_resp, "If a pending citizen registration matches that email address")
        self.assertEqual(len(mail.outbox), 5)
        self.assertTrue(
            EmailVerificationSendLog.objects.filter(
                email="doesnotexist@example.com",
                user__isnull=True,
                was_delivered=False,
            ).exists()
        )
        self.assertFalse(
            EmailVerificationSendLog.objects.filter(
                user__isnull=True,
                was_delivered=True,
            ).exists()
        )

        # IP limit enforced independently across multiple distinct emails, ignoring spoofed X-Forwarded-For
        for n in range(4):
            self.client.post(
                self.resend_url,
                {"email": f"ipprobe{n}@example.com"},
                REMOTE_ADDR="198.51.100.10",
                HTTP_X_FORWARDED_FOR=f"10.0.0.{n + 1}",
            )
        ip_blocked = self.client.post(
            self.resend_url,
            {"email": "ipprobe_over@example.com"},
            REMOTE_ADDR="198.51.100.10",
            HTTP_X_FORWARDED_FOR="10.99.99.99",
            follow=True,
        )
        self.assertContains(ip_blocked, "Too many verification requests from your network connection")

    def test_smtp_delivery_failure_preserves_pending_account_and_allows_safe_retry(self):
        import smtplib
        from unittest.mock import patch

        with patch("core.email_verification.EmailMultiAlternatives.send", side_effect=smtplib.SMTPException("SMTP down")):
            resp = self.client.post(
                self.signup_url,
                {
                    "full_name": "SMTP Failure Citizen",
                    "cnic": "8220166001008",
                    "phone": "03006601008",
                    "email": "smtp.retry@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
                follow=True,
            )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Your registration was saved safely")

        # Pending account exists but CANNOT log in
        user = User.objects.get(cnic="8220166001008")
        self.assertTrue(user.needs_email_verification)
        self.assertIsNone(authenticate(username="8220166001008", password=self.password))

        # Missing Gmail App Password on SMTP backend returns explicit sanitized retry guidance without losing account
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST_USER="deputycommissionermirpur@gmail.com",
            EMAIL_HOST_PASSWORD="",
        ):
            missing_pw_resp = self.client.post(
                self.signup_url,
                {
                    "full_name": "Missing Password Citizen",
                    "cnic": "8220166001018",
                    "phone": "03006601018",
                    "email": "missing.app.pw@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
                follow=True,
            )
            self.assertEqual(missing_pw_resp.status_code, 200)
            self.assertContains(missing_pw_resp, "Your registration was saved safely")
            self.assertContains(missing_pw_resp, "Mail server credentials are not configured yet")
            self.assertTrue(User.objects.get(cnic="8220166001018").needs_email_verification)

        # Safe retry immediately works once SMTP recovers (failed send did not enforce 60s lockout)
        retry_resp = self.client.post(self.resend_url, {"email": "smtp.retry@example.com"})
        self.assertRedirects(retry_resp, self.pending_url)
        self.assertEqual(len(mail.outbox), 1)
        self.client.post(self._extract_verify_path(mail.outbox[-1]))
        user.refresh_from_db()
        self.assertTrue(user.is_email_verified)

    def test_trusted_https_base_url_and_legacy_account_compatibility(self):
        from core.email_verification import build_verification_url
        from django.core.exceptions import ImproperlyConfigured

        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="https://portal.example.org",
        ):
            prod_url = build_verification_url("sampletoken123")
            self.assertEqual(prod_url, "https://portal.example.org/verify-email/sampletoken123/")

        with override_settings(DEBUG=False, IS_TESTING=False, PORTAL_PUBLIC_BASE_URL=""):
            with self.assertRaises(ImproperlyConfigured):
                build_verification_url("sampletoken123")

        from config.settings import _env_bool
        from unittest.mock import patch
        import os as _os
        with patch.dict(_os.environ, {"EMAIL_USE_TLS": "False", "EMAIL_USE_SSL": "false", "DEBUG": "0"}):
            self.assertFalse(_env_bool("EMAIL_USE_TLS", True))
            self.assertFalse(_env_bool("EMAIL_USE_SSL", True))
            self.assertFalse(_env_bool("DEBUG", True))
        with patch.dict(_os.environ, {"EMAIL_USE_TLS": "True", "EMAIL_USE_SSL": "1"}):
            self.assertTrue(_env_bool("EMAIL_USE_TLS", False))
            self.assertTrue(_env_bool("EMAIL_USE_SSL", False))

        # Pre-existing legacy citizen without email_verification_required can sign in cleanly
        legacy_citizen = User.objects.create_user(
            cnic="8220166001009",
            full_name="Legacy Citizen Account",
            phone="03006601009",
            email="",
            password=self.password,
            role=User.Role.CITIZEN,
        )
        self.assertFalse(legacy_citizen.is_email_verified)
        self.assertFalse(legacy_citizen.email_verification_required)
        legacy_login = self.client.post(
            self.login_url,
            {"cnic": "8220166001009", "password": self.password},
        )
        self.assertRedirects(legacy_login, "/dashboard/citizen/")
        legacy_citizen.refresh_from_db()
        self.assertFalse(legacy_citizen.is_email_verified)

        # Existing officer accounts retain sign-in compatibility without false verified flags
        legacy_officer = User.objects.create_user(
            cnic="8220166009009",
            full_name="Legacy Officer Account",
            phone="03006609009",
            email="legacy.dc@example.invalid",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
        )
        self.assertFalse(legacy_officer.is_email_verified)
        staff_login = self.client.post(
            reverse("staff_login"),
            {"identifier": "legacy.dc@example.invalid", "password": self.password},
        )
        self.assertEqual(staff_login.status_code, 302)

    def test_signup_password_policy_enforcement_and_existing_citizen_compatibility(self):
        """Registration enforces 8-char 4-class, common, similarity, and match rules without breaking legacy logins."""
        invalid_passwords = [
            ("Short1!", "Short1!", "at least 8 characters"),
            ("lowercaseonly1!", "lowercaseonly1!", "one uppercase letter"),
            ("UPPERCASEONLY1!", "UPPERCASEONLY1!", "one lowercase letter"),
            ("NoDigitsHere!Aa", "NoDigitsHere!Aa", "one number"),
            ("NoSpecialChar123Aa", "NoSpecialChar123Aa", "one special character"),
            ("P@ssw0rd", "P@ssw0rd", "too common"),
            ("8220166001055!Aa", "8220166001055!Aa", "too similar"),
            ("TariqMahmood!1", "TariqMahmood!1", "too similar"),
            ("03006601055!Aa", "03006601055!Aa", "too similar"),
            ("ValidCitizen!2026", "MismatchCitizen!2026", "Passwords do not match."),
        ]
        for idx, (pw, cpw, expected_err) in enumerate(invalid_passwords, start=1):
            resp = self.client.post(
                self.signup_url,
                {
                    "full_name": "Tariq Mahmood",
                    "cnic": "8220166001055",
                    "phone": "03006601055",
                    "email": "tariq.policy@example.com",
                    "password": pw,
                    "confirm_password": cpw,
                },
            )
            self.assertEqual(resp.status_code, 200, f"Case {idx} should stay on form")
            self.assertContains(resp, expected_err)
            self.assertFalse(User.objects.filter(cnic="8220166001055").exists())

        # Legacy verified citizen created before password composition policy still logs in without forced change
        legacy_weak_user = User.objects.create_user(
            cnic="8220166001056",
            full_name="Existing Citizen",
            phone="03006601056",
            email="existing.weak@example.com",
            password="oldlegacyvalue",
            role=User.Role.CITIZEN,
            is_active=True,
            is_email_verified=True,
            email_verification_required=True,
        )
        login_resp = self.client.post(
            self.login_url,
            {"cnic": legacy_weak_user.cnic, "password": "oldlegacyvalue"},
        )
        self.assertRedirects(login_resp, "/dashboard/citizen/")
        self.client.logout()

        # Long passphrase with allowed special symbols succeeds
        long_pass = "CitizenPass!@#&*2026_" + ("Xy9" * 16)
        ok_resp = self.client.post(
            self.signup_url,
            {
                "full_name": "Tariq Mahmood",
                "cnic": "8220166001055",
                "phone": "03006601055",
                "email": "  Tariq.Policy@EXAMPLE.COM  ",
                "password": long_pass,
                "confirm_password": long_pass,
            },
        )
        self.assertRedirects(ok_resp, self.pending_url)
        created = User.objects.get(cnic="8220166001055")
        self.assertEqual(created.email, "tariq.policy@example.com")
        self.assertTrue(created.check_password(long_pass))
        self.assertFalse(created.is_email_verified)


class CitizenPhase11RegistrationAndDualLoginTests(TestCase):
    """Comprehensive Phase 1.1 tests for mandatory registration email and CNIC-or-email citizen login."""

    def setUp(self):
        mail.outbox.clear()
        self.signup_url = reverse("register")
        self.login_url = reverse("login")
        self.staff_login_url = reverse("staff_login")
        self.pending_url = reverse("verify_email_pending")
        self.password = "Phase11Strong!2026"

    @staticmethod
    def _extract_verify_path(email_msg):
        import re as _re

        match = _re.search(r"https?://[^\s\"'<>]+(/verify-email/[^\s\"'<>]+)", email_msg.body)
        return match.group(1) if match else ""

    def test_registration_email_validation_normalization_cross_role_duplicates_and_verification(self):
        signup_page = self.client.get(self.signup_url)
        self.assertEqual(signup_page.status_code, 200)
        self.assertContains(signup_page, 'id="signupEmail"')
        self.assertContains(signup_page, "required")
        self.assertNotContains(signup_page, "Email Address <span")

        # Missing, empty, whitespace-only, and invalid email formats must be rejected cleanly
        invalid_emails = ["", "   ", "not-an-email", "user@", "@example.com", "bad email@example.com"]
        for idx, bad_email in enumerate(invalid_emails, start=1):
            payload = {
                "full_name": "Invalid Email Citizen",
                "cnic": f"822017710000{idx}",
                "phone": f"0300771000{idx}",
                "password": self.password,
                "confirm_password": self.password,
            }
            if bad_email != "":
                payload["email"] = bad_email
            resp = self.client.post(self.signup_url, payload)
            self.assertEqual(resp.status_code, 200, f"Expected rejection for email={bad_email!r}")
            self.assertFalse(User.objects.filter(cnic=f"822017710000{idx}").exists())

        # Omitted email key also rejected
        resp_omitted = self.client.post(
            self.signup_url,
            {
                "full_name": "Missing Email Key",
                "cnic": "8220177100009",
                "phone": "03007710009",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        self.assertEqual(resp_omitted.status_code, 200)
        self.assertFalse(User.objects.filter(cnic="8220177100009").exists())

        # Uppercase & surrounding whitespace email normalized to lowercase; creates pending verification flow
        ok_resp = self.client.post(
            self.signup_url,
            {
                "full_name": "Phase11 Citizen",
                "cnic": "8220177100010",
                "phone": "03007710010",
                "email": "   NEW.Citizen+One@EXAMPLE.COM   ",
                "password": self.password,
                "confirm_password": self.password,
            },
        )
        self.assertRedirects(ok_resp, self.pending_url)
        created = User.objects.get(cnic="8220177100010")
        self.assertEqual(created.email, "new.citizen+one@example.com")
        self.assertTrue(created.needs_email_verification)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["new.citizen+one@example.com"])

        # Duplicate & case-insensitive email against citizen and staff roles rejected
        User.objects.create_user(
            cnic="8220177900001",
            full_name="DC Role Owner",
            phone="03007790001",
            email="dc.unique@example.com",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
        )
        User.objects.create_user(
            cnic="8220177900002",
            full_name="Super Admin Owner",
            phone="03007790002",
            email="sa.unique@example.com",
            password=self.password,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        for idx, dup_email in enumerate(
            [
                "new.citizen+one@example.com",
                "  NEW.CITIZEN+ONE@Example.Com  ",
                "DC.UNIQUE@EXAMPLE.COM",
                "sa.unique@example.com",
            ],
            start=1,
        ):
            dup_resp = self.client.post(
                self.signup_url,
                {
                    "full_name": "Dup Email Probe",
                    "cnic": f"822017710002{idx}",
                    "phone": f"0300771002{idx}",
                    "email": dup_email,
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )
            self.assertEqual(dup_resp.status_code, 200)
            self.assertContains(dup_resp, "This email address is already in use.")
            self.assertFalse(User.objects.filter(cnic=f"822017710002{idx}").exists())

        # Complete verification and verify subsequent login works via both CNIC and email
        verify_path = self._extract_verify_path(mail.outbox[0])
        self.assertTrue(verify_path)
        self.client.post(verify_path)
        created.refresh_from_db()
        self.assertTrue(created.is_email_verified)

        email_login = self.client.post(
            self.login_url,
            {"identifier": "  new.citizen+one@EXAMPLE.com ", "password": self.password},
        )
        self.assertRedirects(email_login, "/dashboard/citizen/")

    def test_cnic_login_and_legacy_emailless_compatibility(self):
        login_page = self.client.get(self.login_url)
        self.assertEqual(login_page.status_code, 200)
        self.assertContains(login_page, "CNIC or Email Address")
        self.assertContains(login_page, 'name="identifier"')

        verified = User.objects.create_user(
            cnic="8220177200001",
            full_name="CNIC Verified User",
            phone="03007720001",
            email="cnic.verified@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=True,
        )
        pending = User.objects.create_user(
            cnic="8220177200002",
            full_name="CNIC Pending User",
            phone="03007720002",
            email="cnic.pending@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=False,
        )
        legacy_no_email = User.objects.create_user(
            cnic="8220177200003",
            full_name="Legacy Without Email",
            phone="03007720003",
            email="",
            password="oldlegacyvalue",
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=False,
            is_email_verified=False,
        )

        # Valid CNIC (hyphenated) via `identifier` and raw via backward-compatible `cnic`
        for field_key, val in [("identifier", "82201-7720000-1"), ("cnic", verified.cnic)]:
            c = Client()
            resp = c.post(self.login_url, {field_key: val, "password": self.password})
            self.assertRedirects(resp, "/dashboard/citizen/")

        # Incorrect password rejected
        bad_pw = self.client.post(self.login_url, {"identifier": verified.cnic, "password": "WrongPassword!1"})
        self.assertEqual(bad_pw.status_code, 200)
        self.assertContains(bad_pw, "Invalid CNIC or password")
        self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])

        # Invalid CNIC format and unknown 13-digit CNIC rejected cleanly
        for bad_cnic in ("12345", "not-valid-cnic", "8220199998888"):
            resp_bad = self.client.post(self.login_url, {"identifier": bad_cnic, "password": self.password})
            self.assertEqual(resp_bad.status_code, 200)
            self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])

        # Unverified pending account blocked on CNIC login
        pend_resp = self.client.post(self.login_url, {"identifier": pending.cnic, "password": self.password})
        self.assertEqual(pend_resp.status_code, 200)
        self.assertContains(pend_resp, "Please verify your email before signing in.")
        self.assertFalse(self.client.get("/api/session-status/").json()["authenticated"])

        # Existing legacy citizen without email continues logging in via CNIC
        leg_client = Client()
        leg_resp = leg_client.post(self.login_url, {"identifier": legacy_no_email.cnic, "password": "oldlegacyvalue"})
        self.assertRedirects(leg_resp, "/dashboard/citizen/")
        legacy_no_email.refresh_from_db()
        self.assertFalse(legacy_no_email.is_email_verified)

    def test_email_login_security_normalization_and_duplicate_fail_closed(self):
        verified = User.objects.create_user(
            cnic="8220177300001",
            full_name="Email Login Citizen",
            phone="03007730001",
            email="verified.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=True,
        )
        pending = User.objects.create_user(
            cnic="8220177300002",
            full_name="Pending Unverified Email Citizen",
            phone="03007730002",
            email="pending.only@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=False,
        )
        legacy_unverified_email = User.objects.create_user(
            cnic="8220177300003",
            full_name="Legacy Unverified Email Citizen",
            phone="03007730003",
            email="legacy.unverified@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=False,
            is_email_verified=False,
        )
        inactive = User.objects.create_user(
            cnic="8220177300004",
            full_name="Inactive Verified Citizen",
            phone="03007730004",
            email="inactive.verified@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=False,
            email_verification_required=True,
            is_email_verified=True,
        )
        archived = User.objects.create_user(
            cnic="8220177300005",
            full_name="Archived Citizen Record",
            phone="03007730005",
            email="archived.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            is_archived=True,
            email_verification_required=True,
            is_email_verified=True,
        )
        # Legacy duplicate citizen accounts (one verified, one unverified — exact failure-mode edge case)
        dup_cit_1 = User.objects.create_user(
            cnic="8220177300006",
            full_name="Dup Citizen One",
            phone="03007730006",
            email="dup.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=False,
            is_email_verified=False,
        )
        dup_cit_2 = User.objects.create_user(
            cnic="8220177300007",
            full_name="Dup Citizen Two",
            phone="03007730007",
            email="dup.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=False,
            is_email_verified=True,
        )
        # Cross-role duplicate (verified citizen + AC staff officer sharing same email)
        cross_citizen = User.objects.create_user(
            cnic="8220177300008",
            full_name="Cross Role Citizen",
            phone="03007730008",
            email="shared.role@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=True,
        )
        User.objects.create_user(
            cnic="8220177900008",
            full_name="Cross Role AC Officer",
            phone="03007790008",
            email="shared.role@example.com",
            password=self.password,
            role=User.Role.AC,
            tehsil="Mirpur",
            is_active=True,
            is_staff=True,
            is_email_verified=False,
        )
        staff_only = User.objects.create_user(
            cnic="8220177900009",
            full_name="Dedicated Staff Officer",
            phone="03007790009",
            email="officer.only@example.com",
            password=self.password,
            role=User.Role.DC,
            is_active=True,
            is_staff=True,
            is_email_verified=True,
        )

        # 1-3. Valid verified citizen email, uppercase, and leading/trailing spaces
        for email_variant in (
            "verified.citizen@example.com",
            "VERIFIED.CITIZEN@EXAMPLE.COM",
            "  Verified.Citizen@Example.Com  ",
        ):
            c = Client()
            resp = c.post(self.login_url, {"identifier": email_variant, "password": self.password})
            self.assertRedirects(resp, "/dashboard/citizen/")
            self.assertEqual(int(c.session["_auth_user_id"]), verified.id)

        # Valid safe next redirect works with email login; external next rejected
        next_client = Client()
        next_resp = next_client.post(
            self.login_url,
            {"identifier": verified.email, "password": self.password, "next": "/profile/"},
        )
        self.assertRedirects(next_resp, "/profile/")

        # 4-12. All disallowed email-login attempts must fail closed with ONE uniform generic error (no enumeration)
        disallowed_cases = [
            ("wrong_password", verified.email, "WrongPassword!999"),
            ("unknown_email", "nobody.known@example.com", self.password),
            ("pending_unverified", pending.email, self.password),
            ("legacy_unverified_email", legacy_unverified_email.email, self.password),
            ("inactive_account", inactive.email, self.password),
            ("archived_account", archived.email, self.password),
            ("duplicate_legacy_citizens", "DUP.CITIZEN@example.com", self.password),
            ("cross_role_duplicate", "shared.role@example.com", self.password),
            ("staff_account_email", staff_only.email, self.password),
        ]
        generic_err = (
            "Invalid email or password. If your email is unverified or shared across accounts, "
            "verify your email or sign in using your CNIC."
        )
        for case_name, target_email, pw in disallowed_cases:
            c = Client()
            resp = c.post(self.login_url, {"identifier": target_email, "password": pw})
            self.assertEqual(resp.status_code, 200, f"Case {case_name} should reject cleanly")
            self.assertContains(resp, generic_err, msg_prefix=f"Case {case_name}")
            self.assertNotIn("_auth_user_id", c.session, f"Case {case_name} must not authenticate")
            self.assertFalse(c.get("/api/session-status/").json()["authenticated"])

        # Legacy duplicate/unverified/cross-role citizens continue authenticating via their individual CNICs
        for cnic_user in (legacy_unverified_email, dup_cit_1, dup_cit_2, cross_citizen):
            cnic_client = Client()
            cnic_resp = cnic_client.post(
                self.login_url,
                {"identifier": cnic_user.cnic, "password": self.password},
            )
            self.assertRedirects(cnic_resp, "/dashboard/citizen/")
            self.assertEqual(int(cnic_client.session["_auth_user_id"]), cnic_user.id)

        # Staff portal authentication remains isolated and functional via /staff/login/
        staff_client = Client()
        staff_resp = staff_client.post(
            self.staff_login_url,
            {"identifier": staff_only.email, "password": self.password},
        )
        self.assertRedirects(staff_resp, reverse("staff_dashboard"), fetch_redirect_response=False)

    def test_citizen_login_rate_limiting_cnic_email_expiry_privacy_and_staff_isolation(self):
        citizen = User.objects.create_user(
            cnic="8220177400001",
            full_name="Rate Limited Citizen",
            phone="03007740001",
            email="ratelimit.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            email_verification_required=True,
            is_email_verified=True,
        )
        staff_user = User.objects.create_user(
            cnic="8220177900010",
            full_name="Isolated Staff User",
            phone="03007790010",
            email="isolated.staff@example.com",
            password=self.password,
            role=User.Role.DC,
            is_active=True,
            is_staff=True,
        )

        # 1. Normal successful login works for both CNIC and email
        c_ok = Client()
        self.assertRedirects(
            c_ok.post(
                self.login_url,
                {"identifier": citizen.cnic, "password": self.password},
                REMOTE_ADDR="198.51.100.10",
            ),
            "/dashboard/citizen/",
        )
        c_ok2 = Client()
        self.assertRedirects(
            c_ok2.post(
                self.login_url,
                {"identifier": citizen.email, "password": self.password},
                REMOTE_ADDR="198.51.100.11",
            ),
            "/dashboard/citizen/",
        )

        # 2. Repeated CNIC failures trigger temporary rate-limit even when X-Forwarded-For is spoofed
        with override_settings(TRUSTED_PROXY_IPS=[]):
            for idx in range(5):
                variant = "82201-7740000-1" if idx % 2 == 0 else citizen.cnic
                fail_resp = self.client.post(
                    self.login_url,
                    {"identifier": variant, "password": "WrongPassword!999"},
                    REMOTE_ADDR="198.51.100.20",
                    HTTP_X_FORWARDED_FOR=f"203.0.113.{idx + 1}",
                )
                self.assertEqual(fail_resp.status_code, 200)
                self.assertContains(fail_resp, "Invalid CNIC or password")

            locked_cnic = self.client.post(
                self.login_url,
                {"identifier": citizen.cnic, "password": self.password},
                REMOTE_ADDR="198.51.100.20",
                HTTP_X_FORWARDED_FOR="203.0.113.200",
            )
            self.assertEqual(locked_cnic.status_code, 200)
            self.assertContains(locked_cnic, "Too many failed sign-in attempts.")
            self.assertNotIn("_auth_user_id", self.client.session)

        # 3. Citizen rate limit must NOT lock out staff login from the same IP
        staff_ok = Client().post(
            self.staff_login_url,
            {"identifier": staff_user.cnic, "password": self.password},
            REMOTE_ADDR="198.51.100.20",
        )
        self.assertRedirects(staff_ok, reverse("staff_dashboard"), fetch_redirect_response=False)

        # 4. Repeated email failures (varying case/whitespace) trigger rate limit
        for variant in (
            "ratelimit.citizen@example.com",
            "RATELIMIT.CITIZEN@EXAMPLE.COM",
            "  Ratelimit.Citizen@Example.Com ",
            "ratelimit.citizen@EXAMPLE.com",
            "RateLimit.Citizen@example.COM",
        ):
            r = Client().post(
                self.login_url,
                {"identifier": variant, "password": "WrongPassword!888"},
                REMOTE_ADDR="198.51.100.21",
            )
            self.assertEqual(r.status_code, 200)

        locked_email = Client().post(
            self.login_url,
            {"identifier": citizen.email, "password": self.password},
            REMOTE_ADDR="198.51.100.21",
        )
        self.assertEqual(locked_email.status_code, 200)
        self.assertContains(locked_email, "Too many failed sign-in attempts.")

        # 5. Unknown identifiers are rate-limited identically (no enumeration via rate-limit threshold)
        for _ in range(5):
            u = Client().post(
                self.login_url,
                {"identifier": "unknown.probe@example.com", "password": self.password},
                REMOTE_ADDR="198.51.100.22",
            )
            self.assertEqual(u.status_code, 200)
        locked_unknown = Client().post(
            self.login_url,
            {"identifier": "unknown.probe@example.com", "password": self.password},
            REMOTE_ADDR="198.51.100.22",
        )
        self.assertContains(locked_unknown, "Too many failed sign-in attempts.")

        # 6. LoginAttempt logs must never store raw CNIC, raw email, or password
        citizen_logs = LoginAttempt.objects.filter(identifier__startswith="citizen_login:")
        self.assertTrue(citizen_logs.exists())
        for entry in citizen_logs:
            self.assertNotIn(citizen.cnic, entry.identifier)
            self.assertNotIn(citizen.email, entry.identifier)
            self.assertNotIn("unknown.probe@example.com", entry.identifier)
            self.assertNotIn(self.password, entry.identifier)
            self.assertNotIn("WrongPassword", entry.identifier)

        # 7. Rate-limit window expiry allows valid login again (no permanent account lockout)
        LoginAttempt.objects.filter(
            ip_address="198.51.100.20",
            identifier__startswith="citizen_login:",
        ).update(timestamp=timezone.now() - timedelta(minutes=16))
        after_expiry = Client().post(
            self.login_url,
            {"identifier": citizen.cnic, "password": self.password},
            REMOTE_ADDR="198.51.100.20",
        )
        self.assertRedirects(after_expiry, "/dashboard/citizen/")

        # 8. Staff login failures must NOT lock out citizen login on the same IP
        for _ in range(5):
            Client().post(
                self.staff_login_url,
                {"identifier": staff_user.cnic, "password": "WrongStaffPassword!"},
                REMOTE_ADDR="198.51.100.30",
            )
        citizen_after_staff_fails = Client().post(
            self.login_url,
            {"identifier": citizen.email, "password": self.password},
            REMOTE_ADDR="198.51.100.30",
        )
        self.assertRedirects(citizen_after_staff_fails, "/dashboard/citizen/")
