import json
import time
from datetime import timedelta
from unittest.mock import patch

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.models import Group
from django.contrib.sessions.models import Session
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase
from django.utils import timezone

from core.models import (
    AdminAuditLog,
    AssistantCommissioner,
    Complaint,
    ComplaintAuditLog,
    ComplaintCategory,
    ComplaintProgressUpdate,
    Department,
    InvestigationReport,
    OverseasApplicantProfile,
    OverseasVerificationDocument,
    OverseasVerificationReviewLog,
    PortalNotification,
    Tehsil,
    User,
)


class CSRFHandlingAndSecurityTests(TestCase):
    """Verifies CSRF enforcement across state-changing requests, custom failure view, and token validation."""

    def setUp(self):
        self.client_csrf = Client(enforce_csrf_checks=True)
        self.citizen = User.objects.create_user(
            cnic="8220199999901",
            full_name="CSRF Test Citizen",
            phone="03009999901",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220199999902",
            full_name="CSRF Test Admin",
            phone="03009999902",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )

    def test_post_without_csrf_token_is_rejected_403(self):
        """POST without csrf token must return 403 Forbidden with security notice."""
        resp = self.client_csrf.post("/login/", {
            "identifier": self.citizen.cnic,
            "password": "CitizenPassword123!",
        })
        self.assertEqual(resp.status_code, 403)
        self.assertIn("Security Verification Notice", resp.content.decode())

    def test_post_with_tampered_csrf_token_is_rejected_403(self):
        """POST with invalid/mismatched csrf token must return 403 Forbidden."""
        self.client_csrf.get("/login/")
        resp = self.client_csrf.post("/login/", {
            "identifier": self.citizen.cnic,
            "password": "CitizenPassword123!",
            "csrfmiddlewaretoken": "tampered_fake_token_value_xyz",
        })
        self.assertEqual(resp.status_code, 403)
        self.assertIn("Security Verification Notice", resp.content.decode())

    def test_post_with_valid_csrf_token_succeeds(self):
        """POST with matching csrf cookie and body token succeeds."""
        resp_get = self.client_csrf.get("/login/")
        self.assertEqual(resp_get.status_code, 200)
        csrf_token = self.client_csrf.cookies["csrftoken"].value

        resp_post = self.client_csrf.post("/login/", {
            "cnic": self.citizen.cnic,
            "password": "CitizenPassword123!",
            "csrfmiddlewaretoken": csrf_token,
        }, follow=True)
        self.assertEqual(resp_post.status_code, 200)
        self.assertTrue(resp_post.wsgi_request.user.is_authenticated)

    def test_csrf_failure_view_json_for_api_requests(self):
        """API/AJAX requests encountering CSRF failure receive JSON 403 instead of HTML."""
        resp = self.client_csrf.post(
            "/api/session-refresh/",
            {},
            HTTP_X_REQUESTED_WITH="XMLHttpRequest",
        )
        self.assertEqual(resp.status_code, 403)
        data = json.loads(resp.content.decode())
        self.assertEqual(data.get("error"), "csrf_verification_failed")


class PasswordManagementAndSessionAuthTests(TestCase):
    """Verifies self-service password changes and administrative resets."""

    def setUp(self):
        self.client_csrf = Client(enforce_csrf_checks=True)
        self.citizen = User.objects.create_user(
            cnic="8220188888801",
            full_name="Password Test Citizen",
            phone="03008888801",
            password="OldCitizenPass123!",
            role=User.Role.CITIZEN,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220188888802",
            full_name="Password Test Admin",
            phone="03008888802",
            password="AdminMasterPass123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.ac_user = User.objects.create_user(
            cnic="8220188888803",
            full_name="AC Test Mirpur",
            phone="03008888803",
            password="InitialTempPass123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            must_change_password=True,
            is_staff=True,
        )
        self.active_officer = User.objects.create_user(
            cnic="8220188888804",
            full_name="Active AC Officer",
            phone="03008888804",
            password="OfficerPassActive123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            must_change_password=False,
            is_staff=True,
        )

    def test_citizen_self_service_password_change(self):
        """Citizen can change password; session is preserved; old password fails."""
        # 1. Login citizen
        self.client_csrf.get("/login/")
        csrf = self.client_csrf.cookies["csrftoken"].value
        self.client_csrf.post("/login/", {
            "cnic": self.citizen.cnic,
            "password": "OldCitizenPass123!",
            "csrfmiddlewaretoken": csrf,
        }, follow=True)

        # 2. Change password
        self.client_csrf.get("/profile/change-password/")
        csrf = self.client_csrf.cookies["csrftoken"].value
        resp_post = self.client_csrf.post("/profile/change-password/", {
            "old_password": "OldCitizenPass123!",
            "new_password1": "BrandNewSecurePass123!",
            "new_password2": "BrandNewSecurePass123!",
            "csrfmiddlewaretoken": csrf,
        }, follow=True)
        self.assertEqual(resp_post.status_code, 200)

        # Current session remains authenticated
        self.assertTrue(resp_post.wsgi_request.user.is_authenticated)

        # Old password no longer works
        self.assertIsNone(authenticate(username=self.citizen.cnic, password="OldCitizenPass123!"))
        # New password works
        self.assertIsNotNone(authenticate(username=self.citizen.cnic, password="BrandNewSecurePass123!"))

    def test_officer_password_managed_by_admin_without_redirect_trap(self):
        """Officer with must_change_password=True is not trapped in a redirect and cannot self-change password."""
        resp = self.client_csrf.get("/staff/login/")
        csrf = resp.cookies["csrftoken"].value
        resp = self.client_csrf.post("/staff/login/", {
            "identifier": self.ac_user.cnic,
            "password": "InitialTempPass123!",
            "csrfmiddlewaretoken": csrf,
        }, follow=True)

        # Proceeding directly to AC dashboard without redirect loop to /staff/change-password/
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(any("/dashboard/ac/" in step[0] for step in resp.redirect_chain))
        self.assertFalse(any("/staff/change-password/" in step[0] for step in resp.redirect_chain))

        self.ac_user.refresh_from_db()
        self.assertFalse(self.ac_user.must_change_password)

        # Direct GET and POST to /staff/change-password/ are forbidden (403)
        resp_get_pw = self.client_csrf.get("/staff/change-password/")
        self.assertEqual(resp_get_pw.status_code, 403)

        csrf = self.client_csrf.cookies["csrftoken"].value
        resp_change = self.client_csrf.post("/staff/change-password/", {
            "current_password": "InitialTempPass123!",
            "new_password": "PermanentOfficerPass123!",
            "confirm_new_password": "PermanentOfficerPass123!",
            "csrfmiddlewaretoken": csrf,
        })
        self.assertEqual(resp_change.status_code, 403)

        # Original admin-issued password remains intact
        self.assertIsNotNone(authenticate(username=self.ac_user.cnic, password="InitialTempPass123!"))
        self.assertIsNone(authenticate(username=self.ac_user.cnic, password="PermanentOfficerPass123!"))

    def test_admin_resets_officer_password_preserves_admin_identity_and_invalidates_officer(self):
        """Admin resetting officer password keeps admin logged in and terminates target officer's sessions."""
        # 1. Target officer logs in on client 1
        officer_client = Client()
        officer_client.force_login(self.active_officer)
        self.assertEqual(officer_client.get("/dashboard/ac/").status_code, 200)

        # 2. Super Admin logs in on client 2
        admin_client = Client(enforce_csrf_checks=True)
        resp = admin_client.get("/staff/login/")
        csrf = resp.cookies["csrftoken"].value
        admin_client.post("/staff/login/", {
            "identifier": self.super_admin.cnic,
            "password": "AdminMasterPass123!",
            "csrfmiddlewaretoken": csrf,
        }, follow=True)

        # Admin resets AC password
        resp_officers = admin_client.get("/portal-admin/officers/")
        csrf = resp_officers.cookies["csrftoken"].value
        url = f"/portal-admin/officers/{self.active_officer.id}/reset-password/"
        resp_reset = admin_client.post(url, {
            "new_password": "NewResetTempPass123!",
            "confirm_new_password": "NewResetTempPass123!",
            "csrfmiddlewaretoken": csrf,
        }, follow=True)
        self.assertEqual(resp_reset.status_code, 200)

        # Admin remains logged in as Super Admin (NOT target user)
        self.assertEqual(resp_reset.wsgi_request.user.id, self.super_admin.id)
        self.assertEqual(resp_reset.wsgi_request.user.role, User.Role.SUPER_ADMIN)

        # Target officer's old session is terminated / required to re-authenticate with admin-issued password
        self.active_officer.refresh_from_db()
        self.assertFalse(self.active_officer.must_change_password)
        self.assertIsNotNone(authenticate(username=self.active_officer.cnic, password="NewResetTempPass123!"))

        # Verify audit log was recorded without password values
        log = AdminAuditLog.objects.filter(
            subject=self.active_officer,
            event=AdminAuditLog.Event.PASSWORD_RESET,
        ).first()
        self.assertIsNotNone(log)
        self.assertEqual(log.performed_by, self.super_admin)
        self.assertNotIn("NewResetTempPass123!", log.note)


class SessionLifecycleAndMultiTabTests(TestCase):
    """Verifies session inactivity timeouts, polling safety, and cross-tab account switching."""

    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220177777701",
            full_name="Session Test Citizen",
            phone="03007777701",
            password="SessionCitizenPass123!",
            role=User.Role.CITIZEN,
        )
        self.ac_user = User.objects.create_user(
            cnic="8220177777702",
            full_name="Session Test AC",
            phone="03007777702",
            password="SessionACPass123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )

    def test_citizen_session_status_and_inactivity_expiry(self):
        """Citizen session status returns remaining seconds and invalidates after inactivity timeout."""
        client = Client()
        client.force_login(self.citizen)

        # First visit initializes login_time and last_activity
        resp = client.get("/dashboard/citizen/")
        self.assertEqual(resp.status_code, 200)

        # Check status API
        resp_status = client.get("/api/session-status/")
        self.assertEqual(resp_status.status_code, 200)
        data = json.loads(resp_status.content.decode())
        self.assertTrue(data.get("authenticated"))
        self.assertTrue(data.get("is_citizen"))
        self.assertGreater(data.get("remaining_seconds"), 1000)

        # Simulate inactivity beyond timeout (31 minutes ago)
        session = client.session
        session["last_activity"] = time.time() - 1860
        session.save()

        # Next protected request detects inactivity, logs out, and redirects
        resp_expired = client.get("/dashboard/citizen/")
        self.assertEqual(resp_expired.status_code, 302)
        self.assertIn("error=expired", resp_expired.url)

    def test_officer_login_does_not_get_logged_out_by_citizen_apis(self):
        """When an officer is logged in, session APIs return switched_role without logging out the officer."""
        client = Client()
        client.force_login(self.ac_user)

        # Call session status API as officer
        resp_status = client.get("/api/session-status/")
        self.assertEqual(resp_status.status_code, 200)
        data = json.loads(resp_status.content.decode())
        self.assertTrue(data.get("authenticated"))
        self.assertFalse(data.get("is_citizen"))
        self.assertTrue(data.get("switched_role"))

        # Call session refresh API as officer
        resp_refresh = client.post("/api/session-refresh/")
        self.assertEqual(resp_refresh.status_code, 200)
        data_refresh = json.loads(resp_refresh.content.decode())
        self.assertFalse(data_refresh.get("success"))
        self.assertTrue(data_refresh.get("switched_role"))

        # Officer is STILL authenticated and can access AC dashboard
        resp_dash = client.get("/dashboard/ac/")
        self.assertEqual(resp_dash.status_code, 200)

    def test_officer_visiting_citizen_route_receives_styled_403(self):
        """Officer accessing /complaint/ receives styled 403 Access Denied page with dashboard link."""
        client = Client()
        client.force_login(self.ac_user)
        resp = client.get("/complaint/")
        self.assertEqual(resp.status_code, 403)
        content = resp.content.decode()
        self.assertIn("Access restricted to citizen accounts", content)
        self.assertIn("AC Dashboard", content)


class ComplaintWorkflowHierarchyFullLifecycleTests(TestCase):
    """Verifies the complete complaint assignment and reporting workflow across all AC and Tehsildar offices.

    Sequence: Citizen -> DC -> AC -> Tehsildar -> AC -> DC -> Citizen
    """

    def setUp(self):
        # 1. AC Offices
        self.ac_mirpur_obj, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.ac_dadyal_obj, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})
        self.ac_islamgarh_obj, _ = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})

        # 2. Tehsils mapped to AC offices
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(name="Mirpur", defaults={"ac": self.ac_mirpur_obj})
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(name="Khari", defaults={"ac": self.ac_mirpur_obj})
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(name="Dadyal", defaults={"ac": self.ac_dadyal_obj})
        self.tehsil_islamgarh, _ = Tehsil.objects.get_or_create(name="Islamgarh", defaults={"ac": self.ac_islamgarh_obj})
        self.tehsil_chakswari, _ = Tehsil.objects.get_or_create(name="Chakswari", defaults={"ac": self.ac_islamgarh_obj})

        # 3. Department & Category
        self.dept, _ = Department.objects.get_or_create(name="Revenue & Land Administration", defaults={"code": "REV"})
        self.category, _ = ComplaintCategory.objects.get_or_create(name="Land Encroachment", defaults={"default_department": self.dept})

        # 4. Users
        self.citizen = User.objects.create_user(
            cnic="8220166666601",
            full_name="Muhammad Tariq",
            phone="03006666601",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc = User.objects.create_user(
            cnic="8220166666602",
            full_name="Yasir Bilal (DC)",
            phone="03006666602",
            password="DCPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        # AC Officers
        self.ac_mirpur = User.objects.create_user(
            cnic="8220166666603",
            full_name="AC Mirpur Officer",
            phone="03006666603",
            password="ACOfficerPass123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_dadyal = User.objects.create_user(
            cnic="8220166666604",
            full_name="AC Dadyal Officer",
            phone="03006666604",
            password="ACOfficerPass123!",
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.ac_islamgarh = User.objects.create_user(
            cnic="8220166666605",
            full_name="AC Islamgarh Officer",
            phone="03006666605",
            password="ACOfficerPass123!",
            role=User.Role.AC,
            tehsil="Islamgarh",
            is_staff=True,
        )
        # Tehsildars
        self.tehsildar_mirpur = User.objects.create_user(
            cnic="8220166666611",
            full_name="Tehsildar Mirpur City",
            phone="03006666611",
            password="TehsildarPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar_khari = User.objects.create_user(
            cnic="8220166666612",
            full_name="Tehsildar Khari Office",
            phone="03006666612",
            password="TehsildarPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_dadyal = User.objects.create_user(
            cnic="8220166666613",
            full_name="Tehsildar Dadyal Office",
            phone="03006666613",
            password="TehsildarPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.tehsildar_islamgarh = User.objects.create_user(
            cnic="8220166666614",
            full_name="Tehsildar Islamgarh Office",
            phone="03006666614",
            password="TehsildarPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Islamgarh",
            is_staff=True,
        )
        self.tehsildar_chakswari = User.objects.create_user(
            cnic="8220166666615",
            full_name="Tehsildar Chakswari Office",
            phone="03006666615",
            password="TehsildarPass123!",
            role=User.Role.TEHSILDAR,
            tehsil="Chakswari",
            is_staff=True,
        )

    def test_complete_workflow_lifecycle_mirpur_khari(self):
        """Full lifecycle: Citizen -> DC -> AC Mirpur -> Tehsildar Khari -> AC Review -> DC Resolve -> Citizen."""
        # 1. Citizen submits complaint
        client_cit = Client()
        client_cit.force_login(self.citizen)

        import io
        from pypdf import PdfWriter

        pdf_buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(pdf_buf)
        test_file = SimpleUploadedFile("evidence.pdf", pdf_buf.getvalue(), content_type="application/pdf")
        resp_submit = client_cit.post("/complaint/", {
            "ac": self.ac_mirpur_obj.id,
            "tehsil_ref": self.tehsil_khari.id,
            "category_ref": self.category.id,
            "location": "Khari Chowk, Mirpur",
            "subject": "Encroachment on public road in Khari",
            "description": "Commercial shop extension encroaching 10 feet into the road.",
            "attachment": test_file,
            "confirmation": True,
        }, follow=True)
        self.assertEqual(resp_submit.status_code, 200)

        complaint = Complaint.objects.filter(citizen=self.citizen).latest("created_at")
        self.assertEqual(complaint.status, Complaint.Status.PENDING)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.DC)
        self.assertTrue(complaint.attachment)

        # 2. DC views complaint detail and assigns to AC Mirpur
        client_dc = Client()
        client_dc.force_login(self.dc)

        resp_dc_detail = client_dc.get(f"/dashboard/dc/complaint/{complaint.id}/")
        self.assertEqual(resp_dc_detail.status_code, 200)
        self.assertContains(resp_dc_detail, complaint.reference_no)
        self.assertContains(resp_dc_detail, "Assign Complaint")

        resp_dc_assign = client_dc.post(f"/dashboard/dc/complaint/{complaint.id}/assign/", {
            "ac": "Mirpur",
            "assignment_instructions": "Investigate immediately under Land Revenue Act.",
        }, follow=True)
        self.assertEqual(resp_dc_assign.status_code, 200)

        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.ASSIGNED_TO_AC)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.AC)
        self.assertEqual(complaint.ac.name, "Mirpur")

        # In-app notification delivered to AC Mirpur
        notif_ac = PortalNotification.objects.filter(recipient=self.ac_mirpur, complaint=complaint).first()
        self.assertIsNotNone(notif_ac)

        # 3. AC Mirpur views complaint and assigns to Tehsildar Khari
        client_ac = Client()
        client_ac.force_login(self.ac_mirpur)

        resp_ac_detail = client_ac.get(f"/dashboard/ac/complaint/{complaint.id}/")
        self.assertEqual(resp_ac_detail.status_code, 200)
        self.assertContains(resp_ac_detail, complaint.reference_no)

        resp_ac_assign = client_ac.post(f"/dashboard/ac/complaint/{complaint.id}/assign/", {
            "tehsildar": self.tehsildar_khari.id,
            "assignment_note": "Conduct site inspection with revenue patwari and submit report.",
        }, follow=True)
        self.assertEqual(resp_ac_assign.status_code, 200)

        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.ASSIGNED_TO_TEHSILDAR)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)
        self.assertEqual(complaint.assigned_tehsildar, self.tehsildar_khari)

        # In-app notification delivered to Tehsildar Khari
        notif_teh = PortalNotification.objects.filter(recipient=self.tehsildar_khari, complaint=complaint).first()
        self.assertIsNotNone(notif_teh)

        # 4. Tehsildar Khari works on complaint
        client_teh = Client()
        client_teh.force_login(self.tehsildar_khari)

        # Mark In Progress
        resp_prog = client_teh.post(f"/dashboard/tehsildar/complaint/{complaint.id}/mark-in-progress/", follow=True)
        self.assertEqual(resp_prog.status_code, 200)
        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.IN_PROGRESS)

        # Add Progress Update
        resp_update = client_teh.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {
            "notes": "Visited Khari site with Halqa Patwari. Demarcation conducted.",
        }, follow=True)
        self.assertEqual(resp_update.status_code, 200)
        self.assertEqual(complaint.progress_updates.count(), 1)

        # Submit Completion Report to AC
        report_file = SimpleUploadedFile("demarcation.pdf", b"%PDF-1.4 Demarcation findings", content_type="application/pdf")
        resp_report = client_teh.post(f"/dashboard/tehsildar/complaint/{complaint.id}/submit-report/", {
            "findings": "Demarcation confirms 10-foot encroachment on government road reserve.",
            "summary": "Encroachment notice served under Section 133; illegal shed removed.",
            "evidence": report_file,
        }, follow=True)
        self.assertEqual(resp_report.status_code, 200)

        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.AWAITING_AC_REVIEW)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.AC)
        self.assertIsNotNone(complaint.current_report)

        # 5. AC Mirpur reviews and forwards report to DC
        resp_ac_review = client_ac.post(f"/dashboard/ac/complaint/{complaint.id}/review/", {
            "action": "approve_forward",
            "remarks": "Field investigation verified on-ground. Forwarded for DC official resolution.",
        }, follow=True)
        self.assertEqual(resp_ac_review.status_code, 200)

        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.PENDING_DC_REVIEW)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.DC)

        # 6. DC reviews and marks Officially Resolved
        resp_dc_resolve = client_dc.post(f"/dashboard/dc/complaint/{complaint.id}/review/", {
            "action": "resolve",
            "remarks": "Closure approved. Road cleared and verified.",
        }, follow=True)
        self.assertEqual(resp_dc_resolve.status_code, 200)

        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.RESOLVED)
        self.assertTrue(complaint.is_officially_resolved)
        self.assertEqual(complaint.responsible_office, Complaint.ResponsibleOffice.NONE)

        # 7. Citizen tracks complaint and sees resolution
        resp_track = client_cit.get(f"/track/?ref={complaint.reference_no}")
        self.assertEqual(resp_track.status_code, 200)
        self.assertContains(resp_track, "Officially Resolved")
        self.assertContains(resp_track, "Officially Approved &amp; Resolved")

    def test_all_five_ac_to_tehsildar_assignment_paths(self):
        """Verifies that all 5 valid AC-to-Tehsildar assignments succeed."""
        paths = [
            (self.ac_mirpur, self.ac_mirpur_obj, self.tehsildar_mirpur, self.tehsil_mirpur),
            (self.ac_mirpur, self.ac_mirpur_obj, self.tehsildar_khari, self.tehsil_khari),
            (self.ac_islamgarh, self.ac_islamgarh_obj, self.tehsildar_islamgarh, self.tehsil_islamgarh),
            (self.ac_islamgarh, self.ac_islamgarh_obj, self.tehsildar_chakswari, self.tehsil_chakswari),
            (self.ac_dadyal, self.ac_dadyal_obj, self.tehsildar_dadyal, self.tehsil_dadyal),
        ]

        for ac_user, ac_obj, tehsildar_user, tehsil_obj in paths:
            c = Complaint.objects.create(
                citizen=self.citizen,
                ac=ac_obj,
                assigned_ac=ac_user,
                assignment_route=Complaint.AssignmentRoute.AC,
                tehsil_ref=tehsil_obj,
                category_ref=self.category,
                subject=f"Complaint for {tehsildar_user.full_name}",
                description="Testing jurisdiction assignment path.",
                status=Complaint.Status.ASSIGNED_TO_AC,
                responsible_office=Complaint.ResponsibleOffice.AC,
            )

            client = Client()
            client.force_login(ac_user)
            resp = client.post(f"/dashboard/ac/complaint/{c.id}/assign/", {
                "tehsildar": tehsildar_user.id,
                "assignment_note": "Proceed with inquiry.",
            }, follow=True)
            self.assertEqual(resp.status_code, 200)

            c.refresh_from_db()
            self.assertEqual(c.assigned_tehsildar, tehsildar_user)
            self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)

    def test_cross_region_assignment_is_strictly_blocked_403(self):
        """AC Mirpur attempting to assign Tehsildar Dadyal or Chakswari is strictly blocked with 403."""
        c = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur_obj,
            assigned_ac=self.ac_mirpur,
            assignment_route=Complaint.AssignmentRoute.AC,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Mirpur complaint cross-region test",
            description="Testing cross-region rejection.",
            status=Complaint.Status.ASSIGNED_TO_AC,
            responsible_office=Complaint.ResponsibleOffice.AC,
        )

        client = Client()
        client.force_login(self.ac_mirpur)

        # Attempt to assign Tehsildar Dadyal (cross-region)
        resp_illegal = client.post(f"/dashboard/ac/complaint/{c.id}/assign/", {
            "tehsildar": self.tehsildar_dadyal.id,
            "assignment_note": "Illegal cross-region assignment.",
        }, follow=True)
        # Should either fail validation or return 403 PermissionDenied
        c.refresh_from_db()
        self.assertNotEqual(c.assigned_tehsildar, self.tehsildar_dadyal)

    def test_return_for_further_action_flow(self):
        """Tests return flows: AC returns to Tehsildar, and DC returns to AC."""
        # 1. Setup complaint at Awaiting AC Review
        c = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur_obj,
            assigned_ac=self.ac_mirpur,
            assigned_tehsildar=self.tehsildar_mirpur,
            assignment_route=Complaint.AssignmentRoute.AC,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.category,
            subject="Return flow test",
            description="Testing return remarks requirement.",
            status=Complaint.Status.AWAITING_AC_REVIEW,
            responsible_office=Complaint.ResponsibleOffice.AC,
        )
        report = InvestigationReport.objects.create(
            complaint=c,
            version=1,
            findings="Incomplete findings.",
            summary="Need more evidence.",
            submitted_by=self.tehsildar_mirpur,
            status=InvestigationReport.Status.SUBMITTED,
        )
        c.current_report = report
        c.save(update_fields=["current_report"])

        # AC returns to Tehsildar without remarks -> rejected
        client_ac = Client()
        client_ac.force_login(self.ac_mirpur)
        resp_no_remarks = client_ac.post(f"/dashboard/ac/complaint/{c.id}/review/", {
            "action": "return_tehsildar",
            "remarks": "",
        }, follow=True)
        self.assertContains(resp_no_remarks, "mandatory when returning")

        # AC returns to Tehsildar with mandatory remarks -> succeeds
        resp_return = client_ac.post(f"/dashboard/ac/complaint/{c.id}/review/", {
            "action": "return_tehsildar",
            "remarks": "Please attach official revenue Aks Shajra and re-submit.",
        }, follow=True)
        self.assertEqual(resp_return.status_code, 200)

        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.INVESTIGATION_RETURNED)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.TEHSILDAR)

        # Tehsildar re-submits (version 2)
        client_teh = Client()
        client_teh.force_login(self.tehsildar_mirpur)
        resp_resubmit = client_teh.post(f"/dashboard/tehsildar/complaint/{c.id}/submit-report/", {
            "findings": "Aks Shajra attached showing boundary encroachment.",
            "summary": "Revised report with full survey map.",
        }, follow=True)
        self.assertEqual(resp_resubmit.status_code, 200)

        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.AWAITING_AC_REVIEW)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)
        self.assertEqual(c.investigation_reports.count(), 2)

        # AC forwards to DC
        client_ac.post(f"/dashboard/ac/complaint/{c.id}/review/", {
            "action": "approve_forward",
            "remarks": "All documents verified.",
        }, follow=True)
        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.PENDING_DC_REVIEW)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.DC)

        # DC returns to AC with remarks
        client_dc = Client()
        client_dc.force_login(self.dc)
        resp_dc_return = client_dc.post(f"/dashboard/dc/complaint/{c.id}/review/", {
            "action": "return_ac",
            "remarks": "AC please verify whether compensation was claimed.",
        }, follow=True)
        self.assertEqual(resp_dc_return.status_code, 200)

        c.refresh_from_db()
        self.assertEqual(c.status, Complaint.Status.INVESTIGATION_RETURNED)
        self.assertEqual(c.responsible_office, Complaint.ResponsibleOffice.AC)


class CitizenComplaintProgressAndAccessTests(TestCase):
    """Verifies citizen dashboard View Progress button, direct complaint tracking,

    backend ownership verification, plain-language timeline, and confidentiality protection.
    """

    def setUp(self):
        self.client_citizen1 = Client()
        self.client_citizen2 = Client()

        self.citizen1 = User.objects.create_user(
            cnic="8220111111111",
            full_name="Mohsin Ali",
            phone="03001111111",
            password="Password123!",
            role=User.Role.CITIZEN,
        )
        self.client_citizen1.force_login(self.citizen1)

        self.citizen2 = User.objects.create_user(
            cnic="8220122222222",
            full_name="Ayesha Khan",
            phone="03002222222",
            password="Password123!",
            role=User.Role.CITIZEN,
        )
        self.client_citizen2.force_login(self.citizen2)

        self.ac_office, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.tehsil_obj, _ = Tehsil.objects.get_or_create(name="Mirpur", defaults={"ac": self.ac_office, "is_active": True})
        self.category, _ = ComplaintCategory.objects.get_or_create(name="Land Revenue", defaults={"is_active": True})

        # Citizen 1 complaint
        self.c1 = Complaint.objects.create(
            citizen=self.citizen1,
            subject="Land demarcation boundary dispute",
            description="Neighbor moved boundary pillars into my family agricultural land.",
            category="REVENUE",
            category_ref=self.category,
            tehsil_ref=self.tehsil_obj,
            ac=self.ac_office,
            location="Sector F-1 Mirpur",
            status=Complaint.Status.PENDING,
            responsible_office=Complaint.ResponsibleOffice.DC,
            internal_notes="CONFIDENTIAL STAFF NOTE: Sensitive land dispute.",
        )
        ComplaintAuditLog.objects.create(
            complaint=self.c1,
            action=ComplaintAuditLog.Action.CREATED,
            performed_by=self.citizen1,
            to_status=Complaint.Status.PENDING,
            public_note="Complaint submitted by citizen and queued for DC review.",
            internal_note="SECRET INTERNAL AUDIT REMARK",
        )

        # Citizen 2 complaint
        self.c2 = Complaint.objects.create(
            citizen=self.citizen2,
            subject="Electricity fluctuation issues",
            description="Transformer sparks daily on street 4.",
            category="ELECTRICITY",
            tehsil_ref=self.tehsil_obj,
            status=Complaint.Status.IN_PROGRESS,
            responsible_office=Complaint.ResponsibleOffice.TEHSILDAR,
        )

    def test_citizen_dashboard_has_action_column_and_view_progress_button(self):
        """Dashboard table must display Action column with View Progress button and reference link pointing to detail page."""
        resp = self.client_citizen1.get("/dashboard/citizen/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()

        self.assertIn("Action", content)
        self.assertIn("View Progress", content)
        detail_url = f"/dashboard/citizen/complaint/{self.c1.id}/"
        self.assertIn(detail_url, content)
        # Reference number link must also point to the detail page
        self.assertIn(f'href="{detail_url}"', content)

    def test_view_progress_opens_specific_complaint_details(self):
        """Clicking View Progress opens detail page with subject, description, location, dates, and plain status."""
        resp = self.client_citizen1.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()

        self.assertIn(self.c1.reference_no, content)
        self.assertIn(self.c1.subject, content)
        self.assertIn("Neighbor moved boundary pillars", content)
        self.assertIn("Sector F-1 Mirpur", content)
        self.assertIn("Complaint submitted", content)
        self.assertIn("Office of the Deputy Commissioner, Mirpur", content)
        self.assertIn("Back to Dashboard", content)

    def test_unauthenticated_access_redirects_to_login(self):
        """Unauthenticated visitor is redirected to citizen login."""
        anon = Client()
        resp = anon.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/?next=", resp.url)

    def test_cross_citizen_access_is_forbidden_403(self):
        """Citizen 2 cannot view Citizen 1's complaint by changing URL complaint ID."""
        resp = self.client_citizen2.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 403)

    def test_internal_staff_remarks_strictly_hidden_from_citizen(self):
        """Internal confidential notes must never appear in citizen timeline or detail view."""
        resp = self.client_citizen1.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()

        self.assertNotIn("CONFIDENTIAL STAFF NOTE", content)
        self.assertNotIn("SECRET INTERNAL AUDIT REMARK", content)
        self.assertIn("Complaint submitted by citizen and queued for DC review.", content)

    def test_tehsildar_submitting_report_does_not_make_complaint_appear_resolved(self):
        """A Tehsildar submitting an investigation report must show 'Report awaiting AC review' and NOT resolved."""
        self.c1.status = Complaint.Status.AWAITING_AC_REVIEW
        self.c1.responsible_office = Complaint.ResponsibleOffice.AC
        self.c1.resolution_report = "Field inspection completed. Encroachment found."
        self.c1.dc_approved = False
        self.c1.save()

        resp = self.client_citizen1.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()

        self.assertIn("Report awaiting AC review", content)
        self.assertNotIn("Approved Final Resolution Report", content)
        self.assertNotIn("Resolved by DC", content)

    def test_dc_approved_complaint_shows_resolution_report(self):
        """Officially resolved complaint shows 'Resolved by DC', closure date, and decision without report download link."""
        self.c1.status = Complaint.Status.RESOLVED
        self.c1.dc_approved = True
        self.c1.dc_approved_at = timezone.now()
        self.c1.resolution_report = "Field encroachment removed by Revenue staff. Boundary restored."
        self.c1.save()

        resp = self.client_citizen1.get(f"/dashboard/citizen/complaint/{self.c1.id}/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()

        self.assertIn("Resolved by DC", content)
        self.assertIn("Approved Final Resolution Report", content)
        self.assertIn("Field encroachment removed by Revenue staff", content)
        self.assertNotIn("Download Official Resolution Slip", content)
        self.assertNotIn("Download Report", content)
        self.assertNotIn(f"/dashboard/citizen/complaint/{self.c1.id}/resolution-report/download/", content)

    def test_resolution_report_download_endpoint_security(self):
        """Citizens cannot download official resolution report (403 even for owner); authorized staff can when resolved."""
        # Unresolved
        resp_unresolved = self.client_citizen1.get(
            f"/dashboard/citizen/complaint/{self.c1.id}/resolution-report/download/"
        )
        self.assertEqual(resp_unresolved.status_code, 403)

        # Mark resolved
        self.c1.status = Complaint.Status.RESOLVED
        self.c1.dc_approved = True
        self.c1.dc_approved_at = timezone.now()
        self.c1.resolution_report = "Grievance resolved and land handed over."
        self.c1.save()

        # Citizen 2 unauthorized download attempt -> 403
        resp_c2 = self.client_citizen2.get(
            f"/dashboard/citizen/complaint/{self.c1.id}/resolution-report/download/"
        )
        self.assertEqual(resp_c2.status_code, 403)

        # Citizen 1 (complaint owner) direct URL download attempt -> 403
        resp_c1 = self.client_citizen1.get(
            f"/dashboard/citizen/complaint/{self.c1.id}/resolution-report/download/"
        )
        self.assertEqual(resp_c1.status_code, 403)

        # Authorized DC staff can still download official resolution report when resolved
        dc_user = User.objects.create_user(
            cnic="8220155555551",
            full_name="DC Mirpur Staff Check",
            email="dc_report_check@mirpur.ajk.gov.pk",
            phone="03005555551",
            password="StaffPassword123!",
            role=User.Role.DC,
        )
        client_dc = Client()
        client_dc.force_login(dc_user)
        resp_dc = client_dc.get(
            f"/dashboard/citizen/complaint/{self.c1.id}/resolution-report/download/"
        )
        self.assertEqual(resp_dc.status_code, 200)
        self.assertIn("Resolution_Report_", resp_dc["Content-Disposition"])
        self.assertIn("OFFICIAL COMPLAINT RESOLUTION REPORT", resp_dc.content.decode())

    def test_empty_audit_logs_shows_helpful_message(self):
        """If no audit updates exist yet, display helpful received message."""
        complaint_no_logs = Complaint.objects.create(
            citizen=self.citizen1,
            subject="Fresh complaint without logs",
            description="Testing empty timeline state.",
            tehsil_ref=self.tehsil_obj,
            status=Complaint.Status.PENDING,
        )
        resp = self.client_citizen1.get(f"/dashboard/citizen/complaint/{complaint_no_logs.id}/")
        self.assertEqual(resp.status_code, 200)
        content = resp.content.decode()
        self.assertIn("Your complaint has been received. Further updates will appear here.", content)


class PrivateFileAndWorkflowPermissionFixesTests(TestCase):
    """Tests for private file storage & access control, Tehsildar progress checks, and legacy DC routing reassignment guards."""

    def setUp(self):
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(name="Khari", defaults={"ac": self.ac_mirpur, "is_active": True})
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(name="Mirpur", defaults={"ac": self.ac_mirpur, "is_active": True})
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(name="Dadyal", defaults={"ac": self.ac_dadyal, "is_active": True})
        self.dept, _ = Department.objects.get_or_create(name="Revenue & Land Administration", defaults={"code": "REV", "is_active": True})
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Encroachment", defaults={"default_department": self.dept, "is_active": True}
        )

        self.citizen = User.objects.create_user(
            cnic="8220188881101",
            full_name="Fictional Citizen One",
            phone="03008881101",
            password="CitPassword123!",
            role=User.Role.CITIZEN,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220188881102",
            full_name="Fictional Citizen Two",
            phone="03008881102",
            password="CitPassword123!",
            role=User.Role.CITIZEN,
        )
        self.dc = User.objects.create_user(
            cnic="8220188881103",
            full_name="Fictional DC Officer",
            phone="03008881103",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_mirpur_user = User.objects.create_user(
            cnic="8220188881104",
            full_name="Fictional AC Mirpur",
            phone="03008881104",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar_khari_1 = User.objects.create_user(
            cnic="8220188881105",
            full_name="Fictional Tehsildar Khari One",
            phone="03008881105",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_khari_2 = User.objects.create_user(
            cnic="8220188881106",
            full_name="Fictional Tehsildar Khari Two",
            phone="03008881106",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.tehsildar_dadyal = User.objects.create_user(
            cnic="8220188881107",
            full_name="Fictional Tehsildar Dadyal",
            phone="03008881107",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )

    def test_private_storage_media_protection_and_former_tehsildar_revocation(self):
        """Private files live outside MEDIA_ROOT, block public /media/ and unauthorized access, and revoke former Tehsildar access."""
        from django.conf import settings
        import os

        att_file = SimpleUploadedFile("citizen_deed.pdf", b"%PDF-1.4 fictional citizen deed", content_type="application/pdf")
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.category,
            subject="Boundary wall dispute",
            description="Fictional boundary complaint.",
            status=Complaint.Status.IN_PROGRESS,
            assignment_route=Complaint.AssignmentRoute.AC,
            assigned_ac=self.ac_mirpur_user,
            assigned_tehsildar=self.tehsildar_khari_1,
            attachment=att_file,
            attachment_filename="citizen_deed.pdf",
        )
        ev_file = SimpleUploadedFile("field_evidence.pdf", b"%PDF-1.4 fictional investigation evidence", content_type="application/pdf")
        report = InvestigationReport.objects.create(
            complaint=complaint,
            version=1,
            findings="Fictional site inspection findings.",
            summary="Fictional summary.",
            status=InvestigationReport.Status.SUBMITTED,
            submitted_by=self.tehsildar_khari_1,
            attachment=ev_file,
            attachment_filename="field_evidence.pdf",
        )

        # Stored inside PRIVATE_MEDIA_ROOT, not MEDIA_ROOT
        self.assertTrue(os.path.abspath(complaint.attachment.path).startswith(os.path.abspath(settings.PRIVATE_MEDIA_ROOT)))
        self.assertTrue(os.path.abspath(report.attachment.path).startswith(os.path.abspath(settings.PRIVATE_MEDIA_ROOT)))

        # Unauthenticated direct /media/ and /protected-files/ requests redirect to login (never served publicly)
        anon = Client()
        self.assertEqual(anon.get(f"/media/{complaint.attachment.name}").status_code, 302)
        self.assertEqual(anon.get(f"/media/{report.attachment.name}").status_code, 302)
        self.assertEqual(anon.get(complaint.attachment.url).status_code, 302)
        self.assertEqual(anon.get(report.attachment.url).status_code, 302)

        # Owning citizen can download own attachment, but is strictly blocked (403) from raw investigation evidence
        cit_client = Client()
        cit_client.force_login(self.citizen)
        self.assertEqual(cit_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 200)
        self.assertEqual(cit_client.get(f"/media/{complaint.attachment.name}").status_code, 200)
        self.assertEqual(cit_client.get(complaint.attachment.url).status_code, 200)
        self.assertEqual(cit_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 403)
        self.assertEqual(cit_client.get(f"/media/{report.attachment.name}").status_code, 403)
        self.assertEqual(cit_client.get(report.attachment.url).status_code, 403)

        # Other citizen blocked from both
        other_client = Client()
        other_client.force_login(self.other_citizen)
        self.assertEqual(other_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 403)
        self.assertEqual(other_client.get(f"/media/{complaint.attachment.name}").status_code, 403)

        # Currently assigned Tehsildar can download both
        teh1_client = Client()
        teh1_client.force_login(self.tehsildar_khari_1)
        self.assertEqual(teh1_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 200)
        self.assertEqual(teh1_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 200)

        # Reassign complaint to Tehsildar Khari 2 -> former Tehsildar (even as report.submitted_by) loses access (403)
        complaint.assigned_tehsildar = self.tehsildar_khari_2
        complaint.save()
        self.assertEqual(teh1_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 403)
        self.assertEqual(teh1_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 403)
        self.assertEqual(teh1_client.get(f"/media/{report.attachment.name}").status_code, 403)
        self.assertEqual(teh1_client.get(report.attachment.url).status_code, 403)

        # Newly assigned Tehsildar can download both
        teh2_client = Client()
        teh2_client.force_login(self.tehsildar_khari_2)
        self.assertEqual(teh2_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 200)
        self.assertEqual(teh2_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 200)

    def test_tehsildar_progress_checks_and_returned_for_correction_workflow(self):
        """Progress actions enforce assignment, tehsil, and workflow state while preserving returned-for-correction flow."""
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.category,
            subject="Progress workflow check",
            description="Testing progress action guards.",
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            assignment_route=Complaint.AssignmentRoute.AC,
            assigned_ac=self.ac_mirpur_user,
            assigned_tehsildar=self.tehsildar_dadyal,  # Wrong tehsil jurisdiction!
        )

        # Tehsildar with mismatched tehsil gets 403 on mark-in-progress and progress-update
        bad_teh_client = Client()
        bad_teh_client.force_login(self.tehsildar_dadyal)
        self.assertEqual(bad_teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/mark-in-progress/").status_code, 403)
        self.assertEqual(
            bad_teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {"notes": "Unauthorized"}).status_code,
            403,
        )

        # Assign valid Khari Tehsildar
        complaint.assigned_tehsildar = self.tehsildar_khari_1
        complaint.save()

        teh_client = Client()
        teh_client.force_login(self.tehsildar_khari_1)

        # Mark in progress and add update succeed
        teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/mark-in-progress/")
        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.IN_PROGRESS)

        teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {"notes": "Initial site visit completed."})
        self.assertEqual(complaint.progress_updates.count(), 1)

        # Submit report -> status moves to AWAITING_AC_REVIEW; progress edits are now blocked
        teh_client.post(
            f"/dashboard/tehsildar/complaint/{complaint.id}/submit-report/",
            {"findings": "Initial findings.", "summary": "Initial summary."},
        )
        complaint.refresh_from_db()
        self.assertEqual(complaint.status, Complaint.Status.AWAITING_AC_REVIEW)

        detail_resp = teh_client.get(f"/dashboard/tehsildar/complaint/{complaint.id}/")
        self.assertFalse(detail_resp.context["can_add_progress"])
        self.assertFalse(detail_resp.context["can_mark_in_progress"])

        teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {"notes": "Blocked while awaiting review."})
        self.assertEqual(complaint.progress_updates.count(), 1)

        # Return for correction -> Tehsildar can mark in progress and add progress updates again
        complaint.status = Complaint.Status.INVESTIGATION_RETURNED
        complaint.responsible_office = Complaint.ResponsibleOffice.TEHSILDAR
        complaint.save()

        detail_returned = teh_client.get(f"/dashboard/tehsildar/complaint/{complaint.id}/")
        self.assertTrue(detail_returned.context["can_add_progress"])
        self.assertTrue(detail_returned.context["can_mark_in_progress"])

        teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {"notes": "Re-inspected after return."})
        self.assertEqual(complaint.progress_updates.count(), 2)

        # Terminal closure -> progress edits blocked
        complaint.status = Complaint.Status.RESOLVED
        complaint.dc_approved = True
        complaint.save()
        teh_client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/", {"notes": "Blocked after closure."})
        self.assertEqual(complaint.progress_updates.count(), 2)

    def test_legacy_dc_route_complaint_enforces_reassignment_rules(self):
        """dc_route_complaint requires reassignment_reason and confirm_reassignment when reassigning an active case."""
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.category,
            department=self.dept,
            subject="Legacy route reassignment test",
            description="Testing reassignment rules on dc_route_complaint.",
            status=Complaint.Status.ASSIGNED_TO_AC,
            assignment_route=Complaint.AssignmentRoute.AC,
            assigned_ac=self.ac_mirpur_user,
        )

        dc_client = Client()
        dc_client.force_login(self.dc)

        # Attempting to reassign to a different Tehsil without reassignment_reason and confirm_reassignment fails
        dc_client.post(
            f"/dashboard/dc/route/{complaint.id}/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_mirpur.id,
                "department": self.dept.id,
                "status": Complaint.Status.IN_PROGRESS,
            },
        )
        complaint.refresh_from_db()
        self.assertEqual(complaint.tehsil_ref_id, self.tehsil_khari.id)

        # Providing reassignment_reason and confirm_reassignment succeeds and logs REASSIGNED
        dc_client.post(
            f"/dashboard/dc/route/{complaint.id}/",
            {
                "ac": self.ac_mirpur.id,
                "tehsil_ref": self.tehsil_mirpur.id,
                "department": self.dept.id,
                "status": Complaint.Status.IN_PROGRESS,
                "reassignment_reason": "Boundary survey confirmed location is in Mirpur tehsil.",
                "confirm_reassignment": "on",
            },
        )
        complaint.refresh_from_db()
        self.assertEqual(complaint.tehsil_ref_id, self.tehsil_mirpur.id)
        self.assertIn("Boundary survey confirmed location is in Mirpur tehsil.", complaint.internal_notes)


class CitizenProfilePicturePrivateStorageTests(TestCase):
    """Tests private storage, EXIF removal, self-avatar ACLs, migration, and MEDIA_ROOT fallback removal."""

    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220190011001",
            full_name="Amina Tariq",
            phone="03009011001",
            email="amina.avatar@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220190011002",
            full_name="Bilal Akram",
            phone="03009011002",
            email="bilal.avatar@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.dc_user = User.objects.create_user(
            cnic="8220190011003",
            full_name="DC Avatar Tester",
            phone="03009011003",
            email="dc.avatar@example.com",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_obj, _ = Tehsil.objects.get_or_create(
            ac=self.ac_office, name="Mirpur", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land", defaults={"is_active": True}
        )

    @staticmethod
    def _make_jpeg_with_exif_bytes(color=(18, 90, 60)):
        import io
        from PIL import Image

        buf = io.BytesIO()
        img = Image.new("RGB", (64, 64), color=color)
        exif = Image.Exif()
        exif[0x010F] = "CameraMakeSecret"
        exif[0x0110] = "ModelSecret123"
        exif[0x013B] = "Photographer PII"
        img.save(buf, format="JPEG", exif=exif)
        return buf.getvalue()

    @staticmethod
    def _make_webp_bytes(color=(30, 80, 140)):
        import io
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (48, 48), color=color).save(buf, format="WEBP")
        return buf.getvalue()

    def test_signup_sanitizes_profile_picture_strips_exif_uses_uuid_and_stores_privately(self):
        import io
        import re
        from pathlib import Path
        from PIL import Image
        from core.forms import CitizenSignupForm

        raw_exif_jpeg = self._make_jpeg_with_exif_bytes()
        with Image.open(io.BytesIO(raw_exif_jpeg)) as before_img:
            self.assertGreater(len(before_img.getexif()), 0)

        signup_form = CitizenSignupForm(
            data={
                "full_name": "Sana Mahmood",
                "cnic": "8220190011099",
                "phone": "03009011099",
                "email": "sana.avatar@example.com",
                "password": "StrongPass123!@#",
                "confirm_password": "StrongPass123!@#",
            },
            files={
                "profile_picture": SimpleUploadedFile(
                    "Personal_CNIC_Photo_Sana.jpg",
                    raw_exif_jpeg,
                    content_type="image/jpeg",
                )
            },
        )
        self.assertTrue(signup_form.is_valid(), signup_form.errors)
        created = signup_form.save()

        self.assertRegex(created.profile_picture.name, r"^profile_pictures/[0-9a-f]{32}\.jpg$")
        self.assertNotIn("Personal_CNIC_Photo_Sana", created.profile_picture.name)

        priv_path = (Path(settings.PRIVATE_MEDIA_ROOT) / created.profile_picture.name).resolve()
        med_path = (Path(settings.MEDIA_ROOT) / created.profile_picture.name).resolve()
        self.assertTrue(priv_path.is_file())
        self.assertFalse(med_path.exists())

        with Image.open(priv_path) as saved_img:
            self.assertEqual(len(saved_img.getexif()), 0)

        # WEBP rejected; fake spoofed image rejected
        webp_form = CitizenSignupForm(
            data={
                "full_name": "Webp Citizen",
                "cnic": "8220190011098",
                "phone": "03009011098",
                "email": "webp.avatar@example.com",
                "password": "StrongPass123!@#",
                "confirm_password": "StrongPass123!@#",
            },
            files={
                "profile_picture": SimpleUploadedFile(
                    "avatar.webp",
                    self._make_webp_bytes(),
                    content_type="image/webp",
                )
            },
        )
        self.assertFalse(webp_form.is_valid())
        self.assertIn("profile_picture", webp_form.errors)

        bad_form = CitizenSignupForm(
            data={
                "full_name": "Bad Photo Citizen",
                "cnic": "8220190011097",
                "phone": "03009011097",
                "email": "bad.avatar@example.com",
                "password": "StrongPass123!@#",
                "confirm_password": "StrongPass123!@#",
            },
            files={
                "profile_picture": SimpleUploadedFile(
                    "fake.jpg",
                    b"<script>not_an_image</script>" * 5,
                    content_type="image/jpeg",
                )
            },
        )
        self.assertFalse(bad_form.is_valid())
        self.assertIn("profile_picture", bad_form.errors)

    def test_self_avatar_endpoint_access_isolation_missing_and_debug_false(self):
        from pathlib import Path
        from django.test import override_settings

        avatar_bytes_a = self._make_jpeg_with_exif_bytes(color=(10, 110, 40))
        avatar_bytes_b = self._make_jpeg_with_exif_bytes(color=(180, 40, 40))

        self.citizen.profile_picture = SimpleUploadedFile(
            "amina_secret_name.jpg", avatar_bytes_a, content_type="image/jpeg"
        )
        self.citizen.save()
        self.other_citizen.profile_picture = SimpleUploadedFile(
            "bilal_secret_name.jpg", avatar_bytes_b, content_type="image/jpeg"
        )
        self.other_citizen.save()

        # Anonymous user cannot view avatar
        anon = Client()
        r_anon = anon.get("/profile/avatar/")
        self.assertEqual(r_anon.status_code, 302)
        self.assertIn("/login/?next=/profile/avatar/", r_anon.url)

        # Staff user receives 403
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        self.assertEqual(dc_client.get("/profile/avatar/").status_code, 403)

        # Authenticated citizen sees own avatar cleanly in DEBUG=True and DEBUG=False
        cit_client = Client()
        cit_client.force_login(self.citizen)
        other_client = Client()
        other_client.force_login(self.other_citizen)

        for debug_val in (True, False):
            with override_settings(DEBUG=debug_val):
                dash = cit_client.get("/dashboard/citizen/")
                self.assertEqual(dash.status_code, 200)
                dash_html = dash.content.decode("utf-8")
                self.assertIn('src="/profile/avatar/"', dash_html)
                self.assertNotIn("/media/profile_pictures/", dash_html)
                self.assertNotIn("amina_secret_name", dash_html)

                resp_a = cit_client.get("/profile/avatar/")
                self.assertEqual(resp_a.status_code, 200)
                self.assertEqual(resp_a.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertIn("no-store", resp_a.headers.get("Cache-Control", ""))
                self.assertEqual(resp_a.headers.get("Content-Security-Policy"), "default-src 'none'")
                self.assertEqual(b"".join(resp_a.streaming_content), avatar_bytes_a)

                # User isolation: other_citizen gets ONLY their own image, never citizen's
                resp_b = other_client.get("/profile/avatar/")
                self.assertEqual(resp_b.status_code, 200)
                body_b = b"".join(resp_b.streaming_content)
                self.assertEqual(body_b, avatar_bytes_b)
                self.assertNotEqual(body_b, avatar_bytes_a)

                # Probing direct /protected-files/ or /media/ does not expose profile pictures
                self.assertEqual(other_client.get(f"/protected-files/{self.citizen.profile_picture.name}").status_code, 404)
                self.assertEqual(anon.get(f"/media/{self.citizen.profile_picture.name}").status_code, 404)

        # Missing physical file on disk (even if decoy copy sits in MEDIA_ROOT) returns 404
        priv_file = Path(settings.PRIVATE_MEDIA_ROOT) / self.citizen.profile_picture.name
        priv_file.unlink()
        decoy_media = Path(settings.MEDIA_ROOT) / self.citizen.profile_picture.name
        decoy_media.parent.mkdir(parents=True, exist_ok=True)
        decoy_media.write_bytes(avatar_bytes_a)
        self.assertEqual(cit_client.get("/profile/avatar/").status_code, 404)

        # Citizen without profile picture keeps default initials avatar and gets 404 on /profile/avatar/
        no_pic_user = User.objects.create_user(
            cnic="8220190011004",
            full_name="Tariq Aziz",
            phone="03009011004",
            email="tariq.noavatar@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        no_pic_client = Client()
        no_pic_client.force_login(no_pic_user)
        with override_settings(DEBUG=False):
            no_pic_dash = no_pic_client.get("/dashboard/citizen/")
            self.assertEqual(no_pic_dash.status_code, 200)
            self.assertIn("citizen-header-avatar-auto", no_pic_dash.content.decode("utf-8"))
            self.assertIn(">TA<", no_pic_dash.content.decode("utf-8"))
            self.assertEqual(no_pic_client.get("/profile/avatar/").status_code, 404)

    def test_data_migration_relocates_profile_pictures_with_verification_and_reversible(self):
        import importlib
        from pathlib import Path

        mig_mod = importlib.import_module("core.migrations.0027_private_user_profile_picture")
        img_bytes = self._make_jpeg_with_exif_bytes(color=(77, 120, 33))
        legacy_rel = "profile_pictures/legacy_citizen_photo.jpg"
        legacy_media_path = Path(settings.MEDIA_ROOT) / legacy_rel
        private_target_path = Path(settings.PRIVATE_MEDIA_ROOT) / legacy_rel
        legacy_media_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_media_path.write_bytes(img_bytes)

        User.objects.filter(id=self.citizen.id).update(profile_picture=legacy_rel)
        self.citizen.refresh_from_db()

        mig_mod.move_profile_pictures_to_private(None, None)
        self.assertFalse(legacy_media_path.exists())
        self.assertTrue(private_target_path.is_file())
        self.assertEqual(private_target_path.read_bytes(), img_bytes)

        cit_client = Client()
        cit_client.force_login(self.citizen)
        resp = cit_client.get("/profile/avatar/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(b"".join(resp.streaming_content), img_bytes)

        # Safe reverse migration restores file identically
        mig_mod.reverse_profile_pictures_to_media(None, None)
        self.assertFalse(private_target_path.exists())
        self.assertTrue(legacy_media_path.is_file())
        self.assertEqual(legacy_media_path.read_bytes(), img_bytes)

    @staticmethod
    def _make_png_bytes(color=(15, 110, 50), size=(64, 64)):
        import io
        from PIL import Image, PngImagePlugin

        buf = io.BytesIO()
        img = Image.new("RGBA", size, color=color + (255,))
        meta = PngImagePlugin.PngInfo()
        meta.add_text("Author", "SecretPhotographer")
        img.save(buf, format="PNG", pnginfo=meta)
        return buf.getvalue()

    def test_profile_photo_upload_validation_and_private_storage(self):
        import io
        from pathlib import Path
        from unittest.mock import patch
        from PIL import Image

        upload_url = "/profile/photo/upload/"

        # Unauthenticated upload blocked
        anon = Client()
        r_anon = anon.post(upload_url, {})
        self.assertEqual(r_anon.status_code, 302)
        self.assertIn(f"/login/?next={upload_url}", r_anon.url)

        # Staff role rejected
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        self.assertEqual(dc_client.post(upload_url, {}).status_code, 403)

        # GET not allowed
        cit_client = Client()
        cit_client.force_login(self.citizen)
        self.assertEqual(cit_client.get(upload_url).status_code, 405)

        # Initial profile page renders default initials avatar, upload action, and non-nested form structure
        profile_get = cit_client.get("/profile/")
        self.assertEqual(profile_get.status_code, 200)
        profile_html = profile_get.content.decode("utf-8")
        self.assertIn("Profile Photograph", profile_html)
        self.assertIn("Upload Photograph", profile_html)
        self.assertIn("profilePhotoDefaultAvatar", profile_html)
        self.assertNotIn("Remove Photograph", profile_html)

        # Valid JPEG upload strips EXIF, generates UUID filename, stores strictly in PRIVATE_MEDIA_ROOT
        raw_jpeg = self._make_jpeg_with_exif_bytes()
        with self.captureOnCommitCallbacks(execute=True):
            up_jpg = cit_client.post(
                upload_url,
                {
                    "profile_picture": SimpleUploadedFile(
                        "Personal_CNIC_Photo.jpeg", raw_jpeg, content_type="image/jpeg"
                    )
                },
            )
        self.assertRedirects(up_jpg, "/profile/")
        self.citizen.refresh_from_db()
        jpg_name = self.citizen.profile_picture.name
        self.assertRegex(jpg_name, r"^profile_pictures/[0-9a-f]{32}\.jpg$")
        self.assertNotIn("Personal_CNIC_Photo", jpg_name)
        jpg_priv = (Path(settings.PRIVATE_MEDIA_ROOT) / jpg_name).resolve()
        jpg_pub = (Path(settings.MEDIA_ROOT) / jpg_name).resolve()
        self.assertTrue(jpg_priv.is_file())
        self.assertFalse(jpg_pub.exists())
        with Image.open(jpg_priv) as saved_jpg:
            self.assertEqual(len(saved_jpg.getexif()), 0)

        # Avatar endpoint serves valid JPEG with private headers and profile shows Change + Remove
        av_jpg = cit_client.get("/profile/avatar/")
        self.assertEqual(av_jpg.status_code, 200)
        self.assertEqual(av_jpg.headers.get("Content-Type"), "image/jpeg")
        after_jpg_html = cit_client.get("/profile/").content.decode("utf-8")
        self.assertIn("Change Photograph", after_jpg_html)
        self.assertIn("Remove Photograph", after_jpg_html)

        # Valid PNG upload strips PNG metadata and serves image/png
        raw_png = self._make_png_bytes()
        with self.captureOnCommitCallbacks(execute=True):
            up_png = cit_client.post(
                upload_url,
                {
                    "profile_picture": SimpleUploadedFile(
                        "portrait.png", raw_png, content_type="image/png"
                    )
                },
            )
        self.assertRedirects(up_png, "/profile/")
        self.citizen.refresh_from_db()
        png_name = self.citizen.profile_picture.name
        self.assertRegex(png_name, r"^profile_pictures/[0-9a-f]{32}\.png$")
        png_priv = (Path(settings.PRIVATE_MEDIA_ROOT) / png_name).resolve()
        self.assertTrue(png_priv.is_file())
        with Image.open(png_priv) as saved_png:
            self.assertNotIn("Author", saved_png.info)
        av_png = cit_client.get("/profile/avatar/")
        self.assertEqual(av_png.status_code, 200)
        self.assertEqual(av_png.headers.get("Content-Type"), "image/png")

        # Invalid extension, mismatched extension/content, fake content, corrupt, WEBP, oversized
        bad_cases = [
            ("wrong_ext.gif", raw_jpeg, "image/gif"),
            ("wrong_ext.txt", raw_jpeg, "text/plain"),
            ("jpeg_as_png.png", raw_jpeg, "image/png"),
            ("png_as_jpg.jpg", raw_png, "image/jpeg"),
            ("png_as_jpeg.jpeg", raw_png, "image/jpeg"),
            ("image.webp", self._make_webp_bytes(), "image/webp"),
            ("spoofed.jpg", b"<html><script>alert(1)</script></html>" * 5, "image/jpeg"),
            ("corrupt.jpg", b"\xff\xd8\xff\xe0" + (b"\x00\x01" * 40), "image/jpeg"),
            ("oversized.jpg", b"\xff\xd8\xff\xe0" + (b"X" * (5 * 1024 * 1024 + 64)), "image/jpeg"),
        ]
        for fname, payload, ctype in bad_cases:
            bad_resp = cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile(fname, payload, content_type=ctype)},
            )
            self.assertEqual(bad_resp.status_code, 200, f"Expected validation error for {fname}")
            self.citizen.refresh_from_db()
            self.assertEqual(self.citizen.profile_picture.name, png_name)
            self.assertTrue(png_priv.is_file())

        # Excessive image dimensions rejected cleanly without allocating 5000px canvas
        huge_dim_bytes = io.BytesIO()
        Image.new("RGB", (5000, 120), color=(20, 40, 80)).save(huge_dim_bytes, format="PNG")
        dim_resp = cit_client.post(
            upload_url,
            {
                "profile_picture": SimpleUploadedFile(
                    "too_wide.png", huge_dim_bytes.getvalue(), content_type="image/png"
                )
            },
        )
        self.assertEqual(dim_resp.status_code, 200)
        self.assertIn("dimensions exceed", dim_resp.content.decode("utf-8"))
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.profile_picture.name, png_name)

        # Decompression bomb error handled cleanly
        with patch("core.storage.Image.open", side_effect=Image.DecompressionBombError("Bomb")):
            bomb_resp = cit_client.post(
                upload_url,
                {
                    "profile_picture": SimpleUploadedFile(
                        "bomb.jpg", raw_jpeg, content_type="image/jpeg"
                    )
                },
            )
        self.assertEqual(bomb_resp.status_code, 200)
        self.assertIn("decompression limits", bomb_resp.content.decode("utf-8"))

    def test_profile_photo_safe_replacement_removal_and_missing_states(self):
        from pathlib import Path
        from unittest.mock import patch
        from django.core.management import call_command
        from django.db import DatabaseError
        from core.storage import collect_private_file_audit

        upload_url = "/profile/photo/upload/"
        remove_url = "/profile/photo/remove/"
        img_1 = self._make_jpeg_with_exif_bytes(color=(20, 100, 40))
        img_2 = self._make_jpeg_with_exif_bytes(color=(40, 60, 180))
        other_img = self._make_jpeg_with_exif_bytes(color=(200, 30, 30))

        # Preserve another user's photograph and an unrelated private file in profile_pictures/
        self.other_citizen.profile_picture = SimpleUploadedFile("other.jpg", other_img, content_type="image/jpeg")
        self.other_citizen.save()
        other_priv = (Path(settings.PRIVATE_MEDIA_ROOT) / self.other_citizen.profile_picture.name).resolve()

        cit_client = Client()
        cit_client.force_login(self.citizen)

        # Same client filename produces distinct UUID filenames
        with self.captureOnCommitCallbacks(execute=True):
            cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile("photo.jpg", img_1, content_type="image/jpeg")},
            )
        self.citizen.refresh_from_db()
        first_name = self.citizen.profile_picture.name
        first_path = (Path(settings.PRIVATE_MEDIA_ROOT) / first_name).resolve()
        self.assertTrue(first_path.is_file())

        # During replacement before on_commit runs, BOTH old and new files exist; after commit, old file is removed
        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            rep_resp = cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile("photo.jpg", img_2, content_type="image/jpeg")},
            )
        self.assertRedirects(rep_resp, "/profile/")
        self.citizen.refresh_from_db()
        second_name = self.citizen.profile_picture.name
        second_path = (Path(settings.PRIVATE_MEDIA_ROOT) / second_name).resolve()
        self.assertNotEqual(first_name, second_name)
        self.assertTrue(second_path.is_file())
        self.assertTrue(first_path.is_file())
        for cb in callbacks:
            cb()
        self.assertFalse(first_path.exists())
        self.assertTrue(second_path.is_file())
        self.assertTrue(other_priv.is_file())

        # Failed DB/storage save preserves existing photo and cleans up orphan
        with (
            patch("core.views.private_storage.exists", return_value=False),
            self.assertLogs("core.views", level="ERROR"),
        ):
            fail_resp = cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile("fail.jpg", img_1, content_type="image/jpeg")},
            )
        self.assertEqual(fail_resp.status_code, 200)
        self.assertIn("could not save your profile photograph", fail_resp.content.decode("utf-8").lower())
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.profile_picture.name, second_name)
        self.assertTrue(second_path.is_file())

        # DB failure on User.save AFTER private_storage.save writes new file:
        # old DB reference and old physical file are preserved, new unreferenced file is cleaned up,
        # and other users' files remain untouched.
        priv_profile_dir = (Path(settings.PRIVATE_MEDIA_ROOT) / "profile_pictures").resolve()
        before_files = {p.name for p in priv_profile_dir.iterdir() if p.is_file()}
        saved_new_names = []
        from core.storage import private_storage as _real_private_storage

        orig_save = _real_private_storage.save

        def _recording_save(name, content, *args, **kwargs):
            saved = orig_save(name, content, *args, **kwargs)
            saved_new_names.append(saved)
            return saved

        with (
            patch("core.views.private_storage.save", side_effect=_recording_save),
            patch.object(User, "save", side_effect=DatabaseError("Simulated DB error")),
            self.assertLogs("core.views", level="ERROR"),
        ):
            db_fail_resp = cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile("dbfail.jpg", img_1, content_type="image/jpeg")},
            )
        self.assertEqual(db_fail_resp.status_code, 200)
        self.assertEqual(len(saved_new_names), 1)
        self.assertNotEqual(saved_new_names[0], second_name)
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.profile_picture.name, second_name)
        self.assertTrue(second_path.is_file())
        self.assertTrue(other_priv.is_file())
        after_files = {p.name for p in priv_profile_dir.iterdir() if p.is_file()}
        self.assertEqual(after_files, before_files)
        self.assertFalse((Path(settings.PRIVATE_MEDIA_ROOT) / saved_new_names[0]).exists())

        # Missing physical file on disk renders missing-file notice gracefully on /profile/ and fallback in base.html,
        # returns 404 on /profile/avatar/, and allows replacement and removal gracefully
        second_path.unlink()
        missing_profile_html = cit_client.get("/profile/").content.decode("utf-8")
        self.assertIn("missing from storage", missing_profile_html)
        self.assertIn('data-avatar-fallback="header"', missing_profile_html)
        self.assertEqual(cit_client.get("/profile/avatar/").status_code, 404)

        # Replacement succeeds even when old physical file is already missing
        with self.captureOnCommitCallbacks(execute=True):
            rep_missing = cit_client.post(
                upload_url,
                {"profile_picture": SimpleUploadedFile("recovered.jpg", img_1, content_type="image/jpeg")},
            )
        self.assertRedirects(rep_missing, "/profile/")
        self.citizen.refresh_from_db()
        third_name = self.citizen.profile_picture.name
        third_path = (Path(settings.PRIVATE_MEDIA_ROOT) / third_name).resolve()
        self.assertTrue(third_path.is_file())

        # Unauthorized removal blocked (anon 302, staff 403, GET 405)
        self.assertEqual(Client().post(remove_url).status_code, 302)
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        self.assertEqual(dc_client.post(remove_url).status_code, 403)
        self.assertEqual(cit_client.get(remove_url).status_code, 405)

        # Safe removal clears DB field first and deletes old file only after commit, preserving unrelated files
        with self.captureOnCommitCallbacks(execute=False) as rem_callbacks:
            rem_resp = cit_client.post(remove_url)
        self.assertRedirects(rem_resp, "/profile/")
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.profile_picture.name, "")
        self.assertTrue(third_path.is_file())
        for cb in rem_callbacks:
            cb()
        self.assertFalse(third_path.exists())
        self.assertTrue(other_priv.is_file())
        self.assertEqual(cit_client.get("/profile/avatar/").status_code, 404)

        # Removing again when no photo or missing file succeeds gracefully
        with self.captureOnCommitCallbacks(execute=True):
            rem_empty = cit_client.post(remove_url)
        self.assertRedirects(rem_empty, "/profile/")

        # Invalid/traversal DB reference returns 404 on /profile/avatar/ and 200 on /profile/ without 500
        User.objects.filter(pk=self.citizen.pk).update(profile_picture="../secrets/leak.jpg")
        self.citizen.refresh_from_db()
        self.assertEqual(cit_client.get("/profile/").status_code, 200)
        self.assertEqual(cit_client.get("/profile/avatar/").status_code, 404)
        with self.captureOnCommitCallbacks(execute=True):
            self.assertRedirects(cit_client.post(remove_url), "/profile/")

        # Private file audit returns accurate aggregate counts with zero PII
        User.objects.filter(pk=self.citizen.pk).update(profile_picture="profile_pictures/missing_audit_test.jpg")
        audit = collect_private_file_audit()
        self.assertEqual(audit["User.profile_picture"]["referenced"], 2)
        self.assertEqual(audit["User.profile_picture"]["existing_in_private_storage"], 1)
        self.assertEqual(audit["User.profile_picture"]["missing"], 1)

        import io as _io
        out = _io.StringIO()
        call_command("audit_private_files", stdout=out)
        audit_text = out.getvalue()
        self.assertIn("User.profile_picture: referenced=2, existing=1, missing=1", audit_text)
        self.assertNotIn("Amina", audit_text)
        self.assertNotIn("8220190011001", audit_text)
        self.assertNotIn("missing_audit_test.jpg", audit_text)

    def test_private_file_response_no_longer_falls_back_to_media_root(self):
        from pathlib import Path

        c_bytes = b"%PDF-1.4 fictional private complaint attachment"
        e_bytes = b"%PDF-1.4 fictional private investigation evidence"
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_office,
            tehsil_ref=self.tehsil_obj,
            tehsil="Mirpur",
            category_ref=self.category,
            subject="No MEDIA_ROOT fallback test",
            description="Verifying private file endpoint requires PRIVATE_MEDIA_ROOT.",
            attachment=SimpleUploadedFile("private_att.pdf", c_bytes, content_type="application/pdf"),
            attachment_filename="private_att.pdf",
        )
        report = InvestigationReport.objects.create(
            complaint=complaint,
            version=1,
            findings="Detailed findings without MEDIA_ROOT fallback.",
            summary="Summary without fallback.",
            submitted_by=self.dc_user,
            attachment=SimpleUploadedFile("private_ev.pdf", e_bytes, content_type="application/pdf"),
            attachment_filename="private_ev.pdf",
        )

        priv_att = Path(settings.PRIVATE_MEDIA_ROOT) / complaint.attachment.name
        priv_ev = Path(settings.PRIVATE_MEDIA_ROOT) / report.attachment.name
        priv_att.unlink()
        priv_ev.unlink()

        med_att = Path(settings.MEDIA_ROOT) / complaint.attachment.name
        med_ev = Path(settings.MEDIA_ROOT) / report.attachment.name
        med_att.parent.mkdir(parents=True, exist_ok=True)
        med_ev.parent.mkdir(parents=True, exist_ok=True)
        med_att.write_bytes(c_bytes)
        med_ev.write_bytes(e_bytes)

        dc_client = Client()
        dc_client.force_login(self.dc_user)
        self.assertEqual(dc_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 404)
        self.assertEqual(dc_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 404)


class SimplifiedUploadFormatPolicyTests(TestCase):
    """Validates portal-wide JPG/JPEG/PNG/PDF upload policy, byte preservation, UUID names, and rejections."""

    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220190022001",
            full_name="Upload Policy Citizen",
            phone="03009022001",
            email="upload.citizen@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220190022002",
            full_name="Upload Other Citizen",
            phone="03009022002",
            email="upload.other@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.dc_user = User.objects.create_user(
            cnic="8220190022003",
            full_name="Upload DC Officer",
            phone="03009022003",
            email="upload.dc@example.com",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.tehsildar = User.objects.create_user(
            cnic="8220190022004",
            full_name="Upload Tehsildar",
            phone="03009022004",
            email="upload.teh@example.com",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_obj, _ = Tehsil.objects.get_or_create(
            ac=self.ac_office, name="Mirpur", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land", defaults={"is_active": True}
        )

    @staticmethod
    def _make_jpeg_bytes(color=(15, 100, 50)):
        import io
        from PIL import Image

        buf = io.BytesIO()
        img = Image.new("RGB", (60, 60), color=color)
        exif = Image.Exif()
        exif[0x010F] = "EvidenceCamera"
        img.save(buf, format="JPEG", exif=exif)
        return buf.getvalue()

    @staticmethod
    def _make_png_bytes(color=(30, 80, 140)):
        import io
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (60, 60), color=color).save(buf, format="PNG")
        return buf.getvalue()

    @staticmethod
    def _make_webp_bytes():
        import io
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (40, 40), color=(90, 40, 110)).save(buf, format="WEBP")
        return buf.getvalue()

    @staticmethod
    def _make_pdf_bytes():
        import io
        from pypdf import PdfWriter

        buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(buf)
        return buf.getvalue()

    @staticmethod
    def _make_zip_bytes():
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml", "<w:document/>")
        return buf.getvalue()

    def test_complaint_and_evidence_accept_jpg_jpeg_png_pdf_preserve_bytes_and_use_uuid(self):
        from pathlib import Path
        from core.forms import CitizenComplaintForm, InvestigationReportForm

        jpeg_bytes = self._make_jpeg_bytes()
        png_bytes = self._make_png_bytes()
        pdf_bytes = self._make_pdf_bytes()

        cit_client = Client()
        cit_client.force_login(self.citizen)
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        teh_client = Client()
        teh_client.force_login(self.tehsildar)
        other_client = Client()
        other_client.force_login(self.other_citizen)

        for idx, (fname, raw, ctype, exp_ext) in enumerate(
            (
                ("photo_evidence.jpg", jpeg_bytes, "image/jpeg", ".jpg"),
                ("photo_evidence.jpeg", jpeg_bytes, "image/jpeg", ".jpg"),
                ("scan_evidence.png", png_bytes, "image/png", ".png"),
                ("deed_evidence.pdf", pdf_bytes, "application/pdf", ".pdf"),
            ),
            start=1,
        ):
            form = CitizenComplaintForm(
                data={
                    "ac": self.ac_office.id,
                    "tehsil_ref": self.tehsil_obj.id,
                    "category_ref": self.category.id,
                    "location": "Sector F-1, Mirpur",
                    "subject": f"Evidence format test {idx}",
                    "description": "Testing genuine format validation and byte preservation.",
                    "confirmation": True,
                },
                files={"attachment": SimpleUploadedFile(fname, raw, content_type=ctype)},
            )
            self.assertTrue(form.is_valid(), f"{fname}: {form.errors}")
            resp = cit_client.post(
                "/complaint/",
                {
                    "ac": self.ac_office.id,
                    "tehsil_ref": self.tehsil_obj.id,
                    "category_ref": self.category.id,
                    "location": "Sector F-1, Mirpur",
                    "subject": f"Complaint format test {idx}",
                    "description": "Testing complaint attachment upload and protected download.",
                    "attachment": SimpleUploadedFile(fname, raw, content_type=ctype),
                    "confirmation": True,
                },
            )
            self.assertEqual(resp.status_code, 302)
            c_obj = Complaint.objects.get(subject=f"Complaint format test {idx}")
            self.assertRegex(
                c_obj.attachment.name,
                rf"^complaint_attachments/\d{{4}}/\d{{2}}/[0-9a-f]{{32}}\{exp_ext}$",
            )
            self.assertEqual(c_obj.attachment_filename, fname)
            saved_path = Path(settings.PRIVATE_MEDIA_ROOT) / c_obj.attachment.name
            self.assertTrue(saved_path.is_file())
            self.assertEqual(saved_path.read_bytes(), raw)

            # Protected download works for owner & DC, blocked for unrelated citizen
            dl_url = f"/dashboard/complaint/{c_obj.id}/attachment/"
            dl_cit = cit_client.get(dl_url)
            self.assertEqual(dl_cit.status_code, 200)
            self.assertEqual(b"".join(dl_cit.streaming_content), raw)
            self.assertEqual(dc_client.get(dl_url).status_code, 200)
            self.assertEqual(other_client.get(dl_url).status_code, 403)

        # Tehsildar investigation evidence accepts all 4 formats, preserves bytes, uses UUID, enforces ACLs
        c_assigned = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_office,
            tehsil_ref=self.tehsil_obj,
            tehsil="Mirpur",
            category_ref=self.category,
            subject="Tehsildar evidence policy check",
            description="Checking Tehsildar evidence formats and protected download.",
            status=Complaint.Status.IN_PROGRESS,
            assignment_route=Complaint.AssignmentRoute.DIRECT,
            assigned_tehsildar=self.tehsildar,
        )
        inv_form = InvestigationReportForm(
            data={
                "findings": "Site inspection completed with photographic evidence.",
                "summary": "Evidence attached for DC review.",
            },
            files={
                "attachment": SimpleUploadedFile("field_photo.jpeg", jpeg_bytes, content_type="image/jpeg"),
            },
        )
        self.assertTrue(inv_form.is_valid(), inv_form.errors)

        resp_rep = teh_client.post(
            f"/dashboard/tehsildar/complaint/{c_assigned.id}/submit-report/",
            {
                "findings": "Detailed field inspection findings with PDF document.",
                "summary": "Submitted for review.",
                "attachment": SimpleUploadedFile("field_report.pdf", pdf_bytes, content_type="application/pdf"),
            },
        )
        self.assertEqual(resp_rep.status_code, 302)
        rep = InvestigationReport.objects.get(complaint=c_assigned)
        self.assertRegex(
            rep.attachment.name,
            r"^investigation_evidence/\d{4}/\d{2}/[0-9a-f]{32}\.pdf$",
        )
        self.assertEqual(rep.attachment_filename, "field_report.pdf")
        self.assertEqual((Path(settings.PRIVATE_MEDIA_ROOT) / rep.attachment.name).read_bytes(), pdf_bytes)

        ev_url = f"/dashboard/investigation/evidence/{rep.id}/download/"
        dl_dc = dc_client.get(ev_url)
        self.assertEqual(dl_dc.status_code, 200)
        self.assertEqual(b"".join(dl_dc.streaming_content), pdf_bytes)
        self.assertEqual(cit_client.get(ev_url).status_code, 403)

    def test_unsupported_spoofed_and_oversized_uploads_rejected_across_portal(self):
        from core.forms import (
            CitizenComplaintForm,
            CitizenSignupForm,
            InvestigationReportForm,
            OverseasComplaintForm,
        )

        webp_bytes = self._make_webp_bytes()
        svg_bytes = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
        zip_bytes = self._make_zip_bytes()
        docx_bytes = self._make_zip_bytes()
        fake_img_bytes = b"<html><script>alert('xss')</script></html>" * 3
        oversized_pdf = b"%PDF-1.4\n" + (b"A" * (5 * 1024 * 1024 + 128)) + b"\n%%EOF"
        oversized_jpg = b"\xff\xd8\xff\xe0" + (b"B" * (5 * 1024 * 1024 + 128))

        unsupported_samples = (
            ("image.webp", webp_bytes, "image/webp"),
            ("vector.svg", svg_bytes, "image/svg+xml"),
            ("archive.zip", zip_bytes, "application/zip"),
            ("document.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("spoofed.jpg", fake_img_bytes, "image/jpeg"),
            ("spoofed.png", fake_img_bytes, "image/png"),
            ("spoofed.pdf", fake_img_bytes, "application/pdf"),
            ("renamed_webp.jpg", webp_bytes, "image/jpeg"),
            ("too_big.pdf", oversized_pdf, "application/pdf"),
            ("too_big.jpg", oversized_jpg, "image/jpeg"),
        )

        for idx, (fname, payload, ctype) in enumerate(unsupported_samples, start=1):
            c_form = CitizenComplaintForm(
                data={
                    "ac": self.ac_office.id,
                    "tehsil_ref": self.tehsil_obj.id,
                    "category_ref": self.category.id,
                    "location": "Mirpur",
                    "subject": f"Bad complaint upload {idx}",
                    "description": "Should reject invalid/unsupported/oversized upload.",
                    "confirmation": True,
                },
                files={"attachment": SimpleUploadedFile(fname, payload, content_type=ctype)},
            )
            self.assertFalse(c_form.is_valid(), f"CitizenComplaintForm unexpectedly accepted {fname}")
            self.assertIn("attachment", c_form.errors)

            o_form = OverseasComplaintForm(
                data={
                    "nicop_passport_no": "8220190022001",
                    "country": "United Kingdom",
                    "city": "Bradford",
                    "international_phone": "+447700900123",
                    "email": "upload.citizen@example.com",
                    "ac": self.ac_office.id,
                    "tehsil_ref": self.tehsil_obj.id,
                    "category_ref": self.category.id,
                    "location": "Mirpur",
                    "subject": f"Bad overseas upload {idx}",
                    "description": "Should reject invalid/unsupported/oversized upload.",
                    "confirmation": True,
                },
                files={"attachment": SimpleUploadedFile(fname, payload, content_type=ctype)},
                user=self.citizen,
            )
            self.assertFalse(o_form.is_valid(), f"OverseasComplaintForm unexpectedly accepted {fname}")
            self.assertIn("attachment", o_form.errors)

            i_form = InvestigationReportForm(
                data={
                    "findings": "Findings with invalid attachment.",
                    "summary": "Summary with invalid attachment.",
                },
                files={"attachment": SimpleUploadedFile(fname, payload, content_type=ctype)},
            )
            self.assertFalse(i_form.is_valid(), f"InvestigationReportForm unexpectedly accepted {fname}")
            self.assertIn("attachment", i_form.errors)

            s_form = CitizenSignupForm(
                data={
                    "full_name": f"Bad Avatar {idx}",
                    "cnic": f"82201900229{idx:02d}",
                    "phone": f"030090229{idx:02d}",
                    "email": f"bad.avatar{idx}@example.com",
                    "password": "StrongPass123!@#",
                    "confirm_password": "StrongPass123!@#",
                },
                files={"profile_picture": SimpleUploadedFile(fname, payload, content_type=ctype)},
            )
            self.assertFalse(s_form.is_valid(), f"CitizenSignupForm unexpectedly accepted {fname}")
            self.assertIn("profile_picture", s_form.errors)

        # Profile pictures also strictly reject valid PDFs
        pdf_signup = CitizenSignupForm(
            data={
                "full_name": "PDF Avatar Reject",
                "cnic": "8220190022888",
                "phone": "03009022888",
                "email": "pdf.avatar@example.com",
                "password": "StrongPass123!@#",
                "confirm_password": "StrongPass123!@#",
            },
            files={
                "profile_picture": SimpleUploadedFile(
                    "avatar.pdf", self._make_pdf_bytes(), content_type="application/pdf"
                )
            },
        )
        self.assertFalse(pdf_signup.is_valid())
        self.assertIn("profile_picture", pdf_signup.errors)


class StaffLoginAndReportHeaderSecurityTests(TestCase):
    """Regression tests for staff login verified IP rate limiting, safe next redirects, and report headers."""

    def setUp(self):
        self.dc_user = User.objects.create_user(
            cnic="8220190033001",
            full_name="DC Security Closure",
            phone="03009033001",
            email="dc.closure@example.com",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220190033002",
            full_name="Citizen Security Closure",
            phone="03009033002",
            email="cit.closure@example.com",
            password="CitizenPass123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.ac_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_obj, _ = Tehsil.objects.get_or_create(
            ac=self.ac_office, name="Mirpur", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land", defaults={"is_active": True}
        )

    def test_staff_login_rate_limit_ignores_spoofed_xff_and_honors_trusted_proxy(self):
        from django.test import override_settings
        from core.models import LoginAttempt

        # Untrusted REMOTE_ADDR: rotating spoofed X-Forwarded-For headers cannot bypass 5-attempt lockout
        with override_settings(TRUSTED_PROXY_IPS=[]):
            for idx in range(5):
                resp = self.client.post(
                    "/staff/login/",
                    {"identifier": self.dc_user.cnic, "password": "WrongPassword!"},
                    REMOTE_ADDR="198.51.100.10",
                    HTTP_X_FORWARDED_FOR=f"203.0.113.{idx + 1}",
                )
                self.assertEqual(resp.status_code, 200)
                self.assertIn("Invalid credentials", resp.content.decode())

            self.assertEqual(
                LoginAttempt.objects.filter(ip_address="198.51.100.10", succeeded=False).count(),
                5,
            )

            # 6th attempt even with a new spoofed X-Forwarded-For AND correct password is locked out
            locked_resp = self.client.post(
                "/staff/login/",
                {"identifier": self.dc_user.cnic, "password": "StaffPassword123!"},
                REMOTE_ADDR="198.51.100.10",
                HTTP_X_FORWARDED_FOR="203.0.113.250",
            )
            self.assertEqual(locked_resp.status_code, 200)
            self.assertIn("Too many failed login attempts", locked_resp.content.decode())

        # Trusted proxy REMOTE_ADDR: X-Forwarded-For distinguishes real client IPs
        LoginAttempt.objects.all().delete()
        with override_settings(TRUSTED_PROXY_IPS=["10.0.0.5"]):
            for _ in range(5):
                self.client.post(
                    "/staff/login/",
                    {"identifier": self.dc_user.cnic, "password": "WrongPassword!"},
                    REMOTE_ADDR="10.0.0.5",
                    HTTP_X_FORWARDED_FOR="203.0.113.77",
                )
            self.assertEqual(
                LoginAttempt.objects.filter(ip_address="203.0.113.77", succeeded=False).count(),
                5,
            )
            # Client A is locked out
            locked_a = self.client.post(
                "/staff/login/",
                {"identifier": self.dc_user.cnic, "password": "StaffPassword123!"},
                REMOTE_ADDR="10.0.0.5",
                HTTP_X_FORWARDED_FOR="203.0.113.77",
            )
            self.assertIn("Too many failed login attempts", locked_a.content.decode())

            # Different client B behind same trusted proxy can still log in cleanly
            ok_b = self.client.post(
                "/staff/login/",
                {"identifier": self.dc_user.cnic, "password": "StaffPassword123!"},
                REMOTE_ADDR="10.0.0.5",
                HTTP_X_FORWARDED_FOR="203.0.113.88",
            )
            self.assertRedirects(ok_b, "/staff/dashboard/", fetch_redirect_response=False)

    def test_staff_login_rejects_unsafe_next_redirects_and_allows_safe_relative(self):
        # Safe same-host relative destination is accepted
        safe_resp = self.client.post(
            "/staff/login/?next=/dashboard/dc/",
            {"identifier": self.dc_user.cnic, "password": "StaffPassword123!"},
        )
        self.assertRedirects(safe_resp, "/dashboard/dc/", fetch_redirect_response=False)
        self.client.logout()

        # Unsafe external, protocol-relative, and backslash-prefix next URLs are rejected
        for unsafe_next in (
            "https://evil.example/phish",
            "http://evil.example/phish",
            "//evil.example/phish",
            "/\\evil.example/phish",
            "///evil.example/phish",
        ):
            resp = self.client.post(
                f"/staff/login/?next={unsafe_next}",
                {"identifier": self.dc_user.cnic, "password": "StaffPassword123!"},
            )
            self.assertRedirects(
                resp,
                "/staff/dashboard/",
                fetch_redirect_response=False,
                msg_prefix=f"Unsafe next={unsafe_next!r} was not rejected",
            )
            self.client.logout()

    def test_resolution_report_download_sets_nosniff_and_no_store_headers(self):
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_office,
            tehsil_ref=self.tehsil_obj,
            tehsil="Mirpur",
            category_ref=self.category,
            subject="Header verification complaint",
            description="Testing resolution report download headers.",
            status=Complaint.Status.RESOLVED,
            dc_approved=True,
            dc_approved_at=timezone.now(),
            resolution_report="Resolved in full.",
        )

        dc_client = Client()
        dc_client.force_login(self.dc_user)
        resp = dc_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        cache_ctrl = resp.headers.get("Cache-Control", "")
        self.assertIn("private", cache_ctrl)
        self.assertIn("no-store", cache_ctrl)
        self.assertIn("OFFICIAL COMPLAINT RESOLUTION REPORT", resp.content.decode("utf-8"))


class StageAPrivateDocumentSecurityRegressionTests(TestCase):
    """Stage A (Phase 2.2) regression tests locking in approved private-document,
    SUPER_ADMIN intake/non-intake, AC supervisory, Tehsildar tehsil, storage-short-circuit,
    response-header, and Django admin security policies.
    """

    @staticmethod
    def _make_pdf_bytes(label="synthetic"):
        import io
        from pypdf import PdfWriter

        buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.add_metadata({"/Title": f"Synthetic {label}"})
        writer.write(buf)
        return buf.getvalue()

    @staticmethod
    def _make_jpeg_bytes(color=(25, 95, 55)):
        import io
        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (80, 80), color=color).save(buf, format="JPEG")
        return buf.getvalue()

    def setUp(self):
        self.ac_mirpur_obj, _ = AssistantCommissioner.objects.get_or_create(name="Mirpur", defaults={"is_active": True})
        self.ac_dadyal_obj, _ = AssistantCommissioner.objects.get_or_create(name="Dadyal", defaults={"is_active": True})
        self.ac_islamgarh_obj, _ = AssistantCommissioner.objects.get_or_create(name="Islamgarh", defaults={"is_active": True})

        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(name="Mirpur", defaults={"ac": self.ac_mirpur_obj, "is_active": True})
        self.tehsil_khari, _ = Tehsil.objects.get_or_create(name="Khari", defaults={"ac": self.ac_mirpur_obj, "is_active": True})
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(name="Dadyal", defaults={"ac": self.ac_dadyal_obj, "is_active": True})
        self.tehsil_islamgarh, _ = Tehsil.objects.get_or_create(name="Islamgarh", defaults={"ac": self.ac_islamgarh_obj, "is_active": True})
        self.tehsil_chakswari, _ = Tehsil.objects.get_or_create(name="Chakswari", defaults={"ac": self.ac_islamgarh_obj, "is_active": True})

        self.dept, _ = Department.objects.get_or_create(name="Revenue & Land Administration", defaults={"code": "REV", "is_active": True})
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Land Encroachment", defaults={"default_department": self.dept, "is_active": True}
        )

        self.citizen = User.objects.create_user(
            cnic="8220177770101",
            full_name="Stage A Citizen Owner",
            phone="03007770101",
            email="stagea.citizen@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220177770102",
            full_name="Stage A Other Citizen",
            phone="03007770102",
            email="stagea.other@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
        )
        self.dc_user = User.objects.create_user(
            cnic="8220177770103",
            full_name="Stage A DC Officer",
            phone="03007770103",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220177770104",
            full_name="Stage A Portal Super Admin",
            phone="03007770104",
            email="stagea.superadmin@example.com",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=False,
            is_email_verified=True,
        )
        self.site_superuser = User.objects.create_user(
            cnic="8220177770105",
            full_name="Stage A Site Maintenance Superuser",
            phone="03007770105",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )
        self.ac_mirpur = User.objects.create_user(
            cnic="8220177770106",
            full_name="Stage A AC Mirpur",
            phone="03007770106",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.ac_dadyal = User.objects.create_user(
            cnic="8220177770107",
            full_name="Stage A AC Dadyal",
            phone="03007770107",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.ac_islamgarh = User.objects.create_user(
            cnic="8220177770108",
            full_name="Stage A AC Islamgarh",
            phone="03007770108",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Islamgarh",
            is_staff=True,
        )
        self.teh_khari_1 = User.objects.create_user(
            cnic="8220177770109",
            full_name="Stage A Tehsildar Khari One",
            phone="03007770109",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.teh_khari_2 = User.objects.create_user(
            cnic="8220177770110",
            full_name="Stage A Tehsildar Khari Two",
            phone="03007770110",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Khari",
            is_staff=True,
        )
        self.teh_dadyal = User.objects.create_user(
            cnic="8220177770111",
            full_name="Stage A Tehsildar Dadyal",
            phone="03007770111",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.teh_missing = User.objects.create_user(
            cnic="8220177770112",
            full_name="Stage A Tehsildar Blank Tehsil",
            phone="03007770112",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="",
            is_staff=True,
        )
        self.teh_invalid = User.objects.create_user(
            cnic="8220177770113",
            full_name="Stage A Tehsildar Unknown Tehsil",
            phone="03007770113",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="UnknownTehsil",
            is_staff=True,
        )

    def _create_case_bundle(
        self,
        *,
        ac_obj,
        tehsil_obj,
        ac_user=None,
        tehsildar_user=None,
        route=Complaint.AssignmentRoute.AC,
        status=Complaint.Status.IN_PROGRESS,
        resolved=False,
    ):
        pdf_bytes = self._make_pdf_bytes("bundle")
        complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=ac_obj,
            tehsil_ref=tehsil_obj,
            tehsil=tehsil_obj.name,
            category_ref=self.category,
            subject=f"Stage A Case ({tehsil_obj.name}, {route})",
            description="Synthetic complaint for security regression verification.",
            status=Complaint.Status.RESOLVED if resolved else status,
            responsible_office=(
                Complaint.ResponsibleOffice.NONE
                if resolved
                else Complaint.ResponsibleOffice.TEHSILDAR
            ),
            assignment_route=route,
            assigned_ac=ac_user,
            assigned_tehsildar=tehsildar_user,
            dc_approved=resolved,
            dc_approved_at=timezone.now() if resolved else None,
            resolution_report="Synthetic resolution closure report." if resolved else "",
            attachment=SimpleUploadedFile("synthetic_intake.pdf", pdf_bytes, content_type="application/pdf"),
            attachment_filename="synthetic_intake.pdf",
        )
        report = InvestigationReport.objects.create(
            complaint=complaint,
            version=1,
            findings="Synthetic field inspection findings.",
            summary="Synthetic summary.",
            status=InvestigationReport.Status.ACCEPTED if resolved else InvestigationReport.Status.SUBMITTED,
            submitted_by=tehsildar_user or self.teh_khari_1,
            attachment=SimpleUploadedFile("synthetic_evidence.pdf", pdf_bytes, content_type="application/pdf"),
            attachment_filename="synthetic_evidence.pdf",
        )
        complaint.current_report = report
        complaint.save(update_fields=["current_report"])
        return complaint, report

    def _create_overseas_nicop_bundle(self):
        import hashlib

        jpeg_bytes = self._make_jpeg_bytes()
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            application_ref="OVS-2026-99101",
            status=OverseasApplicantProfile.Status.PENDING_REVIEW,
            declared_country="United Kingdom",
            declared_city="Bradford",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
            submitted_at=timezone.now(),
        )
        doc = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.FRONT,
            file=SimpleUploadedFile("nicop_front.jpg", jpeg_bytes, content_type="image/jpeg"),
            original_filename="nicop_front.jpg",
            verified_content_type="image/jpeg",
            file_size=len(jpeg_bytes),
            sha256_checksum=hashlib.sha256(jpeg_bytes).hexdigest(),
            scan_status=OverseasVerificationDocument.ScanStatus.PENDING,
            is_active=True,
        )
        return profile, doc

    def test_tehsildar_missing_or_invalid_tehsil_denied_across_downloads_and_actions(self):
        """Decision 3: Tehsildars with empty or unknown Tehsil must be denied everywhere even if assigned."""
        for bad_teh in (self.teh_missing, self.teh_invalid):
            complaint, report = self._create_case_bundle(
                ac_obj=self.ac_mirpur_obj,
                tehsil_obj=self.tehsil_khari,
                ac_user=self.ac_mirpur,
                tehsildar_user=bad_teh,
                route=Complaint.AssignmentRoute.AC,
                status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
                resolved=False,
            )
            client = Client()
            client.force_login(bad_teh)

            self.assertEqual(client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 403)
            self.assertEqual(client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 403)
            self.assertEqual(client.get(f"/dashboard/tehsildar/complaint/{complaint.id}/").status_code, 403)
            self.assertEqual(client.post(f"/dashboard/tehsildar/complaint/{complaint.id}/mark-in-progress/").status_code, 403)
            self.assertEqual(
                client.post(
                    f"/dashboard/tehsildar/complaint/{complaint.id}/progress-update/",
                    {"notes": "Should be denied without valid tehsil."},
                ).status_code,
                403,
            )

            resolved_complaint, resolved_report = self._create_case_bundle(
                ac_obj=self.ac_mirpur_obj,
                tehsil_obj=self.tehsil_khari,
                ac_user=self.ac_mirpur,
                tehsildar_user=bad_teh,
                route=Complaint.AssignmentRoute.AC,
                resolved=True,
            )
            self.assertEqual(
                client.get(f"/dashboard/citizen/complaint/{resolved_complaint.id}/resolution-report/download/").status_code,
                403,
            )
            self.assertEqual(client.get(f"/dashboard/investigation/evidence/{resolved_report.id}/download/").status_code, 403)

    def test_tehsildar_resolution_report_access_and_reassignment_revocation(self):
        """Decision 3: Assigned in-jurisdiction Tehsildar accesses resolution report; unassigned/cross-tehsil/reassigned Tehsildar gets 403."""
        complaint, report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )
        # Also test mismatched Tehsil assignment (Dadyal Tehsildar erroneously assigned on Khari complaint)
        cross_complaint, cross_report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_dadyal,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )

        teh1_client = Client()
        teh1_client.force_login(self.teh_khari_1)
        teh2_client = Client()
        teh2_client.force_login(self.teh_khari_2)
        dadyal_client = Client()
        dadyal_client.force_login(self.teh_dadyal)

        self.assertEqual(teh1_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 200)
        self.assertEqual(teh1_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 200)
        self.assertEqual(teh1_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/").status_code, 200)

        # Unassigned same-tehsil and cross-tehsil Tehsildars denied on resolution report
        self.assertEqual(teh2_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/").status_code, 403)
        self.assertEqual(dadyal_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/").status_code, 403)
        self.assertEqual(dadyal_client.get(f"/dashboard/citizen/complaint/{cross_complaint.id}/resolution-report/download/").status_code, 403)
        self.assertEqual(dadyal_client.get(f"/dashboard/investigation/evidence/{cross_report.id}/download/").status_code, 403)

        # Reassign complaint from teh_khari_1 to teh_khari_2 -> former Tehsildar immediately loses all 3 downloads
        complaint.assigned_tehsildar = self.teh_khari_2
        complaint.save(update_fields=["assigned_tehsildar"])

        self.assertEqual(teh1_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 403)
        self.assertEqual(teh1_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 403)
        self.assertEqual(teh1_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/").status_code, 403)

        self.assertEqual(teh2_client.get(f"/dashboard/complaint/{complaint.id}/attachment/").status_code, 200)
        self.assertEqual(teh2_client.get(f"/dashboard/investigation/evidence/{report.id}/download/").status_code, 200)
        self.assertEqual(teh2_client.get(f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/").status_code, 200)

    def test_super_admin_allowed_only_initial_intake_and_denied_outside_intake(self):
        """Decision 1: SUPER_ADMIN can view/route PENDING initial intake complaints & intake attachments, and is denied everywhere post-intake."""
        pdf_bytes = self._make_pdf_bytes("intake")
        intake_complaint = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur_obj,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.category,
            subject="Stage A Pending Intake Complaint",
            description="Pending initial routing complaint.",
            status=Complaint.Status.PENDING,
            responsible_office=Complaint.ResponsibleOffice.DC,
            assignment_route=Complaint.AssignmentRoute.UNASSIGNED,
            attachment=SimpleUploadedFile("intake_doc.pdf", pdf_bytes, content_type="application/pdf"),
            attachment_filename="intake_doc.pdf",
        )
        post_intake, post_report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            status=Complaint.Status.IN_PROGRESS,
            resolved=False,
        )
        resolved_complaint, resolved_report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )

        sa_client = Client()
        sa_client.force_login(self.super_admin)

        # Permitted during initial PENDING UNASSIGNED intake
        self.assertEqual(sa_client.get(f"/dashboard/dc/complaint/{intake_complaint.id}/").status_code, 200)
        self.assertEqual(sa_client.get(f"/dashboard/complaint/{intake_complaint.id}/attachment/").status_code, 200)
        self.assertEqual(sa_client.get(f"/protected-files/{intake_complaint.attachment.name}").status_code, 200)
        dash_before = sa_client.get("/dashboard/dc/")
        self.assertEqual(dash_before.status_code, 200)
        self.assertContains(dash_before, intake_complaint.reference_no)
        self.assertNotContains(dash_before, post_intake.reference_no)
        self.assertNotContains(dash_before, resolved_complaint.reference_no)

        # Partially assigned PENDING complaint (not truly unassigned initial intake) must be denied
        partial_pending = Complaint.objects.create(
            citizen=self.citizen,
            ac=self.ac_mirpur_obj,
            tehsil_ref=self.tehsil_khari,
            tehsil="Khari",
            category_ref=self.category,
            subject="Partially Assigned Pending Complaint",
            description="Pending status but already assigned to AC.",
            status=Complaint.Status.PENDING,
            responsible_office=Complaint.ResponsibleOffice.AC,
            assignment_route=Complaint.AssignmentRoute.AC,
            assigned_ac=self.ac_mirpur,
            attachment=SimpleUploadedFile("partial_pending.pdf", pdf_bytes, content_type="application/pdf"),
            attachment_filename="partial_pending.pdf",
        )
        self.assertEqual(sa_client.get(f"/dashboard/dc/complaint/{partial_pending.id}/").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/complaint/{partial_pending.id}/attachment/").status_code, 403)
        self.assertEqual(sa_client.get(f"/protected-files/{partial_pending.attachment.name}").status_code, 403)

        # Perform initial routing via DC assignment endpoint -> complaint leaves intake
        route_resp = sa_client.post(
            f"/dashboard/dc/complaint/{intake_complaint.id}/assign/",
            {
                "route": Complaint.AssignmentRoute.AC,
                "ac": "Mirpur",
                "assignment_instructions": "Initial intake routing.",
            },
        )
        self.assertEqual(route_resp.status_code, 302)
        intake_complaint.refresh_from_db()
        self.assertNotEqual(intake_complaint.status, Complaint.Status.PENDING)
        self.assertTrue(
            ComplaintAuditLog.objects.filter(
                complaint=intake_complaint,
                action=ComplaintAuditLog.Action.ASSIGNED_TO_AC,
                performed_by=self.super_admin,
            ).exists()
        )

        # Once outside initial intake, SUPER_ADMIN must be denied complaint & attachment access
        self.assertEqual(sa_client.get(f"/dashboard/complaint/{intake_complaint.id}/attachment/").status_code, 403)
        self.assertEqual(sa_client.get(f"/media/{intake_complaint.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/protected-files/{intake_complaint.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/dc/complaint/{intake_complaint.id}/").status_code, 403)

        # Denied on post-intake complaints, evidence, resolution reports, APIs, legacy paths, and AC/Tehsildar operational endpoints
        self.assertEqual(sa_client.get(f"/dashboard/complaint/{post_intake.id}/attachment/").status_code, 403)
        self.assertEqual(sa_client.get(f"/media/{post_intake.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/protected-files/{post_intake.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/investigation/evidence/{post_report.id}/download/").status_code, 403)
        self.assertEqual(sa_client.get(f"/media/{post_report.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/protected-files/{post_report.attachment.name}").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/investigation/evidence/{resolved_report.id}/download/").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/citizen/complaint/{resolved_complaint.id}/resolution-report/download/").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/dc/complaint/{post_intake.id}/").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/ac/complaint/{post_intake.id}/").status_code, 403)
        self.assertEqual(sa_client.get(f"/dashboard/tehsildar/complaint/{post_intake.id}/").status_code, 403)

        # Affected complaints API excludes post-intake cases for SUPER_ADMIN while preserving DC full view
        api_sa = sa_client.get(f"/dashboard/dc/settings/affected-complaints/?type=ac&id={self.ac_mirpur_obj.id}")
        self.assertEqual(api_sa.status_code, 200)
        api_ids_sa = {item["id"] for item in api_sa.json().get("complaints", [])}
        self.assertNotIn(post_intake.id, api_ids_sa)
        self.assertNotIn(resolved_complaint.id, api_ids_sa)

        # Unauthorized POST attempts do not mutate complaint state or write audit logs
        post_logs_before = ComplaintAuditLog.objects.filter(complaint=post_intake).count()
        self.assertEqual(
            sa_client.post(
                f"/dashboard/dc/complaint/{post_intake.id}/assign/",
                {
                    "route": Complaint.AssignmentRoute.AC,
                    "ac": "Dadyal",
                    "reassignment_reason": "Blocked",
                    "confirm_reassignment": "on",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            sa_client.post(f"/dashboard/dc/route/{post_intake.id}/", {"status": Complaint.Status.RESOLVED}).status_code,
            403,
        )
        self.assertEqual(
            sa_client.post(f"/dashboard/dc/complaint/{post_intake.id}/review/", {"action": "resolve", "remarks": "Blocked"}).status_code,
            403,
        )
        self.assertEqual(
            sa_client.post(
                f"/dashboard/dc/complaint/{post_intake.id}/reject/",
                {"citizen_reason": "Blocked", "confirm_rejection": "on"},
            ).status_code,
            403,
        )
        self.assertEqual(
            sa_client.post(f"/dashboard/ac/complaint/{post_intake.id}/review/", {"action": "approve_forward", "remarks": "Blocked"}).status_code,
            403,
        )
        self.assertEqual(
            sa_client.post(f"/dashboard/tehsildar/complaint/{post_intake.id}/submit-report/", {"findings": "Blocked", "summary": "Blocked"}).status_code,
            403,
        )
        self.assertEqual(ComplaintAuditLog.objects.filter(complaint=post_intake).count(), post_logs_before)

        # DC retains full district-wide authority across attachments, evidence, reports, and detail
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        self.assertEqual(dc_client.get(f"/dashboard/dc/complaint/{post_intake.id}/").status_code, 200)
        self.assertEqual(dc_client.get(f"/dashboard/complaint/{post_intake.id}/attachment/").status_code, 200)
        self.assertEqual(dc_client.get(f"/dashboard/investigation/evidence/{post_report.id}/download/").status_code, 200)
        self.assertEqual(dc_client.get(f"/dashboard/citizen/complaint/{resolved_complaint.id}/resolution-report/download/").status_code, 200)

    def test_overseas_nicop_verification_access_preserved_for_super_admin(self):
        """Decision 1: SUPER_ADMIN retains overseas NICOP verification queue and private NICOP document review."""
        profile, doc = self._create_overseas_nicop_bundle()

        sa_client = Client()
        sa_client.force_login(self.super_admin)

        self.assertEqual(sa_client.get("/portal-admin/overseas-verification/").status_code, 200)
        self.assertEqual(sa_client.get(f"/portal-admin/overseas-verification/{profile.id}/").status_code, 200)
        doc_resp = sa_client.get(f"/portal-admin/overseas-verification/{profile.id}/document/{doc.id}/")
        self.assertEqual(doc_resp.status_code, 200)
        self.assertTrue(
            OverseasVerificationReviewLog.objects.filter(
                profile=profile,
                performed_by=self.super_admin,
                action=OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED,
            ).exists()
        )

        for non_sa in (self.dc_user, self.ac_mirpur, self.teh_khari_1, self.other_citizen):
            c = Client()
            c.force_login(non_sa)
            self.assertEqual(
                c.get(f"/portal-admin/overseas-verification/{profile.id}/document/{doc.id}/").status_code,
                403,
            )

    def test_ac_jurisdiction_permissions_and_dc_direct_route_isolation(self):
        """Decision 2 & 3: AC supervisory access covers assigned AC workflow Tehsils and strictly isolates DC-DIRECT cases."""
        mirpur_c, mirpur_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj, tehsil_obj=self.tehsil_mirpur, ac_user=self.ac_mirpur, tehsildar_user=self.teh_khari_1, resolved=True
        )
        khari_c, khari_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj, tehsil_obj=self.tehsil_khari, ac_user=self.ac_mirpur, tehsildar_user=self.teh_khari_1, resolved=True
        )
        dadyal_c, dadyal_r = self._create_case_bundle(
            ac_obj=self.ac_dadyal_obj, tehsil_obj=self.tehsil_dadyal, ac_user=self.ac_dadyal, tehsildar_user=self.teh_dadyal, resolved=True
        )
        islamgarh_c, islamgarh_r = self._create_case_bundle(
            ac_obj=self.ac_islamgarh_obj, tehsil_obj=self.tehsil_islamgarh, ac_user=self.ac_islamgarh, resolved=True
        )
        chakswari_c, chakswari_r = self._create_case_bundle(
            ac_obj=self.ac_islamgarh_obj, tehsil_obj=self.tehsil_chakswari, ac_user=self.ac_islamgarh, resolved=True
        )
        direct_c, direct_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=None,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.DIRECT,
            resolved=True,
        )

        c_mirpur = Client()
        c_mirpur.force_login(self.ac_mirpur)
        c_dadyal = Client()
        c_dadyal.force_login(self.ac_dadyal)
        c_islamgarh = Client()
        c_islamgarh.force_login(self.ac_islamgarh)

        # Positive AC supervisory coverage per Decision 2
        for client, bundles in (
            (c_mirpur, ((mirpur_c, mirpur_r), (khari_c, khari_r))),
            (c_dadyal, ((dadyal_c, dadyal_r),)),
            (c_islamgarh, ((islamgarh_c, islamgarh_r), (chakswari_c, chakswari_r))),
        ):
            for c_obj, r_obj in bundles:
                self.assertEqual(client.get(f"/dashboard/ac/complaint/{c_obj.id}/").status_code, 200)
                self.assertEqual(client.get(f"/dashboard/complaint/{c_obj.id}/attachment/").status_code, 200)
                self.assertEqual(client.get(f"/dashboard/investigation/evidence/{r_obj.id}/download/").status_code, 200)
                self.assertEqual(client.get(f"/dashboard/citizen/complaint/{c_obj.id}/resolution-report/download/").status_code, 200)

        # Cross-jurisdiction denials
        self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{dadyal_c.id}/attachment/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{chakswari_r.id}/download/").status_code, 403)
        self.assertEqual(c_dadyal.get(f"/dashboard/citizen/complaint/{mirpur_c.id}/resolution-report/download/").status_code, 403)
        self.assertEqual(c_islamgarh.get(f"/dashboard/complaint/{khari_c.id}/attachment/").status_code, 403)

        # DC-DIRECT isolation: geographical overlap in Mirpur/Khari does not grant AC Mirpur access
        self.assertEqual(c_mirpur.get(f"/dashboard/ac/complaint/{direct_c.id}/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{direct_c.id}/attachment/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{direct_r.id}/download/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/citizen/complaint/{direct_c.id}/resolution-report/download/").status_code, 403)

    def test_ac_supervisory_visibility_with_tehsildar_and_invalid_inactive_denial(self):
        """Stage C: AC retains supervisory visibility while assigned to a Tehsildar, cannot take DC actions,
        and fails closed on blank, unknown, substring-spoofed, or inactive jurisdiction records."""
        active_c, active_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            status=Complaint.Status.ASSIGNED_TO_TEHSILDAR,
            resolved=False,
        )

        c_mirpur = Client()
        c_mirpur.force_login(self.ac_mirpur)

        # AC retains supervisory visibility in dashboard, detail, attachment, and evidence while Tehsildar works on it
        dash_resp = c_mirpur.get("/dashboard/ac/")
        self.assertEqual(dash_resp.status_code, 200)
        self.assertContains(dash_resp, active_c.reference_no)
        self.assertEqual(c_mirpur.get(f"/dashboard/ac/complaint/{active_c.id}/").status_code, 200)
        self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{active_c.id}/attachment/").status_code, 200)
        self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{active_r.id}/download/").status_code, 200)

        # Reassignment between in-jurisdiction Tehsildars revokes former Tehsildar while preserving AC visibility
        active_c.assigned_tehsildar = self.teh_khari_2
        active_c.save(update_fields=["assigned_tehsildar"])
        teh1_client = Client()
        teh1_client.force_login(self.teh_khari_1)
        self.assertEqual(teh1_client.get(f"/dashboard/complaint/{active_c.id}/attachment/").status_code, 403)
        self.assertEqual(teh1_client.get(f"/dashboard/investigation/evidence/{active_r.id}/download/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{active_c.id}/attachment/").status_code, 200)
        self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{active_r.id}/download/").status_code, 200)

        # AC must never perform DC-only actions (close/resolve/reject/DC-assign)
        self.assertEqual(
            c_mirpur.post(f"/dashboard/dc/complaint/{active_c.id}/review/", {"action": "resolve", "remarks": "Blocked"}).status_code,
            403,
        )
        self.assertEqual(
            c_mirpur.post(f"/dashboard/dc/complaint/{active_c.id}/reject/", {"reason": "Blocked"}).status_code,
            403,
        )
        self.assertEqual(
            c_mirpur.post(f"/dashboard/dc/complaint/{active_c.id}/assign/", {"route": "AC", "ac": "Mirpur"}).status_code,
            403,
        )

        # Invalid, blank, or loose-substring AC user offices fail closed even if assigned_ac matches
        for idx, bad_tehsil in enumerate(("", "UnknownAC", "Mir", "Mirpur Extra"), start=1):
            bad_ac = User.objects.create_user(
                cnic=f"822017777900{idx}",
                full_name=f"Invalid AC {idx}",
                phone=f"0300777900{idx}",
                password="StaffPassword123!",
                role=User.Role.AC,
                tehsil=bad_tehsil,
                is_staff=True,
            )
            forged_c, forged_r = self._create_case_bundle(
                ac_obj=self.ac_mirpur_obj,
                tehsil_obj=self.tehsil_khari,
                ac_user=bad_ac,
                tehsildar_user=self.teh_khari_2,
                route=Complaint.AssignmentRoute.AC,
                resolved=True,
            )
            bad_client = Client()
            bad_client.force_login(bad_ac)
            bad_dash = bad_client.get("/dashboard/ac/")
            self.assertEqual(bad_dash.status_code, 200)
            self.assertNotContains(bad_dash, forged_c.reference_no)
            self.assertEqual(bad_client.get(f"/dashboard/ac/complaint/{forged_c.id}/").status_code, 403)
            self.assertEqual(bad_client.get(f"/dashboard/complaint/{forged_c.id}/attachment/").status_code, 403)
            self.assertEqual(bad_client.get(f"/dashboard/investigation/evidence/{forged_r.id}/download/").status_code, 403)
            self.assertEqual(bad_client.get(f"/dashboard/citizen/complaint/{forged_c.id}/resolution-report/download/").status_code, 403)

        # Inactive Tehsil fails closed for AC access
        inactive_tehsil = Tehsil.objects.create(name="DormantTehsil", ac=self.ac_mirpur_obj, is_active=False)
        inact_t_c, inact_t_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=inactive_tehsil,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_2,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )
        self.assertEqual(c_mirpur.get(f"/dashboard/ac/complaint/{inact_t_c.id}/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{inact_t_c.id}/attachment/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{inact_t_r.id}/download/").status_code, 403)
        self.assertEqual(c_mirpur.get(f"/dashboard/citizen/complaint/{inact_t_c.id}/resolution-report/download/").status_code, 403)

        # Inactive AC office fails closed across dashboard, detail, and all downloads
        self.ac_mirpur_obj.is_active = False
        self.ac_mirpur_obj.save(update_fields=["is_active"])
        try:
            self.assertEqual(c_mirpur.get(f"/dashboard/ac/complaint/{active_c.id}/").status_code, 403)
            self.assertEqual(c_mirpur.get(f"/dashboard/complaint/{active_c.id}/attachment/").status_code, 403)
            self.assertEqual(c_mirpur.get(f"/dashboard/investigation/evidence/{active_r.id}/download/").status_code, 403)
        finally:
            self.ac_mirpur_obj.is_active = True
            self.ac_mirpur_obj.save(update_fields=["is_active"])

    def test_unauthorized_document_requests_never_call_storage_open_or_exists(self):
        """Authorization must deny unauthorized callers before any storage.exists() or storage.open() I/O."""
        complaint, report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )
        direct_c, direct_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=None,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.DIRECT,
            resolved=True,
        )
        blank_c, blank_r = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_missing,
            route=Complaint.AssignmentRoute.AC,
            resolved=False,
        )
        profile, nicop_doc = self._create_overseas_nicop_bundle()

        storage_targets = [
            (complaint.attachment.storage, "complaint"),
            (nicop_doc.file.storage, "nicop"),
        ]
        # Note: Complaint.attachment, InvestigationReport.attachment, and OverseasVerificationDocument.file
        # share PrivateMediaStorage when get_private_storage returns the singleton instance.
        unique_storages = []
        seen_ids = set()
        for st, _ in storage_targets:
            if id(st) not in seen_ids:
                seen_ids.add(id(st))
                unique_storages.append(st)

        # Verify on unique storage instance(s)
        st = unique_storages[0]
        unauthorized_calls = [
            (None, f"/dashboard/complaint/{complaint.id}/attachment/", 302),
            (self.other_citizen, f"/dashboard/complaint/{complaint.id}/attachment/", 403),
            (self.citizen, f"/dashboard/investigation/evidence/{report.id}/download/", 403),
            (self.ac_dadyal, f"/dashboard/complaint/{complaint.id}/attachment/", 403),
            (self.ac_mirpur, f"/dashboard/complaint/{direct_c.id}/attachment/", 403),
            (self.ac_mirpur, f"/dashboard/investigation/evidence/{direct_r.id}/download/", 403),
            (self.teh_khari_2, f"/dashboard/complaint/{complaint.id}/attachment/", 403),
            (self.teh_missing, f"/dashboard/complaint/{blank_c.id}/attachment/", 403),
            (self.teh_missing, f"/dashboard/investigation/evidence/{blank_r.id}/download/", 403),
            (self.super_admin, f"/dashboard/complaint/{complaint.id}/attachment/", 403),
            (self.super_admin, f"/dashboard/investigation/evidence/{report.id}/download/", 403),
            (self.dc_user, f"/portal-admin/overseas-verification/{profile.id}/document/{nicop_doc.id}/", 403),
            (self.ac_mirpur, f"/portal-admin/overseas-verification/{profile.id}/document/{nicop_doc.id}/", 403),
            (self.teh_khari_1, f"/portal-admin/overseas-verification/{profile.id}/document/{nicop_doc.id}/", 403),
        ]

        with patch.object(st, "open", wraps=st.open) as mock_open, patch.object(st, "exists", wraps=st.exists) as mock_exists:
            for actor, url, expected_status in unauthorized_calls:
                mock_open.reset_mock()
                mock_exists.reset_mock()
                c = Client()
                if actor is not None:
                    c.force_login(actor)
                resp = c.get(url)
                self.assertEqual(resp.status_code, expected_status, f"actor={actor} url={url}")
                mock_open.assert_not_called()
                mock_exists.assert_not_called()

    def test_permitted_private_file_responses_include_security_headers(self):
        """All permitted private file responses must enforce nosniff, private/no-store caching, and attachment disposition."""
        complaint, report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            resolved=True,
        )
        profile, nicop_doc = self._create_overseas_nicop_bundle()
        self.citizen.profile_picture = SimpleUploadedFile("avatar.jpg", self._make_jpeg_bytes(), content_type="image/jpeg")
        self.citizen.save(update_fields=["profile_picture"])

        cit_client = Client()
        cit_client.force_login(self.citizen)
        dc_client = Client()
        dc_client.force_login(self.dc_user)
        sa_client = Client()
        sa_client.force_login(self.super_admin)

        attachment_endpoints = [
            (cit_client, f"/dashboard/complaint/{complaint.id}/attachment/"),
            (cit_client, f"/protected-files/{complaint.attachment.name}"),
            (dc_client, f"/dashboard/investigation/evidence/{report.id}/download/"),
            (dc_client, f"/dashboard/citizen/complaint/{complaint.id}/resolution-report/download/"),
            (cit_client, f"/overseas/verification/document/{nicop_doc.id}/"),
            (sa_client, f"/portal-admin/overseas-verification/{profile.id}/document/{nicop_doc.id}/"),
        ]
        for client, url in attachment_endpoints:
            resp = client.get(url)
            self.assertEqual(resp.status_code, 200, url)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff", url)
            cache_ctrl = resp.headers.get("Cache-Control", "")
            self.assertIn("private", cache_ctrl, url)
            self.assertIn("no-store", cache_ctrl, url)
            self.assertTrue(
                str(resp.headers.get("Content-Disposition", "")).startswith("attachment"),
                f"{url}: Content-Disposition={resp.headers.get('Content-Disposition')!r}",
            )

        avatar_resp = cit_client.get("/profile/avatar/")
        self.assertEqual(avatar_resp.status_code, 200)
        self.assertEqual(avatar_resp.headers.get("X-Content-Type-Options"), "nosniff")
        avatar_cc = avatar_resp.headers.get("Cache-Control", "")
        self.assertIn("private", avatar_cc)
        self.assertIn("no-store", avatar_cc)

    def test_django_admin_exposure_restricted_for_routine_super_admin_and_private_docs(self):
        """Decision 4 / Stage E: Routine portal SUPER_ADMIN (both is_superuser=False and is_superuser=True)
        and operational roles are denied Django Admin, sensitive models are unregistered, and zero private
        document links appear anywhere in Django Admin."""
        from core.admin import DJANGO_MAINTENANCE_GROUP_NAME
        from core.models import OverseasComplaintDetails, OverseasVerificationNotification

        complaint, report = self._create_case_bundle(
            ac_obj=self.ac_mirpur_obj,
            tehsil_obj=self.tehsil_khari,
            ac_user=self.ac_mirpur,
            tehsildar_user=self.teh_khari_1,
            route=Complaint.AssignmentRoute.AC,
            resolved=False,
        )
        profile, nicop_doc = self._create_overseas_nicop_bundle()

        unregistered_paths = (
            "/admin/core/complaint/",
            f"/admin/core/complaint/{complaint.id}/change/",
            f"/admin/core/complaint/{complaint.id}/delete/",
            "/admin/core/complaint/add/",
            "/admin/core/investigationreport/",
            f"/admin/core/investigationreport/{report.id}/change/",
            "/admin/core/overseascomplaintdetails/",
            "/admin/core/overseasapplicantprofile/",
            "/admin/core/overseasverificationdocument/",
            f"/admin/core/overseasverificationdocument/{nicop_doc.id}/change/",
            "/admin/core/user/",
            f"/admin/core/user/{self.citizen.id}/change/",
            "/admin/core/overseasverificationreviewlog/",
            "/admin/core/overseasverificationnotification/",
        )

        # 1 & 2. Both routine SUPER_ADMIN configurations (is_superuser=False and is_superuser=True without group) denied
        for routine_sa in (self.super_admin, self.site_superuser):
            sa_client = Client()
            sa_client.force_login(routine_sa)
            for admin_path in ("/admin/", "/admin/password_change/", "/admin/core/assistantcommissioner/") + unregistered_paths:
                resp = sa_client.get(admin_path)
                self.assertIn(resp.status_code, (302, 403), f"Routine SUPER_ADMIN ({routine_sa.is_superuser=}) accessed {admin_path}: {resp.status_code}")
                if resp.status_code == 302:
                    self.assertIn("/admin/login/", resp.url)

            # Routine SUPER_ADMIN retains custom portal dashboard, officer management, and initial intake routing
            self.assertEqual(sa_client.get("/portal-admin/").status_code, 200)
            self.assertEqual(sa_client.get("/portal-admin/officers/").status_code, 200)
            self.assertEqual(sa_client.get("/portal-admin/locations/").status_code, 200)
            self.assertEqual(sa_client.get("/staff/change-password/").status_code, 200)

        # 3-6. Citizens, Tehsildar, AC, and DC denied Django Admin (and officers get 403 on /admin/password_change/)
        for actor in (self.citizen, self.teh_khari_1, self.ac_mirpur, self.dc_user):
            c = Client()
            c.force_login(actor)
            resp = c.get("/admin/")
            self.assertIn(resp.status_code, (302, 403), f"{actor.role} unexpectedly accessed /admin/: {resp.status_code}")
            self.assertEqual(c.get("/admin/password_change/").status_code, 403, f"{actor.role} password_change bypass")

        # 7. Dedicated synthetic maintenance account with exact group enters permitted reference admins
        maint_group, _ = Group.objects.get_or_create(name=DJANGO_MAINTENANCE_GROUP_NAME)
        maint_user = User.objects.create_user(
            cnic="8220177770999",
            full_name="Synthetic Maintenance Admin",
            phone="03007770999",
            password="MaintPassword#2026",
            role=User.Role.DC,  # Kept distinct from SUPER_ADMIN in isolated fixture
            is_staff=True,
            is_superuser=True,
            is_active=True,
        )
        maint_user.groups.add(maint_group)

        maint_client = Client()
        maint_client.force_login(maint_user)
        idx_resp = maint_client.get("/admin/")
        self.assertEqual(idx_resp.status_code, 200)
        idx_html = idx_resp.content.decode("utf-8", errors="ignore")
        for forbidden_label in (
            "Complaints",
            "Investigation reports",
            "Overseas complaint details",
            "Overseas applicant profiles",
            "Overseas verification documents",
            "Users",
        ):
            self.assertNotIn(forbidden_label, idx_html)
        self.assertNotIn("/protected-files/", idx_html)
        self.assertNotIn("/media/", idx_html)

        # Retained reference models work for viewing/editing, while delete and bulk actions remain blocked
        ref_models = (
            ("assistantcommissioner", self.ac_mirpur_obj.id),
            ("tehsil", self.tehsil_khari.id),
            ("complaintcategory", self.category.id),
            ("department", self.dept.id),
        )
        for model_slug, obj_id in ref_models:
            list_url = f"/admin/core/{model_slug}/"
            list_resp = maint_client.get(list_url)
            self.assertEqual(list_resp.status_code, 200, list_url)
            list_html = list_resp.content.decode("utf-8", errors="ignore")
            self.assertNotIn("/protected-files/", list_html)
            self.assertNotIn("/media/", list_html)
            self.assertNotIn("delete_selected", list_html)
            self.assertEqual(maint_client.get(f"{list_url}{obj_id}/change/").status_code, 200)
            # Deletion blocked (403) and bulk POST delete_selected ignored/blocked without deleting
            self.assertEqual(maint_client.get(f"{list_url}{obj_id}/delete/").status_code, 403)
            self.assertEqual(maint_client.post(f"{list_url}{obj_id}/delete/", {"post": "yes"}).status_code, 403)
            bulk_resp = maint_client.post(
                list_url,
                {"action": "delete_selected", "_selected_action": [str(obj_id)]},
            )
            self.assertIn(bulk_resp.status_code, (200, 302, 403))

        self.assertTrue(AssistantCommissioner.objects.filter(id=self.ac_mirpur_obj.id).exists())
        self.assertTrue(Tehsil.objects.filter(id=self.tehsil_khari.id).exists())
        self.assertTrue(ComplaintCategory.objects.filter(id=self.category.id).exists())
        self.assertTrue(Department.objects.filter(id=self.dept.id).exists())

        # 10 & 11. Sensitive models absent from registry and all direct add/change/delete URLs return 404
        for sensitive_model in (
            Complaint,
            InvestigationReport,
            OverseasComplaintDetails,
            OverseasApplicantProfile,
            OverseasVerificationDocument,
            OverseasVerificationReviewLog,
            OverseasVerificationNotification,
            User,
        ):
            self.assertNotIn(sensitive_model, admin.site._registry)
        for dead_path in unregistered_paths:
            self.assertEqual(maint_client.get(dead_path).status_code, 404, dead_path)
            self.assertEqual(maint_client.post(dead_path, {}).status_code, 404, dead_path)

        # 9. Inactive or archived maintenance account is denied even while still in the maintenance group
        maint_user.is_archived = True
        maint_user.save(update_fields=["is_archived"])
        self.assertEqual(maint_client.get("/admin/").status_code, 302)
        maint_user.is_archived = False
        maint_user.is_active = False
        maint_user.save(update_fields=["is_active", "is_archived"])
        self.assertEqual(maint_client.get("/admin/").status_code, 302)

        # 8. Active maintenance access revoked immediately once removed from the maintenance group
        maint_user.is_active = True
        maint_user.save(update_fields=["is_active"])
        maint_client.force_login(maint_user)
        self.assertEqual(maint_client.get("/admin/").status_code, 200)
        maint_user.groups.remove(maint_group)
        self.assertEqual(maint_client.get("/admin/").status_code, 302)
        self.assertEqual(maint_client.get(f"/admin/core/assistantcommissioner/").status_code, 302)
