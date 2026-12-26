import time
from pathlib import Path

from django.conf import settings
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from core.forms import OverseasComplaintForm
from core.models import (
    AssistantCommissioner,
    Complaint,
    ComplaintAuditLog,
    ComplaintCategory,
    Department,
    OverseasApplicantProfile,
    OverseasComplaintDetails,
    Tehsil,
    User,
)


class OverseasComplaintPortalTests(TestCase):
    """Comprehensive tests for the Overseas Kashmiris Complaint Portal."""

    def setUp(self):
        self.client = Client()

        # Administrative hierarchy (use get_or_create to coexist with seeded data)
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.ac_dadyal, _ = AssistantCommissioner.objects.get_or_create(
            name="Dadyal", defaults={"is_active": True}
        )
        self.ac_inactive, _ = AssistantCommissioner.objects.get_or_create(
            name="Inactive Overseas AC", defaults={"is_active": False}
        )

        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_dadyal, _ = Tehsil.objects.get_or_create(
            ac=self.ac_dadyal, name="Dadyal", defaults={"is_active": True}
        )
        self.tehsil_inactive, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Inactive Tehsil Test", defaults={"is_active": False}
        )

        self.dept, _ = Department.objects.get_or_create(
            name="Revenue & Land Test", defaults={"is_active": True}
        )
        self.cat_revenue, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_other": False, "is_active": True},
        )
        self.cat_other, _ = ComplaintCategory.objects.get_or_create(
            name="Other",
            defaults={"is_other": True, "is_active": True},
        )
        self.cat_inactive, _ = ComplaintCategory.objects.get_or_create(
            name="Archived Overseas Category",
            defaults={"is_other": False, "is_active": False},
        )

        self.citizen = User.objects.create_user(
            cnic="8220111223344",
            full_name="Tariq Mahmood",
            phone="03001122334",
            email="tariq.portal@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220155667788",
            full_name="Other Citizen",
            phone="03005566778",
            email="other@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.unverified_citizen = User.objects.create_user(
            cnic="8220199887766",
            full_name="Pending Verification Citizen",
            phone="03009988776",
            email="pending@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=True,
        )

        self.dc_officer = User.objects.create_user(
            cnic="8220170000001",
            full_name="DC Mirpur Overseas Test",
            phone="03007000001",
            email="dc.overseas.test@example.com",
            password="OfficerPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220170000002",
            full_name="AC Mirpur Overseas Test",
            phone="03007000002",
            email="ac.overseas.test@example.com",
            password="OfficerPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.other_ac_officer = User.objects.create_user(
            cnic="8220170000003",
            full_name="AC Dadyal Overseas Test",
            phone="03007000003",
            email="ac.dadyal.test@example.com",
            password="OfficerPassword123!",
            role=User.Role.AC,
            tehsil="Dadyal",
            is_staff=True,
        )
        self.tehsildar_mirpur = User.objects.create_user(
            cnic="8220170000004",
            full_name="Tehsildar Mirpur Overseas Test",
            phone="03007000004",
            email="tehsildar.mirpur.test@example.com",
            password="OfficerPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000099",
            full_name="Super Admin Overseas Test",
            phone="03007000099",
            email="superadmin.overseas.test@example.com",
            password="AdminPassword123!",
        )
        # Approved overseas verification profile for self.citizen so State D complaint tests exercise unlocked flow;
        # self.other_citizen remains unverified to validate Phase O-1 gating.
        self.citizen_overseas_profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.VERIFIED,
            declared_country="United Kingdom",
            declared_city="Birmingham",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
            submitted_at=timezone.now(),
            reviewed_by=self.super_admin,
            reviewed_at=timezone.now(),
        )
        self.other_tehsildar = User.objects.create_user(
            cnic="8220170000005",
            full_name="Tehsildar Dadyal Overseas Test",
            phone="03007000005",
            email="tehsildar.dadyal.test@example.com",
            password="OfficerPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Dadyal",
            is_staff=True,
        )

    def _login_user(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    def _valid_overseas_payload(self, **overrides):
        data = {
            "nicop_passport_no": "UK9876543",
            "country": "United Kingdom",
            "other_country": "",
            "city": "Birmingham",
            "international_phone": "+44 7700 900123",
            "contact_email": "Tariq.Diaspora@Example.COM",
            "ac": str(self.ac_mirpur.id),
            "tehsil_ref": str(self.tehsil_mirpur.id),
            "location": "Village Khari Sharif, Mirpur",
            "category_ref": str(self.cat_revenue.id),
            "other_category_specification": "",
            "subject": "Ancestral land encroachment issue",
            "description": "Requesting revenue demarcation and action against illegal possession.",
            "confirmation": "on",
        }
        data.update(overrides)
        return data

    def test_overseas_portal_access_and_get_rendering(self):
        """Access requires verified citizen login and GET renders DB-driven dropdowns without preview stub."""
        # Unauthenticated redirects to login
        resp_anon = self.client.get(reverse("overseas"))
        self.assertEqual(resp_anon.status_code, 302)
        self.assertIn("/login/?next=", resp_anon.url)

        # Unverified citizen is blocked from both GET and POST on /overseas/
        unverified_client = self._login_user(self.unverified_citizen, Client())
        resp_unverified = unverified_client.get(reverse("overseas"))
        self.assertEqual(resp_unverified.status_code, 302)
        self.assertIn("/login/?next=/overseas/", resp_unverified.url)
        resp_unverified_post = unverified_client.post(
            reverse("overseas"), self._valid_overseas_payload()
        )
        self.assertEqual(resp_unverified_post.status_code, 302)
        self.assertEqual(Complaint.objects.count(), 0)

        # Staff user receives 403
        staff_client = self._login_user(self.dc_officer, Client())
        resp_staff = staff_client.get(reverse("overseas"))
        self.assertEqual(resp_staff.status_code, 403)

        # Approved citizen gets State D unlocked form with read-only name & DB options
        self._login_user(self.citizen)
        resp_ok = self.client.get(reverse("overseas"))
        self.assertEqual(resp_ok.status_code, 200)
        html = resp_ok.content.decode()
        self.assertNotIn("data-preview-form", html)
        self.assertNotIn("preview.js", html)
        self.assertIn("Overseas Kashmiris Portal", html)
        self.assertIn("Overseas Identity Verified Successfully", html)
        self.assertIn("Verification Status: Approved", html)
        self.assertIn('id="overseasComplaintForm"', html)
        self.assertIn(self.citizen.full_name, html)
        self.assertIn("readonly", html)
        self.assertIn('aria-readonly="true"', html)
        self.assertIn("Overseas Identity Approved:", html)
        # Complete CNIC must NOT be exposed anywhere on the form page
        self.assertNotIn(self.citizen.cnic, html)
        self.assertIn(self.citizen.phone, html)
        self.assertIn(self.citizen.email, html)
        self.assertIn(f"AC {self.ac_mirpur.name}", html)
        self.assertIn(self.cat_revenue.name, html)
        self.assertNotIn(self.ac_inactive.name, html)
        self.assertNotIn(self.cat_inactive.name, html)
        self.assertIn("ac-tehsil-dropdown.js", html)

        # Citizen without approved overseas verification sees State A verification prompt, NOT complaint form,
        # and forged complaint POST is rejected with 403.
        other_client = self._login_user(self.other_citizen, Client())
        resp_unapproved = other_client.get(reverse("overseas"))
        self.assertEqual(resp_unapproved.status_code, 200)
        unapproved_html = resp_unapproved.content.decode()
        self.assertIn("Verify Your Overseas Identity", unapproved_html)
        self.assertNotIn('id="overseasComplaintForm"', unapproved_html)
        resp_forged = other_client.post(reverse("overseas"), self._valid_overseas_payload())
        self.assertEqual(resp_forged.status_code, 403)
        self.assertEqual(Complaint.objects.count(), 0)

    def test_valid_overseas_submission_creates_complaint_details_audit_and_preserves_user(self):
        """Valid POST saves OVERSEAS complaint, OverseasComplaintDetails, initial audit log, and leaves User intact."""
        self._login_user(self.citizen)
        import io
        from pypdf import PdfWriter

        pdf_buf = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(pdf_buf)
        pdf_file = SimpleUploadedFile(
            "deed_copy.pdf", pdf_buf.getvalue(), content_type="application/pdf"
        )
        payload = self._valid_overseas_payload(attachment=pdf_file)

        resp = self.client.post(reverse("overseas"), payload)
        self.assertEqual(resp.status_code, 302)

        complaint_obj = Complaint.objects.get(subject="Ancestral land encroachment issue")
        self.assertRedirects(
            resp, f"/track/?ref={complaint_obj.reference_no}", fetch_redirect_response=False
        )

        # Complaint workflow fields
        self.assertEqual(complaint_obj.citizen_id, self.citizen.id)
        self.assertEqual(complaint_obj.submission_channel, Complaint.SubmissionChannel.OVERSEAS)
        self.assertTrue(complaint_obj.is_overseas)
        self.assertEqual(complaint_obj.status, Complaint.Status.PENDING)
        self.assertEqual(complaint_obj.responsible_office, Complaint.ResponsibleOffice.DC)
        self.assertEqual(complaint_obj.assignment_route, Complaint.AssignmentRoute.UNASSIGNED)
        self.assertIsNone(complaint_obj.assigned_ac)
        self.assertIsNone(complaint_obj.assigned_tehsildar)
        self.assertEqual(complaint_obj.attachment_filename, "deed_copy.pdf")

        # OverseasComplaintDetails snapshot fields (applicant_name forced from authenticated citizen)
        details = OverseasComplaintDetails.objects.get(complaint=complaint_obj)
        self.assertEqual(details.applicant_name, self.citizen.full_name)
        self.assertEqual(details.nicop_passport_no, "UK9876543")
        self.assertEqual(details.country, "United Kingdom")
        self.assertEqual(details.city, "Birmingham")
        self.assertEqual(details.international_phone, "+447700900123")
        self.assertEqual(details.contact_email, "tariq.diaspora@example.com")
        self.assertTrue(details.has_alternative_phone)
        self.assertTrue(details.has_alternative_email)
        self.assertFalse(details.is_contact_email_verified)
        self.assertFalse(details.is_international_phone_verified)

        # Initial audit log
        audit = complaint_obj.audit_logs.get()
        self.assertEqual(audit.action, ComplaintAuditLog.Action.CREATED)
        self.assertEqual(audit.performed_by_id, self.citizen.id)
        self.assertEqual(audit.to_status, Complaint.Status.PENDING)
        self.assertEqual(audit.responsible_office, Complaint.ResponsibleOffice.DC)

        # Citizen portal User profile MUST remain unchanged
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Tariq Mahmood")
        self.assertEqual(self.citizen.cnic, "8220111223344")
        self.assertEqual(self.citizen.phone, "03001122334")
        self.assertEqual(self.citizen.email, "tariq.portal@example.com")

    def test_other_country_and_other_category_specifications(self):
        """Selecting 'Other' for country or category validates and saves custom values."""
        self._login_user(self.citizen)

        # Missing specifications must fail
        resp_missing = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                country="Other",
                other_country="",
                category_ref=str(self.cat_other.id),
                other_category_specification="",
            ),
        )
        self.assertEqual(resp_missing.status_code, 200)
        form = resp_missing.context["form"]
        self.assertIn("other_country", form.errors)
        self.assertIn("other_category_specification", form.errors)
        self.assertEqual(Complaint.objects.count(), 0)

        # Providing both succeeds and persists resolved country + category specification
        resp_ok = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                country="Other",
                other_country="Belgium",
                city="Brussels",
                category_ref=str(self.cat_other.id),
                other_category_specification="Consular Document Attestation",
                subject="Belgium custom category & country test",
            ),
        )
        self.assertEqual(resp_ok.status_code, 302)
        c = Complaint.objects.get(subject="Belgium custom category & country test")
        self.assertEqual(c.overseas_details.country, "Belgium")
        self.assertEqual(c.other_category_specification, "Consular Document Attestation")
        self.assertEqual(c.get_category_display(), "Other (Consular Document Attestation)")

    def test_invalid_submissions_and_csrf_enforcement(self):
        """Missing required fields, confirmation unchecked, or missing CSRF are rejected."""
        csrf_client = Client(enforce_csrf_checks=True)
        self._login_user(self.citizen, client=csrf_client)

        # Missing CSRF token -> 403
        resp_csrf = csrf_client.post(reverse("overseas"), self._valid_overseas_payload())
        self.assertEqual(resp_csrf.status_code, 403)

        self._login_user(self.citizen)
        # Missing subject, description, city, country, confirmation
        bad_payload = self._valid_overseas_payload(
            subject="",
            description="",
            city="",
            country="",
            confirmation="",
        )
        resp = self.client.post(reverse("overseas"), bad_payload)
        self.assertEqual(resp.status_code, 200)
        form = resp.context["form"]
        for field_name in ("subject", "description", "city", "country", "confirmation"):
            self.assertIn(field_name, form.errors)
        self.assertEqual(Complaint.objects.count(), 0)

    def test_ac_tehsil_jurisdiction_and_inactive_validation(self):
        """Mismatched AC/Tehsil pairs and inactive hierarchy choices are blocked server-side."""
        self._login_user(self.citizen)

        # AC Mirpur + Tehsil Dadyal (mismatch)
        resp_mismatch = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                ac=str(self.ac_mirpur.id),
                tehsil_ref=str(self.tehsil_dadyal.id),
            ),
        )
        self.assertEqual(resp_mismatch.status_code, 200)
        self.assertIn("tehsil_ref", resp_mismatch.context["form"].errors)
        self.assertEqual(Complaint.objects.count(), 0)

        # Inactive AC
        resp_inactive_ac = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(ac=str(self.ac_inactive.id)),
        )
        self.assertEqual(resp_inactive_ac.status_code, 200)
        self.assertIn("ac", resp_inactive_ac.context["form"].errors)

        # Inactive Tehsil
        resp_inactive_teh = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(tehsil_ref=str(self.tehsil_inactive.id)),
        )
        self.assertEqual(resp_inactive_teh.status_code, 200)
        self.assertIn("tehsil_ref", resp_inactive_teh.context["form"].errors)

        # Inactive Category
        resp_inactive_cat = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(category_ref=str(self.cat_inactive.id)),
        )
        self.assertEqual(resp_inactive_cat.status_code, 200)
        self.assertIn("category_ref", resp_inactive_cat.context["form"].errors)
        self.assertEqual(Complaint.objects.count(), 0)

    def test_international_phone_and_nicop_passport_validation(self):
        """Valid international phone and NICOP/Passport formats normalize cleanly; invalid inputs fail."""
        self._login_user(self.citizen)

        invalid_phones = ["123", "abc-def", "+0441234567", "0000000000", "+44 123", "+44+1234567"]
        for phone in invalid_phones:
            resp = self.client.post(
                reverse("overseas"),
                self._valid_overseas_payload(international_phone=phone),
            )
            self.assertEqual(resp.status_code, 200, f"Expected failure for phone {phone}")
            self.assertIn("international_phone", resp.context["form"].errors)

        invalid_ids = ["12345", "ABCDEF", "82201-12345-1", "AB@12345", "00000000"]
        for doc_id in invalid_ids:
            resp = self.client.post(
                reverse("overseas"),
                self._valid_overseas_payload(nicop_passport_no=doc_id),
            )
            self.assertEqual(resp.status_code, 200, f"Expected failure for NICOP/passport {doc_id}")
            self.assertIn("nicop_passport_no", resp.context["form"].errors)

        # Valid 00-prefixed international phone & hyphenated 13-digit NICOP
        resp_ok = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                international_phone="00971 50 123 4567",
                nicop_passport_no="82201-1234567-1",
                country="United Arab Emirates",
                city="Dubai",
                subject="UAE NICOP & WhatsApp normalization test",
            ),
        )
        self.assertEqual(resp_ok.status_code, 302)
        c = Complaint.objects.get(subject="UAE NICOP & WhatsApp normalization test")
        self.assertEqual(c.overseas_details.international_phone, "+971501234567")
        self.assertEqual(c.overseas_details.nicop_passport_no, "8220112345671")

        # Valid 9-digit numeric passport
        resp_numeric_passport = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                nicop_passport_no="532198765",
                subject="Numeric passport test",
            ),
        )
        self.assertEqual(resp_numeric_passport.status_code, 302)
        c2 = Complaint.objects.get(subject="Numeric passport test")
        self.assertEqual(c2.overseas_details.nicop_passport_no, "532198765")

    def test_attachment_validation_private_storage_and_access_control(self):
        """Overseas attachments reject bad types/sizes, store in PRIVATE_MEDIA_ROOT, and enforce ACLs."""
        self._login_user(self.citizen)

        # Bad file extension
        bad_ext = SimpleUploadedFile("script.txt", b"hello", content_type="text/plain")
        resp_ext = self.client.post(
            reverse("overseas"), self._valid_overseas_payload(attachment=bad_ext)
        )
        self.assertEqual(resp_ext.status_code, 200)
        self.assertIn("attachment", resp_ext.context["form"].errors)

        # Oversized file (>5MB)
        big_file = SimpleUploadedFile(
            "large.pdf", b"%PDF-1.4\n" + (b"A" * (5 * 1024 * 1024 + 10)), content_type="application/pdf"
        )
        resp_big = self.client.post(
            reverse("overseas"), self._valid_overseas_payload(attachment=big_file)
        )
        self.assertEqual(resp_big.status_code, 200)
        self.assertIn("attachment", resp_big.context["form"].errors)

        # Valid upload
        import io
        from PIL import Image

        png_buf = io.BytesIO()
        Image.new("RGB", (40, 40), color=(20, 110, 60)).save(png_buf, format="PNG")
        good_file = SimpleUploadedFile(
            "overseas_evidence.png", png_buf.getvalue(), content_type="image/png"
        )
        resp_ok = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(attachment=good_file, subject="Attachment Security Check"),
        )
        self.assertEqual(resp_ok.status_code, 302)
        complaint_obj = Complaint.objects.get(subject="Attachment Security Check")

        # Stored inside PRIVATE_MEDIA_ROOT, NOT MEDIA_ROOT
        saved_path = Path(complaint_obj.attachment.path).resolve()
        private_root = Path(settings.PRIVATE_MEDIA_ROOT).resolve()
        media_root = Path(settings.MEDIA_ROOT).resolve()
        self.assertTrue(str(saved_path).startswith(str(private_root)))
        self.assertFalse(str(saved_path).startswith(str(media_root)))

        dl_url = reverse("complaint_attachment_download", kwargs={"complaint_id": complaint_obj.id})

        # Unauthenticated blocked
        anon_client = Client()
        self.assertEqual(anon_client.get(dl_url).status_code, 302)

        # Unrelated citizen -> 403
        other_client = self._login_user(self.other_citizen, Client())
        self.assertEqual(other_client.get(dl_url).status_code, 403)

        # Owner citizen -> 200
        self.assertEqual(self.client.get(dl_url).status_code, 200)

        # Unassigned AC & Tehsildar -> 403
        other_ac_client = self._login_user(self.other_ac_officer, Client())
        self.assertEqual(other_ac_client.get(dl_url).status_code, 403)
        tehsildar_client = self._login_user(self.tehsildar_mirpur, Client())
        self.assertEqual(tehsildar_client.get(dl_url).status_code, 403)

        # DC -> 200
        dc_client = self._login_user(self.dc_officer, Client())
        self.assertEqual(dc_client.get(dl_url).status_code, 200)

        # Route via DC -> AC Mirpur -> Tehsildar Mirpur; assigned officers gain download access, out-of-scope stay 403
        dc_client.post(
            reverse("dc_assign_ac", kwargs={"complaint_id": complaint_obj.id}),
            {"route": Complaint.AssignmentRoute.AC, "ac": self.ac_mirpur.name},
        )
        ac_client = self._login_user(self.ac_officer, Client())
        self.assertEqual(ac_client.get(dl_url).status_code, 200)
        self.assertEqual(other_ac_client.get(dl_url).status_code, 403)

        ac_client.post(
            reverse("ac_assign_tehsildar", kwargs={"complaint_id": complaint_obj.id}),
            {"tehsildar": str(self.tehsildar_mirpur.id), "instructions": "Verify overseas record."},
        )
        self.assertEqual(tehsildar_client.get(dl_url).status_code, 200)
        other_teh_client = self._login_user(self.other_tehsildar, Client())
        self.assertEqual(other_teh_client.get(dl_url).status_code, 403)

    def test_dc_dashboard_and_detail_identification_and_unified_workflow(self):
        """DC dashboard, detail pages, channel filtering, and AC/Tehsildar workflow display Overseas badge & country."""
        self._login_user(self.citizen)
        resp_post = self.client.post(reverse("overseas"), self._valid_overseas_payload())
        self.assertEqual(resp_post.status_code, 302)
        overseas_complaint = Complaint.objects.get(submission_channel=Complaint.SubmissionChannel.OVERSEAS)

        # Standard complaint alongside overseas complaint
        standard_complaint = Complaint.objects.create(
            citizen=self.citizen,
            submission_channel=Complaint.SubmissionChannel.STANDARD,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            category_ref=self.cat_revenue,
            location="Sector F-2 Mirpur",
            subject="Standard Local Streetlight Issue",
            description="Local complaint for contrast check.",
        )

        # Track view shows Overseas badge to owning citizen
        resp_track = self.client.get(f"/track/?ref={overseas_complaint.reference_no}")
        self.assertEqual(resp_track.status_code, 200)
        track_html = resp_track.content.decode()
        self.assertIn("Overseas", track_html)
        self.assertIn("United Kingdom", track_html)

        # Citizen detail view
        resp_cit_detail = self.client.get(
            reverse("citizen_complaint_detail", kwargs={"complaint_id": overseas_complaint.id})
        )
        self.assertEqual(resp_cit_detail.status_code, 200)
        self.assertIn("United Kingdom", resp_cit_detail.content.decode())

        # DC Dashboard all + filters
        dc_client = self._login_user(self.dc_officer, Client())
        resp_dc = dc_client.get(reverse("dc_dashboard"))
        self.assertEqual(resp_dc.status_code, 200)
        dc_html = resp_dc.content.decode()
        self.assertIn(overseas_complaint.reference_no, dc_html)
        self.assertIn(standard_complaint.reference_no, dc_html)
        self.assertIn("Overseas", dc_html)
        self.assertIn("United Kingdom", dc_html)
        self.assertIn("Birmingham", dc_html)

        # Filter ?channel=overseas includes only overseas complaint
        resp_dc_overseas = dc_client.get(f"{reverse('dc_dashboard')}?channel=overseas")
        self.assertEqual(resp_dc_overseas.status_code, 200)
        self.assertIn(overseas_complaint.reference_no, resp_dc_overseas.content.decode())
        self.assertNotIn(standard_complaint.reference_no, resp_dc_overseas.content.decode())

        # Filter ?channel=standard excludes overseas complaint
        resp_dc_standard = dc_client.get(f"{reverse('dc_dashboard')}?channel=standard")
        self.assertEqual(resp_dc_standard.status_code, 200)
        self.assertNotIn(overseas_complaint.reference_no, resp_dc_standard.content.decode())
        self.assertIn(standard_complaint.reference_no, resp_dc_standard.content.decode())

        # DC Detail displays full Overseas snapshot with unverified alternative contact markers
        resp_dc_detail = dc_client.get(
            reverse("dc_complaint_detail", kwargs={"complaint_id": overseas_complaint.id})
        )
        self.assertEqual(resp_dc_detail.status_code, 200)
        detail_html = resp_dc_detail.content.decode()
        self.assertIn("Overseas Kashmiris Portal", detail_html)
        self.assertIn(self.citizen.full_name, detail_html)
        self.assertIn("UK9876543", detail_html)
        self.assertIn("United Kingdom", detail_html)
        self.assertIn("Birmingham", detail_html)
        self.assertIn("+447700900123", detail_html)
        self.assertIn("tariq.diaspora@example.com", detail_html)
        self.assertIn("Unverified", detail_html)

        # Assign via standard DC -> AC -> Tehsildar workflow and verify officer detail pages
        dc_client.post(
            reverse("dc_assign_ac", kwargs={"complaint_id": overseas_complaint.id}),
            {
                "route": Complaint.AssignmentRoute.AC,
                "ac": self.ac_mirpur.name,
                "assignment_instructions": "Coordinate with diaspora family member.",
            },
        )
        ac_client = self._login_user(self.ac_officer, Client())
        resp_ac_detail = ac_client.get(
            reverse("ac_complaint_detail", kwargs={"complaint_id": overseas_complaint.id})
        )
        self.assertEqual(resp_ac_detail.status_code, 200)
        ac_html = resp_ac_detail.content.decode()
        self.assertIn("United Kingdom", ac_html)
        self.assertIn("Unverified", ac_html)

        ac_client.post(
            reverse("ac_assign_tehsildar", kwargs={"complaint_id": overseas_complaint.id}),
            {"tehsildar": str(self.tehsildar_mirpur.id), "instructions": "Inspect site promptly."},
        )
        teh_client = self._login_user(self.tehsildar_mirpur, Client())
        resp_teh_detail = teh_client.get(
            reverse("tehsildar_complaint_detail", kwargs={"complaint_id": overseas_complaint.id})
        )
        self.assertEqual(resp_teh_detail.status_code, 200)
        teh_html = resp_teh_detail.content.decode()
        self.assertIn("United Kingdom", teh_html)
        self.assertIn("+447700900123", teh_html)
        self.assertIn("Unverified", teh_html)

    def test_normal_complaint_submission_remains_standard_and_preserved(self):
        """Standard /complaint/ submission stays STANDARD with no OverseasDetails or Overseas badge."""
        self._login_user(self.citizen)
        resp = self.client.post(
            reverse("complaint"),
            {
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "category_ref": str(self.cat_revenue.id),
                "other_category_specification": "",
                "location": "Sector F-1 Mirpur",
                "subject": "Normal Street Drainage Complaint",
                "description": "Blocked storm drain near main road.",
                "confirmation": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        c = Complaint.objects.get(subject="Normal Street Drainage Complaint")
        self.assertEqual(c.submission_channel, Complaint.SubmissionChannel.STANDARD)
        self.assertFalse(c.is_overseas)
        self.assertIsNone(c.overseas_info)
        self.assertEqual(OverseasComplaintDetails.objects.filter(complaint=c).count(), 0)

        dc_client = self._login_user(self.dc_officer, Client())
        resp_dc = dc_client.get(reverse("dc_dashboard"))
        self.assertEqual(resp_dc.status_code, 200)
        dc_html = resp_dc.content.decode()
        self.assertIn(c.reference_no, dc_html)
        # No overseas badge rendered when no overseas complaints exist
        self.assertNotIn("badge b-overseas", dc_html)

    def test_readonly_applicant_name_and_account_identity_immutability(self):
        """Read-only Full Name is prefilled from authenticated citizen and ignores forged POST values."""
        self._login_user(self.citizen)

        form_get = OverseasComplaintForm(user=self.citizen)
        self.assertTrue(form_get.fields["applicant_name"].disabled)
        self.assertEqual(form_get.fields["applicant_name"].initial, self.citizen.full_name)
        self.assertEqual(form_get.fields["applicant_name"].widget.attrs.get("readonly"), "readonly")
        # NICOP / Passport must NOT be prefilled with User.cnic
        self.assertFalse(form_get.initial.get("nicop_passport_no"))

        # Tamper with applicant_name and forge User-account fields on POST
        forged_payload = self._valid_overseas_payload(
            applicant_name="Forged Overseas Identity",
            full_name="Forged Full Name",
            cnic="9999999999999",
            phone="03999999999",
            email="forged.account@example.com",
            role=User.Role.SUPER_ADMIN,
            is_staff="true",
            is_superuser="true",
            is_email_verified="false",
            user_id=str(self.other_citizen.id),
            nicop_passport_no="82201-9988776-1",
            subject="Identity immutability verification",
        )
        resp = self.client.post(reverse("overseas"), forged_payload)
        self.assertEqual(resp.status_code, 302)

        complaint_obj = Complaint.objects.get(subject="Identity immutability verification")
        details = complaint_obj.overseas_details
        self.assertEqual(complaint_obj.citizen_id, self.citizen.id)
        self.assertEqual(details.applicant_name, self.citizen.full_name)
        self.assertEqual(details.nicop_passport_no, "8220199887761")

        # User record and other citizen record remain strictly untouched
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Tariq Mahmood")
        self.assertEqual(self.citizen.cnic, "8220111223344")
        self.assertEqual(self.citizen.phone, "03001122334")
        self.assertEqual(self.citizen.email, "tariq.portal@example.com")
        self.assertEqual(self.citizen.role, User.Role.CITIZEN)
        self.assertFalse(self.citizen.is_staff)
        self.assertFalse(self.citizen.is_superuser)
        self.assertTrue(self.citizen.is_email_verified)

        self.other_citizen.refresh_from_db()
        self.assertEqual(self.other_citizen.full_name, "Other Citizen")

        # On invalid POST re-render, tampered applicant_name is NOT echoed and CNIC stays hidden
        invalid_resp = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                applicant_name="Tampered ReRender Name",
                subject="",
            ),
        )
        self.assertEqual(invalid_resp.status_code, 200)
        invalid_html = invalid_resp.content.decode()
        self.assertNotIn("Tampered ReRender Name", invalid_html)
        self.assertIn(self.citizen.full_name, invalid_html)
        self.assertNotIn(self.citizen.cnic, invalid_html)

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <deputycommissionermirpur@gmail.com>",
    )
    def test_alternative_contact_details_remain_unverified_and_isolated(self):
        """Alternative overseas phone/email stay complaint-scoped, unverified, and never alter account recovery."""
        self._login_user(self.citizen)
        orig_verified_at = self.citizen.email_verified_at

        # 1. Submit with alternative international phone & alternative contact email
        resp_alt = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                international_phone="+1 (416) 555-0199",
                contact_email="Canada.Alt@Example.ORG",
                country="Canada",
                city="Toronto",
                subject="Alternative contact unverified check",
            ),
        )
        self.assertEqual(resp_alt.status_code, 302)
        alt_complaint = Complaint.objects.get(subject="Alternative contact unverified check")
        alt_details = alt_complaint.overseas_details
        self.assertEqual(alt_details.international_phone, "+14165550199")
        self.assertEqual(alt_details.contact_email, "canada.alt@example.org")
        self.assertTrue(alt_details.has_alternative_phone)
        self.assertTrue(alt_details.has_alternative_email)
        self.assertFalse(alt_details.is_contact_email_verified)
        self.assertFalse(alt_details.is_international_phone_verified)

        # Registered account details and verification flags are completely unchanged
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.phone, "03001122334")
        self.assertEqual(self.citizen.email, "tariq.portal@example.com")
        self.assertTrue(self.citizen.is_email_verified)
        self.assertEqual(self.citizen.email_verified_at, orig_verified_at)

        # Alternative complaint email cannot trigger password reset for the citizen account
        mail.outbox.clear()
        anon_client = Client()
        reset_resp = anon_client.post(
            reverse("citizen_forgot_password"),
            {"email": "Canada.Alt@example.org"},
        )
        self.assertEqual(reset_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

        # 2. Submit using the citizen's existing verified account email -> recognized as verified
        resp_same_email = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                international_phone="+44 7700 900555",
                contact_email=self.citizen.email,
                subject="Registered verified email check",
            ),
        )
        self.assertEqual(resp_same_email.status_code, 302)
        same_complaint = Complaint.objects.get(subject="Registered verified email check")
        same_details = same_complaint.overseas_details
        self.assertTrue(same_details.has_alternative_phone)
        self.assertFalse(same_details.has_alternative_email)
        self.assertTrue(same_details.is_contact_email_verified)

        # DC detail shows Unverified badge for alternative phone, not for verified account email
        dc_client = self._login_user(self.dc_officer, Client())
        dc_detail_html = dc_client.get(
            reverse("dc_complaint_detail", kwargs={"complaint_id": same_complaint.id})
        ).content.decode()
        self.assertIn("+447700900555", dc_detail_html)
        self.assertIn(self.citizen.email, dc_detail_html)

    def test_country_options_other_validation_and_ac_tehsil_guards(self):
        """Country choices, 'Other' specification rules, invalid phone/AC/Tehsil guards are enforced."""
        self._login_user(self.citizen)

        # All expected country choices are rendered
        get_html = self.client.get(reverse("overseas")).content.decode()
        for expected_country in ("United Kingdom", "United Arab Emirates", "Saudi Arabia", "USA", "Canada", "Other"):
            self.assertIn(expected_country, get_html)

        # Invalid 'Other' country values fail and render wrapper visible
        for bad_other_country in ("", "   ", "Other", "12345", "???", "A"):
            resp_bad = self.client.post(
                reverse("overseas"),
                self._valid_overseas_payload(country="Other", other_country=bad_other_country),
            )
            self.assertEqual(resp_bad.status_code, 200)
            self.assertIn("other_country", resp_bad.context["form"].errors)
            self.assertIn('id="otherCountryWrapper" style="display:block;"', resp_bad.content.decode())

        # Unlisted country value is rejected
        resp_unlisted = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(country="Atlantis"),
        )
        self.assertEqual(resp_unlisted.status_code, 200)
        self.assertIn("country", resp_unlisted.context["form"].errors)

        # Switching away from Other ignores stray other_country
        resp_switch = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(
                country="Norway",
                other_country="Belgium",
                city="Oslo",
                subject="Country switch clears stray other",
            ),
        )
        self.assertEqual(resp_switch.status_code, 302)
        c_norway = Complaint.objects.get(subject="Country switch clears stray other")
        self.assertEqual(c_norway.overseas_details.country, "Norway")

        # Bare 7-digit phone without country code or trunk 0 is rejected
        resp_short_phone = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(international_phone="1234567"),
        )
        self.assertEqual(resp_short_phone.status_code, 200)
        self.assertIn("international_phone", resp_short_phone.context["form"].errors)

        # Non-numeric AC / Tehsil IDs fail cleanly with 200 validation errors instead of 500
        resp_bad_ids = self.client.post(
            reverse("overseas"),
            self._valid_overseas_payload(ac="not-an-id", tehsil_ref="bad-id"),
        )
        self.assertEqual(resp_bad_ids.status_code, 200)
        self.assertIn("ac", resp_bad_ids.context["form"].errors)
        self.assertIn("tehsil_ref", resp_bad_ids.context["form"].errors)

        # Verify dependent JS script explicitly clears Tehsil on AC change
        js_path = Path(settings.BASE_DIR) / "static" / "js" / "ac-tehsil-dropdown.js"
        js_source = js_path.read_text(encoding="utf-8")
        self.assertIn('tehsilEl.value = "";', js_source)
        self.assertIn('renderOptions(newAc, "");', js_source)
