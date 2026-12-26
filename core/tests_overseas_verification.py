import hashlib
import io
import smtplib
import tempfile
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.contrib import admin
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError, connection, transaction
from django.test import Client, RequestFactory, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from PIL import Image
from PIL.PngImagePlugin import PngInfo
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject

from core.admin import OverseasVerificationReviewLogAdmin
from core.email_service import build_public_portal_url
from core.forms import OVERSEAS_COUNTRY_CHOICES, OverseasNicopApplicationForm
from core.management.commands.create_paired_backup import create_paired_backup_bundle
from core.overseas_verification import (
    OverseasVerificationReviewError,
    approve_overseas_profile,
    dispatch_overseas_verification_notification,
    is_eligible_for_overseas_verification_email,
    reject_overseas_profile,
    request_more_info_overseas_profile,
)
from core.models import (
    AssistantCommissioner,
    Complaint,
    ComplaintCategory,
    Department,
    OverseasApplicantProfile,
    OverseasComplaintDetails,
    OverseasVerificationAttemptLog,
    OverseasVerificationDocument,
    OverseasVerificationNotification,
    OverseasVerificationReviewLog,
    Tehsil,
    User,
    normalize_and_verify_citizen_nicop,
)
from core.storage import (
    NICOP_IMAGE_MAX_BYTES,
    NICOP_PDF_MAX_BYTES,
    assert_distinct_nicop_checksums,
    compute_sha256_hex,
    open_private_nicop_file,
    resolve_private_nicop_path,
    validate_and_sanitize_nicop_image,
    validate_nicop_combined_pdf,
)


def _make_test_jpeg_bytes(*, color=(20, 120, 60), size=(120, 80), exif_bytes=None) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", size, color)
    save_kwargs = {"format": "JPEG", "quality": 90}
    if exif_bytes is not None:
        save_kwargs["exif"] = exif_bytes
    img.save(buf, **save_kwargs)
    return buf.getvalue()


def _make_test_png_bytes(*, color=(30, 80, 160), size=(120, 80), text_comment=None) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", size, color)
    save_kwargs = {"format": "PNG"}
    if text_comment:
        meta = PngInfo()
        meta.add_text("Comment", text_comment)
        save_kwargs["pnginfo"] = meta
    img.save(buf, **save_kwargs)
    return buf.getvalue()


def _make_minimal_pdf_bytes(*, pages: int = 1, encrypt_password: str | None = None, open_action_js: str | None = None, attachment: tuple[str, bytes] | None = None, compress: bool = False) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        page = writer.add_blank_page(width=200, height=200)
        if compress:
            page.compress_content_streams()
    if open_action_js:
        js_action = DictionaryObject(
            {
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject(open_action_js),
            }
        )
        writer.add_open_action(js_action)
    if attachment:
        writer.add_attachment(attachment[0], attachment[1])
    if encrypt_password:
        writer.encrypt(encrypt_password)
    if compress:
        writer.compress_identical_objects(remove_duplicates=True, remove_unreferenced=True)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


class Stage1OverseasNicopModelAndStorageTests(TestCase):
    """Stage 1 tests for Overseas NICOP Verification models, constraints, and private storage."""

    def setUp(self):
        self.citizen = User.objects.create_user(
            cnic="8220112345671",
            full_name="Amina Bibi Overseas",
            phone="03001234567",
            email="amina.overseas@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220176543219",
            full_name="Bilal Ahmed Overseas",
            phone="03007654321",
            email="bilal.overseas@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220190000001",
            full_name="Super Admin Reviewer",
            phone="03009000001",
            email="superadmin.nicop@example.com",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_active=True,
        )
        self.inactive_super_admin = User.objects.create_user(
            cnic="8220190000002",
            full_name="Inactive Super Admin",
            phone="03009000002",
            email="inactive.sa@example.com",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_active=False,
        )
        self.archived_super_admin = User.objects.create_user(
            cnic="8220190000003",
            full_name="Archived Super Admin",
            phone="03009000003",
            email="archived.sa@example.com",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_active=True,
            is_archived=True,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220190000004",
            full_name="DC Officer",
            phone="03009000004",
            email="dc.nicop@example.com",
            password="AdminPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220190000005",
            full_name="AC Officer",
            phone="03009000005",
            email="ac.nicop@example.com",
            password="AdminPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )

    def test_profile_relationships_one_per_citizen_and_canonical_nicop(self):
        """One profile per citizen is enforced; User.cnic serves as canonical identity without mutation."""
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            declared_country="United Kingdom",
            declared_city="Birmingham",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
        )
        self.assertTrue(profile.application_ref.startswith("OVS-"))
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertFalse(profile.is_verified)
        self.assertEqual(profile.canonical_nicop, self.citizen.cnic)
        self.assertEqual(profile.masked_nicop, "82201-*******-1")
        self.assertEqual(self.citizen.overseas_profile, profile)

        # Duplicate profile for same citizen blocked by OneToOne unique constraint
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                OverseasApplicantProfile.objects.create(
                    user=self.citizen,
                    declared_country="Canada",
                    declared_city="Toronto",
                )

        # User credentials/identity remain untouched
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.cnic, "8220112345671")
        self.assertEqual(self.citizen.email, "amina.overseas@example.com")
        self.assertEqual(self.citizen.phone, "03001234567")

    def test_invalid_role_and_super_admin_reviewer_restrictions(self):
        """Only citizens may own profiles; only active, non-archived Super Admins may review."""
        for staff_user in (self.dc_officer, self.ac_officer, self.super_admin):
            with self.assertRaises(ValidationError):
                OverseasApplicantProfile.objects.create(
                    user=staff_user,
                    declared_country="United Kingdom",
                    declared_city="London",
                )

        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            declared_country="United Arab Emirates",
            declared_city="Dubai",
        )

        # Non-Super-Admin, inactive Super Admin, and archived Super Admin cannot review
        for invalid_reviewer in (
            self.citizen,
            self.other_citizen,
            self.dc_officer,
            self.ac_officer,
            self.inactive_super_admin,
            self.archived_super_admin,
        ):
            profile.reviewed_by = invalid_reviewer
            with self.assertRaises(ValidationError):
                profile.save()

        # PostgreSQL CHECK constraint also blocks self-review at DB level
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                OverseasApplicantProfile.objects.filter(pk=profile.pk).update(reviewed_by=self.citizen)

        # Active, non-archived Super Admin succeeds
        profile.reviewed_by = self.super_admin
        profile.save()
        profile.refresh_from_db()
        self.assertEqual(profile.reviewed_by_id, self.super_admin.id)

    def test_nicop_identity_normalization_and_equality_policy(self):
        """NICOP / Smart NICOP normalizes 13 digits and strictly requires equality with User.cnic."""
        normalized = normalize_and_verify_citizen_nicop("82201-1234567-1", self.citizen)
        self.assertEqual(normalized, "8220112345671")

        # Mismatched 13-digit NICOP rejected
        with self.assertRaises(ValidationError):
            normalize_and_verify_citizen_nicop("82201-7654321-9", self.citizen)

        # Passport / alphanumeric IDs rejected for Version 1 NICOP verification
        for invalid_val in ("", "UK9876543", "PK1234567890123", "82201-12345-1"):
            with self.assertRaises(ValidationError):
                normalize_and_verify_citizen_nicop(invalid_val, self.citizen)

        # Staff accounts cannot verify NICOP
        with self.assertRaises(ValidationError):
            normalize_and_verify_citizen_nicop(self.dc_officer.cnic, self.dc_officer)

    def test_image_validation_exif_removal_uuid_and_private_storage_separation(self):
        """Pillow verifies JPEG/PNG, strips EXIF/GPS metadata, and stores UUID filenames in PRIVATE_MEDIA_ROOT."""
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            declared_country="United Kingdom",
            declared_city="Manchester",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
        )

        # Build JPEG containing camera Make, Orientation, and GPS-style EXIF tags
        src_img = Image.new("RGB", (140, 90), (15, 90, 44))
        exif = src_img.getexif()
        exif[0x010F] = "SecretPhoneMaker"
        exif[0x0110] = "SecretModelX"
        exif[0x0112] = 6
        raw_buf = io.BytesIO()
        src_img.save(raw_buf, format="JPEG", exif=exif.tobytes())
        front_upload = SimpleUploadedFile(
            "../../my_secret_nicop_front (1).jpg",
            raw_buf.getvalue(),
            content_type="application/octet-stream",  # Intentionally mismatched client header
        )

        # Build PNG containing tEXt metadata
        back_bytes = _make_test_png_bytes(text_comment="SensitiveScannerLocation")
        back_upload = SimpleUploadedFile(
            "nicop_back.png",
            back_bytes,
            content_type="image/png",
        )

        front_meta = validate_and_sanitize_nicop_image(front_upload)
        back_meta = validate_and_sanitize_nicop_image(back_upload)
        assert_distinct_nicop_checksums(front_meta["sha256_checksum"], back_meta["sha256_checksum"])

        doc_front = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.FRONT,
            file=front_meta["file"],
            original_filename=front_meta["original_filename"],
            verified_content_type=front_meta["verified_content_type"],
            file_size=front_meta["file_size"],
            sha256_checksum=front_meta["sha256_checksum"],
        )
        doc_back = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.BACK,
            file=back_meta["file"],
            original_filename=back_meta["original_filename"],
            verified_content_type=back_meta["verified_content_type"],
            file_size=back_meta["file_size"],
            sha256_checksum=back_meta["sha256_checksum"],
        )

        # Physical paths are UUID-based under PRIVATE_MEDIA_ROOT/overseas_nicop_docs/, NOT MEDIA_ROOT
        private_root = Path(settings.PRIVATE_MEDIA_ROOT).resolve()
        media_root = Path(settings.MEDIA_ROOT).resolve()
        for doc in (doc_front, doc_back):
            self.assertTrue(doc.file.name.startswith("overseas_nicop_docs/"))
            self.assertNotIn("my_secret_nicop_front", doc.file.name)
            self.assertNotIn("nicop_back", doc.file.name)
            abs_path = Path(doc.file.path).resolve()
            self.assertTrue(abs_path.is_relative_to(private_root))
            self.assertFalse(abs_path.is_relative_to(media_root))
            resolved_path = resolve_private_nicop_path(doc.file.name)
            self.assertEqual(resolved_path, abs_path)

        # EXIF and PNG comment metadata were stripped cleanly during Pillow re-encoding
        with open_private_nicop_file(doc_front.file) as fh:
            saved_front_bytes = fh.read()
        self.assertNotIn(b"SecretPhoneMaker", saved_front_bytes)
        self.assertNotIn(b"SecretModelX", saved_front_bytes)
        with Image.open(io.BytesIO(saved_front_bytes)) as saved_front_img:
            self.assertEqual(len(saved_front_img.getexif()), 0)
            self.assertEqual(saved_front_img.format, "JPEG")

        with open_private_nicop_file(doc_back.file) as fh:
            saved_back_bytes = fh.read()
        self.assertNotIn(b"SensitiveScannerLocation", saved_back_bytes)
        with Image.open(io.BytesIO(saved_back_bytes)) as saved_back_img:
            self.assertEqual(len(saved_back_img.getexif()), 0)
            self.assertEqual(saved_back_img.info, {})

        # Path containment checks block traversal and legacy MEDIA_ROOT fallback
        for bad_path in (
            "../complaint_attachments/test.jpg",
            "overseas_nicop_docs/../../etc/passwd",
            "/etc/passwd",
            "complaint_attachments/2026/12/file.jpg",
            "overseas_nicop_docs/bad\x00.jpg",
        ):
            with self.assertRaises(ValidationError):
                resolve_private_nicop_path(bad_path)

        # Verify no MEDIA_ROOT fallback even if an unmapped file sits in MEDIA_ROOT
        media_root.mkdir(parents=True, exist_ok=True)
        legacy_dir = media_root / "overseas_nicop_docs" / "2026" / "12"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_file = legacy_dir / "legacy_only.jpg"
        legacy_file.write_bytes(_make_test_jpeg_bytes())
        doc_front.file.name = "overseas_nicop_docs/2026/12/legacy_only.jpg"
        with self.assertRaises(FileNotFoundError):
            open_private_nicop_file(doc_front.file)

    def test_image_and_pdf_rejection_size_limits_and_duplicate_sha256(self):
        """Invalid images, oversized files, encrypted/scripted PDFs, and duplicate SHA-256 hashes fail."""
        # Spoofed extension / non-image bytes with image/jpeg Content-Type
        fake_img = SimpleUploadedFile("fake.jpg", b"<html><script>alert(1)</script></html>", content_type="image/jpeg")
        with self.assertRaises(ValidationError):
            validate_and_sanitize_nicop_image(fake_img)

        # Oversized image (> 5 MB)
        oversized_img = SimpleUploadedFile(
            "big.jpg",
            b"\xff\xd8\xff" + (b"A" * (NICOP_IMAGE_MAX_BYTES + 10)),
            content_type="image/jpeg",
        )
        with self.assertRaises(ValidationError):
            validate_and_sanitize_nicop_image(oversized_img)

        # Oversized dimension / decompression-bomb guard
        with patch("core.storage.NICOP_MAX_IMAGE_WIDTH", 100):
            too_wide = SimpleUploadedFile(
                "wide.png",
                _make_test_png_bytes(size=(150, 50)),
                content_type="image/png",
            )
            with self.assertRaises(ValidationError):
                validate_and_sanitize_nicop_image(too_wide)

        # Duplicate front/back SHA-256 detection
        same_bytes = _make_test_jpeg_bytes(color=(10, 20, 30))
        front_meta = validate_and_sanitize_nicop_image(SimpleUploadedFile("f.jpg", same_bytes, content_type="image/jpeg"))
        back_meta = validate_and_sanitize_nicop_image(SimpleUploadedFile("b.jpg", same_bytes, content_type="image/jpeg"))
        with self.assertRaises(ValidationError):
            assert_distinct_nicop_checksums(front_meta["sha256_checksum"], back_meta["sha256_checksum"])

        # Valid combined PDF (1-2 pages) passes pypdf structural inspection
        valid_pdf = SimpleUploadedFile("nicop_both.pdf", _make_minimal_pdf_bytes(pages=2), content_type="application/pdf")
        pdf_meta = validate_nicop_combined_pdf(valid_pdf)
        self.assertEqual(pdf_meta["verified_content_type"], "application/pdf")
        self.assertEqual(pdf_meta["page_count"], 2)
        self.assertEqual(len(pdf_meta["sha256_checksum"]), 64)

        # ClamAV settings and dependency are completely removed
        self.assertFalse(hasattr(settings, "OVERSEAS_NICOP_UPLOADS_ENABLED"))
        self.assertFalse(hasattr(settings, "CLAMAV_HOST"))
        self.assertFalse((Path(settings.BASE_DIR) / "core" / "antivirus.py").exists())

        # Oversized PDF (> 10 MB) fails
        oversized_pdf = SimpleUploadedFile(
            "huge.pdf",
            b"%PDF-1.4\n" + (b"0" * (NICOP_PDF_MAX_BYTES + 10)),
            content_type="application/pdf",
        )
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(oversized_pdf)

        # Encrypted PDF (generated via pypdf) fails
        encrypted_pdf = SimpleUploadedFile(
            "encrypted.pdf",
            _make_minimal_pdf_bytes(encrypt_password="SecretPassword!"),
            content_type="application/pdf",
        )
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(encrypted_pdf)

        # Scripted /OpenAction + /JavaScript PDF fails (including compressed object streams)
        scripted_pdf = SimpleUploadedFile(
            "js.pdf",
            _make_minimal_pdf_bytes(open_action_js="app.alert(1)", compress=True),
            content_type="application/pdf",
        )
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(scripted_pdf)

        # Embedded attachment PDF fails
        embedded_pdf = SimpleUploadedFile(
            "embedded.pdf",
            _make_minimal_pdf_bytes(attachment=("payload.txt", b"hidden"), compress=True),
            content_type="application/pdf",
        )
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(embedded_pdf)

        # Zero-page and excessive-page PDFs fail structural bounds
        zero_page_pdf = SimpleUploadedFile("zero.pdf", _make_minimal_pdf_bytes(pages=0), content_type="application/pdf")
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(zero_page_pdf)

        too_many_pages_pdf = SimpleUploadedFile("many.pdf", _make_minimal_pdf_bytes(pages=11), content_type="application/pdf")
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(too_many_pages_pdf)

        # Truncated / malformed PDF fails
        bad_pdf = SimpleUploadedFile("bad.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n", content_type="application/pdf")
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(bad_pdf)

    def test_document_side_database_constraints_and_mode_isolation(self):
        """DB constraints prevent duplicate active sides in a round and disallow invalid sizes/modes."""
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            declared_country="Saudi Arabia",
            declared_city="Riyadh",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
        )
        front_meta = validate_and_sanitize_nicop_image(
            SimpleUploadedFile("front.jpg", _make_test_jpeg_bytes(color=(1, 2, 3)), content_type="image/jpeg")
        )
        back_meta = validate_and_sanitize_nicop_image(
            SimpleUploadedFile("back.jpg", _make_test_jpeg_bytes(color=(4, 5, 6)), content_type="image/jpeg")
        )

        doc1 = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.FRONT,
            file=front_meta["file"],
            original_filename="front.jpg",
            verified_content_type=front_meta["verified_content_type"],
            file_size=front_meta["file_size"],
            sha256_checksum=front_meta["sha256_checksum"],
            is_active=True,
        )

        # Second active FRONT in round 1 blocked by model/DB unique constraint
        dup_front = validate_and_sanitize_nicop_image(
            SimpleUploadedFile("front2.jpg", _make_test_jpeg_bytes(color=(7, 8, 9)), content_type="image/jpeg")
        )
        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                OverseasVerificationDocument.objects.create(
                    profile=profile,
                    submission_round=1,
                    document_side=OverseasVerificationDocument.DocumentSide.FRONT,
                    file=dup_front["file"],
                    original_filename="front2.jpg",
                    verified_content_type=dup_front["verified_content_type"],
                    file_size=dup_front["file_size"],
                    sha256_checksum=dup_front["sha256_checksum"],
                    is_active=True,
                )

        # Mixing COMBINED_PDF with active FRONT in the same round is blocked
        pdf_meta = validate_nicop_combined_pdf(
            SimpleUploadedFile("combo.pdf", _make_minimal_pdf_bytes(), content_type="application/pdf")
        )
        with self.assertRaises(ValidationError):
            OverseasVerificationDocument.objects.create(
                profile=profile,
                submission_round=1,
                document_side=OverseasVerificationDocument.DocumentSide.COMBINED_PDF,
                file=pdf_meta["file"],
                original_filename="combo.pdf",
                verified_content_type=pdf_meta["verified_content_type"],
                file_size=pdf_meta["file_size"],
                sha256_checksum=pdf_meta["sha256_checksum"],
                is_active=True,
            )

        # Round 2 allows new active FRONT after prior round documents are deactivated
        doc1.is_active = False
        doc1.save(update_fields=["is_active"])
        doc_round2 = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=2,
            document_side=OverseasVerificationDocument.DocumentSide.FRONT,
            file=back_meta["file"],
            original_filename="back.jpg",
            verified_content_type=back_meta["verified_content_type"],
            file_size=back_meta["file_size"],
            sha256_checksum=back_meta["sha256_checksum"],
            is_active=True,
        )
        self.assertEqual(doc_round2.submission_round, 2)

        # Model validation rejects oversized image stored via DocumentSide.FRONT
        with self.assertRaises(ValidationError):
            OverseasVerificationDocument.objects.create(
                profile=profile,
                submission_round=3,
                document_side=OverseasVerificationDocument.DocumentSide.FRONT,
                file=dup_front["file"],
                original_filename="oversize.jpg",
                verified_content_type="image/jpeg",
                file_size=NICOP_IMAGE_MAX_BYTES + 1,
                sha256_checksum=hashlib.sha256(b"x").hexdigest(),
                is_active=True,
            )

    def test_review_log_immutability_sensitive_data_guard_and_readonly_admin(self):
        """OverseasVerificationReviewLog is strictly append-only, rejects secrets, and is read-only in Admin."""
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            declared_country="Norway",
            declared_city="Oslo",
        )
        log = OverseasVerificationReviewLog.objects.create(
            profile=profile,
            performed_by=self.citizen,
            action=OverseasVerificationReviewLog.Action.SUBMITTED,
            from_status="",
            to_status=OverseasApplicantProfile.Status.PENDING_REVIEW,
            submission_round=1,
            public_note="Application submitted for Super Admin review.",
            internal_note="Initial intake queued.",
            ip_address="127.0.0.1",
            metadata={"submission_mode": "FRONT_AND_BACK"},
        )
        self.assertEqual(log.application_ref_snapshot, profile.application_ref)
        self.assertEqual(log.applicant_name_snapshot, self.citizen.full_name)
        self.assertEqual(log.performed_by_name_snapshot, self.citizen.full_name)
        self.assertEqual(log.performed_by_role_snapshot, User.Role.CITIZEN)

        # Instance save/delete and bulk queryset update/delete are strictly forbidden
        log.public_note = "Tampered note"
        with self.assertRaises(ValidationError):
            log.save()
        with self.assertRaises(ValidationError):
            log.delete()
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.filter(pk=log.pk).update(public_note="Tampered")
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.filter(pk=log.pk).delete()

        # Raw 13-digit NICOP/CNIC or sensitive metadata keys are rejected
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.create(
                profile=profile,
                performed_by=self.super_admin,
                action=OverseasVerificationReviewLog.Action.UNDER_REVIEW,
                internal_note=f"Matched {self.citizen.cnic}",
            )
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.create(
                profile=profile,
                performed_by=self.super_admin,
                action=OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED,
                metadata={"nicop_number": "8220112345671"},
            )

        # Django Admin enforces read-only permissions
        log_admin = OverseasVerificationReviewLogAdmin(OverseasVerificationReviewLog, admin.site)
        req = RequestFactory().get("/admin/")
        req.user = self.super_admin
        self.assertFalse(log_admin.has_add_permission(req))
        self.assertFalse(log_admin.has_change_permission(req, log))
        self.assertFalse(log_admin.has_delete_permission(req, log))


class Stage2CitizenOverseasVerificationTests(TestCase):
    """Focused security, validation, antivirus gate, and regression tests for Stage 2."""

    def setUp(self):
        self.client = Client()
        self.citizen = User.objects.create_user(
            cnic="8220112345671",
            full_name="Usman Tariq Mir",
            phone="03001234567",
            email="usman.overseas@example.com",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220198765432",
            full_name="Bilal Rashid",
            phone="03009876543",
            email="bilal.other@example.com",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.unverified_citizen = User.objects.create_user(
            cnic="8220144455566",
            full_name="Unverified Citizen",
            phone="03004445566",
            email="unverified.ovs@example.com",
            password="StrongPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=True,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220170000101",
            full_name="DC Mirpur",
            phone="03007000101",
            email="dc.stage2@example.com",
            password="StrongPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220170000102",
            full_name="AC Mirpur",
            phone="03007000102",
            email="ac.stage2@example.com",
            password="StrongPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.tehsildar = User.objects.create_user(
            cnic="8220170000103",
            full_name="Tehsildar Mirpur",
            phone="03007000103",
            email="tehsildar.stage2@example.com",
            password="StrongPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
        )
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000109",
            full_name="Super Admin Officer",
            phone="03007000109",
            email="superadmin.stage2@example.com",
            password="StrongPassword123!",
        )

        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue Test Stage2", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_other": False, "is_active": True},
        )

    def _login(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    def _front_back_files(self):
        img_cls = Image.new("RGB", (200, 120), (15, 95, 50))
        exif = img_cls.getexif()
        exif[0x010F] = "Stage2CameraMake"
        front_bytes = _make_test_jpeg_bytes(
            color=(15, 95, 50), size=(200, 120), exif_bytes=exif.tobytes()
        )
        back_bytes = _make_test_png_bytes(
            color=(30, 70, 145), size=(200, 120), text_comment="BackMetaComment"
        )
        return (
            SimpleUploadedFile("my_nicop_front_scan.jpg", front_bytes, content_type="image/jpeg"),
            SimpleUploadedFile("my_nicop_back_scan.png", back_bytes, content_type="image/png"),
        )

    def _combined_pdf_file(self, *, filename="nicop_both_sides.pdf"):
        pdf_bytes = _make_minimal_pdf_bytes(pages=2, compress=True)
        return SimpleUploadedFile(filename, pdf_bytes, content_type="application/pdf")

    def _valid_front_back_post(self, **overrides):
        front_f, back_f = self._front_back_files()
        data = {
            "nicop_number": "82201-1234567-1",
            "declared_country": "United Kingdom",
            "other_country": "",
            "declared_city": "Birmingham",
            "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
            "nicop_front": front_f,
            "nicop_back": back_f,
        }
        data.update(overrides)
        return data

    def _valid_pdf_post(self, **overrides):
        data = {
            "nicop_number": "8220112345671",
            "declared_country": "Canada",
            "other_country": "",
            "declared_city": "Mississauga",
            "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
            "combined_pdf": self._combined_pdf_file(),
        }
        data.update(overrides)
        return data

    # 1. Citizen access authorization & privacy on rendered pages
    def test_citizen_access_authorization_and_header_privacy(self):
        status_url = reverse("overseas_verification_status")
        apply_url = reverse("overseas_verification_apply")

        # Anonymous visitors redirected to login
        for url in (status_url, apply_url):
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login/?next=", resp.url)

        # Unverified citizen blocked
        unverified_client = self._login(self.unverified_citizen, Client())
        self.assertEqual(unverified_client.get(status_url).status_code, 302)
        self.assertEqual(unverified_client.get(apply_url).status_code, 302)

        # Staff roles (DC, AC, Tehsildar, Super Admin) blocked with 403 on citizen routes
        for staff in (self.dc_officer, self.ac_officer, self.tehsildar, self.super_admin):
            staff_client = self._login(staff, Client())
            self.assertEqual(staff_client.get(status_url).status_code, 403)
            self.assertEqual(staff_client.get(apply_url).status_code, 403)
            self.assertEqual(staff_client.post(apply_url, {}).status_code, 403)

        # Verified citizen sees sidebar link, Not Submitted status, masked CNIC, and NO full CNIC
        self._login(self.citizen)
        resp_status = self.client.get(status_url)
        self.assertEqual(resp_status.status_code, 200)
        self.assertIn("no-store", resp_status["Cache-Control"])
        html = resp_status.content.decode()
        self.assertIn("Overseas Verification", html)
        self.assertIn("Not Submitted", html)
        self.assertIn("82201-*******-1", html)
        self.assertNotIn("8220112345671", html)
        self.assertNotIn("82201-1234567-1", html)

        resp_apply = self.client.get(apply_url)
        self.assertEqual(resp_apply.status_code, 200)
        self.assertIn("no-store", resp_apply["Cache-Control"])
        apply_html = resp_apply.content.decode()
        self.assertIn("82201-*******-1", apply_html)
        self.assertNotIn("8220112345671", apply_html)
        self.assertNotIn("82201-1234567-1", apply_html)

    # 2 & 3. Read-only applicant name and account CNIC immutability
    def test_readonly_applicant_name_and_account_immutability(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")

        # Form renders readonly disabled applicant_name
        get_resp = self.client.get(apply_url)
        self.assertEqual(get_resp.status_code, 200)
        form_obj = get_resp.context["form"]
        self.assertTrue(form_obj.fields["applicant_name"].disabled)
        apply_get_html = get_resp.content.decode()
        self.assertIn("readonly", apply_get_html)
        self.assertIn('aria-readonly="true"', apply_get_html)
        self.assertIn("Usman Tariq Mir", apply_get_html)

        # Attempt to tamper with applicant_name and extra account fields during POST
        payload = self._valid_front_back_post(
            applicant_name="Tampered Identity Name",
            email="attacker@evil.example",
            phone="03999999999",
            role="SUPER_ADMIN",
        )
        resp = self.client.post(apply_url, payload)
        self.assertEqual(resp.status_code, 302)

        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.full_name, "Usman Tariq Mir")
        self.assertEqual(self.citizen.cnic, "8220112345671")
        self.assertEqual(self.citizen.email, "usman.overseas@example.com")
        self.assertEqual(self.citizen.phone, "03001234567")
        self.assertEqual(self.citizen.role, User.Role.CITIZEN)

        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        log = profile.review_logs.get(action=OverseasVerificationReviewLog.Action.SUBMITTED)
        self.assertEqual(log.applicant_name_snapshot, "Usman Tariq Mir")

    # 4 & 5. Country, Other-country, and City validation
    @override_settings(
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_USER=50,
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_IP=50,
    )
    def test_country_other_country_and_city_validation(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")

        # Unlisted country rejected
        resp_bad_country = self.client.post(
            apply_url, self._valid_pdf_post(declared_country="Narnia")
        )
        self.assertEqual(resp_bad_country.status_code, 200)
        self.assertIn("declared_country", resp_bad_country.context["form"].errors)

        # Other without specification rejected
        for bad_other in ("", "  ", "Other", "12345", "A"):
            resp_bad_other = self.client.post(
                apply_url,
                self._valid_pdf_post(declared_country="Other", other_country=bad_other),
            )
            self.assertEqual(resp_bad_other.status_code, 200)
            self.assertIn("other_country", resp_bad_other.context["form"].errors)

        # Invalid cities rejected
        for bad_city in ("", "1", "12345", "A"):
            resp_bad_city = self.client.post(
                apply_url, self._valid_pdf_post(declared_city=bad_city)
            )
            self.assertEqual(resp_bad_city.status_code, 200)
            self.assertIn("declared_city", resp_bad_city.context["form"].errors)

        # Valid 'Other' country persists resolved specification
        resp_ok = self.client.post(
            apply_url,
            self._valid_pdf_post(
                declared_country="Other",
                other_country="  Ireland ",
                declared_city="  Dublin ",
            ),
        )
        self.assertEqual(resp_ok.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.declared_country, "Ireland")
        self.assertEqual(profile.declared_city, "Dublin")

    # 6. NICOP number/account consistency
    def test_nicop_number_must_match_authenticated_citizen_cnic(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")

        for bad_nicop in ("8220199999999", "82201-9999999-9", "12345", ""):
            resp = self.client.post(
                apply_url, self._valid_front_back_post(nicop_number=bad_nicop)
            )
            self.assertEqual(resp.status_code, 200)
            self.assertIn("nicop_number", resp.context["form"].errors)
            self.assertFalse(OverseasApplicantProfile.objects.filter(user=self.citizen).exists())

        # Dashed and un-dashed formats normalize identically to User.cnic
        resp_ok = self.client.post(
            apply_url, self._valid_front_back_post(nicop_number="82201-1234567-1")
        )
        self.assertEqual(resp_ok.status_code, 302)
        self.citizen.refresh_from_db()
        self.assertEqual(self.citizen.cnic, "8220112345671")

    # 7, 8, 9. Separate front/back, combined PDF, spoofing & size restrictions
    @override_settings(
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_USER=50,
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_IP=50,
    )
    def test_upload_modes_validation_spoofing_and_size_limits(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")

        # Missing back side
        front_only, _ = self._front_back_files()
        resp = self.client.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "United Kingdom",
                "declared_city": "London",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": front_only,
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("nicop_back", resp.context["form"].errors)

        # Mixed mode: front/back + combined_pdf rejected
        resp_mixed = self.client.post(
            apply_url,
            self._valid_front_back_post(combined_pdf=self._combined_pdf_file()),
        )
        self.assertEqual(resp_mixed.status_code, 200)
        self.assertIn("combined_pdf", resp_mixed.context["form"].errors)

        # Mixed mode: COMBINED_PDF with front image attached rejected
        front_f, _ = self._front_back_files()
        resp_mixed_pdf = self.client.post(
            apply_url,
            self._valid_pdf_post(nicop_front=front_f),
        )
        self.assertEqual(resp_mixed_pdf.status_code, 200)
        self.assertIn("nicop_front", resp_mixed_pdf.context["form"].errors)

        # Identical front/back images rejected
        same_bytes = _make_test_jpeg_bytes(color=(12, 34, 56), size=(150, 100))
        resp_dup_sides = self.client.post(
            apply_url,
            self._valid_front_back_post(
                nicop_front=SimpleUploadedFile("a.jpg", same_bytes, content_type="image/jpeg"),
                nicop_back=SimpleUploadedFile("b.jpg", same_bytes, content_type="image/jpeg"),
            ),
        )
        self.assertEqual(resp_dup_sides.status_code, 200)
        self.assertIn("nicop_back", resp_dup_sides.context["form"].errors)

        # File spoofing: text pretending to be JPEG; PNG pretending to be PDF; encrypted/JS PDF
        spoofed_jpg = SimpleUploadedFile("fake.jpg", b"not an image at all", content_type="image/jpeg")
        _, valid_back = self._front_back_files()
        resp_spoof_img = self.client.post(
            apply_url,
            self._valid_front_back_post(nicop_front=spoofed_jpg, nicop_back=valid_back),
        )
        self.assertEqual(resp_spoof_img.status_code, 200)
        self.assertIn("nicop_front", resp_spoof_img.context["form"].errors)

        spoofed_pdf = SimpleUploadedFile(
            "fake.pdf", _make_test_png_bytes(), content_type="application/pdf"
        )
        resp_spoof_pdf = self.client.post(
            apply_url, self._valid_pdf_post(combined_pdf=spoofed_pdf)
        )
        self.assertEqual(resp_spoof_pdf.status_code, 200)
        self.assertIn("combined_pdf", resp_spoof_pdf.context["form"].errors)

        encrypted_pdf = SimpleUploadedFile(
            "enc.pdf",
            _make_minimal_pdf_bytes(encrypt_password="secret"),
            content_type="application/pdf",
        )
        resp_enc_pdf = self.client.post(
            apply_url, self._valid_pdf_post(combined_pdf=encrypted_pdf)
        )
        self.assertEqual(resp_enc_pdf.status_code, 200)
        self.assertIn("combined_pdf", resp_enc_pdf.context["form"].errors)

        js_pdf = SimpleUploadedFile(
            "js.pdf",
            _make_minimal_pdf_bytes(open_action_js="app.alert(1);"),
            content_type="application/pdf",
        )
        resp_js_pdf = self.client.post(
            apply_url, self._valid_pdf_post(combined_pdf=js_pdf)
        )
        self.assertEqual(resp_js_pdf.status_code, 200)
        self.assertIn("combined_pdf", resp_js_pdf.context["form"].errors)

        # Size limits: image > 5 MB and PDF > 10 MB
        oversized_img = SimpleUploadedFile(
            "huge.jpg", b"\xff\xd8\xff" + (b"A" * (5 * 1024 * 1024 + 64)), content_type="image/jpeg"
        )
        _, back_ok = self._front_back_files()
        resp_big_img = self.client.post(
            apply_url, self._valid_front_back_post(nicop_front=oversized_img, nicop_back=back_ok)
        )
        self.assertEqual(resp_big_img.status_code, 200)
        self.assertIn("nicop_front", resp_big_img.context["form"].errors)

        oversized_pdf = SimpleUploadedFile(
            "huge.pdf", b"%PDF-1.4\n" + (b"0" * (10 * 1024 * 1024 + 64)), content_type="application/pdf"
        )
        resp_big_pdf = self.client.post(
            apply_url, self._valid_pdf_post(combined_pdf=oversized_pdf)
        )
        self.assertEqual(resp_big_pdf.status_code, 200)
        self.assertIn("combined_pdf", resp_big_pdf.context["form"].errors)

        # Valid COMBINED_PDF succeeds and strips nothing broken
        resp_pdf_ok = self.client.post(apply_url, self._valid_pdf_post())
        self.assertEqual(resp_pdf_ok.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        doc = profile.documents.get(is_active=True)
        self.assertEqual(doc.document_side, OverseasVerificationDocument.DocumentSide.COMBINED_PDF)
        self.assertEqual(doc.submission_round, 1)
        self.assertEqual(doc.verified_content_type, "application/pdf")

    # 10 & 11. Duplicate applications & resubmission workflow
    @override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0)
    def test_duplicate_application_blocking_and_resubmission_rules(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")
        status_url = reverse("overseas_verification_status")

        # Initial submission -> PENDING_REVIEW
        resp1 = self.client.post(apply_url, self._valid_front_back_post())
        self.assertEqual(resp1.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertEqual(profile.resubmission_count, 0)
        round1_doc_ids = list(
            profile.documents.filter(submission_round=1, is_active=True).values_list("id", flat=True)
        )
        self.assertEqual(len(round1_doc_ids), 2)

        # Blocked while PENDING_REVIEW, UNDER_REVIEW, and VERIFIED
        for locked_status in (
            OverseasApplicantProfile.Status.PENDING_REVIEW,
            OverseasApplicantProfile.Status.UNDER_REVIEW,
            OverseasApplicantProfile.Status.VERIFIED,
        ):
            profile.status = locked_status
            profile.save(update_fields=["status"])
            self.assertRedirects(self.client.get(apply_url), status_url)
            dup_post = self.client.post(apply_url, self._valid_pdf_post())
            self.assertEqual(dup_post.status_code, 409)
            self.assertEqual(profile.documents.count(), 2)

        # Allowed when MORE_INFO_REQUIRED or REJECTED -> round increments, old docs deactivated
        profile.status = OverseasApplicantProfile.Status.MORE_INFO_REQUIRED
        profile.public_rejection_reason = "Back side image is blurry."
        profile.internal_remarks = "CONFIDENTIAL_ADMIN_NOTE_XYZ"
        profile.save()

        # Verify citizen status page shows public reason but NEVER internal_remarks
        status_html = self.client.get(status_url).content.decode()
        self.assertIn("More Information Required", status_html)
        self.assertIn("Back side image is blurry.", status_html)
        self.assertNotIn("CONFIDENTIAL_ADMIN_NOTE_XYZ", status_html)

        # Apply page prefills declared country/city and allows resubmission via COMBINED_PDF
        resub_resp = self.client.post(apply_url, self._valid_pdf_post())
        self.assertEqual(resub_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertEqual(profile.resubmission_count, 1)
        self.assertEqual(profile.public_rejection_reason, "")
        self.assertEqual(profile.internal_remarks, "CONFIDENTIAL_ADMIN_NOTE_XYZ")
        self.assertEqual(
            profile.documents.filter(id__in=round1_doc_ids, is_active=False).count(), 2
        )
        round2_docs = profile.documents.filter(submission_round=2, is_active=True)
        self.assertEqual(round2_docs.count(), 1)
        self.assertEqual(
            round2_docs.get().document_side,
            OverseasVerificationDocument.DocumentSide.COMBINED_PDF,
        )

        # Also test resubmission from REJECTED -> round 3
        profile.status = OverseasApplicantProfile.Status.REJECTED
        profile.public_rejection_reason = "NICOP expired."
        profile.save()
        resub2_resp = self.client.post(apply_url, self._valid_front_back_post())
        self.assertEqual(resub2_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.resubmission_count, 2)
        self.assertEqual(profile.documents.filter(is_active=True, submission_round=3).count(), 2)
        self.assertEqual(round2_docs.filter(is_active=True).count(), 0)

    # 12, 13, 14. Invalid/corrupted uploads abort storage & persistence without ClamAV
    @override_settings(
        DEBUG=True,
        OVERSEAS_NICOP_COOLDOWN_SECONDS=0,
    )
    def test_corrupted_and_invalid_uploads_abort_storage_and_persistence(self):
        self._login(self.citizen)
        apply_url = reverse("overseas_verification_apply")
        nicop_dir = Path(settings.PRIVATE_MEDIA_ROOT) / "overseas_nicop_docs"
        files_before = {p for p in nicop_dir.rglob("*") if p.is_file()} if nicop_dir.exists() else set()

        # Corrupted image bytes fail validation with zero DB records or disk files
        resp_bad_img = self.client.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Birmingham",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": SimpleUploadedFile("bad.jpg", b"\xff\xd8\xff\xe0corrupt", content_type="image/jpeg"),
                "nicop_back": SimpleUploadedFile(
                    "back.png",
                    _make_test_png_bytes(color=(30, 80, 140), size=(140, 90)),
                    content_type="image/png",
                ),
            },
        )
        self.assertEqual(resp_bad_img.status_code, 200)
        self.assertIn("nicop_front", resp_bad_img.context["form"].errors)
        self.assertFalse(OverseasApplicantProfile.objects.filter(user=self.citizen).exists())
        self.assertEqual(OverseasVerificationDocument.objects.count(), 0)
        files_after_img = {p for p in nicop_dir.rglob("*") if p.is_file()} if nicop_dir.exists() else set()
        self.assertEqual(files_after_img, files_before)
        self.assertTrue(
            OverseasVerificationAttemptLog.objects.filter(
                user=self.citizen,
                outcome=OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
            ).exists()
        )

        # Corrupted PDF fails validation and persists nothing
        resp_bad_pdf = self.client.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Birmingham",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                "combined_pdf": SimpleUploadedFile("bad.pdf", b"%PDF-1.4\ncorrupted-no-eof", content_type="application/pdf"),
            },
        )
        self.assertEqual(resp_bad_pdf.status_code, 200)
        self.assertIn("combined_pdf", resp_bad_pdf.context["form"].errors)
        self.assertFalse(OverseasApplicantProfile.objects.filter(user=self.citizen).exists())
        self.assertEqual(OverseasVerificationDocument.objects.count(), 0)

    # 15. Uploads enabled directly without ClamAV or disabled UI warnings
    def test_uploads_enabled_in_ui_and_submissions_work_without_clamav(self):
        self._login(self.citizen)

        portal_html = self.client.get(reverse("overseas")).content.decode()
        self.assertNotIn("Uploads Unavailable", portal_html)
        self.assertNotIn("security scanning service is not ready", portal_html)

        apply_resp = self.client.get(reverse("overseas_verification_apply"))
        self.assertEqual(apply_resp.status_code, 200)
        apply_html = apply_resp.content.decode()
        self.assertIn("Submit for Verification", apply_html)
        self.assertNotIn("Uploads Unavailable", apply_html)

        post_resp = self.client.post(
            reverse("overseas_verification_apply"),
            self._valid_front_back_post(),
        )
        self.assertEqual(post_resp.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        docs = list(profile.documents.filter(is_active=True))
        self.assertEqual(len(docs), 2)
        # No ClamAV ran, so scan_status MUST NOT falsely claim CLEAN
        for doc in docs:
            self.assertEqual(doc.scan_status, OverseasVerificationDocument.ScanStatus.PENDING)
            self.assertIsNone(doc.scan_checked_at)

    # 16, 17, 18. Private storage isolation, unauthorized download isolation, audit logging
    @override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0)
    def test_private_storage_isolation_authorization_and_audit_log(self):
        self._login(self.citizen)
        resp = self.client.post(
            reverse("overseas_verification_apply"),
            self._valid_front_back_post(),
        )
        self.assertEqual(resp.status_code, 302)

        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        docs = list(profile.documents.filter(is_active=True).order_by("id"))
        self.assertEqual(len(docs), 2)
        front_doc = docs[0]

        # Storage isolation: under PRIVATE_MEDIA_ROOT, NOT MEDIA_ROOT, UUID filename only
        self.assertTrue(front_doc.file.name.startswith("overseas_nicop_docs/"))
        self.assertNotIn("my_nicop_front_scan", front_doc.file.name)
        resolved = resolve_private_nicop_path(front_doc.file.name)
        self.assertTrue(str(resolved).startswith(str(Path(settings.PRIVATE_MEDIA_ROOT).resolve())))
        media_candidate = Path(settings.MEDIA_ROOT) / front_doc.file.name
        self.assertFalse(media_candidate.exists())

        # Verify EXIF stripped on stored JPEG
        with open_private_nicop_file(front_doc.file) as f:
            with Image.open(f) as saved_img:
                self.assertEqual(len(saved_img.getexif()), 0)

        # Public /media/... path does NOT serve NICOP files
        self.assertEqual(self.client.get(f"/media/{front_doc.file.name}").status_code, 404)

        # Owner citizen downloads active doc cleanly with nosniff + private no-store headers
        dl_url = reverse("overseas_verification_document_download", kwargs={"doc_id": front_doc.id})
        dl_resp = self.client.get(dl_url)
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp["X-Content-Type-Options"], "nosniff")
        self.assertIn("no-store", dl_resp["Cache-Control"])
        self.assertIn("private", dl_resp["Cache-Control"])
        dl_bytes = b"".join(dl_resp.streaming_content)
        self.assertGreater(len(dl_bytes), 0)

        # /protected-files/<name> also authorizes owner
        prot_url = f"/protected-files/{front_doc.file.name}"
        prot_resp = self.client.get(prot_url)
        self.assertEqual(prot_resp.status_code, 200)
        prot_bytes = b"".join(prot_resp.streaming_content)
        self.assertEqual(prot_bytes, dl_bytes)

        # Other citizen, DC, AC, Tehsildar, and Super Admin (Stage 3 not yet implemented) receive 403
        for unauthorized in (
            self.other_citizen,
            self.dc_officer,
            self.ac_officer,
            self.tehsildar,
            self.super_admin,
        ):
            uc = self._login(unauthorized, Client())
            self.assertEqual(uc.get(dl_url).status_code, 403)
            self.assertEqual(uc.get(prot_url).status_code, 403)

        # Anonymous user redirected
        self.assertEqual(Client().get(dl_url).status_code, 302)

        # Superseded inactive document returns 404 for owner
        front_doc.is_active = False
        front_doc.save(update_fields=["is_active"])
        self.assertEqual(self.client.get(dl_url).status_code, 404)

        # Audit log created with safe snapshots and NO raw full CNIC in logs
        log = profile.review_logs.get(action=OverseasVerificationReviewLog.Action.SUBMITTED)
        self.assertEqual(log.action, OverseasVerificationReviewLog.Action.SUBMITTED)
        self.assertEqual(log.from_status, "")
        self.assertEqual(log.to_status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertEqual(log.submission_round, 1)
        self.assertEqual(log.application_ref_snapshot, profile.application_ref)
        self.assertEqual(log.applicant_name_snapshot, "Usman Tariq Mir")
        combined_log_text = f"{log.public_note} {log.internal_note} {log.metadata}"
        self.assertNotIn("8220112345671", combined_log_text)
        self.assertNotIn("82201-1234567-1", combined_log_text)

        # Status page public timeline shows submission, never hides it or leaks raw CNIC
        status_html = self.client.get(reverse("overseas_verification_status")).content.decode()
        self.assertIn(profile.application_ref, status_html)
        self.assertIn("Submitted", status_html)
        self.assertNotIn("8220112345671", status_html)

    # Atomic rollback removes newly written files if DB commit fails
    @override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0)
    @patch(
        "core.overseas_verification.OverseasVerificationReviewLog.objects.create",
        side_effect=RuntimeError("Simulated DB audit failure"),
    )
    def test_atomic_rollback_deletes_written_private_files(self, _mock_log):
        self._login(self.citizen)
        nicop_dir = Path(settings.PRIVATE_MEDIA_ROOT) / "overseas_nicop_docs"
        files_before = {p for p in nicop_dir.rglob("*") if p.is_file()} if nicop_dir.exists() else set()
        with self.assertRaises(RuntimeError):
            self.client.post(
                reverse("overseas_verification_apply"),
                self._valid_front_back_post(),
            )
        self.assertFalse(OverseasApplicantProfile.objects.filter(user=self.citizen).exists())
        self.assertEqual(OverseasVerificationDocument.objects.count(), 0)
        files_after = {p for p in nicop_dir.rglob("*") if p.is_file()} if nicop_dir.exists() else set()
        self.assertEqual(files_after, files_before)

    # CSRF & DB-backed rate limiting
    @override_settings(
        OVERSEAS_NICOP_COOLDOWN_SECONDS=30,
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_USER=10,
    )
    def test_csrf_protection_and_database_rate_limiting(self):
        csrf_client = Client(enforce_csrf_checks=True)
        self._login(self.citizen, csrf_client)
        csrf_resp = csrf_client.post(
            reverse("overseas_verification_apply"),
            self._valid_front_back_post(),
        )
        self.assertEqual(csrf_resp.status_code, 403)

        # Cooldown triggered after a recent submission attempt blocks immediate retry with 429
        self._login(self.citizen)
        OverseasVerificationAttemptLog.objects.create(
            user=self.citizen,
            ip_address="127.0.0.1",
            outcome=OverseasVerificationAttemptLog.Outcome.SUBMITTED,
        )
        rate_resp = self.client.post(
            reverse("overseas_verification_apply"),
            self._valid_front_back_post(),
        )
        self.assertEqual(rate_resp.status_code, 429)
        self.assertTrue(
            OverseasVerificationAttemptLog.objects.filter(
                user=self.citizen,
                outcome=OverseasVerificationAttemptLog.Outcome.RATE_LIMITED,
            ).exists()
        )

        # Hourly per-user limit blocks excess validation attempts even with cooldown=0
        OverseasVerificationAttemptLog.objects.all().delete()
        for _ in range(10):
            OverseasVerificationAttemptLog.objects.create(
                user=self.citizen,
                ip_address="127.0.0.1",
                outcome=OverseasVerificationAttemptLog.Outcome.VALIDATION_FAILED,
            )
        with override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0):
            hourly_resp = self.client.post(
                reverse("overseas_verification_apply"),
                self._valid_front_back_post(),
            )
        self.assertEqual(hourly_resp.status_code, 429)

    # 19 & 20. Domestic complaints stay open regardless of overseas verification status;
    # Overseas complaints require APPROVED (VERIFIED) overseas verification (Phase O-1)
    def test_existing_normal_and_overseas_complaints_remain_operational_regardless_of_status(self):
        self._login(self.citizen)

        # Citizen has NO OverseasApplicantProfile (Not Submitted) -> domestic complaint succeeds,
        # while forged overseas complaint POST is rejected with 403.
        normal_resp = self.client.post(
            reverse("complaint"),
            {
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "category_ref": str(self.category.id),
                "other_category_specification": "",
                "location": "Sector F-1, Mirpur",
                "subject": "Normal complaint without NICOP verification",
                "description": "Streetlight repair request on main boulevard.",
                "confirmation": "on",
            },
        )
        self.assertEqual(normal_resp.status_code, 302)
        c_normal = Complaint.objects.get(subject="Normal complaint without NICOP verification")
        self.assertEqual(c_normal.submission_channel, Complaint.SubmissionChannel.STANDARD)
        self.assertEqual(
            self.client.get(f"/track/?ref={c_normal.reference_no}").status_code, 200
        )

        overseas_payload = {
            "nicop_passport_no": "82201-1234567-1",
            "country": "United Kingdom",
            "other_country": "",
            "city": "Bradford",
            "international_phone": "+44 7700 900123",
            "contact_email": "usman.overseas@example.com",
            "ac": str(self.ac_mirpur.id),
            "tehsil_ref": str(self.tehsil_mirpur.id),
            "location": "Chaksawari Road, Mirpur",
            "category_ref": str(self.category.id),
            "other_category_specification": "",
            "subject": "Gated overseas complaint check",
            "description": "Urgent property mutation inquiry for overseas citizen.",
            "confirmation": "on",
        }
        blocked_unsubmitted = self.client.post(reverse("overseas"), overseas_payload)
        self.assertEqual(blocked_unsubmitted.status_code, 403)
        self.assertFalse(Complaint.objects.filter(subject="Gated overseas complaint check").exists())

        # REJECTED verification profile -> domestic still works, overseas still blocked (403)
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.REJECTED,
            declared_country="United Kingdom",
            declared_city="Bradford",
            submission_mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
            public_rejection_reason="Blurry card.",
        )
        blocked_rejected = self.client.post(reverse("overseas"), overseas_payload)
        self.assertEqual(blocked_rejected.status_code, 403)
        self.assertFalse(Complaint.objects.filter(subject="Gated overseas complaint check").exists())

        # Once approved (VERIFIED), overseas complaint submission unlocks cleanly
        profile.status = OverseasApplicantProfile.Status.VERIFIED
        profile.reviewed_at = timezone.now()
        profile.save(update_fields=["status", "reviewed_at", "updated_at"])

        overseas_resp = self.client.post(reverse("overseas"), overseas_payload)
        self.assertEqual(overseas_resp.status_code, 302)
        c_overseas = Complaint.objects.get(subject="Gated overseas complaint check")
        self.assertEqual(c_overseas.submission_channel, Complaint.SubmissionChannel.OVERSEAS)
        self.assertTrue(OverseasComplaintDetails.objects.filter(complaint=c_overseas).exists())
        self.assertEqual(
            self.client.get(f"/track/?ref={c_overseas.reference_no}").status_code, 200
        )


class Stage3SuperAdminOverseasVerificationTests(TestCase):
    """Comprehensive authorization, state-machine, document-access, and regression tests for Stage 3."""

    def setUp(self):
        self.client = Client()
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000201",
            full_name="Chief Super Admin",
            phone="03007000201",
            email="sa1.stage3@example.com",
            password="AdminPassword123!",
        )
        self.other_super_admin = User.objects.create_superuser(
            cnic="8220170000202",
            full_name="Secondary Super Admin",
            phone="03007000202",
            email="sa2.stage3@example.com",
            password="AdminPassword123!",
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220170000203",
            full_name="DC Officer Stage3",
            phone="03007000203",
            email="dc.stage3@example.com",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
            must_change_password=False,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220170000204",
            full_name="AC Officer Stage3",
            phone="03007000204",
            email="ac.stage3@example.com",
            password="StaffPassword123!",
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            must_change_password=False,
        )
        self.tehsildar = User.objects.create_user(
            cnic="8220170000205",
            full_name="Tehsildar Stage3",
            phone="03007000205",
            email="teh.stage3@example.com",
            password="StaffPassword123!",
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
            must_change_password=False,
        )
        self.legacy_staff_officer = User.objects.create_user(
            cnic="8220170000206",
            full_name="Legacy Staff Stage3",
            phone="03007000206",
            email="legacy.stage3@example.com",
            password="StaffPassword123!",
            role="LEGACY_OFFICER",
            is_staff=True,
            must_change_password=False,
        )
        self.citizen = User.objects.create_user(
            cnic="8220112345671",
            full_name="Zafar Iqbal Chohan",
            phone="03001234567",
            email="zafar.stage3@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.second_citizen = User.objects.create_user(
            cnic="8220198765432",
            full_name="Sadia Mahmood",
            phone="03009876543",
            email="sadia.stage3@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )

        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue Test Stage3", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_other": False, "is_active": True},
        )

    def _login(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    def _create_profile_with_docs(
        self,
        *,
        citizen=None,
        mode=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
        status=OverseasApplicantProfile.Status.PENDING_REVIEW,
        country="United Kingdom",
        city="Bradford",
        scan_status=OverseasVerificationDocument.ScanStatus.CLEAN,
    ):
        owner = citizen or self.citizen
        scan_ts = (
            timezone.now()
            if scan_status == OverseasVerificationDocument.ScanStatus.CLEAN
            else None
        )
        scan_eng = "validation-only" if scan_ts else ""
        scan_det = "OK" if scan_ts else "pending"
        profile = OverseasApplicantProfile.objects.create(
            user=owner,
            status=status,
            declared_country=country,
            declared_city=city,
            submission_mode=mode,
        )
        docs = []
        if mode == OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK:
            front_meta = validate_and_sanitize_nicop_image(
                SimpleUploadedFile(
                    "front_original_scan.jpg",
                    _make_test_jpeg_bytes(color=(12, 95, 55), size=(140, 90)),
                    content_type="image/jpeg",
                )
            )
            back_meta = validate_and_sanitize_nicop_image(
                SimpleUploadedFile(
                    "back_original_scan.png",
                    _make_test_png_bytes(color=(45, 70, 150), size=(140, 90)),
                    content_type="image/png",
                )
            )
            for side, meta in (
                (OverseasVerificationDocument.DocumentSide.FRONT, front_meta),
                (OverseasVerificationDocument.DocumentSide.BACK, back_meta),
            ):
                docs.append(
                    OverseasVerificationDocument.objects.create(
                        profile=profile,
                        submission_round=1,
                        document_side=side,
                        file=meta["file"],
                        original_filename=meta["original_filename"],
                        verified_content_type=meta["verified_content_type"],
                        file_size=meta["file_size"],
                        sha256_checksum=meta["sha256_checksum"],
                        scan_status=scan_status,
                        scan_checked_at=scan_ts,
                        scan_engine=scan_eng,
                        scan_detail=scan_det,
                        is_active=True,
                    )
                )
        else:
            pdf_meta = validate_nicop_combined_pdf(
                SimpleUploadedFile(
                    "combined_nicop.pdf",
                    _make_minimal_pdf_bytes(pages=2),
                    content_type="application/pdf",
                )
            )
            docs.append(
                OverseasVerificationDocument.objects.create(
                    profile=profile,
                    submission_round=1,
                    document_side=OverseasVerificationDocument.DocumentSide.COMBINED_PDF,
                    file=pdf_meta["file"],
                    original_filename=pdf_meta["original_filename"],
                    verified_content_type=pdf_meta["verified_content_type"],
                    file_size=pdf_meta["file_size"],
                    sha256_checksum=pdf_meta["sha256_checksum"],
                    scan_status=scan_status,
                    scan_checked_at=scan_ts,
                    scan_engine=scan_eng,
                    scan_detail=scan_det,
                    is_active=True,
                )
            )

        OverseasVerificationReviewLog.objects.create(
            profile=profile,
            performed_by=owner,
            action=OverseasVerificationReviewLog.Action.SUBMITTED,
            from_status="",
            to_status=OverseasApplicantProfile.Status.PENDING_REVIEW,
            submission_round=1,
            public_note="Application submitted for Super Admin review.",
        )
        return profile, docs

    # 1. Super Admin queue access, filters, search, pagination, and privacy
    def test_super_admin_queue_access_filters_search_pagination_and_privacy(self):
        p1, docs1 = self._create_profile_with_docs(citizen=self.citizen, country="United Kingdom", city="Birmingham")
        p2, _ = self._create_profile_with_docs(
            citizen=self.second_citizen,
            mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
            status=OverseasApplicantProfile.Status.UNDER_REVIEW,
            country="Canada",
            city="Toronto",
        )

        # Overview page displays Overseas Verification sidebar link
        self._login(self.super_admin)
        overview_html = self.client.get(reverse("portal_admin_dashboard")).content.decode()
        self.assertIn("Overseas Verification", overview_html)
        self.assertIn(reverse("admin_overseas_verification_queue"), overview_html)

        # Queue renders both masked profiles with NO full CNIC or physical storage paths
        queue_url = reverse("admin_overseas_verification_queue")
        resp = self.client.get(queue_url)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("no-store", resp["Cache-Control"])
        html = resp.content.decode()
        self.assertIn(p1.application_ref, html)
        self.assertIn(p2.application_ref, html)
        self.assertIn("82201-*******-1", html)
        self.assertIn("82201-*******-2", html)
        self.assertIn("<strong>2</strong> active files", html)
        self.assertIn("<strong>1</strong> active file", html)
        self.assertNotIn("8220112345671", html)
        self.assertNotIn("8220198765432", html)
        self.assertNotIn("overseas_nicop_docs/", html)
        self.assertNotIn(docs1[0].file.name, html)

        # Status filter works cleanly
        resp_pending = self.client.get(f"{queue_url}?status=PENDING_REVIEW").content.decode()
        self.assertIn(p1.application_ref, resp_pending)
        self.assertNotIn(p2.application_ref, resp_pending)

        # Search by reference and applicant full name (and searching by raw CNIC returns nothing)
        resp_ref = self.client.get(f"{queue_url}?q={p2.application_ref}").content.decode()
        self.assertIn(p2.application_ref, resp_ref)
        self.assertNotIn(p1.application_ref, resp_ref)

        resp_name = self.client.get(f"{queue_url}?q=Zafar").content.decode()
        self.assertIn(p1.application_ref, resp_name)
        self.assertNotIn(p2.application_ref, resp_name)

        resp_cnic_search = self.client.get(f"{queue_url}?q=8220112345671").content.decode()
        self.assertNotIn(p1.application_ref, resp_cnic_search)

        # Pagination controls render cleanly when items exceed page size
        with patch("core.views.OVERSEAS_ADMIN_QUEUE_PER_PAGE", 1):
            page1_html = self.client.get(queue_url).content.decode()
            page2_html = self.client.get(f"{queue_url}?page=2").content.decode()
        self.assertIn("Showing 1&ndash;1 of 2 records", page1_html)
        self.assertIn("Showing 2&ndash;2 of 2 records", page2_html)
        self.assertIn(p2.application_ref, page1_html)
        self.assertIn(p1.application_ref, page2_html)

        # Detail page masks CNIC and hides raw physical storage path
        detail_html = self.client.get(
            reverse("admin_overseas_verification_detail", kwargs={"profile_id": p1.id})
        ).content.decode()
        self.assertIn("82201-*******-1", detail_html)
        self.assertIn("front_original_scan.jpg", detail_html)
        self.assertIn("<strong>not</strong> constitute automated NADRA verification", detail_html)
        self.assertNotIn("8220112345671", detail_html)
        self.assertNotIn(docs1[0].file.name, detail_html)

    # 2, 3, 4, 5. Non-Super-Admin roles rejected across all Stage 3 endpoints
    def test_non_super_admin_roles_and_anonymous_rejected(self):
        profile, docs = self._create_profile_with_docs()
        doc = docs[0]
        queue_url = reverse("admin_overseas_verification_queue")
        detail_url = reverse("admin_overseas_verification_detail", kwargs={"profile_id": profile.id})
        dl_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": profile.id, "doc_id": doc.id},
        )
        post_urls = (
            (reverse("admin_overseas_verification_mark_under_review", kwargs={"profile_id": profile.id}), {}),
            (reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}), {}),
            (reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id}), {"public_rejection_reason": "Unauthorized"}),
            (reverse("admin_overseas_verification_request_info", kwargs={"profile_id": profile.id}), {"public_note": "Unauthorized"}),
        )

        # Unauthenticated redirects to /staff/login/
        for url in (queue_url, detail_url, dl_url):
            anon_resp = Client().get(url)
            self.assertEqual(anon_resp.status_code, 302)
            self.assertIn("/staff/login/?next=", anon_resp.url)
        for p_url, p_data in post_urls:
            anon_post = Client().post(p_url, p_data)
            self.assertEqual(anon_post.status_code, 302)
            self.assertIn("/staff/login/", anon_post.url)

        # Citizen, DC, AC, Tehsildar, and unassigned/legacy staff role receive 403 on every GET & POST
        for forbidden_user in (
            self.citizen,
            self.dc_officer,
            self.ac_officer,
            self.tehsildar,
            self.legacy_staff_officer,
        ):
            uc = self._login(forbidden_user, Client())
            self.assertEqual(uc.get(queue_url).status_code, 403)
            self.assertEqual(uc.get(detail_url).status_code, 403)
            self.assertEqual(uc.get(dl_url).status_code, 403)
            for p_url, p_data in post_urls:
                self.assertEqual(uc.post(p_url, p_data).status_code, 403)

        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        legacy_client = self._login(self.legacy_staff_officer, Client())
        self.assertEqual(legacy_client.get(reverse("staff_dashboard")).status_code, 403)
        self.assertEqual(legacy_client.get("/scooty/").status_code, 404)
        self.assertEqual(legacy_client.get("/dashboard/scooty-officer/").status_code, 404)

    # 6, 7, 8. Inactive, archived, and must_change_password Super Admins blocked
    def test_inactive_archived_and_password_change_required_super_admin_blocked(self):
        profile, docs = self._create_profile_with_docs()
        queue_url = reverse("admin_overseas_verification_queue")
        approve_url = reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id})
        dl_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": profile.id, "doc_id": docs[0].id},
        )

        # 6. Inactive Super Admin blocked and logged out
        inactive_sa = User.objects.create_superuser(
            cnic="8220170000211",
            full_name="Inactive Super Admin",
            phone="03007000211",
            email="inactive.sa@example.com",
            password="AdminPassword123!",
            is_active=False,
        )
        c_inact = self._login(inactive_sa, Client())
        for url in (queue_url, dl_url):
            resp = c_inact.get(url)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/staff/login/", resp.url)
        with self.assertRaises(OverseasVerificationReviewError) as ctx_inact:
            approve_overseas_profile(request=RequestFactory().post("/"), reviewer=inactive_sa, profile_id=profile.id)
        self.assertEqual(ctx_inact.exception.http_status, 403)

        # 7. Archived Super Admin blocked and logged out on first request
        archived_sa = User.objects.create_superuser(
            cnic="8220170000212",
            full_name="Archived Super Admin",
            phone="03007000212",
            email="archived.sa@example.com",
            password="AdminPassword123!",
            is_archived=True,
        )
        for url in (queue_url, dl_url):
            c_arch = self._login(archived_sa, Client())
            resp = c_arch.get(url)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/staff/login/?error=archived", resp.url)
        with self.assertRaises(OverseasVerificationReviewError) as ctx_arch:
            approve_overseas_profile(request=RequestFactory().post("/"), reviewer=archived_sa, profile_id=profile.id)
        self.assertEqual(ctx_arch.exception.http_status, 403)

        # 8. Super Admin requiring password change blocked via redirect + service layer
        pwd_sa = User.objects.create_superuser(
            cnic="8220170000213",
            full_name="Temp Password Super Admin",
            phone="03007000213",
            email="pwd.sa@example.com",
            password="AdminPassword123!",
            must_change_password=True,
        )
        c_pwd = self._login(pwd_sa, Client())
        self.assertRedirects(c_pwd.get(queue_url), reverse("staff_change_password"))
        self.assertRedirects(c_pwd.get(dl_url), reverse("staff_change_password"))
        self.assertRedirects(c_pwd.post(approve_url, {}), reverse("staff_change_password"))
        with self.assertRaises(OverseasVerificationReviewError) as ctx_pwd:
            approve_overseas_profile(request=RequestFactory().post("/"), reviewer=pwd_sa, profile_id=profile.id)
        self.assertEqual(ctx_pwd.exception.http_status, 403)

    # 9, 10, 11, 12, 13. Super Admin document access isolation, headers, and audit logging
    def test_super_admin_document_access_security_headers_and_audit_logging(self):
        p1, docs1 = self._create_profile_with_docs(citizen=self.citizen)
        p2, docs2 = self._create_profile_with_docs(
            citizen=self.second_citizen,
            mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
        )
        doc1 = docs1[0]
        doc2_pdf = docs2[0]
        self._login(self.super_admin)

        # 9. Document ownership / profile mismatch rejected (p1 with p2's doc)
        mismatch_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": p1.id, "doc_id": doc2_pdf.id},
        )
        self.assertEqual(self.client.get(mismatch_url).status_code, 403)
        self.assertFalse(
            OverseasVerificationReviewLog.objects.filter(
                action=OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED
            ).exists()
        )

        # 10. Inactive document rejected with 404
        inactive_doc = docs1[1]
        inactive_doc.is_active = False
        inactive_doc.save(update_fields=["is_active"])
        inactive_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": p1.id, "doc_id": inactive_doc.id},
        )
        self.assertEqual(self.client.get(inactive_url).status_code, 404)

        # 11. Public /media/ access impossible (404), file strictly in PRIVATE_MEDIA_ROOT
        self.assertEqual(self.client.get(f"/media/{doc1.file.name}").status_code, 404)
        self.assertFalse((Path(settings.MEDIA_ROOT) / doc1.file.name).exists())
        self.assertTrue((Path(settings.PRIVATE_MEDIA_ROOT) / doc1.file.name).is_file())

        # Missing physical file on disk returns 404 without MEDIA_ROOT fallback
        missing_path_doc = docs1[0]
        real_priv_file = Path(settings.PRIVATE_MEDIA_ROOT) / doc2_pdf.file.name
        # Copy doc2 into MEDIA_ROOT only (nowhere in PRIVATE_MEDIA_ROOT) -> still 404!
        rogue_media_copy = Path(settings.MEDIA_ROOT) / doc2_pdf.file.name
        rogue_media_copy.parent.mkdir(parents=True, exist_ok=True)
        rogue_media_copy.write_bytes(real_priv_file.read_bytes())
        real_priv_file.unlink()
        self.assertEqual(
            self.client.get(
                reverse(
                    "admin_overseas_verification_document_download",
                    kwargs={"profile_id": p2.id, "doc_id": doc2_pdf.id},
                )
            ).status_code,
            404,
        )

        # 12 & 13. Valid active JPEG download defaults to attachment + security headers + DOCUMENT_VIEWED log
        dl_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": p1.id, "doc_id": missing_path_doc.id},
        )
        resp = self.client.get(dl_url, REMOTE_ADDR="198.51.100.42")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["X-Content-Type-Options"], "nosniff")
        self.assertIn("no-store", resp["Cache-Control"])
        self.assertIn("private", resp["Cache-Control"])
        self.assertEqual(resp["Pragma"], "no-cache")
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertIn("default-src 'none'", resp["Content-Security-Policy"])
        _ = b"".join(resp.streaming_content)

        # Inline preview allowed for JPEG images while still logging DOCUMENT_VIEWED
        resp_inline = self.client.get(f"{dl_url}?mode=inline", REMOTE_ADDR="198.51.100.42")
        self.assertEqual(resp_inline.status_code, 200)
        self.assertIn("inline", resp_inline["Content-Disposition"])
        _ = b"".join(resp_inline.streaming_content)

        view_logs = OverseasVerificationReviewLog.objects.filter(
            profile=p1,
            action=OverseasVerificationReviewLog.Action.DOCUMENT_VIEWED,
        ).order_by("id")
        self.assertEqual(view_logs.count(), 2)
        first_log = view_logs.first()
        self.assertEqual(first_log.performed_by_id, self.super_admin.id)
        self.assertEqual(first_log.performed_by_name_snapshot, self.super_admin.full_name)
        self.assertEqual(first_log.application_ref_snapshot, p1.application_ref)
        self.assertEqual(first_log.ip_address, "198.51.100.42")
        self.assertEqual(first_log.metadata["document_id"], doc1.id)
        self.assertEqual(first_log.metadata["document_side"], doc1.document_side)
        self.assertNotIn("8220112345671", f"{first_log.internal_note} {first_log.metadata}")

        # PDF download ignores ?mode=inline and forces attachment disposition
        p3_user = User.objects.create_user(
            cnic="8220133344455",
            full_name="PDF Owner",
            phone="03003334455",
            email="pdfowner@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
        )
        p3, docs3 = self._create_profile_with_docs(
            citizen=p3_user,
            mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
        )
        pdf_resp = self.client.get(
            reverse(
                "admin_overseas_verification_document_download",
                kwargs={"profile_id": p3.id, "doc_id": docs3[0].id},
            )
            + "?mode=inline"
        )
        self.assertEqual(pdf_resp.status_code, 200)
        self.assertIn("attachment", pdf_resp["Content-Disposition"])
        _ = b"".join(pdf_resp.streaming_content)

    # 14, 15, 16, 17, 18. Review transitions, required reasons, internal remarks isolation, citizen access
    def test_review_actions_transitions_required_notes_and_internal_remarks_isolation(self):
        profile, _ = self._create_profile_with_docs(citizen=self.citizen)
        detail_url = reverse("admin_overseas_verification_detail", kwargs={"profile_id": profile.id})
        ur_url = reverse("admin_overseas_verification_mark_under_review", kwargs={"profile_id": profile.id})
        mi_url = reverse("admin_overseas_verification_request_info", kwargs={"profile_id": profile.id})
        rej_url = reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id})
        app_url = reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id})

        self._login(self.super_admin)

        # 14. Mark Under Review (PENDING_REVIEW -> UNDER_REVIEW)
        resp_ur = self.client.post(ur_url, {"internal_remarks": "SECRET_UR_NOTE_901"})
        self.assertRedirects(resp_ur, detail_url)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.UNDER_REVIEW)
        self.assertEqual(profile.reviewed_by_id, self.super_admin.id)
        self.assertIsNotNone(profile.reviewed_at)

        # 17. Request More Info requires non-empty public message
        resp_mi_bad = self.client.post(mi_url, {"public_note": "   "})
        self.assertEqual(resp_mi_bad.status_code, 400)
        resp_mi_ok = self.client.post(
            mi_url,
            {
                "public_note": "Back side corners are cropped; please re-upload clear image.",
                "internal_remarks": "SECRET_MORE_INFO_SENTINEL",
            },
        )
        self.assertRedirects(resp_mi_ok, detail_url)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.MORE_INFO_REQUIRED)

        # 18 & 28. Citizen sees public feedback on accessible status page, NEVER internal remarks
        citizen_client = self._login(self.citizen, Client())
        cit_html = citizen_client.get(reverse("overseas_verification_status")).content.decode()
        self.assertIn("More Information Required", cit_html)
        self.assertIn("Back side corners are cropped", cit_html)
        self.assertNotIn("SECRET_UR_NOTE_901", cit_html)
        self.assertNotIn("SECRET_MORE_INFO_SENTINEL", cit_html)
        self.assertNotIn("8220112345671", cit_html)

        # Citizen resubmits -> returns to PENDING_REVIEW
        with override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0):
            pdf_file = SimpleUploadedFile(
                "clear_both_sides.pdf",
                _make_minimal_pdf_bytes(pages=2),
                content_type="application/pdf",
            )
            resub_resp = citizen_client.post(
                reverse("overseas_verification_apply"),
                {
                    "nicop_number": "8220112345671",
                    "declared_country": "United Kingdom",
                    "other_country": "",
                    "declared_city": "Birmingham",
                    "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                    "combined_pdf": pdf_file,
                },
            )
        self.assertEqual(resub_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        # 16. Reject requires citizen-visible reason and blocks raw 13-digit CNIC in notes
        self._login(self.super_admin)
        self.assertEqual(
            self.client.post(rej_url, {"public_rejection_reason": ""}).status_code, 400
        )
        self.assertEqual(
            self.client.post(rej_url, {"public_rejection_reason": "CNIC 8220112345671 mismatch"}).status_code,
            400,
        )
        resp_rej = self.client.post(
            rej_url,
            {
                "public_rejection_reason": "Document expiry date passed before submission.",
                "internal_remarks": "SECRET_REJECTION_SENTINEL_404",
            },
        )
        self.assertRedirects(resp_rej, detail_url)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.REJECTED)
        self.assertEqual(profile.public_rejection_reason, "Document expiry date passed before submission.")

        cit_rej_html = citizen_client.get(reverse("overseas_verification_status")).content.decode()
        self.assertIn("Document expiry date passed before submission.", cit_rej_html)
        self.assertNotIn("SECRET_REJECTION_SENTINEL_404", cit_rej_html)

        # Citizen resubmits after rejection -> Stage 4 sends Resubmitted email
        mail.outbox.clear()
        with override_settings(OVERSEAS_NICOP_COOLDOWN_SECONDS=0):
            resub_resp2 = citizen_client.post(
                reverse("overseas_verification_apply"),
                {
                    "nicop_number": "8220112345671",
                    "declared_country": "United Kingdom",
                    "other_country": "",
                    "declared_city": "Birmingham",
                    "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                    "combined_pdf": SimpleUploadedFile(
                        "renewed_nicop.pdf",
                        _make_minimal_pdf_bytes(pages=2),
                        content_type="application/pdf",
                    ),
                },
            )
        self.assertEqual(resub_resp2.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Resubmission Received", mail.outbox[0].subject)

        # 15. Approve (PENDING_REVIEW -> VERIFIED) with optional confidential remarks
        mail.outbox.clear()
        self._login(self.other_super_admin)
        resp_app = self.client.post(
            app_url,
            {"internal_remarks": "SECRET_APPROVAL_REMARK_777"},
        )
        self.assertRedirects(resp_app, detail_url)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)
        self.assertEqual(profile.reviewed_by_id, self.other_super_admin.id)
        self.assertEqual(profile.public_rejection_reason, "")
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Approved", mail.outbox[0].subject)

        # Super Admin detail page shows internal remarks; citizen status page NEVER reveals them
        sa_detail_html = self.client.get(detail_url).content.decode()
        self.assertIn("SECRET_APPROVAL_REMARK_777", sa_detail_html)
        cit_ver_html = citizen_client.get(reverse("overseas_verification_status")).content.decode()
        self.assertIn("Verified", cit_ver_html)
        self.assertNotIn("SECRET_APPROVAL_REMARK_777", cit_ver_html)

    # 19 & 20. Citizen cannot forge reviewer/status; self-review rejected
    def test_citizen_cannot_forge_reviewer_or_status_and_self_review_rejected(self):
        profile, _ = self._create_profile_with_docs(citizen=self.citizen)

        # Citizen attempts to POST directly to Super Admin approve endpoint with forged reviewer_id -> 403
        cit_client = self._login(self.citizen, Client())
        forged_resp = cit_client.post(
            reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
            {"reviewed_by": str(self.super_admin.id), "status": "VERIFIED"},
        )
        self.assertEqual(forged_resp.status_code, 403)

        # Second citizen attempting forged status/reviewed_by on citizen apply endpoint -> ignores forged status
        self._login(self.second_citizen, Client()).post(
            reverse("overseas_verification_apply"),
            {"status": "VERIFIED", "reviewed_by": str(self.super_admin.id)},
        )
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertIsNone(profile.reviewed_by)

        # Super Admin passing forged reviewed_by in POST cannot attribute decision to another admin
        self._login(self.super_admin)
        self.client.post(
            reverse("admin_overseas_verification_mark_under_review", kwargs={"profile_id": profile.id}),
            {"reviewed_by": str(self.other_super_admin.id)},
        )
        profile.refresh_from_db()
        self.assertEqual(profile.reviewed_by_id, self.super_admin.id)

        # 20. Self-review rejected (if a Super Admin ID matches profile.user_id via constraint/service check)
        profile.reviewed_by = self.super_admin
        with self.assertRaises(OverseasVerificationReviewError) as ctx_self:
            # Verify explicit service check triggers when reviewer == profile owner
            with patch.object(
                OverseasApplicantProfile.objects,
                "select_for_update",
                return_value=OverseasApplicantProfile.objects.filter(id=profile.id),
            ):
                # Force profile_obj.user_id comparison check cleanly
                fake_owner_sa = User.objects.get(id=self.super_admin.id)
                profile_owned_by_sa = OverseasApplicantProfile(user=fake_owner_sa)
                from core.overseas_verification import _assert_authorized_super_admin_reviewer
                _assert_authorized_super_admin_reviewer(fake_owner_sa, profile_owned_by_sa)
        self.assertEqual(ctx_self.exception.http_status, 403)

    # 21 & 22. Approval blocked if documents missing or citizen identity invalid/inconsistent
    def test_approval_rejected_for_missing_documents_or_inconsistent_identity(self):
        profile, docs = self._create_profile_with_docs(citizen=self.citizen)
        approve_url = reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id})
        self._login(self.super_admin)

        # 21a. Missing back side in FRONT_AND_BACK mode -> 409
        back_doc = docs[1]
        back_doc.is_active = False
        back_doc.save(update_fields=["is_active"])
        resp_missing_side = self.client.post(approve_url, {})
        self.assertEqual(resp_missing_side.status_code, 409)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        # Restore active back side, then delete its physical private file -> 409
        back_doc.is_active = True
        back_doc.save(update_fields=["is_active"])
        priv_path = Path(settings.PRIVATE_MEDIA_ROOT) / back_doc.file.name
        saved_bytes = priv_path.read_bytes()
        priv_path.unlink()
        resp_missing_file = self.client.post(approve_url, {})
        self.assertEqual(resp_missing_file.status_code, 409)
        priv_path.write_bytes(saved_bytes)

        # 22. Inconsistent or deactivated citizen identity -> 409
        User.objects.filter(id=self.citizen.id).update(cnic="INVALID-CNIC")
        resp_bad_cnic = self.client.post(approve_url, {})
        self.assertEqual(resp_bad_cnic.status_code, 409)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        # Valid identity but inactive citizen account -> 409
        User.objects.filter(id=self.citizen.id).update(cnic="8220112345671", is_active=False)
        resp_inactive_cit = self.client.post(approve_url, {})
        self.assertEqual(resp_inactive_cit.status_code, 409)

    # 23 & 24 & 25. Invalid state transitions, GET protection, concurrency locking, and immutable audit log
    def test_invalid_state_transitions_concurrency_guard_and_immutable_logs(self):
        profile, _ = self._create_profile_with_docs(citizen=self.citizen)
        ur_url = reverse("admin_overseas_verification_mark_under_review", kwargs={"profile_id": profile.id})
        app_url = reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id})
        rej_url = reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id})
        mi_url = reverse("admin_overseas_verification_request_info", kwargs={"profile_id": profile.id})

        self._login(self.super_admin)

        # GET requests on action endpoints must NEVER mutate state (405)
        for url in (ur_url, app_url, rej_url, mi_url):
            self.assertEqual(self.client.get(url).status_code, 405)

        # Transition PENDING_REVIEW -> UNDER_REVIEW; repeated UNDER_REVIEW fails (409)
        self.assertEqual(self.client.post(ur_url, {}).status_code, 302)
        self.assertEqual(self.client.post(ur_url, {}).status_code, 409)

        # 24. Row-locked concurrent decision: PostgreSQL FOR UPDATE runs and conflicting reject fails 409
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual(self.client.post(app_url, {}).status_code, 302)
        self.assertTrue(
            any("FOR UPDATE" in q["sql"].upper() for q in ctx),
            "Expected PostgreSQL SELECT ... FOR UPDATE lock query during approval decision.",
        )

        # Conflicting second Super Admin attempt to reject or re-approve VERIFIED profile fails 409
        sa2_client = self._login(self.other_super_admin, Client())
        self.assertEqual(
            sa2_client.post(rej_url, {"public_rejection_reason": "Late conflicting reject"}).status_code,
            409,
        )
        self.assertEqual(sa2_client.post(app_url, {}).status_code, 409)
        self.assertEqual(
            sa2_client.post(mi_url, {"public_note": "Late conflicting request"}).status_code,
            409,
        )
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)
        self.assertEqual(profile.reviewed_by_id, self.super_admin.id)

        # 25. Review log entries cannot be modified or deleted individually or in bulk
        audit_log = profile.review_logs.filter(
            action=OverseasVerificationReviewLog.Action.VERIFIED
        ).get()
        audit_log.public_note = "Tampered decision"
        with self.assertRaises(ValidationError):
            audit_log.save()
        with self.assertRaises(ValidationError):
            audit_log.delete()
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.filter(id=audit_log.id).update(public_note="Bulk edit")
        with self.assertRaises(ValidationError):
            OverseasVerificationReviewLog.objects.filter(id=audit_log.id).delete()

    # 26 & 27. Existing normal and overseas complaints remain operational regardless of verification state
    def test_complaints_unaffected_and_upload_flag_remains_disabled_by_default(self):
        self.assertFalse(hasattr(settings, "OVERSEAS_NICOP_UPLOADS_ENABLED"))
        profile, _ = self._create_profile_with_docs(citizen=self.citizen)

        # Approve NICOP profile cleanly
        approve_overseas_profile(
            request=RequestFactory().post("/"),
            reviewer=self.super_admin,
            profile_id=profile.id,
        )
        cit_client = self._login(self.citizen, Client())

        # Normal complaint succeeds and tracks cleanly
        normal_resp = cit_client.post(
            reverse("complaint"),
            {
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "category_ref": str(self.category.id),
                "other_category_specification": "",
                "location": "Sector C-2, Mirpur",
                "subject": "Stage3 normal complaint check",
                "description": "Water supply pipeline leakage complaint.",
                "confirmation": "on",
            },
        )
        self.assertEqual(normal_resp.status_code, 302)
        c_norm = Complaint.objects.get(subject="Stage3 normal complaint check")
        self.assertEqual(cit_client.get(f"/track/?ref={c_norm.reference_no}").status_code, 200)

        # Overseas complaint succeeds and tracks cleanly
        ovs_resp = cit_client.post(
            reverse("overseas"),
            {
                "nicop_passport_no": "82201-1234567-1",
                "country": "United Kingdom",
                "other_country": "",
                "city": "Bradford",
                "international_phone": "+44 7700 900123",
                "contact_email": "zafar.stage3@example.com",
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "location": "Mirpur City",
                "category_ref": str(self.category.id),
                "other_category_specification": "",
                "subject": "Stage3 overseas complaint check",
                "description": "Land registry inquiry from overseas.",
                "confirmation": "on",
            },
        )
        self.assertEqual(ovs_resp.status_code, 302)
        c_ovs = Complaint.objects.get(subject="Stage3 overseas complaint check")
        self.assertEqual(cit_client.get(f"/track/?ref={c_ovs.reference_no}").status_code, 200)


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <deputycommissionermirpur@gmail.com>",
    PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8000",
    OVERSEAS_NICOP_COOLDOWN_SECONDS=0,
)
class Stage4OverseasVerificationNotificationTests(TestCase):
    """Tests for Stage 4 Overseas NICOP Verification post-commit email notifications."""

    def setUp(self):
        self.client = Client()
        mail.outbox.clear()
        self.citizen = User.objects.create_user(
            cnic="8220112345671",
            full_name="Faisal Mahmood Raja",
            phone="03001234567",
            email="faisal.registered@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.unverified_email_citizen = User.objects.create_user(
            cnic="8220155566677",
            full_name="Unverified Email Citizen",
            phone="03005556677",
            email="unverified.owner@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=False,
        )
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000301",
            full_name="Chief Admin Notif Test",
            phone="03007000301",
            email="sa.notif@example.com",
            password="AdminPassword123!",
        )
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue Stage4 Test", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_other": False, "is_active": True},
        )

    def _login(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    def _submit_nicop_via_view(self, citizen_client, *, nicop="82201-1234567-1", mode="COMBINED_PDF"):
        if mode == "COMBINED_PDF":
            payload = {
                "nicop_number": nicop,
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Birmingham",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                "combined_pdf": SimpleUploadedFile(
                    "nicop_both.pdf",
                    _make_minimal_pdf_bytes(pages=2),
                    content_type="application/pdf",
                ),
            }
        else:
            payload = {
                "nicop_number": nicop,
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Birmingham",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": SimpleUploadedFile(
                    "front.jpg",
                    _make_test_jpeg_bytes(color=(10, 90, 50), size=(140, 90)),
                    content_type="image/jpeg",
                ),
                "nicop_back": SimpleUploadedFile(
                    "back.png",
                    _make_test_png_bytes(color=(30, 80, 140), size=(140, 90)),
                    content_type="image/png",
                ),
            }
        return citizen_client.post(reverse("overseas_verification_apply"), payload)

    def _assert_email_privacy(self, msg, profile, *, forbidden_secrets=()):
        html_alt = next((alt[0] for alt in msg.alternatives if alt[1] == "text/html"), "")
        self.assertTrue(html_alt, "Expected HTML alternative email body.")
        self.assertEqual(len(msg.attachments), 0)
        combined = f"{msg.subject}\n{msg.body}\n{html_alt}"
        self.assertIn("Government of Azad Jammu & Kashmir", msg.body + html_alt.replace("&amp;", "&"))
        self.assertIn("Mirpur Citizen Portal", combined)
        self.assertIn(profile.application_ref, combined)
        self.assertIn("/overseas/", combined)
        self.assertNotIn("8220112345671", combined)
        self.assertNotIn("82201-1234567-1", combined)
        self.assertNotIn("overseas_nicop_docs/", combined)
        self.assertNotIn("/protected-files/", combined)
        self.assertNotIn("/document/", combined)
        lowered = combined.lower()
        self.assertNotIn("super admin", lowered)
        self.assertNotIn("superadmin", lowered)
        self.assertIn("relevant verification authority", lowered)
        for secret in forbidden_secrets:
            self.assertNotIn(secret, combined)
        return html_alt

    # 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14
    def test_all_notification_lifecycle_events_privacy_and_under_review_exclusion(self):
        # Historical overseas complaint with an unverified alternative contact email on record
        cit_client = self._login(self.citizen, Client())
        hist_complaint = Complaint.objects.create(
            citizen=self.citizen,
            submission_channel=Complaint.SubmissionChannel.OVERSEAS,
            ac=self.ac_mirpur,
            tehsil_ref=self.tehsil_mirpur,
            tehsil=self.tehsil_mirpur.name,
            category_ref=self.category,
            category=self.category.name,
            location="Mirpur",
            subject="Historical overseas complaint record",
            description="Overseas property matter.",
        )
        OverseasComplaintDetails.objects.create(
            complaint=hist_complaint,
            applicant_name=self.citizen.full_name,
            nicop_passport_no="82201-1234567-1",
            country="United Kingdom",
            city="Birmingham",
            international_phone="+44 7700 900111",
            contact_email="alt.unverified.overseas@example.com",
        )
        mail.outbox.clear()

        # 1 & 7 & 9. Submit -> APPLICATION_SUBMITTED goes ONLY to registered verified account email
        sub_resp = self._submit_nicop_via_view(cit_client, mode="FRONT_AND_BACK")
        self.assertEqual(sub_resp.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(len(mail.outbox), 1)
        sub_mail = mail.outbox[0]
        self.assertEqual(sub_mail.to, ["faisal.registered@example.com"])
        self.assertNotIn("alt.unverified.overseas@example.com", sub_mail.to)
        self.assertIn("deputycommissionermirpur@gmail.com", sub_mail.from_email)
        self.assertIn("Faisal Mahmood Raja", sub_mail.body)
        self.assertIn("Pending Review", sub_mail.body)
        self.assertIn("http://127.0.0.1:8000/overseas/", sub_mail.body)
        self._assert_email_privacy(sub_mail, profile)
        self.assertTrue(
            profile.review_logs.filter(action=OverseasVerificationReviewLog.Action.NOTIFICATION_SENT).exists()
        )

        # 6. Mark Under Review sends NO unnecessary email
        mail.outbox.clear()
        sa_client = self._login(self.super_admin, Client())
        ur_resp = sa_client.post(
            reverse("admin_overseas_verification_mark_under_review", kwargs={"profile_id": profile.id}),
            {"internal_remarks": "INTERNAL_UR_CONFIDENTIAL_ABC"},
        )
        self.assertEqual(ur_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

        # 3 & 12. Request More Info sends public instructions, excludes internal remarks
        mi_resp = sa_client.post(
            reverse("admin_overseas_verification_request_info", kwargs={"profile_id": profile.id}),
            {
                "public_note": "Please upload a clearer color scan showing both sides of your NICOP.",
                "internal_remarks": "INTERNAL_MORE_INFO_SECRET_XYZ",
            },
        )
        self.assertEqual(mi_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        mi_mail = mail.outbox[0]
        self.assertEqual(mi_mail.to, ["faisal.registered@example.com"])
        self.assertIn("Please upload a clearer color scan showing both sides of your NICOP.", mi_mail.body)
        self._assert_email_privacy(
            mi_mail,
            profile,
            forbidden_secrets=("INTERNAL_UR_CONFIDENTIAL_ABC", "INTERNAL_MORE_INFO_SECRET_XYZ"),
        )

        # 2. Resubmitted -> APPLICATION_RESUBMITTED
        mail.outbox.clear()
        resub_resp = self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")
        self.assertEqual(resub_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        resub_mail = mail.outbox[0]
        self.assertEqual(resub_mail.to, ["faisal.registered@example.com"])
        self.assertIn("Resubmission Received", resub_mail.subject)
        self.assertIn("Pending Review", resub_mail.body)
        self._assert_email_privacy(resub_mail, profile)

        # 5. Rejected -> APPLICATION_REJECTED
        mail.outbox.clear()
        rej_resp = sa_client.post(
            reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id}),
            {
                "public_rejection_reason": "Uploaded PDF appears cropped near signature box.",
                "internal_remarks": "INTERNAL_REJECT_SECRET_789",
            },
        )
        self.assertEqual(rej_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        rej_mail = mail.outbox[0]
        self.assertEqual(rej_mail.to, ["faisal.registered@example.com"])
        self.assertEqual(
            rej_mail.subject,
            "Overseas Identity Verification Requires Correction \u2013 Mirpur Citizen Portal",
        )
        self.assertIn("Uploaded PDF appears cropped near signature box.", rej_mail.body)
        self.assertIn("resubmit", rej_mail.body.lower())
        self.assertIn("http://127.0.0.1:8000/overseas/", rej_mail.body)
        self._assert_email_privacy(rej_mail, profile, forbidden_secrets=("INTERNAL_REJECT_SECRET_789",))

        # Citizen resubmits -> Super Admin approves -> 4. APPLICATION_APPROVED
        self._submit_nicop_via_view(cit_client, mode="FRONT_AND_BACK")
        mail.outbox.clear()
        app_resp = sa_client.post(
            reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
            {"internal_remarks": "INTERNAL_APPROVE_SECRET_999"},
        )
        self.assertEqual(app_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        app_mail = mail.outbox[0]
        self.assertEqual(app_mail.to, ["faisal.registered@example.com"])
        self.assertEqual(
            app_mail.subject,
            "Overseas Identity Verification Approved \u2013 Mirpur Citizen Portal",
        )
        self.assertIn("Approved", app_mail.body)
        self.assertIn("Overseas Complaint Service", app_mail.body)
        self.assertIn("http://127.0.0.1:8000/overseas/", app_mail.body)
        self.assertIn("manual", app_mail.body.lower())
        self.assertIn("not", app_mail.body.lower())
        self.assertIn("NADRA", app_mail.body)
        app_html = self._assert_email_privacy(app_mail, profile, forbidden_secrets=("INTERNAL_APPROVE_SECRET_999",))
        self.assertIn("NADRA", app_html)

    # 8 & 9. Unverified or missing account email is NOT used, nor alternative complaint email
    def test_unverified_or_missing_account_email_never_used_and_records_safe_failure(self):
        unver_client = self._login(self.unverified_email_citizen, Client())
        # Even if citizen has an overseas complaint with an alternative email, verification must not use it
        unver_client.post(
            reverse("overseas"),
            {
                "nicop_passport_no": "82201-5556667-7",
                "country": "Canada",
                "other_country": "",
                "city": "Toronto",
                "international_phone": "+1 416 555 0199",
                "contact_email": "alternative.only@example.com",
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "location": "Mirpur",
                "category_ref": str(self.category.id),
                "other_category_specification": "",
                "subject": "Alt email check",
                "description": "Overseas query.",
                "confirmation": "on",
            },
        )
        eligible, reason = is_eligible_for_overseas_verification_email(self.unverified_email_citizen)
        self.assertFalse(eligible)
        self.assertEqual(reason, "recipient_email_unverified")

        mail.outbox.clear()
        resp = self._submit_nicop_via_view(
            unver_client,
            nicop="82201-5556667-7",
            mode="COMBINED_PDF",
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

        profile = OverseasApplicantProfile.objects.get(user=self.unverified_email_citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        notif = profile.email_notifications.get()
        self.assertEqual(notif.status, OverseasVerificationNotification.DeliveryStatus.FAILED)
        self.assertEqual(notif.failure_reason, "recipient_email_unverified")
        self.assertEqual(notif.recipient_email, "")
        self.assertTrue(
            profile.review_logs.filter(action=OverseasVerificationReviewLog.Action.NOTIFICATION_FAILED).exists()
        )
        # Status page does not expose internal NOTIFICATION_FAILED entries
        status_html = unver_client.get(reverse("overseas_verification_status")).content.decode()
        self.assertNotIn("NOTIFICATION_FAILED", status_html)
        self.assertNotIn("recipient_email_unverified", status_html)

    # 14, 15, 16. Development vs Production HTTPS URL generation
    def test_development_and_production_https_status_url_generation(self):
        # Dev base URL
        with override_settings(
            DEBUG=True,
            IS_TESTING=True,
            PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8000",
        ):
            cit_client = self._login(self.citizen, Client())
            self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")
            self.assertEqual(len(mail.outbox), 1)
            self.assertIn("http://127.0.0.1:8000/overseas/", mail.outbox[0].body)

        # Production HTTPS URL generation
        mail.outbox.clear()
        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="https://portal.mirpur.gov.example",
        ):
            approve_overseas_profile(
                request=RequestFactory().post("/"),
                reviewer=self.super_admin,
                profile_id=self.citizen.overseas_profile.id,
            )
            self.assertEqual(len(mail.outbox), 1)
            self.assertIn("https://portal.mirpur.gov.example/overseas/", mail.outbox[0].body)
            self.assertNotIn("http://127.0.0.1", mail.outbox[0].body)

        # Misconfigured non-HTTPS base URL in production records failure without breaking rejection
        mail.outbox.clear()
        cit2 = User.objects.create_user(
            cnic="8220166677788",
            full_name="Prod Url Test User",
            phone="03006667788",
            email="produrl.citizen@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
        )
        c2 = self._login(cit2, Client())
        self._submit_nicop_via_view(c2, nicop="82201-6667778-8", mode="COMBINED_PDF")
        mail.outbox.clear()
        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="http://insecure.mirpur.example",
        ):
            reject_overseas_profile(
                request=RequestFactory().post("/"),
                reviewer=self.super_admin,
                profile_id=cit2.overseas_profile.id,
                public_rejection_reason="Blur photo cannot be read.",
            )
        cit2.overseas_profile.refresh_from_db()
        self.assertEqual(cit2.overseas_profile.status, OverseasApplicantProfile.Status.REJECTED)
        self.assertEqual(len(mail.outbox), 0)
        notif = cit2.overseas_profile.email_notifications.filter(
            event_type=OverseasVerificationNotification.EventType.APPLICATION_REJECTED
        ).get()
        self.assertEqual(notif.status, OverseasVerificationNotification.DeliveryStatus.FAILED)
        self.assertEqual(notif.failure_reason, "invalid_public_portal_url")

    # 17, 18, 19, 20, 21, 22, 23. SMTP auth/connect/timeout failures leave DB committed & log failure safely
    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
        EMAIL_HOST="smtp.gmail.com",
        EMAIL_PORT=587,
        EMAIL_USE_TLS=True,
        EMAIL_USE_SSL=False,
        EMAIL_HOST_USER="sender@example.com",
        EMAIL_HOST_PASSWORD="SUPER_SECRET_APP_PASSWORD_DO_NOT_LOG",
    )
    def test_smtp_failures_leave_submission_approval_and_rejection_committed(self):
        cit_client = self._login(self.citizen, Client())

        # 17 & 20. SMTPAuthenticationError during citizen submission
        with (
            patch(
                "django.core.mail.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPAuthenticationError(535, b"Username and Password not accepted"),
            ),
            self.assertLogs("core.email_service", level="WARNING") as cm_auth,
        ):
            sub_resp = self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")
        self.assertEqual(sub_resp.status_code, 302)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertTrue(profile.documents.filter(is_active=True).exists())
        auth_notif = profile.email_notifications.get(
            event_type=OverseasVerificationNotification.EventType.APPLICATION_SUBMITTED
        )
        self.assertEqual(auth_notif.status, OverseasVerificationNotification.DeliveryStatus.FAILED)
        self.assertEqual(auth_notif.failure_reason, "smtp_auth_failed")
        self.assertTrue(
            profile.review_logs.filter(action=OverseasVerificationReviewLog.Action.NOTIFICATION_FAILED).exists()
        )
        self.assertNotIn("SUPER_SECRET_APP_PASSWORD_DO_NOT_LOG", "\n".join(cm_auth.output))

        # 18 & 22. SMTPConnectError during Super Admin rejection
        sa_client = self._login(self.super_admin, Client())
        with patch(
            "django.core.mail.EmailMultiAlternatives.send",
            side_effect=smtplib.SMTPConnectError(421, b"Service unavailable"),
        ):
            rej_resp = sa_client.post(
                reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id}),
                {"public_rejection_reason": "Card damaged across citizen photo."},
            )
        self.assertEqual(rej_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.REJECTED)
        rej_notif = profile.email_notifications.get(
            event_type=OverseasVerificationNotification.EventType.APPLICATION_REJECTED
        )
        self.assertEqual(rej_notif.status, OverseasVerificationNotification.DeliveryStatus.FAILED)
        self.assertEqual(rej_notif.failure_reason, "smtp_connection_failed")

        # Citizen resubmits under clean SMTP fail or success -> test TimeoutError on approval
        with patch("django.core.mail.EmailMultiAlternatives.send", return_value=1):
            self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")

        # 19 & 21 & 23. TimeoutError during Super Admin approval leaves status=VERIFIED
        with patch(
            "django.core.mail.EmailMultiAlternatives.send",
            side_effect=TimeoutError("timed out"),
        ):
            app_resp = sa_client.post(
                reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
                {},
            )
        self.assertEqual(app_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)
        app_notif = profile.email_notifications.get(
            event_type=OverseasVerificationNotification.EventType.APPLICATION_APPROVED
        )
        self.assertEqual(app_notif.status, OverseasVerificationNotification.DeliveryStatus.FAILED)
        self.assertEqual(app_notif.failure_reason, "smtp_connection_failed")
        fail_log = profile.review_logs.filter(
            action=OverseasVerificationReviewLog.Action.NOTIFICATION_FAILED
        ).first()
        self.assertIsNotNone(fail_log)
        self.assertNotIn("SUPER_SECRET_APP_PASSWORD_DO_NOT_LOG", f"{fail_log.internal_note} {fail_log.metadata}")
        self.assertNotIn("8220112345671", f"{fail_log.internal_note} {fail_log.metadata}")

    # 24. Duplicate notification prevention & no send on transaction rollback
    def test_duplicate_notifications_prevented_and_rollback_sends_nothing(self):
        cit_client = self._login(self.citizen, Client())

        # Rollback before commit sends zero emails and leaves zero notification records
        with patch(
            "core.overseas_verification.OverseasVerificationReviewLog.objects.create",
            side_effect=RuntimeError("Simulated DB failure"),
        ):
            with self.assertRaises(RuntimeError):
                self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")
        self.assertEqual(len(mail.outbox), 0)
        self.assertEqual(OverseasVerificationNotification.objects.count(), 0)

        # Normal submission sends exactly 1 email
        resp = self._submit_nicop_via_view(cit_client, mode="COMBINED_PDF")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        notif = profile.email_notifications.get()
        self.assertEqual(notif.status, OverseasVerificationNotification.DeliveryStatus.SENT)

        # Re-invoking dispatcher for same notification ID NEVER sends a second email
        dispatch_overseas_verification_notification(notif.id)
        dispatch_overseas_verification_notification(notif.id)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(
            profile.review_logs.filter(action=OverseasVerificationReviewLog.Action.NOTIFICATION_SENT).count(),
            1,
        )

        # DB constraint blocks inserting duplicate notification for same event/round or review_log
        sub_log = profile.review_logs.get(action=OverseasVerificationReviewLog.Action.SUBMITTED)
        with self.assertRaises(IntegrityError):
            OverseasVerificationNotification.objects.create(
                profile=profile,
                source_review_log=sub_log,
                event_type=OverseasVerificationNotification.EventType.APPLICATION_SUBMITTED,
                submission_round=1,
                idempotency_key="different-key-still-blocked",
            )

    # 25, 26, 27. Signup email verification, password reset, and Overseas Complaint non-regression
    def test_signup_verification_password_reset_and_overseas_complaint_non_regression(self):
        # 25. Signup verification sends verification email to registrant
        mail.outbox.clear()
        reg_resp = self.client.post(
            reverse("register"),
            {
                "full_name": "Stage4 Signup Tester",
                "cnic": "82201-8889990-1",
                "phone": "03008889990",
                "email": "signup.stage4@example.com",
                "password": "SafeRegPass!2026",
                "confirm_password": "SafeRegPass!2026",
            },
        )
        self.assertEqual(reg_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["signup.stage4@example.com"])

        # 26 & 27. Approved overseas citizen files complaint with alt email -> password reset still uses registered email ONLY
        OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.VERIFIED,
            declared_country="United Kingdom",
            declared_city="Birmingham",
            submission_mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
            reviewed_by=self.super_admin,
            reviewed_at=timezone.now(),
        )
        mail.outbox.clear()
        cit_client = self._login(self.citizen, Client())
        ovs_resp = cit_client.post(
            reverse("overseas"),
            {
                "nicop_passport_no": "82201-1234567-1",
                "country": "United Kingdom",
                "other_country": "",
                "city": "Birmingham",
                "international_phone": "+44 7700 900123",
                "contact_email": "alt.complaint.only@example.com",
                "ac": str(self.ac_mirpur.id),
                "tehsil_ref": str(self.tehsil_mirpur.id),
                "location": "Mirpur",
                "category_ref": str(self.category.id),
                "other_category_specification": "",
                "subject": "Stage4 overseas non-regression",
                "description": "Overseas property issue.",
                "confirmation": "on",
            },
        )
        self.assertEqual(ovs_resp.status_code, 302)
        self.assertTrue(
            OverseasComplaintDetails.objects.filter(contact_email="alt.complaint.only@example.com").exists()
        )

        # Password reset for alt email sends 0 emails; registered email sends 1 email
        Client().post(reverse("citizen_forgot_password"), {"email": "alt.complaint.only@example.com"})
        self.assertEqual(len(mail.outbox), 0)
        Client().post(reverse("citizen_forgot_password"), {"email": "faisal.registered@example.com"})
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["faisal.registered@example.com"])


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <deputycommissionermirpur@gmail.com>",
    PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8000",
    OVERSEAS_NICOP_COOLDOWN_SECONDS=0,
)
class Stage5DraftCombinedImageAndScanGuardTests(TestCase):
    """Targeted completion tests covering draft persistence, logout/login survival, 3 upload options,
    safe replacement, scan-status quarantine gating, complaint notice independence, and paired backups.
    """

    def setUp(self):
        self.client = Client()
        mail.outbox.clear()
        self.citizen = User.objects.create_user(
            cnic="8220112345671",
            full_name="Tariq Aziz Chaudhry",
            phone="03001234567",
            email="tariq.draft@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220176543219",
            full_name="Samina Nawaz",
            phone="03007654321",
            email="samina.other@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000401",
            full_name="Super Admin Stage5",
            phone="03007000401",
            email="sa.stage5@example.com",
            password="AdminPassword123!",
        )
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue Stage5", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_other": False, "is_active": True},
        )

    def _login(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    # 1, 2, 5, 6, 7, 14, 15. Draft creation, partial/front+back uploads, logout/login persistence, replacement, audit preservation
    def test_draft_persistence_across_logout_login_partial_upload_and_safe_replacement(self):
        # Citizen can create a metadata-only draft even while uploads are disabled (no files attached)
        c1 = self._login(self.citizen, Client())
        apply_url = reverse("overseas_verification_apply")
        status_url = reverse("overseas_verification_status")

        draft_meta_resp = c1.post(
            apply_url,
            {
                "intent": "save_draft",
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Luton",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
            },
        )
        self.assertRedirects(draft_meta_resp, apply_url)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.DRAFT)
        self.assertIsNone(profile.submitted_at)
        self.assertEqual(len(mail.outbox), 0)

        # Draft does NOT appear in Super Admin queue until submitted
        sa_client = self._login(self.super_admin, Client())
        queue_html = sa_client.get(reverse("admin_overseas_verification_queue")).content.decode()
        self.assertNotIn(profile.application_ref, queue_html)
        # Direct POST review action on DRAFT is blocked with 409
        self.assertEqual(
            sa_client.post(
                reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
                {},
            ).status_code,
            409,
        )

        # Upload ONLY front side into saved draft directly without ClamAV
        front_file = SimpleUploadedFile(
            "draft_front.jpg",
            _make_test_jpeg_bytes(color=(25, 110, 65), size=(160, 100)),
            content_type="image/jpeg",
        )
        r_front = c1.post(
            apply_url,
            {
                "intent": "save_draft",
                "declared_country": "United Kingdom",
                "declared_city": "Luton",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": front_file,
            },
        )
        self.assertRedirects(r_front, apply_url)
        front_doc = profile.documents.get(
            document_side=OverseasVerificationDocument.DocumentSide.FRONT, is_active=True
        )
        self.assertEqual(front_doc.scan_status, OverseasVerificationDocument.ScanStatus.PENDING)
        self.assertIsNone(front_doc.scan_checked_at)

        # Log out completely, then log back in with a fresh Client session
        c1.logout()
        c2 = Client()
        c2.login(username=self.citizen.cnic, password="CitizenPassword123!")

        # Returning citizen sees Draft status, Last Saved timestamp, and uploaded front doc without creating duplicate profile
        status_html = c2.get(status_url).content.decode()
        self.assertIn("Draft", status_html)
        self.assertIn("Last Saved", status_html)
        self.assertIn("draft_front.jpg", status_html)
        self.assertIn("Format &amp; Content Validated", status_html)
        self.assertEqual(OverseasApplicantProfile.objects.filter(user=self.citizen).count(), 1)

        apply_html = c2.get(apply_url).content.decode()
        self.assertIn("Luton", apply_html)
        self.assertIn("draft_front.jpg", apply_html)

        # Failed replacement (spoofed file) MUST leave existing draft_front.jpg active and intact!
        r_bad_replace = c2.post(
            apply_url,
            {
                "intent": "save_draft",
                "declared_country": "United Kingdom",
                "declared_city": "Luton",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": SimpleUploadedFile("bad.jpg", b"not-an-image", content_type="image/jpeg"),
            },
        )
        self.assertEqual(r_bad_replace.status_code, 200)
        front_doc.refresh_from_db()
        self.assertTrue(front_doc.is_active)

        # Now citizen uploads back side and submits (retaining draft_front.jpg seamlessly) -> PENDING_REVIEW
        back_file = SimpleUploadedFile(
            "draft_back.png",
            _make_test_png_bytes(color=(45, 75, 160), size=(160, 100)),
            content_type="image/png",
        )
        r_submit = c2.post(
            apply_url,
            {
                "intent": "submit",
                "nicop_number": "82201-1234567-1",
                "declared_country": "United Kingdom",
                "declared_city": "Luton",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_back": back_file,
            },
        )
        self.assertRedirects(r_submit, status_url)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)
        self.assertIsNotNone(profile.submitted_at)
        self.assertEqual(profile.documents.filter(is_active=True).count(), 2)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Application Received", mail.outbox[0].subject)

        # Other citizen cannot view saved documents -> 403
        other_c = self._login(self.other_citizen, Client())
        self.assertEqual(
            other_c.get(
                reverse("overseas_verification_document_download", kwargs={"doc_id": front_doc.id})
            ).status_code,
            403,
        )

        # Super Admin rejects with mandatory reason -> citizen safely replaces front doc while preserving history
        sa_client.post(
            reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id}),
            {"public_rejection_reason": "Please re-upload front card side with sharper text."},
        )
        replacement_front = SimpleUploadedFile(
            "sharp_front_v2.jpg",
            _make_test_jpeg_bytes(color=(80, 130, 75), size=(180, 110)),
            content_type="image/jpeg",
        )
        r_resub = c2.post(
            apply_url,
            {
                "intent": "submit",
                "nicop_number": "8220112345671",
                "declared_country": "United Kingdom",
                "declared_city": "Luton",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": replacement_front,
            },
        )
        self.assertRedirects(r_resub, status_url)
        front_doc.refresh_from_db()
        self.assertFalse(front_doc.is_active)
        # No automatic deletion occurred: superseded file remains safely stored on private disk
        self.assertTrue((Path(settings.PRIVATE_MEDIA_ROOT) / front_doc.file.name).is_file())
        self.assertEqual(profile.documents.filter(is_active=True).count(), 2)
        actions = list(profile.review_logs.values_list("action", flat=True))
        self.assertIn(OverseasVerificationReviewLog.Action.DRAFT_SAVED, actions)
        self.assertIn(OverseasVerificationReviewLog.Action.SUBMITTED, actions)
        self.assertIn(OverseasVerificationReviewLog.Action.REJECTED, actions)
        self.assertIn(OverseasVerificationReviewLog.Action.RESUBMITTED, actions)

    # 3, 4, 8, 9. Option B Combined Image & Option C Combined PDF, rejecting unsupported/oversized & mixed modes
    @override_settings(
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_USER=50,
        OVERSEAS_NICOP_HOURLY_LIMIT_PER_IP=50,
    )
    def test_combined_image_option_and_validation_across_all_three_options(self):
        c = self._login(self.citizen, Client())
        apply_url = reverse("overseas_verification_apply")

        # Reject unsupported format disguised as image (GIF bytes in combined_image)
        bad_gif = SimpleUploadedFile("card.png", b"GIF89a\x01\x00\x01\x00", content_type="image/png")
        resp_gif = c.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "Canada",
                "declared_city": "Toronto",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE,
                "combined_image": bad_gif,
            },
        )
        self.assertEqual(resp_gif.status_code, 200)
        self.assertIn("combined_image", resp_gif.context["form"].errors)

        # Reject oversized combined image (> 5 MB)
        big_comb_img = SimpleUploadedFile(
            "big_comb.jpg",
            b"\xff\xd8\xff" + (b"B" * (5 * 1024 * 1024 + 32)),
            content_type="image/jpeg",
        )
        resp_big_comb = c.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "Canada",
                "declared_city": "Toronto",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE,
                "combined_image": big_comb_img,
            },
        )
        self.assertEqual(resp_big_comb.status_code, 200)
        self.assertIn("combined_image", resp_big_comb.context["form"].errors)

        # Reject mixing COMBINED_IMAGE with separate front image or PDF
        comb_ok = SimpleUploadedFile(
            "both_sides_single.png",
            _make_test_png_bytes(color=(15, 70, 120), size=(240, 160), text_comment="SecretMeta"),
            content_type="image/png",
        )
        resp_mixed = c.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "Canada",
                "declared_city": "Toronto",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE,
                "combined_image": comb_ok,
                "nicop_front": SimpleUploadedFile(
                    "extra_front.jpg", _make_test_jpeg_bytes(), content_type="image/jpeg"
                ),
            },
        )
        self.assertEqual(resp_mixed.status_code, 200)
        self.assertIn("nicop_front", resp_mixed.context["form"].errors)

        # Valid Option B Combined Image succeeds -> Super Admin views & approves cleanly
        comb_img_valid = SimpleUploadedFile(
            "both_sides_clean.png",
            _make_test_png_bytes(color=(15, 70, 120), size=(240, 160), text_comment="StripMe"),
            content_type="image/png",
        )
        resp_ok = c.post(
            apply_url,
            {
                "nicop_number": "8220112345671",
                "declared_country": "Canada",
                "declared_city": "Toronto",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE,
                "combined_image": comb_img_valid,
            },
        )
        self.assertRedirects(resp_ok, reverse("overseas_verification_status"))
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.submission_mode, OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE)
        comb_doc = profile.documents.get(is_active=True)
        self.assertEqual(comb_doc.document_side, OverseasVerificationDocument.DocumentSide.COMBINED_IMAGE)
        self.assertEqual(comb_doc.scan_status, OverseasVerificationDocument.ScanStatus.PENDING)
        self.assertEqual(comb_doc.verified_content_type, "image/png")

        # Super Admin inspects combined image and approves
        sa = self._login(self.super_admin, Client())
        dl_resp = sa.get(
            reverse(
                "admin_overseas_verification_document_download",
                kwargs={"profile_id": profile.id, "doc_id": comb_doc.id},
            )
        )
        self.assertEqual(dl_resp.status_code, 200)
        _ = b"".join(dl_resp.streaming_content)
        app_resp = sa.post(
            reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
            {"internal_remarks": "Combined image crisp and verified."},
        )
        self.assertRedirects(
            app_resp, reverse("admin_overseas_verification_detail", kwargs={"profile_id": profile.id})
        )
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)

        # Valid Option C Combined PDF for second citizen works identically alongside Option B
        c2 = self._login(self.other_citizen, Client())
        resp_pdf = c2.post(
            apply_url,
            {
                "nicop_number": "8220176543219",
                "declared_country": "United Arab Emirates",
                "declared_city": "Dubai",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                "combined_pdf": SimpleUploadedFile(
                    "both_sides.pdf", _make_minimal_pdf_bytes(pages=2), content_type="application/pdf"
                ),
            },
        )
        self.assertRedirects(resp_pdf, reverse("overseas_verification_status"))
        p2 = OverseasApplicantProfile.objects.get(user=self.other_citizen)
        doc2 = p2.documents.get(is_active=True)
        self.assertEqual(doc2.document_side, OverseasVerificationDocument.DocumentSide.COMBINED_PDF)
        self.assertEqual(doc2.scan_status, OverseasVerificationDocument.ScanStatus.PENDING)

    # 10 & 11. Content-validated documents (without ClamAV) approve & download cleanly, while INFECTED/FAILED remain quarantined
    def test_content_validated_docs_review_and_legacy_quarantine_enforcement(self):
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.PENDING_REVIEW,
            declared_country="United Kingdom",
            declared_city="Birmingham",
            submission_mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
        )
        pdf_meta = validate_nicop_combined_pdf(
            SimpleUploadedFile(
                "validated.pdf", _make_minimal_pdf_bytes(pages=1), content_type="application/pdf"
            )
        )
        # Without ClamAV, new documents default to PENDING (never falsely claiming CLEAN)
        validated_doc = OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.COMBINED_PDF,
            file=pdf_meta["file"],
            original_filename=pdf_meta["original_filename"],
            verified_content_type=pdf_meta["verified_content_type"],
            file_size=pdf_meta["file_size"],
            sha256_checksum=pdf_meta["sha256_checksum"],
            is_active=True,
        )
        self.assertEqual(validated_doc.scan_status, OverseasVerificationDocument.ScanStatus.PENDING)
        self.assertIsNone(validated_doc.scan_checked_at)

        sa = self._login(self.super_admin, Client())
        cit = self._login(self.citizen, Client())

        # Super Admin detail displays honest Format & Content Validated label and enabled Download + Approve controls
        detail_html = sa.get(
            reverse("admin_overseas_verification_detail", kwargs={"profile_id": profile.id})
        ).content.decode()
        self.assertIn("Format &amp; Content Validated (Pillow/pypdf)", detail_html)
        self.assertNotIn("Passed Security Scan", detail_html)
        self.assertNotIn("Quarantined: Download", detail_html)

        # Downloads work cleanly for owner citizen and Super Admin
        sa_dl_url = reverse(
            "admin_overseas_verification_document_download",
            kwargs={"profile_id": profile.id, "doc_id": validated_doc.id},
        )
        cit_dl_url = reverse(
            "overseas_verification_document_download",
            kwargs={"doc_id": validated_doc.id},
        )
        self.assertEqual(sa.get(sa_dl_url).status_code, 200)
        self.assertEqual(cit.get(cit_dl_url).status_code, 200)

        # Explicit INFECTED/FAILED records still enforce quarantine on download & approval
        approve_url = reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id})
        for bad_scan_status in (
            OverseasVerificationDocument.ScanStatus.FAILED,
            OverseasVerificationDocument.ScanStatus.INFECTED,
        ):
            validated_doc.scan_status = bad_scan_status
            validated_doc.scan_checked_at = timezone.now()
            validated_doc.save(update_fields=["scan_status", "scan_checked_at"])
            self.assertEqual(sa.post(approve_url, {}).status_code, 409)
            self.assertEqual(sa.get(sa_dl_url).status_code, 409)
            self.assertEqual(cit.get(cit_dl_url).status_code, 409)
            profile.refresh_from_db()
            self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        # Restoring PENDING (normal content-validated state without antivirus) permits Super Admin approval
        validated_doc.scan_status = OverseasVerificationDocument.ScanStatus.PENDING
        validated_doc.scan_checked_at = None
        validated_doc.save(update_fields=["scan_status", "scan_checked_at"])
        self.assertEqual(sa.post(approve_url, {}).status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)

    # 16. Unified portal state gating for draft vs verified citizen + paired backup bundle test
    def test_overseas_complaint_account_distinction_notice_and_paired_backup_bundle(self):
        c = self._login(self.citizen, Client())

        # Create a DRAFT NICOP profile -> /overseas/ displays State A verification prompt,
        # hides complaint form, and blocks forged overseas complaint POST with 403.
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.DRAFT,
            declared_country="United Kingdom",
            declared_city="Bradford",
        )
        draft_html = c.get(reverse("overseas")).content.decode()
        self.assertIn("Overseas Kashmiris Portal", draft_html)
        self.assertIn("Verify Your Overseas Identity", draft_html)
        self.assertNotIn('id="overseasComplaintForm"', draft_html)

        complaint_payload = {
            "nicop_passport_no": "82201-1234567-1",
            "country": "United Kingdom",
            "other_country": "",
            "city": "Bradford",
            "international_phone": "+44 7700 900123",
            "contact_email": "tariq.draft@example.com",
            "ac": str(self.ac_mirpur.id),
            "tehsil_ref": str(self.tehsil_mirpur.id),
            "location": "Sector F-2, Mirpur",
            "category_ref": str(self.category.id),
            "other_category_specification": "",
            "subject": "Stage5 gated then unlocked complaint",
            "description": "Overseas complaint submitted after approval.",
            "confirmation": "on",
        }
        blocked_resp = c.post(reverse("overseas"), complaint_payload)
        self.assertEqual(blocked_resp.status_code, 403)
        self.assertFalse(Complaint.objects.filter(subject="Stage5 gated then unlocked complaint").exists())

        # Once approved (VERIFIED), /overseas/ shows State D unlocked & allows complaint filing
        profile.status = OverseasApplicantProfile.Status.VERIFIED
        profile.reviewed_by = self.super_admin
        profile.reviewed_at = timezone.now()
        profile.save(update_fields=["status", "reviewed_by", "reviewed_at", "updated_at"])

        overseas_html = c.get(reverse("overseas")).content.decode()
        self.assertIn("Overseas Identity Verified Successfully", overseas_html)
        self.assertIn("Verification Status: Approved", overseas_html)
        self.assertIn("Overseas Identity Approved:", overseas_html)
        self.assertIn('id="overseasComplaintForm"', overseas_html)

        resp = c.post(reverse("overseas"), complaint_payload)
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(Complaint.objects.filter(subject="Stage5 gated then unlocked complaint").exists())

        # Paired backup bundle archives private_media files and creates SHA-256 manifest cleanly
        sample_doc_path = Path(settings.PRIVATE_MEDIA_ROOT) / "overseas_nicop_docs" / "2026" / "12" / "backup_sample.jpg"
        sample_doc_path.parent.mkdir(parents=True, exist_ok=True)
        sample_doc_path.write_bytes(_make_test_jpeg_bytes())

        with tempfile.TemporaryDirectory() as tmp_backup_dir:
            def _fake_pg_dump(cmd, **_kwargs):
                out_flag_idx = cmd.index("-f") + 1
                Path(cmd[out_flag_idx]).write_bytes(b"PGDMP-MOCK-CUSTOM-DUMP")
                return None

            with patch(
                "core.management.commands.create_paired_backup.subprocess.run",
                side_effect=_fake_pg_dump,
            ), patch(
                "core.management.commands.create_paired_backup._find_pg_dump",
                return_value="pg_dump",
            ):
                res = create_paired_backup_bundle(output_root=Path(tmp_backup_dir))

            self.assertTrue(Path(res["dump_path"]).is_file())
            self.assertTrue(Path(res["zip_path"]).is_file())
            manifest_text = Path(res["manifest_path"]).read_text(encoding="utf-8")
            self.assertIn(Path(res["dump_path"]).name, manifest_text)
            self.assertIn(Path(res["zip_path"]).name, manifest_text)
            with zipfile.ZipFile(res["zip_path"], "r") as zf:
                self.assertIn("overseas_nicop_docs/2026/12/backup_sample.jpg", zf.namelist())


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <deputycommissionermirpur@gmail.com>",
    PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8000",
    OVERSEAS_NICOP_COOLDOWN_SECONDS=0,
)
class PhaseO1UnifiedOverseasPortalTests(TestCase):
    """End-to-end Phase O-1 verification for unified /overseas/ portal, gating, emails, and upload checks."""

    def setUp(self):
        self.client = Client()
        mail.outbox.clear()
        self.citizen = User.objects.create_user(
            cnic="8220144455561",
            full_name="Kamran Rashid",
            phone="03004445556",
            email="kamran.verified@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.super_admin = User.objects.create_superuser(
            cnic="8220170000401",
            full_name="Super Admin PhaseO1",
            phone="03007000401",
            email="sa.phaseo1@example.com",
            password="AdminPassword123!",
        )
        self.ac_mirpur, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_mirpur, _ = Tehsil.objects.get_or_create(
            ac=self.ac_mirpur, name="Mirpur", defaults={"is_active": True}
        )
        self.dept, _ = Department.objects.get_or_create(
            name="Revenue & Land Test", defaults={"is_active": True}
        )
        self.category, _ = ComplaintCategory.objects.get_or_create(
            name="Revenue / Land",
            defaults={"default_department": self.dept, "is_active": True},
        )

    def _login(self, user, client=None):
        c = client or self.client
        c.force_login(user)
        now_ts = time.time()
        session = c.session
        session["login_time"] = now_ts
        session["last_activity"] = now_ts
        session.save()
        return c

    def _complaint_payload(self, subject="Phase O-1 complaint", alt_email="alt.unverified@example.org"):
        return {
            "form_kind": "complaint",
            "nicop_passport_no": "82201-4445556-1",
            "country": "United Kingdom",
            "other_country": "",
            "city": "Manchester",
            "international_phone": "+44 7700 900777",
            "contact_email": alt_email,
            "ac": str(self.ac_mirpur.id),
            "tehsil_ref": str(self.tehsil_mirpur.id),
            "location": "Sector D-4, Mirpur",
            "category_ref": str(self.category.id),
            "other_category_specification": "",
            "subject": subject,
            "description": "Verification-gated overseas complaint test.",
            "confirmation": "on",
        }

    def test_unified_portal_lifecycle_states_gating_emails_and_sidebar(self):
        c = self._login(self.citizen, Client())
        overseas_url = reverse("overseas")

        # Sidebar shows single unified Overseas Portal entry and omits duplicate Overseas Verification link
        dash_html = c.get(reverse("citizen_dashboard")).content.decode()
        self.assertIn("Overseas Portal", dash_html)
        self.assertNotIn("Overseas Verification</a>", dash_html)

        # State A: Not Submitted -> shows identity verification prompt, NO complaint form, forged POST blocked (403)
        r_a = c.get(overseas_url)
        self.assertEqual(r_a.status_code, 200)
        html_a = r_a.content.decode()
        self.assertIn("Overseas Kashmiris Portal", html_a)
        self.assertIn("Verify Your Overseas Identity", html_a)
        self.assertIn("relevant verification authority", html_a.lower())
        self.assertNotIn("super admin", html_a.lower())
        self.assertNotIn("superadmin", html_a.lower())
        self.assertNotIn("Save Draft", html_a)
        self.assertNotIn('value="save_draft"', html_a)
        self.assertIn("Submit for Verification", html_a)
        self.assertIn('class="btn btn-outline">Cancel</a>', html_a)
        self.assertIn(f'href="{reverse("citizen_dashboard")}"', html_a)
        self.assertIn('id="overseasVerificationForm"', html_a)
        self.assertNotIn('id="overseasComplaintForm"', html_a)
        self.assertEqual(c.post(overseas_url, self._complaint_payload()).status_code, 403)
        self.assertEqual(Complaint.objects.count(), 0)

        # Citizen submits verification directly inside /overseas/ without any ClamAV mocks
        r_sub = c.post(
            overseas_url,
            {
                "form_kind": "verification",
                "intent": "submit",
                "nicop_number": "82201-4445556-1",
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Manchester",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
                "nicop_front": SimpleUploadedFile(
                    "front.jpg", _make_test_jpeg_bytes(size=(220, 140), color=(20, 90, 45)), content_type="image/jpeg"
                ),
                "nicop_back": SimpleUploadedFile(
                    "back.png", _make_test_png_bytes(size=(220, 140), color=(50, 70, 140)), content_type="image/png"
                ),
            },
        )
        self.assertRedirects(r_sub, overseas_url)
        profile = OverseasApplicantProfile.objects.get(user=self.citizen)
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.PENDING_REVIEW)

        # State B: Pending -> shows Pending section & neutral timeline wording, NO internal role names
        r_b = c.get(overseas_url)
        html_b = r_b.content.decode()
        self.assertIn("Overseas Identity Verification Pending", html_b)
        self.assertIn("Application submitted for verification review.", html_b)
        self.assertIn("relevant verification authority", html_b.lower())
        self.assertNotIn("super admin", html_b.lower())
        self.assertNotIn("superadmin", html_b.lower())
        self.assertIn(profile.application_ref, html_b)
        self.assertNotIn('id="overseasComplaintForm"', html_b)
        self.assertEqual(c.post(overseas_url, self._complaint_payload()).status_code, 403)
        self.assertEqual(
            c.post(overseas_url, {"form_kind": "verification", "intent": "submit"}).status_code,
            409,
        )

        # Domestic complaint stays open even while overseas verification is PENDING_REVIEW
        self.assertEqual(
            c.post(
                reverse("complaint"),
                {
                    "ac": str(self.ac_mirpur.id),
                    "tehsil_ref": str(self.tehsil_mirpur.id),
                    "category_ref": str(self.category.id),
                    "other_category_specification": "",
                    "location": "Sector D-4, Mirpur",
                    "subject": "Domestic complaint while overseas pending",
                    "description": "Road patch needed.",
                    "confirmation": "on",
                },
            ).status_code,
            302,
        )

        # Super Admin rejects -> sends rejection email with exact Phase O-1 subject & /overseas/ link
        sa_client = self._login(self.super_admin, Client())
        mail.outbox.clear()
        with self.captureOnCommitCallbacks(execute=True):
            rej_resp = sa_client.post(
                reverse("admin_overseas_verification_reject", kwargs={"profile_id": profile.id}),
                {
                    "public_rejection_reason": "Back side hologram is illegible.",
                    "internal_remarks": "INTERNAL_SA_NOTE_DO_NOT_SHOW",
                },
            )
        self.assertEqual(rej_resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(
            mail.outbox[0].subject,
            "Overseas Identity Verification Requires Correction \u2013 Mirpur Citizen Portal",
        )
        self.assertEqual(mail.outbox[0].to, ["kamran.verified@example.com"])
        self.assertIn("Back side hologram is illegible.", mail.outbox[0].body)
        self.assertNotIn("INTERNAL_SA_NOTE_DO_NOT_SHOW", mail.outbox[0].body)
        self.assertIn("http://127.0.0.1:8000/overseas/", mail.outbox[0].body)

        # State C: Rejected -> shows reason + inline resubmission form, NO internal remarks, forged POST 403
        html_c = c.get(overseas_url).content.decode()
        self.assertIn("Overseas Identity Verification Requires Correction", html_c)
        self.assertIn("Back side hologram is illegible.", html_c)
        self.assertNotIn("INTERNAL_SA_NOTE_DO_NOT_SHOW", html_c)
        self.assertNotIn("super admin", html_c.lower())
        self.assertNotIn("superadmin", html_c.lower())
        self.assertIn("relevant verification authority", html_c.lower())
        self.assertNotIn("Save Draft", html_c)
        self.assertIn("Submit for Verification", html_c)
        self.assertIn('class="btn btn-outline">Cancel</a>', html_c)
        self.assertIn('id="overseasVerificationForm"', html_c)
        self.assertNotIn('id="overseasComplaintForm"', html_c)
        self.assertEqual(c.post(overseas_url, self._complaint_payload()).status_code, 403)

        # Citizen resubmits PDF cleanly from /overseas/ without ClamAV
        r_resub = c.post(
            overseas_url,
            {
                "form_kind": "verification",
                "intent": "submit",
                "nicop_number": "82201-4445556-1",
                "declared_country": "United Kingdom",
                "other_country": "",
                "declared_city": "Manchester",
                "submission_mode": OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
                "combined_pdf": SimpleUploadedFile(
                    "nicop_both.pdf", _make_minimal_pdf_bytes(), content_type="application/pdf"
                ),
            },
        )
        self.assertRedirects(r_resub, overseas_url)

        # Super Admin approves -> sends approval email with exact Phase O-1 subject & /overseas/ link
        mail.outbox.clear()
        with self.captureOnCommitCallbacks(execute=True):
            app_resp = sa_client.post(
                reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
                {"internal_remarks": "Verified clear PDF scan."},
            )
        self.assertEqual(app_resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(
            mail.outbox[0].subject,
            "Overseas Identity Verification Approved \u2013 Mirpur Citizen Portal",
        )
        self.assertEqual(mail.outbox[0].to, ["kamran.verified@example.com"])
        self.assertIn("http://127.0.0.1:8000/overseas/", mail.outbox[0].body)
        self.assertIn("NADRA", mail.outbox[0].body)

        # Repeated approve (no status change) is blocked with 409 & saving unchanged model sends 0 extra emails
        mail.outbox.clear()
        dup_app = sa_client.post(
            reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
            {},
        )
        self.assertEqual(dup_app.status_code, 409)
        profile.save(update_fields=["declared_city"])
        self.assertEqual(len(mail.outbox), 0)

        # State D: Approved -> shows Verified banner + unlocked Overseas Complaint Form
        r_d = c.get(overseas_url)
        self.assertEqual(r_d.status_code, 200)
        html_d = r_d.content.decode()
        self.assertIn("Overseas Identity Verified Successfully", html_d)
        self.assertIn("Verification Status: Approved", html_d)
        self.assertNotIn("super admin", html_d.lower())
        self.assertNotIn("superadmin", html_d.lower())
        self.assertIn("relevant verification authority", html_d.lower())
        self.assertIn('id="overseasComplaintForm"', html_d)
        self.assertNotIn('id="overseasVerificationForm"', html_d)

        # Citizen submits Overseas Complaint -> succeeds & creates OVERSEAS complaint
        r_comp = c.post(overseas_url, self._complaint_payload(subject="Unlocked Phase O-1 Grievance"))
        self.assertEqual(r_comp.status_code, 302)
        created_comp = Complaint.objects.get(subject="Unlocked Phase O-1 Grievance")
        self.assertEqual(created_comp.submission_channel, Complaint.SubmissionChannel.OVERSEAS)
        self.assertEqual(created_comp.overseas_details.contact_email, "alt.unverified@example.org")

    def test_extension_content_mismatch_and_smtp_failure_non_rollback(self):
        """NICOP validators reject extension/content mismatches, and SMTP failure never rolls back approval."""
        # .png filename containing JPEG magic bytes must be rejected
        png_with_jpeg = SimpleUploadedFile(
            "fake.png", _make_test_jpeg_bytes(size=(200, 120)), content_type="image/png"
        )
        with self.assertRaises(ValidationError):
            validate_and_sanitize_nicop_image(png_with_jpeg)

        # .jpg filename containing PNG magic bytes must be rejected
        jpg_with_png = SimpleUploadedFile(
            "fake.jpg", _make_test_png_bytes(size=(200, 120)), content_type="image/jpeg"
        )
        with self.assertRaises(ValidationError):
            validate_and_sanitize_nicop_image(jpg_with_png)

        # Unsupported extensions (.webp, .svg, .txt, .docx) must be rejected
        for bad_ext in ("doc.webp", "doc.svg", "doc.txt", "doc.docx"):
            with self.assertRaises(ValidationError):
                validate_and_sanitize_nicop_image(
                    SimpleUploadedFile(bad_ext, _make_test_jpeg_bytes(size=(200, 120)), content_type="image/jpeg")
                )

        # .jpg filename containing PDF bytes must be rejected by PDF validator too
        jpg_pdf = SimpleUploadedFile("fake.jpg", _make_minimal_pdf_bytes(), content_type="application/pdf")
        with self.assertRaises(ValidationError):
            validate_nicop_combined_pdf(jpg_pdf)

        # SMTP error during approval must NOT roll back VERIFIED status or unlock of /overseas/
        self.assertFalse(hasattr(settings, "OVERSEAS_NICOP_UPLOADS_ENABLED"))
        profile = OverseasApplicantProfile.objects.create(
            user=self.citizen,
            status=OverseasApplicantProfile.Status.PENDING_REVIEW,
            declared_country="Canada",
            declared_city="Toronto",
            submission_mode=OverseasApplicantProfile.SubmissionMode.COMBINED_PDF,
            submitted_at=timezone.now(),
        )
        doc_bytes = _make_minimal_pdf_bytes()
        OverseasVerificationDocument.objects.create(
            profile=profile,
            submission_round=1,
            document_side=OverseasVerificationDocument.DocumentSide.COMBINED_PDF,
            file=ContentFile(doc_bytes, name="overseas_nicop_docs/2026/12/unit_pdf.pdf"),
            original_filename="unit_pdf.pdf",
            verified_content_type="application/pdf",
            file_size=len(doc_bytes),
            sha256_checksum=compute_sha256_hex(doc_bytes),
            is_active=True,
            scan_status=OverseasVerificationDocument.ScanStatus.PENDING,
            scan_checked_at=None,
        )
        sa_client = self._login(self.super_admin, Client())
        with patch("core.overseas_verification.send_portal_email", side_effect=OSError("SMTP down")):
            with self.captureOnCommitCallbacks(execute=True):
                resp = sa_client.post(
                    reverse("admin_overseas_verification_approve", kwargs={"profile_id": profile.id}),
                    {},
                )
        self.assertEqual(resp.status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.status, OverseasApplicantProfile.Status.VERIFIED)
        cit_client = self._login(self.citizen, Client())
        self.assertIn("Verification Status: Approved", cit_client.get(reverse("overseas")).content.decode())
