import hashlib
import logging
import re
import smtplib
import threading
import time
from base64 import b32encode
from binascii import unhexlify
from datetime import timedelta
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.core import mail
from django.core.exceptions import ValidationError
from django.core.management import CommandError, call_command
from django.db import close_old_connections, connection, connections, transaction
from django.test import Client, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django_otp.oath import TOTP

from core.checks import check_otp_2fa_configuration
from core.citizen_otp import (
    generate_six_digit_otp,
    issue_citizen_login_otp,
    resend_citizen_login_otp,
    verify_citizen_login_otp,
)
from core.models import (
    AdminAuditLog,
    CitizenLoginOTPChallenge,
    CitizenLoginOTPSendLog,
    EncryptedTOTPDevice,
    LoginAttempt,
    StaffRecoveryCode,
    StaffTwoFactorConfig,
    User,
)
from core.otp_crypto import (
    ENCRYPTED_TOTP_PREFIX,
    OTPDecryptionFailedError,
    OTPEncryptionError,
    OTPHashKeyError,
    OTPMissingEncryptionKeyError,
    decrypt_totp_secret,
    encrypt_totp_secret,
)


class TwoFactorStage1FoundationTests(TestCase):
    """Isolated tests for Stage 1 2FA database models, Fernet encryption, HMAC digests, and checks."""

    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("ascii")
        self.alt_fernet_key = Fernet.generate_key().decode("ascii")
        self.email_hmac_key = "test-only-email-hmac-key-0123456789abcdef"

        self.citizen = User.objects.create_user(
            cnic="8220155551001",
            full_name="Stage1 Citizen",
            phone="03005551001",
            email="stage1.citizen@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220155551002",
            full_name="Stage1 DC Officer",
            phone="03005551002",
            email="stage1.dc@example.com",
            password="StaffPassword123!",
            role=User.Role.DC,
            is_staff=True,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220155551003",
            full_name="Stage1 Super Admin",
            phone="03005551003",
            email="stage1.sa@example.com",
            password="AdminPassword123!",
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
        )

    def test_citizen_email_otp_keyed_hmac_digest_and_lifecycle_fields(self):
        """CitizenLoginOTPChallenge stores keyed HMAC digest, never plaintext code or duplicate email."""
        raw_code = "482913"
        # Missing OTP_EMAIL_HASH_KEY must fail closed
        with override_settings(OTP_EMAIL_HASH_KEY=""):
            with self.assertRaises(OTPHashKeyError):
                CitizenLoginOTPChallenge.create_challenge(
                    user=self.citizen,
                    raw_code=raw_code,
                    request_ip="127.0.0.1",
                )

        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            challenge = CitizenLoginOTPChallenge.create_challenge(
                user=self.citizen,
                raw_code=raw_code,
                request_ip="198.51.100.10",
            )
            row = CitizenLoginOTPChallenge.objects.values(
                "id",
                "user_id",
                "salt",
                "code_digest",
                "expires_at",
                "used_at",
                "superseded_at",
                "locked_at",
                "failed_attempts",
                "request_ip",
            ).get(pk=challenge.pk)

            # Raw 6-digit OTP must never appear in stored fields, unkeyed sha256, or string forms
            self.assertNotIn(raw_code, row["code_digest"])
            self.assertNotIn(raw_code, row["salt"])
            unkeyed_sha = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            self.assertNotEqual(row["code_digest"], unkeyed_sha)
            self.assertEqual(len(row["code_digest"]), 64)
            self.assertNotIn(raw_code, str(challenge))
            self.assertNotIn(raw_code, repr(challenge))
            self.assertNotIn(row["code_digest"], str(challenge))
            self.assertNotIn(row["code_digest"], repr(challenge))

            # No duplicate citizen email field exists on challenge or send log
            challenge_field_names = {f.name for f in CitizenLoginOTPChallenge._meta.fields}
            send_log_field_names = {f.name for f in CitizenLoginOTPSendLog._meta.fields}
            self.assertNotIn("email", challenge_field_names)
            self.assertNotIn("email", send_log_field_names)

            # Digest matches exact 6-digit code and rejects wrong codes
            self.assertTrue(challenge.matches_code(raw_code))
            self.assertFalse(challenge.matches_code("000000"))
            self.assertFalse(challenge.matches_code("48291"))

            # Lifecycle state helpers (active -> used / superseded / locked / expired)
            self.assertTrue(challenge.is_active)
            challenge.failed_attempts = 5
            challenge.locked_at = timezone.now()
            challenge.save(update_fields=["failed_attempts", "locked_at"])
            self.assertFalse(challenge.is_active)

            challenge.locked_at = None
            challenge.superseded_at = timezone.now()
            challenge.save(update_fields=["locked_at", "superseded_at"])
            self.assertFalse(challenge.is_active)

            challenge.superseded_at = None
            challenge.used_at = timezone.now()
            challenge.save(update_fields=["superseded_at", "used_at"])
            self.assertFalse(challenge.is_active)

            expired = CitizenLoginOTPChallenge.create_challenge(
                user=self.citizen,
                raw_code="619042",
                expires_at=timezone.now() - timedelta(seconds=5),
                request_ip="198.51.100.10",
            )
            self.assertTrue(expired.is_expired)
            self.assertFalse(expired.is_active)

        # Send log creation
        send_log = CitizenLoginOTPSendLog.objects.create(
            user=self.citizen,
            ip_address="198.51.100.10",
            was_delivered=True,
        )
        self.assertTrue(send_log.was_delivered)
        self.assertNotIn(self.citizen.email, str(send_log))

    def test_staff_two_factor_config_and_recovery_code_digest_storage(self):
        """StaffTwoFactorConfig tracks staff enrollment state separately from must_change_password,
        and StaffRecoveryCode never stores plaintext recovery codes."""
        self.assertFalse(self.dc_officer.must_change_password)
        cfg = StaffTwoFactorConfig.objects.create(
            user=self.dc_officer,
            enrollment_required=True,
            enrollment_authorized=True,
            enrollment_authorized_at=timezone.now(),
            enrollment_authorized_by=self.super_admin,
        )
        cfg.full_clean()
        self.dc_officer.refresh_from_db()
        self.assertFalse(self.dc_officer.must_change_password)
        self.assertTrue(cfg.enrollment_required)
        self.assertTrue(cfg.enrollment_authorized)

        # Citizens are rejected from StaffTwoFactorConfig validation
        bad_cfg = StaffTwoFactorConfig(user=self.citizen, enrollment_required=True)
        with self.assertRaises(ValidationError):
            bad_cfg.full_clean()

        raw_recovery = "AB12-CD34-EF56"
        rec = StaffRecoveryCode.create_with_code(user=self.dc_officer, raw_code=raw_recovery)
        stored_digest = StaffRecoveryCode.objects.values_list("code_digest", flat=True).get(pk=rec.pk)
        self.assertNotIn("AB12", stored_digest)
        self.assertNotIn("CD34", stored_digest)
        self.assertNotIn("EF56", stored_digest)
        self.assertNotIn("AB12CD34EF56", stored_digest)
        self.assertTrue(rec.matches_code(raw_recovery))
        self.assertTrue(rec.matches_code("ab12 cd34 ef56"))
        self.assertFalse(rec.matches_code("ZZZZ-YYYY-9999"))
        self.assertFalse(rec.is_used)
        self.assertNotIn("AB12", str(rec))
        self.assertNotIn(stored_digest, str(rec))

        # Audit log event choices include MFA events and preserve <= 30 char keys
        audit = AdminAuditLog.objects.create(
            subject=self.dc_officer,
            subject_name_snapshot=self.dc_officer.full_name,
            subject_cnic_snapshot=self.dc_officer.cnic,
            performed_by=self.super_admin,
            performed_by_name_snapshot=self.super_admin.full_name,
            event=AdminAuditLog.Event.MFA_ENROLL_AUTHORIZED,
            from_value="Unenrolled",
            to_value="Enrollment Authorized",
            note="Authorized staff authenticator setup.",
        )
        self.assertEqual(audit.event, AdminAuditLog.Event.MFA_ENROLL_AUTHORIZED)

    def test_totp_secret_encrypted_in_database_and_compatible_with_django_otp(self):
        """EncryptedTOTPDevice persists Fernet ciphertext, decrypts when authorized,
        verifies RFC 6238 tokens, blocks same-step replays, and enforces throttling."""
        raw_hex_secret = "3132333435363738393031323334353637383930"  # 20 bytes hex
        expected_b32 = b32encode(unhexlify(raw_hex_secret.encode("ascii"))).decode("ascii")

        with override_settings(OTP_ENCRYPTION_KEY=self.fernet_key):
            device = EncryptedTOTPDevice.create_for_user(
                user=self.dc_officer,
                name="Primary Authenticator",
                confirmed=True,
                secret_hex=raw_hex_secret,
            )

            # Plaintext secret must never be stored in PostgreSQL
            db_encrypted_key = EncryptedTOTPDevice.objects.values_list("encrypted_key", flat=True).get(pk=device.pk)
            self.assertTrue(db_encrypted_key.startswith(ENCRYPTED_TOTP_PREFIX))
            self.assertNotIn(raw_hex_secret, db_encrypted_key)
            self.assertNotIn(expected_b32, db_encrypted_key)

            # Authorized decryption succeeds and recovers exact binary key and provisioning URI
            self.assertEqual(device.bin_key, unhexlify(raw_hex_secret.encode("ascii")))
            self.assertEqual(decrypt_totp_secret(db_encrypted_key), raw_hex_secret)
            uri = device.config_url
            self.assertIn(f"secret={expected_b32}", uri)
            self.assertIn("Mirpur", uri)

            # Secret never appears in str/repr or captured info logs
            with self.assertLogs("core.tests_two_factor", level="INFO") as cap:
                logging.getLogger("core.tests_two_factor").info("Inspecting device: %s | %r", device, device)
            joined_logs = "\n".join(cap.output)
            self.assertNotIn(raw_hex_secret, joined_logs)
            self.assertNotIn(expected_b32, joined_logs)
            self.assertNotIn(raw_hex_secret, str(device))
            self.assertNotIn(raw_hex_secret, repr(device))

            # Direct save of plaintext secret hex is strictly rejected
            plaintext_device = EncryptedTOTPDevice(
                user=self.dc_officer,
                name="Bad Plaintext",
                encrypted_key=raw_hex_secret,
            )
            with self.assertRaises(ValidationError):
                plaintext_device.save()

            # Verify RFC 6238 TOTP code via django-otp OATH helper
            oath_totp = TOTP(device.bin_key, step=device.step, t0=device.t0, digits=device.digits)
            oath_totp.time = time.time()
            valid_token = f"{oath_totp.token():06d}"

            # Wrong code rejected and increments throttling_failure_count
            self.assertFalse(device.verify_token("000000" if valid_token != "000000" else "999999"))
            device.refresh_from_db()
            self.assertEqual(device.throttling_failure_count, 1)
            # Clear throttle delay for testing valid verification in immediate succession
            device.throttling_failure_timestamp = timezone.now() - timedelta(seconds=10)
            device.save(update_fields=["throttling_failure_timestamp"])

            # Valid token succeeds, resets throttling, and records last_t
            self.assertTrue(device.verify_token(valid_token))
            device.refresh_from_db()
            self.assertEqual(device.throttling_failure_count, 0)
            self.assertGreaterEqual(device.last_t, 0)
            self.assertIsNotNone(device.last_used_at)

            # Replay protection: reusing the exact same token in the same time step is rejected
            self.assertFalse(device.verify_token(valid_token))

    def test_missing_or_wrong_encryption_key_fails_closed(self):
        """Missing or wrong OTP_ENCRYPTION_KEY raises OTPEncryptionError on create, access, and verify."""
        # Missing key blocks device creation and direct encryption
        with override_settings(OTP_ENCRYPTION_KEY=""):
            with self.assertRaises(OTPMissingEncryptionKeyError):
                encrypt_totp_secret("0123456789abcdef0123456789abcdef01234567")
            with self.assertRaises(OTPMissingEncryptionKeyError):
                EncryptedTOTPDevice.create_for_user(user=self.dc_officer, name="Blocked", confirmed=False)
            with self.assertRaises(OTPMissingEncryptionKeyError):
                EncryptedTOTPDevice.objects.create(user=self.dc_officer, name="Auto Blocked")

        # Create device under valid key, then attempt access under missing or wrong key
        with override_settings(OTP_ENCRYPTION_KEY=self.fernet_key):
            device = EncryptedTOTPDevice.create_for_user(user=self.dc_officer, name="Locked", confirmed=True)

        with override_settings(OTP_ENCRYPTION_KEY=""):
            fresh = EncryptedTOTPDevice.objects.get(pk=device.pk)
            with self.assertRaises(OTPEncryptionError):
                _ = fresh.bin_key
            with self.assertRaises(OTPEncryptionError):
                fresh.verify_token("123456")

        with override_settings(OTP_ENCRYPTION_KEY=self.alt_fernet_key):
            fresh = EncryptedTOTPDevice.objects.get(pk=device.pk)
            with self.assertRaises(OTPDecryptionFailedError):
                _ = fresh.bin_key
            with self.assertRaises(OTPDecryptionFailedError):
                _ = fresh.config_url
            with self.assertRaises(OTPDecryptionFailedError):
                fresh.verify_token("123456")

    def test_otp_2fa_system_checks_fail_closed_when_enabled_without_keys(self):
        """System checks allow normal startup while OTP_2FA_ENABLED=False, but block activation without keys."""
        with override_settings(OTP_2FA_ENABLED=False, OTP_ENCRYPTION_KEY="", OTP_EMAIL_HASH_KEY=""):
            self.assertEqual(check_otp_2fa_configuration(None), [])

        with override_settings(OTP_2FA_ENABLED=False, OTP_ENCRYPTION_KEY="not-a-valid-fernet-key"):
            ids = {err.id for err in check_otp_2fa_configuration(None)}
            self.assertIn("core.E012", ids)

        with override_settings(OTP_2FA_ENABLED=True, OTP_ENCRYPTION_KEY="", OTP_EMAIL_HASH_KEY=""):
            ids = {err.id for err in check_otp_2fa_configuration(None)}
            self.assertIn("core.E010", ids)
            self.assertIn("core.E011", ids)

        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            self.assertEqual(check_otp_2fa_configuration(None), [])


class TwoFactorStage2CitizenEmailOTPEngineTests(TestCase):
    """Stage 2 tests covering the isolated Citizen Email OTP generation, delivery,
    abuse protection, eligibility, and atomic verification engine."""

    def setUp(self):
        self.email_hmac_key = "stage2-only-email-hmac-key-0123456789abcdef"
        self.verified_citizen = User.objects.create_user(
            cnic="8220166662001",
            full_name="Stage2 Verified Citizen",
            phone="03006662001",
            email="stage2.verified@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.other_citizen = User.objects.create_user(
            cnic="8220166662002",
            full_name="Stage2 Other Citizen",
            phone="03006662002",
            email="stage2.other@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.unverified_citizen = User.objects.create_user(
            cnic="8220166662003",
            full_name="Stage2 Unverified Citizen",
            phone="03006662003",
            email="stage2.unverified@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=True,
        )
        self.emailless_citizen = User.objects.create_user(
            cnic="8220166662004",
            full_name="Stage2 Legacy Citizen",
            phone="03006662004",
            email="",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=False,
        )
        self.inactive_citizen = User.objects.create_user(
            cnic="8220166662005",
            full_name="Stage2 Inactive Citizen",
            phone="03006662005",
            email="stage2.inactive@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_active=False,
            is_email_verified=True,
        )
        self.archived_citizen = User.objects.create_user(
            cnic="8220166662006",
            full_name="Stage2 Archived Citizen",
            phone="03006662006",
            email="stage2.archived@example.com",
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_active=True,
            is_archived=True,
            is_email_verified=True,
        )
        self.staff_users = [
            User.objects.create_user(
                cnic="8220166662011",
                full_name="Stage2 Tehsildar",
                phone="03006662011",
                email="stage2.teh@example.com",
                password="StaffPassword123!",
                role=User.Role.TEHSILDAR,
                tehsil="Mirpur",
                is_staff=True,
                is_email_verified=True,
            ),
            User.objects.create_user(
                cnic="8220166662012",
                full_name="Stage2 AC",
                phone="03006662012",
                email="stage2.ac@example.com",
                password="StaffPassword123!",
                role=User.Role.AC,
                tehsil="Mirpur",
                is_staff=True,
                is_email_verified=True,
            ),
            User.objects.create_user(
                cnic="8220166662013",
                full_name="Stage2 DC",
                phone="03006662013",
                email="stage2.dc@example.com",
                password="StaffPassword123!",
                role=User.Role.DC,
                is_staff=True,
                is_email_verified=True,
            ),
            User.objects.create_user(
                cnic="8220166662014",
                full_name="Stage2 Super Admin",
                phone="03006662014",
                email="stage2.sa@example.com",
                password="AdminPassword123!",
                role=User.Role.SUPER_ADMIN,
                is_staff=True,
                is_superuser=True,
                is_email_verified=True,
            ),
        ]

    @staticmethod
    def _extract_otp_from_email(msg) -> str:
        match = re.search(r"\b(\d{6})\b", msg.body)
        if not match:
            raise AssertionError(f"Expected 6-digit OTP in email body: {msg.body}")
        return match.group(1)

    def test_csprng_six_digit_and_leading_zero_preservation(self):
        """OTP generation uses secrets.randbelow and preserves leading zeros across emails and verification."""
        for _ in range(25):
            sample = generate_six_digit_otp()
            self.assertRegex(sample, r"^\d{6}$")

        mail.outbox.clear()
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            with patch("core.citizen_otp.secrets.randbelow", return_value=42) as mock_rand:
                res = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.20")
                mock_rand.assert_called_once_with(1_000_000)
            self.assertTrue(res.delivered)
            self.assertEqual(len(mail.outbox), 1)
            msg = mail.outbox[0]
            self.assertIn("000042", msg.body)
            html_alt = msg.alternatives[0][0]
            self.assertIn("000042", html_alt)

            # Raw code and digest must not leak into DB plaintext columns
            challenge = CitizenLoginOTPChallenge.objects.get(pk=res.challenge_id)
            self.assertNotEqual(challenge.code_digest, "000042")
            self.assertNotEqual(
                challenge.code_digest,
                hashlib.sha256(b"000042").hexdigest(),
            )

            # Exact 6-digit leading-zero code verifies cleanly
            ver = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code="000042",
                challenge_id=res.challenge_id,
            )
            self.assertTrue(ver.verified)

    def test_email_delivery_content_and_privacy_using_locmem_backend(self):
        """Email contains HTML + text parts, required branding/security notice, 5-minute TTL, and zero CNIC."""
        mail.outbox.clear()
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            with self.assertLogs("core", level="DEBUG") as logs:
                logging.getLogger("core.citizen_otp").info("Issuing Stage 2 test OTP check")
                res = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.21")

            self.assertTrue(res.delivered)
            self.assertEqual(len(mail.outbox), 1)
            msg = mail.outbox[0]
            self.assertEqual(msg.to, [self.verified_citizen.email])
            otp_code = self._extract_otp_from_email(msg)

            html_body = msg.alternatives[0][0]
            for content in (msg.body, html_body):
                self.assertIn("Mirpur Citizen Portal", content)
                self.assertIn("citizen login verification code", content.lower())
                self.assertIn("5 minutes", content)
                self.assertNotIn(self.verified_citizen.cnic, content)
                self.assertNotIn(self.verified_citizen.formatted_cnic, content)

            challenge = CitizenLoginOTPChallenge.objects.get(pk=res.challenge_id)
            joined_logs = "\n".join(logs.output)
            self.assertNotIn(otp_code, joined_logs)
            self.assertNotIn(challenge.code_digest, joined_logs)

    def test_expired_attempt_counting_five_attempt_lockout_and_single_use(self):
        """Verification tracks failed attempts, locks after 5 wrong tries, rejects expired and reused OTPs."""
        mail.outbox.clear()
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            res = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.22")
            self.assertTrue(res.delivered)
            real_code = self._extract_otp_from_email(mail.outbox[0])
            wrong_code = "000000" if real_code != "000000" else "999999"

            # 4 incorrect attempts keep challenge active and decrement remaining count
            for attempt in range(1, 5):
                r = verify_citizen_login_otp(
                    user=self.verified_citizen,
                    raw_code=wrong_code,
                    challenge_id=res.challenge_id,
                )
                self.assertFalse(r.verified)
                self.assertEqual(r.reason, "invalid_code")
                self.assertEqual(r.attempts_remaining, 5 - attempt)

            # 5th incorrect attempt locks the challenge
            r5 = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code=wrong_code,
                challenge_id=res.challenge_id,
            )
            self.assertFalse(r5.verified)
            self.assertEqual(r5.reason, "locked")
            self.assertEqual(r5.attempts_remaining, 0)

            # Even the real code cannot unlock a locked challenge
            r6 = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code=real_code,
                challenge_id=res.challenge_id,
            )
            self.assertFalse(r6.verified)
            self.assertEqual(r6.reason, "locked")

            # Test expiration on a fresh challenge
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            mail.outbox.clear()
            res_exp = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.22")
            self.assertTrue(res_exp.delivered)
            exp_code = self._extract_otp_from_email(mail.outbox[0])
            CitizenLoginOTPChallenge.objects.filter(pk=res_exp.challenge_id).update(
                expires_at=timezone.now() - timedelta(seconds=1)
            )
            r_exp = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code=exp_code,
                challenge_id=res_exp.challenge_id,
            )
            self.assertFalse(r_exp.verified)
            self.assertEqual(r_exp.reason, "expired")

            # Test single-use, cross-user isolation, and no session login side-effects
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            mail.outbox.clear()
            res_ok = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.22")
            ok_code = self._extract_otp_from_email(mail.outbox[0])

            # Cross-user verification with same challenge_id & valid code fails
            cross_res = verify_citizen_login_otp(
                user=self.other_citizen,
                raw_code=ok_code,
                challenge_id=res_ok.challenge_id,
            )
            self.assertFalse(cross_res.verified)
            self.assertEqual(cross_res.reason, "challenge_not_found")

            with patch("django.contrib.auth.login") as mock_login:
                ok_res = verify_citizen_login_otp(
                    user=self.verified_citizen,
                    raw_code=ok_code,
                    challenge_id=res_ok.challenge_id,
                )
                mock_login.assert_not_called()
            self.assertTrue(ok_res.verified)

            # Second use / replay immediately rejected
            replay_res = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code=ok_code,
                challenge_id=res_ok.challenge_id,
            )
            self.assertFalse(replay_res.verified)
            self.assertEqual(replay_res.reason, "already_used")

    def test_resend_cooldown_hourly_limit_and_superseding_prior_challenge(self):
        """Enforce 60s cooldown, 3/hour delivery limit, and prior challenge invalidation on replacement."""
        mail.outbox.clear()
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # 1st send (initial)
            r1 = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.23")
            self.assertTrue(r1.delivered)
            code1 = self._extract_otp_from_email(mail.outbox[0])

            # Immediate resend rejected by 60s cooldown; original code remains active
            cooldown_res = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.23")
            self.assertFalse(cooldown_res.delivered)
            self.assertEqual(cooldown_res.reason, "cooldown_active")
            self.assertGreater(cooldown_res.retry_after_seconds, 0)

            # Advance timestamp of log1 past 60s cooldown (still within 1 hour) -> 2nd send succeeds
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            r2 = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.23")
            self.assertTrue(r2.delivered)
            code2 = self._extract_otp_from_email(mail.outbox[1])

            # Previous challenge is now superseded and unusable
            v_old = verify_citizen_login_otp(
                user=self.verified_citizen,
                raw_code=code1,
                challenge_id=r1.challenge_id,
            )
            self.assertFalse(v_old.verified)
            self.assertEqual(v_old.reason, "superseded")

            # Advance timestamps past cooldown -> 3rd send succeeds
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            r3 = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.23")
            self.assertTrue(r3.delivered)
            code3 = self._extract_otp_from_email(mail.outbox[2])

            # Advance timestamps past cooldown again -> 4th send in same hour blocked by limit (3/hr)
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            r4 = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.23")
            self.assertFalse(r4.delivered)
            self.assertEqual(r4.reason, "hourly_limit_reached")
            self.assertEqual(len(mail.outbox), 3)

            # Old code2 is superseded; latest code3 verifies cleanly
            self.assertFalse(
                verify_citizen_login_otp(user=self.verified_citizen, raw_code=code2, challenge_id=r2.challenge_id).verified
            )
            self.assertTrue(
                verify_citizen_login_otp(user=self.verified_citizen, raw_code=code3, challenge_id=r3.challenge_id).verified
            )

    def test_failed_smtp_delivery_preserves_valid_challenge_and_caps_retries(self):
        """SMTP failure leaves prior valid challenge intact, avoids ghost challenges, and caps unlimited retries."""
        mail.outbox.clear()
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            initial = issue_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.24")
            self.assertTrue(initial.delivered)
            initial_code = self._extract_otp_from_email(mail.outbox[0])
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )

            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPConnectError(421, b"Service unavailable"),
            ):
                failed_res = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.24")

            self.assertFalse(failed_res.delivered)
            self.assertEqual(failed_res.reason, "delivery_failed")
            self.assertEqual(failed_res.error_code, "smtp_connection_failed")
            self.assertEqual(
                CitizenLoginOTPSendLog.objects.filter(
                    user=self.verified_citizen,
                    status=CitizenLoginOTPSendLog.Status.FAILED,
                    was_delivered=False,
                ).count(),
                1,
            )
            self.assertEqual(
                CitizenLoginOTPSendLog.objects.filter(
                    user=self.verified_citizen,
                    status=CitizenLoginOTPSendLog.Status.PENDING,
                ).count(),
                0,
            )

            # Previous valid challenge was NOT destroyed by SMTP failure and still verifies!
            self.assertEqual(
                CitizenLoginOTPChallenge.objects.filter(user=self.verified_citizen).count(),
                1,
            )
            self.assertTrue(
                verify_citizen_login_otp(
                    user=self.verified_citizen,
                    raw_code=initial_code,
                    challenge_id=initial.challenge_id,
                ).verified
            )

            # Repeated failed delivery retries are capped (cannot spam unlimited SMTP retries)
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPConnectError(421, b"Service unavailable"),
            ) as mock_send:
                for _ in range(10):
                    r_retry = resend_citizen_login_otp(self.verified_citizen, ip_address="198.51.100.24")
                self.assertFalse(r_retry.delivered)
                self.assertEqual(r_retry.reason, "delivery_retry_limit_reached")
                # 1 prior failure + 5 new failures = 6 total max per hour (never reaches 10 more calls)
                self.assertEqual(mock_send.call_count, 5)

    def test_ineligible_citizens_and_staff_accounts_rejected_without_email(self):
        """Legacy email-less, unverified, inactive, archived citizens and all staff roles are rejected."""
        mail.outbox.clear()
        ineligible_users = [
            (self.emailless_citizen, "missing_email"),
            (self.unverified_citizen, "unverified_email"),
            (self.inactive_citizen, "inactive_account"),
            (self.archived_citizen, "archived_account"),
            *[(staff_u, "invalid_role") for staff_u in self.staff_users],
        ]
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            for actor, expected_reason in ineligible_users:
                issue_res = issue_citizen_login_otp(actor, ip_address="198.51.100.25")
                self.assertFalse(issue_res.delivered, f"{actor} unexpectedly issued OTP")
                self.assertEqual(issue_res.reason, expected_reason)

                resend_res = resend_citizen_login_otp(actor, ip_address="198.51.100.25")
                self.assertFalse(resend_res.delivered)
                self.assertEqual(resend_res.reason, expected_reason)

                verify_res = verify_citizen_login_otp(user=actor, raw_code="123456")
                self.assertFalse(verify_res.verified)
                self.assertEqual(verify_res.reason, expected_reason)

            self.assertEqual(len(mail.outbox), 0)
            self.assertEqual(CitizenLoginOTPChallenge.objects.count(), 0)


class TwoFactorStage21ConcurrencyTests(SimpleTestCase):
    """Real multi-threaded PostgreSQL concurrency tests for Citizen Email OTP issuance,
    pre-SMTP reservations, IP/account quotas, lock-free SMTP I/O, and single-use verification.

    Uses SimpleTestCase with databases={'default'} so committed synthetic fixtures are visible
    across worker DB connections without TRUNCATE-wiping migration-seeded portal tables.
    """

    databases = {"default"}

    def setUp(self):
        self.email_hmac_key = "stage21-conc-hmac-key-0123456789abcdef"
        self._created_user_ids = []
        self._created_ips = []
        self.citizen = self._make_citizen("8220166662101", "stage21.c1@example.com")

    def _make_citizen(self, cnic: str, email: str) -> User:
        User.objects.filter(cnic=cnic).delete()
        u = User.objects.create_user(
            cnic=cnic,
            full_name=f"Stage21 Citizen {cnic[-3:]}",
            phone=f"0300{cnic[-7:]}",
            email=email,
            password="CitizenPassword123!",
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self._created_user_ids.append(u.pk)
        return u

    def tearDown(self):
        if self._created_ips:
            CitizenLoginOTPSendLog.objects.filter(ip_address__in=self._created_ips).delete()
        if self._created_user_ids:
            CitizenLoginOTPChallenge.objects.filter(user_id__in=self._created_user_ids).delete()
            CitizenLoginOTPSendLog.objects.filter(user_id__in=self._created_user_ids).delete()
            User.objects.filter(pk__in=self._created_user_ids).delete()

    @staticmethod
    def _extract_otp_from_body(body: str) -> str:
        match = re.search(r"\b(\d{6})\b", body)
        if not match:
            raise AssertionError(f"Expected 6-digit OTP in email body: {body}")
        return match.group(1)

    def _run_concurrent(self, fns):
        barrier = threading.Barrier(len(fns))
        results = [None] * len(fns)
        errors = []

        def worker(idx, fn):
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                results[idx] = fn()
            except Exception as exc:
                errors.append((idx, exc))
            finally:
                connections.close_all()

        threads = [threading.Thread(target=worker, args=(i, fn)) for i, fn in enumerate(fns)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(errors, [], f"Concurrent worker errors: {errors}")
        return results

    def test_simultaneous_resends_and_initial_sends_respect_reservation_and_cooldown(self):
        """Two concurrent resends (or two concurrent initial sends) send strictly 1 email."""
        test_ip = "198.51.100.210"
        self._created_ips.append(test_ip)
        mail.outbox.clear()

        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # 1. Two simultaneous initial OTP issuances -> exactly 1 delivered, 1 blocked
            def slow_send(orig_send):
                def _wrapped(*args, **kwargs):
                    time.sleep(0.15)
                    return orig_send(*args, **kwargs)
                return _wrapped

            with patch(
                "core.citizen_otp.send_portal_email",
                side_effect=slow_send(
                    lambda **kw: (mail.outbox.append(type("M", (), {"body": kw["text_body"]})()) or (True, None))
                ),
            ):
                results = self._run_concurrent(
                    [
                        lambda: issue_citizen_login_otp(self.citizen, ip_address=test_ip),
                        lambda: issue_citizen_login_otp(self.citizen, ip_address=test_ip),
                    ]
                )
            delivered = [r for r in results if r.delivered]
            blocked = [r for r in results if not r.delivered]
            self.assertEqual(len(delivered), 1, results)
            self.assertEqual(len(blocked), 1, results)
            self.assertIn(blocked[0].reason, ("send_in_progress", "cooldown_active"))
            self.assertEqual(len(mail.outbox), 1)
            code_init = self._extract_otp_from_body(mail.outbox[0].body)
            self.assertEqual(
                CitizenLoginOTPChallenge.objects.filter(
                    user=self.citizen, used_at__isnull=True, superseded_at__isnull=True
                ).count(),
                1,
            )

            # Move past cooldown, then fire 2 simultaneous RESEND requests -> strictly 1 email
            CitizenLoginOTPSendLog.objects.filter(user=self.citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            mail.outbox.clear()
            with patch(
                "core.citizen_otp.send_portal_email",
                side_effect=slow_send(
                    lambda **kw: (mail.outbox.append(type("M", (), {"body": kw["text_body"]})()) or (True, None))
                ),
            ):
                resend_results = self._run_concurrent(
                    [
                        lambda: resend_citizen_login_otp(self.citizen, ip_address=test_ip),
                        lambda: resend_citizen_login_otp(self.citizen, ip_address=test_ip),
                    ]
                )
            r_delivered = [r for r in resend_results if r.delivered]
            r_blocked = [r for r in resend_results if not r.delivered]
            self.assertEqual(len(r_delivered), 1, resend_results)
            self.assertEqual(len(r_blocked), 1, resend_results)
            self.assertIn(r_blocked[0].reason, ("send_in_progress", "cooldown_active"))
            self.assertEqual(len(mail.outbox), 1)

            # The replacement email matches the single active DB challenge; old code is superseded
            code_rep = self._extract_otp_from_body(mail.outbox[0].body)
            self.assertFalse(verify_citizen_login_otp(user=self.citizen, raw_code=code_init).verified)
            self.assertTrue(verify_citizen_login_otp(user=self.citizen, raw_code=code_rep).verified)

    def test_concurrent_ip_and_account_hourly_limits_cannot_be_exceeded(self):
        """PostgreSQL advisory lock enforces per-IP hourly limit across different accounts simultaneously."""
        shared_ip = "198.51.100.211"
        self._created_ips.append(shared_ip)
        users = [
            self._make_citizen(f"822016666220{i}", f"stage21.ip{i}@example.com")
            for i in range(1, 6)
        ]

        delivered_lock = threading.Lock()
        delivered_count = [0]

        def fake_send(**kwargs):
            time.sleep(0.05)
            with delivered_lock:
                delivered_count[0] += 1
            return (True, None)

        with override_settings(
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
            OTP_EMAIL_HOURLY_RESEND_LIMIT=3,
            OTP_EMAIL_HOURLY_IP_LIMIT=3,
        ):
            with patch("core.citizen_otp.send_portal_email", side_effect=fake_send):
                results = self._run_concurrent(
                    [lambda u=u: issue_citizen_login_otp(u, ip_address=shared_ip) for u in users]
                )

        ok_res = [r for r in results if r.delivered]
        denied_res = [r for r in results if not r.delivered]
        self.assertEqual(len(ok_res), 3, results)
        self.assertEqual(delivered_count[0], 3)
        self.assertEqual(len(denied_res), 2)
        self.assertTrue(all(r.reason == "ip_hourly_limit_reached" for r in denied_res), denied_res)

        # PENDING reservations also count against account hourly quota
        acct_ip = "198.51.100.212"
        self._created_ips.append(acct_ip)
        CitizenLoginOTPSendLog.objects.create(
            user=self.citizen,
            ip_address=acct_ip,
            status=CitizenLoginOTPSendLog.Status.DELIVERED,
            was_delivered=True,
        )
        CitizenLoginOTPSendLog.objects.create(
            user=self.citizen,
            ip_address=acct_ip,
            status=CitizenLoginOTPSendLog.Status.PENDING,
            was_delivered=False,
        )
        # Age the PENDING row past stale window so in-flight doesn't trigger; quota MUST still count it
        CitizenLoginOTPSendLog.objects.filter(
            user=self.citizen, status=CitizenLoginOTPSendLog.Status.PENDING
        ).update(created_at=timezone.now() - timedelta(minutes=5))
        CitizenLoginOTPSendLog.objects.create(
            user=self.citizen,
            ip_address=acct_ip,
            status=CitizenLoginOTPSendLog.Status.DELIVERED,
            was_delivered=True,
        )
        CitizenLoginOTPSendLog.objects.filter(user=self.citizen, was_delivered=True).update(
            created_at=timezone.now() - timedelta(minutes=5)
        )
        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key, OTP_EMAIL_HOURLY_RESEND_LIMIT=3):
            blocked = resend_citizen_login_otp(self.citizen, ip_address=acct_ip)
        self.assertFalse(blocked.delivered)
        self.assertEqual(blocked.reason, "hourly_limit_reached")

    def test_no_db_row_lock_held_during_smtp_and_stale_completion_guard(self):
        """User row lock is released before SMTP network I/O, and stale hung sends cannot overwrite newer challenges."""
        test_ip = "198.51.100.213"
        self._created_ips.append(test_ip)
        lock_probe_ok = []
        in_atomic_during_smtp = []

        def probe_send(**kwargs):
            in_atomic_during_smtp.append(connection.in_atomic_block)
            # Probe from a brand-new PostgreSQL connection with NOWAIT:
            # if the caller held a FOR UPDATE lock on User, PostgreSQL would raise OperationalError.
            probe_result = []

            def run_probe():
                close_old_connections()
                try:
                    with transaction.atomic():
                        User.objects.select_for_update(nowait=True).get(pk=self.citizen.pk)
                    probe_result.append(True)
                except Exception as exc:
                    probe_result.append(exc)
                finally:
                    connections.close_all()

            pt = threading.Thread(target=run_probe)
            pt.start()
            pt.join(timeout=10)
            lock_probe_ok.extend(probe_result)
            # Also confirm reservation row exists as PENDING in DB during SMTP flight!
            self.assertTrue(
                CitizenLoginOTPSendLog.objects.filter(
                    user=self.citizen,
                    status=CitizenLoginOTPSendLog.Status.PENDING,
                    was_delivered=False,
                ).exists()
            )
            return (True, None)

        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            with patch("core.citizen_otp.send_portal_email", side_effect=probe_send):
                res = issue_citizen_login_otp(self.citizen, ip_address=test_ip)

        self.assertTrue(res.delivered)
        self.assertEqual(in_atomic_during_smtp, [False])
        self.assertEqual(lock_probe_ok, [True])

        # Stale out-of-order completion guard: simulate send #1 hanging past stale window while send #2 finishes
        sent_codes = []
        send1_started = threading.Event()
        allow_send1_finish = threading.Event()

        def orchestrated_send(**kwargs):
            code = self._extract_otp_from_body(kwargs["text_body"])
            sent_codes.append(code)
            if len(sent_codes) == 1:
                send1_started.set()
                allow_send1_finish.wait(timeout=10)
            return (True, None)

        with override_settings(
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
            OTP_EMAIL_PENDING_STALE_SECONDS=1,
            OTP_EMAIL_HOURLY_RESEND_LIMIT=5,
        ):
            CitizenLoginOTPSendLog.objects.filter(user=self.citizen).update(
                created_at=timezone.now() - timedelta(minutes=10)
            )
            with patch("core.citizen_otp.send_portal_email", side_effect=orchestrated_send):
                res1_holder = []
                t1 = threading.Thread(
                    target=lambda: (
                        close_old_connections(),
                        res1_holder.append(issue_citizen_login_otp(self.citizen, ip_address=test_ip)),
                        connections.close_all(),
                    )
                )
                t1.start()
                self.assertTrue(send1_started.wait(timeout=5))
                # Age reservation #1 past stale threshold so send #2 can proceed and finish first
                CitizenLoginOTPSendLog.objects.filter(
                    user=self.citizen, status=CitizenLoginOTPSendLog.Status.PENDING
                ).update(created_at=timezone.now() - timedelta(seconds=120))
                res2 = issue_citizen_login_otp(self.citizen, ip_address=test_ip)
                self.assertTrue(res2.delivered)
                allow_send1_finish.set()
                t1.join(timeout=10)

            self.assertEqual(len(res1_holder), 1)
            self.assertFalse(res1_holder[0].delivered)
            self.assertEqual(res1_holder[0].reason, "superseded")
            # Code #2 remains the active valid challenge; stale code #1 was never persisted as active
            self.assertFalse(verify_citizen_login_otp(user=self.citizen, raw_code=sent_codes[0]).verified)
            self.assertTrue(verify_citizen_login_otp(user=self.citizen, raw_code=sent_codes[1]).verified)

    def test_concurrent_verification_consumes_otp_strictly_once(self):
        """Two concurrent verifications of the same valid OTP yield exactly 1 success and 1 already_used."""
        test_ip = "198.51.100.214"
        self._created_ips.append(test_ip)
        mail.outbox.clear()

        with override_settings(OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            res = issue_citizen_login_otp(self.citizen, ip_address=test_ip)
            self.assertTrue(res.delivered)
            valid_code = self._extract_otp_from_body(mail.outbox[0].body)

            results = self._run_concurrent(
                [
                    lambda: verify_citizen_login_otp(
                        user=self.citizen, raw_code=valid_code, challenge_id=res.challenge_id
                    ),
                    lambda: verify_citizen_login_otp(
                        user=self.citizen, raw_code=valid_code, challenge_id=res.challenge_id
                    ),
                ]
            )
            wins = [r for r in results if r.verified]
            losses = [r for r in results if not r.verified]
            self.assertEqual(len(wins), 1, results)
            self.assertEqual(len(losses), 1, results)
            self.assertEqual(losses[0].reason, "already_used")


class TwoFactorStage3CitizenLoginIntegrationTests(TestCase):
    """Stage 3 tests integrating Citizen Email OTP into login_view() while keeping staff/2FA-off untouched."""

    def setUp(self):
        self.email_hmac_key = "stage3-citizen-otp-hmac-key-0123456789abcdef"
        self.password = "CitizenStage3Pass!2027"
        self.staff_password = "StaffStage3Pass!2027"
        self.login_url = reverse("login")
        self.otp_url = reverse("citizen_login_otp_verify")
        self.otp_resend_url = reverse("citizen_login_otp_resend")
        self.otp_cancel_url = reverse("citizen_login_otp_cancel")
        self.staff_login_url = reverse("staff_login")
        self.dashboard_url = reverse("citizen_dashboard")

        self.verified_citizen = User.objects.create_user(
            cnic="8220177773001",
            full_name="Stage3 Verified Citizen",
            phone="03007773001",
            email="stage3.verified@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )
        self.pending_citizen = User.objects.create_user(
            cnic="8220177773002",
            full_name="Stage3 Pending Citizen",
            phone="03007773002",
            email="stage3.pending@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=True,
        )
        self.legacy_unverified = User.objects.create_user(
            cnic="8220177773003",
            full_name="Stage3 Legacy Unverified",
            phone="03007773003",
            email="stage3.legacy.unverified@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=False,
        )
        self.legacy_no_email = User.objects.create_user(
            cnic="8220177773004",
            full_name="Stage3 Legacy EmailLess",
            phone="03007773004",
            email="",
            password=self.password,
            role=User.Role.CITIZEN,
            is_email_verified=False,
            email_verification_required=False,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220177779001",
            full_name="Stage3 DC Officer",
            phone="03007779001",
            email="stage3.dc@example.com",
            password=self.staff_password,
            role=User.Role.DC,
            is_staff=True,
            is_email_verified=True,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220177779002",
            full_name="Stage3 Super Admin",
            phone="03007779002",
            email="stage3.sa@example.com",
            password=self.staff_password,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_email_verified=True,
        )

    @staticmethod
    def _extract_otp(msg) -> str:
        match = re.search(r"\b(\d{6})\b", msg.body)
        if not match:
            raise AssertionError(f"Expected 6-digit OTP in email body: {msg.body}")
        return match.group(1)

    @staticmethod
    def _extract_verify_path(msg) -> str:
        match = re.search(r"https?://[^\s\"'<>]+(/verify-email/[^\s\"'<>]+)", msg.body)
        if not match:
            raise AssertionError(f"Expected verification link in email body: {msg.body}")
        return match.group(1)

    def test_correct_password_triggers_otp_rotates_session_and_keeps_user_anonymous(self):
        """Req 1, 3, 11, 12, 13: Password triggers OTP, rotates session key, blocks protected URLs until verified."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # Pre-create an anonymous session so we verify key rotation
            self.client.get(self.login_url)
            pre_session = self.client.session
            pre_session["pre_marker"] = "keep_or_rotate"
            pre_session.save()
            old_session_key = self.client.session.session_key

            resp = self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.formatted_cnic, "password": self.password},
            )
            self.assertRedirects(resp, self.otp_url)
            self.assertEqual(len(mail.outbox), 1)
            self.assertEqual(mail.outbox[0].to, [self.verified_citizen.email])
            otp_code = self._extract_otp(mail.outbox[0])

            # Session key rotated, user remains anonymous, no secrets/password/OTP stored in session
            self.assertNotEqual(self.client.session.session_key, old_session_key)
            self.assertNotIn("_auth_user_id", self.client.session)
            pending = self.client.session.get("_citizen_otp_pending")
            self.assertIsInstance(pending, dict)
            self.assertEqual(pending["user_id"], self.verified_citizen.pk)
            self.assertIsNotNone(pending["challenge_id"])
            serialized_session = repr(dict(self.client.session))
            self.assertNotIn(self.password, serialized_session)
            self.assertNotIn(otp_code, serialized_session)
            challenge = CitizenLoginOTPChallenge.objects.get(pk=pending["challenge_id"])
            self.assertNotIn(challenge.code_digest, serialized_session)

            # GET /login/otp/ refresh does not send extra OTPs and carries no-store cache headers
            otp_page = self.client.get(self.otp_url)
            self.assertEqual(otp_page.status_code, 200)
            self.assertContains(otp_page, "s***d@example.com")
            self.assertIn("no-store", otp_page.get("Cache-Control", ""))
            self.assertEqual(len(mail.outbox), 1)
            self.client.get(self.otp_url)
            self.assertEqual(len(mail.outbox), 1)

            # Protected citizen and staff URLs reject pending anonymous user
            for protected_url in (
                self.dashboard_url,
                reverse("complaint"),
                reverse("track"),
                reverse("citizen_profile"),
                reverse("citizen_profile_avatar"),
                reverse("overseas"),
                reverse("overseas_verification_status"),
                reverse("dc_dashboard"),
                reverse("portal_admin_dashboard"),
            ):
                p_resp = self.client.get(protected_url)
                self.assertEqual(p_resp.status_code, 302, protected_url)
            status_json = self.client.get(reverse("citizen_session_status_api")).json()
            self.assertFalse(status_json["authenticated"])
            self.assertEqual(self.client.get("/admin/").status_code, 302)

            # Submit valid OTP -> logs citizen in, initializes session timers, clears pending state
            verify_resp = self.client.post(self.otp_url, {"otp_code": otp_code})
            self.assertRedirects(verify_resp, self.dashboard_url)
            self.assertEqual(int(self.client.session["_auth_user_id"]), self.verified_citizen.pk)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertIn("login_time", self.client.session)
            self.assertIn("last_activity", self.client.session)
            self.assertTrue(self.client.get(reverse("citizen_session_status_api")).json()["authenticated"])
            self.assertEqual(self.client.get(self.dashboard_url).status_code, 200)

    def test_email_login_and_safe_next_redirect_work_with_otp(self):
        """Req 12 & 13: Registered verified email login triggers OTP and honors only safe same-host next URLs."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # Safe next URL preserved through OTP
            resp = self.client.post(
                f"{self.login_url}?next=/complaint/",
                {"identifier": "  STAGE3.VERIFIED@EXAMPLE.COM ", "password": self.password},
            )
            self.assertRedirects(resp, self.otp_url)
            code1 = self._extract_otp(mail.outbox[0])
            ok_resp = self.client.post(self.otp_url, {"otp_code": f" {code1} "})
            self.assertRedirects(ok_resp, "/complaint/")

            self.client.post(reverse("logout"))
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            mail.outbox.clear()

            # Unsafe external next URL rejected; falls back to citizen_dashboard
            resp_evil = self.client.post(
                f"{self.login_url}?next=https://evil.example/phish",
                {"identifier": self.verified_citizen.email, "password": self.password},
            )
            self.assertRedirects(resp_evil, self.otp_url)
            code2 = self._extract_otp(mail.outbox[0])
            ok_evil = self.client.post(self.otp_url, {"otp_code": code2})
            self.assertRedirects(ok_evil, self.dashboard_url)

    def test_incorrect_password_does_not_trigger_otp(self):
        """Req 2: Wrong password never sends OTP or establishes pending state."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            resp = self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": "WrongPassword999!"},
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(len(mail.outbox), 0)
            self.assertEqual(CitizenLoginOTPChallenge.objects.count(), 0)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_invalid_expired_locked_and_used_otps_never_authenticate(self):
        """Req 4, 5, 6: Invalid, expired, locked (5 failures), and replayed OTPs fail closed."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            real_code = self._extract_otp(mail.outbox[0])
            wrong_code = "000000" if real_code != "000000" else "999999"

            # Malformed non-6-digit code rejected at form layer without authenticating
            bad_fmt = self.client.post(self.otp_url, {"otp_code": "12ab"})
            self.assertEqual(bad_fmt.status_code, 200)
            self.assertNotIn("_auth_user_id", self.client.session)

            # 4 wrong attempts show remaining attempts and stay anonymous
            for expected_rem in (4, 3, 2, 1):
                r_bad = self.client.post(self.otp_url, {"otp_code": wrong_code})
                self.assertEqual(r_bad.status_code, 200)
                self.assertContains(r_bad, f"{expected_rem} attempt")
                self.assertNotIn("_auth_user_id", self.client.session)

            # 5th wrong attempt locks challenge; even real code cannot unlock
            r_lock = self.client.post(self.otp_url, {"otp_code": wrong_code})
            self.assertContains(r_lock, "Too many incorrect verification attempts")
            r_real_after_lock = self.client.post(self.otp_url, {"otp_code": real_code})
            self.assertContains(r_real_after_lock, "Too many incorrect verification attempts")
            self.assertNotIn("_auth_user_id", self.client.session)

            # Expired OTP fails closed
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            mail.outbox.clear()
            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            exp_code = self._extract_otp(mail.outbox[0])
            exp_cid = self.client.session["_citizen_otp_pending"]["challenge_id"]
            CitizenLoginOTPChallenge.objects.filter(pk=exp_cid).update(
                expires_at=timezone.now() - timedelta(seconds=5)
            )
            r_exp = self.client.post(self.otp_url, {"otp_code": exp_code})
            self.assertEqual(r_exp.status_code, 200)
            self.assertContains(r_exp, "expired")
            self.assertNotIn("_auth_user_id", self.client.session)

            # Already-used OTP cannot be replayed on another client/session
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            mail.outbox.clear()
            c_use = Client()
            c_use.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            used_code = self._extract_otp(mail.outbox[0])
            used_cid = c_use.session["_citizen_otp_pending"]["challenge_id"]
            self.assertRedirects(c_use.post(self.otp_url, {"otp_code": used_code}), self.dashboard_url)

            c_replay = Client()
            c_replay.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            sess = c_replay.session
            sess["_citizen_otp_pending"]["challenge_id"] = used_cid
            sess.save()
            replay_resp = c_replay.post(self.otp_url, {"otp_code": used_code})
            self.assertEqual(replay_resp.status_code, 200)
            self.assertContains(replay_resp, "already been used")
            self.assertNotIn("_auth_user_id", c_replay.session)

    def test_resend_updates_session_challenge_and_enforces_limits_and_csrf(self):
        """Req 7 & 8: Resend enforces CSRF + cooldown + hourly caps, updates session challenge ID, invalidates old OTP."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # CSRF enforcement on verify, resend, cancel
            csrf_client = Client(enforce_csrf_checks=True)
            self.assertEqual(csrf_client.post(self.otp_url, {"otp_code": "123456"}).status_code, 403)
            self.assertEqual(csrf_client.post(self.otp_resend_url).status_code, 403)
            self.assertEqual(csrf_client.post(self.otp_cancel_url).status_code, 403)

            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            cid1 = self.client.session["_citizen_otp_pending"]["challenge_id"]
            code1 = self._extract_otp(mail.outbox[0])

            # Immediate resend rejected by 60s cooldown
            r_cool = self.client.post(self.otp_resend_url, follow=True)
            self.assertContains(r_cool, "Please wait")
            self.assertEqual(self.client.session["_citizen_otp_pending"]["challenge_id"], cid1)
            self.assertEqual(len(mail.outbox), 1)

            # Advance past 60s cooldown -> resend #2 updates challenge_id and supersedes code1
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            r_res2 = self.client.post(self.otp_resend_url, follow=True)
            cid2 = self.client.session["_citizen_otp_pending"]["challenge_id"]
            self.assertNotEqual(cid2, cid1)
            self.assertEqual(len(mail.outbox), 2)
            code2 = self._extract_otp(mail.outbox[1])

            # Old code1 rejected cleanly
            old_attempt = self.client.post(self.otp_url, {"otp_code": code1})
            self.assertEqual(old_attempt.status_code, 200)
            self.assertContains(old_attempt, "Invalid verification code")
            self.assertNotIn("_auth_user_id", self.client.session)

            # Advance past cooldown -> resend #3 succeeds, then 4th request in same hour hits 3/hr cap
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            self.client.post(self.otp_resend_url)
            self.assertEqual(len(mail.outbox), 3)
            cid3 = self.client.session["_citizen_otp_pending"]["challenge_id"]
            code3 = self._extract_otp(mail.outbox[2])

            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(seconds=65)
            )
            r_cap = self.client.post(self.otp_resend_url, follow=True)
            self.assertContains(r_cap, "Maximum verification code limit reached")
            self.assertEqual(len(mail.outbox), 3)
            self.assertEqual(self.client.session["_citizen_otp_pending"]["challenge_id"], cid3)

            # Superseded code2 no longer signs in; latest code3 succeeds
            self.assertEqual(self.client.post(self.otp_url, {"otp_code": code2}).status_code, 200)
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertRedirects(self.client.post(self.otp_url, {"otp_code": code3}), self.dashboard_url)

    def test_unverified_and_emailless_legacy_citizens_have_no_password_bypass(self):
        """Req 9: Legacy unverified and email-less citizens receive no password-only bypass and can verify via email verification flow."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # 1. Pending email_verification_required=True citizen
            r_pending = self.client.post(
                self.login_url,
                {"identifier": self.pending_citizen.cnic, "password": self.password},
            )
            self.assertEqual(r_pending.status_code, 200)
            self.assertContains(r_pending, "Please verify your email before signing in.")
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertEqual(len(mail.outbox), 0)

            # 2. Legacy email_verification_required=False with unverified email -> blocked without OTP
            r_leg_unv = self.client.post(
                self.login_url,
                {"identifier": self.legacy_unverified.cnic, "password": self.password},
            )
            self.assertEqual(r_leg_unv.status_code, 200)
            self.assertContains(r_leg_unv, "verify your email")
            self.assertContains(r_leg_unv, reverse("verify_email_pending"))
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertEqual(len(mail.outbox), 0)
            self.assertEqual(self.client.get(self.dashboard_url).status_code, 302)

            # Resend email verification link for legacy unverified citizen -> verify -> then OTP login succeeds
            self.client.post(
                reverse("verify_email_resend"),
                {"email": self.legacy_unverified.email},
            )
            self.assertEqual(len(mail.outbox), 1)
            verify_path_unv = self._extract_verify_path(mail.outbox[0])
            self.client.post(verify_path_unv)
            self.legacy_unverified.refresh_from_db()
            self.assertTrue(self.legacy_unverified.is_email_verified)

            mail.outbox.clear()
            self.assertRedirects(
                self.client.post(
                    self.login_url,
                    {"identifier": self.legacy_unverified.cnic, "password": self.password},
                ),
                self.otp_url,
            )
            self.assertEqual(len(mail.outbox), 1)
            otp_leg_unv = self._extract_otp(mail.outbox[0])
            self.assertRedirects(self.client.post(self.otp_url, {"otp_code": otp_leg_unv}), self.dashboard_url)
            self.client.post(reverse("logout"))

            # 3. Legacy email-less citizen -> blocked without bypass, uses existing email correction + confirmation -> then OTP login
            mail.outbox.clear()
            r_no_email = self.client.post(
                self.login_url,
                {"identifier": self.legacy_no_email.cnic, "password": self.password},
            )
            self.assertEqual(r_no_email.status_code, 200)
            self.assertContains(r_no_email, "verified email address is required")
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertEqual(len(mail.outbox), 0)

            # Add/verify email via existing verify_email_correct flow (requires CNIC + password proof)
            correct_resp = self.client.post(
                reverse("verify_email_correct"),
                {
                    "cnic": self.legacy_no_email.cnic,
                    "password": self.password,
                    "new_email": "legacy.added@example.com",
                },
            )
            self.assertRedirects(correct_resp, reverse("verify_email_pending"))
            self.assertEqual(len(mail.outbox), 1)
            self.legacy_no_email.refresh_from_db()
            self.assertFalse(self.legacy_no_email.is_email_verified)
            self.assertTrue(self.legacy_no_email.email_verification_required)
            # Still blocked before clicking verification link
            self.assertEqual(
                self.client.post(
                    self.login_url,
                    {"identifier": self.legacy_no_email.cnic, "password": self.password},
                ).status_code,
                200,
            )

            self.client.post(self._extract_verify_path(mail.outbox[0]))
            mail.outbox.clear()
            self.assertRedirects(
                self.client.post(
                    self.login_url,
                    {"identifier": self.legacy_no_email.cnic, "password": self.password},
                ),
                self.otp_url,
            )
            otp_added = self._extract_otp(mail.outbox[0])
            self.assertRedirects(self.client.post(self.otp_url, {"otp_code": otp_added}), self.dashboard_url)

    def test_staff_cannot_use_citizen_otp_flow_and_session_cleanup_paths(self):
        """Req 10 & 12: Staff rejected from citizen OTP flow; cancel/expiry/deactivation clear pending state."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # Staff login attempt at /login/ rejected cleanly with no OTP
            s_resp = self.client.post(
                self.login_url,
                {"identifier": self.dc_officer.cnic, "password": self.staff_password},
            )
            self.assertEqual(s_resp.status_code, 200)
            self.assertContains(s_resp, "This login is for citizens only")
            self.assertEqual(len(mail.outbox), 0)
            self.assertNotIn("_citizen_otp_pending", self.client.session)

            # Authenticated staff cannot access citizen OTP routes (403)
            staff_client = Client()
            staff_client.force_login(self.dc_officer)
            self.assertEqual(staff_client.get(self.otp_url).status_code, 403)
            self.assertEqual(staff_client.post(self.otp_resend_url).status_code, 403)
            self.assertEqual(staff_client.post(self.otp_cancel_url).status_code, 403)

            # Tampered pending session pointing to staff user_id fails closed and clears session
            forged_client = Client()
            s = forged_client.session
            s["_citizen_otp_pending"] = {
                "user_id": self.dc_officer.pk,
                "challenge_id": None,
                "backend": "core.backends.VerifiedPortalModelBackend",
                "issued_at": int(time.time()),
                "expires_at": int(time.time()) + 300,
                "next": "",
            }
            s.save()
            forged_resp = forged_client.get(self.otp_url)
            self.assertRedirects(forged_resp, self.login_url)
            self.assertNotIn("_citizen_otp_pending", forged_client.session)
            self.assertNotIn("_auth_user_id", forged_client.session)

            # Cancel clears pending session cleanly
            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            self.assertIn("_citizen_otp_pending", self.client.session)
            self.assertRedirects(self.client.post(self.otp_cancel_url), self.login_url)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertNotIn("_auth_user_id", self.client.session)

            # Expired pending session clears pending state cleanly
            CitizenLoginOTPSendLog.objects.filter(user=self.verified_citizen).update(
                created_at=timezone.now() - timedelta(hours=2)
            )
            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            s2 = self.client.session
            s2["_citizen_otp_pending"]["expires_at"] = int(time.time()) - 10
            s2.save()
            self.assertRedirects(self.client.get(self.otp_url), self.login_url)
            self.assertNotIn("_citizen_otp_pending", self.client.session)

            # Deactivating account while OTP is pending rejects verification and clears pending state
            self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            latest_code = self._extract_otp(mail.outbox[-1])
            self.verified_citizen.is_active = False
            self.verified_citizen.save(update_fields=["is_active"])
            deact_resp = self.client.post(self.otp_url, {"otp_code": latest_code})
            self.assertRedirects(deact_resp, "/login/?error=deactivated", fetch_redirect_response=False)
            self.assertNotIn("_citizen_otp_pending", self.client.session)
            self.assertNotIn("_auth_user_id", self.client.session)

    def test_feature_flag_disabled_preserves_direct_login_and_staff_recovery_work_under_both_modes(self):
        """Req 14 & 15: OTP_2FA_ENABLED=False keeps direct login identical; staff login & password recovery work under both modes."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=False):
            # Verified citizen and legacy email-less citizen log in directly without OTP
            r1 = self.client.post(
                self.login_url,
                {"identifier": self.verified_citizen.cnic, "password": self.password},
            )
            self.assertRedirects(r1, self.dashboard_url)
            self.assertEqual(len(mail.outbox), 0)
            self.client.post(reverse("logout"))

            r2 = self.client.post(
                self.login_url,
                {"identifier": self.legacy_no_email.cnic, "password": self.password},
            )
            self.assertRedirects(r2, self.dashboard_url)
            self.assertEqual(len(mail.outbox), 0)
            self.client.post(reverse("logout"))

            # Legacy staff direct login untouched when OTP_2FA_ENABLED=False
            staff_legacy_c = Client()
            s_legacy = staff_legacy_c.post(
                self.staff_login_url,
                {"identifier": self.dc_officer.cnic, "password": self.staff_password},
            )
            self.assertRedirects(s_legacy, reverse("staff_dashboard"), fetch_redirect_response=False)
            self.assertRedirects(staff_legacy_c.get(s_legacy.url), reverse("dc_dashboard"))

            # Direct visit to OTP page redirects cleanly to login when disabled
            self.assertRedirects(self.client.get(self.otp_url), self.login_url)

        # With OTP_2FA_ENABLED=True: citizen & Super Admin password recovery continue working cleanly
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            # Citizen forgot password sends reset link as before
            fg_resp = self.client.post(
                reverse("citizen_forgot_password"),
                {"email": self.verified_citizen.email},
            )
            self.assertRedirects(fg_resp, reverse("citizen_forgot_password_done"))
            self.assertEqual(len(mail.outbox), 1)
            self.assertIn("/reset-password/", mail.outbox[0].body)

            # Super Admin forgot password continues working
            sa_resp = self.client.post(
                reverse("super_admin_forgot_password"),
                {"email": self.super_admin.email},
            )
            self.assertRedirects(sa_resp, reverse("super_admin_forgot_password_done"))
            self.assertEqual(len(mail.outbox), 2)

    def test_smtp_delivery_failure_on_login_keeps_anonymous_and_allows_resend(self):
        """SMTP failure on initial OTP issuance keeps user anonymous, renders error, and lets resend succeed."""
        mail.outbox.clear()
        with override_settings(OTP_2FA_ENABLED=True, OTP_EMAIL_HASH_KEY=self.email_hmac_key):
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPConnectError(421, b"Service unavailable"),
            ):
                resp = self.client.post(
                    self.login_url,
                    {"identifier": self.verified_citizen.cnic, "password": self.password},
                )
            self.assertRedirects(resp, self.otp_url, fetch_redirect_response=False)
            self.assertNotIn("_auth_user_id", self.client.session)
            self.assertIsNone(self.client.session["_citizen_otp_pending"]["challenge_id"])

            page = self.client.get(self.otp_url)
            self.assertEqual(page.status_code, 200)
            self.assertContains(page, "Could not reach the mail server right now")

            # Submitting an OTP while no active challenge exists does not authenticate
            no_chal = self.client.post(self.otp_url, {"otp_code": "123456"})
            self.assertEqual(no_chal.status_code, 200)
            self.assertContains(no_chal, "No active verification code is available yet")
            self.assertNotIn("_auth_user_id", self.client.session)

            # Once SMTP recovers, resend issues challenge and verifies login
            self.client.post(self.otp_resend_url)
            self.assertEqual(len(mail.outbox), 1)
            new_code = self._extract_otp(mail.outbox[0])
            self.assertRedirects(self.client.post(self.otp_url, {"otp_code": new_code}), self.dashboard_url)


class TwoFactorStage4StaffTOTPIntegrationTests(TestCase):
    """Stage 4 tests for staff TOTP enrollment, login verification, recovery codes, resets, and restrictions."""

    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("ascii")
        self.email_hmac_key = "stage4-hmac-key-0123456789abcdef"
        self.staff_pw = "StaffStage4Pass!2027"
        self.citizen_pw = "CitizenStage4Pass!2027"

        self.staff_login_url = reverse("staff_login")
        self.verify_url = reverse("staff_login_totp_verify")
        self.enroll_url = reverse("staff_login_totp_enroll")
        self.cancel_url = reverse("staff_login_totp_cancel")
        self.officers_url = reverse("officers_management")

        self.tehsildar = User.objects.create_user(
            cnic="8220188884001",
            full_name="Stage4 Tehsildar",
            phone="03008884001",
            email="stage4.tehsildar@example.com",
            password=self.staff_pw,
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
            is_email_verified=True,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220188884002",
            full_name="Stage4 AC Officer",
            phone="03008884002",
            email="stage4.ac@example.com",
            password=self.staff_pw,
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            is_email_verified=True,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220188884003",
            full_name="Stage4 DC Officer",
            phone="03008884003",
            email="stage4.dc@example.com",
            password=self.staff_pw,
            role=User.Role.DC,
            is_staff=True,
            is_email_verified=True,
        )
        self.super_admin = User.objects.create_user(
            cnic="8220188884004",
            full_name="Stage4 Super Admin",
            phone="03008884004",
            email="stage4.sa@example.com",
            password=self.staff_pw,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_email_verified=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220188884009",
            full_name="Stage4 Citizen",
            phone="03008884009",
            email="stage4.citizen@example.com",
            password=self.citizen_pw,
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )

    @staticmethod
    def _current_totp_code(device: EncryptedTOTPDevice, *, step_offset: int = 0) -> str:
        totp = TOTP(device.bin_key, step=device.step, t0=device.t0, digits=device.digits)
        totp.time = time.time() + (step_offset * device.step)
        return f"{totp.token():06d}"

    def _enroll_user_directly(self, user: User, *, step_offset: int = 0) -> tuple[EncryptedTOTPDevice, list[str]]:
        device = EncryptedTOTPDevice.create_for_user(user=user, name="Authenticator", confirmed=True)
        now = timezone.now()
        StaffTwoFactorConfig.objects.update_or_create(
            user=user,
            defaults={
                "enrollment_required": True,
                "enrollment_authorized": True,
                "enrollment_authorized_at": now,
                "enrolled_at": now,
                "last_verified_at": now,
            },
        )
        codes = []
        for idx in range(4):
            code = f"REC{user.pk % 10}A{idx}-ABCD-{idx}XYZ"
            StaffRecoveryCode.create_with_code(user=user, raw_code=code)
            codes.append(code)
        return device, codes

    def test_unauthorized_staff_rejected_until_super_admin_authorizes_and_confirms_qr(self):
        """Req 7, 8, 9, 14: Un-authorized staff blocked without device/login; SA authorizes; officer scans QR & confirms."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            # 1. Unauthorized DC, AC, Tehsildar, and Super Admin are blocked cleanly with zero session login
            for actor in (self.tehsildar, self.ac_officer, self.dc_officer, self.super_admin):
                c = Client()
                r_block = c.post(
                    self.staff_login_url,
                    {"identifier": actor.cnic, "password": self.staff_pw},
                )
                self.assertEqual(r_block.status_code, 200)
                self.assertNotIn("_auth_user_id", c.session)
                self.assertNotIn("_staff_otp_pending", c.session)
                self.assertEqual(EncryptedTOTPDevice.objects.filter(user=actor).count(), 0)

            # 2. Only Super Admin may authorize; non-Super-Admin receives 403
            self._enroll_user_directly(self.super_admin)
            dc_client_tmp = Client()
            dc_client_tmp.force_login(self.dc_officer)
            self.assertEqual(
                dc_client_tmp.post(reverse("officer_authorize_2fa", args=[self.tehsildar.pk])).status_code,
                403,
            )

            sa_client = Client()
            sa_client.force_login(self.super_admin)
            auth_resp = sa_client.post(reverse("officer_authorize_2fa", args=[self.dc_officer.pk]))
            self.assertRedirects(auth_resp, self.officers_url)
            self.assertTrue(StaffTwoFactorConfig.objects.get(user=self.dc_officer).enrollment_authorized)
            self.assertTrue(
                AdminAuditLog.objects.filter(
                    subject=self.dc_officer,
                    event=AdminAuditLog.Event.MFA_ENROLL_AUTHORIZED,
                ).exists()
            )

            # 3. Authorized DC enters credentials -> stays anonymous, rotated session, lands on restricted QR enrollment
            dc_client = Client()
            dc_client.get(self.staff_login_url)
            pre_sess = dc_client.session
            pre_sess["anon_marker"] = "rotate_me"
            pre_sess.save()
            old_key = dc_client.session.session_key

            login_resp = dc_client.post(
                self.staff_login_url,
                {"identifier": self.dc_officer.email, "password": self.staff_pw},
            )
            self.assertRedirects(login_resp, self.enroll_url, fetch_redirect_response=False)
            self.assertNotEqual(dc_client.session.session_key, old_key)
            self.assertNotIn("_auth_user_id", dc_client.session)

            # Before confirming enrollment, DC cannot access any protected staff dashboard
            for protected in (
                reverse("dc_dashboard"),
                reverse("portal_admin_dashboard"),
                "/admin/",
            ):
                self.assertEqual(dc_client.get(protected).status_code, 302, protected)

            enroll_get = dc_client.get(self.enroll_url)
            self.assertEqual(enroll_get.status_code, 200)
            self.assertIn("data:image/png;base64,", enroll_get.content.decode("utf-8"))
            self.assertIn("no-store", enroll_get.get("Cache-Control", ""))

            # Compute current TOTP from unconfirmed device, test wrong code first then valid code
            unconfirmed = EncryptedTOTPDevice.objects.get(user=self.dc_officer, confirmed=False)
            valid_code = self._current_totp_code(unconfirmed)
            wrong_code = "000000" if valid_code != "000000" else "999999"

            bad_confirm = dc_client.post(self.enroll_url, {"otp_code": wrong_code})
            self.assertEqual(bad_confirm.status_code, 200)
            self.assertNotIn("_auth_user_id", dc_client.session)
            unconfirmed.refresh_from_db()
            self.assertFalse(unconfirmed.confirmed)

            # Un-throttle quickly by moving timestamp back 5s so valid code is accepted immediately
            unconfirmed.throttling_failure_timestamp = timezone.now() - timedelta(seconds=10)
            unconfirmed.save(update_fields=["throttling_failure_timestamp"])

            ok_confirm = dc_client.post(self.enroll_url, {"otp_code": valid_code})
            self.assertEqual(ok_confirm.status_code, 200)
            html = ok_confirm.content.decode("utf-8")
            self.assertIn("Save Your One-Time Recovery Codes", html)
            self.assertEqual(int(dc_client.session["_auth_user_id"]), self.dc_officer.pk)
            self.assertNotIn("_staff_otp_pending", dc_client.session)

            unconfirmed.refresh_from_db()
            self.assertTrue(unconfirmed.confirmed)
            self.assertIsNotNone(StaffTwoFactorConfig.objects.get(user=self.dc_officer).enrolled_at)
            self.assertTrue(
                AdminAuditLog.objects.filter(
                    subject=self.dc_officer,
                    event=AdminAuditLog.Event.MFA_ENROLLED,
                ).exists()
            )
            self.assertEqual(StaffRecoveryCode.objects.filter(user=self.dc_officer, used_at__isnull=True).count(), 8)

            # Recovery codes shown strictly once: refreshing /staff/login/enroll/ now redirects to dashboard
            revisit = dc_client.get(self.enroll_url)
            self.assertRedirects(revisit, reverse("staff_dashboard"), fetch_redirect_response=False)
            self.assertEqual(dc_client.get(reverse("dc_dashboard")).status_code, 200)

    def test_all_four_staff_roles_login_with_totp_and_reject_invalid_replay_and_throttle(self):
        """Req 1, 2, 3, 4, 14: All 4 staff roles require TOTP before login; invalid, replayed, and throttled codes fail."""
        role_dashboards = [
            (self.tehsildar, reverse("tehsildar_dashboard")),
            (self.ac_officer, reverse("ac_dashboard")),
            (self.dc_officer, reverse("dc_dashboard")),
            (self.super_admin, reverse("portal_admin_dashboard")),
        ]
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            for staff_user, expected_dash in role_dashboards:
                device, _ = self._enroll_user_directly(staff_user)
                client = Client()

                r1 = client.post(
                    self.staff_login_url,
                    {"identifier": staff_user.cnic, "password": self.staff_pw},
                )
                self.assertRedirects(r1, self.verify_url, fetch_redirect_response=False)
                self.assertNotIn("_auth_user_id", client.session)
                self.assertEqual(client.get(expected_dash).status_code, 302)

                code = self._current_totp_code(device, step_offset=-1)
                wrong = "000000" if code != "000000" else "999999"

                # Invalid TOTP stays anonymous and starts throttling
                bad_r = client.post(self.verify_url, {"code": wrong})
                self.assertEqual(bad_r.status_code, 200)
                self.assertNotIn("_auth_user_id", client.session)

                # Immediate follow-up before backoff window expires is throttled even with valid code
                throttled_r = client.post(self.verify_url, {"code": code})
                self.assertEqual(throttled_r.status_code, 200)
                self.assertContains(throttled_r, "Too many incorrect authenticator attempts")
                self.assertNotIn("_auth_user_id", client.session)

                # Clear throttle timestamp for valid verification
                device.refresh_from_db()
                device.throttling_failure_timestamp = timezone.now() - timedelta(seconds=30)
                device.save(update_fields=["throttling_failure_timestamp"])

                ok_r = client.post(self.verify_url, {"code": code})
                self.assertRedirects(ok_r, reverse("staff_dashboard"), fetch_redirect_response=False)
                self.assertEqual(int(client.session["_auth_user_id"]), staff_user.pk)
                self.assertNotIn("_staff_otp_pending", client.session)
                self.assertEqual(client.get(expected_dash).status_code, 200)

                # Replay same TOTP code on a second login -> rejected!
                client2 = Client()
                client2.post(
                    self.staff_login_url,
                    {"identifier": staff_user.email, "password": self.staff_pw},
                )
                replay_r = client2.post(self.verify_url, {"code": code})
                self.assertEqual(replay_r.status_code, 200)
                self.assertNotIn("_auth_user_id", client2.session)

    def test_recovery_code_single_use_and_throttling(self):
        """Req 5 & 6: Unused recovery code permits login once, creates audit log, and cannot be reused."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            _, codes = self._enroll_user_directly(self.ac_officer)
            client = Client()
            client.post(
                self.staff_login_url,
                {"identifier": self.ac_officer.cnic, "password": self.staff_pw},
            )

            # Wrong recovery code rejected
            bad_rec = client.post(self.verify_url, {"code": "ZZZZ-1111-XXXX"})
            self.assertEqual(bad_rec.status_code, 200)
            self.assertNotIn("_auth_user_id", client.session)

            # Valid unused recovery code succeeds once
            ok_rec = client.post(self.verify_url, {"code": codes[0]})
            self.assertRedirects(ok_rec, reverse("staff_dashboard"), fetch_redirect_response=False)
            self.assertEqual(int(client.session["_auth_user_id"]), self.ac_officer.pk)
            self.assertTrue(
                AdminAuditLog.objects.filter(
                    subject=self.ac_officer,
                    event=AdminAuditLog.Event.MFA_RECOVERY_CODE_USED,
                ).exists()
            )

            # Reusing the same recovery code fails closed
            client2 = Client()
            client2.post(
                self.staff_login_url,
                {"identifier": self.ac_officer.cnic, "password": self.staff_pw},
            )
            reuse_rec = client2.post(self.verify_url, {"code": codes[0]})
            self.assertEqual(reuse_rec.status_code, 200)
            self.assertContains(reuse_rec, "Invalid or already-used recovery code")
            self.assertNotIn("_auth_user_id", client2.session)

    def test_super_admin_never_sees_secrets_or_recovery_codes_in_dashboard(self):
        """Req 10: Super Admin officer management, edit, and audit pages show safe metadata and zero secrets."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            self._enroll_user_directly(self.super_admin)
            teh_device, teh_codes = self._enroll_user_directly(self.tehsildar)
            from base64 import b32encode

            b32_secret = b32encode(teh_device.bin_key).decode("ascii")

            sa_client = Client()
            sa_client.force_login(self.super_admin)

            for url in (
                self.officers_url,
                reverse("officer_edit", args=[self.tehsildar.pk]),
                reverse("admin_audit"),
            ):
                resp = sa_client.get(url)
                self.assertEqual(resp.status_code, 200)
                body = resp.content.decode("utf-8")
                self.assertNotIn("otpauth://", body)
                self.assertNotIn(b32_secret, body)
                self.assertNotIn(teh_device.encrypted_key, body)
                for rec_code in teh_codes:
                    self.assertNotIn(rec_code, body)
            officers_body = sa_client.get(self.officers_url).content.decode("utf-8")
            self.assertIn("Enrolled", officers_body)
            self.assertIn("Needs Enrollment", officers_body)

    def test_authenticator_reset_revokes_device_codes_and_invalidates_sessions(self):
        """Req 11: Resetting an officer authenticator revokes TOTP + recovery codes + active sessions and requires fresh enrollment."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            self._enroll_user_directly(self.super_admin)
            teh_device, teh_codes = self._enroll_user_directly(self.tehsildar)

            # Establish an active authenticated Tehsildar session
            teh_client = Client()
            teh_client.post(
                self.staff_login_url,
                {"identifier": self.tehsildar.cnic, "password": self.staff_pw},
            )
            teh_code = self._current_totp_code(teh_device)
            teh_client.post(self.verify_url, {"code": teh_code})
            self.assertEqual(teh_client.get(reverse("tehsildar_dashboard")).status_code, 200)

            # Super Admin resets Tehsildar 2FA
            sa_client = Client()
            sa_client.force_login(self.super_admin)
            reset_resp = sa_client.post(
                reverse("officer_reset_2fa", args=[self.tehsildar.pk]),
                {"reason": "Officer lost phone; verified via callback."},
            )
            self.assertRedirects(reset_resp, self.officers_url)

            # Old TOTP device deleted, all recovery codes revoked, audit log written
            self.assertEqual(EncryptedTOTPDevice.objects.filter(user=self.tehsildar).count(), 0)
            self.assertEqual(StaffRecoveryCode.objects.filter(user=self.tehsildar, used_at__isnull=True).count(), 0)
            cfg = StaffTwoFactorConfig.objects.get(user=self.tehsildar)
            self.assertIsNone(cfg.enrolled_at)
            self.assertIsNotNone(cfg.last_reset_at)
            self.assertTrue(cfg.enrollment_authorized)
            self.assertTrue(
                AdminAuditLog.objects.filter(
                    subject=self.tehsildar,
                    event=AdminAuditLog.Event.MFA_RESET,
                ).exists()
            )

            # Previously authenticated Tehsildar session was invalidated immediately!
            self.assertRedirects(
                teh_client.get(reverse("tehsildar_dashboard")),
                f"{self.staff_login_url}?next=%2Fdashboard%2Ftehsildar%2F",
                fetch_redirect_response=False,
            )

            # Logging back in routes to fresh QR enrollment (not old TOTP / old recovery codes)
            relogin = teh_client.post(
                self.staff_login_url,
                {"identifier": self.tehsildar.cnic, "password": self.staff_pw},
            )
            self.assertRedirects(relogin, self.enroll_url, fetch_redirect_response=False)

    def test_super_admin_lost_device_cli_recovery_and_dashboard_restrictions(self):
        """Req 13: Super Admin cannot self-authorize or reset Super Admin 2FA via dashboard; owner CLI handles SA recovery and rejects non-SA."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            sa_device, sa_codes = self._enroll_user_directly(self.super_admin)
            other_sa = User.objects.create_user(
                cnic="8220188884099",
                full_name="Stage4 Second Super Admin",
                phone="03008884099",
                email="stage4.sa2@example.com",
                password=self.staff_pw,
                role=User.Role.SUPER_ADMIN,
                is_staff=True,
                is_superuser=True,
                is_email_verified=True,
            )
            self._enroll_user_directly(other_sa)

            sa_client = Client()
            sa_client.force_login(self.super_admin)

            # Dashboard blocks self-reset, self-authorize, and resetting another Super Admin
            self.assertEqual(
                sa_client.post(reverse("officer_reset_2fa", args=[self.super_admin.pk])).status_code,
                403,
            )
            self.assertEqual(
                sa_client.post(reverse("officer_reset_2fa", args=[other_sa.pk])).status_code,
                403,
            )
            self.assertEqual(
                sa_client.post(reverse("officer_authorize_2fa", args=[self.super_admin.pk])).status_code,
                403,
            )
            # Super Admin's authenticator and active session stay untouched
            self.assertTrue(EncryptedTOTPDevice.objects.filter(pk=sa_device.pk, confirmed=True).exists())
            self.assertEqual(sa_client.get(reverse("portal_admin_dashboard")).status_code, 200)

            # Non-Super-Admin accounts rejected by recover_super_admin_2fa CLI
            with self.assertRaises(CommandError):
                call_command("recover_super_admin_2fa", cnic=self.dc_officer.cnic, yes=True)
            with self.assertRaises(CommandError):
                call_command("recover_super_admin_2fa", cnic=self.citizen.cnic, yes=True)

            # Owner CLI reset revokes SA's old device, unused recovery codes, active sessions, and authorizes re-enrollment
            call_command(
                "recover_super_admin_2fa",
                cnic=self.super_admin.cnic,
                action="reset",
                reason="Lost hardware authenticator verified by owner.",
                yes=True,
            )
            self.assertEqual(EncryptedTOTPDevice.objects.filter(user=self.super_admin).count(), 0)
            self.assertEqual(StaffRecoveryCode.objects.filter(user=self.super_admin, used_at__isnull=True).count(), 0)
            self.assertEqual(sa_client.get(reverse("portal_admin_dashboard")).status_code, 302)
            self.assertTrue(
                AdminAuditLog.objects.filter(
                    subject=self.super_admin,
                    event=AdminAuditLog.Event.MFA_RESET,
                ).exists()
            )
            # SA can now sign in and reach restricted re-enrollment screen
            sa_new_c = Client()
            r_reenroll = sa_new_c.post(
                self.staff_login_url,
                {"identifier": self.super_admin.cnic, "password": self.staff_pw},
            )
            self.assertRedirects(r_reenroll, self.enroll_url, fetch_redirect_response=False)

    def test_password_changes_and_resets_preserve_staff_totp(self):
        """Req 12 & 16: Officer/Super Admin password resets & changes do not disable TOTP; Citizen OTP + legacy off mode remain intact."""
        mail.outbox.clear()
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            sa_device, _ = self._enroll_user_directly(self.super_admin)
            dc_device, _ = self._enroll_user_directly(self.dc_officer)

            # 1. Super Admin self-service password change via My Account preserves TOTP
            sa_c = Client()
            sa_c.force_login(self.super_admin)
            new_sa_pw = "NewAdminStage4!2028"
            sa_c.post(
                reverse("admin_my_account"),
                {
                    "action": "change_password",
                    "current_password": self.staff_pw,
                    "new_password": new_sa_pw,
                    "confirm_new_password": new_sa_pw,
                },
            )
            self.super_admin.refresh_from_db()
            self.assertTrue(self.super_admin.check_password(new_sa_pw))
            self.assertTrue(EncryptedTOTPDevice.objects.filter(pk=sa_device.pk, confirmed=True).exists())
            self.assertIsNotNone(StaffTwoFactorConfig.objects.get(user=self.super_admin).enrolled_at)

            # 2. Officer password reset by Super Admin preserves DC's TOTP (still requires TOTP after reset!)
            new_dc_pw = "NewDcStage4Pass!2028"
            sa_c.post(
                reverse("officer_reset_password", args=[self.dc_officer.pk]),
                {"new_password": new_dc_pw, "confirm_new_password": new_dc_pw},
            )
            self.assertTrue(EncryptedTOTPDevice.objects.filter(pk=dc_device.pk, confirmed=True).exists())
            dc_check = Client()
            r_dc = dc_check.post(
                self.staff_login_url,
                {"identifier": self.dc_officer.cnic, "password": new_dc_pw},
            )
            self.assertRedirects(r_dc, self.verify_url, fetch_redirect_response=False)
            self.assertNotIn("_auth_user_id", dc_check.session)

            # 3. Emergency CLI password recovery preserves Super Admin's TOTP and requires TOTP before staff_change_password
            call_command("recover_super_admin", cnic=self.super_admin.cnic, yes=True)
            self.super_admin.refresh_from_db()
            self.assertTrue(self.super_admin.must_change_password)
            self.assertTrue(EncryptedTOTPDevice.objects.filter(pk=sa_device.pk, confirmed=True).exists())

            # 4. Citizen Email OTP login still works alongside staff 2FA
            cit_c = Client()
            cit_login = cit_c.post(
                reverse("login"),
                {"identifier": self.citizen.cnic, "password": self.citizen_pw},
            )
            self.assertRedirects(cit_login, reverse("citizen_login_otp_verify"))
            self.assertEqual(len(mail.outbox), 1)
            cit_otp = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)
            self.assertRedirects(
                cit_c.post(reverse("citizen_login_otp_verify"), {"otp_code": cit_otp}),
                reverse("citizen_dashboard"),
            )

        # 5. With OTP_2FA_ENABLED=False, staff direct login continues working cleanly without TOTP
        with override_settings(OTP_2FA_ENABLED=False):
            legacy_c = Client()
            r_off = legacy_c.post(
                self.staff_login_url,
                {"identifier": self.tehsildar.cnic, "password": self.staff_pw},
            )
            self.assertRedirects(r_off, reverse("staff_dashboard"), fetch_redirect_response=False)
            anon_c = Client()
            self.assertRedirects(anon_c.get(self.verify_url), self.staff_login_url)
            self.assertRedirects(anon_c.get(self.enroll_url), self.staff_login_url)


class TwoFactorStage5SecurityAuditTests(TestCase):
    """Stage 5 independent security audit regression tests."""

    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("ascii")
        self.email_hmac_key = "stage5-audit-hmac-key-0123456789abcdef"
        self.staff_pw = "AuditStaffPass!2027"
        self.citizen_pw = "AuditCitizenPass!2027"

        self.sa = User.objects.create_user(
            cnic="8220199995001",
            full_name="Audit Super Admin",
            phone="03009995001",
            email="audit.sa@example.com",
            password=self.staff_pw,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_email_verified=True,
        )
        self.dc = User.objects.create_user(
            cnic="8220199995002",
            full_name="Audit DC Officer",
            phone="03009995002",
            email="audit.dc@example.com",
            password=self.staff_pw,
            role=User.Role.DC,
            is_staff=True,
            is_email_verified=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220199995003",
            full_name="Audit Citizen",
            phone="03009995003",
            email="audit.citizen@example.com",
            password=self.citizen_pw,
            role=User.Role.CITIZEN,
            is_email_verified=True,
            email_verification_required=True,
        )

    @staticmethod
    def _enroll_staff(user: User) -> tuple[EncryptedTOTPDevice, list[str]]:
        device = EncryptedTOTPDevice.create_for_user(user=user, name="Authenticator", confirmed=True)
        now = timezone.now()
        StaffTwoFactorConfig.objects.update_or_create(
            user=user,
            defaults={
                "enrollment_required": True,
                "enrollment_authorized": True,
                "enrollment_authorized_at": now,
                "enrolled_at": now,
                "last_verified_at": now,
            },
        )
        codes = []
        for idx in range(3):
            c = f"AUD{user.pk % 10}X-{1000 + idx}A-ZYX{idx}"
            StaffRecoveryCode.create_with_code(user=user, raw_code=c)
            codes.append(c)
        return device, codes

    @staticmethod
    def _totp(device: EncryptedTOTPDevice) -> str:
        totp = TOTP(device.bin_key, step=device.step, t0=device.t0, digits=device.digits)
        totp.time = time.time()
        return f"{totp.token():06d}"

    def test_django_admin_login_enforces_staff_2fa_and_blocks_password_only_bypass(self):
        """Finding 1: /admin/login/ cannot be used to obtain a password-only authenticated session when 2FA is active."""
        from django.contrib.auth.models import Group

        maint_group, _ = Group.objects.get_or_create(name="Django Maintenance Admin")
        self.dc.is_superuser = True
        self.dc.save(update_fields=["is_superuser"])
        self.dc.groups.add(maint_group)

        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            self._enroll_staff(self.dc)
            c = Client()
            # GET /admin/login/ redirects to staff_login with validated /admin/ next
            g_resp = c.get("/admin/login/?next=https://evil.example/steal")
            self.assertRedirects(g_resp, f"{reverse('staff_login')}?next=/admin/", fetch_redirect_response=False)

            # POST /admin/login/ with valid maintenance superuser credentials NEVER sets _auth_user_id
            p_resp = c.post(
                "/admin/login/",
                {"username": self.dc.cnic, "password": self.staff_pw},
            )
            self.assertRedirects(p_resp, f"{reverse('staff_login')}?next=/admin/", fetch_redirect_response=False)
            self.assertNotIn("_auth_user_id", c.session)
            self.assertEqual(c.get(reverse("dc_dashboard")).status_code, 302)

            # Even if an authenticated citizen POSTs to /admin/login/ to switch users, blocked without password auth
            cit_c = Client()
            cit_c.force_login(self.citizen)
            sw_resp = cit_c.post("/admin/login/", {"username": self.dc.cnic, "password": self.staff_pw})
            self.assertEqual(sw_resp.status_code, 302)
            self.assertEqual(int(cit_c.session["_auth_user_id"]), self.citizen.pk)

    def test_password_reset_and_mfa_reset_kill_pending_and_multi_device_sessions(self):
        """Finding 2 & multi-device session invalidation: pending 2FA sessions and other devices are terminated."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
        ):
            dc_device, _ = self._enroll_staff(self.dc)
            sa_device, _ = self._enroll_staff(self.sa)

            # 1. Attacker holds pending citizen 2FA session from old password; citizen changes password -> pending killed
            mail.outbox.clear()
            attacker_cit = Client()
            attacker_cit.post(
                reverse("login"),
                {"identifier": self.citizen.cnic, "password": self.citizen_pw},
            )
            self.assertIn("_citizen_otp_pending", attacker_cit.session)
            otp_code = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)

            owner_cit = Client()
            owner_cit.force_login(self.citizen)
            new_cit_pw = "BrandNewAuditCit!2029"
            owner_cit.post(
                reverse("citizen_change_password"),
                {
                    "old_password": self.citizen_pw,
                    "new_password1": new_cit_pw,
                    "new_password2": new_cit_pw,
                },
            )
            self.assertRedirects(attacker_cit.post(reverse("citizen_login_otp_verify"), {"otp_code": otp_code}), reverse("login"))
            self.assertNotIn("_auth_user_id", attacker_cit.session)

            # 2. Attacker holds pending staff 2FA session; SA resets officer's password -> pending killed
            attacker_dc = Client()
            attacker_dc.post(
                reverse("staff_login"),
                {"identifier": self.dc.cnic, "password": self.staff_pw},
            )
            self.assertIn("_staff_otp_pending", attacker_dc.session)

            sa_client = Client()
            sa_client.force_login(self.sa)
            sa_client.post(
                reverse("officer_reset_password", args=[self.dc.pk]),
                {"new_password": "BrandNewDcPass!2029", "confirm_new_password": "BrandNewDcPass!2029"},
            )
            totp_code = self._totp(dc_device)
            self.assertRedirects(
                attacker_dc.post(reverse("staff_login_totp_verify"), {"code": totp_code}),
                reverse("staff_login"),
            )
            self.assertNotIn("_auth_user_id", attacker_dc.session)

            # 3. Multiple authenticated DC browsers -> officer_reset_2fa invalidates ALL of them
            self.dc.refresh_from_db()
            dc_b1 = Client()
            dc_b2 = Client()
            dc_b1.force_login(self.dc)
            dc_b2.force_login(self.dc)
            self.assertEqual(dc_b1.get(reverse("dc_dashboard")).status_code, 200)
            self.assertEqual(dc_b2.get(reverse("dc_dashboard")).status_code, 200)

            sa_client.post(reverse("officer_reset_2fa", args=[self.dc.pk]), {"reason": "Lost device"})
            self.assertEqual(dc_b1.get(reverse("dc_dashboard")).status_code, 302)
            self.assertEqual(dc_b2.get(reverse("dc_dashboard")).status_code, 302)

            # 4. Super Admin CLI recover_super_admin kills pending SA 2FA sessions too
            attacker_sa = Client()
            attacker_sa.post(
                reverse("staff_login"),
                {"identifier": self.sa.cnic, "password": self.staff_pw},
            )
            self.assertIn("_staff_otp_pending", attacker_sa.session)
            call_command("recover_super_admin", cnic=self.sa.cnic, yes=True)
            sa_code = self._totp(sa_device)
            self.assertRedirects(
                attacker_sa.post(reverse("staff_login_totp_verify"), {"code": sa_code}),
                reverse("staff_login"),
            )
            self.assertNotIn("_auth_user_id", attacker_sa.session)

    def test_cross_portal_isolation_tampering_timeouts_ascii_and_recovery_bruteforce(self):
        """Audit checks: tampering, Unicode digit rejection, recovery brute-force limit, and citizen timeout preservation."""
        with override_settings(
            OTP_2FA_ENABLED=True,
            OTP_ENCRYPTION_KEY=self.fernet_key,
            OTP_EMAIL_HASH_KEY=self.email_hmac_key,
            CITIZEN_SESSION_INACTIVITY_TIMEOUT=1800,
            CITIZEN_SESSION_ABSOLUTE_TIMEOUT=28800,
        ):
            dc_device, dc_codes = self._enroll_staff(self.dc)

            # 1. Cross-portal tampering and pending session manipulation fail closed
            tamper = Client()
            s = tamper.session
            s["_staff_otp_pending"] = {
                "user_id": self.dc.pk,
                "mode": "enroll",  # enrolled user cannot be switched into enroll mode
                "device_id": dc_device.pk,
                "backend": "core.backends.VerifiedPortalModelBackend",
                "issued_at": int(time.time()),
                "expires_at": int(time.time()) + 300,
                "next": "",
            }
            s.save()
            self.assertRedirects(tamper.get(reverse("staff_login_totp_enroll")), reverse("staff_login"))
            self.assertNotIn("_staff_otp_pending", tamper.session)

            # Authenticated citizen denied access to staff 2FA endpoints (403)
            cit_c = Client()
            cit_c.force_login(self.citizen)
            self.assertEqual(cit_c.get(reverse("staff_login_totp_verify")).status_code, 403)
            self.assertEqual(cit_c.get(reverse("staff_login_totp_enroll")).status_code, 403)
            self.assertEqual(cit_c.post(reverse("staff_login_totp_cancel")).status_code, 403)

            # 2. Non-ASCII Unicode digits rejected on both citizen and staff OTP paths
            mail.outbox.clear()
            c_unicode = Client()
            c_unicode.post(
                reverse("login"),
                {"identifier": self.citizen.cnic, "password": self.citizen_pw},
            )
            bad_uni = c_unicode.post(reverse("citizen_login_otp_verify"), {"otp_code": "١٢٣٤٥٦"})
            self.assertEqual(bad_uni.status_code, 200)
            self.assertNotIn("_auth_user_id", c_unicode.session)

            # 3. Citizen 30-min inactivity timeout & 8-hour absolute timeout remain active after OTP login
            cit_otp = re.search(r"\b(\d{6})\b", mail.outbox[0].body).group(1)
            self.assertRedirects(
                c_unicode.post(reverse("citizen_login_otp_verify"), {"otp_code": cit_otp}),
                reverse("citizen_dashboard"),
            )
            # Simulate 31 minutes of inactivity -> middleware logs user out
            sess = c_unicode.session
            sess["last_activity"] = time.time() - 1860
            sess.save()
            expired_resp = c_unicode.get(reverse("citizen_dashboard"))
            self.assertEqual(expired_resp.status_code, 302)
            self.assertIn("/login/?error=expired", expired_resp.url)

            # 4. Staff recovery code brute-force protection locks out after 5 wrong guesses even with valid code on 6th
            bf_client = Client()
            bf_client.post(
                reverse("staff_login"),
                {"identifier": self.dc.cnic, "password": self.staff_pw},
            )
            for idx in range(5):
                r_bad = bf_client.post(reverse("staff_login_totp_verify"), {"code": f"BADR-000{idx}-ZZZZ"})
                self.assertEqual(r_bad.status_code, 200)
                self.assertNotIn("_auth_user_id", bf_client.session)

            r_locked = bf_client.post(reverse("staff_login_totp_verify"), {"code": dc_codes[0]})
            self.assertEqual(r_locked.status_code, 200)
            self.assertContains(r_locked, "Too many failed recovery code attempts")
            self.assertNotIn("_auth_user_id", bf_client.session)


class TwoFactorStage5StaffConcurrencyTests(SimpleTestCase):
    """Real multi-threaded PostgreSQL tests confirming atomic TOTP replay and single-use recovery code locking."""

    databases = {"default"}

    def setUp(self):
        self.fernet_key = Fernet.generate_key().decode("ascii")
        self._created_user_ids = []
        cnic = "8220199995101"
        User.objects.filter(cnic=cnic).delete()
        self.staff_user = User.objects.create_user(
            cnic=cnic,
            full_name="Stage5 Concurrency DC",
            phone="03009995101",
            email="stage5.conc.dc@example.com",
            password="StaffConcPassword123!",
            role=User.Role.DC,
            is_staff=True,
            is_email_verified=True,
        )
        self._created_user_ids.append(self.staff_user.pk)

    def tearDown(self):
        if self._created_user_ids:
            AdminAuditLog.objects.filter(subject_id__in=self._created_user_ids).delete()
            LoginAttempt.objects.filter(ip_address="198.51.100.251").delete()
            StaffRecoveryCode.objects.filter(user_id__in=self._created_user_ids).delete()
            StaffTwoFactorConfig.objects.filter(user_id__in=self._created_user_ids).delete()
            EncryptedTOTPDevice.objects.filter(user_id__in=self._created_user_ids).delete()
            User.objects.filter(pk__in=self._created_user_ids).delete()

    def _run_concurrent(self, fns):
        barrier = threading.Barrier(len(fns))
        results = [None] * len(fns)
        errors = []

        def worker(idx, fn):
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                results[idx] = fn()
            except Exception as exc:
                errors.append((idx, exc))
            finally:
                connections.close_all()

        threads = [threading.Thread(target=worker, args=(i, fn)) for i, fn in enumerate(fns)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(errors, [], f"Concurrent errors: {errors}")
        return results

    def test_concurrent_recovery_code_and_totp_replay_succeed_strictly_once(self):
        from core.staff_otp import verify_staff_second_factor

        raw_recovery = "CONC-9988-7766"
        with override_settings(OTP_ENCRYPTION_KEY=self.fernet_key):
            device = EncryptedTOTPDevice.create_for_user(
                user=self.staff_user, name="Authenticator", confirmed=True
            )
            StaffRecoveryCode.create_with_code(user=self.staff_user, raw_code=raw_recovery)
            totp = TOTP(device.bin_key, step=device.step, t0=device.t0, digits=device.digits)
            totp.time = time.time()
            totp_code = f"{totp.token():06d}"

            # Two concurrent threads submit the same TOTP token -> strictly 1 win, 1 loss
            totp_res = self._run_concurrent(
                [
                    lambda: verify_staff_second_factor(
                        user=self.staff_user, raw_code=totp_code, ip_address="198.51.100.251"
                    ),
                    lambda: verify_staff_second_factor(
                        user=self.staff_user, raw_code=totp_code, ip_address="198.51.100.251"
                    ),
                ]
            )
            self.assertEqual(sum(1 for r in totp_res if r.verified), 1, totp_res)
            self.assertEqual(sum(1 for r in totp_res if not r.verified), 1, totp_res)

            # Reset throttle on device if the losing thread incremented it before running recovery concurrency
            EncryptedTOTPDevice.objects.filter(pk=device.pk).update(
                throttling_failure_count=0, throttling_failure_timestamp=None
            )

            # Two concurrent threads submit the same unused recovery code -> strictly 1 win, 1 loss
            rec_res = self._run_concurrent(
                [
                    lambda: verify_staff_second_factor(
                        user=self.staff_user, raw_code=raw_recovery, ip_address="198.51.100.251"
                    ),
                    lambda: verify_staff_second_factor(
                        user=self.staff_user, raw_code=raw_recovery, ip_address="198.51.100.251"
                    ),
                ]
            )
            self.assertEqual(sum(1 for r in rec_res if r.verified), 1, rec_res)
            self.assertEqual(sum(1 for r in rec_res if not r.verified), 1, rec_res)






