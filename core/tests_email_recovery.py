import io
import os
import re
import smtplib
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import authenticate
from django.contrib.auth.tokens import default_token_generator
from django.core import mail
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from config.settings import _normalize_smtp_password, validate_email_settings
from core.checks import check_email_configuration
from core.email_service import (
    build_public_portal_url,
    hash_security_token,
    send_portal_email,
)
from core.forms import (
    CitizenSetPasswordForm,
    OfficerCreateForm,
    PortalStaffSetPasswordForm,
    SuperAdminCreateForm,
)
from core.models import (
    AdminAuditLog,
    AdminEmailChangeRequest,
    AssistantCommissioner,
    CitizenPasswordResetToken,
    EmailVerificationToken,
    PasswordResetSendLog,
    Tehsil,
    User,
)


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <deputycommissionermirpur@gmail.com>",
    PORTAL_PUBLIC_BASE_URL="http://127.0.0.1:8000",
)
class EmailRecoveryAndAuthRegressionTests(TestCase):
    """Regression suite for citizen password reset, public URLs, SMTP handling, and email safeguards."""

    def setUp(self):
        self.client = Client()
        self.rf = RequestFactory()
        self.password = "MirpurSafe!2026"
        self.new_password = "MirpurUpdated!2027"

        self.verified_citizen = User.objects.create_user(
            cnic="8220177001001",
            full_name="Verified Citizen",
            phone="03007701001",
            email="verified.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            is_email_verified=True,
            email_verification_required=True,
            email_verified_at=timezone.now(),
        )
        self.pending_citizen = User.objects.create_user(
            cnic="8220177001002",
            full_name="Pending Citizen",
            phone="03007701002",
            email="pending.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            is_email_verified=False,
            email_verification_required=True,
        )
        self.legacy_citizen_with_email = User.objects.create_user(
            cnic="8220177001003",
            full_name="Legacy Verified Citizen",
            phone="03007701003",
            email="legacy.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            is_email_verified=False,
            email_verification_required=False,
        )
        self.inactive_citizen = User.objects.create_user(
            cnic="8220177001004",
            full_name="Suspended Citizen",
            phone="03007701004",
            email="suspended.citizen@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=False,
            is_email_verified=True,
            email_verification_required=True,
        )

        self.super_admin = User.objects.create_user(
            cnic="8220177009001",
            full_name="Super Admin Officer",
            phone="03007709001",
            email="superadmin@example.com",
            password=self.password,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_active=True,
            must_change_password=False,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220177009002",
            full_name="Deputy Commissioner",
            phone="03007709002",
            email="dc.officer@example.com",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
            is_active=True,
            must_change_password=False,
        )

        self.login_url = reverse("login")
        self.forgot_url = reverse("citizen_forgot_password")
        self.forgot_done_url = reverse("citizen_forgot_password_done")
        self.reset_complete_url = reverse("citizen_password_reset_complete")
        self.staff_reset_url = reverse("staff_password_reset")
        self.admin_account_url = reverse("admin_my_account")

    def _extract_reset_path(self, email_message) -> str:
        match = re.search(r"https?://[^/\s]+(/reset-password/[^\s\"'<>]+)", email_message.body)
        self.assertIsNotNone(match, f"Reset URL not found in email body: {email_message.body}")
        return match.group(1)

    def _extract_staff_reset_path(self, email_message) -> str:
        match = re.search(r"https?://[^/\s]+(/staff/password-reset/confirm/[^\s\"'<>]+)", email_message.body)
        self.assertIsNotNone(match, f"Staff reset URL not found in email body: {email_message.body}")
        return match.group(1)

    def test_login_page_links_to_citizen_forgot_password(self):
        resp = self.client.get(self.login_url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, f'href="{self.forgot_url}"')
        self.assertNotContains(resp, "Feature Unavailable")

        forgot_resp = self.client.get(self.forgot_url)
        self.assertEqual(forgot_resp.status_code, 200)
        self.assertContains(forgot_resp, "Send Password Reset Link")

    def test_citizen_forgot_password_full_flow_and_authentication_after_reset(self):
        # Log in existing session first to confirm password reset invalidates active sessions
        self.assertTrue(self.client.login(username=self.verified_citizen.cnic, password=self.password))
        self.assertIn("_auth_user_id", self.client.session)

        anon_client = Client()
        post_resp = anon_client.post(
            self.forgot_url,
            {"email": "  VERIFIED.CITIZEN@example.com  "},
            REMOTE_ADDR="198.51.100.20",
        )
        self.assertRedirects(post_resp, self.forgot_done_url)
        self.assertEqual(len(mail.outbox), 1)

        sent_email = mail.outbox[0]
        self.assertEqual(sent_email.to, ["verified.citizen@example.com"])
        self.assertIn("deputycommissionermirpur@gmail.com", sent_email.from_email)
        self.assertIn("http://127.0.0.1:8000/reset-password/", sent_email.body)

        reset_path = self._extract_reset_path(sent_email)
        raw_token = reset_path.strip("/").split("/")[-1]
        token_row = CitizenPasswordResetToken.objects.get(user=self.verified_citizen)
        # Raw token is never stored in DB (only SHA-256 hash)
        self.assertNotEqual(token_row.token_hash, raw_token)
        self.assertEqual(token_row.token_hash, hash_security_token(raw_token))
        self.assertIsNone(token_row.used_at)

        # GET displays form without consuming token
        get_confirm = anon_client.get(reset_path)
        self.assertEqual(get_confirm.status_code, 200)
        self.assertContains(get_confirm, "Update Password")
        token_row.refresh_from_db()
        self.assertIsNone(token_row.used_at)

        # Weak / mismatched passwords rejected without consuming token
        mismatch_resp = anon_client.post(
            reset_path,
            {"new_password1": self.new_password, "new_password2": "Different!9999"},
        )
        self.assertEqual(mismatch_resp.status_code, 200)
        token_row.refresh_from_db()
        self.assertIsNone(token_row.used_at)

        # Valid reset updates password, consumes token, and invalidates older sessions
        confirm_resp = anon_client.post(
            reset_path,
            {"new_password1": self.new_password, "new_password2": self.new_password},
        )
        self.assertRedirects(confirm_resp, self.reset_complete_url)

        token_row.refresh_from_db()
        self.assertIsNotNone(token_row.used_at)
        self.verified_citizen.refresh_from_db()
        self.assertTrue(self.verified_citizen.is_email_verified)
        self.assertTrue(self.verified_citizen.is_active)

        # Old password rejected, new password authenticates cleanly
        self.assertIsNone(authenticate(username=self.verified_citizen.cnic, password=self.password))
        self.assertEqual(
            authenticate(username=self.verified_citizen.cnic, password=self.new_password),
            self.verified_citizen,
        )

        # Prior authenticated session was invalidated on password reset
        self.assertEqual(self.client.get(reverse("citizen_profile")).status_code, 302)

        # Citizen can sign in via /login/ with new password
        login_resp = anon_client.post(
            self.login_url,
            {"cnic": self.verified_citizen.cnic, "password": self.new_password},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertEqual(login_resp["Location"], reverse("citizen_dashboard"))

        # Reusing already-used link is rejected on both GET and POST
        reused_get = anon_client.get(reset_path)
        self.assertContains(reused_get, "already been used")
        reused_post = anon_client.post(
            reset_path,
            {"new_password1": "AnotherPass!888", "new_password2": "AnotherPass!888"},
        )
        self.assertEqual(reused_post.status_code, 400)

    def test_invalid_expired_superseded_and_cross_token_rejection(self):
        # Unrecognized token rejected cleanly
        bad_path = reverse("citizen_password_reset_confirm", kwargs={"token": "completely-invalid-token-123"})
        self.assertContains(self.client.get(bad_path), "invalid")
        self.assertEqual(self.client.post(bad_path).status_code, 400)

        # Email verification token cannot be used on password reset endpoint
        verify_token_raw = "verify-raw-sample-token-456"
        EmailVerificationToken.objects.create(
            user=self.verified_citizen,
            email=self.verified_citizen.email,
            token_hash=hash_security_token(verify_token_raw),
            expires_at=timezone.now() + timedelta(hours=12),
        )
        cross_path = reverse("citizen_password_reset_confirm", kwargs={"token": verify_token_raw})
        self.assertEqual(self.client.post(cross_path).status_code, 400)

        # Issue first reset token then supersede it with a second request
        with override_settings(PASSWORD_RESET_COOLDOWN_SECONDS=0):
            self.client.post(self.forgot_url, {"email": self.verified_citizen.email})
            first_path = self._extract_reset_path(mail.outbox[-1])
            first_raw = first_path.strip("/").split("/")[-1]
            first_row = CitizenPasswordResetToken.objects.get(token_hash=hash_security_token(first_raw))

            self.client.post(self.forgot_url, {"email": self.verified_citizen.email})
            second_path = self._extract_reset_path(mail.outbox[-1])
            second_raw = second_path.strip("/").split("/")[-1]
            second_row = CitizenPasswordResetToken.objects.get(token_hash=hash_security_token(second_raw))

        first_row.refresh_from_db()
        self.assertIsNotNone(first_row.superseded_at)
        sup_get = self.client.get(first_path)
        self.assertContains(sup_get, "newer password reset link was issued")
        self.assertEqual(
            self.client.post(
                first_path,
                {"new_password1": self.new_password, "new_password2": self.new_password},
            ).status_code,
            400,
        )

        # Expired second token is rejected without changing password
        second_row.expires_at = timezone.now() - timedelta(minutes=2)
        second_row.save(update_fields=["expires_at"])
        exp_get = self.client.get(second_path)
        self.assertContains(exp_get, "expired")
        exp_post = self.client.post(
            second_path,
            {"new_password1": self.new_password, "new_password2": self.new_password},
        )
        self.assertEqual(exp_post.status_code, 400)
        self.verified_citizen.refresh_from_db()
        self.assertTrue(self.verified_citizen.check_password(self.password))

    def test_unknown_pending_inactive_and_staff_emails_return_generic_response_and_rate_limit(self):
        # Unknown email receives exact identical redirect & page text as registered email, with zero mail sent
        unknown_resp = self.client.post(
            self.forgot_url,
            {"email": "no.such.citizen@example.com"},
            REMOTE_ADDR="198.51.100.31",
            follow=True,
        )
        self.assertEqual(unknown_resp.status_code, 200)
        self.assertContains(unknown_resp, "If an active, verified citizen account is registered")
        self.assertEqual(len(mail.outbox), 0)

        # Pending email-verification citizen does NOT get password reset (must verify email first)
        pending_resp = self.client.post(
            self.forgot_url,
            {"email": self.pending_citizen.email},
            REMOTE_ADDR="198.51.100.32",
            follow=True,
        )
        self.assertEqual(pending_resp.status_code, 200)
        self.assertContains(pending_resp, "If an active, verified citizen account is registered")
        self.assertEqual(len(mail.outbox), 0)
        self.pending_citizen.refresh_from_db()
        self.assertFalse(self.pending_citizen.is_email_verified)

        # Inactive citizen and staff account are ignored generically on citizen reset endpoint
        for addr in (self.inactive_citizen.email, self.dc_officer.email):
            resp = self.client.post(self.forgot_url, {"email": addr}, REMOTE_ADDR="198.51.100.33")
            self.assertRedirects(resp, self.forgot_done_url)
        self.assertEqual(len(mail.outbox), 0)

        # Neutral non-send attempts must NEVER record was_delivered=True
        self.assertTrue(
            PasswordResetSendLog.objects.filter(
                scope=PasswordResetSendLog.Scope.CITIZEN,
                user__isnull=True,
                was_delivered=False,
            ).exists()
        )
        self.assertFalse(
            PasswordResetSendLog.objects.filter(
                user__isnull=True,
                was_delivered=True,
            ).exists()
        )

        # Legacy citizen without email_verification_required IS eligible
        legacy_resp = self.client.post(
            self.forgot_url,
            {"email": self.legacy_citizen_with_email.email},
            REMOTE_ADDR="198.51.100.34",
        )
        self.assertRedirects(legacy_resp, self.forgot_done_url)
        self.assertEqual(len(mail.outbox), 1)

        # Uniform rate-limiting applies equally to unknown and known emails
        cooldown_resp = self.client.post(
            self.forgot_url,
            {"email": "no.such.citizen@example.com"},
            REMOTE_ADDR="198.51.100.35",
        )
        self.assertEqual(cooldown_resp.status_code, 200)
        self.assertContains(cooldown_resp, "Please wait a moment before requesting another password reset email.")

        # Hourly cap per IP blocks rapid spraying across distinct emails, ignoring spoofed XFF
        with override_settings(PASSWORD_RESET_COOLDOWN_SECONDS=0, PASSWORD_RESET_HOURLY_LIMIT_PER_IP=3):
            for idx in range(3):
                r = self.client.post(
                    self.forgot_url,
                    {"email": f"spray{idx}@example.com"},
                    REMOTE_ADDR="203.0.113.55",
                    HTTP_X_FORWARDED_FOR=f"10.0.0.{idx + 1}",
                )
                self.assertRedirects(r, self.forgot_done_url)
            blocked = self.client.post(
                self.forgot_url,
                {"email": "sprayover@example.com"},
                REMOTE_ADDR="203.0.113.55",
                HTTP_X_FORWARDED_FOR="10.99.99.99",
            )
            self.assertEqual(blocked.status_code, 200)
            self.assertContains(blocked, "Too many password reset requests from your connection")

    def test_production_and_dev_reset_url_generation_ignores_host_header(self):
        rel_path = "/reset-password/sample-token/"

        # Production enforces PORTAL_PUBLIC_BASE_URL and HTTPS, ignoring arbitrary HTTP_HOST
        spoofed_req = self.rf.get(rel_path, HTTP_HOST="evil.attacker.example")
        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="https://portal.mirpur.gov.example",
        ):
            self.assertEqual(
                build_public_portal_url(rel_path, request=spoofed_req),
                "https://portal.mirpur.gov.example/reset-password/sample-token/",
            )

        with override_settings(DEBUG=False, IS_TESTING=False, PORTAL_PUBLIC_BASE_URL=""):
            with self.assertRaises(ImproperlyConfigured):
                build_public_portal_url(rel_path, request=spoofed_req)

        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="http://insecure.mirpur.example",
        ):
            with self.assertRaises(ImproperlyConfigured):
                build_public_portal_url(rel_path, request=spoofed_req)

        # Development preserves local localhost/127.0.0.1 URLs and ignores untrusted hosts
        local_req = self.rf.get(rel_path, HTTP_HOST="localhost:8000")
        with override_settings(DEBUG=True, IS_TESTING=False, PORTAL_PUBLIC_BASE_URL=""):
            self.assertEqual(
                build_public_portal_url(rel_path, request=local_req),
                "http://localhost:8000/reset-password/sample-token/",
            )
            self.assertEqual(
                build_public_portal_url(rel_path, request=spoofed_req),
                "http://127.0.0.1:8000/reset-password/sample-token/",
            )

        # End-to-end citizen + staff emails embed PORTAL_PUBLIC_BASE_URL even when HTTP_HOST is localhost
        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            ALLOWED_HOSTS=["127.0.0.1", "localhost", "testserver", "spoofed.invalid"],
            PORTAL_PUBLIC_BASE_URL="https://portal.mirpur.gov.example",
        ):
            self.client.post(
                self.forgot_url,
                {"email": self.verified_citizen.email},
                HTTP_HOST="spoofed.invalid",
            )
            self.assertIn("https://portal.mirpur.gov.example/reset-password/", mail.outbox[-1].body)
            self.assertNotIn("spoofed.invalid", mail.outbox[-1].body)

            self.client.force_login(self.super_admin)
            self.client.post(
                self.staff_reset_url,
                {"email": self.dc_officer.email},
                HTTP_HOST="spoofed.invalid",
            )
            self.assertIn("https://portal.mirpur.gov.example/staff/password-reset/confirm/", mail.outbox[-1].body)
            self.assertNotIn("spoofed.invalid", mail.outbox[-1].body)

    def test_existing_staff_password_reset_flow_and_rbac_preserved(self):
        # Non-Super-Admin officer remains forbidden (403)
        self.client.force_login(self.dc_officer)
        self.assertEqual(self.client.get(self.staff_reset_url).status_code, 403)
        self.assertEqual(self.client.post(self.staff_reset_url, {"email": self.dc_officer.email}).status_code, 403)

        # Super Admin initiates reset for DC officer
        self.client.force_login(self.super_admin)
        resp = self.client.post(self.staff_reset_url, {"email": self.dc_officer.email})
        self.assertRedirects(resp, reverse("password_reset_done"))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.dc_officer.email])
        self.assertIn("http://127.0.0.1:8000/staff/password-reset/confirm/", mail.outbox[0].body)

        staff_reset_path = self._extract_staff_reset_path(mail.outbox[0])
        get_confirm = self.client.get(staff_reset_path)
        self.assertEqual(get_confirm.status_code, 302)
        confirm_resp = self.client.post(
            get_confirm["Location"],
            {"new_password1": self.new_password, "new_password2": self.new_password},
            follow=True,
        )
        self.assertEqual(confirm_resp.status_code, 200)
        self.assertContains(confirm_resp, "Password Reset Complete")
        self.assertEqual(
            authenticate(username=self.dc_officer.cnic, password=self.new_password),
            self.dc_officer,
        )

    def test_smtp_delivery_failure_handling_and_sanitized_logging(self):
        fake_secret = "SecretAppPass1234"

        # 1) Citizen forgot-password preserves generic response and logs sanitized message without secret or token
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_HOST_USER="sender@gmail.com",
            EMAIL_HOST_PASSWORD=fake_secret,
        ):
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted"),
            ):
                with self.assertLogs("core.email_service", level="WARNING") as cm:
                    resp = self.client.post(
                        self.forgot_url,
                        {"email": self.verified_citizen.email},
                        REMOTE_ADDR="198.51.100.40",
                        follow=True,
                    )
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "If an active, verified citizen account is registered")
        joined_logs = "\n".join(cm.output)
        self.assertIn("SMTP auth failed", joined_logs)
        self.assertNotIn(fake_secret, joined_logs)
        self.assertNotIn("/reset-password/", joined_logs)
        self.assertFalse(
            PasswordResetSendLog.objects.filter(
                scope=PasswordResetSendLog.Scope.CITIZEN,
                email=self.verified_citizen.email,
                was_delivered=False,
            ).count() == 0
        )

        # 2) Staff password reset handles SMTP connection failure safely without HTTP 500 or credential leaks
        self.client.force_login(self.super_admin)
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_HOST_USER="sender@gmail.com",
            EMAIL_HOST_PASSWORD=fake_secret,
        ):
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPConnectError(421, "Service unavailable"),
            ):
                with self.assertLogs("core.email_service", level="WARNING") as staff_logs:
                    staff_resp = self.client.post(
                        self.staff_reset_url,
                        {"email": self.dc_officer.email},
                        follow=True,
                    )
        self.assertEqual(staff_resp.status_code, 200)
        self.assertContains(staff_resp, "If an officer account exists")
        self.assertNotIn(fake_secret, "\n".join(staff_logs.output))
        self.assertTrue(
            PasswordResetSendLog.objects.filter(
                scope=PasswordResetSendLog.Scope.STAFF,
                email=self.dc_officer.email,
                was_delivered=False,
            ).exists()
        )

        # 3) Super Admin email change rolls back AdminEmailChangeRequest cleanly on SMTP failure (including partial 2nd send fail)
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_HOST_USER="sender@gmail.com",
            EMAIL_HOST_PASSWORD=fake_secret,
        ):
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=[None, smtplib.SMTPException("Temporary mail relay failure")],
            ):
                with self.assertLogs("core.email_service", level="WARNING") as admin_logs:
                    change_resp = self.client.post(
                        self.admin_account_url,
                        {
                            "action": "change_email",
                            "new_email": "new.superadmin@example.com",
                            "current_password": self.password,
                        },
                    )
        self.assertEqual(change_resp.status_code, 200)
        self.assertContains(change_resp, "Unable to send email-change confirmation right now")
        self.assertFalse(
            AdminEmailChangeRequest.objects.filter(
                user=self.super_admin,
                new_email="new.superadmin@example.com",
                status=AdminEmailChangeRequest.Status.PENDING,
            ).exists()
        )
        self.assertNotIn(fake_secret, "\n".join(admin_logs.output))

    def test_admin_email_change_uses_public_url_when_delivery_succeeds(self):
        self.client.force_login(self.super_admin)
        with override_settings(
            DEBUG=False,
            IS_TESTING=False,
            PORTAL_PUBLIC_BASE_URL="https://admin-portal.mirpur.example",
        ):
            resp = self.client.post(
                self.admin_account_url,
                {
                    "action": "change_email",
                    "new_email": "new.admin@mirpur.example",
                    "current_password": self.password,
                },
            )
        self.assertRedirects(resp, self.admin_account_url)
        self.assertEqual(len(mail.outbox), 2)
        self.assertIn("https://admin-portal.mirpur.example/portal-admin/my-account/confirm-email/", mail.outbox[0].body)
        self.assertIn("https://admin-portal.mirpur.example/portal-admin/my-account/confirm-email/", mail.outbox[1].body)

    def test_email_configuration_safeguards_and_system_checks(self):
        # Normalizes Gmail 4x4 App Password spacing without modifying non-Gmail passwords
        self.assertEqual(
            _normalize_smtp_password("abcd efgh ijkl mnop", "smtp.gmail.com"),
            "abcdefghijklmnop",
        )
        self.assertEqual(
            _normalize_smtp_password("  pass with spaces  ", "smtp.other.example"),
            "pass with spaces",
        )

        # Rejects incompatible TLS + SSL, bad port, bad timeout, empty EMAIL_HOST
        with self.assertRaises(ImproperlyConfigured):
            validate_email_settings(
                email_backend="django.core.mail.backends.smtp.EmailBackend",
                email_host="smtp.gmail.com",
                email_port=587,
                email_use_tls=True,
                email_use_ssl=True,
                email_timeout=15,
            )
        with self.assertRaises(ImproperlyConfigured):
            validate_email_settings(
                email_backend="django.core.mail.backends.smtp.EmailBackend",
                email_host="smtp.gmail.com",
                email_port=0,
                email_use_tls=True,
                email_use_ssl=False,
                email_timeout=15,
            )
        with self.assertRaises(ImproperlyConfigured):
            validate_email_settings(
                email_backend="django.core.mail.backends.smtp.EmailBackend",
                email_host="smtp.gmail.com",
                email_port=587,
                email_use_tls=True,
                email_use_ssl=False,
                email_timeout=0,
            )

        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_PORT=587,
            EMAIL_USE_TLS=True,
            EMAIL_USE_SSL=True,
            EMAIL_TIMEOUT=15,
            EMAIL_HOST_USER="",
            EMAIL_HOST_PASSWORD="",
        ):
            issue_ids = {item.id for item in check_email_configuration(None)}
            self.assertIn("core.E001", issue_ids)
            self.assertIn("core.W001", issue_ids)
            self.assertIn("core.W002", issue_ids)

        # send_portal_email classifies recipient refusal and missing credentials safely
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_HOST_USER="sender@gmail.com",
            EMAIL_HOST_PASSWORD="SecretAppPassword123",
            EMAIL_USE_TLS=True,
            EMAIL_USE_SSL=False,
        ):
            with patch(
                "core.email_service.EmailMultiAlternatives.send",
                side_effect=smtplib.SMTPRecipientsRefused({"bad@example.com": (550, b"User unknown")}),
            ):
                ok_refused, err_refused = send_portal_email(
                    subject="Test",
                    text_body="Body",
                    recipient_list=["bad@example.com"],
                    scope="Test",
                )
                self.assertFalse(ok_refused)
                self.assertEqual(err_refused, "smtp_recipient_refused")

        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
            EMAIL_HOST="smtp.gmail.com",
            EMAIL_HOST_USER="sender@gmail.com",
            EMAIL_HOST_PASSWORD="",
            EMAIL_USE_TLS=True,
            EMAIL_USE_SSL=False,
        ):
            ok, err = send_portal_email(
                subject="Test",
                text_body="Body",
                recipient_list=["citizen@example.com"],
                scope="Test",
            )
            self.assertFalse(ok)
            self.assertEqual(err, "missing_smtp_password")

    def test_existing_signup_verification_and_resend_still_work(self):
        signup_url = reverse("register")
        resend_url = reverse("verify_email_resend")

        with override_settings(DEFAULT_FROM_EMAIL="Mirpur Portal <configured.sender@example.org>"):
            signup_resp = self.client.post(
                signup_url,
                {
                    "full_name": "Regression Signup Citizen",
                    "cnic": "8220177001099",
                    "phone": "03007701099",
                    "email": "regression.signup@example.com",
                    "password": self.password,
                    "confirm_password": self.password,
                },
            )
            self.assertRedirects(signup_resp, reverse("verify_email_pending"))
            self.assertEqual(len(mail.outbox), 1)
            self.assertEqual(mail.outbox[0].from_email, "Mirpur Portal <configured.sender@example.org>")

            with override_settings(EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS=0):
                resend_resp = self.client.post(
                    resend_url,
                    {"email": "regression.signup@example.com"},
                )
                self.assertRedirects(resend_resp, reverse("verify_email_pending"))
            self.assertEqual(len(mail.outbox), 2)
            self.assertEqual(mail.outbox[1].from_email, "Mirpur Portal <configured.sender@example.org>")

            # Verified citizen forgot-password uses the exact same configured sender
            self.client.post(self.forgot_url, {"email": self.verified_citizen.email})
            self.assertEqual(len(mail.outbox), 3)
            self.assertEqual(mail.outbox[2].from_email, "Mirpur Portal <configured.sender@example.org>")

        match = re.search(r"https?://[^/\s]+(/verify-email/[^\s\"'<>]+)", mail.outbox[1].body)
        self.assertIsNotNone(match)
        self.client.post(match.group(1))
        created = User.objects.get(cnic="8220177001099")
        self.assertTrue(created.is_email_verified)
        self.assertFalse(created.needs_email_verification)

    def test_no_hardcoded_gmail_credentials_in_settings(self):
        from pathlib import Path
        settings_source = (Path(__file__).resolve().parent.parent / "config" / "settings.py").read_text(encoding="utf-8")
        self.assertNotIn("@gmail.com", settings_source)

    def test_citizen_password_reset_rejects_current_password_and_weak_inputs(self):
        expected_msg = "Your new password must be different from your current password."

        # Direct form validation checks
        same_form = CitizenSetPasswordForm(
            self.verified_citizen,
            {"new_password1": self.password, "new_password2": self.password},
        )
        self.assertFalse(same_form.is_valid())
        self.assertIn(expected_msg, same_form.errors.get("new_password1", []))

        # Issue citizen reset token through forgot-password endpoint
        self.client.post(self.forgot_url, {"email": self.verified_citizen.email})
        self.assertEqual(len(mail.outbox), 1)
        reset_path = self._extract_reset_path(mail.outbox[0])
        token_row = CitizenPasswordResetToken.objects.get(user=self.verified_citizen)

        # 1. Existing password rejected with exact message; token NOT consumed
        same_resp = self.client.post(
            reset_path,
            {"new_password1": self.password, "new_password2": self.password},
        )
        self.assertEqual(same_resp.status_code, 200)
        self.assertContains(same_resp, expected_msg)
        token_row.refresh_from_db()
        self.assertIsNone(token_row.used_at)

        # 2. Weak passwords rejected (numeric-only, too short, common, similarity, missing composition classes)
        for weak_pw in (
            "12345678",
            "Ab!1",
            "password",
            "P@ssw0rd",
            "verified.citizen",
            "onlylower1!",
            "ONLYUPPER1!",
            "NoNumberHere!Aa",
            "NoSpecial123Aa",
            "8220177001001!Aa",
        ):
            weak_resp = self.client.post(
                reset_path,
                {"new_password1": weak_pw, "new_password2": weak_pw},
            )
            self.assertEqual(weak_resp.status_code, 200)
            self.assertContains(weak_resp, "Update Password")
            token_row.refresh_from_db()
            self.assertIsNone(token_row.used_at)

        # 3. Password mismatch rejected without consuming token
        mismatch_resp = self.client.post(
            reset_path,
            {"new_password1": self.new_password, "new_password2": "AnotherValid!9999"},
        )
        self.assertEqual(mismatch_resp.status_code, 200)
        self.assertContains(mismatch_resp, "didn’t match")
        token_row.refresh_from_db()
        self.assertIsNone(token_row.used_at)

        # 4. Different valid password accepted and consumes token
        ok_resp = self.client.post(
            reset_path,
            {"new_password1": self.new_password, "new_password2": self.new_password},
        )
        self.assertRedirects(ok_resp, self.reset_complete_url)
        token_row.refresh_from_db()
        self.assertIsNotNone(token_row.used_at)

        # 5. Previous password no longer works; new password works on /login/
        old_login = self.client.post(
            self.login_url,
            {"cnic": self.verified_citizen.cnic, "password": self.password},
        )
        self.assertEqual(old_login.status_code, 200)
        self.assertIsNone(authenticate(username=self.verified_citizen.cnic, password=self.password))

        new_login = self.client.post(
            self.login_url,
            {"cnic": self.verified_citizen.cnic, "password": self.new_password},
        )
        self.assertEqual(new_login.status_code, 302)
        self.assertEqual(new_login["Location"], reverse("citizen_dashboard"))

        # 6. Previously consumed reset link remains invalid
        reused_get = self.client.get(reset_path)
        self.assertContains(reused_get, "already been used")
        self.assertEqual(
            self.client.post(
                reset_path,
                {"new_password1": "EvenNewerPass!2028", "new_password2": "EvenNewerPass!2028"},
            ).status_code,
            400,
        )

    def test_staff_password_reset_rejects_current_password_and_weak_inputs(self):
        expected_msg = "Your new password must be different from your current password."

        # Direct form check
        same_staff_form = PortalStaffSetPasswordForm(
            self.dc_officer,
            {"new_password1": self.password, "new_password2": self.password},
        )
        self.assertFalse(same_staff_form.is_valid())
        self.assertIn(expected_msg, same_staff_form.errors.get("new_password1", []))

        self.client.force_login(self.super_admin)
        self.client.post(self.staff_reset_url, {"email": self.dc_officer.email})
        self.assertEqual(len(mail.outbox), 1)
        staff_reset_path = self._extract_staff_reset_path(mail.outbox[0])

        get_confirm = self.client.get(staff_reset_path)
        self.assertEqual(get_confirm.status_code, 302)
        set_pw_url = get_confirm["Location"]

        # 1. Existing password rejected with exact message; reset token remains usable
        same_resp = self.client.post(
            set_pw_url,
            {"new_password1": self.password, "new_password2": self.password},
        )
        self.assertEqual(same_resp.status_code, 200)
        self.assertContains(same_resp, expected_msg)
        self.assertContains(same_resp, "Update Password")

        # 2. Weak passwords rejected; reset token remains usable
        for weak_pw in ("12345678", "Ab!1", "password", "dc.officer"):
            weak_resp = self.client.post(
                set_pw_url,
                {"new_password1": weak_pw, "new_password2": weak_pw},
            )
            self.assertEqual(weak_resp.status_code, 200)
            self.assertContains(weak_resp, "Update Password")

        # 3. Mismatch rejected
        mismatch_resp = self.client.post(
            set_pw_url,
            {"new_password1": self.new_password, "new_password2": "Mismatch!9999"},
        )
        self.assertEqual(mismatch_resp.status_code, 200)
        self.assertContains(mismatch_resp, "didn’t match")

        # 4. Different valid password accepted
        ok_resp = self.client.post(
            set_pw_url,
            {"new_password1": self.new_password, "new_password2": self.new_password},
            follow=True,
        )
        self.assertEqual(ok_resp.status_code, 200)
        self.assertContains(ok_resp, "Password Reset Complete")

        # 5. Old password fails and new password logs in cleanly on /staff/login/
        officer_client = Client()
        staff_login_url = reverse("staff_login")
        old_login = officer_client.post(
            staff_login_url,
            {"identifier": self.dc_officer.cnic, "password": self.password},
        )
        self.assertEqual(old_login.status_code, 200)
        self.assertIsNone(authenticate(username=self.dc_officer.cnic, password=self.password))

        new_login = officer_client.post(
            staff_login_url,
            {"identifier": self.dc_officer.cnic, "password": self.new_password},
        )
        self.assertEqual(new_login.status_code, 302)

        # 6. Previously consumed reset link remains invalid
        reused_get = self.client.get(staff_reset_path)
        self.assertEqual(reused_get.status_code, 200)
        self.assertContains(reused_get, "password reset link was invalid")
        self.assertNotContains(reused_get, "Update Password")
        self.assertEqual(
            authenticate(username=self.dc_officer.cnic, password=self.new_password),
            self.dc_officer,
        )


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="Mirpur Citizen Portal <ssgclucth@gmail.com>",
    PORTAL_PUBLIC_BASE_URL="https://portal.mirpur.gov.example",
    PASSWORD_RESET_COOLDOWN_SECONDS=60,
    PASSWORD_RESET_HOURLY_LIMIT_PER_EMAIL=5,
    PASSWORD_RESET_HOURLY_LIMIT_PER_IP=15,
)
class SuperAdminPasswordRecoveryTests(TestCase):
    """Security and isolation suite for Super Admin password recovery, CLI recovery, and officer resets."""

    def setUp(self):
        self.client = Client()
        self.password = "AdminInitial!2026"
        self.new_password = "AdminRecovered!2027"
        self.ac_office, _ = AssistantCommissioner.objects.get_or_create(
            name="Mirpur", defaults={"is_active": True}
        )
        self.tehsil_ref, _ = Tehsil.objects.get_or_create(
            name="Mirpur",
            defaults={"ac": self.ac_office, "is_active": True},
        )

        self.super_admin = User.objects.create_user(
            cnic="8220199001001",
            full_name="Verified Super Admin",
            phone="03009901001",
            email="verified.sa@example.com",
            password=self.password,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_active=True,
            is_email_verified=True,
            must_change_password=False,
        )
        self.unverified_sa = User.objects.create_user(
            cnic="8220199001002",
            full_name="Unverified Super Admin",
            phone="03009901002",
            email="unverified.sa@example.com",
            password=self.password,
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_active=True,
            is_email_verified=False,
            must_change_password=False,
        )
        self.dc_officer = User.objects.create_user(
            cnic="8220199002001",
            full_name="Deputy Commissioner",
            phone="03009902001",
            email="dc.mirpur@example.com",
            password=self.password,
            role=User.Role.DC,
            is_staff=True,
            is_active=True,
            is_email_verified=True,
        )
        self.ac_officer = User.objects.create_user(
            cnic="8220199002002",
            full_name="Assistant Commissioner",
            phone="03009902002",
            email="ac.mirpur@example.com",
            password=self.password,
            role=User.Role.AC,
            tehsil="Mirpur",
            is_staff=True,
            is_active=True,
            is_email_verified=True,
        )
        self.tehsildar_officer = User.objects.create_user(
            cnic="8220199002003",
            full_name="Tehsildar Officer",
            phone="03009902003",
            email="tehsildar.mirpur@example.com",
            password=self.password,
            role=User.Role.TEHSILDAR,
            tehsil="Mirpur",
            is_staff=True,
            is_active=True,
            is_email_verified=True,
        )
        self.citizen = User.objects.create_user(
            cnic="8220199003001",
            full_name="Verified Citizen",
            phone="03009903001",
            email="citizen.mirpur@example.com",
            password=self.password,
            role=User.Role.CITIZEN,
            is_active=True,
            is_email_verified=True,
            email_verification_required=True,
        )

        self.staff_login_url = reverse("staff_login")
        self.sa_forgot_url = reverse("super_admin_forgot_password")
        self.sa_done_url = reverse("super_admin_forgot_password_done")
        self.sa_complete_url = reverse("super_admin_password_reset_complete")

    def _extract_sa_reset_path(self, email_message) -> str:
        match = re.search(
            r"https?://[^/\s]+(/staff/super-admin/reset-password/[^\s\"'<>]+)",
            email_message.body,
        )
        self.assertIsNotNone(match, f"Super Admin reset URL missing from email: {email_message.body}")
        return match.group(1)

    def test_staff_login_has_super_admin_recovery_and_no_hardcoded_localhost_links(self):
        resp = self.client.get(self.staff_login_url)
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, f'href="{self.sa_forgot_url}"')
        self.assertContains(resp, "Super Admin Forgot Password?")
        self.assertContains(resp, f'href="{reverse("login")}"')
        self.assertContains(resp, f'href="{reverse("home")}"')
        self.assertNotContains(resp, "127.0.0.1:8000")
        self.assertNotContains(resp, "localhost:8000")

    def test_verified_super_admin_self_service_recovery_single_use_session_invalidation_and_audit(self):
        session_client = Client()
        session_client.force_login(self.super_admin)
        self.assertEqual(session_client.get("/portal-admin/").status_code, 200)

        mail.outbox.clear()
        resp = self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.10",
        )
        self.assertRedirects(resp, self.sa_done_url)
        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertEqual(sent.to, [self.super_admin.email])
        self.assertIn("https://portal.mirpur.gov.example/staff/super-admin/reset-password/", sent.body)

        reset_path = self._extract_sa_reset_path(sent)
        get_confirm = self.client.get(reset_path)
        self.assertEqual(get_confirm.status_code, 200)
        self.assertContains(get_confirm, "Set New Password")

        # Reject CNIC (raw and formatted) as new password
        for cnic_pw in (self.super_admin.cnic, self.super_admin.formatted_cnic):
            cnic_resp = self.client.post(
                reset_path,
                {"new_password1": cnic_pw, "new_password2": cnic_pw},
            )
            self.assertEqual(cnic_resp.status_code, 200)
            self.assertContains(cnic_resp, "CNIC")

        # Valid new password completes reset
        ok_resp = self.client.post(
            reset_path,
            {"new_password1": self.new_password, "new_password2": self.new_password},
        )
        self.assertRedirects(ok_resp, self.sa_complete_url)

        self.super_admin.refresh_from_db()
        self.assertTrue(self.super_admin.check_password(self.new_password))
        self.assertFalse(self.super_admin.check_password(self.password))
        self.assertFalse(self.super_admin.must_change_password)

        # Prior Super Admin session was invalidated
        after_reset = session_client.get("/portal-admin/")
        self.assertEqual(after_reset.status_code, 302)

        # Single-use: link cannot be reused
        reused_get = self.client.get(reset_path)
        self.assertContains(reused_get, "already been used")

        # Audit log recorded without plaintext password
        audit = AdminAuditLog.objects.filter(
            subject=self.super_admin,
            event=AdminAuditLog.Event.PASSWORD_RESET,
        ).order_by("-timestamp").first()
        self.assertIsNotNone(audit)
        self.assertNotIn(self.new_password, audit.note)

    def test_unverified_dc_ac_tehsildar_citizen_and_unknown_never_receive_sa_reset_generic_response(self):
        generic_done_html = self.client.get(self.sa_done_url).content.decode("utf-8")

        for idx, target_email in enumerate(
            [
                self.unverified_sa.email,
                self.dc_officer.email,
                self.ac_officer.email,
                self.tehsildar_officer.email,
                self.citizen.email,
                "nobody@example.com",
            ],
            start=1,
        ):
            mail.outbox.clear()
            resp = self.client.post(
                self.sa_forgot_url,
                {"email": target_email},
                REMOTE_ADDR=f"203.0.113.{50 + idx}",
                follow=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(len(mail.outbox), 0, f"Unexpected email sent for {target_email}")
            self.assertEqual(resp.content.decode("utf-8"), generic_done_html)

    def test_super_admin_recovery_rate_limiting_enforced(self):
        mail.outbox.clear()
        first = self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.70",
        )
        self.assertRedirects(first, self.sa_done_url)
        self.assertEqual(len(mail.outbox), 1)

        second = self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.70",
        )
        self.assertEqual(second.status_code, 200)
        self.assertContains(second, "Please wait a moment")
        self.assertEqual(len(mail.outbox), 1)

    def test_super_admin_token_cannot_be_used_on_citizen_endpoint_and_vice_versa(self):
        mail.outbox.clear()
        self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.80",
        )
        sa_path = self._extract_sa_reset_path(mail.outbox[0])
        sa_token = sa_path.strip("/").split("/")[-1]

        # Super Admin token fails on citizen reset endpoint
        citizen_confirm_url = reverse("citizen_password_reset_confirm", kwargs={"token": sa_token})
        resp = self.client.get(citizen_confirm_url)
        self.assertEqual(resp.status_code, 200)
        self.assertNotContains(resp, "Create a strong new password")

        # Citizen token fails on Super Admin reset endpoint
        mail.outbox.clear()
        self.client.post(
            reverse("citizen_forgot_password"),
            {"email": self.citizen.email},
            REMOTE_ADDR="203.0.113.81",
        )
        c_match = re.search(r"(/reset-password/[^\s\"'<>]+)", mail.outbox[0].body)
        self.assertIsNotNone(c_match)
        c_token = c_match.group(1).strip("/").split("/")[-1]
        sa_confirm_with_c_token = reverse("super_admin_password_reset_confirm", kwargs={"token": c_token})
        sa_resp = self.client.get(sa_confirm_with_c_token)
        self.assertContains(sa_resp, "restricted to eligible Super Administrator accounts")

    def test_super_admin_expired_and_superseded_tokens_rejected(self):
        mail.outbox.clear()
        self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.82",
        )
        first_path = self._extract_sa_reset_path(mail.outbox[0])

        # Advance timestamps outside cooldown window cleanly and issue a newer token
        PasswordResetSendLog.objects.filter(email=self.super_admin.email).update(
            timestamp=timezone.now() - timedelta(minutes=5)
        )
        self.client.post(
            self.sa_forgot_url,
            {"email": self.super_admin.email},
            REMOTE_ADDR="203.0.113.83",
        )
        second_path = self._extract_sa_reset_path(mail.outbox[-1])

        # First link is superseded
        resp_old = self.client.get(first_path)
        self.assertContains(resp_old, "newer password reset link was issued")

        # Expire the second token explicitly
        second_token = second_path.strip("/").split("/")[-1]
        CitizenPasswordResetToken.objects.filter(
            token_hash=hash_security_token(second_token)
        ).update(expires_at=timezone.now() - timedelta(minutes=1))
        resp_exp = self.client.get(second_path)
        self.assertContains(resp_exp, "expired")

    def test_super_admin_recovery_email_verification_in_my_account(self):
        client = Client()
        client.force_login(self.unverified_sa)
        mail.outbox.clear()
        resp = client.post(
            reverse("admin_my_account"),
            {"action": "verify_recovery_email"},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        match = re.search(
            r"https?://[^/\s]+(/portal-admin/my-account/verify-email/[^\s\"'<>]+)",
            mail.outbox[0].body,
        )
        self.assertIsNotNone(match)
        verify_path = match.group(1)

        # Foreign Super Admin cannot redeem it
        foreign_client = Client()
        foreign_client.force_login(self.super_admin)
        foreign_client.get(verify_path)
        self.unverified_sa.refresh_from_db()
        self.assertFalse(self.unverified_sa.is_email_verified)

        # Owner Super Admin redeems it
        ok_resp = client.get(verify_path, follow=True)
        self.assertEqual(ok_resp.status_code, 200)
        self.unverified_sa.refresh_from_db()
        self.assertTrue(self.unverified_sa.is_email_verified)

    def test_officer_random_temp_reset_rejects_cnic_and_preserves_role_restrictions(self):
        sa_client = Client()
        sa_client.force_login(self.super_admin)

        # CNIC rejected in OfficerResetPasswordForm endpoint
        cnic_reset = sa_client.post(
            f"/portal-admin/officers/{self.dc_officer.id}/reset-password/",
            {"new_password": self.dc_officer.cnic, "confirm_new_password": self.dc_officer.cnic},
            follow=True,
        )
        self.assertContains(cnic_reset, "CNIC")
        self.assertIsNotNone(authenticate(username=self.dc_officer.cnic, password=self.password))

        # CNIC rejected in OfficerCreateForm
        create_form = OfficerCreateForm(
            data={
                "full_name": "Test Tehsildar",
                "cnic": "82201-5555555-1",
                "phone": "03005555551",
                "email": "test.teh@example.com",
                "role": User.Role.TEHSILDAR,
                "ac_jurisdiction": str(self.ac_office.id),
                "tehsil_jurisdiction": str(self.tehsil_ref.id),
                "account_password": "8220155555551",
                "confirm_password": "8220155555551",
            }
        )
        self.assertFalse(create_form.is_valid())
        self.assertIn("account_password", create_form.errors)

        # Server-side random temporary password reset works for DC/AC/Tehsildar
        officer_session = Client()
        officer_session.force_login(self.dc_officer)
        self.assertEqual(officer_session.get("/dashboard/dc/").status_code, 200)

        rand_resp = sa_client.post(
            f"/portal-admin/officers/{self.dc_officer.id}/reset-password/",
            {"generate_random": "on"},
            follow=True,
        )
        self.assertEqual(rand_resp.status_code, 200)
        self.dc_officer.refresh_from_db()
        self.assertFalse(self.dc_officer.check_password(self.password))
        self.assertFalse(self.dc_officer.must_change_password)
        # Old session invalidated
        self.assertEqual(officer_session.get("/dashboard/dc/").status_code, 302)

        # Newly provisioned Super Admin requires password change at first login
        sa_create = SuperAdminCreateForm(
            data={
                "full_name": "Handover Admin",
                "cnic": "82201-6666666-1",
                "phone": "03006666661",
                "email": "handover.sa@example.com",
                "account_password": "HandoverTemp!2026",
                "confirm_password": "HandoverTemp!2026",
            }
        )
        self.assertTrue(sa_create.is_valid(), sa_create.errors)
        new_sa = sa_create.save()
        self.assertTrue(new_sa.must_change_password)

    def test_emergency_cli_super_admin_recovery_and_role_restrictions(self):
        # Rejects non-Super Admin roles cleanly
        for non_sa in (self.dc_officer, self.ac_officer, self.tehsildar_officer, self.citizen):
            with self.assertRaises(CommandError):
                call_command("recover_super_admin", cnic=non_sa.cnic, yes=True)

        # Works for unverified active Super Admin, forces change on first login, revokes sessions, audits cleanly
        active_sa_client = Client()
        active_sa_client.force_login(self.unverified_sa)
        self.assertEqual(active_sa_client.get("/portal-admin/").status_code, 200)

        out = io.StringIO()
        call_command(
            "recover_super_admin",
            cnic=self.unverified_sa.formatted_cnic,
            reason="Host emergency lockout recovery test",
            yes=True,
            stdout=out,
        )
        output_text = out.getvalue()
        pw_match = re.search(r"Temporary Password \(shown once\): (\S+)", output_text)
        self.assertIsNotNone(pw_match, f"Temporary password not printed cleanly: {output_text}")
        temp_pw = pw_match.group(1)

        self.unverified_sa.refresh_from_db()
        self.assertTrue(self.unverified_sa.must_change_password)
        self.assertTrue(self.unverified_sa.check_password(temp_pw))
        self.assertFalse(self.unverified_sa.check_password(self.password))
        self.assertNotEqual(re.sub(r"\D", "", temp_pw), self.unverified_sa.cnic)

        # Active session revoked
        self.assertEqual(active_sa_client.get("/portal-admin/").status_code, 302)

        # Logging in with temporary password forces /staff/change-password/
        fresh_client = Client()
        login_resp = fresh_client.post(
            self.staff_login_url,
            {"identifier": self.unverified_sa.cnic, "password": temp_pw},
        )
        self.assertRedirects(login_resp, reverse("staff_change_password"), fetch_redirect_response=False)

        # Audit log created without plaintext password
        audit = AdminAuditLog.objects.filter(
            subject=self.unverified_sa,
            event=AdminAuditLog.Event.PASSWORD_RESET,
        ).order_by("-timestamp").first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.from_value, "Emergency CLI Recovery")
        self.assertNotIn(temp_pw, audit.note)

