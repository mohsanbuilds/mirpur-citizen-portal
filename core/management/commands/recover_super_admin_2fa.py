from django.core.management.base import BaseCommand, CommandError

from core.models import User, normalize_cnic, normalize_email_address
from core.staff_otp import authorize_staff_enrollment, reset_staff_two_factor


class Command(BaseCommand):
    help = (
        "Owner-controlled server CLI for Super Administrator 2FA enrollment authorization "
        "and lost-device authenticator recovery. Never prints TOTP secrets or recovery codes."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--cnic",
            type=str,
            default="",
            help="13-digit or formatted CNIC of the target active Super Administrator.",
        )
        parser.add_argument(
            "--email",
            type=str,
            default="",
            help="Official email address of the target active Super Administrator.",
        )
        parser.add_argument(
            "--action",
            type=str,
            choices=["reset", "authorize"],
            default="reset",
            help="'reset' revokes TOTP + recovery codes + sessions and authorizes fresh enrollment; "
            "'authorize' authorizes initial enrollment only.",
        )
        parser.add_argument(
            "--reason",
            type=str,
            default="Owner-controlled Super Administrator CLI 2FA operation.",
            help="Administrative reason stored in AdminAuditLog (do not include secrets).",
        )
        parser.add_argument(
            "--yes",
            action="store_true",
            help="Confirm execution without interactive prompt.",
        )

    def handle(self, *args, **options):
        raw_cnic = (options.get("cnic") or "").strip()
        raw_email = (options.get("email") or "").strip()
        action = (options.get("action") or "reset").strip().lower()
        reason = (options.get("reason") or "").strip() or (
            "Owner-controlled Super Administrator CLI 2FA operation."
        )
        confirmed = bool(options.get("yes"))

        if not raw_cnic and not raw_email:
            raise CommandError("Provide --cnic or --email to identify the Super Administrator account.")

        lookup = User.objects.all()
        if raw_cnic:
            try:
                norm_cnic = normalize_cnic(raw_cnic)
            except Exception as exc:
                raise CommandError(f"Invalid CNIC format: {exc}") from exc
            lookup = lookup.filter(cnic=norm_cnic)
        if raw_email:
            try:
                norm_email = normalize_email_address(raw_email)
            except Exception as exc:
                raise CommandError(f"Invalid email format: {exc}") from exc
            lookup = lookup.filter(email__iexact=norm_email)

        candidate = lookup.first()
        if candidate is None:
            raise CommandError("No matching user account found for the supplied identifier.")
        if candidate.role != User.Role.SUPER_ADMIN or not candidate.is_superuser:
            raise CommandError(
                "CLI two-factor recovery is strictly restricted to Super Administrator accounts."
            )
        if not candidate.is_active or getattr(candidate, "is_archived", False):
            raise CommandError(
                "Target Super Administrator account is inactive or archived and cannot be modified via CLI."
            )

        masked_cnic = (
            f"*****-*******-{candidate.cnic[-1]}" if len(candidate.cnic) == 13 else "*************"
        )
        if not confirmed:
            self.stdout.write(
                self.style.WARNING(
                    f"Target Super Administrator: {candidate.full_name} (CNIC {masked_cnic}, action={action})"
                )
            )
            reply = input("Type YES to proceed with owner-controlled 2FA action: ").strip()
            if reply != "YES":
                raise CommandError("Two-factor CLI operation aborted by operator.")

        if action == "authorize":
            ok, msg, target = authorize_staff_enrollment(
                target_user_id=candidate.pk,
                performed_by=None,
                note=reason,
            )
            if not ok:
                raise CommandError(msg)
            self.stdout.write(self.style.SUCCESS(f"Completed: {msg}"))
            self.stdout.write(f"Account: {target.full_name} (CNIC {masked_cnic})")
            self.stdout.write("Policy: Sign in at /staff/login/ to scan your QR code and confirm enrollment.")
        else:
            ok, msg, target, revoked_sessions = reset_staff_two_factor(
                target_user_id=candidate.pk,
                performed_by=None,
                authorize_reenrollment=True,
                reason=reason,
            )
            if not ok:
                raise CommandError(msg)
            self.stdout.write(self.style.SUCCESS(f"Completed: {msg}"))
            self.stdout.write(f"Account: {target.full_name} (CNIC {masked_cnic})")
            self.stdout.write(f"Revoked active/pending sessions: {revoked_sessions}")
            self.stdout.write("Policy: Sign in at /staff/login/ to enroll a replacement authenticator app.")

