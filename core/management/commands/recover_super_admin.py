from django.contrib.auth.password_validation import validate_password
from django.contrib.sessions.models import Session
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from core.email_service import invalidate_user_password_reset_tokens
from core.forms import generate_random_temporary_password, validate_password_not_cnic
from core.models import AdminAuditLog, User, normalize_cnic, normalize_email_address


def _invalidate_sessions_for_user(user_id: int) -> int:
    """Terminate all active and pending 2FA sessions belonging to user_id."""
    removed = 0
    uid_int = int(user_id)
    uid_str = str(uid_int)
    for session_obj in Session.objects.filter(expire_date__gte=timezone.now()):
        try:
            data = session_obj.get_decoded()
            pending_cit = data.get("_citizen_otp_pending")
            pending_staff = data.get("_staff_otp_pending")
            matches_auth = str(data.get("_auth_user_id")) == uid_str
            matches_cit = isinstance(pending_cit, dict) and pending_cit.get("user_id") == uid_int
            matches_staff = isinstance(pending_staff, dict) and pending_staff.get("user_id") == uid_int
            if matches_auth or matches_cit or matches_staff:
                session_obj.delete()
                removed += 1
        except Exception:
            continue
    return removed


class Command(BaseCommand):
    help = (
        "Emergency server-side Super Administrator password recovery. "
        "Generates a one-time random temporary password, forces change on next login, "
        "invalidates active sessions, and writes an AdminAuditLog record."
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
            "--reason",
            type=str,
            default="Authorized server-side emergency Super Administrator recovery.",
            help="Administrative reason stored in AdminAuditLog (do not put secrets here).",
        )
        parser.add_argument(
            "--yes",
            action="store_true",
            help="Confirm execution without interactive prompt.",
        )

    def handle(self, *args, **options):
        raw_cnic = (options.get("cnic") or "").strip()
        raw_email = (options.get("email") or "").strip()
        reason = (options.get("reason") or "").strip() or (
            "Authorized server-side emergency Super Administrator recovery."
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
            norm_email = normalize_email_address(raw_email)
            lookup = lookup.filter(email__iexact=norm_email)

        candidate = lookup.first()
        if candidate is None:
            raise CommandError("No matching user account found for the supplied identifier.")
        if candidate.role != User.Role.SUPER_ADMIN or not candidate.is_superuser:
            raise CommandError(
                "Emergency CLI recovery is strictly restricted to Super Administrator accounts."
            )
        if not candidate.is_active or getattr(candidate, "is_archived", False):
            raise CommandError(
                "Target Super Administrator account is inactive or archived and cannot be recovered via CLI."
            )

        masked_cnic = (
            f"*****-*******-{candidate.cnic[-1]}" if len(candidate.cnic) == 13 else "*************"
        )
        if not confirmed:
            self.stdout.write(
                self.style.WARNING(
                    f"Target Super Administrator: {candidate.full_name} (CNIC {masked_cnic}, email {candidate.email})"
                )
            )
            reply = input("Type YES to issue an emergency temporary password and revoke sessions: ").strip()
            if reply != "YES":
                raise CommandError("Emergency recovery aborted by operator.")

        temp_password = generate_random_temporary_password(16)
        validate_password_not_cnic(temp_password, candidate.cnic)
        validate_password(temp_password, user=candidate)

        with transaction.atomic():
            locked_user = User.objects.select_for_update().get(pk=candidate.pk)
            if (
                locked_user.role != User.Role.SUPER_ADMIN
                or not locked_user.is_superuser
                or not locked_user.is_active
                or getattr(locked_user, "is_archived", False)
            ):
                raise CommandError("Target account state changed and is no longer eligible.")

            locked_user.set_password(temp_password)
            locked_user.must_change_password = True
            locked_user.save(update_fields=["password", "must_change_password", "updated_at"])
            invalidate_user_password_reset_tokens(locked_user, reason="emergency_cli_recovery")
            revoked_count = _invalidate_sessions_for_user(locked_user.pk)

            AdminAuditLog.objects.create(
                subject=locked_user,
                subject_name_snapshot=locked_user.full_name,
                subject_cnic_snapshot=locked_user.cnic,
                performed_by=None,
                performed_by_name_snapshot="Emergency CLI Operator",
                event=AdminAuditLog.Event.PASSWORD_RESET,
                from_value="Emergency CLI Recovery",
                to_value="Temporary password issued (must_change_password=True)",
                note=f"{reason} Active sessions revoked: {revoked_count}.",
            )

        self.stdout.write(self.style.SUCCESS("Emergency Super Administrator recovery completed."))
        self.stdout.write(f"Account: {locked_user.full_name} (CNIC {masked_cnic})")
        self.stdout.write(f"Temporary Password (shown once): {temp_password}")
        self.stdout.write("Policy: Sign in at /staff/login/ — immediate password change is enforced.")

