from base64 import b32encode
from binascii import unhexlify
from datetime import timedelta
import re
import secrets
import time
from urllib.parse import quote, urlencode

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import (
    AbstractBaseUser,
    BaseUserManager,
    PermissionsMixin,
)
from django.core.exceptions import ValidationError
from django.core.validators import validate_email as django_validate_email
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone
from django_otp.models import Device, ThrottlingMixin, TimestampMixin
from django_otp.oath import TOTP
from django_otp.util import hex_validator, random_hex

from .otp_crypto import (
    compute_citizen_email_otp_digest,
    decrypt_totp_secret,
    encrypt_totp_secret,
    is_encrypted_totp_payload,
    verify_citizen_email_otp_digest,
)
from .storage import (
    NICOP_IMAGE_MAX_BYTES,
    NICOP_PDF_MAX_BYTES,
    get_private_storage,
    overseas_nicop_upload_path,
    profile_picture_upload_path,
    resolve_private_nicop_path,
)


def normalize_cnic(raw_cnic: str) -> str:
    """Normalize CNIC by removing hyphens and whitespace.

    Validates that the result is exactly 13 digits.
    """
    if not raw_cnic:
        raise ValidationError("CNIC is required.")
    cleaned = re.sub(r"[^0-9]", "", str(raw_cnic).strip())
    if len(cleaned) != 13:
        raise ValidationError("CNIC must consist of exactly 13 digits.")
    return cleaned


def normalize_email_address(raw_email: str) -> str:
    """Trim surrounding whitespace, validate with Django's validator, and lowercase completely."""
    cleaned = str(raw_email or "").strip()
    if not cleaned:
        raise ValidationError("Email address is required.")
    if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        raise ValidationError("Enter a valid email address without spaces.")
    django_validate_email(cleaned)
    return cleaned.lower()


def normalize_phone(raw_phone: str) -> str:
    """Normalize and validate phone numbers."""
    if not raw_phone:
        raise ValidationError("Phone number is required.")
    cleaned = re.sub(r"[\s\-()]", "", str(raw_phone).strip())
    if cleaned.startswith("+92"):
        cleaned = "0" + cleaned[3:]
    elif cleaned.startswith("0092"):
        cleaned = "0" + cleaned[4:]
    if not re.match(r"^03\d{9}$", cleaned):
        raise ValidationError("Please enter a valid Pakistani mobile number (e.g. 03001234567).")
    return cleaned


def normalize_international_phone(raw_phone: str) -> str:
    """Normalize and validate an international phone or WhatsApp number for overseas applicants."""
    cleaned_raw = str(raw_phone or "").strip()
    if not cleaned_raw:
        raise ValidationError("International phone / WhatsApp number is required.")
    if not re.match(r"^[\+\d\s\-().]+$", cleaned_raw):
        raise ValidationError(
            "Enter a valid international phone or WhatsApp number (e.g. +44 7700 900123)."
        )
    compact = re.sub(r"[\s\-().]", "", cleaned_raw)
    if compact.count("+") > 1 or ("+" in compact and not compact.startswith("+")):
        raise ValidationError(
            "Enter a valid international phone or WhatsApp number (e.g. +44 7700 900123)."
        )
    if compact.startswith("00"):
        compact = "+" + compact[2:]
    if compact.startswith("+"):
        if not re.match(r"^\+[1-9]\d{6,14}$", compact):
            raise ValidationError(
                "Enter a valid international phone number with country code (7 to 15 digits, e.g. +44 7700 900123)."
            )
        digits = compact[1:]
    else:
        if not re.match(r"^(?:0[1-9]\d{8,14}|[1-9]\d{7,14})$", compact):
            raise ValidationError(
                "Enter a valid international phone or WhatsApp number (e.g. +44 7700 900123 or 03001234567)."
            )
        digits = compact
    if len(set(digits)) == 1:
        raise ValidationError("Please enter a valid international phone or WhatsApp number.")
    return compact


def normalize_nicop_or_passport(raw_value: str) -> str:
    """Normalize and validate an overseas applicant's NICOP (13 digits) or Passport number."""
    cleaned_raw = str(raw_value or "").strip()
    if not cleaned_raw:
        raise ValidationError("NICOP or Passport number is required.")
    if not re.match(r"^[A-Za-z0-9\s\-]+$", cleaned_raw):
        raise ValidationError(
            "Enter a valid 13-digit NICOP or alphanumeric Passport number."
        )
    compact = re.sub(r"[\s\-]", "", cleaned_raw).upper()
    if compact.isdigit():
        if "-" in cleaned_raw and len(compact) != 13:
            raise ValidationError("Hyphenated NICOP / CNIC must contain exactly 13 digits.")
        if not (6 <= len(compact) <= 20):
            raise ValidationError("Enter a valid 13-digit NICOP or Passport number (6 to 20 characters).")
        if len(set(compact)) == 1:
            raise ValidationError("Please enter a valid NICOP or Passport number.")
        return compact
    if not re.match(r"^[A-Z0-9]{6,20}$", compact) or not re.search(r"\d", compact):
        raise ValidationError(
            "Enter a valid 13-digit NICOP or alphanumeric Passport number (6 to 20 characters)."
        )
    return compact


def normalize_and_verify_citizen_nicop(raw_nicop: str, user) -> str:
    """Normalize a 13-digit NICOP / Smart NICOP and verify equality with user.cnic.

    Version 1 portal policy: NICOP Citizen Number must match the authenticated user's
    registered CNIC after normalization (passports are not supported for account
    verification in Version 1). Requires DC office confirmation for production use.
    """
    cleaned_raw = str(raw_nicop or "").strip()
    if not cleaned_raw:
        raise ValidationError("13-digit NICOP / Smart NICOP number is required.")
    if not re.match(r"^[0-9\s\-]+$", cleaned_raw):
        raise ValidationError("Only 13-digit numeric NICOP / Smart NICOP numbers are supported.")
    normalized_nicop = normalize_cnic(cleaned_raw)
    if user is None or getattr(user, "role", None) != User.Role.CITIZEN:
        raise ValidationError("Only citizen accounts can submit Overseas NICOP verification.")
    account_cnic = normalize_cnic(getattr(user, "cnic", ""))
    if normalized_nicop != account_cnic:
        raise ValidationError(
            "Entered NICOP Citizen Number does not match your registered citizen account CNIC."
        )
    return normalized_nicop


class UserManager(BaseUserManager):
    def create_user(self, cnic, full_name, phone, password=None, **extra_fields):
        if not cnic:
            raise ValueError("The CNIC field must be set")
        if not full_name:
            raise ValueError("The Full Name field must be set")
        if not phone:
            raise ValueError("The Phone field must be set")

        cnic = normalize_cnic(cnic)
        phone = normalize_phone(phone)
        email = extra_fields.pop("email", None)
        if email:
            email = str(email).strip().lower()
        else:
            email = ""

        role = extra_fields.pop("role", User.Role.CITIZEN)

        user = self.model(
            cnic=cnic,
            full_name=full_name,
            phone=phone,
            email=email,
            role=role,
            **extra_fields,
        )
        if password:
            user.set_password(password)
        else:
            user.set_unusable_password()
        user.save(using=self._db)
        return user

    def create_superuser(self, cnic, full_name, phone, password=None, **extra_fields):
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("is_active", True)
        extra_fields.setdefault("role", User.Role.SUPER_ADMIN)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        return self.create_user(cnic, full_name, phone, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin):
    class Role(models.TextChoices):
        SUPER_ADMIN = "SUPER_ADMIN", "Super Admin"
        DC = "DC", "Deputy Commissioner"
        AC = "AC", "Assistant Commissioner"
        TEHSILDAR = "TEHSILDAR", "Tehsildar"
        CITIZEN = "CITIZEN", "Citizen"

    full_name = models.CharField(max_length=150)
    cnic = models.CharField(
        max_length=13,
        unique=True,
        db_index=True,
        help_text="13-digit CNIC without hyphens",
    )
    phone = models.CharField(max_length=20)
    email = models.EmailField(blank=True, default="")
    role = models.CharField(
        max_length=20,
        choices=Role.choices,
        default=Role.CITIZEN,
        db_index=True,
    )
    tehsil = models.CharField(
        max_length=100,
        blank=True,
        default="",
        help_text="Relevant tehsil/jurisdiction for AC / Tehsildar (e.g. Mirpur, Dadyal, Chakswari, Islamgarh)",
    )
    is_active = models.BooleanField(default=True)
    is_archived = models.BooleanField(
        default=False,
        db_index=True,
        help_text="True when a transferred or retired officer account is archived.",
    )
    archived_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Timestamp when the officer account was archived.",
    )
    archived_by = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="archived_officers",
        help_text="Super Administrator who archived this account.",
    )
    is_staff = models.BooleanField(default=False)
    exclude_from_public_statistics = models.BooleanField(
        default=False,
        help_text="Mark test/demo accounts to exclude from public citizen-registration statistics.",
    )
    must_change_password = models.BooleanField(
        default=False,
        help_text="Requires officer to change temporary password on first login",
    )
    profile_picture = models.ImageField(
        upload_to=profile_picture_upload_path,
        storage=get_private_storage,
        blank=True,
        null=True,
        help_text="Citizen profile photo stored privately",
    )
    is_email_verified = models.BooleanField(
        default=False,
        db_index=True,
        help_text="True once the user completes email verification.",
    )
    email_verified_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="Timestamp when the current email address was verified.",
    )
    email_verification_required = models.BooleanField(
        default=False,
        db_index=True,
        help_text="True for new citizen registrations requiring mandatory email verification before sign-in.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    groups = models.ManyToManyField(
        "auth.Group",
        related_name="core_user_groups",
        blank=True,
        help_text="The groups this user belongs to.",
        verbose_name="groups",
    )
    user_permissions = models.ManyToManyField(
        "auth.Permission",
        related_name="core_user_permissions",
        blank=True,
        help_text="Specific permissions for this user.",
        verbose_name="user permissions",
    )

    objects = UserManager()

    USERNAME_FIELD = "cnic"
    REQUIRED_FIELDS = ["full_name", "phone"]

    class Meta:
        verbose_name = "User"
        verbose_name_plural = "Users"
        constraints = [
            models.UniqueConstraint(
                Lower("email"),
                condition=(models.Q(email_verification_required=True) | models.Q(is_email_verified=True))
                & ~models.Q(email=""),
                name="uniq_user_verified_or_pending_email_ci",
            ),
        ]

    @property
    def needs_email_verification(self) -> bool:
        """Return True if this citizen must verify email before signing in or accessing protected views."""
        return bool(
            self.role == self.Role.CITIZEN
            and self.email_verification_required
            and not self.is_email_verified
        )

    @property
    def initials(self) -> str:
        """Return 1-2 uppercase initials for avatar display."""
        if not self.full_name:
            return "CP"
        parts = self.full_name.strip().split()
        if len(parts) >= 2:
            return f"{parts[0][0]}{parts[-1][0]}".upper()
        return parts[0][:2].upper()

    @property
    def formatted_cnic(self) -> str:
        """Return NADRA formatted CNIC: XXXXX-XXXXXXX-X."""
        if self.cnic and len(self.cnic) == 13:
            return f"{self.cnic[:5]}-{self.cnic[5:12]}-{self.cnic[12:]}"
        return self.cnic or ""

    def __str__(self):
        return f"{self.full_name} ({self.cnic}) - {self.get_role_display()}"

    def clean(self):
        super().clean()
        if self.cnic:
            self.cnic = normalize_cnic(self.cnic)
        if self.phone:
            self.phone = normalize_phone(self.phone)
        if self.email:
            self.email = str(self.email).strip().lower()


class AssistantCommissioner(models.Model):
    name = models.CharField(max_length=100, unique=True, help_text="Official name e.g. Mirpur, Islamgarh, Dadyal")
    is_active = models.BooleanField(default=True, help_text="Active for new complaint submissions")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        verbose_name = "Assistant Commissioner Office"
        verbose_name_plural = "Assistant Commissioner Offices"

    def __str__(self):
        return f"AC {self.name}"

    @property
    def complaint_count(self):
        return self.complaints.count()

    @property
    def tehsil_count(self):
        return self.tehsils.count()


class Tehsil(models.Model):
    ac = models.ForeignKey(
        AssistantCommissioner, on_delete=models.PROTECT, related_name="tehsils", help_text="Supervising AC Office"
    )
    name = models.CharField(max_length=100, help_text="Official tehsil name e.g. Mirpur, Khari, Islamgarh, Chakswari, Dadyal")
    is_active = models.BooleanField(default=True, help_text="Active for new complaint submissions")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["ac__name", "name"]
        unique_together = [("ac", "name")]
        verbose_name = "Tehsil"
        verbose_name_plural = "Tehsils"

    def __str__(self):
        return f"{self.name} (AC {self.ac.name})"

    @property
    def complaint_count(self):
        return self.complaints.count()


class Department(models.Model):
    name = models.CharField(max_length=100, unique=True)
    code = models.CharField(max_length=50, blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        verbose_name = "Department"
        verbose_name_plural = "Departments"

    def __str__(self):
        return self.name

    @property
    def complaint_count(self):
        return self.assigned_complaints.count()


class ComplaintCategoryQuerySet(models.QuerySet):
    def ordered_for_display(self):
        """Order categories alphabetically while keeping 'Other' last."""
        return self.annotate(
            _other_sort_priority=models.Case(
                models.When(
                    models.Q(is_other=True) | models.Q(name__iexact="Other"),
                    then=models.Value(1),
                ),
                default=models.Value(0),
                output_field=models.IntegerField(),
            )
        ).order_by("_other_sort_priority", "name")


class ComplaintCategory(models.Model):
    name = models.CharField(max_length=100, unique=True)
    slug = models.CharField(max_length=100, blank=True, default="", verbose_name="Short Description")
    default_department = models.ForeignKey(
        Department, on_delete=models.SET_NULL, null=True, blank=True, related_name="default_categories"
    )
    is_other = models.BooleanField(default=False, help_text="True if this represents the 'Other' category requiring custom specification")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ComplaintCategoryQuerySet.as_manager()

    class Meta:
        ordering = ["name"]
        verbose_name = "Complaint Category"
        verbose_name_plural = "Complaint Categories"

    def __str__(self):
        return self.name

    @property
    def complaint_count(self):
        return self.complaints.count()

    @property
    def description(self):
        return self.slug or ""

    @description.setter
    def description(self, value):
        self.slug = (value or "").strip()[:100]


class Complaint(models.Model):
    """Authoritative Complaint Record representing the administrative grievance lifecycle in District Mirpur.

    Intended Workflow:
      Citizen submits a complaint (Status: PENDING) ->
      DC receives and assigns it to relevant AC (assigned_ac set, Status: IN_PROGRESS) ->
      AC assigns it to relevant Tehsildar or responsible officer (assigned_tehsildar set) ->
      Responsible officer investigates and submits resolution report ->
      DC reviews report and formally approves or rejects closure.

    Integrity Rule:
      A complaint MUST NOT be counted as officially resolved until the DC has approved its closure.
      If an officer submits a resolution report but DC has not approved it, it remains In Progress.
      If DC rejects closure, it returns to In Progress.
    """

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending Initial Action"
        ASSIGNED_TO_AC = "ASSIGNED_TO_AC", "Assigned to AC"
        ASSIGNED_TO_TEHSILDAR = "ASSIGNED_TO_TEHSILDAR", "Assigned to Tehsildar"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        AWAITING_AC_REVIEW = "AWAITING_AC_REVIEW", "Pending AC Review"
        PENDING_DC_REVIEW = "PENDING_DC_REVIEW", "Pending DC Review"
        INVESTIGATION_RETURNED = "INVESTIGATION_RETURNED", "Returned for Further Action"
        RESOLVED = "RESOLVED", "Officially Resolved"
        REJECTED = "REJECTED", "Closure Rejected / Returned"

    # Aliases for consistent naming across prompt and legacy code
    Status.PENDING_AC_REVIEW = Status.AWAITING_AC_REVIEW
    Status.RETURNED_FOR_ACTION = Status.INVESTIGATION_RETURNED

    class AssignmentRoute(models.TextChoices):
        UNASSIGNED = "", "Awaiting DC Assignment"
        AC = "AC", "Through AC"
        DIRECT = "DIRECT", "Direct from DC"

    class SubmissionChannel(models.TextChoices):
        STANDARD = "STANDARD", "Standard"
        OVERSEAS = "OVERSEAS", "Overseas"

    class ResponsibleOffice(models.TextChoices):
        DC = "DC", "Deputy Commissioner"
        AC = "AC", "Assistant Commissioner"
        TEHSILDAR = "TEHSILDAR", "Tehsildar"
        CITIZEN = "CITIZEN", "Citizen"
        NONE = "NONE", "None"

    # Legacy choices retained for 100% backward compatibility
    class Category(models.TextChoices):
        REVENUE = "REVENUE", "Revenue / Land"
        ROADS = "ROADS", "Roads & Infrastructure"
        ELECTRICITY = "ELECTRICITY", "Electricity"
        WATER = "WATER", "Water Supply"
        MUNICIPAL = "MUNICIPAL", "Municipal / Sanitation"
        POLICE = "POLICE", "Police / Law & Order"
        HEALTH = "HEALTH", "Health"
        EDUCATION = "EDUCATION", "Education"
        OTHER = "OTHER", "Other"

    class Tehsil(models.TextChoices):
        MIRPUR_CITY = "Mirpur City", "Mirpur City"
        DADYAL = "Dadyal", "Dadyal"
        CHAKSWARI = "Chakswari", "Chakswari"
        ISLAMGARH = "Islamgarh", "Islamgarh"

    reference_no = models.CharField(max_length=32, unique=True, db_index=True)
    citizen = models.ForeignKey(User, on_delete=models.CASCADE, related_name="complaints")
    submission_channel = models.CharField(
        max_length=20,
        choices=SubmissionChannel.choices,
        default=SubmissionChannel.STANDARD,
        db_index=True,
        help_text="Submission channel: STANDARD portal complaint or OVERSEAS Kashmiris Portal.",
    )

    # Dynamic administrative hierarchy foreign keys
    ac = models.ForeignKey(
        AssistantCommissioner, on_delete=models.SET_NULL, null=True, blank=True, related_name="complaints"
    )
    tehsil_ref = models.ForeignKey(
        "Tehsil", on_delete=models.SET_NULL, null=True, blank=True, related_name="complaints"
    )
    category_ref = models.ForeignKey(
        ComplaintCategory, on_delete=models.SET_NULL, null=True, blank=True, related_name="complaints"
    )
    other_category_specification = models.CharField(
        max_length=255, blank=True, default="", help_text="Custom specification when category is Other"
    )

    # Legacy string fields maintained for backward compatibility
    category = models.CharField(max_length=100, default="OTHER", db_index=True)
    tehsil = models.CharField(max_length=100, default="Mirpur", db_index=True)

    location = models.CharField(max_length=200, blank=True, default="")
    subject = models.CharField(max_length=255)
    description = models.TextField()

    # Workflow & routing assignments
    status = models.CharField(max_length=30, choices=Status.choices, default=Status.PENDING, db_index=True)
    responsible_office = models.CharField(
        max_length=20,
        choices=ResponsibleOffice.choices,
        default=ResponsibleOffice.DC,
        db_index=True,
        help_text="Current office responsible for taking the next required action",
    )
    assignment_route = models.CharField(
        max_length=20,
        choices=AssignmentRoute.choices,
        blank=True,
        default=AssignmentRoute.UNASSIGNED,
        db_index=True,
        help_text="Explicit assignment route set by DC: Through AC or Direct from DC (blank until DC assigns)",
    )
    attachment = models.FileField(
        upload_to="complaint_attachments/%Y/%m/",
        storage=get_private_storage,
        null=True,
        blank=True,
        help_text="Optional supporting attachment submitted by citizen (PDF, PNG, JPG, JPEG only)",
    )
    attachment_filename = models.CharField(max_length=255, blank=True, default="")
    assigned_ac = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="assigned_ac_complaints"
    )
    assigned_tehsildar = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="assigned_tehsildar_complaints"
    )
    department = models.ForeignKey(
        Department, on_delete=models.SET_NULL, null=True, blank=True, related_name="assigned_complaints"
    )
    assigned_officer = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="officer_complaints"
    )

    # Administrative Notes
    internal_notes = models.TextField(
        blank=True, default="", help_text="Confidential administrative notes - strictly internal for DC and staff"
    )
    public_status_note = models.TextField(
        blank=True, default="", help_text="Public status note visible to citizens in track timeline"
    )

    # Investigation Report references
    current_report = models.ForeignKey(
        "InvestigationReport",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        help_text="Reference to the current active submitted investigation report",
    )
    # Legacy text field maintained for backward compatibility
    resolution_report = models.TextField(blank=True, default="")
    resolution_submitted_at = models.DateTimeField(null=True, blank=True)

    # Formal DC Approval (Resolution only counts when dc_approved is True)
    dc_approved = models.BooleanField(
        default=False,
        db_index=True,
        help_text="Strictly required: complaint is only officially resolved once approved by the Deputy Commissioner.",
    )
    dc_approved_at = models.DateTimeField(null=True, blank=True)
    dc_notes = models.TextField(blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Complaint"
        verbose_name_plural = "Complaints"
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.reference_no} - {self.subject} ({self.get_status_display()})"

    @property
    def is_officially_resolved(self) -> bool:
        """A complaint is strictly counted as officially resolved ONLY if status is RESOLVED and dc_approved is True."""
        return self.status == self.Status.RESOLVED and self.dc_approved

    @property
    def is_overseas(self) -> bool:
        """Return True when the complaint originated via the Overseas Kashmiris Portal."""
        return self.submission_channel == self.SubmissionChannel.OVERSEAS

    @property
    def overseas_info(self):
        """Safely return related OverseasComplaintDetails if present, else None."""
        try:
            return self.overseas_details
        except OverseasComplaintDetails.DoesNotExist:
            return None

    @property
    def has_dc_assignment(self) -> bool:
        """True only after DC has confirmed an operational assignment (Through AC or Direct from DC)."""
        if self.status == self.Status.PENDING and not self.assigned_ac_id and not self.assigned_tehsildar_id:
            return False
        if self.status == self.Status.REJECTED and not self.assignment_route and not self.assigned_ac_id and not self.assigned_tehsildar_id:
            return False
        return self.assignment_route in (self.AssignmentRoute.AC, self.AssignmentRoute.DIRECT)

    @property
    def assignment_route_label(self) -> str:
        """Human-readable label for the confirmed assignment route or awaiting-assignment state."""
        if not self.has_dc_assignment:
            return "Awaiting DC Assignment"
        if self.assignment_route == self.AssignmentRoute.DIRECT:
            return "Direct from DC"
        return "Through AC"

    @property
    def workflow_sequence_display(self) -> str:
        """Explicit procedural sequence shown once DC has assigned the complaint."""
        if not self.has_dc_assignment:
            return ""
        if self.assignment_route == self.AssignmentRoute.DIRECT:
            return "DC \u2192 Tehsildar \u2192 DC review and decision"
        return "DC \u2192 AC \u2192 Tehsildar \u2192 AC review \u2192 DC decision"

    @property
    def latest_report(self):
        return self.investigation_reports.order_by("-version").first()

    @property
    def plain_status(self) -> str:
        """Citizen-friendly plain language status label."""
        if self.is_officially_resolved:
            return "Resolved by DC"
        if self.status == self.Status.PENDING:
            return "Complaint submitted"
        elif self.status == self.Status.ASSIGNED_TO_AC:
            return "Assigned to AC"
        elif self.status == self.Status.ASSIGNED_TO_TEHSILDAR:
            return "Assigned to Tehsildar"
        elif self.status == self.Status.IN_PROGRESS:
            return "Investigation in progress"
        elif self.status == self.Status.AWAITING_AC_REVIEW:
            return "Report awaiting AC review"
        elif self.status in (self.Status.PENDING_AC_REVIEW, self.Status.PENDING_DC_REVIEW):
            return "Under Review (Report Submitted)"
        elif self.status in (self.Status.INVESTIGATION_RETURNED, self.Status.RETURNED_FOR_ACTION):
            return "Returned for further action"
        elif self.status == self.Status.REJECTED:
            return "Rejected"
        return self.get_status_display()

    @property
    def plain_responsible_office(self) -> str:
        """Citizen-friendly display of current responsible office."""
        if self.is_officially_resolved:
            return "None (Officially Resolved)"

        if self.responsible_office == self.ResponsibleOffice.DC or self.status in (
            self.Status.PENDING_DC_REVIEW,
            self.Status.PENDING,
        ):
            return "Office of the Deputy Commissioner, Mirpur"
        elif self.responsible_office == self.ResponsibleOffice.AC or self.status in (
            self.Status.ASSIGNED_TO_AC,
            self.Status.AWAITING_AC_REVIEW,
        ):
            if self.ac:
                return f"Office of Assistant Commissioner ({self.ac.name})"
            elif self.assigned_ac:
                return f"Office of Assistant Commissioner ({self.assigned_ac.full_name})"
            return "Office of Assistant Commissioner"
        elif self.responsible_office == self.ResponsibleOffice.TEHSILDAR or self.status in (
            self.Status.ASSIGNED_TO_TEHSILDAR,
            self.Status.IN_PROGRESS,
            self.Status.INVESTIGATION_RETURNED,
        ):
            if self.assigned_tehsildar:
                tehsil_part = f" - Tehsil {self.assigned_tehsildar.tehsil}" if self.assigned_tehsildar.tehsil else ""
                return f"Tehsildar Office ({self.assigned_tehsildar.full_name}{tehsil_part})"
            elif self.tehsil_ref:
                return f"Tehsildar Office ({self.tehsil_ref.name})"
            return "Tehsildar Office"
        elif self.responsible_office == self.ResponsibleOffice.CITIZEN:
            return "Citizen"
        elif self.department:
            return f"Department of {self.department.name}"
        return "Office of the Deputy Commissioner, Mirpur"

    @property
    def plain_status_badge_class(self) -> str:
        if self.is_officially_resolved:
            return "b-done"
        if self.status == self.Status.PENDING:
            return "b-new"
        if self.status == self.Status.REJECTED:
            return "b-bad"
        return "b-prog"

    @property
    def plain_status_badge_style(self) -> str:
        if self.is_officially_resolved:
            return "background:var(--g1);color:var(--g7);"
        if self.status == self.Status.PENDING:
            return "background:#e0ecff;color:#1d4ed8;"
        if self.status in (self.Status.AWAITING_AC_REVIEW, self.Status.PENDING_DC_REVIEW):
            return "background:#e0f2fe;color:#0369a1;"
        if self.status in (self.Status.INVESTIGATION_RETURNED,):
            return "background:#fef3c7;color:#b45309;"
        if self.status == self.Status.REJECTED:
            return "background:#fde8e8;color:var(--bad);"
        return "background:#fff4d6;color:var(--warn);"

    @property
    def dc_workflow_group(self) -> str:
        """Classifies complaint into one of 5 mutually exclusive DC workflow groups:
        'officially_resolved', 'rejected', 'unassigned', 'pending_action', 'in_progress'.
        """
        # 1. Terminal cases first
        if self.status == self.Status.RESOLVED and self.dc_approved:
            return "officially_resolved"
        if self.status == self.Status.REJECTED:
            return "rejected"

        # 2. Unassigned: no current operational assignment to an AC or Tehsildar
        if self.status == self.Status.PENDING and not self.assigned_ac_id and not self.assigned_tehsildar_id:
            return "unassigned"

        # 3. Pending Action for DC:
        # a direct report awaits DC review, or an AC-accepted report awaits DC decision
        if (
            self.status == self.Status.PENDING_DC_REVIEW
            or (self.status == self.Status.RESOLVED and not self.dc_approved)
            or (self.assignment_route == self.AssignmentRoute.DIRECT and self.current_report_id and getattr(self.current_report, "status", None) == "SUBMITTED" and self.responsible_office == self.ResponsibleOffice.DC)
            or (self.assignment_route == self.AssignmentRoute.AC and self.current_report_id and getattr(self.current_report, "status", None) == "ACCEPTED")
        ):
            return "pending_action"

        # 4. In Progress: investigation, corrections, or required AC review is ongoing.
        return "in_progress"

    @property
    def dc_stage_display(self) -> str:
        """Clear, human-readable stage label replacing ambiguous 'Pending' labels."""
        if self.status == self.Status.RESOLVED and self.dc_approved:
            return "Officially Resolved"
        if self.status == self.Status.REJECTED:
            return "Rejected / Closed"
        if self.dc_workflow_group == "unassigned":
            return "Awaiting DC Assignment"
        if self.dc_workflow_group == "pending_action":
            if self.status == self.Status.RESOLVED and not self.dc_approved:
                return "Awaiting DC approval"
            return "Awaiting DC decision"
        if self.status == self.Status.ASSIGNED_TO_AC:
            return "Awaiting Tehsildar assignment"
        if self.status == self.Status.ASSIGNED_TO_TEHSILDAR:
            return "Assigned to Tehsildar"
        if self.status == self.Status.IN_PROGRESS:
            return "Under Investigation"
        if self.status in (self.Status.AWAITING_AC_REVIEW, "PENDING_AC_REVIEW"):
            return "Report awaiting AC review"
        if self.status in (self.Status.INVESTIGATION_RETURNED, "RETURNED_FOR_ACTION"):
            if self.responsible_office == self.ResponsibleOffice.AC:
                return "Returned to AC"
            if self.assignment_route == self.AssignmentRoute.DIRECT:
                return "Returned to Tehsildar"
            return "Returned for further action"
        return self.get_status_display()

    @property
    def dc_stage_badge_class(self) -> str:
        """Consistent colour classes:
        Amber for waiting (b-wait), Blue for ongoing work (b-prog),
        Green for resolved (b-done), Muted red for rejected (b-bad).
        """
        if self.status == self.Status.RESOLVED and self.dc_approved:
            return "b-done"
        if self.status == self.Status.REJECTED:
            return "b-bad"
        if self.dc_workflow_group in ("unassigned", "pending_action"):
            return "b-wait"
        if self.status in (self.Status.ASSIGNED_TO_AC, self.Status.AWAITING_AC_REVIEW, "PENDING_AC_REVIEW"):
            return "b-wait"
        return "b-prog"

    @property
    def current_handler_display(self) -> str:
        """Dynamic string indicating who currently has operational custody of this complaint."""
        if self.status == self.Status.RESOLVED and self.dc_approved:
            return "None (Officially Resolved)"
        if self.status == self.Status.REJECTED:
            return "None (Rejected / Closed)"
        if self.dc_workflow_group == "unassigned":
            return "Office of the Deputy Commissioner, Mirpur"
        if self.dc_workflow_group == "pending_action":
            return "Office of the Deputy Commissioner, Mirpur"
        if self.assigned_tehsildar:
            tehsil_name = self.assigned_tehsildar.tehsil or self.get_tehsil_display()
            return f"{self.assigned_tehsildar.full_name} — Tehsildar, {tehsil_name}"
        if self.assigned_ac:
            ac_name = self.ac.name if self.ac else self.assigned_ac.tehsil or "Mirpur"
            return f"{self.assigned_ac.full_name} — Assistant Commissioner, {ac_name}"
        if self.has_dc_assignment and self.ac and self.assignment_route == self.AssignmentRoute.AC:
            return f"Office of Assistant Commissioner ({self.ac.name})"
        return "Office of the Deputy Commissioner, Mirpur"

    @property
    def supervising_office_display(self) -> str:
        """Supervising office display based strictly on confirmed DC assignment."""
        if not self.has_dc_assignment:
            if self.status == self.Status.REJECTED:
                return "Office of the Deputy Commissioner, Mirpur"
            return "Awaiting DC Assignment"
        if self.assignment_route == self.AssignmentRoute.DIRECT:
            return "Office of the Deputy Commissioner, Mirpur (Direct from DC)"
        if self.ac:
            return f"AC {self.ac.name}"
        if self.assigned_ac:
            return f"AC {self.assigned_ac.tehsil or self.assigned_ac.full_name}"
        return "Office of the Deputy Commissioner, Mirpur"

    @property
    def next_step_display(self) -> str:
        """Next expected procedural action based on current state."""
        if self.status == self.Status.RESOLVED and self.dc_approved:
            return "Case officially approved and closed by Deputy Commissioner. No further action needed."
        if self.status == self.Status.REJECTED:
            return "Complaint rejected / closed. No further administrative action required."
        if self.dc_workflow_group == "unassigned":
            return "DC reviews the complaint and assigns it through the AC office or directly to a Tehsildar."
        if self.dc_workflow_group == "pending_action":
            if self.status == self.Status.RESOLVED and not self.dc_approved:
                return "Deputy Commissioner formal approval required to close this complaint."
            if self.assignment_route == self.AssignmentRoute.DIRECT:
                return "Deputy Commissioner reviews Tehsildar's investigation report and makes final decision."
            return "Deputy Commissioner reviews the report, recommendations, and decides on official resolution or return."
        if self.status == self.Status.ASSIGNED_TO_AC:
            ac_name = self.ac.name if self.ac else "concerned"
            return f"AC {ac_name} reviews directive and assigns to concerned Tehsildar."
        if self.status == self.Status.ASSIGNED_TO_TEHSILDAR:
            return "Tehsildar acknowledges assignment and commences field investigation."
        if self.status == self.Status.IN_PROGRESS:
            if self.assignment_route == self.AssignmentRoute.DIRECT:
                return "Tehsildar completes field inquiry and submits investigation report directly to DC."
            return "Tehsildar completes field inquiry and submits investigation report to the AC."
        if self.status in (self.Status.AWAITING_AC_REVIEW, "PENDING_AC_REVIEW"):
            ac_name = self.ac.name if self.ac else "concerned"
            return f"AC {ac_name} reviews Tehsildar's investigation report and forwards it to the DC with recommendations."
        if self.status in (self.Status.INVESTIGATION_RETURNED, "RETURNED_FOR_ACTION"):
            if self.responsible_office == self.ResponsibleOffice.AC:
                return "AC addresses Deputy Commissioner's directives and instructs Tehsildar."
            if self.assignment_route == self.AssignmentRoute.DIRECT:
                return "Tehsildar addresses Deputy Commissioner's directives and resubmits completion report directly to DC."
            return "Tehsildar addresses Assistant Commissioner's directives and resubmits report to AC."
        return f"Procedural review ongoing with {self.get_responsible_office_display()}."

    def clean(self):
        super().clean()
        if self.ac and not self.ac.is_active:
            raise ValidationError("The selected Assistant Commissioner office is inactive.")
        if self.tehsil_ref and not self.tehsil_ref.is_active:
            raise ValidationError("The selected Tehsil is inactive.")
        if self.tehsil_ref and self.ac:
            if self.tehsil_ref.ac_id != self.ac_id:
                raise ValidationError("The selected Tehsil does not belong to the selected Assistant Commissioner.")
        if self.category_ref and self.category_ref.is_other:
            if not self.other_category_specification.strip():
                raise ValidationError("Please specify your complaint category when selecting 'Other'.")
        if self.status == self.Status.RESOLVED or self.dc_approved:
            current_rep = getattr(self, "current_report", None)
            if self.assignment_route == self.AssignmentRoute.DIRECT:
                has_report = current_rep and current_rep.status in (
                    InvestigationReport.Status.SUBMITTED,
                    InvestigationReport.Status.ACCEPTED,
                )
                if not has_report:
                    raise ValidationError(
                        "Final resolution requires a valid investigation report and Deputy Commissioner decision."
                    )
            else:
                has_accepted = current_rep and current_rep.status == InvestigationReport.Status.ACCEPTED
                if not has_accepted:
                    raise ValidationError(
                        "Final resolution requires a valid investigation report accepted by the Assistant Commissioner and approved by the Deputy Commissioner."
                    )

    def save(self, *args, **kwargs):
        if not self.reference_no:
            import random
            from django.utils import timezone
            year = timezone.now().year
            rand_digits = random.randint(10000, 99999)
            self.reference_no = f"MCP-{year}-{rand_digits}"
            while Complaint.objects.filter(reference_no=self.reference_no).exists():
                rand_digits = random.randint(10000, 99999)
                self.reference_no = f"MCP-{year}-{rand_digits}"

        if self.category_ref:
            self.category = self.category_ref.name
        if self.tehsil_ref:
            self.tehsil = self.tehsil_ref.name
            if not self.ac_id and self.tehsil_ref.ac_id:
                self.ac = self.tehsil_ref.ac

        if self.ac and self.tehsil_ref:
            if self.tehsil_ref.ac_id != self.ac_id:
                raise ValidationError(
                    f"Tehsil '{self.tehsil_ref.name}' does not belong to Assistant Commissioner '{self.ac.name}'."
                )

        if not self.department_id and self.category_ref and self.category_ref.default_department:
            self.department = self.category_ref.default_department

        if not self.assignment_route and (
            self.assigned_ac_id
            or self.assigned_tehsildar_id
            or self.status
            in (
                self.Status.ASSIGNED_TO_AC,
                self.Status.ASSIGNED_TO_TEHSILDAR,
                self.Status.IN_PROGRESS,
                self.Status.AWAITING_AC_REVIEW,
                self.Status.PENDING_DC_REVIEW,
                self.Status.INVESTIGATION_RETURNED,
                self.Status.RESOLVED,
            )
        ):
            if (
                self.assigned_tehsildar_id
                and not self.assigned_ac_id
                and not self.ac_id
                and self.status == self.Status.PENDING_DC_REVIEW
            ):
                self.assignment_route = self.AssignmentRoute.DIRECT
            else:
                self.assignment_route = self.AssignmentRoute.AC

        super().save(*args, **kwargs)

    def get_category_display(self):
        if self.category_ref:
            if self.category_ref.is_other and self.other_category_specification:
                return f"Other ({self.other_category_specification})"
            return self.category_ref.name
        return dict(self.Category.choices).get(self.category, self.category)

    def get_tehsil_display(self):
        if self.tehsil_ref:
            return self.tehsil_ref.name
        return dict(self.Tehsil.choices).get(self.tehsil, self.tehsil)


class OverseasComplaintDetails(models.Model):
    """Applicant contact and residence snapshot for complaints submitted via the Overseas Portal.

    Stored separately from User so overseas details (NICOP/passport, residence country/city,
    international phone/WhatsApp, and contact email) never mutate the citizen's portal account.
    """

    complaint = models.OneToOneField(
        Complaint,
        on_delete=models.CASCADE,
        related_name="overseas_details",
    )
    applicant_name = models.CharField(max_length=150)
    nicop_passport_no = models.CharField(max_length=50, db_index=True)
    country = models.CharField(max_length=100, db_index=True)
    city = models.CharField(max_length=100)
    international_phone = models.CharField(max_length=30)
    contact_email = models.EmailField(max_length=254)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Overseas Complaint Details"
        verbose_name_plural = "Overseas Complaint Details"

    def __str__(self):
        return f"{self.complaint.reference_no} - Overseas ({self.country})"

    @property
    def has_alternative_phone(self) -> bool:
        """Return True when the complaint phone differs from the citizen's registered phone."""
        citizen = getattr(self.complaint, "citizen", None)
        account_phone = (getattr(citizen, "phone", "") or "").strip()
        return bool(self.international_phone and self.international_phone != account_phone)

    @property
    def has_alternative_email(self) -> bool:
        """Return True when the complaint contact email differs from the citizen's registered email."""
        citizen = getattr(self.complaint, "citizen", None)
        account_email = (getattr(citizen, "email", "") or "").strip().lower()
        complaint_email = (self.contact_email or "").strip().lower()
        return bool(complaint_email and complaint_email != account_email)

    @property
    def is_contact_email_verified(self) -> bool:
        """Alternative complaint emails remain unverified until separately verified on the account."""
        citizen = getattr(self.complaint, "citizen", None)
        if not citizen or not getattr(citizen, "is_email_verified", False):
            return False
        account_email = (citizen.email or "").strip().lower()
        complaint_email = (self.contact_email or "").strip().lower()
        return bool(account_email and complaint_email == account_email)

    @property
    def is_international_phone_verified(self) -> bool:
        """Complaint-specific overseas phone numbers are treated as unverified until separately verified."""
        return False


class InvestigationReport(models.Model):
    class Status(models.TextChoices):
        SUBMITTED = "SUBMITTED", "Submitted (Awaiting AC Review)"
        ACCEPTED = "ACCEPTED", "Accepted by AC"
        RETURNED = "RETURNED", "Returned for Further Investigation"
        REJECTED = "REJECTED", "Rejected by DC"

    complaint = models.ForeignKey(
        Complaint, on_delete=models.CASCADE, related_name="investigation_reports"
    )
    version = models.PositiveIntegerField(default=1)
    findings = models.TextField(
        help_text="Detailed field investigation findings and factual determinations."
    )
    summary = models.TextField(
        help_text="Actions taken and recommended outcome summary."
    )
    status = models.CharField(
        max_length=30,
        choices=Status.choices,
        default=Status.SUBMITTED,
        db_index=True,
    )
    return_reason = models.TextField(
        blank=True, default="", help_text="Reason given if returned by AC/DC for revision"
    )
    submitted_by = models.ForeignKey(
        User, on_delete=models.PROTECT, related_name="submitted_investigation_reports"
    )
    reviewed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="reviewed_investigation_reports"
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    attachment = models.FileField(
        upload_to="investigation_evidence/%Y/%m/",
        storage=get_private_storage,
        null=True,
        blank=True,
        help_text="Optional documentary evidence or site photos (PDF, PNG, JPG, JPEG only, max 5MB)",
    )
    attachment_filename = models.CharField(max_length=255, blank=True, default="")
    ac_remarks = models.TextField(blank=True, default="", help_text="Remarks by AC when reviewing or forwarding to DC")
    ac_reviewed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="ac_reviewed_reports"
    )
    ac_reviewed_at = models.DateTimeField(null=True, blank=True)
    dc_remarks = models.TextField(blank=True, default="", help_text="Remarks by DC when reviewing or returning")
    dc_reviewed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="dc_reviewed_reports"
    )
    dc_reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["version"]
        unique_together = [("complaint", "version")]
        verbose_name = "Investigation Report"
        verbose_name_plural = "Investigation Reports"

    def __str__(self):
        return f"Report v{self.version} for {self.complaint.reference_no} ({self.get_status_display()})"


class ComplaintAuditLog(models.Model):
    class Action(models.TextChoices):
        CREATED = "CREATED", "Complaint Created"
        ASSIGNED = "ASSIGNED", "Assigned / Routed"
        REASSIGNED = "REASSIGNED", "Reassigned"
        STATUS_CHANGED = "STATUS_CHANGED", "Status Changed"
        ASSIGNED_TO_AC = "ASSIGNED_TO_AC", "Assigned to AC Office"
        ASSIGNED_TO_TEHSILDAR = "ASSIGNED_TO_TEHSILDAR", "Assigned to Tehsildar"
        MARKED_IN_PROGRESS = "MARKED_IN_PROGRESS", "Marked In Progress"
        PROGRESS_UPDATED = "PROGRESS_UPDATED", "Progress Updated"
        REPORT_SUBMITTED = "REPORT_SUBMITTED", "Inquiry Report Submitted"
        FORWARDED_TO_DC = "FORWARDED_TO_DC", "Approved & Forwarded to DC"
        REPORT_RETURNED = "REPORT_RETURNED", "Report Returned for Revision"
        RETURNED_TO_TEHSILDAR = "RETURNED_TO_TEHSILDAR", "Returned to Tehsildar for Further Action"
        RETURNED_TO_AC = "RETURNED_TO_AC", "Returned to AC for Further Action"
        RESOLVED = "RESOLVED", "Officially Approved & Resolved"
        REJECTED = "REJECTED", "Closure Rejected"
        NOTE_ADDED = "NOTE_ADDED", "Administrative Note"

    complaint = models.ForeignKey(Complaint, on_delete=models.CASCADE, related_name="audit_logs")
    action = models.CharField(max_length=30, choices=Action.choices, default=Action.CREATED)
    performed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="performed_audit_logs"
    )
    from_status = models.CharField(max_length=30, blank=True, default="")
    to_status = models.CharField(max_length=30, blank=True, default="")
    responsible_office = models.CharField(max_length=30, blank=True, default="")
    assigned_ac = models.ForeignKey(AssistantCommissioner, on_delete=models.SET_NULL, null=True, blank=True)
    assigned_tehsil = models.ForeignKey(Tehsil, on_delete=models.SET_NULL, null=True, blank=True)
    assigned_department = models.ForeignKey(Department, on_delete=models.SET_NULL, null=True, blank=True)
    assigned_officer = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True, related_name="audit_assigned_cases"
    )
    assignment_route = models.CharField(
        max_length=20, blank=True, default="", help_text="Route at time of audit action"
    )
    internal_note = models.TextField(blank=True, default="", help_text="Confidential note for DC & staff only")
    public_note = models.TextField(blank=True, default="", help_text="Note visible to citizens in tracking timeline")
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["timestamp"]
        verbose_name = "Complaint Audit Log"
        verbose_name_plural = "Complaint Audit Logs"

    def __str__(self):
        return f"{self.complaint.reference_no} - {self.action} at {self.timestamp}"


class AdminAuditLog(models.Model):
    """Audit trail for officer account lifecycle events.

    Records: account creation, role changes, jurisdiction changes, deactivation/reactivation,
    password resets. Never stores plaintext passwords.
    """

    class Event(models.TextChoices):
        ACCOUNT_CREATED = "ACCOUNT_CREATED", "Account Created"
        ROLE_CHANGED = "ROLE_CHANGED", "Role Changed"
        JURISDICTION_CHANGED = "JURISDICTION_CHANGED", "Jurisdiction Changed"
        DEACTIVATED = "DEACTIVATED", "Account Deactivated"
        REACTIVATED = "REACTIVATED", "Account Reactivated"
        ARCHIVED = "ARCHIVED", "Officer Archived"
        RESTORED = "RESTORED", "Officer Restored"
        ACCOUNT_DELETED = "ACCOUNT_DELETED", "Account Permanently Deleted"
        PASSWORD_RESET = "PASSWORD_RESET", "Password Reset"
        EMAIL_CHANGED = "EMAIL_CHANGED", "Email Address Changed"
        CNIC_CORRECTED = "CNIC_CORRECTED", "CNIC Corrected"
        PROFILE_UPDATED = "PROFILE_UPDATED", "Profile Updated"
        CATEGORY_CREATED = "CATEGORY_CREATED", "Complaint Type Created"
        CATEGORY_UPDATED = "CATEGORY_UPDATED", "Complaint Type Updated"
        CATEGORY_DEACTIVATED = "CATEGORY_DEACTIVATED", "Complaint Type Hidden"
        CATEGORY_REACTIVATED = "CATEGORY_REACTIVATED", "Complaint Type Activated"
        CATEGORY_DELETED = "CATEGORY_DELETED", "Complaint Type Deleted"
        MFA_ENROLL_AUTHORIZED = "MFA_ENROLL_AUTHORIZED", "MFA Enrollment Authorized"
        MFA_ENROLLED = "MFA_ENROLLED", "MFA Authenticator Enrolled"
        MFA_RESET = "MFA_RESET", "MFA Authenticator Reset"
        MFA_RECOVERY_CODE_USED = "MFA_RECOVERY_CODE_USED", "MFA Recovery Code Used"

    # Subject officer whose account was affected
    subject = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="admin_audit_subject",
        help_text="Officer account affected by this event",
    )
    subject_name_snapshot = models.CharField(
        max_length=150, blank=True, default="",
        help_text="Snapshot of subject name at event time (retained after deletion)",
    )
    subject_cnic_snapshot = models.CharField(
        max_length=13, blank=True, default="",
        help_text="Snapshot of subject CNIC at event time",
    )
    # Actor who performed the change
    performed_by = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="admin_audit_performed",
    )
    performed_by_name_snapshot = models.CharField(max_length=150, blank=True, default="")

    event = models.CharField(max_length=30, choices=Event.choices, db_index=True)
    from_value = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Previous value (role, tehsil, status etc.)",
    )
    to_value = models.CharField(
        max_length=255, blank=True, default="",
        help_text="New value after change",
    )
    note = models.TextField(
        blank=True, default="",
        help_text="Administrative note about this event",
    )
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        verbose_name = "Admin Audit Log"
        verbose_name_plural = "Admin Audit Logs"

    def __str__(self):
        return f"{self.event} on {self.subject_name_snapshot or 'Unknown'} at {self.timestamp}"


class LoginAttempt(models.Model):
    """Simple rate-limiting record for login and password-reset attempts."""
    ip_address = models.GenericIPAddressField(db_index=True)
    identifier = models.CharField(
        max_length=255, blank=True, default="",
        help_text="Email or CNIC used in the attempt",
    )
    succeeded = models.BooleanField(default=False)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        verbose_name = "Login Attempt"
        verbose_name_plural = "Login Attempts"

    def __str__(self):
        return f"{self.ip_address} - {'OK' if self.succeeded else 'FAIL'} at {self.timestamp}"


class ComplaintProgressUpdate(models.Model):
    complaint = models.ForeignKey(
        Complaint, on_delete=models.CASCADE, related_name="progress_updates"
    )
    author = models.ForeignKey(
        User, on_delete=models.PROTECT, related_name="complaint_progress_updates"
    )
    notes = models.TextField(help_text="Dated progress update notes regarding field work/investigation")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Complaint Progress Update"
        verbose_name_plural = "Complaint Progress Updates"

    def __str__(self):
        return f"Update for {self.complaint.reference_no} by {self.author.full_name} at {self.created_at}"


class PortalNotification(models.Model):
    recipient = models.ForeignKey(
        User, on_delete=models.CASCADE, related_name="portal_notifications"
    )
    complaint = models.ForeignKey(
        Complaint, on_delete=models.CASCADE, null=True, blank=True, related_name="portal_notifications"
    )
    title = models.CharField(max_length=255)
    message = models.TextField()
    is_read = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Portal Notification"
        verbose_name_plural = "Portal Notifications"

    def __str__(self):
        return f"{self.title} -> {self.recipient.full_name}"


class AdminEmailChangeRequest(models.Model):
    """Pending email address change for Super Administrator requiring dual verification.

    Requires single-use, expiring confirmation from BOTH current and proposed email addresses
    before the account email is modified.
    """

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending Confirmation"
        COMPLETED = "COMPLETED", "Completed"
        EXPIRED = "EXPIRED", "Expired"
        SUPERSEDED = "SUPERSEDED", "Superseded"
        CANCELLED = "CANCELLED", "Cancelled"

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="admin_email_change_requests",
        help_text="Super Administrator requesting email change",
    )
    old_email = models.EmailField(
        help_text="Existing active email at time of request",
    )
    new_email = models.EmailField(
        help_text="Proposed new email address",
    )
    old_email_token = models.CharField(
        max_length=64,
        unique=True,
        db_index=True,
        help_text="Expiring, single-use token sent to current email",
    )
    new_email_token = models.CharField(
        max_length=64,
        unique=True,
        db_index=True,
        help_text="Expiring, single-use token sent to proposed email",
    )
    old_email_confirmed = models.BooleanField(default=False)
    old_email_confirmed_at = models.DateTimeField(null=True, blank=True)
    new_email_confirmed = models.BooleanField(default=False)
    new_email_confirmed_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(
        help_text="Expiration timestamp (24 hours after request)",
    )

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Admin Email Change Request"
        verbose_name_plural = "Admin Email Change Requests"

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    def __str__(self):
        return f"Email change for {self.user.cnic}: {self.old_email} -> {self.new_email} ({self.status})"


class EmailVerificationToken(models.Model):
    """Single-use, expiring hashed verification token bound to a pending citizen and exact email."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="email_verification_tokens",
    )
    email = models.EmailField(max_length=254)
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)
    superseded_at = models.DateTimeField(null=True, blank=True)
    invalidated_reason = models.CharField(max_length=40, blank=True, default="")

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Email Verification Token"
        verbose_name_plural = "Email Verification Tokens"
        indexes = [
            models.Index(fields=["user", "used_at", "superseded_at"]),
        ]

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    def __str__(self):
        state = "used" if self.used_at else ("superseded" if self.superseded_at else "pending")
        return f"EmailVerificationToken(user_id={self.user_id}, state={state})"


class EmailVerificationSendLog(models.Model):
    """Shared database rate-limiting audit record for verification email sends per email and IP."""

    class EventType(models.TextChoices):
        SIGNUP = "SIGNUP", "Signup"
        RESEND = "RESEND", "Resend"
        CORRECT_EMAIL = "CORRECT_EMAIL", "Correct Email"

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="verification_send_logs",
    )
    email = models.EmailField(max_length=254, db_index=True)
    ip_address = models.GenericIPAddressField(db_index=True)
    event_type = models.CharField(max_length=20, choices=EventType.choices, default=EventType.RESEND)
    was_delivered = models.BooleanField(default=True, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        verbose_name = "Email Verification Send Log"
        verbose_name_plural = "Email Verification Send Logs"
        indexes = [
            models.Index(fields=["email", "timestamp"]),
            models.Index(fields=["ip_address", "timestamp"]),
        ]

    def __str__(self):
        if self.was_delivered:
            status_label = "sent"
        elif self.user_id is None:
            status_label = "neutral"
        else:
            status_label = "failed"
        return f"{self.event_type} from {self.ip_address} ({status_label})"


class CitizenPasswordResetToken(models.Model):
    """Single-use, expiring hashed reset token for citizen self-service password recovery."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="citizen_password_reset_tokens",
    )
    email = models.EmailField(max_length=254)
    token_hash = models.CharField(max_length=64, unique=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)
    superseded_at = models.DateTimeField(null=True, blank=True)
    invalidated_reason = models.CharField(max_length=40, blank=True, default="")

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Citizen Password Reset Token"
        verbose_name_plural = "Citizen Password Reset Tokens"
        indexes = [
            models.Index(fields=["user", "used_at", "superseded_at"]),
        ]

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    def __str__(self):
        state = "used" if self.used_at else ("superseded" if self.superseded_at else "pending")
        return f"CitizenPasswordResetToken(user_id={self.user_id}, state={state})"


class PasswordResetSendLog(models.Model):
    """Shared database rate-limiting and audit record for password-reset requests per email and IP."""

    class Scope(models.TextChoices):
        CITIZEN = "CITIZEN", "Citizen"
        STAFF = "STAFF", "Staff"

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="password_reset_send_logs",
    )
    email = models.EmailField(max_length=254, db_index=True)
    ip_address = models.GenericIPAddressField(db_index=True)
    scope = models.CharField(max_length=20, choices=Scope.choices, default=Scope.CITIZEN)
    was_delivered = models.BooleanField(default=True, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        verbose_name = "Password Reset Send Log"
        verbose_name_plural = "Password Reset Send Logs"
        indexes = [
            models.Index(fields=["scope", "email", "timestamp"]),
            models.Index(fields=["scope", "ip_address", "timestamp"]),
        ]

    def __str__(self):
        if self.was_delivered:
            status_label = "sent"
        elif self.user_id is None:
            status_label = "neutral"
        else:
            status_label = "failed"
        return f"{self.scope} reset from {self.ip_address} ({status_label})"


_LOG_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cnic",
    "nicop",
    "file_bytes",
    "document_bytes",
    "raw_content",
    "base64",
)
_LOG_RAW_NICOP_RE = re.compile(r"(?<!\d)(?:\d{13}|\d{5}-\d{7}-\d)(?!\d)")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class OverseasApplicantProfile(models.Model):
    """Account-level Overseas NICOP Verification profile linked 1-to-1 with a Citizen User.

    Uses the linked ``User.cnic`` as the canonical 13-digit NICOP identity number and
    stores applicant-declared overseas residence plus Super Admin review decision state.
    Existing complaint submission remains operational regardless of verification status.
    """

    class Status(models.TextChoices):
        DRAFT = "DRAFT", "Draft"
        PENDING_REVIEW = "PENDING_REVIEW", "Pending Review"
        UNDER_REVIEW = "UNDER_REVIEW", "Under Review"
        MORE_INFO_REQUIRED = "MORE_INFO_REQUIRED", "More Info Required"
        VERIFIED = "VERIFIED", "Verified"
        REJECTED = "REJECTED", "Rejected"

    class SubmissionMode(models.TextChoices):
        FRONT_AND_BACK = "FRONT_AND_BACK", "NICOP Front & Back Images"
        COMBINED_IMAGE = "COMBINED_IMAGE", "Combined NICOP Image (Both Sides)"
        COMBINED_PDF = "COMBINED_PDF", "Combined NICOP PDF (Both Sides)"

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="overseas_profile",
        help_text="Authenticated citizen account owning this Overseas NICOP profile.",
    )
    application_ref = models.CharField(
        max_length=24,
        unique=True,
        db_index=True,
        blank=True,
        help_text="Unique system-generated reference ID (e.g. OVS-2026-12345).",
    )
    status = models.CharField(
        max_length=30,
        choices=Status.choices,
        default=Status.PENDING_REVIEW,
        db_index=True,
    )
    declared_country = models.CharField(max_length=100, blank=True, default="", db_index=True)
    declared_city = models.CharField(max_length=100, blank=True, default="")
    submission_mode = models.CharField(
        max_length=30,
        choices=SubmissionMode.choices,
        default=SubmissionMode.FRONT_AND_BACK,
    )
    submitted_at = models.DateTimeField(null=True, blank=True, db_index=True)
    reviewed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_overseas_profiles",
        help_text="Active Super Administrator assigned or approving this application.",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    public_rejection_reason = models.TextField(
        blank=True,
        default="",
        help_text="Citizen-visible explanation when more info is required or rejected.",
    )
    internal_remarks = models.TextField(
        blank=True,
        default="",
        help_text="Confidential Super Admin review notes (never exposed to citizens or emails).",
    )
    resubmission_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-submitted_at", "-created_at"]
        verbose_name = "Overseas Applicant Profile"
        verbose_name_plural = "Overseas Applicant Profiles"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(reviewed_by__isnull=True) | ~models.Q(user=models.F("reviewed_by")),
                name="chk_overseas_profile_no_self_review",
            ),
        ]

    @property
    def is_draft(self) -> bool:
        return self.status == self.Status.DRAFT

    @property
    def is_verified(self) -> bool:
        return self.status == self.Status.VERIFIED

    @property
    def can_resubmit(self) -> bool:
        return self.status in (self.Status.MORE_INFO_REQUIRED, self.Status.REJECTED)

    @property
    def canonical_nicop(self) -> str:
        """Canonical 13-digit identity number derived strictly from User.cnic."""
        return self.user.cnic if self.user_id else ""

    @property
    def masked_nicop(self) -> str:
        """Return privacy-safe masked NICOP (XXXXX-*******-X)."""
        raw = self.canonical_nicop
        if len(raw) == 13:
            return f"{raw[:5]}-*******-{raw[-1]}"
        return ""

    def _validate_integrity(self) -> None:
        if self.user_id:
            owner = self.user
            if getattr(owner, "role", None) != User.Role.CITIZEN:
                raise ValidationError("Only citizen accounts may own an Overseas Applicant Profile.")
        if self.reviewed_by_id:
            reviewer = self.reviewed_by
            if getattr(reviewer, "role", None) != User.Role.SUPER_ADMIN:
                raise ValidationError("Only Super Administrators may review overseas NICOP profiles.")
            if not getattr(reviewer, "is_active", False) or getattr(reviewer, "is_archived", False):
                raise ValidationError("Only active, non-archived Super Administrators may review applications.")
            if self.user_id and reviewer.id == self.user_id:
                raise ValidationError("A Super Administrator cannot review their own citizen account.")

    def clean(self):
        super().clean()
        self._validate_integrity()
        self.declared_country = " ".join((self.declared_country or "").split())
        self.declared_city = " ".join((self.declared_city or "").split())
        if self.status != self.Status.DRAFT:
            if len(self.declared_country) < 2 or not re.search(r"[A-Za-z]{2}", self.declared_country):
                raise ValidationError("Declared country of residence is invalid.")
            if len(self.declared_city) < 2 or not re.search(r"[A-Za-z\u0600-\u06FF]{2}", self.declared_city):
                raise ValidationError("Declared city of residence is invalid.")
        else:
            if self.declared_country and (
                len(self.declared_country) < 2 or not re.search(r"[A-Za-z]{2}", self.declared_country)
            ):
                raise ValidationError("Declared country of residence is invalid.")
            if self.declared_city and (
                len(self.declared_city) < 2 or not re.search(r"[A-Za-z\u0600-\u06FF]{2}", self.declared_city)
            ):
                raise ValidationError("Declared city of residence is invalid.")

    def save(self, *args, **kwargs):
        self._validate_integrity()
        if not self.application_ref:
            year = timezone.now().year
            candidate = f"OVS-{year}-{secrets.randbelow(90000) + 10000}"
            while OverseasApplicantProfile.objects.filter(application_ref=candidate).exists():
                candidate = f"OVS-{year}-{secrets.randbelow(90000) + 10000}"
            self.application_ref = candidate
        super().save(*args, **kwargs)

    def __str__(self):
        ref = self.application_ref or "OVS-PENDING"
        return f"{ref} ({self.get_status_display()})"


class OverseasVerificationDocument(models.Model):
    """Private identity document file belonging to an OverseasApplicantProfile submission round."""

    class DocumentSide(models.TextChoices):
        FRONT = "FRONT", "NICOP Front Side"
        BACK = "BACK", "NICOP Back Side"
        COMBINED_IMAGE = "COMBINED_IMAGE", "Combined NICOP Image (Both Sides)"
        COMBINED_PDF = "COMBINED_PDF", "Combined NICOP PDF (Both Sides)"

    class ScanStatus(models.TextChoices):
        PENDING = "PENDING", "Pending Security Scan"
        CLEAN = "CLEAN", "Passed Security Scan"
        INFECTED = "INFECTED", "Quarantined (Threat Detected)"
        FAILED = "FAILED", "Scan Failed / Unavailable"

    profile = models.ForeignKey(
        OverseasApplicantProfile,
        on_delete=models.CASCADE,
        related_name="documents",
    )
    submission_round = models.PositiveIntegerField(default=1)
    document_side = models.CharField(
        max_length=20,
        choices=DocumentSide.choices,
        db_index=True,
    )
    file = models.FileField(
        upload_to=overseas_nicop_upload_path,
        storage=get_private_storage,
        max_length=255,
    )
    original_filename = models.CharField(max_length=255)
    verified_content_type = models.CharField(max_length=100)
    file_size = models.PositiveIntegerField()
    sha256_checksum = models.CharField(max_length=64, db_index=True)
    scan_status = models.CharField(
        max_length=20,
        choices=ScanStatus.choices,
        default=ScanStatus.PENDING,
        db_index=True,
    )
    scan_checked_at = models.DateTimeField(null=True, blank=True)
    scan_engine = models.CharField(max_length=50, blank=True, default="")
    scan_detail = models.CharField(max_length=120, blank=True, default="")
    is_active = models.BooleanField(default=True, db_index=True)
    uploaded_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-submission_round", "document_side", "-uploaded_at"]
        verbose_name = "Overseas Verification Document"
        verbose_name_plural = "Overseas Verification Documents"
        constraints = [
            models.UniqueConstraint(
                fields=["profile", "submission_round", "document_side"],
                condition=models.Q(is_active=True),
                name="uniq_active_nicop_doc_side_per_round",
            ),
            models.CheckConstraint(
                condition=models.Q(submission_round__gte=1),
                name="chk_nicop_doc_round_gte_1",
            ),
            models.CheckConstraint(
                condition=models.Q(file_size__gt=0),
                name="chk_nicop_doc_size_gt_0",
            ),
        ]

    def _validate_document_integrity(self) -> None:
        if self.submission_round is None or self.submission_round < 1:
            raise ValidationError("Submission round must be at least 1.")
        ct = (self.verified_content_type or "").strip().lower()
        if self.document_side in (
            self.DocumentSide.FRONT,
            self.DocumentSide.BACK,
            self.DocumentSide.COMBINED_IMAGE,
        ):
            if ct not in ("image/jpeg", "image/png"):
                raise ValidationError("NICOP image uploads must be verified JPEG or PNG images.")
            if not self.file_size or self.file_size > NICOP_IMAGE_MAX_BYTES:
                raise ValidationError("NICOP image size must be between 1 byte and 5 MB.")
        elif self.document_side == self.DocumentSide.COMBINED_PDF:
            if ct != "application/pdf":
                raise ValidationError("Combined NICOP upload must be a verified PDF document.")
            if not self.file_size or self.file_size > NICOP_PDF_MAX_BYTES:
                raise ValidationError("Combined NICOP PDF size must be between 1 byte and 10 MB.")
        else:
            raise ValidationError("Unsupported NICOP document side.")

        checksum = (self.sha256_checksum or "").strip().lower()
        if not _SHA256_HEX_RE.match(checksum):
            raise ValidationError("SHA-256 checksum must be a 64-character lowercase hex digest.")
        self.sha256_checksum = checksum

        if self.file and "/" in str(self.file.name).replace("\\", "/"):
            resolve_private_nicop_path(self.file.name)

        if self.is_active and self.profile_id:
            qs = OverseasVerificationDocument.objects.filter(
                profile_id=self.profile_id,
                submission_round=self.submission_round,
                is_active=True,
            )
            if self.pk:
                qs = qs.exclude(pk=self.pk)
            if self.document_side == self.DocumentSide.COMBINED_PDF:
                if qs.filter(
                    document_side__in=[
                        self.DocumentSide.FRONT,
                        self.DocumentSide.BACK,
                        self.DocumentSide.COMBINED_IMAGE,
                    ]
                ).exists():
                    raise ValidationError("Cannot mix combined PDF with active NICOP images in the same round.")
            elif self.document_side == self.DocumentSide.COMBINED_IMAGE:
                if qs.filter(
                    document_side__in=[
                        self.DocumentSide.FRONT,
                        self.DocumentSide.BACK,
                        self.DocumentSide.COMBINED_PDF,
                    ]
                ).exists():
                    raise ValidationError("Cannot mix combined image with separate or PDF documents in the same round.")
            elif qs.filter(
                document_side__in=[self.DocumentSide.COMBINED_PDF, self.DocumentSide.COMBINED_IMAGE]
            ).exists():
                raise ValidationError("Cannot mix front/back images with a combined NICOP document in the same round.")

    def clean(self):
        super().clean()
        self._validate_document_integrity()

    def save(self, *args, **kwargs):
        self._validate_document_integrity()
        super().save(*args, **kwargs)
        if self.file and self.file.name:
            resolve_private_nicop_path(self.file.name)

    def __str__(self):
        ref = self.profile.application_ref if self.profile_id else "OVS"
        return f"{ref} r{self.submission_round} - {self.get_document_side_display()}"


class OverseasVerificationReviewLogQuerySet(models.QuerySet):
    """Append-only queryset blocking bulk updates and deletes on review audit logs."""

    def update(self, **kwargs):
        raise ValidationError("OverseasVerificationReviewLog entries are append-only and cannot be modified.")

    def delete(self):
        raise ValidationError("OverseasVerificationReviewLog entries are append-only and cannot be deleted.")


class OverseasVerificationReviewLogManager(models.Manager.from_queryset(OverseasVerificationReviewLogQuerySet)):
    """Manager enforcing append-only audit log semantics."""


class OverseasVerificationReviewLog(models.Model):
    """Immutable append-only audit trail for Overseas NICOP Verification events.

    Never stores complete NICOP/CNIC numbers, passwords, tokens, or raw document bytes.
    """

    class Action(models.TextChoices):
        DRAFT_SAVED = "DRAFT_SAVED", "Draft Saved"
        SUBMITTED = "SUBMITTED", "Submitted"
        RESUBMITTED = "RESUBMITTED", "Resubmitted"
        UNDER_REVIEW = "UNDER_REVIEW", "Under Review"
        DOCUMENT_VIEWED = "DOCUMENT_VIEWED", "Document Viewed"
        MORE_INFO_REQUESTED = "MORE_INFO_REQUESTED", "More Info Requested"
        VERIFIED = "VERIFIED", "Verified"
        REJECTED = "REJECTED", "Rejected"
        NOTIFICATION_SENT = "NOTIFICATION_SENT", "Notification Sent"
        NOTIFICATION_FAILED = "NOTIFICATION_FAILED", "Notification Failed"
        DOCUMENT_PURGED = "DOCUMENT_PURGED", "Document Purged"

    profile = models.ForeignKey(
        OverseasApplicantProfile,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="review_logs",
    )
    application_ref_snapshot = models.CharField(max_length=24, blank=True, default="", db_index=True)
    applicant_name_snapshot = models.CharField(max_length=150, blank=True, default="")
    performed_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="performed_overseas_verification_logs",
    )
    performed_by_name_snapshot = models.CharField(max_length=150, blank=True, default="")
    performed_by_role_snapshot = models.CharField(max_length=30, blank=True, default="")
    action = models.CharField(max_length=30, choices=Action.choices, db_index=True)
    from_status = models.CharField(max_length=30, blank=True, default="")
    to_status = models.CharField(max_length=30, blank=True, default="")
    submission_round = models.PositiveIntegerField(default=1)
    public_note = models.TextField(blank=True, default="")
    internal_note = models.TextField(blank=True, default="")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    objects = OverseasVerificationReviewLogManager()

    class Meta:
        ordering = ["-timestamp", "-id"]
        verbose_name = "Overseas Verification Review Log"
        verbose_name_plural = "Overseas Verification Review Logs"
        indexes = [
            models.Index(fields=["profile", "timestamp"]),
            models.Index(fields=["action", "timestamp"]),
        ]

    @classmethod
    def _scan_sensitive_value(cls, value) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                key_lower = str(k).lower()
                if any(tok in key_lower for tok in _LOG_SENSITIVE_KEY_TOKENS):
                    raise ValidationError(
                        f"Sensitive key '{k}' is forbidden in OverseasVerificationReviewLog metadata."
                    )
                cls._scan_sensitive_value(v)
        elif isinstance(value, (list, tuple)):
            for item in value:
                cls._scan_sensitive_value(item)
        elif value is not None:
            text = str(value)
            if _LOG_RAW_NICOP_RE.search(text):
                raise ValidationError(
                    "Full NICOP / CNIC numbers must not be stored in OverseasVerificationReviewLog."
                )

    def _validate_no_sensitive_payloads(self) -> None:
        for text_field in (self.public_note, self.internal_note, self.application_ref_snapshot):
            if text_field and _LOG_RAW_NICOP_RE.search(str(text_field)):
                raise ValidationError(
                    "Full NICOP / CNIC numbers must not be stored in OverseasVerificationReviewLog."
                )
        if self.metadata:
            self._scan_sensitive_value(self.metadata)

    def clean(self):
        super().clean()
        self._validate_no_sensitive_payloads()

    def save(self, *args, **kwargs):
        if self.pk is not None:
            raise ValidationError("OverseasVerificationReviewLog entries are append-only and cannot be modified.")
        if self.profile_id:
            if not self.application_ref_snapshot:
                self.application_ref_snapshot = self.profile.application_ref or ""
            if not self.applicant_name_snapshot and self.profile.user_id:
                self.applicant_name_snapshot = self.profile.user.full_name or ""
        if self.performed_by_id:
            if not self.performed_by_name_snapshot:
                self.performed_by_name_snapshot = self.performed_by.full_name or ""
            if not self.performed_by_role_snapshot:
                self.performed_by_role_snapshot = self.performed_by.role or ""
        self._validate_no_sensitive_payloads()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValidationError("OverseasVerificationReviewLog entries are append-only and cannot be deleted.")

    def __str__(self):
        return f"{self.application_ref_snapshot or 'OVS'} - {self.action} at {self.timestamp}"


class OverseasVerificationAttemptLog(models.Model):
    """Shared database rate-limiting log for Overseas NICOP Verification applications and uploads.

    Strictly isolated from LoginAttempt so upload throttling never locks citizen authentication,
    and never stores raw CNIC/NICOP numbers, filenames, or document bytes.
    """

    class Outcome(models.TextChoices):
        SUBMITTED = "SUBMITTED", "Submitted"
        RESUBMITTED = "RESUBMITTED", "Resubmitted"
        VALIDATION_FAILED = "VALIDATION_FAILED", "Validation Failed"
        SCANNER_REJECTED = "SCANNER_REJECTED", "Scanner Rejected"
        SCANNER_UNAVAILABLE = "SCANNER_UNAVAILABLE", "Scanner Unavailable"
        FEATURE_DISABLED = "FEATURE_DISABLED", "Feature Disabled"
        DUPLICATE_BLOCKED = "DUPLICATE_BLOCKED", "Duplicate Blocked"
        RATE_LIMITED = "RATE_LIMITED", "Rate Limited"

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="overseas_verification_attempt_logs",
    )
    ip_address = models.GenericIPAddressField(db_index=True)
    outcome = models.CharField(max_length=30, choices=Outcome.choices, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp"]
        verbose_name = "Overseas Verification Attempt Log"
        verbose_name_plural = "Overseas Verification Attempt Logs"
        indexes = [
            models.Index(fields=["user", "timestamp"]),
            models.Index(fields=["ip_address", "timestamp"]),
        ]

    def __str__(self):
        return f"OVS attempt ({self.outcome}) from {self.ip_address}"


class OverseasVerificationNotification(models.Model):
    """Idempotent email notification record anchored to one OverseasVerificationReviewLog event.

    Guarantees at-most-once delivery per committed submission or Super Admin review decision,
    while strictly isolating SMTP delivery failures from application persistence.
    """

    class EventType(models.TextChoices):
        APPLICATION_SUBMITTED = "APPLICATION_SUBMITTED", "Application Submitted"
        APPLICATION_RESUBMITTED = "APPLICATION_RESUBMITTED", "Application Resubmitted"
        MORE_INFO_REQUIRED = "MORE_INFO_REQUIRED", "More Information Required"
        APPLICATION_APPROVED = "APPLICATION_APPROVED", "Application Approved"
        APPLICATION_REJECTED = "APPLICATION_REJECTED", "Application Rejected"

    class DeliveryStatus(models.TextChoices):
        PENDING = "PENDING", "Pending"
        PROCESSING = "PROCESSING", "Processing"
        SENT = "SENT", "Sent"
        FAILED = "FAILED", "Failed"

    profile = models.ForeignKey(
        OverseasApplicantProfile,
        on_delete=models.CASCADE,
        related_name="email_notifications",
    )
    source_review_log = models.OneToOneField(
        OverseasVerificationReviewLog,
        on_delete=models.CASCADE,
        related_name="email_notification",
    )
    event_type = models.CharField(
        max_length=32,
        choices=EventType.choices,
        db_index=True,
    )
    submission_round = models.PositiveIntegerField(default=1)
    idempotency_key = models.CharField(
        max_length=96,
        unique=True,
        db_index=True,
    )
    recipient_email = models.EmailField(blank=True, default="")
    status = models.CharField(
        max_length=20,
        choices=DeliveryStatus.choices,
        default=DeliveryStatus.PENDING,
        db_index=True,
    )
    failure_reason = models.CharField(max_length=120, blank=True, default="")
    attempt_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name = "Overseas Verification Email Notification"
        verbose_name_plural = "Overseas Verification Email Notifications"
        indexes = [
            models.Index(fields=["profile", "event_type", "submission_round"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["profile", "event_type", "submission_round"],
                name="uniq_ovs_notif_profile_event_round",
            ),
        ]

    def save(self, *args, **kwargs):
        if not self.idempotency_key and self.source_review_log_id and self.event_type:
            self.idempotency_key = f"ovs-notif:{self.source_review_log_id}:{self.event_type}"
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.event_type} r{self.submission_round} ({self.status})"


# ---------------------------------------------------------------------------
# Two-Factor Authentication (2FA) Foundation Models (Stage 1)
# ---------------------------------------------------------------------------


def _default_otp_expiry():
    seconds = max(60, int(getattr(settings, "OTP_EMAIL_EXPIRY_SECONDS", 300) or 300))
    return timezone.now() + timedelta(seconds=seconds)


class EncryptedTOTPDevice(TimestampMixin, ThrottlingMixin, Device):
    """RFC 6238 TOTP authenticator device built on django-otp with Fernet-encrypted seed storage.

    Reuses django_otp.models.Device, TimestampMixin, ThrottlingMixin, and django_otp.oath.TOTP
    while storing only authenticated ciphertext ('fernet:v1:...') in PostgreSQL instead of
    plaintext hex secrets.
    """

    encrypted_key = models.TextField(
        help_text="Fernet-encrypted hex TOTP seed (never stored in plaintext).",
    )
    step = models.PositiveSmallIntegerField(
        default=30,
        help_text="The time step in seconds.",
    )
    t0 = models.BigIntegerField(
        default=0,
        help_text="The Unix time at which to begin counting steps.",
    )
    digits = models.PositiveSmallIntegerField(
        choices=[(6, 6)],
        default=6,
        help_text="The number of digits to expect in a token.",
    )
    tolerance = models.PositiveSmallIntegerField(
        default=1,
        help_text="The number of time steps in the past or future to allow.",
    )
    drift = models.SmallIntegerField(
        default=0,
        help_text="The number of time steps the prover is known to deviate from our clock.",
    )
    last_t = models.BigIntegerField(
        default=-1,
        help_text="Time step of the latest verified token (prevents replay within the same step).",
    )

    class Meta(Device.Meta):
        verbose_name = "Encrypted TOTP Device"
        verbose_name_plural = "Encrypted TOTP Devices"
        indexes = [
            models.Index(fields=["user", "confirmed"]),
        ]

    @classmethod
    def create_for_user(
        cls,
        *,
        user,
        name: str = "Authenticator",
        confirmed: bool = False,
        secret_hex: str | None = None,
    ) -> "EncryptedTOTPDevice":
        """Provision a device using either a random 20-byte hex secret or supplied hex vector, encrypted at rest."""
        raw_hex = secret_hex if secret_hex is not None else random_hex(20)
        hex_validator()(raw_hex)
        encrypted_payload = encrypt_totp_secret(raw_hex)
        return cls.objects.create(
            user=user,
            name=name,
            confirmed=confirmed,
            encrypted_key=encrypted_payload,
        )

    def set_raw_secret(self, secret_hex: str) -> None:
        """Encrypt and stage a hex secret on the unsaved/in-memory instance without storing plaintext."""
        hex_validator()(secret_hex)
        self.encrypted_key = encrypt_totp_secret(secret_hex)

    def save(self, *args, **kwargs):
        if not self.encrypted_key:
            self.encrypted_key = encrypt_totp_secret(random_hex(20))
        elif not is_encrypted_totp_payload(self.encrypted_key):
            raise ValidationError(
                "EncryptedTOTPDevice.encrypted_key must hold an authenticated encrypted payload, never plaintext."
            )
        super().save(*args, **kwargs)

    @property
    def bin_key(self) -> bytes:
        """Decrypt the stored Fernet envelope on demand and return binary TOTP key bytes."""
        hex_secret = decrypt_totp_secret(self.encrypted_key)
        return unhexlify(hex_secret.encode("ascii"))

    def verify_token(self, token) -> bool:
        """Verify a 6-digit TOTP token with django-otp replay protection and exponential throttling."""
        # Decrypt first so missing or wrong OTP_ENCRYPTION_KEY always fails closed before
        # modifying throttling counters or accepting tokens.
        key = self.bin_key

        verify_allowed, _ = self.verify_is_allowed()
        if not verify_allowed:
            return False

        raw_str = str(token or "").strip()
        if not re.fullmatch(r"[0-9]{6}", raw_str):
            self.throttle_increment(commit=True)
            return False

        token_int = int(raw_str)
        otp_sync = bool(getattr(settings, "OTP_TOTP_SYNC", True))

        totp = TOTP(key, self.step, self.t0, self.digits, self.drift)
        totp.time = time.time()

        verified = totp.verify(token_int, self.tolerance, self.last_t + 1)
        if verified:
            self.last_t = totp.t()
            if otp_sync:
                self.drift = totp.drift
            self.throttle_reset(commit=False)
            self.set_last_used_timestamp(commit=False)
            self.save()
        else:
            self.throttle_increment(commit=True)

        return verified

    def get_throttle_factor(self) -> int:
        return max(1, int(getattr(settings, "OTP_TOTP_THROTTLE_FACTOR", 1) or 1))

    @property
    def config_url(self) -> str:
        """Generate an otpauth:// URI transiently in memory for enrollment QR rendering (never logged)."""
        label = str(self.user.get_username())
        params = {
            "secret": b32encode(self.bin_key).decode("ascii"),
            "algorithm": "SHA1",
            "digits": self.digits,
            "period": self.step,
        }
        urlencoded_params = urlencode(params)
        issuer = str(getattr(settings, "OTP_TOTP_ISSUER", "Mirpur Citizen Portal") or "").replace(":", "").strip()
        if issuer:
            label = f"{issuer}:{label}"
            urlencoded_params += f"&issuer={quote(issuer)}"
        return f"otpauth://totp/{quote(label)}?{urlencoded_params}"

    def __str__(self) -> str:
        return f"EncryptedTOTPDevice(id={self.pk}, user_id={self.user_id}, confirmed={self.confirmed})"

    def __repr__(self) -> str:
        return (
            f"<EncryptedTOTPDevice id={self.pk} user_id={self.user_id} "
            f"confirmed={self.confirmed} name={self.name!r}>"
        )


class CitizenLoginOTPChallenge(models.Model):
    """Stores a single-use, expiring keyed-HMAC digest for citizen email login OTP verification."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="login_otp_challenges",
    )
    salt = models.CharField(max_length=32)
    code_digest = models.CharField(max_length=64, db_index=True)
    expires_at = models.DateTimeField(default=_default_otp_expiry, db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)
    superseded_at = models.DateTimeField(null=True, blank=True)
    locked_at = models.DateTimeField(null=True, blank=True)
    failed_attempts = models.PositiveSmallIntegerField(default=0)
    request_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name = "Citizen Login OTP Challenge"
        verbose_name_plural = "Citizen Login OTP Challenges"
        indexes = [
            models.Index(fields=["user", "used_at", "superseded_at", "expires_at"]),
        ]

    @classmethod
    def create_challenge(
        cls,
        *,
        user: User,
        raw_code: str,
        expires_at=None,
        request_ip: str | None = None,
    ) -> "CitizenLoginOTPChallenge":
        """Hash raw_code with OTP_EMAIL_HASH_KEY + per-challenge random salt and persist only the digest."""
        if not user or not user.pk:
            raise ValidationError("A saved user account is required to issue an OTP challenge.")
        salt = secrets.token_hex(16)
        digest = compute_citizen_email_otp_digest(raw_code, user_id=user.pk, salt=salt)
        return cls.objects.create(
            user=user,
            salt=salt,
            code_digest=digest,
            expires_at=expires_at or _default_otp_expiry(),
            request_ip=request_ip,
        )

    @property
    def is_expired(self) -> bool:
        return timezone.now() > self.expires_at

    @property
    def is_active(self) -> bool:
        return (
            self.used_at is None
            and self.superseded_at is None
            and self.locked_at is None
            and not self.is_expired
        )

    def matches_code(self, raw_code: str) -> bool:
        return verify_citizen_email_otp_digest(
            raw_code,
            user_id=self.user_id,
            salt=self.salt,
            expected_digest=self.code_digest,
        )

    def clean(self):
        super().clean()
        if not re.fullmatch(r"^[0-9a-f]{64}$", str(self.code_digest or "")):
            raise ValidationError("CitizenLoginOTPChallenge.code_digest must be a 64-character HMAC-SHA256 hex digest.")

    def __str__(self) -> str:
        state = (
            "used"
            if self.used_at is not None
            else (
                "superseded"
                if self.superseded_at is not None
                else ("locked" if self.locked_at is not None else "active")
            )
        )
        return f"CitizenLoginOTPChallenge(id={self.pk}, user_id={self.user_id}, state={state})"

    def __repr__(self) -> str:
        return f"<CitizenLoginOTPChallenge id={self.pk} user_id={self.user_id} failed={self.failed_attempts}>"


class CitizenLoginOTPSendLog(models.Model):
    """Database rate-limiting and reservation log for citizen email OTP sends."""

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending Delivery"
        DELIVERED = "DELIVERED", "Delivered"
        FAILED = "FAILED", "Delivery Failed"

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="login_otp_send_logs",
    )
    ip_address = models.GenericIPAddressField(db_index=True)
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    was_delivered = models.BooleanField(default=False, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        verbose_name = "Citizen Login OTP Send Log"
        verbose_name_plural = "Citizen Login OTP Send Logs"
        indexes = [
            models.Index(fields=["user", "created_at"]),
            models.Index(fields=["ip_address", "created_at"]),
        ]

    def __str__(self) -> str:
        return (
            f"CitizenLoginOTPSendLog(user_id={self.user_id}, "
            f"status={self.status}, delivered={self.was_delivered})"
        )


class StaffTwoFactorConfig(models.Model):
    """Tracks TOTP enrollment authorization, completion, and reset state for staff roles."""

    user = models.OneToOneField(
        User,
        on_delete=models.CASCADE,
        related_name="staff_two_factor_config",
    )
    enrollment_required = models.BooleanField(default=True, db_index=True)
    enrollment_authorized = models.BooleanField(default=False, db_index=True)
    enrollment_authorized_at = models.DateTimeField(null=True, blank=True)
    enrollment_authorized_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="authorized_staff_2fa_configs",
    )
    enrolled_at = models.DateTimeField(null=True, blank=True)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    last_reset_at = models.DateTimeField(null=True, blank=True)
    last_reset_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reset_staff_2fa_configs",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Staff Two-Factor Config"
        verbose_name_plural = "Staff Two-Factor Configs"

    def clean(self):
        super().clean()
        if self.user_id and getattr(self.user, "role", None) == User.Role.CITIZEN:
            raise ValidationError("StaffTwoFactorConfig applies only to staff roles.")

    def __str__(self) -> str:
        return (
            f"StaffTwoFactorConfig(user_id={self.user_id}, "
            f"authorized={self.enrollment_authorized}, enrolled={self.enrolled_at is not None})"
        )


class StaffRecoveryCode(models.Model):
    """Single-use emergency recovery code stored strictly as a salted PBKDF2 password hash."""

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="staff_recovery_codes",
    )
    code_digest = models.CharField(max_length=128)
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["created_at", "id"]
        verbose_name = "Staff Recovery Code"
        verbose_name_plural = "Staff Recovery Codes"
        indexes = [
            models.Index(fields=["user", "used_at"]),
        ]

    @staticmethod
    def normalize_code(raw_code: str) -> str:
        return re.sub(r"[^A-Za-z0-9]", "", str(raw_code or "")).upper()

    @classmethod
    def create_with_code(cls, *, user: User, raw_code: str) -> "StaffRecoveryCode":
        normalized = cls.normalize_code(raw_code)
        if len(normalized) < 8:
            raise ValidationError("Recovery code must contain at least 8 alphanumeric characters.")
        return cls.objects.create(
            user=user,
            code_digest=make_password(normalized),
        )

    @property
    def is_used(self) -> bool:
        return self.used_at is not None

    def matches_code(self, raw_code: str) -> bool:
        normalized = self.normalize_code(raw_code)
        if not normalized or not self.code_digest:
            return False
        return check_password(normalized, self.code_digest)

    def __str__(self) -> str:
        return f"StaffRecoveryCode(id={self.pk}, user_id={self.user_id}, used={self.is_used})"

    def __repr__(self) -> str:
        return f"<StaffRecoveryCode id={self.pk} user_id={self.user_id} used={self.is_used}>"
