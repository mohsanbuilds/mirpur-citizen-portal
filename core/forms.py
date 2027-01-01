import re
import secrets
from django import forms
from django.conf import settings
from django.contrib.auth import authenticate
from django.contrib.auth.forms import PasswordChangeForm, PasswordResetForm, SetPasswordForm
from django.contrib.auth.password_validation import UserAttributeSimilarityValidator, validate_password
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.template import loader
from django.views.decorators.debug import sensitive_variables
from .email_service import get_public_origin_parts, send_portal_email
from .email_verification import get_verified_client_ip
from .jurisdiction import resolve_ac_eligible_tehsil_names
from .models import (
    AssistantCommissioner,
    Complaint,
    ComplaintAuditLog,
    ComplaintCategory,
    Department,
    OverseasApplicantProfile,
    OverseasComplaintDetails,
    OverseasVerificationDocument,
    PasswordResetSendLog,
    Tehsil,
    User,
    normalize_and_verify_citizen_nicop,
    normalize_cnic,
    normalize_email_address,
    normalize_international_phone,
    normalize_nicop_or_passport,
    normalize_phone,
)


def generate_random_temporary_password(length: int = 16) -> str:
    """Generate a cryptographically random temporary password meeting portal complexity rules."""
    target_length = max(14, int(length))
    upper_pool = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower_pool = "abcdefghijkmnopqrstuvwxyz"
    digit_pool = "23456789"
    symbol_pool = "!@#$%^&*-_=+"
    all_chars = upper_pool + lower_pool + digit_pool + symbol_pool

    chars = [
        secrets.choice(upper_pool),
        secrets.choice(upper_pool),
        secrets.choice(lower_pool),
        secrets.choice(lower_pool),
        secrets.choice(digit_pool),
        secrets.choice(digit_pool),
        secrets.choice(symbol_pool),
        secrets.choice(symbol_pool),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(target_length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def validate_password_not_cnic(password: str, cnic: str) -> None:
    """Reject passwords that equal or contain the account holder's 13-digit or formatted CNIC."""
    raw_pw = str(password or "")
    cnic_digits = re.sub(r"\D", "", str(cnic or ""))
    if len(cnic_digits) != 13:
        return
    pw_digits = re.sub(r"\D", "", raw_pw)
    formatted_cnic = f"{cnic_digits[:5]}-{cnic_digits[5:12]}-{cnic_digits[12]}"
    if (
        pw_digits == cnic_digits
        or cnic_digits in pw_digits
        or formatted_cnic.lower() in raw_pw.lower()
    ):
        raise ValidationError(
            "Password must never be set to the account holder's CNIC number.",
            code="password_is_cnic",
        )


def validate_citizen_password_policy(
    password: str,
    user=None,
    *,
    include_django_validators: bool = True,
) -> None:
    """Enforce citizen 8-char composition policy alongside Django similarity and common validators."""
    raw_pw = "" if password is None else str(password)
    errors: list[ValidationError] = []
    seen_messages: set[str] = set()

    def _add_error(err: ValidationError) -> None:
        msg = " ".join(str(m) for m in getattr(err, "messages", [err.message]))
        if msg not in seen_messages:
            seen_messages.add(msg)
            errors.append(err)

    if include_django_validators:
        try:
            validate_password(raw_pw, user=user)
        except ValidationError as exc:
            for err in exc.error_list:
                _add_error(err)

    if user is not None:
        similarity_validator = UserAttributeSimilarityValidator(
            user_attributes=("cnic", "full_name", "phone", "email")
        )
        try:
            similarity_validator.validate(raw_pw, user=user)
        except ValidationError as exc:
            for err in exc.error_list:
                _add_error(err)

    has_upper = any(ch.isupper() for ch in raw_pw)
    has_lower = any(ch.islower() for ch in raw_pw)
    has_digit = any(ch.isdigit() for ch in raw_pw)
    has_special = any((not ch.isalnum()) and (not ch.isspace()) for ch in raw_pw)

    if not (has_upper and has_lower and has_digit and has_special):
        missing = []
        if not has_upper:
            missing.append("one uppercase letter")
        if not has_lower:
            missing.append("one lowercase letter")
        if not has_digit:
            missing.append("one number")
        if not has_special:
            missing.append("one special character (e.g. ! @ # $ % & *)")
        _add_error(
            ValidationError(
                "Password must contain at least " + ", ".join(missing) + ".",
                code="password_missing_complexity",
            )
        )

    if errors:
        raise ValidationError(errors)


class _CitizenPasswordPolicyFormMixin:
    """Shared validation mixin enforcing the citizen password policy on SetPasswordForm subclasses."""

    @sensitive_variables("password1", "password2")
    def clean_new_password2(self):
        password1 = self.cleaned_data.get("new_password1")
        password2 = self.cleaned_data.get("new_password2")
        if password1 and password2 and password1 != password2:
            raise ValidationError(
                self.error_messages["password_mismatch"],
                code="password_mismatch",
            )
        validate_citizen_password_policy(
            password2,
            user=self.user,
            include_django_validators=True,
        )
        return password2
from .storage import (
    assert_distinct_nicop_checksums,
    validate_and_sanitize_nicop_image,
    validate_nicop_combined_pdf,
)


class CitizenSignupForm(forms.Form):
    full_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full Name",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter your complete name",
                "autocomplete": "name",
            }
        ),
    )
    cnic = forms.CharField(
        max_length=20,
        required=True,
        label="CNIC",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "xxxxx-xxxxxxx-x or 13 digits",
                "autocomplete": "off",
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        required=True,
        label="Phone Number",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "03001234567",
                "autocomplete": "tel",
            }
        ),
    )
    email = forms.EmailField(
        required=True,
        label="Email Address",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "name@example.com",
                "autocomplete": "email",
            }
        ),
    )
    password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "At least 8 characters",
                "autocomplete": "new-password",
            }
        ),
    )
    confirm_password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Confirm Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Repeat password",
                "autocomplete": "new-password",
            }
        ),
    )
    profile_picture = forms.ImageField(
        required=False,
        label="Profile Picture",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "signupPhoto",
                "accept": ".jpg,.jpeg,.png,image/jpeg,image/png",
            }
        ),
    )

    def clean_cnic(self):
        """Normalize 13-digit CNIC and reject duplicate registration cleanly."""
        raw = self.cleaned_data.get("cnic", "")
        cleaned = normalize_cnic(raw)
        if User.objects.filter(cnic=cleaned).exists():
            raise ValidationError(
                "This CNIC is already registered. Please sign in or recover your existing account.",
                code="cnic_already_registered",
            )
        return cleaned

    def clean_phone(self):
        raw = self.cleaned_data.get("phone", "")
        return normalize_phone(raw)

    def clean_email(self):
        raw = self.cleaned_data.get("email", "")
        normalized = normalize_email_address(raw)
        if User.objects.filter(email__iexact=normalized).exclude(email="").exists():
            raise ValidationError(
                "This email address is already in use. Please sign in or use account recovery.",
                code="email_already_in_use",
            )
        return normalized

    def clean_profile_picture(self):
        pic = self.cleaned_data.get("profile_picture")
        if pic:
            from .storage import validate_and_sanitize_profile_picture

            return validate_and_sanitize_profile_picture(pic)
        return pic

    def clean(self):
        cleaned_data = super().clean()
        pw = cleaned_data.get("password")
        cpw = cleaned_data.get("confirm_password")
        if pw:
            raw_cnic = cleaned_data.get("cnic") or re.sub(r"[^0-9]", "", str(self.data.get("cnic", "") or ""))
            raw_email = cleaned_data.get("email") or str(self.data.get("email", "") or "").strip().lower()
            candidate_user = User(
                full_name=cleaned_data.get("full_name") or str(self.data.get("full_name", "") or "").strip(),
                cnic=raw_cnic[:13],
                phone=cleaned_data.get("phone") or str(self.data.get("phone", "") or "").strip(),
                email=raw_email,
                role=User.Role.CITIZEN,
            )
            try:
                validate_citizen_password_policy(pw, user=candidate_user, include_django_validators=True)
            except ValidationError as exc:
                self.add_error("password", exc)
        if pw and cpw and pw != cpw:
            self.add_error("confirm_password", "Passwords do not match.")
        return cleaned_data

    def save(self):
        cd = self.cleaned_data
        extra_fields = {
            "is_staff": False,
            "is_superuser": False,
            "is_active": True,
            "is_email_verified": False,
            "email_verified_at": None,
            "email_verification_required": True,
        }
        if cd.get("profile_picture"):
            extra_fields["profile_picture"] = cd["profile_picture"]

        user = User.objects.create_user(
            cnic=cd["cnic"],
            full_name=cd["full_name"],
            phone=cd["phone"],
            email=cd["email"],
            password=cd["password"],
            role=User.Role.CITIZEN,  # Strictly CITIZEN
            **extra_fields,
        )
        return user


class ResendVerificationEmailForm(forms.Form):
    """Form for requesting another verification email for a pending registration."""

    email = forms.EmailField(
        required=False,
        label="Registered Email Address",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter the email address used during sign up",
                "autocomplete": "email",
            }
        ),
    )

    def clean_email(self):
        raw = (self.cleaned_data.get("email") or "").strip()
        if not raw:
            return ""
        return normalize_email_address(raw)


class CorrectPendingEmailForm(forms.Form):
    """Requires CNIC and password proof of control before updating a pending signup email."""

    cnic = forms.CharField(
        max_length=20,
        required=True,
        label="CNIC (13 digits)",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "xxxxx-xxxxxxx-x or 13 digits",
                "autocomplete": "username",
            }
        ),
    )
    password = forms.CharField(
        required=True,
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter the password chosen during registration",
                "autocomplete": "current-password",
            }
        ),
    )
    new_email = forms.EmailField(
        required=True,
        label="New Email Address",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "corrected.name@example.com",
                "autocomplete": "email",
            }
        ),
    )

    def clean_cnic(self):
        return normalize_cnic(self.cleaned_data.get("cnic", ""))

    def clean_new_email(self):
        return normalize_email_address(self.cleaned_data.get("new_email", ""))


class CitizenForgotPasswordForm(forms.Form):
    """Citizen password recovery request form accepting a registered email address."""

    email = forms.EmailField(
        required=True,
        label="Registered Email Address",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "id": "id_reset_email",
                "placeholder": "Enter your registered email address",
                "autocomplete": "email",
            }
        ),
    )

    def clean_email(self):
        return normalize_email_address(self.cleaned_data.get("email", ""))


class _DistinctNewPasswordMixin:
    """Reject reuse of the user's current password on SetPasswordForm and PasswordChangeForm subclasses."""

    SAME_PASSWORD_ERROR = "Your new password must be different from your current password."

    @sensitive_variables("raw_pw1", "raw_pw2")
    def clean(self):
        raw_pw1 = self.cleaned_data.get("new_password1")
        raw_pw2 = self.cleaned_data.get("new_password2")
        cleaned_data = super().clean()
        if (
            not ("old_password" in self.fields and self.has_error("old_password"))
            and raw_pw1
            and raw_pw2
            and raw_pw1 == raw_pw2
            and self.user is not None
            and self.user.check_password(raw_pw1)
        ):
            self.add_error(
                "new_password1",
                ValidationError(self.SAME_PASSWORD_ERROR, code="password_same_as_current"),
            )
        return cleaned_data


class DistinctSetPasswordForm(_DistinctNewPasswordMixin, SetPasswordForm):
    """Shared password-reset confirmation form rejecting reuse of the user's current password."""


class CitizenSetPasswordForm(_CitizenPasswordPolicyFormMixin, DistinctSetPasswordForm):
    """Citizen password reset confirmation form enforcing complexity policy, validators, and distinct password."""

    def __init__(self, user, *args, **kwargs):
        super().__init__(user, *args, **kwargs)
        self.fields["new_password1"].widget.attrs.update(
            {
                "class": "auth-input has-toggle",
                "placeholder": "Create a strong new password",
                "autocomplete": "new-password",
            }
        )
        self.fields["new_password2"].widget.attrs.update(
            {
                "class": "auth-input has-toggle",
                "placeholder": "Confirm your new password",
                "autocomplete": "new-password",
            }
        )


class CitizenPasswordChangeForm(_CitizenPasswordPolicyFormMixin, _DistinctNewPasswordMixin, PasswordChangeForm):
    """Citizen password change form enforcing the unified Phase 1 policy and distinct current password."""


class PortalStaffSetPasswordForm(DistinctSetPasswordForm):
    """Staff password reset confirmation form enforcing password validators and distinct password."""

    def __init__(self, user, *args, **kwargs):
        super().__init__(user, *args, **kwargs)
        self.fields["new_password1"].widget.attrs.update(
            {
                "class": "auth-input has-toggle",
                "placeholder": "Enter new password",
                "autocomplete": "new-password",
            }
        )
        self.fields["new_password2"].widget.attrs.update(
            {
                "class": "auth-input has-toggle",
                "placeholder": "Repeat new password",
                "autocomplete": "new-password",
            }
        )

    def clean(self):
        cleaned_data = super().clean()
        pw1 = cleaned_data.get("new_password1")
        if pw1 and self.user is not None:
            try:
                validate_password_not_cnic(pw1, getattr(self.user, "cnic", ""))
            except ValidationError as exc:
                self.add_error("new_password1", exc)
        return cleaned_data


class SuperAdminForgotPasswordForm(forms.Form):
    """Self-service password recovery request form strictly for verified Super Administrators."""

    email = forms.EmailField(
        required=True,
        max_length=254,
        label="Super Administrator Recovery Email",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter Super Administrator verified email",
                "autocomplete": "email",
            }
        ),
    )

    def clean_email(self):
        raw = (self.cleaned_data.get("email") or "").strip()
        if not raw:
            raise ValidationError("Email address is required.")
        return normalize_email_address(raw)


class SuperAdminSetPasswordForm(PortalStaffSetPasswordForm):
    """Super Administrator self-service password reset confirm form clearing temporary-password flag."""

    def save(self, commit=True):
        user = super().save(commit=False)
        user.must_change_password = False
        if commit:
            user.save()
        return user


class PortalStaffPasswordResetForm(PasswordResetForm):
    """Staff password-reset form enforcing PORTAL_PUBLIC_BASE_URL links and safe SMTP delivery."""

    def __init__(self, *args, request=None, **kwargs):
        self._request = request
        super().__init__(*args, **kwargs)

    def clean_email(self):
        raw = (self.cleaned_data.get("email") or "").strip()
        if not raw:
            raise ValidationError("Email address is required.")
        return normalize_email_address(raw)

    def get_users(self, email):
        email_field_name = User.get_email_field_name()
        active_users = User.objects.filter(
            **{
                f"{email_field_name}__iexact": email,
                "is_active": True,
                "is_archived": False,
            }
        ).exclude(role=User.Role.CITIZEN)
        return (u for u in active_users if u.has_usable_password())

    def save(
        self,
        domain_override=None,
        subject_template_name="registration/password_reset_subject.txt",
        email_template_name="registration/password_reset_email.html",
        use_https=False,
        token_generator=None,
        from_email=None,
        request=None,
        html_email_template_name=None,
        extra_email_context=None,
    ):
        active_request = request or self._request
        self._request = active_request
        scheme, netloc = get_public_origin_parts(request=active_request)
        resolved_kwargs = {
            "domain_override": netloc,
            "subject_template_name": subject_template_name,
            "email_template_name": email_template_name,
            "use_https": (scheme == "https"),
            "from_email": from_email or settings.DEFAULT_FROM_EMAIL,
            "request": active_request,
            "html_email_template_name": html_email_template_name,
            "extra_email_context": extra_email_context,
        }
        if token_generator is not None:
            resolved_kwargs["token_generator"] = token_generator
        return super().save(**resolved_kwargs)

    def send_mail(
        self,
        subject_template_name,
        email_template_name,
        context,
        from_email,
        to_email,
        html_email_template_name=None,
    ):
        subject = "".join(loader.render_to_string(subject_template_name, context).splitlines())
        text_body = loader.render_to_string(email_template_name, context)
        html_body = (
            loader.render_to_string(html_email_template_name, context)
            if html_email_template_name is not None
            else None
        )
        target_user = context.get("user")
        user_id = getattr(target_user, "pk", None)
        sent_ok, _err_code = send_portal_email(
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            recipient_list=[to_email],
            from_email=from_email or settings.DEFAULT_FROM_EMAIL,
            scope="Staff password reset",
            log_label=f"user_id={user_id}",
        )
        ip_address = (
            get_verified_client_ip(self._request)
            if self._request is not None
            else "127.0.0.1"
        )
        PasswordResetSendLog.objects.create(
            user=target_user,
            email=str(to_email or "").strip().lower(),
            ip_address=ip_address,
            scope=PasswordResetSendLog.Scope.STAFF,
            was_delivered=sent_ok,
        )


class CitizenLoginForm(forms.Form):
    """Citizen login form accepting a 13-digit CNIC or registered email address."""

    identifier = forms.CharField(
        max_length=254,
        required=True,
        label="CNIC or Email Address",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "xxxxx-xxxxxxx-x or name@example.com",
                "autocomplete": "username",
                "id": "loginIdentifier",
            }
        ),
    )
    password = forms.CharField(
        required=True,
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter password",
                "autocomplete": "current-password",
            }
        ),
    )

    def __init__(self, *args, **kwargs):
        data = args[0] if args else kwargs.get("data")
        if data and "identifier" not in data and "cnic" in data:
            if hasattr(data, "copy"):
                data = data.copy()
            else:
                data = dict(data)
            data["identifier"] = data["cnic"]
            if args:
                args = (data,) + args[1:]
            else:
                kwargs["data"] = data
        super().__init__(*args, **kwargs)

    def __getitem__(self, name):
        if name == "cnic":
            return self["identifier"]
        return super().__getitem__(name)

    @property
    def cnic(self):
        return self["identifier"]

    def parse_identifier(self) -> tuple[str, str]:
        """Classify and normalize cleaned identifier into ('cnic', digits) or ('email', lower_email)."""
        raw = str(self.cleaned_data.get("identifier", "") or "").strip()
        if not raw:
            raise ValidationError("Please enter your CNIC or email address.")
        if "@" in raw:
            try:
                return ("email", normalize_email_address(raw))
            except ValidationError:
                raise ValidationError("Please enter a valid 13-digit CNIC or email address.")
        try:
            return ("cnic", normalize_cnic(raw))
        except ValidationError:
            raise ValidationError("Please enter a valid 13-digit CNIC or email address.")

    def clean_identifier(self):
        _, normalized_value = self.parse_identifier()
        return normalized_value


class CitizenLoginOTPForm(forms.Form):
    """Citizen login second-factor 6-digit email OTP entry form."""

    otp_code = forms.CharField(
        max_length=12,
        required=True,
        label="6-Digit Verification Code",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_otp_code",
                "placeholder": "Enter 6-digit code",
                "inputmode": "numeric",
                "autocomplete": "one-time-code",
                "maxlength": "6",
                "pattern": r"\d{6}",
            }
        ),
    )

    def clean_otp_code(self):
        cleaned = re.sub(r"\s+", "", str(self.cleaned_data.get("otp_code") or ""))
        if not re.fullmatch(r"[0-9]{6}", cleaned):
            raise ValidationError("Please enter the 6-digit numeric verification code.")
        return cleaned


class StaffLoginForm(forms.Form):
    """Staff login: accepts CNIC OR email address plus password.

    No login role dropdown — role is read from the database.
    """
    identifier = forms.CharField(
        max_length=254,
        required=True,
        label="CNIC or Email",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter CNIC (13 digits) or email address",
                "autocomplete": "username",
                "id": "staffIdentifier",
            }
        ),
    )
    password = forms.CharField(
        required=True,
        label="Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter password",
                "autocomplete": "current-password",
            }
        ),
    )

    def __init__(self, *args, **kwargs):
        data = args[0] if args else kwargs.get("data")
        if data and "identifier" not in data and "cnic" in data:
            if hasattr(data, "copy"):
                data = data.copy()
            else:
                data = dict(data)
            data["identifier"] = data["cnic"]
            if args:
                args = (data,) + args[1:]
            else:
                kwargs["data"] = data
        super().__init__(*args, **kwargs)

    def __getitem__(self, name):
        if name == "cnic":
            return self["identifier"]
        return super().__getitem__(name)

    @property
    def cnic(self):
        return self["identifier"]

    def clean_identifier(self):
        raw = self.cleaned_data.get("identifier", "").strip()
        if not raw:
            raise ValidationError("Please enter your CNIC or email address.")
        return raw

    def resolve_user(self):
        """Resolve identifier to a staff User instance, or return None.

        Accepts CNIC with or without hyphens and spaces (normalized to 13 digits),
        or email address (matched case-insensitively).
        """
        raw_id = self.cleaned_data.get("identifier", "").strip()
        if not raw_id:
            return None

        # 1. Try CNIC lookup after normalizing hyphens and whitespace
        try:
            cleaned_cnic = normalize_cnic(raw_id)
            user = User.objects.filter(cnic=cleaned_cnic).first()
            if user:
                return user
        except ValidationError:
            pass

        # 2. Try case-insensitive email lookup
        user_by_email = User.objects.filter(email__iexact=raw_id).exclude(email="").first()
        if user_by_email:
            return user_by_email

        return None


class StaffSecondFactorForm(forms.Form):
    """Staff sign-in second factor form accepting a 6-digit TOTP code or unused recovery code."""

    code = forms.CharField(
        max_length=64,
        required=True,
        label="Authenticator or Recovery Code",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_staff_2fa_code",
                "placeholder": "6-digit code or XXXX-XXXX-XXXX",
                "autocomplete": "one-time-code",
            }
        ),
    )

    def clean_code(self):
        cleaned = str(self.cleaned_data.get("code") or "").strip()
        if not cleaned:
            raise ValidationError("Please enter your 6-digit authenticator code or recovery code.")
        return cleaned


class StaffEnrollConfirmForm(forms.Form):
    """Staff TOTP authenticator initial enrollment confirmation form (6-digit code)."""

    otp_code = forms.CharField(
        max_length=12,
        required=True,
        label="6-Digit Authenticator Code",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_staff_enroll_otp",
                "placeholder": "000000",
                "inputmode": "numeric",
                "autocomplete": "one-time-code",
                "maxlength": "6",
                "pattern": r"\d{6}",
            }
        ),
    )

    def clean_otp_code(self):
        cleaned = re.sub(r"\s+", "", str(self.cleaned_data.get("otp_code") or ""))
        if not re.fullmatch(r"[0-9]{6}", cleaned):
            raise ValidationError("Please enter the 6-digit numeric code shown in your authenticator app.")
        return cleaned


ALLOWED_OFFICER_ROLE_CHOICES = [
    (User.Role.DC, "Deputy Commissioner (DC)"),
    (User.Role.AC, "Assistant Commissioner (AC)"),
    (User.Role.TEHSILDAR, "Tehsildar"),
]
ALLOWED_OFFICER_ROLE_VALUES = {role for role, _ in ALLOWED_OFFICER_ROLE_CHOICES}


def _clean_officer_full_name(raw_name: str) -> str:
    """Trim, normalize internal whitespace, and validate Unicode officer names."""
    cleaned = re.sub(r"\s+", " ", str(raw_name or "").strip())
    if not cleaned:
        raise ValidationError("Full name is required.")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValidationError("Full name contains invalid control characters.")
    if not any(ch.isalpha() for ch in cleaned):
        raise ValidationError("Enter a valid full name containing alphabetic characters.")
    if len(cleaned) < 2:
        raise ValidationError("Full name must be at least 2 characters long.")
    return cleaned


def _validate_officer_email(raw_email: str, instance=None) -> str:
    """Require a valid lowercase email address and enforce uniqueness across all User accounts."""
    email = str(raw_email or "").strip().lower()
    if not email:
        raise ValidationError("A valid email address is required for officer accounts.")
    qs = User.objects.filter(email__iexact=email).exclude(email="")
    if instance is not None and instance.pk:
        qs = qs.exclude(pk=instance.pk)
    if qs.exists():
        existing = qs.first()
        if existing.role == User.Role.CITIZEN:
            raise ValidationError(
                f"This email address is already registered to a citizen account (CNIC: {existing.formatted_cnic})."
            )
        raise ValidationError("An officer account with this email address already exists.")
    return email


def _scope_officer_jurisdiction_fields(form, allow_instance_fallback: bool = False) -> None:
    """Scope tehsil_jurisdiction queryset to the selected AC and configure clear invalid_choice messages."""
    form.fields["ac_jurisdiction"].queryset = AssistantCommissioner.objects.filter(is_active=True).order_by("name")
    form.fields["tehsil_jurisdiction"].empty_label = "Select Tehsil"

    ac_id = None
    if form.is_bound:
        raw_ac_val = form.data.get("ac_jurisdiction")
        ac_id = str(raw_ac_val).strip() if raw_ac_val is not None else ""
        ac_id = ac_id or None
        raw_ac_id = ac_id
        if raw_ac_id:
            try:
                ac_any = AssistantCommissioner.objects.filter(pk=int(raw_ac_id)).first()
                if ac_any and not ac_any.is_active:
                    form.fields["ac_jurisdiction"].error_messages["invalid_choice"] = (
                        f"AC jurisdiction '{ac_any.name}' is currently inactive."
                    )
            except (ValueError, TypeError):
                pass
    elif "ac_jurisdiction" in form.initial:
        ac_id = form.initial.get("ac_jurisdiction")
    elif allow_instance_fallback and form.instance and form.instance.pk and form.instance.tehsil:
        inst_tehsil = form.instance.tehsil.strip()
        if form.instance.role == User.Role.AC:
            matching_ac = AssistantCommissioner.objects.filter(name__iexact=inst_tehsil).first()
            if matching_ac:
                ac_id = matching_ac.pk
                form.initial.setdefault("ac_jurisdiction", ac_id)
                form.initial["tehsil_jurisdiction"] = None
        elif form.instance.role == User.Role.TEHSILDAR:
            matching_tehsil = Tehsil.objects.select_related("ac").filter(name__iexact=inst_tehsil).first()
            if matching_tehsil:
                ac_id = matching_tehsil.ac_id
                form.initial.setdefault("ac_jurisdiction", ac_id)
                form.initial.setdefault("tehsil_jurisdiction", matching_tehsil.pk)

    if ac_id:
        try:
            form.fields["tehsil_jurisdiction"].queryset = Tehsil.objects.filter(
                ac_id=int(ac_id), is_active=True
            ).order_by("name")
        except (ValueError, TypeError):
            form.fields["tehsil_jurisdiction"].queryset = Tehsil.objects.none()

        if form.is_bound:
            raw_t_val = form.data.get("tehsil_jurisdiction")
            tehsil_val = str(raw_t_val).strip() if raw_t_val is not None else ""
            try:
                ac_obj = AssistantCommissioner.objects.filter(pk=int(ac_id)).first()
            except (ValueError, TypeError):
                ac_obj = None
            if ac_obj and tehsil_val:
                try:
                    tehsil_obj = Tehsil.objects.filter(pk=int(tehsil_val)).first()
                except (ValueError, TypeError):
                    tehsil_obj = None
                if tehsil_obj and tehsil_obj.ac_id != ac_obj.id:
                    form.fields["tehsil_jurisdiction"].error_messages["invalid_choice"] = (
                        f"Tehsil '{tehsil_obj.name}' does not belong to AC {ac_obj.name}."
                    )
                elif tehsil_obj and not tehsil_obj.is_active:
                    form.fields["tehsil_jurisdiction"].error_messages["invalid_choice"] = (
                        f"Tehsil '{tehsil_obj.name}' is inactive."
                    )
    else:
        form.fields["tehsil_jurisdiction"].queryset = Tehsil.objects.none()
        raw_t_unbound = form.data.get("tehsil_jurisdiction") if form.is_bound else None
        if form.is_bound and (str(raw_t_unbound).strip() if raw_t_unbound is not None else ""):
            role_val = str(form.data.get("role") or "").strip()
            if role_val == User.Role.DC:
                form.fields["tehsil_jurisdiction"].error_messages["invalid_choice"] = (
                    "Deputy Commissioner holds district-wide Mirpur jurisdiction; Tehsil selection is not allowed."
                )
            elif role_val == User.Role.AC:
                form.fields["tehsil_jurisdiction"].error_messages["invalid_choice"] = (
                    "Assistant Commissioner covers all associated tehsils of the selected AC; do not select an individual Tehsil."
                )
            else:
                form.fields["tehsil_jurisdiction"].error_messages["invalid_choice"] = (
                    "Select a valid AC jurisdiction before choosing an associated Tehsil."
                )


def _validate_role_dependent_jurisdiction(form, cleaned_data: dict) -> str:
    """Validate role-to-jurisdiction rules strictly against configured DB records and return resolved User.tehsil."""
    role = cleaned_data.get("role")
    ac_j = cleaned_data.get("ac_jurisdiction")
    tehsil_j = cleaned_data.get("tehsil_jurisdiction")

    raw_ac_val = form.data.get("ac_jurisdiction") if form.is_bound else None
    raw_t_val = form.data.get("tehsil_jurisdiction") if form.is_bound else None
    raw_free_val = form.data.get("tehsil") if form.is_bound else None
    raw_ac = str(raw_ac_val).strip() if raw_ac_val is not None else ""
    raw_tehsil_fk = str(raw_t_val).strip() if raw_t_val is not None else ""
    raw_free_tehsil = str(raw_free_val).strip() if raw_free_val is not None else ""

    if ac_j and not ac_j.is_active:
        form.add_error("ac_jurisdiction", "The selected AC jurisdiction is inactive.")
    if tehsil_j and not tehsil_j.is_active:
        form.add_error("tehsil_jurisdiction", "The selected Tehsil jurisdiction is inactive.")

    resolved_tehsil = ""

    if role in {User.Role.DC, User.Role.SUPER_ADMIN}:
        if ac_j or (raw_ac and "ac_jurisdiction" not in form.errors):
            form.add_error(
                "ac_jurisdiction",
                "Deputy Commissioner holds district-wide Mirpur jurisdiction; AC selection is not applicable.",
            )
        if tehsil_j or (raw_tehsil_fk and "tehsil_jurisdiction" not in form.errors):
            form.add_error(
                "tehsil_jurisdiction",
                "Deputy Commissioner holds district-wide Mirpur jurisdiction; Tehsil selection is not applicable.",
            )
        if raw_free_tehsil and raw_free_tehsil.lower() not in {"district mirpur"}:
            form.add_error(
                None,
                "District-wide roles cannot be assigned a subdivision or tehsil jurisdiction.",
            )
        resolved_tehsil = ""

    elif role == User.Role.AC:
        if not ac_j and "ac_jurisdiction" not in form.errors:
            form.add_error("ac_jurisdiction", "Select an AC jurisdiction for the Assistant Commissioner.")
        if tehsil_j or (raw_tehsil_fk and "tehsil_jurisdiction" not in form.errors):
            form.add_error(
                "tehsil_jurisdiction",
                "Assistant Commissioner covers all associated tehsils under the selected AC; do not select an individual Tehsil.",
            )
        if ac_j:
            resolved_tehsil = ac_j.name
            if raw_free_tehsil and raw_free_tehsil.lower() != ac_j.name.lower():
                form.add_error(
                    "ac_jurisdiction",
                    "Submitted free-text jurisdiction conflicts with the selected AC jurisdiction.",
                )

    elif role == User.Role.TEHSILDAR:
        if not ac_j and "ac_jurisdiction" not in form.errors:
            form.add_error("ac_jurisdiction", "Select an AC jurisdiction first.")
        if not tehsil_j and "tehsil_jurisdiction" not in form.errors:
            form.add_error(
                "tehsil_jurisdiction",
                "Select one of the tehsils associated with the chosen AC jurisdiction.",
            )
        if ac_j and tehsil_j and tehsil_j.ac_id != ac_j.id:
            form.add_error(
                "tehsil_jurisdiction",
                f"Tehsil '{tehsil_j.name}' does not belong to AC {ac_j.name}.",
            )
        if tehsil_j:
            resolved_tehsil = tehsil_j.name
            if raw_free_tehsil and raw_free_tehsil.lower() != tehsil_j.name.lower():
                form.add_error(
                    "tehsil_jurisdiction",
                    "Submitted free-text jurisdiction conflicts with the selected Tehsil jurisdiction.",
                )

    return resolved_tehsil


class OfficerCreateForm(forms.ModelForm):
    """Super Administrator form for provisioning DC, AC, and Tehsildar accounts."""

    cnic = forms.CharField(
        max_length=20,
        required=True,
        label="CNIC",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "82201-1234567-1 or 13 digits",
                "autocomplete": "off",
                "inputmode": "numeric",
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        required=True,
        label="Phone Number",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "03001234567",
                "autocomplete": "off",
                "inputmode": "tel",
            }
        ),
    )
    account_password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Account Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Minimum 8 characters",
                "id": "id_account_password",
                "autocomplete": "new-password",
            }
        ),
    )
    confirm_password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Confirm Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Re-enter account password",
                "id": "id_confirm_password",
                "autocomplete": "new-password",
            }
        ),
    )
    ac_jurisdiction = forms.ModelChoiceField(
        queryset=AssistantCommissioner.objects.filter(is_active=True).order_by("name"),
        required=False,
        empty_label="Select AC Jurisdiction",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_ac_jurisdiction"}),
        label="AC Jurisdiction",
    )
    tehsil_jurisdiction = forms.ModelChoiceField(
        queryset=Tehsil.objects.filter(is_active=True).order_by("name"),
        required=False,
        empty_label="Select Tehsil",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_tehsil_jurisdiction"}),
        label="Tehsil Jurisdiction",
    )

    class Meta:
        model = User
        fields = ["full_name", "role", "cnic", "phone", "email"]
        widgets = {
            "full_name": forms.TextInput(
                attrs={
                    "class": "auth-input",
                    "placeholder": "Officer's full name",
                    "autocomplete": "off",
                }
            ),
            "role": forms.Select(attrs={"class": "auth-input", "id": "id_role"}),
            "email": forms.EmailInput(
                attrs={
                    "class": "auth-input",
                    "placeholder": "officer@mirpur.ajk.gov.pk",
                    "autocomplete": "off",
                }
            ),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["role"].choices = [("", "Select Role")] + ALLOWED_OFFICER_ROLE_CHOICES
        self.fields["email"].required = True
        self.fields["email"].help_text = "Official email address used for staff sign-in and account notifications."
        self._resolved_tehsil = ""
        _scope_officer_jurisdiction_fields(self, allow_instance_fallback=False)

    def clean_full_name(self):
        return _clean_officer_full_name(self.cleaned_data.get("full_name", ""))

    def clean_role(self):
        role = (self.cleaned_data.get("role") or "").strip()
        if role not in ALLOWED_OFFICER_ROLE_VALUES:
            raise ValidationError("Select a permitted officer role (DC, AC, or Tehsildar).")
        return role

    def clean_cnic(self):
        raw = str(self.cleaned_data.get("cnic", "") or "").strip()
        if not raw:
            raise ValidationError("CNIC is required.")
        if not re.fullmatch(r"\d{13}|\d{5}[\-\s]\d{7}[\-\s]\d", raw):
            raise ValidationError("Enter a valid 13-digit CNIC (e.g. 82201-1234567-1 or 8220112345671).")
        cleaned = normalize_cnic(raw)
        if User.objects.filter(cnic=cleaned).exists():
            raise ValidationError("An account with this CNIC already exists.")
        return cleaned

    def clean_phone(self):
        raw = self.cleaned_data.get("phone", "")
        return normalize_phone(raw)

    def clean_email(self):
        return _validate_officer_email(self.cleaned_data.get("email", ""), instance=self.instance)

    def clean(self):
        cleaned_data = super().clean()

        self._resolved_tehsil = _validate_role_dependent_jurisdiction(self, cleaned_data)

        pw = cleaned_data.get("account_password")
        confirm = cleaned_data.get("confirm_password")
        if pw and confirm and pw != confirm:
            self.add_error("confirm_password", "Passwords do not match.")

        if pw:
            candidate_user = User(
                full_name=cleaned_data.get("full_name") or "",
                cnic=cleaned_data.get("cnic") or "",
                phone=cleaned_data.get("phone") or "",
                email=cleaned_data.get("email") or "",
                role=cleaned_data.get("role") or User.Role.TEHSILDAR,
            )
            try:
                validate_password_not_cnic(pw, candidate_user.cnic)
                validate_password(pw, user=candidate_user)
            except ValidationError as exc:
                self.add_error("account_password", exc)

        return cleaned_data

    def save(self, commit=True):
        instance = super().save(commit=False)
        instance.set_password(self.cleaned_data["account_password"])
        instance.must_change_password = False
        instance.is_staff = True
        instance.is_superuser = False
        instance.tehsil = self._resolved_tehsil
        if commit:
            instance.save()
        return instance


class OfficerResetPasswordForm(forms.Form):
    """Super Administrator form for resetting an officer's password."""

    generate_random = forms.BooleanField(
        required=False,
        label="Generate random temporary password automatically",
    )
    new_password = forms.CharField(
        min_length=8,
        required=False,
        strip=False,
        label="New Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Minimum 8 characters",
                "id": "modalNewPw",
                "autocomplete": "new-password",
            }
        ),
    )
    confirm_new_password = forms.CharField(
        min_length=8,
        required=False,
        strip=False,
        label="Confirm New Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Re-enter new password",
                "id": "modalConfirmPw",
                "autocomplete": "new-password",
            }
        ),
    )

    def __init__(self, officer=None, *args, **kwargs):
        self.officer = officer
        self.generated_password = None
        super().__init__(*args, **kwargs)

    def clean_new_password(self):
        pw = self.cleaned_data.get("new_password")
        if pw:
            try:
                validate_password_not_cnic(pw, getattr(self.officer, "cnic", ""))
                validate_password(pw, self.officer)
            except ValidationError as exc:
                raise ValidationError(exc.messages)
        return pw

    def clean(self):
        cleaned_data = super().clean()
        generate_random = bool(cleaned_data.get("generate_random"))
        pw = cleaned_data.get("new_password")
        confirm = cleaned_data.get("confirm_new_password")
        if generate_random:
            generated = generate_random_temporary_password()
            cleaned_data["new_password"] = generated
            cleaned_data["confirm_new_password"] = generated
            self.generated_password = generated
            return cleaned_data
        if not pw:
            self.add_error("new_password", "Please enter a new password or generate a random temporary password.")
        if not confirm:
            self.add_error("confirm_new_password", "Please confirm the new password.")
        if pw and confirm and pw != confirm:
            self.add_error("confirm_new_password", "Passwords do not match.")
        return cleaned_data


class OfficerEditForm(forms.ModelForm):
    """Edit existing officer: name, role, phone, email, jurisdiction, active status.

    CNIC is immutable — cannot be changed after creation.
    """

    phone = forms.CharField(
        max_length=20,
        required=True,
        label="Phone Number",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "03001234567",
                "autocomplete": "off",
                "inputmode": "tel",
            }
        ),
    )
    ac_jurisdiction = forms.ModelChoiceField(
        queryset=AssistantCommissioner.objects.filter(is_active=True).order_by("name"),
        required=False,
        empty_label="Select AC Jurisdiction",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_ac_jurisdiction"}),
        label="AC Jurisdiction",
    )
    tehsil_jurisdiction = forms.ModelChoiceField(
        queryset=Tehsil.objects.filter(is_active=True).order_by("name"),
        required=False,
        empty_label="Select Tehsil",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_tehsil_jurisdiction"}),
        label="Tehsil Jurisdiction",
    )

    class Meta:
        model = User
        fields = ["full_name", "role", "phone", "email", "is_active"]
        widgets = {
            "full_name": forms.TextInput(attrs={"class": "auth-input", "autocomplete": "off"}),
            "role": forms.Select(attrs={"class": "auth-input", "id": "id_role"}),
            "email": forms.EmailInput(
                attrs={
                    "class": "auth-input",
                    "placeholder": "officer@mirpur.ajk.gov.pk",
                    "autocomplete": "off",
                }
            ),
            "is_active": forms.CheckboxInput(attrs={"style": "width:auto;margin-right:8px;"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._EditingExistingSuperAdmin = bool(
            self.instance and self.instance.pk and self.instance.role == User.Role.SUPER_ADMIN
        )
        if self._EditingExistingSuperAdmin:
            self.fields["role"].choices = [(User.Role.SUPER_ADMIN, "Super Admin")]
        else:
            self.fields["role"].choices = [("", "Select Role")] + ALLOWED_OFFICER_ROLE_CHOICES

        self.fields["email"].required = True
        self._resolved_tehsil = ""
        self._immutable_cnic = self.instance.cnic if (self.instance and self.instance.pk) else ""
        _scope_officer_jurisdiction_fields(self, allow_instance_fallback=True)

    def clean_full_name(self):
        return _clean_officer_full_name(self.cleaned_data.get("full_name", ""))

    def clean_role(self):
        role = (self.cleaned_data.get("role") or "").strip()
        if self._EditingExistingSuperAdmin:
            if role != User.Role.SUPER_ADMIN:
                raise ValidationError("Super Administrator role cannot be reassigned through officer management.")
            return User.Role.SUPER_ADMIN
        if role not in ALLOWED_OFFICER_ROLE_VALUES:
            raise ValidationError("Select a permitted officer role (DC, AC, or Tehsildar).")
        return role

    def clean_phone(self):
        raw = self.cleaned_data.get("phone", "")
        return normalize_phone(raw)

    def clean_email(self):
        return _validate_officer_email(self.cleaned_data.get("email", ""), instance=self.instance)

    def clean(self):
        cleaned_data = super().clean()
        self._resolved_tehsil = _validate_role_dependent_jurisdiction(self, cleaned_data)
        return cleaned_data

    def save(self, commit=True):
        instance = super().save(commit=False)
        if self._immutable_cnic:
            instance.cnic = self._immutable_cnic
        if self._EditingExistingSuperAdmin:
            instance.role = User.Role.SUPER_ADMIN
            instance.is_superuser = True
        else:
            instance.is_superuser = False
            instance.must_change_password = False
        instance.is_staff = True
        instance.tehsil = self._resolved_tehsil
        if instance.is_archived:
            instance.is_active = False
        if commit:
            instance.save()
        return instance


class AdminProfileEditForm(forms.Form):
    """Self-service contact profile edit form for Super Admin on /portal-admin/my-account/.
    Allows modifying Full Name and Phone (contact information only). Protected identity,
    credentials, status, and role fields are strictly excluded.
    """
    full_name = forms.CharField(
        max_length=150,
        required=True,
        error_messages={"required": "Full name is required."},
        label="Full Name",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter your full name",
                "autocomplete": "name",
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        required=True,
        error_messages={"required": "Phone number is required."},
        label="Phone / Mobile",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "e.g. 03001234567",
                "autocomplete": "tel",
            }
        ),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        if not self.is_bound and user:
            self.fields["full_name"].initial = user.full_name
            self.fields["phone"].initial = user.phone

    def clean_full_name(self):
        return _clean_officer_full_name(self.cleaned_data.get("full_name", ""))

    def clean_phone(self):
        raw = self.cleaned_data.get("phone", "")
        return normalize_phone(raw)

    def save(self):
        cleaned_name = self.cleaned_data["full_name"]
        cleaned_phone = self.cleaned_data["phone"]
        self.user.full_name = cleaned_name
        self.user.phone = cleaned_phone
        self.user.save(update_fields=["full_name", "phone", "updated_at"])
        return self.user


class AdminEmailChangeForm(forms.Form):
    """Initiates a verified email change for Super Admin on /portal-admin/my-account/.

    Requires valid proposed email, cross-account uniqueness verification, password confirmation,
    and an existing active email on the account to proceed with dual verification.
    """
    new_email = forms.EmailField(
        required=True,
        label="Proposed New Email Address",
        error_messages={
            "required": "Proposed email address is required.",
            "invalid": "Please enter a valid email address.",
        },
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "new.admin@mirpur.ajk.gov.pk",
                "autocomplete": "email",
            }
        ),
    )
    current_password = forms.CharField(
        required=True,
        label="Current Password",
        error_messages={"required": "Current password is required to authorise email change."},
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter your current password",
                "id": "id_email_change_current_password",
                "autocomplete": "current-password",
            }
        ),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean_new_email(self):
        raw_email = str(self.cleaned_data.get("new_email", "") or "").strip().lower()
        if not raw_email:
            raise ValidationError("Proposed email address is required.")
        if self.user and self.user.email and raw_email == self.user.email.strip().lower():
            raise ValidationError("The proposed email is identical to your current active email.")
        qs = User.objects.filter(email__iexact=raw_email)
        if self.user:
            qs = qs.exclude(pk=self.user.pk)
        if qs.exists():
            raise ValidationError("This email address is already registered to another portal account.")
        return raw_email

    def clean_current_password(self):
        pw = self.cleaned_data.get("current_password", "")
        if self.user and not self.user.check_password(pw):
            raise ValidationError("Current password is incorrect.")
        return pw

    def clean(self):
        cleaned_data = super().clean()
        if self.user:
            existing_email = (self.user.email or "").strip()
            if not existing_email or "@" not in existing_email:
                raise ValidationError(
                    "Your account does not have an active, valid email address on file. "
                    "Dual-confirmation cannot be completed. Authorised account recovery is required."
                )
        return cleaned_data


class AdminCnicCorrectionForm(forms.Form):
    """Self-service CNIC correction for Super Admin on /portal-admin/my-account/.

    Allows correcting a mistyped CNIC. Re-validates 13-digit format (not framed as NADRA identity verification),
    ensures cross-account uniqueness, requires password re-authentication, and records a mandatory reason.
    """
    cnic = forms.CharField(
        max_length=20,
        required=True,
        label="Correct CNIC (13 digits)",
        error_messages={"required": "CNIC is required."},
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "82201-1234567-1 or 13 digits",
                "autocomplete": "off",
                "inputmode": "numeric",
            }
        ),
    )
    current_password = forms.CharField(
        required=True,
        label="Current Password",
        error_messages={"required": "Current password is required to authorise CNIC correction."},
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter your current password",
                "id": "id_cnic_correct_current_password",
                "autocomplete": "current-password",
            }
        ),
    )
    reason = forms.CharField(
        required=True,
        max_length=255,
        label="Reason for Correction",
        error_messages={"required": "Please provide a short reason for this CNIC correction."},
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "placeholder": "e.g. Corrected digit typo made during initial administrative setup",
                "rows": 2,
            }
        ),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean_cnic(self):
        raw = self.cleaned_data.get("cnic", "")
        cleaned = normalize_cnic(raw)
        if self.user and cleaned == self.user.cnic:
            raise ValidationError("The entered CNIC is identical to your current saved CNIC.")
        qs = User.objects.filter(cnic=cleaned)
        if self.user:
            qs = qs.exclude(pk=self.user.pk)
        if qs.exists():
            raise ValidationError("An account with this CNIC already exists in the portal.")
        return cleaned

    def clean_current_password(self):
        pw = self.cleaned_data.get("current_password", "")
        if self.user and not self.user.check_password(pw):
            raise ValidationError("Current password is incorrect.")
        return pw

    def clean_reason(self):
        reason = (self.cleaned_data.get("reason") or "").strip()
        if len(reason) < 3:
            raise ValidationError("Please provide a meaningful reason for the correction.")
        return reason

    def save(self):
        new_cnic = self.cleaned_data["cnic"]
        old_cnic = self.user.cnic
        reason = self.cleaned_data["reason"]
        self.user.cnic = new_cnic
        self.user.save(update_fields=["cnic", "updated_at"])
        return old_cnic, new_cnic, reason


class SuperAdminCreateForm(forms.Form):
    """Provisions a separate, replacement Super Administrator account.

    Never replaces or overwrites existing accounts; creates a distinct User record with
    Super Admin privileges, allowing seamless handover.
    """
    full_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full Name",
        error_messages={"required": "Full name is required."},
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Replacement administrator's full name",
                "autocomplete": "off",
            }
        ),
    )
    cnic = forms.CharField(
        max_length=20,
        required=True,
        label="CNIC (13 digits)",
        error_messages={"required": "CNIC is required."},
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "82201-1234567-1 or 13 digits",
                "autocomplete": "off",
                "inputmode": "numeric",
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        required=True,
        label="Phone Number",
        error_messages={"required": "Phone number is required."},
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "03001234567",
                "autocomplete": "off",
                "inputmode": "tel",
            }
        ),
    )
    email = forms.EmailField(
        required=True,
        label="Official Email Address",
        error_messages={
            "required": "Official email address is required.",
            "invalid": "Enter a valid email address.",
        },
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "placeholder": "admin@mirpur.ajk.gov.pk",
                "autocomplete": "off",
            }
        ),
    )
    account_password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Initial Account Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Minimum 8 characters",
                "id": "id_super_admin_account_password",
                "autocomplete": "new-password",
            }
        ),
    )
    confirm_password = forms.CharField(
        min_length=8,
        required=True,
        strip=False,
        label="Confirm Initial Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Repeat initial password",
                "id": "id_super_admin_confirm_password",
                "autocomplete": "new-password",
            }
        ),
    )

    def clean_full_name(self):
        return _clean_officer_full_name(self.cleaned_data.get("full_name", ""))

    def clean_cnic(self):
        cleaned = normalize_cnic(self.cleaned_data.get("cnic", ""))
        if User.objects.filter(cnic=cleaned).exists():
            raise ValidationError("An account with this CNIC already exists in the portal.")
        return cleaned

    def clean_phone(self):
        return normalize_phone(self.cleaned_data.get("phone", ""))

    def clean_email(self):
        raw_email = str(self.cleaned_data.get("email", "") or "").strip().lower()
        if not raw_email:
            raise ValidationError("Official email address is required.")
        if User.objects.filter(email__iexact=raw_email).exists():
            raise ValidationError("This email address is already in use by another portal account.")
        return raw_email

    def clean(self):
        cleaned_data = super().clean()
        pw = cleaned_data.get("account_password")
        confirm_pw = cleaned_data.get("confirm_password")
        if pw and confirm_pw:
            if pw != confirm_pw:
                self.add_error("confirm_password", "Passwords do not match.")
            else:
                dummy_user = User(
                    cnic=cleaned_data.get("cnic") or "8220100000000",
                    full_name=cleaned_data.get("full_name") or "Super Admin",
                    phone=cleaned_data.get("phone") or "03001234567",
                    email=cleaned_data.get("email") or "admin@mirpur.ajk.gov.pk",
                )
                try:
                    validate_password_not_cnic(pw, dummy_user.cnic)
                    validate_password(pw, user=dummy_user)
                except ValidationError as e:
                    self.add_error("account_password", e)
        return cleaned_data

    def save(self):
        cleaned = self.cleaned_data
        user = User(
            cnic=cleaned["cnic"],
            full_name=cleaned["full_name"],
            phone=cleaned["phone"],
            email=cleaned["email"],
            role=User.Role.SUPER_ADMIN,
            is_staff=True,
            is_superuser=True,
            is_active=True,
            must_change_password=True,
        )
        user.set_password(cleaned["account_password"])
        user.save()
        return user


class AdminChangePasswordForm(forms.Form):
    """Self-service password change for admin/staff (My Account page)."""
    current_password = forms.CharField(
        required=True,
        label="Current Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "Enter current password"}),
    )
    new_password = forms.CharField(
        min_length=8,
        required=True,
        label="New Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "At least 8 characters"}),
    )
    confirm_new_password = forms.CharField(
        min_length=8,
        required=True,
        label="Confirm New Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "Repeat new password"}),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean_current_password(self):
        cur = self.cleaned_data.get("current_password")
        if not self.user.check_password(cur):
            raise ValidationError("Current password is incorrect.")
        return cur

    def clean_new_password(self):
        pw = self.cleaned_data.get("new_password")
        try:
            validate_password_not_cnic(pw, getattr(self.user, "cnic", ""))
            validate_password(pw, self.user)
        except ValidationError as e:
            raise ValidationError(e.messages)
        return pw

    def clean(self):
        cleaned_data = super().clean()
        cur = cleaned_data.get("current_password")
        new_pw = cleaned_data.get("new_password")
        confirm_pw = cleaned_data.get("confirm_new_password")
        if cur and new_pw and cur == new_pw:
            self.add_error("new_password", "Your new password must be different from your current password.")
        if new_pw and confirm_pw and new_pw != confirm_pw:
            self.add_error("confirm_new_password", "Passwords do not match.")
        return cleaned_data

    def save(self):
        self.user.set_password(self.cleaned_data["new_password"])
        self.user.must_change_password = False
        self.user.save()
        return self.user


class OfficerPasswordChangeForm(forms.Form):
    current_password = forms.CharField(
        required=True,
        label="Temporary / Current Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "Enter temporary password"}),
    )
    new_password = forms.CharField(
        min_length=8,
        required=True,
        label="New Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "At least 8 characters"}),
    )
    confirm_new_password = forms.CharField(
        min_length=8,
        required=True,
        label="Confirm New Password",
        widget=forms.PasswordInput(attrs={"class": "auth-input has-toggle", "placeholder": "Repeat new password"}),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)

    def clean_current_password(self):
        cur = self.cleaned_data.get("current_password")
        if not self.user.check_password(cur):
            raise ValidationError("Current password does not match.")
        return cur

    def clean_new_password(self):
        pw = self.cleaned_data.get("new_password")
        if pw:
            try:
                validate_password_not_cnic(pw, getattr(self.user, "cnic", ""))
                validate_password(pw, self.user)
            except ValidationError as e:
                raise ValidationError(e.messages)
        return pw

    def clean(self):
        cleaned_data = super().clean()
        cur = cleaned_data.get("current_password")
        new_pw = cleaned_data.get("new_password")
        confirm_pw = cleaned_data.get("confirm_new_password")
        if cur and new_pw and cur == new_pw:
            self.add_error("new_password", "Your new password must be different from your temporary password.")
        if new_pw and confirm_pw and new_pw != confirm_pw:
            self.add_error("confirm_new_password", "New passwords do not match.")
        return cleaned_data

    def save(self):
        self.user.set_password(self.cleaned_data["new_password"])
        self.user.must_change_password = False
        self.user.save()
        return self.user


class CitizenProfileForm(forms.Form):
    """Citizen Profile Form with strict server-side validation and field whitelisting.

    - Whitelists editable fields: full_name, phone.
    - CNIC and registered email are fixed account identity attributes (strictly read-only).
    - Requires current password when updating phone number.
    - Rejects attempts to modify email, CNIC, roles, permissions, verification flags, or other accounts.
    """

    full_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full Name",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "Enter your complete name",
                "autocomplete": "name",
            }
        ),
    )
    phone = forms.CharField(
        max_length=20,
        required=True,
        label="Phone Number",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "placeholder": "03001234567",
                "autocomplete": "tel",
            }
        ),
    )
    current_password = forms.CharField(
        required=False,
        label="Current Password",
        widget=forms.PasswordInput(
            attrs={
                "class": "auth-input has-toggle",
                "placeholder": "Enter current password to confirm phone changes",
                "autocomplete": "current-password",
            }
        ),
        help_text="Required only if updating your mobile number.",
    )

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        if self.user and not self.is_bound:
            self.fields["full_name"].initial = self.user.full_name
            self.fields["phone"].initial = self.user.phone

    def clean_full_name(self):
        full_name = self.cleaned_data.get("full_name", "").strip()
        if not full_name:
            raise ValidationError("Full name is required.")
        return full_name

    def clean_phone(self):
        raw = self.cleaned_data.get("phone", "")
        return normalize_phone(raw)

    def clean(self):
        cleaned_data = super().clean()
        phone = cleaned_data.get("phone")
        current_password = cleaned_data.get("current_password")

        if self.user:
            phone_changed = bool(phone and (phone != self.user.phone))
            if phone_changed:
                if not current_password:
                    self.add_error(
                        "current_password",
                        "Current password is required to update your phone number.",
                    )
                elif not self.user.check_password(current_password):
                    self.add_error(
                        "current_password",
                        "Incorrect current password. Please verify and try again.",
                    )

        return cleaned_data

    def save(self):
        """Saves strictly whitelisted fields without modifying email or verification flags."""
        self.user.full_name = self.cleaned_data["full_name"]
        self.user.phone = self.cleaned_data["phone"]
        self.user.save(update_fields=["full_name", "phone", "updated_at"])
        return self.user


class CitizenProfilePhotoForm(forms.Form):
    """Validates citizen profile photograph uploads strictly as JPG/JPEG/PNG up to 5 MB."""

    profile_picture = forms.FileField(
        required=True,
        label="Profile Photograph",
        widget=forms.FileInput(
            attrs={
                "id": "profilePhotoInput",
                "accept": ".jpg,.jpeg,.png,image/jpeg,image/png",
            }
        ),
        error_messages={"required": "Please choose a JPG, JPEG, or PNG photograph to upload."},
    )

    def clean_profile_picture(self):
        pic = self.cleaned_data.get("profile_picture")
        from .storage import validate_and_sanitize_profile_picture

        return validate_and_sanitize_profile_picture(pic)


class CitizenComplaintForm(forms.ModelForm):
    ac = forms.ModelChoiceField(
        queryset=AssistantCommissioner.objects.filter(is_active=True),
        required=True,
        empty_label="Select Assistant Commissioner (AC)",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_ac"}),
        label="Assistant Commissioner (AC)",
    )
    tehsil_ref = forms.ModelChoiceField(
        queryset=Tehsil.objects.filter(is_active=True),
        required=True,
        empty_label="Select Tehsil",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_tehsil"}),
        label="Tehsil Jurisdiction",
    )
    category_ref = forms.ModelChoiceField(
        queryset=ComplaintCategory.objects.filter(is_active=True).ordered_for_display(),
        required=True,
        empty_label="Select Complaint Category",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_category"}),
        label="Complaint Category",
    )
    other_category_specification = forms.CharField(
        max_length=255,
        required=False,
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_other_category",
                "placeholder": "Please specify your complaint category",
            }
        ),
        label="Please specify your complaint category",
    )
    location = forms.CharField(
        max_length=200,
        required=True,
        widget=forms.TextInput(
            attrs={"class": "auth-input", "placeholder": "Village, Mohallah, Sector, or Landmark"}
        ),
        label="Exact Location / Village",
    )
    subject = forms.CharField(
        max_length=255,
        required=True,
        widget=forms.TextInput(
            attrs={"class": "auth-input", "placeholder": "Brief subject summarizing your issue"}
        ),
        label="Subject",
    )
    description = forms.CharField(
        required=True,
        widget=forms.Textarea(
            attrs={"class": "auth-input", "rows": 5, "placeholder": "Describe your grievance in detail..."}
        ),
        label="Detailed Description",
    )
    attachment = forms.FileField(
        required=False,
        label="Supporting Attachment (Optional)",
        help_text="Upload supporting document or site photos (PDF, PNG, JPG, JPEG only, max 5MB)",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_complaint_attachment",
                "accept": ".pdf,.png,.jpg,.jpeg,image/jpeg,image/png,application/pdf",
            }
        ),
    )
    confirmation = forms.BooleanField(
        required=True,
        label="I confirm that the information provided is genuine and correct to the best of my knowledge.",
        widget=forms.CheckboxInput(attrs={"style": "width:auto; margin-right:8px;"}),
    )

    class Meta:
        model = Complaint
        fields = [
            "ac",
            "tehsil_ref",
            "category_ref",
            "other_category_specification",
            "location",
            "subject",
            "description",
            "attachment",
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["tehsil_ref"].empty_label = "Select Tehsil"
        ac_id = None
        if self.is_bound:
            ac_id = self.data.get("ac")
        elif self.instance and self.instance.pk and self.instance.ac_id:
            ac_id = self.instance.ac_id
        elif "ac" in self.initial:
            ac_id = self.initial.get("ac")

        if ac_id:
            try:
                self.fields["tehsil_ref"].queryset = Tehsil.objects.filter(
                    ac_id=ac_id, is_active=True
                ).order_by("name")
            except (ValueError, TypeError):
                self.fields["tehsil_ref"].queryset = Tehsil.objects.none()

            if self.is_bound:
                try:
                    ac_obj = AssistantCommissioner.objects.filter(id=ac_id).first()
                except (ValueError, TypeError):
                    ac_obj = None
                tehsil_val = self.data.get("tehsil_ref")
                if ac_obj and tehsil_val:
                    try:
                        tehsil_obj = Tehsil.objects.filter(id=tehsil_val).first()
                    except (ValueError, TypeError):
                        tehsil_obj = None
                    if tehsil_obj and tehsil_obj.ac_id != ac_obj.id:
                        self.fields["tehsil_ref"].error_messages["invalid_choice"] = (
                            f"Tehsil '{tehsil_obj.name}' does not belong to AC {ac_obj.name}. Please select a valid Tehsil."
                        )
                    elif tehsil_obj and not tehsil_obj.is_active:
                        self.fields["tehsil_ref"].error_messages["invalid_choice"] = (
                            f"Tehsil '{tehsil_obj.name}' is inactive."
                        )
        else:
            self.fields["tehsil_ref"].queryset = Tehsil.objects.none()

    def clean(self):
        cleaned_data = super().clean()
        ac = cleaned_data.get("ac")
        tehsil = cleaned_data.get("tehsil_ref")
        category = cleaned_data.get("category_ref")
        other_spec = cleaned_data.get("other_category_specification", "").strip()

        # Inactive validation
        if ac and not ac.is_active:
            self.add_error("ac", "The selected Assistant Commissioner office is inactive.")
        if tehsil and not tehsil.is_active:
            self.add_error("tehsil_ref", "The selected Tehsil is inactive.")
        if category and not category.is_active:
            self.add_error(
                "category_ref",
                f"The complaint type '{category.name}' is currently unavailable for new submissions.",
            )

        # Strict AC & Tehsil dependent validation
        if ac and tehsil:
            if tehsil.ac_id != ac.id:
                self.add_error(
                    "tehsil_ref",
                    f"Tehsil '{tehsil.name}' does not belong to AC {ac.name}. Please select a valid Tehsil.",
                )

        # "Other" category specification validation
        if category and category.is_other:
            if not other_spec:
                self.add_error(
                    "other_category_specification",
                    "Please specify your complaint category.",
                )
        elif other_spec:
            cleaned_data["other_category_specification"] = ""

        return cleaned_data

    def clean_attachment(self):
        attachment = self.cleaned_data.get("attachment")
        if attachment:
            from .storage import validate_private_evidence_upload

            return validate_private_evidence_upload(attachment, label="Supporting attachment")
        return attachment


OVERSEAS_COUNTRY_CHOICES = [
    ("", "Select Country of Residence"),
    ("United Kingdom", "United Kingdom"),
    ("United Arab Emirates", "United Arab Emirates"),
    ("Saudi Arabia", "Saudi Arabia"),
    ("USA", "USA"),
    ("Canada", "Canada"),
    ("Norway", "Norway"),
    ("Qatar", "Qatar"),
    ("Oman", "Oman"),
    ("Bahrain", "Bahrain"),
    ("Kuwait", "Kuwait"),
    ("Australia", "Australia"),
    ("Germany", "Germany"),
    ("France", "France"),
    ("Italy", "Italy"),
    ("Spain", "Spain"),
    ("Denmark", "Denmark"),
    ("Sweden", "Sweden"),
    ("Ireland", "Ireland"),
    ("Malaysia", "Malaysia"),
    ("Other", "Other"),
]


def _resolve_overseas_country(form: forms.Form, cleaned_data: dict, country_field: str = "country") -> None:
    """Validate country selection and required 'Other' country specification cleanly."""
    country = (cleaned_data.get(country_field) or "").strip()
    other_country = " ".join((cleaned_data.get("other_country") or "").split())

    if country == "Other":
        if not other_country:
            form.add_error("other_country", "Please specify your country of residence.")
        elif other_country.lower() == "other":
            form.add_error("other_country", "Please enter a valid country name.")
        elif not re.match(r"^[A-Za-z\s\-'.()]{2,100}$", other_country) or not re.search(r"[A-Za-z]{2}", other_country):
            form.add_error("other_country", "Please enter a valid country name.")
        else:
            cleaned_data["resolved_country"] = other_country
    elif country:
        cleaned_data["resolved_country"] = country
        cleaned_data["other_country"] = ""


class OverseasComplaintForm(CitizenComplaintForm):
    """Submission form for Overseas Kashmiris Portal grievances.

    Reuses CitizenComplaintForm's complaint fields, AC-Tehsil hierarchy checks,
    category specification logic, and private attachment validation while capturing
    overseas applicant contact & residence details without mutating the User record.
    """

    COUNTRY_CHOICES = OVERSEAS_COUNTRY_CHOICES

    applicant_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full Name",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_applicant_name",
                "placeholder": "Applicant full name",
                "readonly": "readonly",
                "aria-readonly": "true",
            }
        ),
    )
    nicop_passport_no = forms.CharField(
        max_length=50,
        required=True,
        label="NICOP / Passport No.",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_nicop_passport_no",
                "placeholder": "13-digit NICOP or Passport number",
            }
        ),
    )
    country = forms.ChoiceField(
        choices=COUNTRY_CHOICES,
        required=True,
        label="Country of Residence",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_country"}),
    )
    other_country = forms.CharField(
        max_length=100,
        required=False,
        label="Please specify your country of residence",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_other_country",
                "placeholder": "Enter country of residence",
            }
        ),
    )
    city = forms.CharField(
        max_length=100,
        required=True,
        label="City",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_city",
                "placeholder": "City of residence (e.g. Birmingham, Dubai)",
            }
        ),
    )
    international_phone = forms.CharField(
        max_length=30,
        required=True,
        label="International Phone / WhatsApp",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_international_phone",
                "type": "tel",
                "placeholder": "+44 7700 900123",
            }
        ),
    )
    contact_email = forms.EmailField(
        max_length=254,
        required=True,
        label="Complaint Contact Email",
        widget=forms.EmailInput(
            attrs={
                "class": "auth-input",
                "id": "id_contact_email",
                "placeholder": "applicant@example.com",
            }
        ),
    )

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        if user is not None:
            account_full_name = " ".join((getattr(user, "full_name", "") or "").split())
            initial = dict(kwargs.get("initial") or {})
            initial["applicant_name"] = account_full_name
            if not kwargs.get("data") and (not args or args[0] is None):
                initial.setdefault("international_phone", getattr(user, "phone", "") or "")
                initial.setdefault("contact_email", getattr(user, "email", "") or "")
            kwargs["initial"] = initial
        super().__init__(*args, **kwargs)
        if self.user is not None:
            account_full_name = " ".join((getattr(self.user, "full_name", "") or "").split())
            self.fields["applicant_name"].initial = account_full_name
            self.fields["applicant_name"].disabled = True
            self.fields["applicant_name"].widget.attrs.update(
                {
                    "readonly": "readonly",
                    "aria-readonly": "true",
                    "style": "background:#F8FAFC; color:#334155; font-weight:600; cursor:not-allowed;",
                }
            )
        self.fields["location"].label = "Location / Village in Mirpur"

    def clean_applicant_name(self):
        if self.user is not None:
            name = " ".join((getattr(self.user, "full_name", "") or "").split())
        else:
            name = " ".join((self.cleaned_data.get("applicant_name") or "").split())
        if len(name) < 2:
            raise ValidationError("Please enter a valid full name.")
        return name

    def clean_nicop_passport_no(self):
        return normalize_nicop_or_passport(self.cleaned_data.get("nicop_passport_no", ""))

    def clean_city(self):
        city = " ".join((self.cleaned_data.get("city") or "").split())
        if len(city) < 2 or not re.search(r"[A-Za-z\u0600-\u06FF]{2}", city):
            raise ValidationError("Please enter a valid city of residence.")
        return city

    def clean_international_phone(self):
        return normalize_international_phone(self.cleaned_data.get("international_phone", ""))

    def clean_contact_email(self):
        return normalize_email_address(self.cleaned_data.get("contact_email", ""))

    def clean(self):
        cleaned_data = super().clean()
        _resolve_overseas_country(self, cleaned_data, country_field="country")
        return cleaned_data

    def save_overseas_details(self, complaint_obj):
        """Persist OverseasComplaintDetails linked 1-to-1 with the saved Complaint."""
        details, _ = OverseasComplaintDetails.objects.update_or_create(
            complaint=complaint_obj,
            defaults={
                "applicant_name": self.cleaned_data["applicant_name"],
                "nicop_passport_no": self.cleaned_data["nicop_passport_no"],
                "country": self.cleaned_data.get("resolved_country") or self.cleaned_data["country"],
                "city": self.cleaned_data["city"],
                "international_phone": self.cleaned_data["international_phone"],
                "contact_email": self.cleaned_data["contact_email"],
            },
        )
        return details

    def save(self, commit=True):
        complaint_obj = super().save(commit=False)
        complaint_obj.submission_channel = Complaint.SubmissionChannel.OVERSEAS
        if commit:
            complaint_obj.save()
            self.save_overseas_details(complaint_obj)
        return complaint_obj


class OverseasNicopApplicationForm(forms.Form):
    """Citizen-side Overseas NICOP / Smart NICOP verification application form."""

    applicant_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full Name",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_applicant_name",
                "readonly": "readonly",
                "aria-readonly": "true",
                "style": "background:#F8FAFC; color:#334155; font-weight:600; cursor:not-allowed;",
            }
        ),
    )
    nicop_number = forms.CharField(
        max_length=25,
        required=True,
        label="13-Digit NICOP / Smart NICOP Number",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_nicop_number",
                "placeholder": "Enter your 13-digit NICOP (e.g. XXXXX-XXXXXXX-X)",
                "autocomplete": "off",
            }
        ),
    )
    declared_country = forms.ChoiceField(
        choices=OVERSEAS_COUNTRY_CHOICES,
        required=True,
        label="Country of Residence",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_declared_country"}),
    )
    other_country = forms.CharField(
        max_length=100,
        required=False,
        label="Please specify your country of residence",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_other_country",
                "placeholder": "Enter country of residence",
            }
        ),
    )
    declared_city = forms.CharField(
        max_length=100,
        required=True,
        label="Current City",
        widget=forms.TextInput(
            attrs={
                "class": "auth-input",
                "id": "id_declared_city",
                "placeholder": "e.g. Birmingham, Dubai, Toronto",
            }
        ),
    )
    submission_mode = forms.ChoiceField(
        choices=OverseasApplicantProfile.SubmissionMode.choices,
        required=True,
        initial=OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK,
        label="Upload Method",
        widget=forms.RadioSelect(attrs={"id": "id_submission_mode"}),
    )
    nicop_front = forms.FileField(
        required=False,
        label="NICOP Front Side (JPEG or PNG, max 5 MB)",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_nicop_front",
                "accept": ".jpg,.jpeg,.png,image/jpeg,image/png",
            }
        ),
    )
    nicop_back = forms.FileField(
        required=False,
        label="NICOP Back Side (JPEG or PNG, max 5 MB)",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_nicop_back",
                "accept": ".jpg,.jpeg,.png,image/jpeg,image/png",
            }
        ),
    )
    combined_image = forms.FileField(
        required=False,
        label="Combined NICOP Image (Both Sides, JPEG or PNG, max 5 MB)",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_combined_image",
                "accept": ".jpg,.jpeg,.png,image/jpeg,image/png",
            }
        ),
    )
    combined_pdf = forms.FileField(
        required=False,
        label="Combined NICOP PDF (Both Sides, max 10 MB)",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_combined_pdf",
                "accept": ".pdf,application/pdf",
            }
        ),
    )

    def __init__(
        self,
        *args,
        user=None,
        existing_docs=None,
        draft_mode: bool = False,
        allow_retain_existing: bool = False,
        **kwargs,
    ):
        self.user = user
        self.draft_mode = bool(draft_mode)
        self.allow_retain_existing = bool(allow_retain_existing)
        self.existing_docs_by_side = {
            doc.document_side: doc
            for doc in (existing_docs or [])
            if getattr(doc, "is_active", True)
        }
        if user is not None:
            account_full_name = " ".join((getattr(user, "full_name", "") or "").split())
            initial = dict(kwargs.get("initial") or {})
            initial["applicant_name"] = account_full_name
            kwargs["initial"] = initial
        super().__init__(*args, **kwargs)
        if self.draft_mode:
            self.fields["nicop_number"].required = False
            self.fields["declared_country"].required = False
            self.fields["declared_city"].required = False
        if self.user is not None:
            account_full_name = " ".join((getattr(self.user, "full_name", "") or "").split())
            self.fields["applicant_name"].initial = account_full_name
            self.fields["applicant_name"].disabled = True

    def clean_applicant_name(self):
        if self.user is not None:
            name = " ".join((getattr(self.user, "full_name", "") or "").split())
        else:
            name = " ".join((self.cleaned_data.get("applicant_name") or "").split())
        if len(name) < 2:
            raise ValidationError("Authenticated citizen full name is invalid.")
        return name

    def clean_nicop_number(self):
        raw_val = (self.cleaned_data.get("nicop_number") or "").strip()
        if self.draft_mode and not raw_val:
            return ""
        return normalize_and_verify_citizen_nicop(raw_val, self.user)

    def clean_declared_city(self):
        city = " ".join((self.cleaned_data.get("declared_city") or "").split())
        if self.draft_mode and not city:
            return ""
        if len(city) < 2 or not re.search(r"[A-Za-z\u0600-\u06FF]{2}", city):
            raise ValidationError("Please enter a valid city of residence.")
        return city

    def _usable_retained_doc(self, side: str):
        if not self.allow_retain_existing:
            return None
        doc = self.existing_docs_by_side.get(side)
        if doc is None:
            return None
        if getattr(doc, "scan_status", "") in (
            OverseasVerificationDocument.ScanStatus.INFECTED,
            OverseasVerificationDocument.ScanStatus.FAILED,
        ):
            return None
        return doc

    def clean(self):
        cleaned_data = super().clean()
        if not self.draft_mode or (cleaned_data.get("declared_country") or "").strip():
            _resolve_overseas_country(self, cleaned_data, country_field="declared_country")
        else:
            cleaned_data["resolved_country"] = ""
            cleaned_data["other_country"] = ""

        mode = cleaned_data.get("submission_mode")
        front_file = cleaned_data.get("nicop_front")
        back_file = cleaned_data.get("nicop_back")
        comb_img_file = cleaned_data.get("combined_image")
        pdf_file = cleaned_data.get("combined_pdf")

        validated_docs = []
        raw_uploads = []
        retained_doc_ids = []

        if mode == OverseasApplicantProfile.SubmissionMode.FRONT_AND_BACK:
            if comb_img_file:
                self.add_error(
                    "combined_image",
                    "Remove the combined image when submitting separate front and back images.",
                )
            if pdf_file:
                self.add_error(
                    "combined_pdf",
                    "Remove the combined PDF when submitting separate front and back images.",
                )

            has_conflict = bool(comb_img_file or pdf_file)
            front_meta = None
            back_meta = None
            retained_front = self._usable_retained_doc(OverseasVerificationDocument.DocumentSide.FRONT)
            retained_back = self._usable_retained_doc(OverseasVerificationDocument.DocumentSide.BACK)

            if front_file and not has_conflict:
                try:
                    front_meta = validate_and_sanitize_nicop_image(front_file)
                except ValidationError as exc:
                    self.add_error("nicop_front", exc.messages[0])
            if back_file and not has_conflict:
                try:
                    back_meta = validate_and_sanitize_nicop_image(back_file)
                except ValidationError as exc:
                    self.add_error("nicop_back", exc.messages[0])

            if not self.draft_mode:
                if not front_file and retained_front is None:
                    self.add_error("nicop_front", "NICOP front image is required.")
                if not back_file and retained_back is None:
                    self.add_error("nicop_back", "NICOP back image is required.")

            front_cs = (
                front_meta["sha256_checksum"]
                if front_meta
                else (retained_front.sha256_checksum if retained_front else "")
            )
            back_cs = (
                back_meta["sha256_checksum"]
                if back_meta
                else (retained_back.sha256_checksum if retained_back else "")
            )
            checksum_conflict = False
            if front_cs and back_cs:
                try:
                    assert_distinct_nicop_checksums(front_cs, back_cs)
                except ValidationError as exc:
                    checksum_conflict = True
                    target_err = "nicop_back" if (back_file or not front_file) else "nicop_front"
                    self.add_error(target_err, exc.messages[0])

            if not checksum_conflict and not has_conflict:
                if front_meta:
                    validated_docs.append((OverseasVerificationDocument.DocumentSide.FRONT, front_meta))
                    raw_uploads.append((OverseasVerificationDocument.DocumentSide.FRONT, front_file))
                elif retained_front and self.draft_mode:
                    retained_doc_ids.append(retained_front.id)
                elif retained_front and not front_file:
                    retained_doc_ids.append(retained_front.id)

                if back_meta:
                    validated_docs.append((OverseasVerificationDocument.DocumentSide.BACK, back_meta))
                    raw_uploads.append((OverseasVerificationDocument.DocumentSide.BACK, back_file))
                elif retained_back and not back_file:
                    retained_doc_ids.append(retained_back.id)

        elif mode == OverseasApplicantProfile.SubmissionMode.COMBINED_IMAGE:
            if front_file:
                self.add_error(
                    "nicop_front",
                    "Do not upload separate front/back images when submitting a combined image.",
                )
            if back_file:
                self.add_error(
                    "nicop_back",
                    "Do not upload separate front/back images when submitting a combined image.",
                )
            if pdf_file:
                self.add_error(
                    "combined_pdf",
                    "Do not upload a combined PDF when submitting a combined NICOP image.",
                )

            retained_comb_img = self._usable_retained_doc(
                OverseasVerificationDocument.DocumentSide.COMBINED_IMAGE
            )
            has_conflict = bool(front_file or back_file or pdf_file)
            if not comb_img_file:
                if not self.draft_mode and retained_comb_img is None:
                    self.add_error("combined_image", "Combined NICOP image (both sides) is required.")
                elif retained_comb_img and not has_conflict:
                    retained_doc_ids.append(retained_comb_img.id)
            elif not has_conflict:
                try:
                    comb_meta = validate_and_sanitize_nicop_image(comb_img_file)
                except ValidationError as exc:
                    self.add_error("combined_image", exc.messages[0])
                else:
                    validated_docs.append(
                        (OverseasVerificationDocument.DocumentSide.COMBINED_IMAGE, comb_meta)
                    )
                    raw_uploads.append(
                        (OverseasVerificationDocument.DocumentSide.COMBINED_IMAGE, comb_img_file)
                    )

        elif mode == OverseasApplicantProfile.SubmissionMode.COMBINED_PDF:
            if front_file:
                self.add_error(
                    "nicop_front",
                    "Do not upload separate front/back images when submitting a combined PDF.",
                )
            if back_file:
                self.add_error(
                    "nicop_back",
                    "Do not upload separate front/back images when submitting a combined PDF.",
                )
            if comb_img_file:
                self.add_error(
                    "combined_image",
                    "Do not upload a combined image when submitting a combined PDF.",
                )

            retained_pdf = self._usable_retained_doc(
                OverseasVerificationDocument.DocumentSide.COMBINED_PDF
            )
            has_conflict = bool(front_file or back_file or comb_img_file)
            if not pdf_file:
                if not self.draft_mode and retained_pdf is None:
                    self.add_error("combined_pdf", "Combined NICOP PDF (both sides) is required.")
                elif retained_pdf and not has_conflict:
                    retained_doc_ids.append(retained_pdf.id)
            elif not has_conflict:
                try:
                    pdf_meta = validate_nicop_combined_pdf(pdf_file)
                except ValidationError as exc:
                    self.add_error("combined_pdf", exc.messages[0])
                else:
                    validated_docs.append(
                        (OverseasVerificationDocument.DocumentSide.COMBINED_PDF, pdf_meta)
                    )
                    raw_uploads.append(
                        (OverseasVerificationDocument.DocumentSide.COMBINED_PDF, pdf_file)
                    )

        cleaned_data["validated_documents"] = validated_docs
        cleaned_data["raw_uploads"] = raw_uploads
        cleaned_data["retained_doc_ids"] = retained_doc_ids
        return cleaned_data


class _BaseOverseasReviewNoteMixin(forms.Form):
    """Shared validation helpers for Super Admin Overseas NICOP review forms."""

    @staticmethod
    def _clean_note_value(raw_value: str, *, field_label: str, required: bool, min_len: int = 5) -> str:
        text = " ".join((raw_value or "").split())
        if required and not text:
            raise ValidationError(f"{field_label} is required.")
        if text and len(text) < min_len:
            raise ValidationError(f"{field_label} must be at least {min_len} characters.")
        if text and len(text) > 2000:
            raise ValidationError(f"{field_label} cannot exceed 2000 characters.")
        if text and re.search(r"(?<!\d)(?:\d{13}|\d{5}-\d{7}-\d)(?!\d)", text):
            raise ValidationError(
                f"{field_label} must not include a full 13-digit CNIC/NICOP number. Use masked references only."
            )
        return text


class OverseasVerificationUnderReviewForm(_BaseOverseasReviewNoteMixin):
    internal_remarks = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Optional internal review note (hidden from citizen)...",
            }
        ),
        label="Internal Note (Restricted to Super Admin)",
    )

    def clean_internal_remarks(self):
        return self._clean_note_value(
            self.cleaned_data.get("internal_remarks", ""),
            field_label="Internal note",
            required=False,
            min_len=2,
        )


class OverseasVerificationApproveForm(_BaseOverseasReviewNoteMixin):
    internal_remarks = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Optional confidential approval remarks (never shown to citizen)...",
            }
        ),
        label="Internal Approval Remarks (Optional, Restricted)",
    )

    def clean_internal_remarks(self):
        return self._clean_note_value(
            self.cleaned_data.get("internal_remarks", ""),
            field_label="Internal remarks",
            required=False,
            min_len=2,
        )


class OverseasVerificationRejectForm(_BaseOverseasReviewNoteMixin):
    public_rejection_reason = forms.CharField(
        required=True,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Provide the citizen-visible reason why NICOP verification is rejected...",
            }
        ),
        label="Public Rejection Reason (Visible to Citizen)",
    )
    internal_remarks = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Optional confidential internal remarks (strictly hidden from citizen)...",
            }
        ),
        label="Internal Remarks (Optional, Restricted)",
    )

    def clean_public_rejection_reason(self):
        return self._clean_note_value(
            self.cleaned_data.get("public_rejection_reason", ""),
            field_label="Citizen-visible rejection reason",
            required=True,
            min_len=5,
        )

    def clean_internal_remarks(self):
        return self._clean_note_value(
            self.cleaned_data.get("internal_remarks", ""),
            field_label="Internal remarks",
            required=False,
            min_len=2,
        )


class OverseasVerificationMoreInfoForm(_BaseOverseasReviewNoteMixin):
    public_note = forms.CharField(
        required=True,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Specify clearly what correction or clearer NICOP upload the citizen must submit...",
            }
        ),
        label="Citizen-Visible Correction Instructions",
    )
    internal_remarks = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Optional confidential internal remarks (strictly hidden from citizen)...",
            }
        ),
        label="Internal Remarks (Optional, Restricted)",
    )

    def clean_public_note(self):
        return self._clean_note_value(
            self.cleaned_data.get("public_note", ""),
            field_label="Citizen-visible correction message",
            required=True,
            min_len=5,
        )

    def clean_internal_remarks(self):
        return self._clean_note_value(
            self.cleaned_data.get("internal_remarks", ""),
            field_label="Internal remarks",
            required=False,
            min_len=2,
        )


class ComplaintRoutingForm(forms.ModelForm):
    ac = forms.ModelChoiceField(
        queryset=AssistantCommissioner.objects.filter(is_active=True),
        required=False,
        empty_label="Select AC Office",
        widget=forms.Select(attrs={"class": "auth-input", "id": "route_ac"}),
    )
    tehsil_ref = forms.ModelChoiceField(
        queryset=Tehsil.objects.filter(is_active=True),
        required=False,
        empty_label="Select Tehsil",
        widget=forms.Select(attrs={"class": "auth-input", "id": "route_tehsil"}),
    )
    department = forms.ModelChoiceField(
        queryset=Department.objects.filter(is_active=True),
        required=False,
        empty_label="Select Concerned Department",
        widget=forms.Select(attrs={"class": "auth-input"}),
    )
    assigned_officer = forms.ModelChoiceField(
        queryset=User.objects.exclude(role=User.Role.CITIZEN).filter(is_active=True, is_archived=False).order_by("full_name"),
        required=False,
        empty_label="Select Designated Officer (Optional)",
        widget=forms.Select(attrs={"class": "auth-input"}),
    )
    status = forms.ChoiceField(
        choices=Complaint.Status.choices,
        widget=forms.Select(attrs={"class": "auth-input"}),
    )
    internal_notes = forms.CharField(
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Confidential internal instructions for staff (strictly hidden from citizen)...",
            }
        ),
        label="Internal Administrative Note (Confidential)",
    )
    public_status_note = forms.CharField(
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Public progress note visible to citizen in tracking timeline...",
            }
        ),
        label="Public Status Note (Visible to Citizen)",
    )
    dc_approved = forms.BooleanField(
        required=False,
        label="DC Approval: Formally approve closure and mark as officially resolved.",
        widget=forms.CheckboxInput(attrs={"style": "width:auto; margin-right:8px;"}),
    )
    reassignment_reason = forms.CharField(
        max_length=2000,
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "State the reason for transferring or reassigning this complaint...",
            }
        ),
        label="Reassignment Reason",
    )
    confirm_reassignment = forms.BooleanField(
        required=False,
        widget=forms.CheckboxInput(),
        label="Confirm Reassignment",
    )

    class Meta:
        model = Complaint
        fields = [
            "ac",
            "tehsil_ref",
            "department",
            "assigned_officer",
            "status",
            "internal_notes",
            "public_status_note",
            "dc_approved",
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["assigned_officer"].queryset = (
            User.objects.exclude(role=User.Role.CITIZEN)
            .filter(is_active=True, is_archived=False)
            .order_by("full_name")
        )
        if self.is_bound:
            raw_officer_id = self.data.get("assigned_officer")
            if raw_officer_id:
                try:
                    cand = User.objects.filter(pk=int(raw_officer_id)).first()
                    if cand and cand.is_archived:
                        self.fields["assigned_officer"].error_messages["invalid_choice"] = (
                            "The selected officer account is archived and cannot receive new assignments."
                        )
                    elif cand and not cand.is_active:
                        self.fields["assigned_officer"].error_messages["invalid_choice"] = (
                            "The selected officer account is inactive and cannot receive new assignments."
                        )
                except (ValueError, TypeError):
                    pass
        self.fields["tehsil_ref"].empty_label = "Select Tehsil"
        ac_id = None
        if self.is_bound:
            ac_id = self.data.get("ac")
        elif self.instance and self.instance.pk and self.instance.ac_id:
            ac_id = self.instance.ac_id
        elif "ac" in self.initial:
            ac_id = self.initial.get("ac")

        if ac_id:
            try:
                self.fields["tehsil_ref"].queryset = Tehsil.objects.filter(
                    ac_id=ac_id, is_active=True
                ).order_by("name")
            except (ValueError, TypeError):
                self.fields["tehsil_ref"].queryset = Tehsil.objects.none()

            if self.is_bound:
                ac_obj = AssistantCommissioner.objects.filter(id=ac_id).first()
                tehsil_val = self.data.get("tehsil_ref")
                if ac_obj and tehsil_val:
                    tehsil_obj = Tehsil.objects.filter(id=tehsil_val).first()
                    if tehsil_obj and tehsil_obj.ac_id != ac_obj.id:
                        self.fields["tehsil_ref"].error_messages["invalid_choice"] = (
                            f"Tehsil '{tehsil_obj.name}' does not belong to AC {ac_obj.name}."
                        )
                    elif tehsil_obj and not tehsil_obj.is_active:
                        self.fields["tehsil_ref"].error_messages["invalid_choice"] = (
                            f"Tehsil '{tehsil_obj.name}' is inactive."
                        )
        else:
            self.fields["tehsil_ref"].queryset = Tehsil.objects.none()

    def clean(self):
        cleaned_data = super().clean()
        ac = cleaned_data.get("ac")
        tehsil = cleaned_data.get("tehsil_ref")
        assigned_officer = cleaned_data.get("assigned_officer")
        if assigned_officer:
            assigned_officer.refresh_from_db()
            if assigned_officer.is_archived:
                self.add_error(
                    "assigned_officer",
                    "The selected officer account is archived and cannot receive new assignments.",
                )
            elif not assigned_officer.is_active:
                self.add_error(
                    "assigned_officer",
                    "The selected officer account is inactive and cannot receive new assignments.",
                )
        if ac and not ac.is_active:
            self.add_error("ac", "The selected Assistant Commissioner office is inactive.")
        if tehsil and not tehsil.is_active:
            self.add_error("tehsil_ref", "The selected Tehsil is inactive.")
        if ac and tehsil and tehsil.ac_id != ac.id:
            self.add_error("tehsil_ref", f"Tehsil '{tehsil.name}' does not belong to AC {ac.name}.")

        valid_ac_tehsils = {
            "Mirpur": ["Mirpur", "Khari"],
            "Dadyal": ["Dadyal"],
            "Islamgarh": ["Islamgarh", "Chakswari"],
        }
        effective_tehsil_name = (
            tehsil.name
            if tehsil
            else (
                self.instance.tehsil_ref.name
                if (self.instance and self.instance.pk and self.instance.tehsil_ref)
                else (self.instance.tehsil if (self.instance and self.instance.pk) else "")
            )
        )
        if ac and effective_tehsil_name and ac.name in valid_ac_tehsils:
            if effective_tehsil_name not in valid_ac_tehsils[ac.name]:
                self.add_error(
                    "ac",
                    f"Invalid assignment: Tehsil '{effective_tehsil_name}' does not fall under AC {ac.name}. Assignments must strictly adhere to administrative boundaries.",
                )
        if (
            assigned_officer
            and assigned_officer.role == User.Role.TEHSILDAR
            and assigned_officer.tehsil
            and effective_tehsil_name
            and assigned_officer.tehsil != effective_tehsil_name
        ):
            self.add_error(
                "assigned_officer",
                f"Invalid assignment: Tehsildar '{assigned_officer.full_name}' belongs to Tehsil '{assigned_officer.tehsil}', but this complaint is for Tehsil '{effective_tehsil_name}'.",
            )

        reassignment_reason = (cleaned_data.get("reassignment_reason") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        cleaned_data["reassignment_reason"] = reassignment_reason
        confirm_reassignment = bool(cleaned_data.get("confirm_reassignment"))

        is_reassignment = False
        if self.instance and self.instance.pk:
            already_routed = bool(
                self.instance.has_dc_assignment
                or self.instance.status != Complaint.Status.PENDING
                or self.instance.assigned_ac_id
                or self.instance.assigned_tehsildar_id
                or self.instance.assigned_officer_id
                or self.instance.department_id
            )
            if already_routed:
                ac_changed = bool(ac and self.instance.ac_id and ac.id != self.instance.ac_id)
                tehsil_changed = bool(tehsil and self.instance.tehsil_ref_id and tehsil.id != self.instance.tehsil_ref_id)
                dept = cleaned_data.get("department")
                dept_changed = bool(self.instance.department_id and dept and dept.id != self.instance.department_id)
                officer_changed = bool(
                    (self.instance.assigned_officer_id and (not assigned_officer or assigned_officer.id != self.instance.assigned_officer_id))
                    or (self.instance.assigned_tehsildar_id and assigned_officer and assigned_officer.id != self.instance.assigned_tehsildar_id)
                    or (
                        assigned_officer
                        and (self.instance.has_dc_assignment or self.instance.status != Complaint.Status.PENDING)
                        and assigned_officer.id not in (
                            self.instance.assigned_officer_id,
                            self.instance.assigned_tehsildar_id,
                            self.instance.assigned_ac_id,
                        )
                    )
                )
                route_changed = bool(
                    self.instance.assignment_route == Complaint.AssignmentRoute.DIRECT
                    and ac
                    and not assigned_officer
                )
                is_reassignment = ac_changed or tehsil_changed or dept_changed or officer_changed or route_changed

        cleaned_data["is_reassignment"] = is_reassignment
        if is_reassignment:
            if not reassignment_reason:
                self.add_error(
                    "reassignment_reason",
                    "Reassignment failed: A mandatory reason explaining why this complaint is being reassigned is required.",
                )
            if not confirm_reassignment:
                self.add_error(
                    "confirm_reassignment",
                    "Reassignment failed: Please check the confirmation checkbox to confirm reassignment.",
                )

        wants_resolve = (
            cleaned_data.get("dc_approved")
            or cleaned_data.get("status") == Complaint.Status.RESOLVED
        )
        if wants_resolve:
            current_rep = getattr(self.instance, "current_report", None)
            if getattr(self.instance, "assignment_route", "") == Complaint.AssignmentRoute.DIRECT:
                has_valid_report = current_rep and current_rep.status in ("SUBMITTED", "ACCEPTED")
            else:
                has_valid_report = current_rep and current_rep.status == "ACCEPTED"
            if not has_valid_report:
                self.add_error(
                    "status" if cleaned_data.get("status") == Complaint.Status.RESOLVED else "dc_approved",
                    "Cannot approve resolution: requires a valid investigation report accepted by the Assistant Commissioner and authorized by the Deputy Commissioner. Final closure remains unavailable until the review stage is implemented.",
                )
        return cleaned_data


class ACForm(forms.ModelForm):
    class Meta:
        model = AssistantCommissioner
        fields = ["name", "is_active"]
        widgets = {
            "name": forms.TextInput(attrs={"class": "auth-input", "placeholder": "e.g. Mirpur, Islamgarh, Dadyal"}),
            "is_active": forms.CheckboxInput(attrs={"style": "width:auto; margin-right:8px;"}),
        }


class TehsilForm(forms.ModelForm):
    class Meta:
        model = Tehsil
        fields = ["ac", "name", "is_active"]
        widgets = {
            "ac": forms.Select(attrs={"class": "auth-input"}),
            "name": forms.TextInput(attrs={"class": "auth-input", "placeholder": "e.g. Mirpur, Khari, Chakswari"}),
            "is_active": forms.CheckboxInput(attrs={"style": "width:auto; margin-right:8px;"}),
        }


class ComplaintCategoryForm(forms.ModelForm):
    """Super Admin form for creating and editing complaint categories."""

    name = forms.CharField(
        max_length=100,
        required=True,
        label="Category Name",
        error_messages={"required": "Category name is required."},
        widget=forms.TextInput(
            attrs={"class": "auth-input", "placeholder": "e.g. Roads and Infrastructure"}
        ),
    )
    is_active = forms.BooleanField(
        required=False,
        initial=True,
        label="Active",
        widget=forms.CheckboxInput(attrs={"style": "width:auto; margin:0;"}),
    )

    class Meta:
        model = ComplaintCategory
        fields = ["name", "is_active"]

    def clean_name(self):
        raw_name = self.cleaned_data.get("name", "")
        # Trim unnecessary whitespace and collapse redundant spaces
        normalized_name = " ".join(raw_name.split())
        if not normalized_name:
            raise ValidationError("Category name is required.")

        # Prevent creating duplicate fallback types
        if normalized_name.lower() == "other":
            other_qs = ComplaintCategory.objects.filter(is_other=True)
            if self.instance and self.instance.pk:
                other_qs = other_qs.exclude(pk=self.instance.pk)
            if other_qs.exists():
                raise ValidationError("The standard 'Other' fallback category already exists and cannot be duplicated.")

        # Case-insensitive duplicate prevention across all active and inactive categories
        qs = ComplaintCategory.objects.filter(name__iexact=normalized_name)
        if self.instance and self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)

        existing = qs.first()
        if existing:
            if not existing.is_active:
                raise ValidationError(
                    f"A complaint category with the name '{existing.name}' already exists (currently inactive). Please reactivate it instead of creating a duplicate."
                )
            else:
                raise ValidationError(
                    f"A complaint category with the name '{existing.name}' already exists."
                )

        return normalized_name

    def clean(self):
        cleaned_data = super().clean()
        # Protect existing fallback type from being renamed away from Other
        if self.instance and self.instance.pk and self.instance.is_other:
            name = cleaned_data.get("name", "")
            if name.lower() != "other":
                self.add_error("name", "The standard fallback category 'Other' cannot be renamed.")
        return cleaned_data

    def save(self, commit=True):
        instance = super().save(commit=False)
        # Preserves existing slug/description and default_department internally
        if commit:
            instance.save()
        return instance


class DepartmentForm(forms.ModelForm):
    class Meta:
        model = Department
        fields = ["name", "code", "is_active"]
        widgets = {
            "name": forms.TextInput(attrs={"class": "auth-input", "placeholder": "Department Name"}),
            "code": forms.TextInput(attrs={"class": "auth-input", "placeholder": "Code e.g. POL, REV"}),
            "is_active": forms.CheckboxInput(attrs={"style": "width:auto; margin-right:8px;"}),
        }


class ACAssignTehsildarForm(forms.Form):
    """Form for AC to assign a complaint to an eligible Tehsildar.

    Eligible Tehsildars must be:
    - Active (is_active=True)
    - Have the Tehsildar role
    - Belong to a Tehsil that is configured under the acting AC's office

    The queryset is narrowed at instantiation time using the ac_user argument.
    If no ac_user is supplied (e.g. Super Admin bypass), the full active
    Tehsildar queryset is used, and jurisdiction validation is skipped in the
    form but must still be performed by the calling view.
    """

    tehsildar = forms.ModelChoiceField(
        queryset=User.objects.none(),  # populated in __init__
        required=True,
        empty_label="— Select Tehsildar —",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_tehsildar"}),
        label="Assign to",
        error_messages={"invalid_choice": "The selected officer is not eligible for this assignment."},
    )
    assignment_note = forms.CharField(
        max_length=2000,
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "id": "id_assignment_note",
                "placeholder": "Optional guidance for the Tehsildar (visible to staff only).",
            }
        ),
        label="Instructions",
    )
    reassignment_reason = forms.CharField(
        max_length=2000,
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "id": "id_reassignment_reason",
                "placeholder": "Why is this case being moved to another Tehsildar?",
            }
        ),
        label="Reason for reassignment",
    )
    confirm_reassignment = forms.BooleanField(
        required=False,
        widget=forms.CheckboxInput(attrs={"id": "id_confirm_reassignment"}),
        label="I confirm this reassignment. The current officer's pending report will no longer be under review.",
    )

    def __init__(self, *args, ac_user=None, complaint=None, allow_current_tehsildar=False, **kwargs):
        super().__init__(*args, **kwargs)
        self._ac_user = ac_user
        self._complaint = complaint
        self._allow_current_tehsildar = allow_current_tehsildar
        if ac_user is not None and getattr(ac_user, "role", None) == User.Role.AC:
            eligible_tehsil_names = resolve_ac_eligible_tehsil_names(ac_user)
            self.fields["tehsildar"].queryset = User.objects.filter(
                role=User.Role.TEHSILDAR,
                is_active=True,
                is_archived=False,
                tehsil__in=eligible_tehsil_names,
            ).order_by("full_name")
        else:
            # Super Admin or non-AC caller — show all active, non-archived Tehsildars
            self.fields["tehsildar"].queryset = User.objects.filter(
                role=User.Role.TEHSILDAR,
                is_active=True,
                is_archived=False,
            ).order_by("full_name")

        # When bound to a specific complaint, only offer officers of that complaint's
        # tehsil. Exclude the current assignee on unbound reassignment dropdowns, while
        # allowing bound non-reassignment submissions (e.g. DC-return dispatch, directive
        # notes, or idempotent repeat submissions) to reach the view handler cleanly.
        if complaint is not None:
            qs = self.fields["tehsildar"].queryset
            complaint_tehsil = self.complaint_tehsil_name(complaint)
            if complaint_tehsil:
                qs = qs.filter(tehsil=complaint_tehsil)
            allow_same = allow_current_tehsildar or (
                self.is_bound and not self.data.get("is_reassignment")
            )
            if complaint.assigned_tehsildar_id and not allow_same:
                qs = qs.exclude(pk=complaint.assigned_tehsildar_id)
            self.fields["tehsildar"].queryset = qs

        # Readable option labels (name and tehsil) instead of the default
        # User string, which includes the officer's CNIC.
        self.fields["tehsildar"].label_from_instance = (
            lambda u: f"{u.full_name} — Tehsildar, {u.tehsil or 'tehsil not recorded'}"
        )

        if self.is_bound:
            raw_tid = self.data.get("tehsildar")
            if raw_tid:
                try:
                    cand = User.objects.filter(pk=int(raw_tid)).first()
                    if cand and cand.is_archived:
                        self.fields["tehsildar"].error_messages["invalid_choice"] = (
                            "The selected officer account is archived and cannot receive new assignments."
                        )
                    elif cand and not cand.is_active:
                        self.fields["tehsildar"].error_messages["invalid_choice"] = (
                            "The selected officer's account has been deactivated."
                        )
                except (ValueError, TypeError):
                    pass

    def clean_tehsildar(self):
        tehsildar = self.cleaned_data.get("tehsildar")
        if tehsildar is None:
            raise ValidationError("Please select a Tehsildar.")
        # Confirm eligibility is still satisfied at clean time (handles race conditions
        # where an officer was archived or deactivated between page load and form submission)
        tehsildar.refresh_from_db()
        if tehsildar.is_archived:
            raise ValidationError("The selected officer account is archived and cannot receive new assignments.")
        if not tehsildar.is_active:
            raise ValidationError("The selected officer's account has been deactivated.")
        if tehsildar.role != User.Role.TEHSILDAR:
            raise ValidationError("The selected officer does not hold the Tehsildar role.")
        # Jurisdiction check if we have a scoped AC user
        if self._ac_user is not None and getattr(self._ac_user, "role", None) == User.Role.AC:
            eligible_tehsil_names = resolve_ac_eligible_tehsil_names(self._ac_user)
            if not eligible_tehsil_names or tehsildar.tehsil not in eligible_tehsil_names:
                raise ValidationError(
                    "The selected officer's jurisdiction is not within your AC office. "
                    "Only Tehsildars assigned to tehsils under your office may be selected."
                )
        if self._complaint is not None:
            complaint_tehsil = self.complaint_tehsil_name(self._complaint)
            if complaint_tehsil and tehsildar.tehsil != complaint_tehsil:
                raise ValidationError(
                    f"The selected officer serves Tehsil {tehsildar.tehsil or 'not recorded'}, "
                    f"but this complaint belongs to Tehsil {complaint_tehsil}."
                )
        return tehsildar

    def clean(self):
        cleaned = super().clean()
        raw_note = cleaned.get("assignment_note") or ""
        if not raw_note.strip() and self.is_bound:
            raw_note = (
                self.data.get("instructions")
                or self.data.get("assignment_instructions")
                or ""
            )
            if len(raw_note) > 2000:
                self.add_error("assignment_note", "Instructions must be 2,000 characters or fewer.")
        cleaned["assignment_note"] = raw_note.replace("\r\n", "\n").replace("\r", "\n").strip()

        raw_reason = (cleaned.get("reassignment_reason") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        cleaned["reassignment_reason"] = raw_reason

        if self._complaint is not None and self._complaint.assigned_tehsildar_id:
            if not self.data.get("dispatch_return") and (
                self.data.get("is_reassignment")
                or "reassignment_reason" in self.data
                or "confirm_reassignment" in self.data
            ):
                if not raw_reason:
                    self.add_error("reassignment_reason", "A reason for reassignment is required.")
                if not cleaned.get("confirm_reassignment"):
                    self.add_error("confirm_reassignment", "Please confirm the reassignment.")
        return cleaned

    @staticmethod
    def complaint_tehsil_name(complaint):
        if getattr(complaint, "tehsil_ref_id", None) and complaint.tehsil_ref:
            return complaint.tehsil_ref.name
        return (complaint.tehsil or "").strip()


class InvestigationReportForm(forms.Form):
    """Form for investigating Tehsildar to submit on-ground inquiry findings and recommendations."""

    findings = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 6,
                "placeholder": "Enter detailed field investigation findings, on-ground verification notes, and factual determinations...",
                "id": "id_findings",
            }
        ),
        min_length=15,
        required=True,
        label="Field Investigation Findings",
        help_text="Detailed factual findings from on-site investigation (required, substantive).",
    )
    summary = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 4,
                "placeholder": "Describe actions taken and state recommended outcome or resolution...",
                "id": "id_summary",
            }
        ),
        min_length=10,
        required=True,
        label="Actions Taken & Recommended Outcome",
        help_text="Summary of official action taken and recommendation (required, substantive).",
    )
    attachment = forms.FileField(
        required=False,
        label="Supporting Documentary Evidence / Site Photos (Optional)",
        help_text="Upload optional evidence (PDF, PNG, JPG, JPEG only, max 5MB).",
        widget=forms.FileInput(
            attrs={
                "class": "auth-file-input",
                "id": "id_attachment",
                "accept": ".pdf,.png,.jpg,.jpeg,image/jpeg,image/png,application/pdf",
            }
        ),
    )

    def clean_findings(self):
        findings = self.cleaned_data.get("findings", "").strip()
        if not findings or len(findings) < 15:
            raise ValidationError("Please provide substantive investigation findings (minimum 15 characters).")
        return findings

    def clean_summary(self):
        summary = self.cleaned_data.get("summary", "").strip()
        if not summary or len(summary) < 10:
            raise ValidationError("Please provide a substantive recommendation summary (minimum 10 characters).")
        return summary

    def clean_attachment(self):
        attachment = self.cleaned_data.get("attachment")
        if attachment:
            from .storage import validate_private_evidence_upload

            return validate_private_evidence_upload(attachment, label="Investigation evidence")
        return attachment


class DCAssignACForm(forms.Form):
    """Form for Deputy Commissioner to assign or reassign a complaint either through AC or directly to a Tehsildar."""

    ROUTE_CHOICES = [
        (Complaint.AssignmentRoute.AC, "Through Assistant Commissioner"),
        (Complaint.AssignmentRoute.DIRECT, "Direct to Tehsildar"),
    ]

    route = forms.ChoiceField(
        choices=ROUTE_CHOICES,
        initial=Complaint.AssignmentRoute.AC,
        required=False,
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_dc_route"}),
        label="Workflow Route",
    )
    ac = forms.ChoiceField(
        choices=[],
        required=False,
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_dc_ac"}),
        label="Supervising Assistant Commissioner Office",
    )
    tehsildar = forms.ModelChoiceField(
        queryset=User.objects.none(),
        required=False,
        empty_label="— Select Tehsildar —",
        widget=forms.Select(attrs={"class": "auth-input", "id": "id_dc_tehsildar"}),
        label="Assigned Tehsildar",
    )
    assignment_instructions = forms.CharField(
        max_length=2000,
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Enter assignment instructions or executive directives...",
                "id": "id_dc_instructions",
            }
        ),
        label="Assignment Instructions",
    )
    reassignment_reason = forms.CharField(
        max_length=2000,
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "State the reason for transferring this complaint to a different office...",
                "id": "id_dc_reassign_reason",
            }
        ),
        label="Reassignment Reason",
    )
    confirm_reassignment = forms.BooleanField(
        required=False,
        widget=forms.CheckboxInput(attrs={"id": "id_confirm_reassign"}),
        label="Confirm Reassignment",
    )

    def __init__(self, *args, complaint=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.complaint = complaint
        from .models import AssistantCommissioner, Tehsil
        try:
            active_acs = list(AssistantCommissioner.objects.filter(is_active=True).order_by("name"))
            if active_acs:
                self.fields["ac"].choices = [("", "— Select AC Office —")] + [(ac.name, f"AC {ac.name}") for ac in active_acs]
            else:
                self.fields["ac"].choices = [
                    ("Mirpur", "AC Mirpur"),
                    ("Dadyal", "AC Dadyal"),
                    ("Islamgarh", "AC Islamgarh"),
                ]
        except Exception:
            self.fields["ac"].choices = [
                ("Mirpur", "AC Mirpur"),
                ("Dadyal", "AC Dadyal"),
                ("Islamgarh", "AC Islamgarh"),
            ]

        t_qs = User.objects.filter(role=User.Role.TEHSILDAR, is_active=True, is_archived=False).order_by("full_name")
        self.fields["tehsildar"].queryset = t_qs

    def clean(self):
        cleaned_data = super().clean()
        route = cleaned_data.get("route")
        ac = cleaned_data.get("ac")
        tehsildar = cleaned_data.get("tehsildar")

        raw_instr = cleaned_data.get("assignment_instructions") or ""
        if not raw_instr.strip() and self.is_bound:
            raw_instr = self.data.get("instructions") or self.data.get("assignment_note") or ""
            if len(raw_instr) > 2000:
                self.add_error("assignment_instructions", "Assignment instructions must be 2,000 characters or fewer.")
        cleaned_data["assignment_instructions"] = raw_instr.replace("\r\n", "\n").replace("\r", "\n").strip()
        cleaned_data["reassignment_reason"] = (
            (cleaned_data.get("reassignment_reason") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        )

        # Infer route if not explicitly set
        if not route:
            if tehsildar and not ac:
                route = Complaint.AssignmentRoute.DIRECT
            else:
                route = Complaint.AssignmentRoute.AC
            cleaned_data["route"] = route

        if route == Complaint.AssignmentRoute.DIRECT:
            if not tehsildar:
                raise ValidationError({"tehsildar": "Please select an active Tehsildar for direct assignment."})
            if self.complaint:
                tehsil_name = self.complaint.tehsil_ref.name if self.complaint.tehsil_ref else self.complaint.tehsil
                if tehsil_name and tehsildar.tehsil and tehsildar.tehsil != tehsil_name:
                    raise ValidationError({
                        "tehsildar": f"Invalid assignment: Tehsildar '{tehsildar.full_name}' belongs to Tehsil '{tehsildar.tehsil}', but this complaint is for Tehsil '{tehsil_name}'. Direct assignments must strictly adhere to administrative boundaries."
                    })
        else:
            if not ac:
                raise ValidationError({"ac": "Please select an Assistant Commissioner office."})

        return cleaned_data


class DCRejectComplaintForm(forms.Form):
    """Form for Deputy Commissioner to reject / close an active complaint."""

    citizen_reason = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Provide clear explanation to the citizen regarding why this complaint is being closed...",
                "id": "id_reject_citizen_reason",
            }
        ),
        required=True,
        label="Explanation for Citizen",
    )
    internal_notes = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 2,
                "placeholder": "Internal remarks for administrative record (confidential)...",
                "id": "id_reject_internal_notes",
            }
        ),
        required=False,
        label="Internal Administrative Remarks",
    )
    confirm_rejection = forms.BooleanField(
        required=True,
        widget=forms.CheckboxInput(attrs={"id": "id_confirm_rejection"}),
        label="I confirm closing this complaint without resolution",
    )


class TehsildarProgressUpdateForm(forms.Form):
    """Form for Tehsildar to record dated progress updates."""

    notes = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Enter dated progress update regarding ongoing inquiry, site visits, or applicant contact...",
                "id": "id_progress_notes",
            }
        ),
        min_length=5,
        required=True,
        label="Progress Update Notes",
    )


class ACReviewReportForm(forms.Form):
    """Form for AC to review Tehsildar's report and either approve and forward to DC or return for further action."""

    ACTION_CHOICES = [
        ("approve_forward", "Approve and Forward to DC"),
        ("return_tehsildar", "Return for Further Action"),
    ]

    action = forms.ChoiceField(
        choices=ACTION_CHOICES,
        required=True,
        widget=forms.HiddenInput(),
    )
    remarks = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Enter review remarks (mandatory when returning for further action)...",
                "id": "id_ac_remarks",
            }
        ),
        required=False,
        label="AC Review Remarks",
    )

    def clean(self):
        cleaned_data = super().clean()
        action = cleaned_data.get("action")
        remarks = (cleaned_data.get("remarks") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        cleaned_data["remarks"] = remarks
        if action == "return_tehsildar" and not remarks:
            raise ValidationError({"remarks": "Remarks explaining what further action is needed are mandatory when returning a complaint."})
        return cleaned_data


class DCReviewReportForm(forms.Form):
    """Form for DC to review report and either mark as officially resolved or return for action/corrections."""

    ACTION_CHOICES = [
        ("resolve", "Mark as Officially Resolved"),
        ("return_ac", "Return to AC for Further Action"),
        ("return_tehsildar", "Return to Tehsildar for Further Action"),
    ]

    action = forms.ChoiceField(
        choices=ACTION_CHOICES,
        required=True,
        widget=forms.HiddenInput(),
    )
    remarks = forms.CharField(
        widget=forms.Textarea(
            attrs={
                "class": "auth-input",
                "rows": 3,
                "placeholder": "Enter decision remarks (mandatory when returning for action/corrections)...",
                "id": "id_dc_remarks",
            }
        ),
        required=False,
        label="DC Decision Remarks",
    )

    def clean(self):
        cleaned_data = super().clean()
        action = cleaned_data.get("action")
        remarks = (cleaned_data.get("remarks") or "").replace("\r\n", "\n").replace("\r", "\n").strip()
        cleaned_data["remarks"] = remarks
        if action == "return_ac" and not remarks:
            raise ValidationError({
                "remarks": (
                    "Returning a complaint to the Assistant Commissioner requires mandatory directives/remarks "
                    "explaining what further action or corrections are needed."
                )
            })
        if action == "return_tehsildar" and not remarks:
            raise ValidationError({
                "remarks": (
                    "Remarks explaining what further action or corrections are needed are mandatory "
                    "when returning a complaint to the Tehsildar."
                )
            })
        return cleaned_data
