"""Fail-closed cryptographic helpers for TOTP secret encryption and Citizen Email OTP HMAC digests."""

from __future__ import annotations

import hashlib
import hmac
import re

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django_otp.util import hex_validator

ENCRYPTED_TOTP_PREFIX = "fernet:v1:"
_OTP_SIX_DIGIT_RE = re.compile(r"^[0-9]{6}$")


class OTPEncryptionError(ImproperlyConfigured):
    """Base fail-closed error raised when authenticator secret encryption/decryption fails."""


class OTPMissingEncryptionKeyError(OTPEncryptionError):
    """Raised when OTP_ENCRYPTION_KEY is missing or empty."""


class OTPInvalidEncryptionKeyError(OTPEncryptionError):
    """Raised when OTP_ENCRYPTION_KEY is not a valid Fernet key."""


class OTPDecryptionFailedError(OTPEncryptionError):
    """Raised when an encrypted TOTP secret cannot be decrypted or authenticated."""


class OTPHashKeyError(ImproperlyConfigured):
    """Raised when OTP_EMAIL_HASH_KEY is missing or invalid."""


def is_valid_fernet_key(raw_key: str) -> bool:
    """Return True if raw_key is a valid URL-safe base64 32-byte Fernet key."""
    candidate = str(raw_key or "").strip()
    if not candidate:
        return False
    try:
        Fernet(candidate.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return False
    return True


def _get_fernet() -> Fernet:
    """Build a Fernet instance strictly from settings.OTP_ENCRYPTION_KEY, failing closed if absent/invalid."""
    raw_key = str(getattr(settings, "OTP_ENCRYPTION_KEY", "") or "").strip()
    if not raw_key:
        raise OTPMissingEncryptionKeyError(
            "OTP_ENCRYPTION_KEY must be configured before creating or accessing TOTP secrets."
        )
    try:
        return Fernet(raw_key.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise OTPInvalidEncryptionKeyError(
            "OTP_ENCRYPTION_KEY is not a valid 32-byte URL-safe base64 Fernet key."
        ) from exc


def is_encrypted_totp_payload(value: str) -> bool:
    """Return True if value matches the authenticated ciphertext envelope format."""
    if not isinstance(value, str) or not value.startswith(ENCRYPTED_TOTP_PREFIX):
        return False
    token = value[len(ENCRYPTED_TOTP_PREFIX) :]
    return bool(token and token.isascii())


def encrypt_totp_secret(hex_secret: str) -> str:
    """Validate hex TOTP secret and encrypt it via Fernet before database persistence."""
    cleaned_hex = str(hex_secret or "").strip()
    hex_validator()(cleaned_hex)
    fernet = _get_fernet()
    token = fernet.encrypt(cleaned_hex.encode("ascii")).decode("ascii")
    return f"{ENCRYPTED_TOTP_PREFIX}{token}"


def decrypt_totp_secret(encrypted_value: str) -> str:
    """Decrypt and authenticate an encrypted TOTP secret envelope, failing closed on any error."""
    if not is_encrypted_totp_payload(encrypted_value):
        raise OTPDecryptionFailedError(
            "Stored TOTP secret is missing a valid encrypted envelope."
        )
    fernet = _get_fernet()
    token_bytes = encrypted_value[len(ENCRYPTED_TOTP_PREFIX) :].encode("ascii")
    try:
        plaintext_bytes = fernet.decrypt(token_bytes)
        plaintext_hex = plaintext_bytes.decode("ascii")
    except (InvalidToken, UnicodeDecodeError) as exc:
        raise OTPDecryptionFailedError(
            "Failed to decrypt TOTP secret with the configured OTP_ENCRYPTION_KEY."
        ) from exc

    try:
        hex_validator()(plaintext_hex)
    except ValidationError as exc:
        raise OTPDecryptionFailedError(
            "Decrypted TOTP secret failed hex key validation."
        ) from exc
    return plaintext_hex


def _get_email_otp_hmac_key() -> bytes:
    """Return the HMAC key bytes from settings.OTP_EMAIL_HASH_KEY, failing closed if missing."""
    raw_key = str(getattr(settings, "OTP_EMAIL_HASH_KEY", "") or "").strip()
    if not raw_key:
        raise OTPHashKeyError(
            "OTP_EMAIL_HASH_KEY must be configured before issuing or verifying Citizen Email OTP challenges."
        )
    return raw_key.encode("utf-8")


def compute_citizen_email_otp_digest(raw_code: str, *, user_id: int, salt: str) -> str:
    """Compute a domain-separated, salted HMAC-SHA256 digest for a 6-digit citizen login OTP."""
    cleaned_code = str(raw_code or "").strip()
    if not _OTP_SIX_DIGIT_RE.match(cleaned_code):
        raise ValidationError("Citizen login OTP must be exactly 6 numeric digits.")
    cleaned_salt = str(salt or "").strip()
    if not cleaned_salt or len(cleaned_salt) < 16:
        raise ValidationError("A per-challenge salt is required to digest an email OTP.")
    if not user_id:
        raise ValidationError("A persisted user ID is required to digest an email OTP.")

    key_bytes = _get_email_otp_hmac_key()
    payload = f"mirpur-citizen-login-otp:v1:{int(user_id)}:{cleaned_salt}:{cleaned_code}".encode("utf-8")
    return hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()


def verify_citizen_email_otp_digest(
    raw_code: str,
    *,
    user_id: int,
    salt: str,
    expected_digest: str,
) -> bool:
    """Constant-time verification of a 6-digit citizen email OTP against its stored HMAC digest."""
    cleaned_code = str(raw_code or "").strip()
    if not _OTP_SIX_DIGIT_RE.match(cleaned_code):
        return False
    if not expected_digest or len(expected_digest) != 64:
        return False
    computed = compute_citizen_email_otp_digest(
        cleaned_code,
        user_id=user_id,
        salt=salt,
    )
    return hmac.compare_digest(computed, expected_digest)

