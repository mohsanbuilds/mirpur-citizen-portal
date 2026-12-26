"""Private file storage for confidential uploads.

Complaint attachments, investigation evidence, and Overseas NICOP verification
documents are stored under ``settings.PRIVATE_MEDIA_ROOT`` (outside
``MEDIA_ROOT``). Their public URL is ``settings.PRIVATE_MEDIA_URL``
(``/protected-files/...``), which is routed to a Django view enforcing strict
object-level permissions. No web-server alias should ever point at this directory.
"""

import hashlib
import io
import os
import re
import uuid
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.files.base import ContentFile
from django.core.files.storage import FileSystemStorage
from django.utils import timezone
from django.utils.functional import cached_property
from PIL import Image, ImageOps, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PyPdfError
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject

OVERSEAS_NICOP_UPLOAD_PREFIX = "overseas_nicop_docs"
PROFILE_PICTURE_UPLOAD_PREFIX = "profile_pictures"
NICOP_IMAGE_MAX_BYTES = 5 * 1024 * 1024  # 5 MB per separate front/back image
NICOP_PDF_MAX_BYTES = 10 * 1024 * 1024   # 10 MB for combined front+back PDF
NICOP_IMAGE_MIN_BYTES = 64
NICOP_PDF_MIN_BYTES = 64
NICOP_MAX_IMAGE_WIDTH = 8000
NICOP_MAX_IMAGE_HEIGHT = 8000
NICOP_MAX_IMAGE_PIXELS = 25_000_000
PROFILE_PICTURE_MAX_BYTES = 5 * 1024 * 1024
PROFILE_PICTURE_MIN_BYTES = 64
PROFILE_PICTURE_MAX_WIDTH = 4096
PROFILE_PICTURE_MAX_HEIGHT = 4096
PROFILE_PICTURE_MAX_PIXELS = 16_000_000
EVIDENCE_UPLOAD_MAX_BYTES = 5 * 1024 * 1024
EVIDENCE_UPLOAD_MIN_BYTES = 64
EVIDENCE_PDF_MAX_PAGES = 200
NICOP_PDF_MAX_PAGES = 10
NICOP_PDF_MAX_INSPECTED_OBJECTS = 5000

_SAFE_BASENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ALLOWED_IMAGE_CONTENT_TYPES = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
}
_PDF_ACTIVE_CONTENT_RE = re.compile(
    rb"/(?:JavaScript|JS|Launch|RichMedia|EmbeddedFile)\b"
)
_PDF_ENCRYPT_RE = re.compile(rb"/Encrypt\b")
_PDF_FORBIDDEN_KEYS = {
    "/JavaScript",
    "/JS",
    "/Launch",
    "/OpenAction",
    "/AA",
    "/RichMedia",
    "/EmbeddedFiles",
    "/EmbeddedFile",
    "/SubmitForm",
    "/ImportData",
    "/GoToR",
    "/GoToE",
    "/Sound",
    "/Movie",
    "/XFA",
}
_PDF_FORBIDDEN_ACTIONS = {
    "/JavaScript",
    "/Launch",
    "/SubmitForm",
    "/ImportData",
    "/RichMediaExecute",
    "/GoToR",
    "/GoToE",
    "/Sound",
    "/Movie",
}


class PrivateMediaStorage(FileSystemStorage):
    """FileSystemStorage rooted at PRIVATE_MEDIA_ROOT and served only via Django views."""

    @cached_property
    def base_location(self):
        return self._value_or_setting(self._location, settings.PRIVATE_MEDIA_ROOT)

    @cached_property
    def base_url(self):
        url = self._value_or_setting(self._base_url, settings.PRIVATE_MEDIA_URL)
        if url and not url.endswith("/"):
            url += "/"
        return url

    def _clear_cached_properties(self, setting, **kwargs):
        super()._clear_cached_properties(setting, **kwargs)
        if setting == "PRIVATE_MEDIA_ROOT":
            self.__dict__.pop("base_location", None)
            self.__dict__.pop("location", None)
        elif setting == "PRIVATE_MEDIA_URL":
            self.__dict__.pop("base_url", None)


private_storage = PrivateMediaStorage()


def get_private_storage():
    """Callable used by FileField(storage=...) so migrations reference a stable path."""
    return private_storage


def sanitize_original_filename(raw_name: str) -> str:
    """Return a display-safe basename without path separators or control characters."""
    base = os.path.basename(str(raw_name or "").replace("\\", "/")).strip()
    cleaned = _SAFE_BASENAME_RE.sub("_", base).strip("._")
    return (cleaned or "nicop_document")[:255]


def overseas_nicop_upload_path(instance, filename: str) -> str:
    """Generate a UUID-based storage path under overseas_nicop_docs/YYYY/MM/<uuid>.<ext>.

    Never uses the user-supplied filename for physical storage on disk.
    """
    verified_ct = (getattr(instance, "verified_content_type", "") or "").strip().lower()
    if verified_ct in _ALLOWED_IMAGE_CONTENT_TYPES:
        ext = _ALLOWED_IMAGE_CONTENT_TYPES[verified_ct]
    elif verified_ct == "application/pdf":
        ext = ".pdf"
    else:
        raw_ext = os.path.splitext(str(filename or ""))[1].lower()
        if raw_ext == ".jpeg":
            raw_ext = ".jpg"
        if raw_ext not in (".jpg", ".png", ".pdf"):
            raise ValidationError("Unsupported NICOP document extension for private storage.")
        ext = raw_ext
    now = timezone.now()
    return f"{OVERSEAS_NICOP_UPLOAD_PREFIX}/{now:%Y/%m}/{uuid.uuid4().hex}{ext}"


def _resolve_private_subpath(
    relative_name: str,
    *,
    required_prefix: str,
    invalid_msg: str,
    prefix_msg: str,
) -> Path:
    """Resolve and validate a private storage path strictly inside PRIVATE_MEDIA_ROOT."""
    raw = str(relative_name or "").replace("\\", "/").strip()
    if not raw or "\x00" in raw or raw.startswith("/") or ":" in raw.split("/")[0]:
        raise ValidationError(invalid_msg)
    parts = [part for part in raw.split("/") if part != ""]
    if any(part in (".", "..") for part in parts):
        raise ValidationError(f"Path traversal is not permitted under {required_prefix}/.")
    normalized = "/".join(parts)
    if not normalized.startswith(f"{required_prefix}/"):
        raise ValidationError(prefix_msg)

    private_root = Path(settings.PRIVATE_MEDIA_ROOT).resolve()
    candidate = (private_root / normalized).resolve()
    if candidate == private_root or not candidate.is_relative_to(private_root):
        raise ValidationError("Resolved path escapes PRIVATE_MEDIA_ROOT.")
    return candidate


def _open_private_subpath(field_file, *, resolver, missing_msg: str):
    """Open a private FileField strictly from PRIVATE_MEDIA_ROOT with no MEDIA_ROOT fallback."""
    if not field_file or not getattr(field_file, "name", ""):
        raise FileNotFoundError(missing_msg)
    resolver(field_file.name)
    storage = field_file.storage
    if not storage.exists(field_file.name):
        raise FileNotFoundError(missing_msg)
    return storage.open(field_file.name, "rb")


def profile_picture_upload_path(instance, filename: str) -> str:
    """Generate a UUID-based private storage path under profile_pictures/<uuid>.<ext>."""
    raw_ext = os.path.splitext(str(filename or ""))[1].lower()
    if raw_ext == ".jpeg":
        raw_ext = ".jpg"
    if raw_ext not in (".jpg", ".png"):
        raise ValidationError("Unsupported profile picture format. Only JPG, JPEG, and PNG are allowed.")
    return f"{PROFILE_PICTURE_UPLOAD_PREFIX}/{uuid.uuid4().hex}{raw_ext}"


def resolve_private_profile_picture_path(relative_name: str) -> Path:
    """Resolve and validate a profile picture path strictly inside PRIVATE_MEDIA_ROOT."""
    return _resolve_private_subpath(
        relative_name,
        required_prefix=PROFILE_PICTURE_UPLOAD_PREFIX,
        invalid_msg="Invalid private profile picture path.",
        prefix_msg="Profile pictures must be stored inside profile_pictures/.",
    )


def open_private_profile_picture(field_file):
    """Open a citizen profile picture strictly from PRIVATE_MEDIA_ROOT."""
    return _open_private_subpath(
        field_file,
        resolver=resolve_private_profile_picture_path,
        missing_msg="Profile picture file not found in private storage.",
    )


def has_stored_profile_picture(user) -> bool:
    """Safely return True only when user's profile_picture resolves privately and exists in storage."""
    pic = getattr(user, "profile_picture", None)
    name = getattr(pic, "name", "") or ""
    if not name:
        return False
    try:
        resolve_private_profile_picture_path(name)
        return bool(pic.storage.exists(name))
    except Exception:
        return False


def safe_delete_private_profile_picture(storage, relative_name: str) -> bool:
    """Safely delete an old private profile picture after commit without raising if already missing."""
    name = str(relative_name or "").strip()
    if not name:
        return False
    try:
        resolve_private_profile_picture_path(name)
        if storage.exists(name):
            storage.delete(name)
            return True
    except Exception:
        return False
    return False


def collect_private_file_audit() -> dict[str, dict[str, int]]:
    """Return aggregate existence/missing counts across all private FileField/ImageField models (no PII)."""
    from .models import Complaint, InvestigationReport, OverseasVerificationDocument, User

    specs = (
        (
            "User.profile_picture",
            User.objects.exclude(profile_picture="").exclude(profile_picture__isnull=True),
            "profile_picture",
        ),
        (
            "Complaint.attachment",
            Complaint.objects.exclude(attachment="").exclude(attachment__isnull=True),
            "attachment",
        ),
        (
            "InvestigationReport.attachment",
            InvestigationReport.objects.exclude(attachment="").exclude(attachment__isnull=True),
            "attachment",
        ),
        (
            "OverseasVerificationDocument.file",
            OverseasVerificationDocument.objects.exclude(file="").exclude(file__isnull=True),
            "file",
        ),
    )

    public_root = Path(settings.MEDIA_ROOT).resolve()
    summary: dict[str, dict[str, int]] = {}
    for label, qs, field_name in specs:
        referenced = 0
        existing = 0
        missing = 0
        in_public = 0
        for obj in qs.only("id", field_name):
            field_file = getattr(obj, field_name)
            name = getattr(field_file, "name", "") or ""
            if not name:
                continue
            referenced += 1
            try:
                exists_priv = bool(field_file.storage.exists(name))
            except Exception:
                exists_priv = False
            if exists_priv:
                existing += 1
            else:
                missing += 1
                try:
                    candidate = (public_root / name).resolve()
                    if candidate.is_relative_to(public_root) and candidate.is_file():
                        in_public += 1
                except Exception:
                    pass
        summary[label] = {
            "referenced": referenced,
            "existing_in_private_storage": existing,
            "missing": missing,
            "present_in_public_media_root": in_public,
        }
    return summary


def resolve_private_nicop_path(relative_name: str) -> Path:
    """Resolve and validate a NICOP document path strictly inside PRIVATE_MEDIA_ROOT.

    Rejects traversal segments, absolute paths, non-NICOP prefixes, and symlinks/escapes.
    Never falls back to MEDIA_ROOT.
    """
    return _resolve_private_subpath(
        relative_name,
        required_prefix=OVERSEAS_NICOP_UPLOAD_PREFIX,
        invalid_msg="Invalid private NICOP document path.",
        prefix_msg="NICOP documents must be stored inside overseas_nicop_docs/.",
    )


def open_private_nicop_file(field_file):
    """Open a stored NICOP FileField strictly from PRIVATE_MEDIA_ROOT with no MEDIA_ROOT fallback."""
    return _open_private_subpath(
        field_file,
        resolver=resolve_private_nicop_path,
        missing_msg="NICOP document file not found in private storage.",
    )


def compute_sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest for byte content."""
    return hashlib.sha256(data).hexdigest()


def assert_distinct_nicop_checksums(front_checksum: str, back_checksum: str) -> None:
    """Reject identical front and back NICOP uploads based on SHA-256 checksum."""
    if front_checksum and back_checksum and front_checksum == back_checksum:
        raise ValidationError(
            "NICOP front and back files are identical. Please upload distinct front and back images."
        )


def _read_bounded_upload(uploaded_file, max_bytes: int, min_bytes: int, label: str) -> bytes:
    """Read uploaded bytes safely with strict upper and lower size bounds."""
    if uploaded_file is None:
        raise ValidationError(f"{label} file is required.")
    declared_size = getattr(uploaded_file, "size", None)
    if declared_size is not None and declared_size > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        raise ValidationError(f"{label} file size must not exceed {max_mb} MB.")

    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)
    raw_bytes = uploaded_file.read(max_bytes + 1)
    if hasattr(uploaded_file, "seek"):
        uploaded_file.seek(0)

    if len(raw_bytes) > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        raise ValidationError(f"{label} file size must not exceed {max_mb} MB.")
    if len(raw_bytes) < min_bytes:
        raise ValidationError(f"{label} file is empty or too small to be a valid document.")
    return raw_bytes


def _sanitize_image_bytes(
    raw_bytes: bytes,
    *,
    allowed_formats: tuple[str, ...],
    max_width: int,
    max_height: int,
    max_pixels: int,
    max_bytes: int,
    format_error_msg: str,
    dimension_error_msg: str,
    invalid_error_msg: str,
    size_error_msg: str,
) -> tuple[bytes, str, str, int, int]:
    """Validate image payload with Pillow, re-encode cleanly, and strip EXIF/metadata."""
    prev_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        try:
            with Image.open(io.BytesIO(raw_bytes)) as probe_img:
                img_format = (probe_img.format or "").upper()
                width, height = probe_img.size
                if img_format not in allowed_formats:
                    raise ValidationError(format_error_msg)
                if (
                    width <= 0
                    or height <= 0
                    or width > max_width
                    or height > max_height
                    or (width * height) > max_pixels
                ):
                    raise ValidationError(dimension_error_msg)
                probe_img.verify()

            with Image.open(io.BytesIO(raw_bytes)) as clean_src:
                clean_src.load()
                oriented = ImageOps.exif_transpose(clean_src)
                oriented.info.clear()
                out_buffer = io.BytesIO()
                if img_format == "JPEG":
                    if oriented.mode != "RGB":
                        oriented = oriented.convert("RGB")
                    oriented.save(out_buffer, format="JPEG", quality=92, optimize=True)
                    verified_ct = "image/jpeg"
                    ext = ".jpg"
                else:
                    if oriented.mode not in ("RGB", "RGBA"):
                        oriented = oriented.convert("RGBA" if "A" in oriented.getbands() else "RGB")
                    oriented.save(out_buffer, format="PNG", optimize=True)
                    verified_ct = "image/png"
                    ext = ".png"
                sanitized_width, sanitized_height = oriented.size
        except Image.DecompressionBombError as exc:
            raise ValidationError("Image exceeds safe decompression limits.") from exc
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
            raise ValidationError(invalid_error_msg) from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max_pixels

    sanitized_bytes = out_buffer.getvalue()
    if len(sanitized_bytes) > max_bytes:
        raise ValidationError(size_error_msg)
    return sanitized_bytes, verified_ct, ext, sanitized_width, sanitized_height


def _resolve_expected_image_format(
    uploaded_file,
    *,
    invalid_ext_msg: str = "Invalid file extension. Only JPG, JPEG, and PNG images are allowed.",
    mismatch_jpeg_msg: str = "File extension does not match image content. Expected a valid JPG or JPEG image.",
    mismatch_png_msg: str = "File extension does not match image content. Expected a valid PNG image.",
) -> str:
    """Validate uploaded filename extension is .jpg/.jpeg/.png and return expected Pillow format."""
    raw_name = str(getattr(uploaded_file, "name", "") or "").strip()
    raw_ext = os.path.splitext(raw_name.replace("\\", "/"))[1].lower()
    if raw_ext in (".jpg", ".jpeg"):
        return "JPEG"
    if raw_ext == ".png":
        return "PNG"
    raise ValidationError(invalid_ext_msg)


def _assert_matching_image_magic_bytes(
    raw_bytes: bytes,
    *,
    expected_format: str,
    mismatch_jpeg_msg: str = "File extension does not match image content. Expected a valid JPG or JPEG image.",
    mismatch_png_msg: str = "File extension does not match image content. Expected a valid PNG image.",
) -> None:
    """Ensure leading file magic bytes agree with the declared JPG/JPEG/PNG format."""
    is_jpeg_magic = raw_bytes.startswith(b"\xff\xd8\xff")
    is_png_magic = raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    if expected_format == "JPEG" and not is_jpeg_magic:
        raise ValidationError(mismatch_jpeg_msg)
    if expected_format == "PNG" and not is_png_magic:
        raise ValidationError(mismatch_png_msg)


def validate_and_sanitize_profile_picture(uploaded_file) -> ContentFile:
    """Validate a citizen profile picture (JPG, JPEG, or PNG), strip EXIF metadata, and rename via UUID."""
    expected_format = _resolve_expected_image_format(uploaded_file)

    raw_bytes = _read_bounded_upload(
        uploaded_file,
        max_bytes=PROFILE_PICTURE_MAX_BYTES,
        min_bytes=PROFILE_PICTURE_MIN_BYTES,
        label="Profile picture",
    )

    _assert_matching_image_magic_bytes(raw_bytes, expected_format=expected_format)

    sanitized_bytes, _ct, ext, _w, _h = _sanitize_image_bytes(
        raw_bytes,
        allowed_formats=(expected_format,),
        max_width=PROFILE_PICTURE_MAX_WIDTH,
        max_height=PROFILE_PICTURE_MAX_HEIGHT,
        max_pixels=PROFILE_PICTURE_MAX_PIXELS,
        max_bytes=PROFILE_PICTURE_MAX_BYTES,
        format_error_msg="Only JPG, JPEG, and PNG profile pictures are accepted.",
        dimension_error_msg="Profile picture dimensions exceed allowed limits (maximum 4096x4096 pixels / 16 MP).",
        invalid_error_msg="Uploaded file is not a valid or readable JPG, JPEG, or PNG image.",
        size_error_msg="Image file size must not exceed 5MB.",
    )
    return ContentFile(sanitized_bytes, name=f"{uuid.uuid4().hex}{ext}")


def validate_private_evidence_upload(uploaded_file, *, label: str = "Attachment") -> ContentFile:
    """Validate genuine JPG, JPEG, PNG, or PDF content while preserving original evidence bytes.

    Uses Pillow for image verification and pypdf for PDF structure inspection, then assigns
    a UUID filename while keeping the original sanitized filename in ``original_filename``.
    Format validation does not guarantee files are malware-free.
    """
    raw_bytes = _read_bounded_upload(
        uploaded_file,
        max_bytes=EVIDENCE_UPLOAD_MAX_BYTES,
        min_bytes=EVIDENCE_UPLOAD_MIN_BYTES,
        label=label,
    )

    is_jpeg_magic = raw_bytes.startswith(b"\xff\xd8\xff")
    is_png_magic = raw_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    is_pdf_magic = bool(re.match(rb"^%PDF-[12]\.\d", raw_bytes[:16]))

    if is_jpeg_magic or is_png_magic:
        expected_format = "JPEG" if is_jpeg_magic else "PNG"
        prev_max_pixels = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = NICOP_MAX_IMAGE_PIXELS
        try:
            try:
                with Image.open(io.BytesIO(raw_bytes)) as probe_img:
                    img_format = (probe_img.format or "").upper()
                    width, height = probe_img.size
                    if img_format != expected_format or img_format not in ("JPEG", "PNG"):
                        raise ValidationError("Only genuine JPG, JPEG, PNG, and PDF files are allowed.")
                    if (
                        width <= 0
                        or height <= 0
                        or width > NICOP_MAX_IMAGE_WIDTH
                        or height > NICOP_MAX_IMAGE_HEIGHT
                        or (width * height) > NICOP_MAX_IMAGE_PIXELS
                    ):
                        raise ValidationError("Image dimensions exceed allowed limits (maximum 8000x8000 pixels / 25 MP).")
                    probe_img.verify()

                with Image.open(io.BytesIO(raw_bytes)) as clean_img:
                    clean_img.load()
            except Image.DecompressionBombError as exc:
                raise ValidationError("Image exceeds safe decompression limits.") from exc
            except ValidationError:
                raise
            except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
                raise ValidationError("Uploaded file is not a valid or readable JPG, JPEG, or PNG image.") from exc
        finally:
            Image.MAX_IMAGE_PIXELS = prev_max_pixels
        ext = ".jpg" if expected_format == "JPEG" else ".png"
    elif is_pdf_magic:
        if b"%%EOF" not in raw_bytes[-2048:]:
            raise ValidationError("Uploaded PDF appears truncated or structurally invalid.")
        if _PDF_ENCRYPT_RE.search(raw_bytes):
            raise ValidationError("Encrypted or password-protected PDF files are not allowed.")
        if _PDF_ACTIVE_CONTENT_RE.search(raw_bytes):
            raise ValidationError("PDF documents containing active scripts or embedded files are not allowed.")
        try:
            reader = PdfReader(io.BytesIO(raw_bytes), strict=True)
            if reader.is_encrypted:
                raise ValidationError("Encrypted or password-protected PDF files are not allowed.")
            page_count = len(reader.pages)
            if page_count < 1 or page_count > EVIDENCE_PDF_MAX_PAGES:
                raise ValidationError(
                    f"PDF document must contain between 1 and {EVIDENCE_PDF_MAX_PAGES} pages."
                )
            for page in reader.pages:
                page.get_contents()
            _inspect_pdf_object_graph(reader)
        except ValidationError:
            raise
        except (PyPdfError, OSError, ValueError, TypeError, RecursionError) as exc:
            raise ValidationError("Uploaded PDF is malformed or could not be safely parsed.") from exc
        ext = ".pdf"
    else:
        raise ValidationError("Invalid file format. Only genuine JPG, JPEG, PNG, and PDF files are allowed.")

    safe_original = sanitize_original_filename(getattr(uploaded_file, "name", f"attachment{ext}"))
    validated = ContentFile(raw_bytes, name=f"{uuid.uuid4().hex}{ext}")
    validated.original_filename = safe_original
    return validated


def validate_and_sanitize_nicop_image(uploaded_file) -> dict:
    """Validate a NICOP JPEG/PNG image with Pillow, enforce extension match, and strip EXIF metadata.

    Does not trust client-supplied Content-Type headers. Re-encodes image bytes cleanly
    into a fresh ContentFile with a UUID filename.
    """
    expected_format = _resolve_expected_image_format(uploaded_file)

    raw_bytes = _read_bounded_upload(
        uploaded_file,
        max_bytes=NICOP_IMAGE_MAX_BYTES,
        min_bytes=NICOP_IMAGE_MIN_BYTES,
        label="NICOP image",
    )

    _assert_matching_image_magic_bytes(raw_bytes, expected_format=expected_format)

    sanitized_bytes, verified_ct, ext, sanitized_width, sanitized_height = _sanitize_image_bytes(
        raw_bytes,
        allowed_formats=(expected_format,),
        max_width=NICOP_MAX_IMAGE_WIDTH,
        max_height=NICOP_MAX_IMAGE_HEIGHT,
        max_pixels=NICOP_MAX_IMAGE_PIXELS,
        max_bytes=NICOP_IMAGE_MAX_BYTES,
        format_error_msg="Only JPEG and PNG NICOP images are accepted.",
        dimension_error_msg="Image dimensions exceed allowed limits (maximum 8000x8000 pixels / 25 MP).",
        invalid_error_msg="Uploaded file is not a valid or readable JPEG/PNG image.",
        size_error_msg="Sanitized NICOP image exceeds the 5 MB size limit.",
    )

    checksum = compute_sha256_hex(sanitized_bytes)
    safe_original = sanitize_original_filename(getattr(uploaded_file, "name", f"nicop{ext}"))
    return {
        "file": ContentFile(sanitized_bytes, name=f"{uuid.uuid4().hex}{ext}"),
        "original_filename": safe_original,
        "verified_content_type": verified_ct,
        "file_size": len(sanitized_bytes),
        "sha256_checksum": checksum,
        "extension": ext,
        "width": sanitized_width,
        "height": sanitized_height,
    }


def _inspect_pdf_object_graph(reader: PdfReader) -> None:
    """Walk parsed PDF objects (including decompressed object streams) to reject unsafe actions."""
    visited_refs: set[tuple[int, int]] = set()
    stack: list[object] = [reader.trailer]
    for page in reader.pages:
        stack.append(page)
    inspected = 0

    while stack:
        current = stack.pop()
        if isinstance(current, IndirectObject):
            ref_key = (current.idnum, current.generation)
            if ref_key in visited_refs:
                continue
            visited_refs.add(ref_key)
            current = current.get_object()

        inspected += 1
        if inspected > NICOP_PDF_MAX_INSPECTED_OBJECTS:
            raise ValidationError("PDF document structure exceeds safe object complexity limits.")

        if isinstance(current, DictionaryObject):
            raw_type = str(current.get("/Type", ""))
            if raw_type == "/Filespec" or raw_type == "/EmbeddedFile":
                raise ValidationError("PDF documents containing embedded files are not allowed.")
            raw_subtype = str(current.get("/S", ""))
            if raw_subtype in _PDF_FORBIDDEN_ACTIONS:
                raise ValidationError("PDF documents containing active actions or scripts are not allowed.")
            for key, val in current.items():
                key_str = str(key)
                if key_str in _PDF_FORBIDDEN_KEYS:
                    raise ValidationError(
                        "PDF documents containing scripts, actions, or embedded files are not allowed."
                    )
                if key_str == "/Parent":
                    continue
                if isinstance(val, (IndirectObject, DictionaryObject, ArrayObject)):
                    stack.append(val)
        elif isinstance(current, ArrayObject):
            for item in current:
                if isinstance(item, (IndirectObject, DictionaryObject, ArrayObject)):
                    stack.append(item)


def validate_nicop_combined_pdf(uploaded_file) -> dict:
    """Validate combined NICOP PDF structure using pypdf and reject encryption/active content.

    Inspects parsed PDF catalog, pages, content streams, and decompressed object streams
    via ``pypdf.PdfReader(strict=True)`` in addition to header/trailer checks.
    Note: Structural parsing validates PDF structure and active-content rules, and does
    NOT perform external antivirus scanning or guarantee a file is malware-free.
    """
    raw_name = str(getattr(uploaded_file, "name", "") or "").strip()
    raw_ext = os.path.splitext(raw_name.replace("\\", "/"))[1].lower()
    if raw_ext != ".pdf":
        raise ValidationError("Invalid file extension. Combined NICOP upload must be a .pdf file.")

    raw_bytes = _read_bounded_upload(
        uploaded_file,
        max_bytes=NICOP_PDF_MAX_BYTES,
        min_bytes=NICOP_PDF_MIN_BYTES,
        label="Combined NICOP PDF",
    )

    if not re.match(rb"^%PDF-[12]\.\d", raw_bytes[:16]):
        raise ValidationError("Invalid PDF file header. Please upload a valid PDF document.")
    if b"%%EOF" not in raw_bytes[-2048:]:
        raise ValidationError("Uploaded PDF appears truncated or structurally invalid.")
    if _PDF_ENCRYPT_RE.search(raw_bytes):
        raise ValidationError("Encrypted or password-protected PDF files are not allowed.")
    if _PDF_ACTIVE_CONTENT_RE.search(raw_bytes):
        raise ValidationError("PDF documents containing active scripts or embedded files are not allowed.")

    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=True)
        if reader.is_encrypted:
            raise ValidationError("Encrypted or password-protected PDF files are not allowed.")
        page_count = len(reader.pages)
        if page_count < 1 or page_count > NICOP_PDF_MAX_PAGES:
            raise ValidationError(
                f"Combined NICOP PDF must contain between 1 and {NICOP_PDF_MAX_PAGES} pages."
            )
        for page in reader.pages:
            page.get_contents()
        _inspect_pdf_object_graph(reader)
    except ValidationError:
        raise
    except (PyPdfError, OSError, ValueError, TypeError, RecursionError) as exc:
        raise ValidationError("Uploaded PDF is malformed or could not be safely parsed.") from exc

    checksum = compute_sha256_hex(raw_bytes)
    safe_original = sanitize_original_filename(getattr(uploaded_file, "name", "nicop_combined.pdf"))
    return {
        "file": ContentFile(raw_bytes, name=f"{uuid.uuid4().hex}.pdf"),
        "original_filename": safe_original,
        "verified_content_type": "application/pdf",
        "file_size": len(raw_bytes),
        "sha256_checksum": checksum,
        "extension": ".pdf",
        "page_count": page_count,
    }
