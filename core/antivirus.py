"""ClamAV (clamd) antivirus scanner adapter for Overseas NICOP Verification uploads.

This adapter always fails closed:
- Connection errors, timeouts, missing sockets, or malformed responses treat the
  scanner as unavailable and reject the upload.
- DEBUG=True or IS_TESTING=True NEVER bypass scanning.
- Feature flag OVERSEAS_NICOP_UPLOADS_ENABLED=True NEVER bypasses scanning.
"""

from dataclasses import dataclass, field
from datetime import datetime
import logging
import socket
import struct

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils import timezone

logger = logging.getLogger(__name__)

_CLAMD_CHUNK_SIZE = 65536
_CLAMD_MAX_RESPONSE_BYTES = 4096


class AntivirusScanError(ValidationError):
    """Base error raised when antivirus scanning fails or rejects an upload."""


class AntivirusScanInfectedError(AntivirusScanError):
    """Raised when clamd identifies malware in uploaded document bytes."""


class AntivirusUnavailableError(AntivirusScanError):
    """Raised when clamd is unreachable or returns an unverified/error response."""


@dataclass(frozen=True)
class AntivirusScanResult:
    """Structured result returned by the ClamAV daemon scan."""

    status: str  # "CLEAN", "INFECTED", or "UNAVAILABLE"
    signature: str = ""
    detail: str = ""
    engine: str = "clamav-clamd"
    scanned_at: datetime = field(default_factory=timezone.now)

    @property
    def is_clean(self) -> bool:
        return self.status == "CLEAN"


def get_antivirus_scanner_status() -> dict:
    """Return non-sensitive diagnostic readiness for the configured ClamAV daemon."""
    mode = str(getattr(settings, "CLAMAV_CONNECTION_MODE", "tcp") or "tcp").strip().lower()
    uploads_enabled = bool(getattr(settings, "OVERSEAS_NICOP_UPLOADS_ENABLED", False))
    try:
        with _open_clamd_socket() as sock:
            sock.sendall(b"zPING\x00")
            reply = _recv_clamd_response(sock)
            ready = reply == "PONG"
            reason = "ready" if ready else "unexpected_ping_reply"
    except (OSError, ValueError, TimeoutError) as exc:
        ready = False
        reason = type(exc).__name__
    return {
        "uploads_enabled": uploads_enabled,
        "ready": ready,
        "mode": mode,
        "engine": f"clamav-clamd-{mode}",
        "reason": reason,
    }


def _open_clamd_socket() -> socket.socket:
    mode = str(getattr(settings, "CLAMAV_CONNECTION_MODE", "tcp") or "tcp").strip().lower()
    timeout = max(1, int(getattr(settings, "CLAMAV_TIMEOUT_SECONDS", 10) or 10))

    if mode == "unix":
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("Unix domain sockets are not supported on this platform.")
        sock_path = str(getattr(settings, "CLAMAV_SOCKET_PATH", "") or "").strip()
        if not sock_path:
            raise OSError("CLAMAV_SOCKET_PATH is not configured.")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(sock_path)
        return sock

    host = str(getattr(settings, "CLAMAV_HOST", "") or "").strip()
    port = int(getattr(settings, "CLAMAV_PORT", 3310) or 3310)
    if not host or port <= 0 or port > 65535:
        raise OSError("CLAMAV_HOST or CLAMAV_PORT is invalid.")
    return socket.create_connection((host, port), timeout=timeout)


def _recv_clamd_response(sock: socket.socket) -> str:
    chunks = []
    total = 0
    while total < _CLAMD_MAX_RESPONSE_BYTES:
        data = sock.recv(1024)
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if b"\x00" in data:
            break
    raw = b"".join(chunks).split(b"\x00", 1)[0]
    return raw.decode("utf-8", errors="replace").strip()


def is_antivirus_scanner_ready() -> bool:
    """Return True only if configured clamd responds PONG to PING."""
    return bool(get_antivirus_scanner_status()["ready"])


def scan_bytes_with_clamd(payload: bytes) -> AntivirusScanResult:
    """Stream in-memory document bytes to clamd via zINSTREAM protocol.

    Never trusts DEBUG or feature flags to bypass scanning; returns UNAVAILABLE on any failure.
    """
    mode = str(getattr(settings, "CLAMAV_CONNECTION_MODE", "tcp") or "tcp").strip().lower()
    engine_name = f"clamav-clamd-{mode}"
    if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
        return AntivirusScanResult(
            status="UNAVAILABLE",
            detail="empty_payload",
            engine=engine_name,
            scanned_at=timezone.now(),
        )

    try:
        with _open_clamd_socket() as sock:
            sock.sendall(b"zINSTREAM\x00")
            view = memoryview(payload)
            offset = 0
            length = len(payload)
            while offset < length:
                chunk = view[offset : offset + _CLAMD_CHUNK_SIZE]
                sock.sendall(struct.pack("!I", len(chunk)) + chunk.tobytes())
                offset += len(chunk)
            sock.sendall(struct.pack("!I", 0))
            response_text = _recv_clamd_response(sock)
    except (OSError, ValueError, TimeoutError) as exc:
        logger.warning("ClamAV clamd scan failed closed (%s).", type(exc).__name__)
        return AntivirusScanResult(
            status="UNAVAILABLE",
            detail=type(exc).__name__,
            engine=engine_name,
            scanned_at=timezone.now(),
        )

    if response_text == "stream: OK":
        return AntivirusScanResult(
            status="CLEAN",
            detail="OK",
            engine=engine_name,
            scanned_at=timezone.now(),
        )

    if response_text.startswith("stream:") and response_text.endswith("FOUND"):
        sig = response_text[len("stream:") : -len("FOUND")].strip()
        logger.warning("ClamAV clamd rejected infected NICOP upload (signature=%s).", sig or "unknown")
        return AntivirusScanResult(
            status="INFECTED",
            signature=sig,
            detail=response_text[:120],
            engine=engine_name,
            scanned_at=timezone.now(),
        )

    logger.warning("ClamAV clamd returned unexpected response; failing closed.")
    return AntivirusScanResult(
        status="UNAVAILABLE",
        detail=(response_text or "empty_response")[:120],
        engine=engine_name,
        scanned_at=timezone.now(),
    )


def assert_clean_upload_bytes(payload: bytes, *, label: str = "Document") -> AntivirusScanResult:
    """Scan uploaded bytes with clamd and raise ValidationError unless strictly CLEAN."""
    result = scan_bytes_with_clamd(payload)
    if result.status == "CLEAN":
        return result
    if result.status == "INFECTED":
        raise AntivirusScanInfectedError(
            f"{label} failed security scanning and cannot be accepted."
        )
    raise AntivirusUnavailableError(
        "Identity-document uploads are temporarily unavailable because the security scanning service is not ready."
    )
