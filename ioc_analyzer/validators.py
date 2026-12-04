"""Input validation helpers.

Every value that crosses a trust boundary (command-line arguments, file
paths, environment variables, API responses) is checked here before use.
"""

import ipaddress
import re
from pathlib import Path

MAX_LOG_FILE_BYTES = 50 * 1024 * 1024  # 50 MB upper bound to avoid memory exhaustion
ALLOWED_LOG_SUFFIXES = {".log", ".txt"}

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$"
)
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX_RE = re.compile(r"^[A-Fa-f0-9]+$")


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def validate_log_path(path_str: str) -> Path:
    """Validate that a path points to a readable, reasonably sized log file."""
    if not path_str or not path_str.strip():
        raise ValidationError("Log file path must not be empty")
    path = Path(path_str).expanduser()
    if not path.is_file():
        raise ValidationError(f"Log file not found: {path}")
    if path.suffix.lower() not in ALLOWED_LOG_SUFFIXES:
        raise ValidationError(
            f"Unsupported file type '{path.suffix}'. Allowed: {sorted(ALLOWED_LOG_SUFFIXES)}"
        )
    size = path.stat().st_size
    if size == 0:
        raise ValidationError(f"Log file is empty: {path}")
    if size > MAX_LOG_FILE_BYTES:
        raise ValidationError(f"Log file exceeds {MAX_LOG_FILE_BYTES} bytes: {path}")
    return path.resolve()


def validate_ip(value: str) -> str:
    """Return the normalised form of an IPv4/IPv6 address or raise."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {value!r}") from exc


def is_public_ip(value: str) -> bool:
    """Return True for globally routable addresses worth enriching."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def validate_domain(value: str) -> str:
    """Validate a DNS domain name and return it in lower case."""
    candidate = value.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(candidate):
        raise ValidationError(f"Invalid domain: {value!r}")
    return candidate


def validate_email(value: str) -> str:
    """Validate an email address format."""
    candidate = value.strip()
    if not _EMAIL_RE.match(candidate):
        raise ValidationError(f"Invalid email address: {value!r}")
    return candidate


def hash_type(value: str) -> str:
    """Return the hash algorithm name implied by a hex digest's length."""
    candidate = value.strip()
    if not _HEX_RE.match(candidate) or len(candidate) not in _HASH_LENGTHS:
        raise ValidationError(f"Not a recognised MD5/SHA1/SHA256 hash: {value!r}")
    return _HASH_LENGTHS[len(candidate)]


def validate_threshold(value: int) -> int:
    """Confidence thresholds are percentages between 0 and 100."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValidationError("Threshold must be an integer")
    if not 0 <= value <= 100:
        raise ValidationError("Threshold must be between 0 and 100")
    return value


def validate_limit(value: int, maximum: int = 1000) -> int:
    """Validate a positive result limit used in queries."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 1 or value > maximum:
        raise ValidationError(f"Limit must be an integer between 1 and {maximum}")
    return value
