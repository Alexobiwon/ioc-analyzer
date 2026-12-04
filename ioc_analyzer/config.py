"""Application configuration and secrets management.

Secrets (API keys, SMTP passwords) are never hard-coded. They are read from
environment variables, which may be loaded from a local ``.env`` file that is
excluded from version control by ``.gitignore``. In CI the same variables are
supplied through GitHub Actions encrypted secrets.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

from ioc_analyzer.validators import ValidationError, validate_email, validate_threshold

DEFAULT_DB_PATH = "data/ioc_analyzer.db"
DEFAULT_OUTPUT_DIR = "output"
DEFAULT_ALERT_THRESHOLD = 75


class ConfigError(Exception):
    """Raised when the application configuration is invalid."""


@dataclass(frozen=True)
class SmtpSettings:
    """SMTP connection settings used for email alerts."""

    host: str = ""
    port: int = 587
    username: str = ""
    password: str = field(default="", repr=False)  # never printed in logs
    sender: str = ""
    recipient: str = ""

    @property
    def is_configured(self) -> bool:
        """Return True when every value needed to send mail is present."""
        return all([self.host, self.username, self.password, self.sender, self.recipient])


@dataclass(frozen=True)
class AppConfig:
    """Top-level application settings."""

    db_path: Path
    output_dir: Path
    abuseipdb_api_key: str = field(repr=False)
    alert_threshold: int
    offline_mode: bool
    smtp: SmtpSettings

    @property
    def has_api_key(self) -> bool:
        """Return True when a threat-intelligence API key is available."""
        return bool(self.abuseipdb_api_key)


def _env_bool(name: str, default: bool = False) -> bool:
    """Interpret an environment variable as a boolean flag."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    """Read an integer environment variable, raising ConfigError if malformed."""
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"Environment variable {name} must be an integer") from exc


def _load_smtp() -> SmtpSettings:
    """Build SMTP settings from the environment and validate addresses."""
    sender = os.getenv("SMTP_SENDER", "")
    recipient = os.getenv("ALERT_RECIPIENT", "")
    try:
        if sender:
            validate_email(sender)
        if recipient:
            validate_email(recipient)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc
    return SmtpSettings(
        host=os.getenv("SMTP_HOST", ""),
        port=_env_int("SMTP_PORT", 587),
        username=os.getenv("SMTP_USERNAME", ""),
        password=os.getenv("SMTP_PASSWORD", ""),
        sender=sender,
        recipient=recipient,
    )


def load_config(env_file: str | None = ".env") -> AppConfig:
    """Load configuration from an optional .env file and the environment.

    Real environment variables always take precedence over the .env file.
    """
    if env_file and Path(env_file).is_file():
        load_dotenv(env_file, override=False)

    threshold = _env_int("ALERT_THRESHOLD", DEFAULT_ALERT_THRESHOLD)
    try:
        validate_threshold(threshold)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc

    return AppConfig(
        db_path=Path(os.getenv("IOC_DB_PATH", DEFAULT_DB_PATH)),
        output_dir=Path(os.getenv("IOC_OUTPUT_DIR", DEFAULT_OUTPUT_DIR)),
        abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", ""),
        alert_threshold=threshold,
        offline_mode=_env_bool("OFFLINE_MODE", default=False),
        smtp=_load_smtp(),
    )
