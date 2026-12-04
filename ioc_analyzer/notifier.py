"""Email alerting for high-risk findings.

Mail is sent over SMTP with STARTTLS using a certificate-verifying SSL
context. Credentials come from environment variables (see config.py) and
are never logged. When SMTP is not configured the alert is written to a
local file instead, so analysts still receive the content.
"""

import logging
import smtplib
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from ioc_analyzer.config import SmtpSettings
from ioc_analyzer.threat_intel import Reputation

logger = logging.getLogger(__name__)


class NotificationError(Exception):
    """Raised when an alert cannot be delivered."""


def build_alert(source_file: str, high_risk: list[Reputation],
                event_counts: dict[str, int], threshold: int) -> EmailMessage:
    """Compose the alert email (plain text) without sending it."""
    message = EmailMessage()
    message["Subject"] = (
        f"[IOC Analyzer] {len(high_risk)} high-risk IP(s) in {Path(source_file).name}"
    )
    lines = [
        f"Source log: {source_file}",
        f"Alert threshold: abuse confidence >= {threshold}",
        "",
        "High-risk IP addresses:",
    ]
    for rep in high_risk:
        tag = " (simulated)" if rep.simulated else ""
        lines.append(f"  {rep.ip:<16} score={rep.score:>3}  country={rep.country}  "
                     f"reports={rep.total_reports}{tag}")
    lines += ["", "Event summary:"]
    lines += [f"  {etype:<18} {count}" for etype, count in sorted(event_counts.items())]
    message.set_content("\n".join(lines))
    return message


class EmailNotifier:
    """Send alerts via SMTP or fall back to a local alert file."""

    def __init__(self, settings: SmtpSettings, fallback_dir: Path) -> None:
        self.settings = settings
        self.fallback_dir = fallback_dir

    def save_locally(self, message: EmailMessage) -> Path:
        """Save the alert to disk (used when email is unavailable or fails)."""
        self.fallback_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        path = self.fallback_dir / f"alert_{stamp}.txt"
        path.write_text(f"Subject: {message['Subject']}\n\n{message.get_content()}",
                        encoding="utf-8")
        logger.warning("Alert written to local file %s", path)
        return path

    def send(self, message: EmailMessage) -> str:
        """Deliver the alert and return a description of where it went."""
        if not self.settings.is_configured:
            return f"file:{self.save_locally(message)}"

        message["From"] = self.settings.sender
        message["To"] = self.settings.recipient
        context = ssl.create_default_context()
        try:
            with smtplib.SMTP(self.settings.host, self.settings.port, timeout=15) as server:
                server.starttls(context=context)
                server.login(self.settings.username, self.settings.password)
                server.send_message(message)
        except (smtplib.SMTPException, OSError) as exc:
            logger.error("Email delivery failed: %s", exc)
            self.save_locally(message)
            raise NotificationError("Could not send alert email") from exc
        logger.info("Alert emailed to %s", self.settings.recipient)
        return f"email:{self.settings.recipient}"
