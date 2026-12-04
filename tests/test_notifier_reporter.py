"""Unit tests for email alerts and report export."""

import csv
import json
import smtplib
from unittest.mock import MagicMock, patch

import pytest

from ioc_analyzer.config import SmtpSettings
from ioc_analyzer.notifier import EmailNotifier, NotificationError, build_alert
from ioc_analyzer.parser import ParseResult, parse_line
from ioc_analyzer.reporter import build_summary, sanitize_cell, write_indicator_csv, write_json
from ioc_analyzer.threat_intel import Reputation

SMTP_OK = SmtpSettings("smtp.example.com", 587, "user", "pw",
                       "alerts@example.com", "soc@example.com")
HIGH = [Reputation("185.220.101.47", 95, "DE", "Tor", 300)]


def test_build_alert_contents():
    """The alert lists the IP, score and event summary."""
    message = build_alert("/logs/auth.log", HIGH, {"brute_force": 1}, 75)
    body = message.get_content()
    assert "1 high-risk IP(s) in auth.log" in message["Subject"]
    assert "185.220.101.47" in body and "score= 95" in body and "brute_force" in body


def test_unconfigured_smtp_writes_file(tmp_path):
    """Without SMTP settings the alert is saved locally."""
    notifier = EmailNotifier(SmtpSettings(), tmp_path)
    destination = notifier.send(build_alert("a.log", HIGH, {}, 75))
    assert destination.startswith("file:")
    assert len(list(tmp_path.glob("alert_*.txt"))) == 1


def test_smtp_uses_starttls_and_login(tmp_path):
    """Configured SMTP upgrades to TLS before authenticating."""
    with patch("ioc_analyzer.notifier.smtplib.SMTP") as smtp_cls:
        server = MagicMock()
        smtp_cls.return_value.__enter__.return_value = server
        destination = EmailNotifier(SMTP_OK, tmp_path).send(build_alert("a.log", HIGH, {}, 75))
    assert destination == "email:soc@example.com"
    server.starttls.assert_called_once()
    server.login.assert_called_once_with("user", "pw")
    server.send_message.assert_called_once()


def test_smtp_failure_falls_back(tmp_path):
    """An SMTP error raises NotificationError but still saves the alert."""
    with patch("ioc_analyzer.notifier.smtplib.SMTP",
               side_effect=smtplib.SMTPException("refused")):
        with pytest.raises(NotificationError):
            EmailNotifier(SMTP_OK, tmp_path).send(build_alert("a.log", HIGH, {}, 75))
    assert list(tmp_path.glob("alert_*.txt"))


def test_password_not_in_repr():
    """Secrets are excluded from the dataclass repr (and thus from logs)."""
    assert "pw" not in repr(SMTP_OK).replace("password", "")


@pytest.mark.parametrize("value, expected", [
    ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"), ("+1", "'+1"), ("-2", "'-2"),
    ("@SUM(A1)", "'@SUM(A1)"), ("8.8.8.8", "8.8.8.8"),
])
def test_sanitize_cell_blocks_formula_injection(value, expected):
    """Cells starting with formula characters are neutralised."""
    assert sanitize_cell(value) == expected


def test_reports_written(tmp_path):
    """JSON and CSV reports contain the expected data."""
    result = ParseResult("t.log")
    parse_line("8.8.8.8 https://=evil.example.com/x", 1, result)
    summary = build_summary(result, [Reputation("8.8.8.8", 80, "US", "G", 1)], 75)
    data = json.loads(write_json(summary, tmp_path).read_text(encoding="utf-8"))
    assert data["high_risk_ips"][0]["ip"] == "8.8.8.8"
    with write_indicator_csv(result, tmp_path).open(encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == ["ioc_type", "value", "count"]
    assert len(rows) > 1
