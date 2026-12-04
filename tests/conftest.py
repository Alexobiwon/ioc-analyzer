"""Shared pytest fixtures."""

from pathlib import Path

import pytest

from ioc_analyzer.config import AppConfig, SmtpSettings
from ioc_analyzer.database import IocDatabase

SAMPLE_LINES = [
    "sshd[1]: Failed password for root from 185.220.101.47 port 4000 ssh2",
    "sshd[1]: Failed password for root from 185.220.101.47 port 4001 ssh2",
    "sshd[1]: Failed password for root from 185.220.101.47 port 4002 ssh2",
    "sshd[1]: Failed password for root from 185.220.101.47 port 4003 ssh2",
    "sshd[1]: Failed password for root from 185.220.101.47 port 4004 ssh2",
    "sshd[1]: Accepted publickey for alice from 10.0.0.15 port 5000 ssh2",
    '203.0.113.9 - - "GET /p?id=1%20UNION%20SELECT%20pw%20FROM%20users HTTP/1.1" 500',
    '8.8.8.8 - - "GET /x HTTP/1.1" 200 "https://evil.example.com/a" "sqlmap/1.8"',
    "clamd: sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "postfix: from=<billing@phish.example.org>",
]


@pytest.fixture(name="sample_log")
def fixture_sample_log(tmp_path: Path) -> Path:
    """A small log file containing one of each finding type."""
    path = tmp_path / "sample.log"
    path.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
    return path


@pytest.fixture(name="db")
def fixture_db():
    """An in-memory database, closed after the test."""
    database = IocDatabase(Path(":memory:"))
    yield database
    database.close()


@pytest.fixture(name="config")
def fixture_config(tmp_path: Path) -> AppConfig:
    """Offline configuration writing into a temporary directory."""
    return AppConfig(
        db_path=tmp_path / "test.db",
        output_dir=tmp_path / "output",
        abuseipdb_api_key="",
        alert_threshold=75,
        offline_mode=True,
        smtp=SmtpSettings(),
    )
