"""Unit tests for the SQLite repository."""

import pytest

from ioc_analyzer.database import IocDatabase
from ioc_analyzer.parser import parse_log_file
from ioc_analyzer.validators import ValidationError


def _rep(ip: str, score: int) -> dict:
    """Build a reputation record for tests."""
    return {"ip": ip, "score": score, "country": "US", "isp": "Test",
            "total_reports": 3, "simulated": False}


def test_save_scan_and_counts(db, sample_log):
    """A saved scan is listed and its events are counted by type."""
    scan_id = db.save_scan(parse_log_file(sample_log))
    assert scan_id == 1
    assert db.list_scans()[0]["source_file"] == str(sample_log)
    counts = db.event_counts(scan_id)
    assert counts["failed_login"] == 5
    assert counts["brute_force"] == 1


def test_hit_counts_accumulate_across_scans(db, sample_log):
    """Scanning the same log twice doubles indicator hit counts."""
    result = parse_log_file(sample_log)
    db.save_scan(result)
    db.save_scan(result)
    top = db.top_indicators("ip", limit=1)[0]
    assert top["value"] == "185.220.101.47"
    assert top["hit_count"] == 10


def test_reputation_upsert(db):
    """Saving the same IP twice updates rather than duplicates."""
    db.save_reputation(_rep("8.8.8.8", 10))
    db.save_reputation(_rep("8.8.8.8", 90))
    assert db.get_reputation("8.8.8.8")["score"] == 90
    assert [r["ip"] for r in db.high_risk_ips(75)] == ["8.8.8.8"]


def test_high_risk_threshold_boundary(db):
    """A score equal to the threshold is included."""
    db.save_reputation(_rep("1.1.1.1", 75))
    db.save_reputation(_rep("9.9.9.9", 74))
    assert [r["ip"] for r in db.high_risk_ips(75)] == ["1.1.1.1"]


def test_sql_injection_payload_stored_as_data(db):
    """Attacker-controlled strings are stored literally, not executed."""
    payload = "x'); DROP TABLE indicators;--"
    db.save_reputation(_rep(payload, 1))
    assert db.get_reputation(payload)["ip"] == payload
    assert db.top_indicators() == []  # table still exists


def test_invalid_limit_rejected(db):
    """Query limits are validated."""
    with pytest.raises(ValidationError):
        db.top_indicators(limit=0)


def test_creates_parent_directory(tmp_path):
    """The database directory is created if missing."""
    path = tmp_path / "nested" / "dir" / "ioc.db"
    with IocDatabase(path):
        pass
    assert path.exists()
