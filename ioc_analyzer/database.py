"""SQLite persistence layer.

All queries use parameter binding (``?`` placeholders) so that values taken
from log files can never be interpreted as SQL - the application analyses
attacker-controlled data, so this is essential.
"""

import logging
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from ioc_analyzer.parser import ParseResult
from ioc_analyzer.validators import validate_limit

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file   TEXT    NOT NULL,
    scanned_at    TEXT    NOT NULL,
    lines         INTEGER NOT NULL,
    indicators    INTEGER NOT NULL,
    events        INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS indicators (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    value       TEXT    NOT NULL,
    ioc_type    TEXT    NOT NULL,
    first_seen  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL,
    hit_count   INTEGER NOT NULL DEFAULT 1,
    UNIQUE(value, ioc_type)
);
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    event_type  TEXT    NOT NULL,
    source_ip   TEXT    NOT NULL,
    line_no     INTEGER NOT NULL,
    detail      TEXT
);
CREATE TABLE IF NOT EXISTS reputation (
    ip            TEXT PRIMARY KEY,
    score         INTEGER NOT NULL,
    country       TEXT,
    isp           TEXT,
    total_reports INTEGER,
    simulated     INTEGER NOT NULL DEFAULT 0,
    checked_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
"""


def _now() -> str:
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class IocDatabase:
    """Thin repository wrapper around a SQLite database file."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        if str(db_path) != ":memory:":
            db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)
        logger.debug("Opened database %s", db_path)

    def close(self) -> None:
        """Close the underlying connection."""
        self._conn.close()

    def __enter__(self) -> "IocDatabase":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Commit on success, roll back and re-raise on any database error."""
        try:
            yield self._conn
            self._conn.commit()
        except sqlite3.Error:
            self._conn.rollback()
            logger.exception("Database transaction rolled back")
            raise

    def save_scan(self, result: ParseResult) -> int:
        """Persist a parse result and return the new scan id."""
        now = _now()
        with self._transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (source_file, scanned_at, lines, indicators, events) "
                "VALUES (?, ?, ?, ?, ?)",
                (result.source_file, now, result.lines_processed,
                 len(result.indicators), len(result.events)),
            )
            scan_id = int(cursor.lastrowid)
            for (ioc_type, value), count in result.unique_indicators().items():
                conn.execute(
                    "INSERT INTO indicators (value, ioc_type, first_seen, last_seen, hit_count) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(value, ioc_type) DO UPDATE SET "
                    "last_seen = excluded.last_seen, hit_count = hit_count + excluded.hit_count",
                    (value, ioc_type, now, now, count),
                )
            conn.executemany(
                "INSERT INTO events (scan_id, event_type, source_ip, line_no, detail) "
                "VALUES (?, ?, ?, ?, ?)",
                [(scan_id, e.event_type, e.source_ip, e.line_no, e.detail) for e in result.events],
            )
        logger.info("Saved scan %d (%s)", scan_id, result.source_file)
        return scan_id

    def save_reputation(self, record: dict) -> None:
        """Insert or update a reputation record.

        ``record`` needs the keys ip, score, country, isp, total_reports and
        simulated (a mapping keeps this layer independent of threat_intel).
        """
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO reputation "
                "(ip, score, country, isp, total_reports, simulated, checked_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(ip) DO UPDATE SET score = excluded.score, "
                "country = excluded.country, isp = excluded.isp, "
                "total_reports = excluded.total_reports, simulated = excluded.simulated, "
                "checked_at = excluded.checked_at",
                (record["ip"], record["score"], record["country"], record["isp"],
                 record["total_reports"], int(bool(record["simulated"])), _now()),
            )

    def get_reputation(self, ip: str) -> sqlite3.Row | None:
        """Return the cached reputation record for an IP, if any."""
        return self._conn.execute("SELECT * FROM reputation WHERE ip = ?", (ip,)).fetchone()

    def top_indicators(self, ioc_type: str | None = None, limit: int = 10) -> list[sqlite3.Row]:
        """Return the most frequently seen indicators, optionally by type."""
        validate_limit(limit)
        if ioc_type:
            return self._conn.execute(
                "SELECT value, ioc_type, hit_count FROM indicators WHERE ioc_type = ? "
                "ORDER BY hit_count DESC, value LIMIT ?", (ioc_type, limit),
            ).fetchall()
        return self._conn.execute(
            "SELECT value, ioc_type, hit_count FROM indicators "
            "ORDER BY hit_count DESC, value LIMIT ?", (limit,),
        ).fetchall()

    def event_counts(self, scan_id: int | None = None) -> dict[str, int]:
        """Return event totals grouped by event type."""
        if scan_id is None:
            rows = self._conn.execute(
                "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT event_type, COUNT(*) AS n FROM events WHERE scan_id = ? "
                "GROUP BY event_type", (scan_id,),
            ).fetchall()
        return {row["event_type"]: row["n"] for row in rows}

    def high_risk_ips(self, threshold: int) -> list[sqlite3.Row]:
        """Return enriched IPs at or above the abuse-confidence threshold."""
        return self._conn.execute(
            "SELECT ip, score, country, isp, total_reports FROM reputation "
            "WHERE score >= ? ORDER BY score DESC", (threshold,),
        ).fetchall()

    def list_scans(self, limit: int = 20) -> list[sqlite3.Row]:
        """Return recent scans, newest first."""
        validate_limit(limit)
        return self._conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
