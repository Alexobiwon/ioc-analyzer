"""JSON and CSV report export.

CSV cells that begin with a spreadsheet formula character are prefixed with
a single quote to prevent CSV/formula injection when an analyst opens the
report in Excel - log content is attacker-controlled.
"""

import csv
import json
import logging
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from ioc_analyzer.parser import ParseResult
from ioc_analyzer.threat_intel import Reputation

logger = logging.getLogger(__name__)

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_cell(value: object) -> str:
    """Neutralise values that a spreadsheet could execute as a formula."""
    text = str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def build_summary(result: ParseResult, reputations: list[Reputation],
                  threshold: int) -> dict:
    """Assemble a JSON-serialisable summary of one analysis run."""
    unique = result.unique_indicators()
    by_type: dict[str, int] = {}
    for ioc_type, _ in unique:
        by_type[ioc_type] = by_type.get(ioc_type, 0) + 1
    event_counts: dict[str, int] = {}
    for event in result.events:
        event_counts[event.event_type] = event_counts.get(event.event_type, 0) + 1
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_file": result.source_file,
        "lines_processed": result.lines_processed,
        "unique_indicators_by_type": by_type,
        "event_counts": event_counts,
        "brute_force_ips": result.brute_force_ips(),
        "alert_threshold": threshold,
        "high_risk_ips": [asdict(r) for r in reputations if r.score >= threshold],
        "reputation": [asdict(r) for r in reputations],
    }


def write_json(summary: dict, out_dir: Path) -> Path:
    """Write the summary dictionary as pretty-printed JSON."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "report.json"
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    logger.info("Wrote %s", path)
    return path


def write_indicator_csv(result: ParseResult, out_dir: Path) -> Path:
    """Write every unique indicator and its hit count to CSV."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "indicators.csv"
    rows = sorted(result.unique_indicators().items(), key=lambda kv: (-kv[1], kv[0]))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["ioc_type", "value", "count"])
        for (ioc_type, value), count in rows:
            writer.writerow([sanitize_cell(ioc_type), sanitize_cell(value), count])
    logger.info("Wrote %s", path)
    return path
