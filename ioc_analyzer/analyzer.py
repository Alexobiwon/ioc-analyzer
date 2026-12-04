"""Orchestrates a full analysis run: parse, store, enrich, alert, report."""

import logging
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ioc_analyzer import reporter, visualizer
from ioc_analyzer.config import AppConfig
from ioc_analyzer.database import IocDatabase
from ioc_analyzer.notifier import EmailNotifier, NotificationError, build_alert
from ioc_analyzer.parser import ParseResult, parse_log_file
from ioc_analyzer.threat_intel import Reputation, ThreatIntelClient

logger = logging.getLogger(__name__)

TOP_IP_COUNT = 10


@dataclass
class AnalysisReport:
    """What one run produced, returned to the CLI for display."""

    scan_id: int
    result: ParseResult
    reputations: list[Reputation] = field(default_factory=list)
    high_risk: list[Reputation] = field(default_factory=list)
    artifacts: list[Path] = field(default_factory=list)
    alert_destination: str = ""


def top_source_ips(result: ParseResult, limit: int = TOP_IP_COUNT) -> list[tuple[str, int]]:
    """Return the most frequent IP indicators in a parse result."""
    counts = Counter(ind.value for ind in result.indicators if ind.ioc_type == "ip")
    return counts.most_common(limit)


def events_per_ip(result: ParseResult) -> dict[str, int]:
    """Count suspicious events attributed to each source IP."""
    return dict(Counter(e.source_ip for e in result.events if e.source_ip != "unknown"))


class Analyzer:
    """High-level service that ties every component together."""

    def __init__(self, config: AppConfig, db: IocDatabase) -> None:
        self.config = config
        self.db = db
        self.intel = ThreatIntelClient(db, config.abuseipdb_api_key, config.offline_mode)
        self.notifier = EmailNotifier(config.smtp, config.output_dir / "alerts")

    def _charts(self, result: ParseResult, reputations: list[Reputation],
                scan_id: int, out: Path) -> list[Path]:
        """Generate every chart for the run and return the files created."""
        charts = [
            visualizer.plot_event_counts(self.db.event_counts(scan_id), out),
            visualizer.plot_top_ips(top_source_ips(result), out),
            visualizer.plot_reputation([(r.ip, r.score) for r in reputations], out,
                                       self.config.alert_threshold),
        ]
        return [path for path in charts if path is not None]

    def run(self, log_path: Path, enrich: bool = True, alert: bool = True) -> AnalysisReport:
        """Analyse one log file end to end."""
        result = parse_log_file(log_path)
        scan_id = self.db.save_scan(result)
        report = AnalysisReport(scan_id=scan_id, result=result)
        out_dir = self.config.output_dir / f"scan_{scan_id:04d}"

        if enrich:
            report.reputations = self.intel.enrich(
                [ip for ip, _ in top_source_ips(result, 50)], events_per_ip(result)
            )
        threshold = self.config.alert_threshold
        report.high_risk = [r for r in report.reputations if r.score >= threshold]

        summary = reporter.build_summary(result, report.reputations, threshold)
        report.artifacts.append(reporter.write_json(summary, out_dir))
        report.artifacts.append(reporter.write_indicator_csv(result, out_dir))
        report.artifacts.extend(self._charts(result, report.reputations, scan_id, out_dir))

        if alert and report.high_risk:
            message = build_alert(result.source_file, report.high_risk,
                                  summary["event_counts"], threshold)
            try:
                report.alert_destination = self.notifier.send(message)
            except NotificationError as exc:
                logger.error("%s - alert saved locally instead", exc)
                report.alert_destination = "file (email failed)"
        return report

    def run_many(self, log_paths: list[Path], enrich: bool = True,
                 alert: bool = True) -> list[AnalysisReport]:
        """Analyse several log files, continuing past unreadable ones."""
        reports = []
        for path in log_paths:
            try:
                reports.append(self.run(path, enrich=enrich, alert=alert))
            except OSError as exc:
                logger.error("Skipping %s: %s", path, exc)
        return reports
