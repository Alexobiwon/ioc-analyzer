"""Command-line interface.

Sub-commands:
    analyze <logfile>   parse a log, store results, enrich, alert, report
    top                 show the most frequently seen indicators
    scans               list previous analysis runs
    lookup <ip>         check the reputation of a single IP address
"""

import argparse
import logging
import sys

from ioc_analyzer import __version__
from ioc_analyzer.analyzer import Analyzer
from ioc_analyzer.config import AppConfig, ConfigError, load_config
from ioc_analyzer.database import IocDatabase
from ioc_analyzer.logging_setup import setup_logging
from ioc_analyzer.threat_intel import ThreatIntelClient, ThreatIntelError
from ioc_analyzer.validators import ValidationError, validate_ip, validate_log_path

logger = logging.getLogger("ioc_analyzer.cli")

IOC_TYPES = ["ip", "domain", "url", "email", "md5", "sha1", "sha256"]
EXIT_OK, EXIT_INPUT_ERROR, EXIT_RUNTIME_ERROR = 0, 2, 1


def build_parser() -> argparse.ArgumentParser:
    """Define the command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="ioc-analyzer",
        description="Parse security logs, extract IOCs and enrich them with threat intel.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug output")
    parser.add_argument("--env-file", default=".env", help="path to the .env secrets file")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="analyse a log file")
    analyze.add_argument("logfile", help="path to a .log or .txt file")
    analyze.add_argument("--no-enrich", action="store_true", help="skip threat-intel lookups")
    analyze.add_argument("--no-alert", action="store_true", help="do not send alerts")

    top = sub.add_parser("top", help="show the most frequent indicators")
    top.add_argument("--type", choices=IOC_TYPES, help="filter by indicator type")
    top.add_argument("--limit", type=int, default=10, help="number of rows (1-1000)")

    scans = sub.add_parser("scans", help="list previous scans")
    scans.add_argument("--limit", type=int, default=20, help="number of rows (1-1000)")

    lookup = sub.add_parser("lookup", help="check one IP address")
    lookup.add_argument("ip", help="IPv4 or IPv6 address")
    return parser


def _cmd_analyze(args: argparse.Namespace, config: AppConfig, db: IocDatabase) -> int:
    """Handle the analyze sub-command."""
    log_path = validate_log_path(args.logfile)
    report = Analyzer(config, db).run(log_path, enrich=not args.no_enrich,
                                      alert=not args.no_alert)
    result = report.result
    print(f"\nScan #{report.scan_id}: {result.source_file}")
    print(f"  Lines processed     : {result.lines_processed}")
    print(f"  Unique indicators   : {len(result.unique_indicators())}")
    print(f"  Security events     : {len(result.events)}")
    print(f"  Brute-force sources : {', '.join(result.brute_force_ips()) or 'none'}")
    if report.reputations:
        print(f"  IPs enriched        : {len(report.reputations)}")
        print(f"  High-risk IPs       : {', '.join(r.ip for r in report.high_risk) or 'none'}")
    if report.alert_destination:
        print(f"  Alert sent to       : {report.alert_destination}")
    print("  Output files:")
    for path in report.artifacts:
        print(f"    - {path}")
    return EXIT_OK


def _cmd_top(args: argparse.Namespace, db: IocDatabase) -> int:
    """Handle the top sub-command."""
    rows = db.top_indicators(args.type, args.limit)
    if not rows:
        print("No indicators stored yet - run 'analyze' first.")
        return EXIT_OK
    print(f"{'TYPE':<8} {'COUNT':>6}  VALUE")
    for row in rows:
        print(f"{row['ioc_type']:<8} {row['hit_count']:>6}  {row['value']}")
    return EXIT_OK


def _cmd_scans(args: argparse.Namespace, db: IocDatabase) -> int:
    """Handle the scans sub-command."""
    rows = db.list_scans(args.limit)
    if not rows:
        print("No scans recorded yet.")
        return EXIT_OK
    print(f"{'ID':>4}  {'SCANNED (UTC)':<26} {'LINES':>6} {'IOCS':>6} {'EVENTS':>6}  FILE")
    for row in rows:
        print(f"{row['id']:>4}  {row['scanned_at']:<26} {row['lines']:>6} "
              f"{row['indicators']:>6} {row['events']:>6}  {row['source_file']}")
    return EXIT_OK


def _cmd_lookup(args: argparse.Namespace, config: AppConfig, db: IocDatabase) -> int:
    """Handle the lookup sub-command."""
    ip = validate_ip(args.ip)
    client = ThreatIntelClient(db, config.abuseipdb_api_key, config.offline_mode)
    reputation = client.lookup(ip)
    if reputation is None:
        print(f"{ip} is a private or reserved address - no lookup performed.")
        return EXIT_OK
    verdict = "HIGH RISK" if reputation.score >= config.alert_threshold else "below threshold"
    tag = " (simulated)" if reputation.simulated else ""
    print(f"{ip}: score {reputation.score}/100 ({verdict}){tag}")
    print(f"  Country {reputation.country} | ISP {reputation.isp} | "
          f"Reports {reputation.total_reports}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Program entry point; returns a process exit code."""
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.env_file)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    setup_logging(config.output_dir / "logs", args.verbose)

    handlers = {
        "analyze": lambda db: _cmd_analyze(args, config, db),
        "top": lambda db: _cmd_top(args, db),
        "scans": lambda db: _cmd_scans(args, db),
        "lookup": lambda db: _cmd_lookup(args, config, db),
    }
    exit_code = EXIT_OK
    try:
        with IocDatabase(config.db_path) as db:
            exit_code = handlers[args.command](db)
    except ValidationError as exc:
        logger.error("Invalid input: %s", exc)
        exit_code = EXIT_INPUT_ERROR
    except ThreatIntelError as exc:
        logger.error("Threat-intel error: %s", exc)
        exit_code = EXIT_RUNTIME_ERROR
    except (OSError, RuntimeError) as exc:
        logger.exception("Unexpected error: %s", exc)
        exit_code = EXIT_RUNTIME_ERROR
    return exit_code
