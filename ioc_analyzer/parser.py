"""Log parsing and IOC extraction.

The parser streams a log file line by line (so large files never load fully
into memory), extracts indicators of compromise and flags suspicious events
such as failed SSH logins and common web-attack payloads.
"""

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote, urlparse

from ioc_analyzer.validators import ValidationError, hash_type, validate_domain, validate_ip

logger = logging.getLogger(__name__)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(rf"\b(?:{_OCTET}\.){{3}}{_OCTET}\b")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")

FAILED_LOGIN_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*"
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.IGNORECASE,
)

ATTACK_SIGNATURES = {
    "sql_injection": re.compile(
        r"(\bunion\b.+\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\bdrop\s+table\b)", re.I
    ),
    "xss": re.compile(r"(<script\b|javascript:|onerror\s*=)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd)", re.I),
    "command_injection": re.compile(r"(;\s*(?:wget|curl|nc|bash)\b|\|\s*sh\b)", re.I),
    "scanner": re.compile(r"(nikto|sqlmap|nmap|masscan|zgrab)", re.I),
}

BRUTE_FORCE_THRESHOLD = 5


@dataclass(frozen=True)
class Indicator:
    """A single indicator of compromise found in a log line."""

    value: str
    ioc_type: str
    line_no: int
    context: str = ""


@dataclass(frozen=True)
class SecurityEvent:
    """A suspicious event detected by a signature or heuristic."""

    event_type: str
    source_ip: str
    line_no: int
    detail: str


@dataclass
class ParseResult:
    """Aggregated output of parsing one log file."""

    source_file: str
    lines_processed: int = 0
    indicators: list[Indicator] = field(default_factory=list)
    events: list[SecurityEvent] = field(default_factory=list)
    failed_logins: Counter = field(default_factory=Counter)

    def brute_force_ips(self, threshold: int = BRUTE_FORCE_THRESHOLD) -> dict[str, int]:
        """Return IPs whose failed-login count meets the brute-force threshold."""
        return {ip: count for ip, count in self.failed_logins.items() if count >= threshold}

    def unique_indicators(self) -> dict[tuple[str, str], int]:
        """Return a count of occurrences keyed by (ioc_type, value)."""
        return dict(Counter((ind.ioc_type, ind.value) for ind in self.indicators))


def _extract_ips(line: str, line_no: int) -> list[Indicator]:
    """Extract and validate IPv4 addresses from a line."""
    found = []
    for match in IPV4_RE.findall(line):
        try:
            found.append(Indicator(validate_ip(match), "ip", line_no, line[:200]))
        except ValidationError:
            logger.debug("Discarded invalid IP %s on line %d", match, line_no)
    return found


def _extract_urls_and_domains(line: str, line_no: int) -> list[Indicator]:
    """Extract URLs and the domains they reference."""
    found = []
    for url in URL_RE.findall(line):
        url = url.rstrip(".,;)")
        found.append(Indicator(url, "url", line_no, line[:200]))
        host = urlparse(url).hostname or ""
        if host and not IPV4_RE.fullmatch(host):
            try:
                found.append(Indicator(validate_domain(host), "domain", line_no, line[:200]))
            except ValidationError:
                logger.debug("Discarded invalid domain %s on line %d", host, line_no)
    return found


def _extract_emails(line: str, line_no: int) -> list[Indicator]:
    """Extract email addresses from a line."""
    return [Indicator(e.lower(), "email", line_no, line[:200]) for e in EMAIL_RE.findall(line)]


def _extract_hashes(line: str, line_no: int) -> list[Indicator]:
    """Extract MD5/SHA1/SHA256 hashes, tagging each with its algorithm."""
    found = []
    for digest in HASH_RE.findall(line):
        try:
            found.append(Indicator(digest.lower(), hash_type(digest), line_no, line[:200]))
        except ValidationError:
            continue
    return found


def detect_attacks(line: str, line_no: int) -> list[SecurityEvent]:
    """Match a line against the web-attack signature set."""
    decoded = unquote(line)
    first_ip = IPV4_RE.search(line)
    source_ip = first_ip.group(0) if first_ip else "unknown"
    events = []
    for name, pattern in ATTACK_SIGNATURES.items():
        if pattern.search(decoded):
            events.append(SecurityEvent(name, source_ip, line_no, decoded[:200]))
    return events


def parse_line(line: str, line_no: int, result: ParseResult) -> None:
    """Parse a single line and add its findings to ``result``."""
    result.indicators.extend(_extract_ips(line, line_no))
    result.indicators.extend(_extract_urls_and_domains(line, line_no))
    result.indicators.extend(_extract_emails(line, line_no))
    result.indicators.extend(_extract_hashes(line, line_no))

    login = FAILED_LOGIN_RE.search(line)
    if login:
        ip = login.group("ip")
        result.failed_logins[ip] += 1
        result.events.append(SecurityEvent("failed_login", ip, line_no, line[:200]))

    result.events.extend(detect_attacks(line, line_no))


def parse_log_file(path: Path) -> ParseResult:
    """Stream a log file and return everything found in it."""
    result = ParseResult(source_file=str(path))
    logger.info("Parsing log file %s", path)
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw in enumerate(handle, start=1):
                line = raw.strip()
                if line:
                    parse_line(line, line_no, result)
                result.lines_processed = line_no
    except OSError as exc:
        logger.error("Could not read %s: %s", path, exc)
        raise

    for ip, count in result.brute_force_ips().items():
        result.events.append(
            SecurityEvent("brute_force", ip, 0, f"{count} failed logins from {ip}")
        )
    logger.info(
        "Parsed %d lines: %d indicators, %d events",
        result.lines_processed, len(result.indicators), len(result.events),
    )
    return result
