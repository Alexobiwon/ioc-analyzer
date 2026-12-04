"""Threat-intelligence enrichment via the AbuseIPDB v2 API.

The API key is supplied through the ``ABUSEIPDB_API_KEY`` environment
variable and sent only in a request header over HTTPS. Responses are
validated before use and cached in the database to respect the free-tier
rate limit. An offline mode produces deterministic simulated scores so the
application (and its tests) can run without network access or a key.
"""

import hashlib
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

import requests

from ioc_analyzer.database import IocDatabase
from ioc_analyzer.validators import ValidationError, is_public_ip, validate_ip

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT_SECONDS = 10
CACHE_TTL = timedelta(hours=24)
MAX_LOOKUPS_PER_RUN = 50


class ThreatIntelError(Exception):
    """Raised when the threat-intelligence service cannot be used."""


@dataclass(frozen=True)
class Reputation:
    """Normalised reputation data for one IP address."""

    ip: str
    score: int
    country: str
    isp: str
    total_reports: int
    simulated: bool = False


EVIDENCE_WEIGHT = 15


def simulated_reputation(ip: str, local_events: int = 0) -> Reputation:
    """Return a deterministic offline score for demos and tests.

    A stable base (0-29) is derived from a SHA-256 of the address and raised
    by the number of suspicious events this IP produced in the scanned log,
    so offline results still reflect local evidence.
    """
    digest = hashlib.sha256(ip.encode("utf-8")).digest()
    score = min(100, digest[0] % 30 + EVIDENCE_WEIGHT * max(local_events, 0))
    return Reputation(ip, score, "ZZ", "Simulated ISP", digest[1] % 40, simulated=True)


def parse_abuseipdb_response(ip: str, payload: dict) -> Reputation:
    """Validate and normalise an AbuseIPDB JSON payload."""
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise ThreatIntelError("Unexpected AbuseIPDB response format")
    score = data.get("abuseConfidenceScore")
    if not isinstance(score, int) or not 0 <= score <= 100:
        raise ThreatIntelError("AbuseIPDB returned an invalid confidence score")
    return Reputation(
        ip=ip,
        score=score,
        country=str(data.get("countryCode") or "??")[:2],
        isp=str(data.get("isp") or "unknown")[:100],
        total_reports=int(data.get("totalReports") or 0),
    )


class ThreatIntelClient:
    """Look up IP reputation, using the database as a cache."""

    def __init__(self, db: IocDatabase, api_key: str = "", offline: bool = False,
                 session: requests.Session | None = None) -> None:
        self.db = db
        self._api_key = api_key
        self.offline = offline or not api_key
        self._session = session or requests.Session()
        if self.offline:
            logger.warning("Threat-intel running in OFFLINE mode - scores are simulated")

    def _cached(self, ip: str) -> Reputation | None:
        """Return a cached reputation if it is newer than the cache TTL."""
        row = self.db.get_reputation(ip)
        if row is None:
            return None
        checked = datetime.fromisoformat(row["checked_at"])
        if datetime.now(timezone.utc) - checked > CACHE_TTL:
            return None
        return Reputation(ip, row["score"], row["country"], row["isp"],
                          row["total_reports"], simulated=bool(row["simulated"]))

    def _query_api(self, ip: str) -> Reputation:
        """Call the AbuseIPDB API for a single IP."""
        try:
            response = self._session.get(
                ABUSEIPDB_URL,
                headers={"Key": self._api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as exc:
            raise ThreatIntelError(f"Network error querying AbuseIPDB: {exc}") from exc
        if response.status_code == 429:
            raise ThreatIntelError("AbuseIPDB rate limit reached")
        if response.status_code in (401, 403):
            raise ThreatIntelError("AbuseIPDB rejected the API key")
        if response.status_code != 200:
            raise ThreatIntelError(f"AbuseIPDB returned HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ThreatIntelError("AbuseIPDB returned invalid JSON") from exc
        return parse_abuseipdb_response(ip, payload)

    def lookup(self, ip: str, local_events: int = 0) -> Reputation | None:
        """Return reputation for a public IP, or None for private/invalid IPs.

        ``local_events`` is only used in offline mode (see simulated_reputation).
        """
        try:
            ip = validate_ip(ip)
        except ValidationError:
            logger.warning("Skipping invalid IP %r", ip)
            return None
        if not is_public_ip(ip):
            logger.debug("Skipping non-public IP %s", ip)
            return None

        cached = self._cached(ip)
        if cached:
            logger.debug("Cache hit for %s", ip)
            return cached

        if self.offline:
            reputation = simulated_reputation(ip, local_events)
        else:
            reputation = self._query_api(ip)
        self.db.save_reputation(asdict(reputation))
        return reputation

    def enrich(self, ips: list[str],
               evidence: dict[str, int] | None = None) -> list[Reputation]:
        """Look up a batch of IPs, stopping gracefully on service errors."""
        evidence = evidence or {}
        results: list[Reputation] = []
        for ip in sorted(set(ips))[:MAX_LOOKUPS_PER_RUN]:
            try:
                reputation = self.lookup(ip, evidence.get(ip, 0))
            except ThreatIntelError as exc:
                logger.error("Threat-intel lookup stopped: %s", exc)
                break
            if reputation:
                results.append(reputation)
        logger.info("Enriched %d IP addresses", len(results))
        return results
