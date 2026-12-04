"""Unit tests for threat-intelligence enrichment (network calls are mocked)."""

from unittest.mock import MagicMock

import pytest
import requests

from ioc_analyzer.threat_intel import (
    ThreatIntelClient, ThreatIntelError, parse_abuseipdb_response, simulated_reputation,
)


def _response(status: int, payload=None) -> MagicMock:
    """Build a fake requests.Response."""
    response = MagicMock(status_code=status)
    response.json.return_value = payload
    return response


GOOD_PAYLOAD = {"data": {"abuseConfidenceScore": 88, "countryCode": "NL",
                         "isp": "Example ISP", "totalReports": 42}}


def test_parse_valid_payload():
    """A well-formed payload is normalised."""
    rep = parse_abuseipdb_response("8.8.8.8", GOOD_PAYLOAD)
    assert (rep.score, rep.country, rep.total_reports) == (88, "NL", 42)


@pytest.mark.parametrize("payload", [
    {}, {"data": None}, {"data": {"abuseConfidenceScore": 150}},
    {"data": {"abuseConfidenceScore": "high"}}, "not a dict",
])
def test_parse_invalid_payload(payload):
    """Malformed or out-of-range responses are rejected."""
    with pytest.raises(ThreatIntelError):
        parse_abuseipdb_response("8.8.8.8", payload)


def test_api_lookup_sends_key_in_header_and_caches(db):
    """The key goes in a header with a timeout; the second call uses the cache."""
    session = MagicMock()
    session.get.return_value = _response(200, GOOD_PAYLOAD)
    client = ThreatIntelClient(db, api_key="secret-key", session=session)

    first = client.lookup("8.8.8.8")
    second = client.lookup("8.8.8.8")

    assert first.score == second.score == 88
    session.get.assert_called_once()
    kwargs = session.get.call_args.kwargs
    assert kwargs["headers"]["Key"] == "secret-key"
    assert "secret-key" not in str(kwargs["params"])
    assert kwargs["timeout"] > 0


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_api_error_statuses(db, status):
    """HTTP errors raise ThreatIntelError."""
    session = MagicMock()
    session.get.return_value = _response(status)
    client = ThreatIntelClient(db, api_key="k", session=session)
    with pytest.raises(ThreatIntelError):
        client.lookup("8.8.8.8")


def test_network_failure_raises(db):
    """Connection problems are wrapped in ThreatIntelError."""
    session = MagicMock()
    session.get.side_effect = requests.ConnectionError("down")
    client = ThreatIntelClient(db, api_key="k", session=session)
    with pytest.raises(ThreatIntelError):
        client.lookup("8.8.8.8")


def test_enrich_stops_gracefully_on_error(db):
    """A rate-limit error ends the batch without crashing."""
    session = MagicMock()
    session.get.return_value = _response(429)
    client = ThreatIntelClient(db, api_key="k", session=session)
    assert not client.enrich(["8.8.8.8", "1.1.1.1"])


def test_private_and_invalid_ips_skipped(db):
    """Private and malformed IPs are never sent to the API."""
    session = MagicMock()
    client = ThreatIntelClient(db, api_key="k", session=session)
    assert client.lookup("10.0.0.1") is None
    assert client.lookup("bogus") is None
    session.get.assert_not_called()


def test_offline_mode_without_key(db):
    """No API key means offline mode with simulated, flagged results."""
    client = ThreatIntelClient(db, api_key="")
    rep = client.lookup("8.8.8.8")
    assert client.offline and rep.simulated
    assert db.get_reputation("8.8.8.8")["simulated"] == 1


def test_simulated_score_is_deterministic_and_bounded():
    """Same input gives the same score; evidence raises it but caps at 100."""
    assert simulated_reputation("8.8.8.8").score == simulated_reputation("8.8.8.8").score
    assert simulated_reputation("8.8.8.8", local_events=50).score == 100
    assert simulated_reputation("8.8.8.8", local_events=-3).score < 30
