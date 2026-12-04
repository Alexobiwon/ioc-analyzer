"""Unit tests for IOC extraction and attack detection."""

from ioc_analyzer.parser import ParseResult, detect_attacks, parse_line, parse_log_file


def _types(result: ParseResult) -> set[str]:
    """Return the set of indicator types found."""
    return {ind.ioc_type for ind in result.indicators}


def test_parse_log_file_finds_every_ioc_type(sample_log):
    """The sample log yields IPs, URLs, domains, emails and hashes."""
    result = parse_log_file(sample_log)
    assert result.lines_processed == 10
    assert {"ip", "url", "domain", "email", "sha256"} <= _types(result)


def test_brute_force_detected_at_threshold(sample_log):
    """Five failed logins from one IP triggers a brute-force event."""
    result = parse_log_file(sample_log)
    assert result.brute_force_ips() == {"185.220.101.47": 5}
    assert any(e.event_type == "brute_force" for e in result.events)


def test_brute_force_not_detected_below_threshold():
    """Four failures is below the threshold."""
    result = ParseResult("x")
    for i in range(4):
        parse_line(f"Failed password for root from 1.2.3.4 port {i}", i, result)
    assert not result.brute_force_ips()


def test_invalid_octets_are_not_ips():
    """Values such as 999.1.1.1 are not extracted as IP addresses."""
    result = ParseResult("x")
    parse_line("connection from 999.1.1.1 and 300.300.300.300", 1, result)
    assert not [i for i in result.indicators if i.ioc_type == "ip"]


def test_url_encoded_sql_injection_detected():
    """Signatures match after URL decoding."""
    events = detect_attacks("1.1.1.1 GET /a?id=1%27%20OR%20%271%27=%271", 1)
    assert [e.event_type for e in events] == ["sql_injection"]
    assert events[0].source_ip == "1.1.1.1"


def test_multiple_signatures_on_one_line():
    """A line can trigger several signatures."""
    events = detect_attacks('5.5.5.5 "GET /../../etc/passwd" "Nikto/2.5"', 1)
    assert {e.event_type for e in events} == {"path_traversal", "scanner"}


def test_benign_line_has_no_events():
    """Normal traffic produces no security events."""
    assert not detect_attacks('1.1.1.1 "GET /index.html HTTP/1.1" 200', 1)


def test_unknown_source_ip():
    """Lines without an IP get 'unknown' as the source."""
    events = detect_attacks("payload <script>alert(1)</script>", 1)
    assert events[0].source_ip == "unknown"


def test_unique_indicators_counts_duplicates():
    """Repeated indicators are counted, not duplicated."""
    result = ParseResult("x")
    parse_line("8.8.8.8 8.8.8.8", 1, result)
    assert result.unique_indicators()[("ip", "8.8.8.8")] == 2


def test_blank_and_binary_lines_are_tolerated(tmp_path):
    """Blank lines and undecodable bytes do not crash the parser."""
    path = tmp_path / "odd.log"
    path.write_bytes(b"\n\n\xff\xfe garbage 8.8.8.8\n")
    result = parse_log_file(path)
    assert result.lines_processed == 3
    assert ("ip", "8.8.8.8") in result.unique_indicators()
