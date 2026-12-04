"""Unit tests for input validation, including edge cases."""

import pytest

from ioc_analyzer import validators as v
from ioc_analyzer.validators import ValidationError


@pytest.mark.parametrize("value, expected", [
    ("192.168.1.1", "192.168.1.1"),
    (" 8.8.8.8 ", "8.8.8.8"),
    ("2001:db8::1", "2001:db8::1"),
])
def test_validate_ip_accepts_valid(value, expected):
    """Valid IPv4/IPv6 addresses are normalised."""
    assert v.validate_ip(value) == expected


@pytest.mark.parametrize("value", ["", "256.1.1.1", "1.2.3", "abc", "1.2.3.4.5"])
def test_validate_ip_rejects_invalid(value):
    """Malformed addresses raise ValidationError."""
    with pytest.raises(ValidationError):
        v.validate_ip(value)


@pytest.mark.parametrize("value, expected", [
    ("8.8.8.8", True), ("10.0.0.1", False), ("127.0.0.1", False),
    ("192.0.2.1", False), ("not-an-ip", False),
])
def test_is_public_ip(value, expected):
    """Only globally routable addresses count as public."""
    assert v.is_public_ip(value) is expected


def test_validate_domain_lowercases_and_strips_dot():
    """Domains are normalised to lower case without a trailing dot."""
    assert v.validate_domain("Evil.Example.COM.") == "evil.example.com"


@pytest.mark.parametrize("value", ["-bad.com", "nodot", "a" * 64 + ".com", "bad..com"])
def test_validate_domain_rejects_invalid(value):
    """Invalid labels and lengths are rejected."""
    with pytest.raises(ValidationError):
        v.validate_domain(value)


def test_validate_email():
    """Well-formed addresses pass and malformed ones fail."""
    assert v.validate_email("analyst@example.com") == "analyst@example.com"
    with pytest.raises(ValidationError):
        v.validate_email("not-an-email")


@pytest.mark.parametrize("digest, algo", [
    ("a" * 32, "md5"), ("b" * 40, "sha1"), ("c" * 64, "sha256"),
])
def test_hash_type(digest, algo):
    """Hash type is inferred from digest length."""
    assert v.hash_type(digest) == algo


@pytest.mark.parametrize("digest", ["a" * 31, "z" * 32, ""])
def test_hash_type_rejects_invalid(digest):
    """Wrong lengths and non-hex characters are rejected."""
    with pytest.raises(ValidationError):
        v.hash_type(digest)


@pytest.mark.parametrize("value", [0, 50, 100])
def test_threshold_boundaries_accepted(value):
    """0 and 100 are valid boundary values."""
    assert v.validate_threshold(value) == value


@pytest.mark.parametrize("value", [-1, 101, True, "50"])
def test_threshold_out_of_range(value):
    """Values outside 0-100, booleans and strings are rejected."""
    with pytest.raises(ValidationError):
        v.validate_threshold(value)


@pytest.mark.parametrize("value", [0, 1001, -5, True])
def test_validate_limit_rejects(value):
    """Limits must be positive integers no larger than the maximum."""
    with pytest.raises(ValidationError):
        v.validate_limit(value)


def test_validate_log_path_ok(sample_log):
    """An existing non-empty .log file is accepted and resolved."""
    assert v.validate_log_path(str(sample_log)) == sample_log.resolve()


def test_validate_log_path_errors(tmp_path):
    """Missing, empty, wrong-type and blank paths are rejected."""
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    wrong = tmp_path / "data.exe"
    wrong.write_text("x", encoding="utf-8")
    for bad in ["", "   ", str(tmp_path / "missing.log"), str(empty), str(wrong)]:
        with pytest.raises(ValidationError):
            v.validate_log_path(bad)


def test_validate_log_path_too_large(tmp_path, monkeypatch):
    """Files above the size cap are rejected."""
    big = tmp_path / "big.log"
    big.write_text("12345", encoding="utf-8")
    monkeypatch.setattr(v, "MAX_LOG_FILE_BYTES", 4)
    with pytest.raises(ValidationError):
        v.validate_log_path(str(big))
