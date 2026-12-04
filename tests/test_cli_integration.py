"""End-to-end tests of the command-line interface and Analyzer."""

import pytest

from ioc_analyzer import cli
from ioc_analyzer.analyzer import Analyzer
from ioc_analyzer.config import ConfigError, load_config
from ioc_analyzer.database import IocDatabase


@pytest.fixture(name="env")
def fixture_env(tmp_path, monkeypatch):
    """Point the app at a temporary directory in offline mode."""
    monkeypatch.setenv("OFFLINE_MODE", "true")
    monkeypatch.setenv("IOC_DB_PATH", str(tmp_path / "ioc.db"))
    monkeypatch.setenv("IOC_OUTPUT_DIR", str(tmp_path / "out"))
    for name in ("ABUSEIPDB_API_KEY", "SMTP_HOST", "SMTP_SENDER", "ALERT_RECIPIENT"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_analyze_end_to_end(env, sample_log, capsys):
    """Analyze produces reports, charts and an alert file."""
    assert cli.main(["--env-file", "", "analyze", str(sample_log)]) == 0
    out = capsys.readouterr().out
    assert "Brute-force sources : 185.220.101.47" in out
    scan_dir = env / "out" / "scan_0001"
    for name in ("report.json", "indicators.csv", "events_by_type.png",
                 "top_ips.png", "ip_reputation.png"):
        assert (scan_dir / name).exists()
    assert list((env / "out" / "alerts").glob("alert_*.txt"))


def test_top_scans_and_lookup(env, sample_log, capsys):
    """Query sub-commands read from the database populated by analyze."""
    cli.main(["--env-file", "", "analyze", "--no-alert", str(sample_log)])
    capsys.readouterr()
    assert cli.main(["--env-file", "", "top", "--type", "ip", "--limit", "3"]) == 0
    assert "185.220.101.47" in capsys.readouterr().out
    assert cli.main(["--env-file", "", "scans"]) == 0
    assert "sample.log" in capsys.readouterr().out
    assert cli.main(["--env-file", "", "lookup", "8.8.8.8"]) == 0
    assert "(simulated)" in capsys.readouterr().out
    assert env.exists()


def test_empty_database_messages(env, capsys):
    """Query commands handle an empty database politely."""
    assert cli.main(["--env-file", "", "top"]) == 0
    assert "No indicators" in capsys.readouterr().out
    assert cli.main(["--env-file", "", "lookup", "10.1.1.1"]) == 0
    assert "private or reserved" in capsys.readouterr().out
    assert env.exists()


@pytest.mark.parametrize("argv", [
    ["analyze", "does-not-exist.log"],
    ["lookup", "999.999.1.1"],
    ["top", "--limit", "0"],
])
def test_invalid_input_exit_code(env, argv):
    """Invalid input returns exit code 2 instead of a traceback."""
    assert cli.main(["--env-file", "", *argv]) == cli.EXIT_INPUT_ERROR
    assert env.exists()


def test_bad_config_threshold(env, monkeypatch):
    """A non-numeric or out-of-range threshold is a configuration error."""
    monkeypatch.setenv("ALERT_THRESHOLD", "abc")
    with pytest.raises(ConfigError):
        load_config(None)
    monkeypatch.setenv("ALERT_THRESHOLD", "150")
    assert cli.main(["--env-file", "", "scans"]) == cli.EXIT_INPUT_ERROR
    assert env.exists()


def test_bad_email_in_config(env, monkeypatch):
    """Malformed alert addresses are rejected at start-up."""
    monkeypatch.setenv("ALERT_RECIPIENT", "not-an-email")
    with pytest.raises(ConfigError):
        load_config(None)
    assert env.exists()


def test_env_file_loaded(env, monkeypatch):
    """Values in a .env file are read when not already set."""
    monkeypatch.delenv("ALERT_THRESHOLD", raising=False)
    env_file = env / ".env"
    env_file.write_text("ALERT_THRESHOLD=60\n", encoding="utf-8")
    assert load_config(str(env_file)).alert_threshold == 60
    monkeypatch.delenv("ALERT_THRESHOLD", raising=False)


def test_run_many_skips_unreadable(config, sample_log, tmp_path):
    """Batch analysis continues past files that cannot be read."""
    with IocDatabase(config.db_path) as db:
        reports = Analyzer(config, db).run_many(
            [sample_log, tmp_path / "gone.log"], enrich=False, alert=False
        )
    assert len(reports) == 1
