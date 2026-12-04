# IOC Analyzer v2 - User's Guide

**Author:** Obinna Obiora  |  **Course project:** Project 2 - Automating Secure Coding with CI/CD Pipelines

IOC Analyzer reads security log files (SSH/auth logs, web server access logs,
mail and antivirus logs), extracts indicators of compromise (IP addresses,
domains, URLs, email addresses, MD5/SHA1/SHA256 hashes), detects attacks
(brute-force logins, SQL injection, XSS, path traversal, command injection,
scanner tools), stores everything in a SQLite database, enriches public IPs
with the AbuseIPDB threat-intelligence API, emails an alert for high-risk
IPs and produces charts plus JSON/CSV reports.

## 1. Components

| File | Purpose |
|---|---|
| `ioc_analyzer/cli.py` | Command-line interface (`analyze`, `top`, `scans`, `lookup`) |
| `ioc_analyzer/analyzer.py` | Orchestrates a full run: parse, store, enrich, report, alert |
| `ioc_analyzer/parser.py` | Streams logs, extracts IOCs, matches attack signatures |
| `ioc_analyzer/validators.py` | Validation of every external input |
| `ioc_analyzer/database.py` | SQLite storage with parameterised queries |
| `ioc_analyzer/threat_intel.py` | AbuseIPDB API client with caching and offline mode |
| `ioc_analyzer/notifier.py` | SMTP/STARTTLS email alerts with local-file fallback |
| `ioc_analyzer/visualizer.py` | matplotlib charts |
| `ioc_analyzer/reporter.py` | JSON and CSV export (CSV-injection safe) |
| `ioc_analyzer/config.py` | Settings and secrets loaded from environment / `.env` |
| `ioc_analyzer/logging_setup.py` | Console and rotating file logging |
| `tests/` | 93 pytest unit and integration tests |
| `.github/workflows/ci.yml` | GitHub Actions pipeline: Pylint, Bandit, pip-audit, pytest |
| `ci_demo/` | Small demo project with passing and failing examples for the pipeline |

## 2. Requirements

- Python 3.11 or newer
- Git and a GitHub account (for the CI pipeline)
- Optional: a free AbuseIPDB API key, and an SMTP account for email alerts
  (for Gmail create an App Password; do not use your normal password)

## 3. Installation

**Windows (PowerShell, VS Code terminal):**

```powershell
cd obinna-project2
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
```

**Linux / macOS:**

```bash
cd obinna-project2
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

(`requirements.txt` alone is enough to run the app; `requirements-dev.txt`
adds Pylint, Bandit, pip-audit and pytest.)

## 4. Configuration and secrets management

Secrets are never written in the source code.

1. Copy the template: `copy .env.example .env` (Windows) or `cp .env.example .env`.
2. Edit `.env` and add your `ABUSEIPDB_API_KEY` and, optionally, the SMTP values.
3. `.env` is listed in `.gitignore`, so it is never pushed to GitHub.
4. Variables already set in the environment override `.env`, which is how
   GitHub Actions secrets or a server's secret store would supply them.
5. The API key travels only in an HTTPS request header, and the SMTP password
   is excluded from object representations so it cannot appear in logs.

**No key? Use offline mode.** Set `OFFLINE_MODE=true` in `.env`. Lookups then
return deterministic simulated scores (clearly labelled "simulated") that
rise with the number of attacks seen from each IP, so every feature can be
demonstrated without network access. If SMTP is not configured, alerts are
written to `output/alerts/` instead of being emailed.

## 5. Running the application

```bash
# Analyse the sample logs
python -m ioc_analyzer analyze sample_logs/auth.log
python -m ioc_analyzer analyze sample_logs/access.log

# Options
python -m ioc_analyzer analyze my.log --no-enrich   # skip API lookups
python -m ioc_analyzer analyze my.log --no-alert    # do not send an alert
python -m ioc_analyzer -v analyze my.log            # debug logging

# Query stored results
python -m ioc_analyzer top --limit 10
python -m ioc_analyzer top --type domain
python -m ioc_analyzer scans
python -m ioc_analyzer lookup 185.220.101.47

python -m ioc_analyzer --help
```

Each analysis writes to `output/scan_NNNN/`:

- `report.json` - full summary (counts, brute-force sources, reputation)
- `indicators.csv` - every unique indicator with its count
- `events_by_type.png`, `top_ips.png`, `ip_reputation.png` - charts

Alerts go to email or `output/alerts/`; the audit log is `output/logs/ioc_analyzer.log`;
the database is `data/ioc_analyzer.db`.

Exit codes: `0` success, `2` invalid input or configuration, `1` runtime error.

## 6. Quality and security checks (same commands the pipeline runs)

```bash
pylint ioc_analyzer tests --fail-under=10      # expect 10.00/10
bandit -c pyproject.toml -r ioc_analyzer       # expect "No issues identified"
pip-audit -r requirements.txt                  # expect "No known vulnerabilities"
pytest --cov=ioc_analyzer                      # expect 93 passed
```

In VS Code install the **Pylint** extension (Microsoft) so issues are
underlined while you type; Bandit runs from the terminal and in CI.

## 7. CI/CD pipeline (GitHub Actions)

1. Create an empty GitHub repository.
2. From the project folder:

   ```bash
   git init
   git add .
   git commit -m "IOC Analyzer v2 with CI pipeline"
   git branch -M main
   git remote add origin https://github.com/<you>/<repo>.git
   git push -u origin main
   ```

3. Open the **Actions** tab. Every push runs three jobs: **Lint** (fails below
   10/10), **Security** (Bandit SAST, uploads a JSON report, then pip-audit),
   and **Unit tests** on Python 3.11, 3.12 and 3.13 (run only after lint and
   security pass).
4. The tests run in offline mode, so no secrets are needed in CI. If you later
   add a live-API job, store the key under *Settings > Secrets and variables >
   Actions* and reference it as `${{ secrets.ABUSEIPDB_API_KEY }}`.

For the pass/fail demonstration with a simple script, follow `ci_demo/DEMO_STEPS.md`.

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `AbuseIPDB rejected the API key` | Check `ABUSEIPDB_API_KEY` in `.env`, or set `OFFLINE_MODE=true` |
| `AbuseIPDB rate limit reached` | Free tier allows 1,000 checks/day; results are cached for 24 h |
| `Email delivery failed` | Check SMTP values; Gmail needs an App Password. The alert is still saved in `output/alerts/` |
| `Unsupported file type` | Only `.log` and `.txt` files up to 50 MB are accepted |
