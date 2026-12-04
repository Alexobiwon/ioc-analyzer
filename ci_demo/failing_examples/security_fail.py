"""Deliberately insecure script - fails Bandit (but is Pylint-clean).

DO NOT USE. Each function contains a classic vulnerability that the static
analyser is expected to catch in the CI pipeline.
"""

import hashlib
import subprocess  # B404: subprocess module imported

ADMIN_PASSWORD = "SuperSecret123!"  # B105: hard-coded password


def hash_password(password: str) -> str:
    """Hash with MD5 - weak algorithm (B324)."""
    return hashlib.md5(password.encode()).hexdigest()


def ping(host: str) -> str:
    """Run a shell command built from user input (B602 command injection)."""
    return subprocess.check_output("ping -c 1 " + host, shell=True, text=True)


def calculate(expression: str) -> int:
    """Evaluate user input as code (B307 use of eval)."""
    return eval(expression)  # pylint: disable=eval-used


def login(password: str) -> bool:
    """Compare against the hard-coded secret."""
    return password == ADMIN_PASSWORD
