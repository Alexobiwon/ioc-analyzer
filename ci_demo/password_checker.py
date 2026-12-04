"""Simple password-strength checker used to demonstrate the CI pipeline.

This is the "clean" version: it passes Pylint with 10/10 and Bandit with no
findings. See the ``failing_examples`` folder for versions that fail.
"""

import getpass
import logging
import string

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

MIN_LENGTH = 12


def score_password(password: str) -> int:
    """Return a strength score from 0 to 5."""
    checks = [
        len(password) >= MIN_LENGTH,
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation for c in password),
    ]
    return sum(checks)


def describe(score: int) -> str:
    """Translate a numeric score into a label."""
    if score >= 5:
        return "strong"
    if score >= 3:
        return "moderate"
    return "weak"


def main() -> None:
    """Prompt for a password without echoing it and report its strength."""
    password = getpass.getpass("Enter a password to test: ")
    if not password:
        logger.error("No password entered")
        return
    label = describe(score_password(password))
    logger.info("Password strength: %s", label)  # the password itself is never logged


if __name__ == "__main__":
    main()
