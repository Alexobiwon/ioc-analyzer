"""Chart generation with matplotlib.

The non-interactive "Agg" backend is used so charts render on headless
servers and in CI without a display.
"""

import logging
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # pylint: disable=wrong-import-position

logger = logging.getLogger(__name__)

BAR_COLOR = "#2a6f97"
RISK_COLORS = {"high": "#c0392b", "medium": "#e67e22", "low": "#27ae60"}


def risk_band(score: int, threshold: int = 75) -> str:
    """Map an abuse score to a colour band relative to the alert threshold."""
    if score >= threshold:
        return "high"
    if score >= threshold // 3:
        return "medium"
    return "low"


def plot_event_counts(event_counts: dict[str, int], out_dir: Path) -> Path | None:
    """Bar chart of detected security events by type."""
    if not event_counts:
        logger.info("No events to chart")
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    items = sorted(event_counts.items(), key=lambda kv: kv[1], reverse=True)
    labels = [k.replace("_", " ") for k, _ in items]
    values = [v for _, v in items]

    fig, axis = plt.subplots(figsize=(8, 4.5))
    axis.barh(labels, values, color=BAR_COLOR)
    axis.invert_yaxis()
    axis.set_xlabel("Occurrences")
    axis.set_title("Security events by type")
    for idx, value in enumerate(values):
        axis.text(value, idx, f" {value}", va="center")
    fig.tight_layout()
    path = out_dir / "events_by_type.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("Saved chart %s", path)
    return path


def plot_top_ips(ip_counts: list[tuple[str, int]], out_dir: Path) -> Path | None:
    """Bar chart of the most active source IP addresses."""
    if not ip_counts:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    labels = [ip for ip, _ in ip_counts]
    values = [count for _, count in ip_counts]

    fig, axis = plt.subplots(figsize=(8, 4.5))
    axis.barh(labels, values, color=BAR_COLOR)
    axis.invert_yaxis()
    axis.set_xlabel("Appearances in log")
    axis.set_title("Top source IP addresses")
    fig.tight_layout()
    path = out_dir / "top_ips.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("Saved chart %s", path)
    return path


def plot_reputation(scores: list[tuple[str, int]], out_dir: Path,
                    threshold: int = 75) -> Path | None:
    """Colour-coded chart of abuse-confidence scores per IP."""
    if not scores:
        return None
    out_dir.mkdir(parents=True, exist_ok=True)
    ordered = sorted(scores, key=lambda kv: kv[1], reverse=True)
    labels = [ip for ip, _ in ordered]
    values = [score for _, score in ordered]
    colors = [RISK_COLORS[risk_band(v, threshold)] for v in values]

    fig, axis = plt.subplots(figsize=(8, 4.5))
    axis.barh(labels, values, color=colors)
    axis.invert_yaxis()
    axis.set_xlim(0, 100)
    axis.axvline(threshold, color="#555555", linestyle="--", linewidth=1)
    axis.set_xlabel("Abuse confidence score (0-100)")
    axis.set_title("IP reputation (dashed line = alert threshold)")
    fig.tight_layout()
    path = out_dir / "ip_reputation.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("Saved chart %s", path)
    return path
