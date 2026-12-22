from datetime import datetime

from typosquat_monitor.models import Technique


def risk_score(technique: Technique, registered: datetime | None, now: datetime) -> int:
    """Return a risk score from 0 to 100 for a look-alike domain that is live in DNS."""
    score = 20  # it is live in DNS

    if registered is None:
        score += 10
    else:
        age_days = (now - registered).days
        if age_days < 30:
            score += 50
        elif age_days < 365:
            score += 25

    if technique == Technique.HOMOGLYPH:
        score += 20

    return score


def risk_level(score: int) -> str:
    """Translate a score into low, medium or high."""
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"