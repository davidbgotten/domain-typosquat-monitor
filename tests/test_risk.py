from datetime import datetime, timedelta, timezone

import pytest

from typosquat_monitor.models import Technique
from typosquat_monitor.risk import risk_level, risk_score

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("technique", "age_days", "expected"),
    [
        (Technique.OMISSION, 3, 70),
        (Technique.OMISSION, 29, 70),
        (Technique.OMISSION, 30, 45),
        (Technique.OMISSION, 365, 20),
        (Technique.HOMOGLYPH, 3, 90),
        (Technique.HOMOGLYPH, 9000, 40),
    ],
)
def test_score_depends_on_age_and_technique(
    technique: Technique, age_days: int, expected: int
) -> None:
    registered = NOW - timedelta(days=age_days)
    assert risk_score(technique, registered, NOW) == expected


def test_unknown_date_gives_some_risk() -> None:
    assert risk_score(Technique.OMISSION, None, NOW) == 30


@pytest.mark.parametrize(
    ("score", "expected"),
    [(39, "low"), (40, "medium"), (69, "medium"), (70, "high")],
)
def test_risk_level_boundaries(score: int, expected: str) -> None:
    assert risk_level(score) == expected