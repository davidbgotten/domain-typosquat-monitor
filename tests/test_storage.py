from datetime import datetime, timezone

import pytest

from typosquat_monitor.storage import open_db, save_finding

MONDAY = datetime(2026, 12, 21, tzinfo=timezone.utc)
TUESDAY = datetime(2026, 12, 22, tzinfo=timezone.utc)


@pytest.fixture
def db():
    connection = open_db(":memory:")
    yield connection
    connection.close()


def test_domain_is_new_only_the_first_time(db) -> None:
    assert save_finding(db, "exmple.com", 70, MONDAY) is True
    assert save_finding(db, "exmple.com", 70, TUESDAY) is False
    assert save_finding(db, "examle.com", 20, TUESDAY) is True


def test_update_keeps_first_seen(db) -> None:
    save_finding(db, "exmple.com", 70, MONDAY)
    save_finding(db, "exmple.com", 45, TUESDAY)

    rows = db.execute("SELECT * FROM findings").fetchall()

    assert rows == [("exmple.com", 45, MONDAY.isoformat(), TUESDAY.isoformat())]


def test_history_survives_a_restart(tmp_path) -> None:
    path = str(tmp_path / "history.db")
    db = open_db(path)
    save_finding(db, "exmple.com", 70, MONDAY)
    db.close()

    db = open_db(path)
    assert save_finding(db, "exmple.com", 70, TUESDAY) is False
    db.close()