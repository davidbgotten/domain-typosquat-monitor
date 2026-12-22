import sqlite3
from datetime import datetime

CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS findings (
    domain     TEXT PRIMARY KEY,
    score      INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
)
"""


def open_db(path: str) -> sqlite3.Connection:
    """Open the history database and create the table if it is missing."""
    db = sqlite3.connect(path)
    db.execute(CREATE_TABLE)
    return db


def save_finding(db: sqlite3.Connection, domain: str, score: int, now: datetime) -> bool:
    """Save a finding. Return True if the domain has not been seen before."""
    seen = now.isoformat()
    row = db.execute("SELECT domain FROM findings WHERE domain = ?", (domain,)).fetchone()
    is_new = row is None

    if is_new:
        db.execute("INSERT INTO findings VALUES (?, ?, ?, ?)", (domain, score, seen, seen))
    else:
        db.execute(
            "UPDATE findings SET score = ?, last_seen = ? WHERE domain = ?",
            (score, seen, domain),
        )
    db.commit()
    return is_new