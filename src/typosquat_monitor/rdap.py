import json
import urllib.request
from datetime import datetime, timezone

RDAP_URL = "https://rdap.org/domain/"


def registration_date(domain: str) -> datetime | None:
    """Return when a domain was registered, or None if unknown."""
    try:
        with urllib.request.urlopen(RDAP_URL + domain, timeout=10) as response:
            data = json.load(response)

        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                date = datetime.fromisoformat(event.get("eventDate", ""))
                if date.tzinfo is None:
                    date = date.replace(tzinfo=timezone.utc)
                return date
    except (OSError, ValueError):
        return None
    return None