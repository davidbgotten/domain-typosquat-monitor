import json
import urllib.error
import urllib.request
from datetime import datetime

RDAP_URL = "https://rdap.org/domain/"


def registration_date(domain: str) -> datetime | None:
    """Return when a domain was registered, or None if unknown."""
    try:
        with urllib.request.urlopen(RDAP_URL + domain, timeout=10) as response:
            data = json.load(response)
    except (urllib.error.URLError, TimeoutError):
        return None

    for event in data.get("events", []):
        if event["eventAction"] == "registration":
            return datetime.fromisoformat(event["eventDate"])
    return None