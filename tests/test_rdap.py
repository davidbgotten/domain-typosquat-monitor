import io
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

import pytest
from typosquat_monitor import rdap


def test_returns_registration_date(monkeypatch) -> None:
    answer = {
        "events": [
            {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        ]
    }
    fake_response = io.BytesIO(json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout: fake_response)

    assert rdap.registration_date("example.com") == datetime(1995, 8, 14, 4, tzinfo=timezone.utc)


def test_returns_none_when_lookup_fails(monkeypatch) -> None:
    def fake(url, timeout):
        raise urllib.error.URLError("not found")

    monkeypatch.setattr(urllib.request, "urlopen", fake)

    assert rdap.registration_date("finnesikke.com") is None



@pytest.mark.parametrize("error", [ConnectionResetError(), TimeoutError()])
def test_returns_none_when_connection_breaks(monkeypatch, error) -> None:
    def fake(url, timeout):
        raise error

    monkeypatch.setattr(urllib.request, "urlopen", fake)

    assert rdap.registration_date("example.com") is None


def test_returns_none_when_answer_is_not_json(monkeypatch) -> None:
    fake_response = io.BytesIO(b"<html>Server error</html>")
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout: fake_response)

    assert rdap.registration_date("example.com") is None



@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([{"eventDate": "2020-01-01T00:00:00Z"}], None),
        ([{"eventAction": "registration"}], None),
        ([{"eventAction": "registration", "eventDate": "not a date"}], None),
        (
            [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00"}],
            datetime(2020, 1, 1, tzinfo=timezone.utc),
        ),
    ],
)
def test_handles_incomplete_events(monkeypatch, events, expected) -> None:
    fake_response = io.BytesIO(json.dumps({"events": events}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout: fake_response)

    assert rdap.registration_date("example.com") == expected