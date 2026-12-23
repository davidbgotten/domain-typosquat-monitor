"""Tests for the argparse front-end."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone

import pytest

from typosquat_monitor.cli import main

@pytest.fixture(autouse=True)
def use_temp_folder(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)

def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), out=out)
    return code, out.getvalue()


def test_generate_text_output() -> None:
    code, output = run("generate", "example.com", "-t", "omission")
    assert code == 0
    lines = output.splitlines()
    assert lines
    assert all(line.split()[0] == "omission" for line in lines)
    assert any(line.split()[1] == "exmple.com" for line in lines)


def test_generate_text_shows_unicode_for_idn() -> None:
    _, output = run("generate", "apple.com", "-t", "homoglyph")
    assert "(\u0430pple.com)" in output


def test_generate_json_output() -> None:
    code, output = run("generate", "example.com", "-t", "tld-swap", "--tld", "net", "-f", "json")
    assert code == 0
    assert json.loads(output) == [
        {"domain": "example.net", "display": "example.net", "technique": "tld-swap", "is_idn": False}
    ]


def test_invalid_domain_exits_with_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        run("generate", "https://example.com")
    assert exc.value.code == 2
    assert "bare domain" in capsys.readouterr().err


def test_unknown_technique_is_rejected(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        run("generate", "example.com", "-t", "nope")
    assert exc.value.code == 2
    assert "unknown technique" in capsys.readouterr().err


def test_command_is_required() -> None:
    with pytest.raises(SystemExit) as exc:
        run()
    assert exc.value.code == 2

@pytest.mark.parametrize(
    ("registered", "expected"),
        [
        (datetime(2000, 1, 1, tzinfo=timezone.utc), "2000-01-01  risk: low (20)"),
        (None, "unknown  risk: low (30)"),
    ],
)
def test_check_prints_only_live_domains(
    monkeypatch: pytest.MonkeyPatch, registered: datetime | None, expected: str
) -> None:
    def fake_resolve(domain: str) -> list[str]:
        return ["192.0.2.1", "192.0.2.2"] if domain == "exmple.com" else []

    monkeypatch.setattr("typosquat_monitor.cli.resolve", fake_resolve)
    monkeypatch.setattr("typosquat_monitor.cli.registration_date", lambda domain: registered)
    monkeypatch.setattr("typosquat_monitor.cli.RDAP_PAUSE_SECONDS", 0)
    code, output = run("check", "example.com", "-t", "omission")
    assert code == 0
    assert output == f"exmple.com  192.0.2.1, 192.0.2.2  registered: {expected}  NEW\n"


def test_check_prints_nothing_when_no_domain_is_live(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: [])
    code, output = run("check", "example.com", "-t", "omission")
    assert code == 0
    assert output == ""

def test_check_marks_new_domain_as_high_risk(monkeypatch: pytest.MonkeyPatch) -> None:
    three_days_ago = datetime.now(timezone.utc) - timedelta(days=3)
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: ["192.0.2.1"])
    monkeypatch.setattr("typosquat_monitor.cli.registration_date", lambda domain: three_days_ago)
    monkeypatch.setattr("typosquat_monitor.cli.RDAP_PAUSE_SECONDS", 0)
    code, output = run("check", "example.com", "-t", "omission")
    assert code == 0
    assert "risk: high (70)" in output

def test_check_marks_domain_as_new_only_the_first_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: ["192.0.2.1"])
    monkeypatch.setattr("typosquat_monitor.cli.registration_date", lambda domain: None)
    monkeypatch.setattr("typosquat_monitor.cli.RDAP_PAUSE_SECONDS", 0)
    _, first = run("check", "example.com", "-t", "omission")
    _, second = run("check", "example.com", "-t", "omission")
    assert "NEW" in first
    assert "NEW" not in second

def test_alert_reports_new_risky_domain_only_once(monkeypatch: pytest.MonkeyPatch) -> None:
    three_days_ago = datetime.now(timezone.utc) - timedelta(days=3)
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: ["192.0.2.1"])
    monkeypatch.setattr("typosquat_monitor.cli.registration_date", lambda domain: three_days_ago)
    monkeypatch.setattr("typosquat_monitor.cli.RDAP_PAUSE_SECONDS", 0)

    code, output = run("check", "example.com", "-t", "omission", "--alert")
    assert code == 3
    assert "risk: high (70)" in output

    code, output = run("check", "example.com", "-t", "omission", "--alert")
    assert code == 0
    assert output == ""


def test_alert_ignores_low_risk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: ["192.0.2.1"])
    monkeypatch.setattr("typosquat_monitor.cli.registration_date", lambda domain: None)
    monkeypatch.setattr("typosquat_monitor.cli.RDAP_PAUSE_SECONDS", 0)
    code, output = run("check", "example.com", "-t", "omission", "--alert")
    assert code == 0
    assert output == ""