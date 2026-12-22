"""Tests for the argparse front-end."""

from __future__ import annotations

import io
import json
from datetime import datetime

import pytest

from typosquat_monitor.cli import main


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
    [(datetime(2026, 12, 19), "2026-12-19"), (None, "unknown")],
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
    assert output == f"exmple.com  192.0.2.1, 192.0.2.2  registered: {expected}\n"


def test_check_prints_nothing_when_no_domain_is_live(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("typosquat_monitor.cli.resolve", lambda domain: [])
    code, output = run("check", "example.com", "-t", "omission")
    assert code == 0
    assert output == ""