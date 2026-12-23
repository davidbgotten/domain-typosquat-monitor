"""Command-line interface.

Kept deliberately thin: it parses arguments, calls the library and formats
output. All logic lives in importable modules so it can be tested and reused
without going through ``argparse``.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections.abc import Sequence
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
from typing import TextIO

from typosquat_monitor import __version__
from typosquat_monitor.generator import generate
from typosquat_monitor.models import Candidate, Technique
from typosquat_monitor.rdap import registration_date
from typosquat_monitor.resolver import resolve
from typosquat_monitor.risk import risk_level, risk_score
from typosquat_monitor.storage import open_db, save_finding


EXIT_OK = 0
EXIT_USAGE = 2
EXIT_ALERT = 3
ALERT_MIN_SCORE = 40
RDAP_PAUSE_SECONDS = 1

logger = logging.getLogger("typosquat_monitor")


def _technique(value: str) -> Technique:
    try:
        return Technique(value)
    except ValueError:
        choices = ", ".join(t.value for t in Technique)
        raise argparse.ArgumentTypeError(f"unknown technique {value!r} (choose from {choices})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="typosquat-monitor",
        description="Detect typosquatting and phishing look-alikes of a domain.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="more logging (-v info, -vv debug)"
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    gen = sub.add_parser(
        "generate",
        help="list look-alike domains without any network lookups",
        description="Generate look-alike domains offline. Nothing is resolved or contacted.",
    )
    gen.add_argument("domain", help="domain to protect, e.g. example.com")
    gen.add_argument(
        "-t",
        "--technique",
        dest="techniques",
        action="append",
        type=_technique,
        metavar="NAME",
        help="only use this technique (repeatable). "
        f"Choices: {', '.join(t.value for t in Technique)}",
    )
    gen.add_argument(
        "--tld",
        dest="tlds",
        action="append",
        metavar="TLD",
        help="TLD to try for tld-swap (repeatable; replaces the default list)",
    )
    gen.add_argument(
        "-f", "--format", choices=("text", "json"), default="text", help="output format"
    )
    gen.set_defaults(handler=_cmd_generate)

    chk = sub.add_parser("check", help="list look-alike domains that are live in DNS")
    chk.add_argument("domain", help ="domain to protect, e.g example.com")
    chk.add_argument("-t", "--technique", dest="techniques", action="append", type=_technique, metavar="NAME", help="only use this technique (repeatable)",)
    chk.add_argument("--db", default="history.db", help="history file (default: %(default)s)")
    chk.add_argument("--alert", action="store_true", help="only show new domains with medium or high risk")
    chk.set_defaults(handler=_cmd_check)
    return parser


def _write_candidates(candidates: Sequence[Candidate], fmt: str, out: TextIO) -> None:
    if fmt == "json":
        payload = [asdict(c) | {"is_idn": c.is_idn} for c in candidates]
        json.dump(payload, out, ensure_ascii=False, indent=2)
        out.write("\n")
        return
    width = max((len(t.value) for t in Technique), default=0)
    for c in candidates:
        # Show the Unicode form next to punycode so homoglyphs are obvious.
        extra = f"  ({c.display})" if c.is_idn else ""
        out.write(f"{c.technique.value:<{width}}  {c.domain}{extra}\n")


def _cmd_generate(args: argparse.Namespace, out: TextIO) -> int:
    candidates = generate(args.domain, techniques=args.techniques, tlds=args.tlds)
    _write_candidates(candidates, args.format, out)
    logger.info("%d candidates generated", len(candidates))
    return EXIT_OK

def _cmd_check(args: argparse.Namespace, out: TextIO) -> int:
    candidates = generate(args.domain, techniques=args.techniques)
    now = datetime.now(timezone.utc)
    alerts = 0
    with closing(open_db(args.db)) as db:
        for c in candidates:
            ips = resolve(c.domain)
            if ips:
                registered = registration_date(c.domain)
                date_text = registered.date().isoformat() if registered else "unknown"
                score = risk_score(c.technique, registered, now)
                level = risk_level(score)
                is_new = save_finding(db, c.domain, score, now)
                new_text = "  NEW" if is_new else ""
                is_alert = is_new and score >= ALERT_MIN_SCORE
                if is_alert:
                    alerts += 1
                if is_alert or not args.alert:
                    out.write(
                        f"{c.domain}  {', '.join(ips)}  registered: {date_text}"
                        f"  risk: {level} ({score}){new_text}\n"
                    )
                time.sleep(RDAP_PAUSE_SECONDS)  # avoid hammering RDAP servers
    if args.alert and alerts > 0:
        return EXIT_ALERT
    return EXIT_OK


def _configure_logging(verbosity: int) -> None:
    level = logging.WARNING - 10 * min(verbosity, 2)
    # Logs go to stderr so stdout stays clean for piping (e.g. into jq).
    logging.basicConfig(level=level, stream=sys.stderr, format="%(levelname)s %(name)s: %(message)s")


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)
    if out is None:
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8")
        out = sys.stdout
    try:
        return args.handler(args, out or sys.stdout)
    except ValueError as exc:
        # Input errors are expected; show a clean message, not a traceback.
        parser.error(str(exc))
        return EXIT_USAGE  # unreachable: parser.error exits


if __name__ == "__main__":
    raise SystemExit(main())
