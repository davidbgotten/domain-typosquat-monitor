# domain-typosquat-monitor

A small, dependency-free Python CLI that finds typosquatting and phishing
look-alikes of a domain you want to protect.

> **Status:** work in progress. The offline domain generator works today;
> DNS/RDAP lookups, risk scoring, history and alerting are coming next.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

typosquat-monitor generate example.com
typosquat-monitor generate example.com -t homoglyph -f json
typosquat-monitor generate bøker.no --tld com --tld se
pytest
```

`generate` is fully offline: it never resolves or contacts any of the
candidate domains.

## Techniques

| Technique       | Example (`example.com`)          |
|-----------------|----------------------------------|
| `omission`      | `exmple.com`                     |
| `transposition` | `exmaple.com`                    |
| `repetition`    | `exammple.com`                   |
| `homoglyph`     | `examp1e.com`, `еxample.com` (Cyrillic `е`) |
| `bitsquat`      | `dxample.com`                    |
| `tld-swap`      | `example.net`                    |

Internationalised candidates are printed as punycode (what DNS uses) together
with their Unicode form (what a victim sees).

## Requirements

Python 3.11+. No runtime dependencies outside the standard library.
