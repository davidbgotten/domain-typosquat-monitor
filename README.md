# domain-typosquat-monitor

[![tests](https://github.com/davidbgotten/domain-typosquat-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/davidbgotten/domain-typosquat-monitor/actions/workflows/tests.yml)

A Python command-line tool that finds typosquatting and phishing look-alikes
of a domain you want to protect. It checks which ones are live, scores the
risk and alerts you when a new one appears.

No runtime dependencies outside the Python standard library.

**[Try the interactive demo](https://davidbgotten.github.io/domain-typosquat-monitor/)**, which
shows how it works in the browser with simulated DNS answers and dates.

## What it does

1. **Generates** look-alike domains with six techniques, fully offline.
2. **Resolves** each one in DNS to see if it is live.
3. **Looks up** the registration date with RDAP, the successor to WHOIS.
4. **Scores** the risk from 0 to 100.
5. **Remembers** findings in SQLite, so new domains stand out.

## Quick start

Requires Python 3.11 or newer.

```bash
git clone https://github.com/davidbgotten/domain-typosquat-monitor.git
cd domain-typosquat-monitor
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

typosquat-monitor check example.com
```

## Usage

```bash
# List look-alikes without any network lookups
typosquat-monitor generate example.com
typosquat-monitor generate example.com -t homoglyph -f json

# Check which look-alikes are live
typosquat-monitor check example.com
typosquat-monitor check example.com -t omission --db example.db

# Only show new domains with medium or high risk
typosquat-monitor check example.com --alert
```

Illustrative output from `check` (made-up data):

```text
exmple.com  192.0.2.10  registered: 2004-12-08  risk: low (20)
examle.com  192.0.2.25  registered: 2026-12-19  risk: high (70)  NEW
```

### Exit codes

`check --alert` is made for scheduled jobs, which can react to the exit code.

| Code | Meaning                              |
|------|--------------------------------------|
| 0    | OK, nothing to alert on              |
| 2    | Wrong usage or invalid domain        |
| 3    | `--alert` found new, risky domains   |

## Techniques

| Technique       | Example (`example.com`)                     |
|-----------------|---------------------------------------------|
| `omission`      | `exmple.com`                                |
| `transposition` | `exmaple.com`                               |
| `repetition`    | `exammple.com`                              |
| `homoglyph`     | `examp1e.com`, `еxample.com` (Cyrillic `е`) |
| `bitsquat`      | `dxample.com`                               |
| `tld-swap`      | `example.net`                               |

## Risk score

| Signal                             | Points |
|------------------------------------|--------|
| Live in DNS                        | 20     |
| Registered less than 30 days ago   | +50    |
| Registered 30 to 364 days ago      | +25    |
| Unknown registration date          | +10    |
| Homoglyph                          | +20    |

70 or more is `high`, 40 to 69 is `medium`, and the rest is `low`. The score
shows what to investigate first. It does not prove that a domain is malicious.

## Design choices

- **Separate modules.** Generating and scoring are pure functions. Network and
  database code is kept apart, so everything can be tested without a network.
- **External data is not trusted.** A malformed RDAP answer gives an unknown
  date instead of stopping the scan.
- **Parameterized SQL** prevents SQL injection.
- **Rate limiting.** RDAP is only used for live domains, with a one second
  pause between lookups.
- **Less alert fatigue.** `--alert` reports each domain only once.

## Limitations

- Only A and AAAA records are checked, not MX.
- Some country-code domains have no RDAP service, so their date is unknown.
- A domain that is already in the history does not alert again, even if its
  risk increases.

## Tests

```bash
pytest
```

The tests use fake network responses and run on Python 3.11, 3.12 and 3.13 in
GitHub Actions.
