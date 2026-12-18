"""Generate typosquatting / phishing look-alikes of a target domain.

This module is pure: no network, no disk, no clock. Given the same input it
always returns the same candidates in the same order, which makes it fast and
deterministic to test and safe to run anywhere.

Design notes
------------
* Only the registrable *name* label is permuted (``example`` in
  ``login.example.co.uk``). Attackers register look-alikes at the registrable
  level; sub-domains of a look-alike are free for them once they own it.
* Permutations operate on the Unicode form of the name and are then
  IDNA-encoded. That way an IDN target (``bøker.no``) is permuted as letters,
  not as punycode bytes, which would only produce garbage.
* Every candidate is validated as a real hostname (LDH rules, label and total
  length) and must survive an IDNA round-trip unchanged. Candidates that IDNA
  would silently re-map (for example upper-case or ``ß`` -> ``ss``) are
  dropped instead of producing a misleading entry.
* Python's built-in ``idna`` codec implements IDNA 2003. Registries use
  IDNA 2008, which is stricter for a few code points, so a small number of
  homoglyph candidates may not be registrable in practice. That errs on the
  side of over-reporting, which is the right failure mode for a monitor.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable, Iterator, Sequence

from typosquat_monitor.models import Candidate, DomainParts, Technique

logger = logging.getLogger(__name__)

MAX_DOMAIN_LENGTH = 253
MAX_LABEL_LENGTH = 63

_LDH_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_VALID_ASCII_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
# Characters that show the user pasted a URL/e-mail/host:port, not a domain.
_URL_HINT_CHARS = frozenset("/:@?#\\ ")

# There is no Public Suffix List in the standard library. These are the most
# common multi-label suffixes; anything else is treated as a single-label TLD.
# A full PSL can be plugged in here later without changing the public API.
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au",
        "co.nz", "co.jp", "co.za", "co.in", "co.kr",
        "com.br", "com.cn", "com.mx", "com.tr",
    }
)

DEFAULT_TLDS: tuple[str, ...] = (
    "com", "net", "org", "info", "biz", "io", "co", "app", "online", "site",
    "xyz", "top", "shop", "live", "me", "cc", "eu", "no", "se", "dk", "de",
)

# Look-alikes that stay inside plain ASCII. Keys may be multi-character
# ("rn" looks like "m" in most sans-serif fonts).
ASCII_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "o": ("0",), "0": ("o",),
    "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"),
    "m": ("rn", "nn"), "rn": ("m",), "nn": ("m",),
    "w": ("vv",), "vv": ("w",),
    "d": ("cl",), "cl": ("d",),
    "g": ("q",), "q": ("g",),
    "u": ("v",), "v": ("u",),
    "e": ("3",), "s": ("5",), "a": ("4",), "b": ("6",),
}

# Unicode confusables, mostly Cyrillic letters that are pixel-identical to
# Latin ones, plus Latin letters with diacritics (incl. Nordic ø/å).
UNICODE_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("\u0430", "à", "á", "ä", "å"),  # Cyrillic а
    "c": ("\u0441", "ç"),                  # Cyrillic с
    "d": ("\u0501",),                      # Cyrillic ԁ
    "e": ("\u0435", "é", "è", "ë"),        # Cyrillic е
    "h": ("\u04bb",),                      # Cyrillic һ
    "i": ("\u0456", "í", "ï"),             # Cyrillic і
    "j": ("\u0458",),                      # Cyrillic ј
    "k": ("\u043a",),                      # Cyrillic к
    "n": ("ñ",),
    "o": ("\u043e", "ò", "ó", "ö", "ø"),   # Cyrillic о
    "p": ("\u0440",),                      # Cyrillic р
    "s": ("\u0455",),                      # Cyrillic ѕ
    "u": ("ü", "ú"),
    "x": ("\u0445",),                      # Cyrillic х
    "y": ("\u0443", "ý"),                  # Cyrillic у
}


def _reverse_table(table: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, ...]]:
    reverse: dict[str, list[str]] = {}
    for latin, lookalikes in table.items():
        for glyph in lookalikes:
            reverse.setdefault(glyph, []).append(latin)
    return {k: tuple(v) for k, v in reverse.items()}


# For IDN targets (bøker.no) the most convincing fake is often the plain
# ASCII spelling (boker.no), so the Unicode table is also applied in reverse.
# Nordic letters get explicit transliterations as they have no decomposition.
UNICODE_TO_ASCII: dict[str, tuple[str, ...]] = _reverse_table(UNICODE_HOMOGLYPHS) | {
    "ø": ("o", "oe"),
    "æ": ("ae", "a"),
    "å": ("a", "aa"),
}


# --------------------------------------------------------------------------
# Normalisation and validation
# --------------------------------------------------------------------------


def _is_valid_label(label: str) -> bool:
    """RFC 1035/5891 hostname label check on the ASCII (punycode) form."""
    if not 0 < len(label) <= MAX_LABEL_LENGTH:
        return False
    if not _LDH_LABEL.match(label):
        return False
    # "ab--" in position 3-4 is reserved for IDNA ("xn--") per RFC 5891.
    if label[2:4] == "--" and not label.startswith("xn--"):
        return False
    return True


def _is_valid_ascii_domain(domain: str) -> bool:
    if len(domain) > MAX_DOMAIN_LENGTH:
        return False
    labels = domain.split(".")
    return len(labels) >= 2 and all(_is_valid_label(lbl) for lbl in labels)


def _to_ascii(domain: str) -> str | None:
    """IDNA-encode ``domain``; ``None`` if it is not a valid, stable hostname.

    "Stable" means decoding the result gives back exactly what we put in, so
    the codec did not silently re-map any character.
    """
    try:
        ascii_form = domain.encode("idna").decode("ascii")
        round_trip = ascii_form.encode("ascii").decode("idna")
    except UnicodeError:
        return None
    if round_trip != domain or not _is_valid_ascii_domain(ascii_form):
        return None
    return ascii_form


def to_display(ascii_domain: str) -> str:
    """Return the Unicode form of a punycode domain (what a user sees)."""
    try:
        return ascii_domain.encode("ascii").decode("idna")
    except UnicodeError:
        return ascii_domain


def normalize_domain(raw: str) -> str:
    """Validate user input and return the canonical lower-case ASCII domain.

    Raises:
        ValueError: with a message suitable for showing to the user.
    """
    if not isinstance(raw, str):
        raise ValueError("domain must be a string")
    value = raw.strip().lower()
    if value.endswith("."):  # fully-qualified form "example.com."
        value = value[:-1]
    if not value:
        raise ValueError("domain is empty")
    if any(ch in _URL_HINT_CHARS for ch in value):
        raise ValueError(
            f"{raw!r} looks like a URL or e-mail address; pass a bare domain "
            "such as example.com"
        )
    if "." not in value:
        raise ValueError(f"{raw!r} has no TLD; expected something like example.com")

    try:
        ascii_form = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"{raw!r} is not a valid internationalised domain: {exc}") from exc

    if not _is_valid_ascii_domain(ascii_form):
        raise ValueError(f"{raw!r} is not a valid domain name")
    return ascii_form


def parse_domain(raw: str) -> DomainParts:
    """Normalise ``raw`` and split it into sub-domain, name and suffix."""
    domain = normalize_domain(raw)
    labels = domain.split(".")

    suffix_len = 2 if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES else 1
    if len(labels) <= suffix_len:
        raise ValueError(f"{raw!r} is a public suffix, not a registrable domain")

    suffix = ".".join(labels[-suffix_len:])
    name = labels[-suffix_len - 1]
    subdomain = ".".join(labels[: -suffix_len - 1])
    return DomainParts(name=name, suffix=suffix, subdomain=subdomain)


# --------------------------------------------------------------------------
# Permutation techniques. Each yields candidate *names* (Unicode) only; the
# suffix is attached and validated centrally in ``generate``.
# --------------------------------------------------------------------------


def omission(name: str) -> Iterator[str]:
    """Drop one character: example -> exmple."""
    for i in range(len(name)):
        yield name[:i] + name[i + 1 :]


def transposition(name: str) -> Iterator[str]:
    """Swap two adjacent characters: example -> exmaple."""
    for i in range(len(name) - 1):
        if name[i] != name[i + 1]:
            yield name[:i] + name[i + 1] + name[i] + name[i + 2 :]


def repetition(name: str) -> Iterator[str]:
    """Type one character twice: example -> exammple."""
    for i, ch in enumerate(name):
        if ch != "-":
            yield name[: i + 1] + ch + name[i + 1 :]


def homoglyph(name: str) -> Iterator[str]:
    """Replace one character (or pair) with a look-alike.

    Only one substitution per candidate: combining substitutions explodes the
    search space combinatorially while adding few realistic attacks.
    """
    for table in (ASCII_HOMOGLYPHS, UNICODE_HOMOGLYPHS, UNICODE_TO_ASCII):
        for i in range(len(name)):
            for key, replacements in table.items():
                if name.startswith(key, i):
                    for repl in replacements:
                        yield name[:i] + repl + name[i + len(key) :]


def bitsquat(name: str) -> Iterator[str]:
    """Flip a single bit in one ASCII character: example -> dxample.

    Models hardware memory errors that make a client resolve a neighbouring
    domain (Dinaburg, Black Hat 2011). Only results that are valid hostname
    characters are kept.
    """
    for i, ch in enumerate(name):
        code = ord(ch)
        if code > 0x7F:
            continue
        for bit in range(8):
            flipped = chr(code ^ (1 << bit))
            if flipped in _VALID_ASCII_CHARS:
                yield name[:i] + flipped + name[i + 1 :]


_NAME_TECHNIQUES: dict[Technique, Callable[[str], Iterable[str]]] = {
    Technique.OMISSION: omission,
    Technique.TRANSPOSITION: transposition,
    Technique.REPETITION: repetition,
    Technique.HOMOGLYPH: homoglyph,
    Technique.BITSQUAT: bitsquat,
}


# --------------------------------------------------------------------------
# Public entry point
# --------------------------------------------------------------------------


def generate(
    target: str,
    techniques: Sequence[Technique] | None = None,
    tlds: Sequence[str] | None = None,
) -> list[Candidate]:
    """Return de-duplicated, validated look-alike candidates for ``target``.

    Args:
        target: The domain to protect, e.g. ``example.com``. Sub-domains are
            accepted but ignored; only the registrable domain is permuted.
        techniques: Which techniques to run. Defaults to all of them.
        tlds: TLDs to use for ``Technique.TLD_SWAP``. Defaults to
            ``DEFAULT_TLDS``.

    Returns:
        Candidates in deterministic order (technique order, then position).
        Each domain appears once, attributed to the first technique that
        produced it. The target itself is never included.

    Raises:
        ValueError: if ``target`` is not a valid domain.
    """
    parts = parse_domain(target)
    selected = list(techniques) if techniques else list(Technique)
    original = parts.registrable
    name_unicode = to_display(parts.name)
    suffix_unicode = to_display(parts.suffix)

    seen: set[str] = {original}
    results: list[Candidate] = []

    def add(display_domain: str, technique: Technique) -> None:
        ascii_domain = _to_ascii(display_domain)
        if ascii_domain is None or ascii_domain in seen:
            return
        seen.add(ascii_domain)
        results.append(Candidate(ascii_domain, to_display(ascii_domain), technique))

    for technique in selected:
        if technique is Technique.TLD_SWAP:
            for tld in tlds if tlds is not None else DEFAULT_TLDS:
                tld = tld.strip().lower().lstrip(".")
                if tld and tld != parts.suffix:
                    add(f"{name_unicode}.{tld}", technique)
            continue
        for variant in _NAME_TECHNIQUES[technique](name_unicode):
            add(f"{variant}.{suffix_unicode}", technique)

    logger.debug("generated %d candidates for %s", len(results), original)
    return results
