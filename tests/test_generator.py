"""Tests for the pure domain generator (no network)."""

from __future__ import annotations

import pytest

from typosquat_monitor.generator import (
    DEFAULT_TLDS,
    bitsquat,
    generate,
    homoglyph,
    normalize_domain,
    omission,
    parse_domain,
    repetition,
    transposition,
)
from typosquat_monitor.models import Technique


def domains(target: str, *techniques: Technique) -> set[str]:
    return {c.domain for c in generate(target, techniques=techniques or None)}


# --- normalisation / parsing ------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  Example.COM.  ", "example.com"),
        ("bøker.no", "xn--bker-gra.no"),
        ("xn--bker-gra.no", "xn--bker-gra.no"),
    ],
)
def test_normalize_domain(raw: str, expected: str) -> None:
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "https://example.com",
        "example.com/login",
        "user@example.com",
        "example.com:443",
        "-example.com",
        "example-.com",
        "exa_mple.com",
        "ab--cd.com",
        "a" * 64 + ".com",
        ("a" * 60 + ".") * 5 + "com",
        "example..com",
    ],
)
def test_normalize_domain_rejects_invalid(raw: str) -> None:
    with pytest.raises(ValueError):
        normalize_domain(raw)


def test_parse_domain_simple() -> None:
    parts = parse_domain("example.com")
    assert (parts.subdomain, parts.name, parts.suffix) == ("", "example", "com")
    assert parts.registrable == "example.com"


def test_parse_domain_multi_label_suffix_and_subdomain() -> None:
    parts = parse_domain("login.secure.example.co.uk")
    assert (parts.subdomain, parts.name, parts.suffix) == ("login.secure", "example", "co.uk")


def test_parse_domain_rejects_public_suffix() -> None:
    with pytest.raises(ValueError, match="public suffix"):
        parse_domain("co.uk")


# --- individual techniques --------------------------------------------------


def test_omission() -> None:
    assert list(omission("abc")) == ["bc", "ac", "ab"]


def test_transposition_skips_identical_neighbours() -> None:
    assert list(transposition("abbc")) == ["babc", "abcb"]


def test_repetition() -> None:
    assert list(repetition("ab")) == ["aab", "abb"]


def test_homoglyph_ascii_and_multichar() -> None:
    variants = set(homoglyph("modem"))
    assert {"rnodem", "m0dem", "modern"} <= variants  # m->rn, o->0, m->rn at end
    assert "mod3m" in variants


def test_homoglyph_unicode_cyrillic() -> None:
    assert "\u0430pple" in set(homoglyph("apple"))  # Cyrillic а


def test_homoglyph_reverses_nordic_letters() -> None:
    assert {"boker", "boeker"} <= set(homoglyph("bøker"))


def test_bitsquat_only_valid_hostname_chars() -> None:
    variants = list(bitsquat("a"))
    # 'a' = 0x61; flipping single bits gives c, e, i, q; "`", "A", "!" and 0xE1 are dropped.
    assert set(variants) == {"c", "e", "i", "q"}


# --- generate() -------------------------------------------------------------


def test_generate_excludes_target_and_is_deduplicated() -> None:
    result = generate("example.com")
    names = [c.domain for c in result]
    assert "example.com" not in names
    assert len(names) == len(set(names))


def test_generate_is_deterministic() -> None:
    assert generate("example.com") == generate("example.com")


def test_generate_all_candidates_are_valid_hostnames() -> None:
    for c in generate("bøker.no"):
        # Every candidate must re-normalise to itself.
        assert normalize_domain(c.domain) == c.domain


def test_generate_typical_typos() -> None:
    result = domains("example.com")
    assert {"exmple.com", "exmaple.com", "exammple.com", "examp1e.com", "dxample.com"} <= result


def test_generate_technique_filter() -> None:
    result = generate("example.com", techniques=[Technique.OMISSION])
    assert result
    assert {c.technique for c in result} == {Technique.OMISSION}


def test_generate_tld_swap_defaults_and_custom() -> None:
    default = domains("example.com", Technique.TLD_SWAP)
    assert default == {f"example.{t}" for t in DEFAULT_TLDS if t != "com"}

    custom = generate("example.com", techniques=[Technique.TLD_SWAP], tlds=[".NO", "com", "se"])
    assert [c.domain for c in custom] == ["example.no", "example.se"]


def test_generate_keeps_multi_label_suffix() -> None:
    assert "exmple.co.uk" in domains("www.example.co.uk", Technique.OMISSION)


def test_generate_idn_homoglyph_has_punycode_and_display() -> None:
    by_display = {c.display: c for c in generate("apple.com", techniques=[Technique.HOMOGLYPH])}
    fake = by_display["\u0430pple.com"]
    assert fake.domain.startswith("xn--")
    assert fake.is_idn


def test_generate_idn_target_permutes_letters_not_punycode() -> None:
    result = domains("bøker.no", Technique.OMISSION)
    assert "xn--ker-zna.no" in result  # "øker.no"
    assert "bker.no" in result
    # no fragment of the punycode string itself should leak into candidates
    assert not any("gra" in d for d in result)


def test_generate_drops_invalid_candidates() -> None:
    # Omission/transposition around a hyphen would create leading/trailing
    # hyphens; those must never be emitted.
    for c in generate("a-b.com"):
        name = c.domain.split(".")[0]
        assert not name.startswith("-") and not name.endswith("-")


def test_generate_rejects_invalid_target() -> None:
    with pytest.raises(ValueError):
        generate("not a domain")
