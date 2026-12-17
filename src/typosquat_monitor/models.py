"""Typed data contracts passed between the pipeline stages.

Every stage (generate -> resolve -> lookup -> score -> store/alert) takes and
returns these objects, so a stage can be swapped or mocked without touching
the others. All models are frozen: once a stage has produced a value, later
stages cannot silently mutate it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Technique(StrEnum):
    """How a candidate domain was derived from the target."""

    OMISSION = "omission"          # exmple.com
    TRANSPOSITION = "transposition"  # exmaple.com
    REPETITION = "repetition"      # exammple.com
    HOMOGLYPH = "homoglyph"        # examp1e.com / ехample.com (Cyrillic)
    BITSQUAT = "bitsquat"          # dxample.com (one flipped bit)
    TLD_SWAP = "tld-swap"          # example.net


@dataclass(frozen=True, slots=True)
class DomainParts:
    """A target domain split into the part we permute and the part we keep.

    ``example.co.uk`` -> subdomain="", name="example", suffix="co.uk".
    All fields are lower-case ASCII (IDNA/punycode) form.
    """

    name: str
    suffix: str
    subdomain: str = ""

    @property
    def registrable(self) -> str:
        """The registrable domain, e.g. ``example.co.uk``."""
        return f"{self.name}.{self.suffix}"


@dataclass(frozen=True, slots=True)
class Candidate:
    """A generated look-alike domain.

    ``domain`` is the ASCII/punycode form used for DNS and storage (the
    canonical key). ``display`` is the human-readable Unicode form, which is
    what a victim would actually see in a browser or e-mail client.
    """

    domain: str
    display: str
    technique: Technique

    @property
    def is_idn(self) -> bool:
        """True when the domain contains an internationalised (xn--) label."""
        return any(label.startswith("xn--") for label in self.domain.split("."))


# --- Contracts for the next pipeline stages (filled in by later steps) ------


@dataclass(frozen=True, slots=True)
class DnsRecord:
    """Result of resolving a candidate."""

    domain: str
    a: tuple[str, ...] = ()
    aaaa: tuple[str, ...] = ()
    mx: tuple[str, ...] = ()
    ns: tuple[str, ...] = ()
    error: str | None = None

    @property
    def resolves(self) -> bool:
        return bool(self.a or self.aaaa)


@dataclass(frozen=True, slots=True)
class WhoisInfo:
    """Registration data, sourced from RDAP."""

    domain: str
    registrar: str | None = None
    created: datetime | None = None
    expires: datetime | None = None
    status: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """Everything we know about one candidate, plus its risk assessment."""

    candidate: Candidate
    dns: DnsRecord | None = None
    whois: WhoisInfo | None = None
    score: int = 0
    reasons: tuple[str, ...] = field(default_factory=tuple)
