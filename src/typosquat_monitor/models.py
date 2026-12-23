"""Typed data models shared by the modules.

All models are frozen: once a value has been created, later code cannot
silently change it.
"""

from __future__ import annotations

from dataclasses import dataclass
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



