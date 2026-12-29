# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Locators, Route Number blocks and route spaces of draft-thain-ipv8-04.

An IPv8 address is a 32-bit Route Number (RN) followed by a 32-bit Local
Address (LA).  Revision -04 renders it as the hyphenated *locator*
``<RN>-<LA>`` (Section 3), partitions the RN namespace by its leading octet
(Section 5.4, Table 1) and groups every RN into one of five route spaces
(Section 4.2).

This module works on plain integers so that it can be used by any layer
without importing :mod:`ipv8lab.address`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import Enum

from ipv8lab.errors import InvalidAddressError

MAX_RN = 0xFFFF_FFFF
"""Largest Route Number (2^32 - 1)."""

BROADCAST_RN = 0xFFFF_FFFF
"""255.255.255.255, the broadcast RN: only the target RN of an ARP8 request (Section 5.4)."""

MAX_PREFIX_LEN = 32
"""Prefix lengths apply to the Local Address only (Sections 3.3 and 5.2)."""


# --- Route Number blocks (Section 5.4, Table 1) --------------------------------


@dataclass(frozen=True, slots=True)
class RNBlock:
    """A row of Table 1: a range of leading octets and what the RNs in it are for."""

    first_octet: int
    last_octet: int
    designation: str
    status: str

    def contains(self, leading_octet: int) -> bool:
        return self.first_octet <= leading_octet <= self.last_octet


ACTIVE = "Active"
RESERVED = "Reserved, policy TBD"
TBD = "TBD"

RN_BLOCKS: tuple[RNBlock, ...] = (
    RNBlock(0, 0, "RIR-allocated conventional ASN pool", ACTIVE),
    RNBlock(1, 32, "Super-scalar allocation", RESERVED),
    RNBlock(33, 109, "IANA-reserved", TBD),
    RNBlock(110, 111, "ARIN sub-RN pool", RESERVED),
    RNBlock(112, 113, "RIPE sub-RN pool", RESERVED),
    RNBlock(114, 115, "APNIC sub-RN pool", RESERVED),
    RNBlock(116, 117, "LACNIC sub-RN pool", RESERVED),
    RNBlock(118, 119, "AFRINIC sub-RN pool", RESERVED),
    RNBlock(120, 126, "IANA-reserved", TBD),
    RNBlock(127, 127, "Private internal", ACTIVE),
    RNBlock(128, 130, "Cellular carrier", RESERVED),
    RNBlock(131, 199, "IANA-reserved", TBD),
    RNBlock(200, 200, "RINE peering", ACTIVE),
    RNBlock(201, 201, "Route Connect", ACTIVE),
    RNBlock(202, 221, "IANA-reserved", TBD),
    RNBlock(222, 222, "Scoped Route Numbers", ACTIVE),
    RNBlock(223, 223, "Experimental", ACTIVE),
    RNBlock(224, 224, "Internal Route Number masking", ACTIVE),
    RNBlock(225, 239, "Future use", RESERVED),
    RNBlock(240, 254, "IANA-reserved", TBD),
    RNBlock(255, 255, "System use", ACTIVE),
)


def _check_rn(rn: int) -> int:
    if isinstance(rn, bool) or not isinstance(rn, int):
        raise InvalidAddressError(f"Route Number must be an integer, got {rn!r}")
    if not 0 <= rn <= MAX_RN:
        raise InvalidAddressError(f"Route Number must be 0-{MAX_RN}, got {rn}")
    return rn


def leading_octet(rn: int) -> int:
    """Return the leading (most significant) octet of a Route Number."""
    return _check_rn(rn) >> 24


def rn_block(rn: int) -> RNBlock:
    """Return the Table 1 block that *rn* falls in, by its leading octet."""
    octet = leading_octet(rn)
    for block in RN_BLOCKS:
        if block.contains(octet):
            return block
    raise AssertionError(f"Table 1 does not cover leading octet {octet}")  # pragma: no cover


# --- Route spaces (Section 4.2) -------------------------------------------------


class RouteSpace(str, Enum):
    """The five route spaces of Section 4.2."""

    PUBLIC = "public"
    PRIVATE = "private"
    SCOPED = "scoped"
    ROUTE_CONNECT = "route-connect"
    SYSTEM = "system"


_SPACE_BY_OCTET = {
    127: RouteSpace.PRIVATE,
    201: RouteSpace.ROUTE_CONNECT,
    222: RouteSpace.SCOPED,
    224: RouteSpace.SYSTEM,
    255: RouteSpace.SYSTEM,
}


def route_space(rn: int) -> RouteSpace:
    """Return the route space of *rn*; every RN not in 127, 201, 222, 224 or 255 is public."""
    return _SPACE_BY_OCTET.get(leading_octet(rn), RouteSpace.PUBLIC)


def is_system_rn(rn: int) -> bool:
    """True for 224.r.r.r and 255.r.r.r, which are never routed (Section 4.2)."""
    return route_space(rn) is RouteSpace.SYSTEM


def drop_on_receipt(source_rn: int, destination_rn: int) -> bool:
    """True if a packet with these Route Numbers MUST be dropped on receipt.

    A packet whose source or destination RN is in the system route space
    (224.r.r.r or 255.r.r.r) is dropped (Sections 4.2 and 5.4).
    """
    return is_system_rn(source_rn) or is_system_rn(destination_rn)


# --- Rendering (Section 3) -------------------------------------------------------


def render_rn(rn: int, *, asn_simplification: bool = True) -> str:
    """Render a Route Number for a locator (Sections 3.1 and 3.5).

    With asn-simplification enabled (the default) an RN whose leading octet is
    zero is the decimal value of the RN and any other RN is four dotted
    octets.  With it disabled every RN is four dotted octets.
    """
    _check_rn(rn)
    if asn_simplification and rn >> 24 == 0:
        return str(rn)
    return str(ipaddress.IPv4Address(rn))


def render_la(la: int) -> str:
    """Render a Local Address: always a dotted IPv4 quad (Section 3.2)."""
    if isinstance(la, bool) or not isinstance(la, int) or not 0 <= la <= MAX_RN:
        raise InvalidAddressError(f"Local Address must be 0-{MAX_RN}, got {la!r}")
    return str(ipaddress.IPv4Address(la))


def render_locator(rn: int, la: int, *, asn_simplification: bool = True) -> str:
    """Render the canonical locator ``<RN>-<LA>`` (Section 3)."""
    return f"{render_rn(rn, asn_simplification=asn_simplification)}-{render_la(la)}"


# --- Parsing (Section 3) ----------------------------------------------------------


def _parse_dotted_quad(text: str, what: str) -> int:
    try:
        return int(ipaddress.IPv4Address(text))
    except ValueError as exc:
        raise InvalidAddressError(f"Invalid {what} {text!r}: {exc}") from exc


def parse_rn(text: str) -> int:
    """Parse the RN portion of a locator: a decimal integer or four dotted octets."""
    if not text:
        raise InvalidAddressError("Route Number is empty")
    if "." in text:
        return _parse_dotted_quad(text, "Route Number")
    if not text.isdigit() or not text.isascii():
        raise InvalidAddressError(
            f"Route Number must be decimal digits or four dotted octets, got {text!r}"
        )
    if len(text) > 1 and text[0] == "0":
        raise InvalidAddressError(f"Route Number must not have leading zeros, got {text!r}")
    return _check_rn(int(text))


def parse_la(text: str) -> int:
    """Parse the LA portion of a locator: a dotted IPv4 quad (Section 3.2)."""
    if text.count(".") != 3:
        raise InvalidAddressError(f"Local Address must be four dotted octets, got {text!r}")
    return _parse_dotted_quad(text, "Local Address")


def is_locator(text: str) -> bool:
    """True if *text* looks like a hyphenated locator rather than a dotted -02 address."""
    return "-" in text.strip()


def parse_locator(text: str) -> tuple[int, int]:
    """Parse ``<RN>-<LA>`` and return ``(rn, la)`` as integers."""
    stripped = text.strip()
    if stripped.count("-") != 1:
        raise InvalidAddressError(
            f"Locator must be <RN>-<LA> with exactly one hyphen, got {text!r}"
        )
    rn_text, la_text = stripped.split("-")
    return parse_rn(rn_text), parse_la(la_text)


# --- Prefixes (Sections 3.3 and 5.2) -------------------------------------------------


@dataclass(frozen=True, slots=True)
class LocatorPrefix:
    """An IPv8 prefix ``<RN>-<LA>/N``: one Route Number and an IPv4 prefix of its LA space.

    The RN is matched exactly; only the Local Address has a prefix length.
    """

    rn: int
    network: ipaddress.IPv4Network

    @property
    def prefix_len(self) -> int:
        return self.network.prefixlen

    def contains(self, rn: int, la: int) -> bool:
        """True if the address ``(rn, la)`` is inside this prefix."""
        return rn == self.rn and ipaddress.IPv4Address(la) in self.network

    def render(self, *, asn_simplification: bool = True) -> str:
        return f"{render_rn(self.rn, asn_simplification=asn_simplification)}-{self.network}"

    def __str__(self) -> str:
        return self.render()


def parse_locator_prefix(text: str) -> LocatorPrefix:
    """Parse ``<RN>-<LA>/N``.

    N must be 0 to 32; longer prefixes would reach into the RN, which is not
    subnettable, and MUST be rejected.  The LA must be the network address of
    the prefix (no host bits set).
    """
    stripped = text.strip()
    if stripped.count("/") != 1:
        raise InvalidAddressError(f"Prefix must be <RN>-<LA>/N, got {text!r}")
    locator_text, length_text = stripped.split("/")
    if not length_text.isdigit() or not length_text.isascii():
        raise InvalidAddressError(f"Prefix length must be a decimal number, got {length_text!r}")
    length = int(length_text)
    if length > MAX_PREFIX_LEN:
        raise InvalidAddressError(
            f"Prefix length {length} is longer than the 32-bit Local Address; the Route Number is not subnettable"
        )
    rn, la = parse_locator(locator_text)
    try:
        network = ipaddress.IPv4Network((la, length), strict=True)
    except ValueError as exc:
        raise InvalidAddressError(f"Invalid prefix {text!r}: {exc}") from exc
    return LocatorPrefix(rn=rn, network=network)
