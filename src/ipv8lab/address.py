# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""IPv8 address parsing, conversion, and validation."""

from __future__ import annotations

from dataclasses import dataclass

from ipv8lab import draft as _draft
from ipv8lab import locator as _locator
from ipv8lab.errors import InvalidAddressError, InvalidASNError, InvalidOctetError

MAX_ASN = 4_294_967_295  # 2^32 - 1


def validate_octet(value: int, *, label: str = "octet") -> int:
    """Validate that *value* is in the 0-255 range."""
    if not 0 <= value <= 255:
        raise InvalidOctetError(f"{label} must be 0-255, got {value}")
    return value


def asn_to_prefix(asn: int) -> tuple[int, int, int, int]:
    """Convert a 32-bit ASN to a 4-octet routing prefix tuple."""
    if not 0 <= asn <= MAX_ASN:
        raise InvalidASNError(f"ASN must be 0-{MAX_ASN}, got {asn}")
    return (
        (asn >> 24) & 0xFF,
        (asn >> 16) & 0xFF,
        (asn >> 8) & 0xFF,
        asn & 0xFF,
    )


def prefix_to_asn(prefix: tuple[int, int, int, int]) -> int:
    """Convert a 4-octet routing prefix tuple to a 32-bit ASN."""
    for i, o in enumerate(prefix):
        validate_octet(o, label=f"prefix octet {i}")
    return (prefix[0] << 24) | (prefix[1] << 16) | (prefix[2] << 8) | prefix[3]


def asn_to_prefix_str(asn: int) -> str:
    """Return the dotted string form of the routing prefix for *asn*."""
    return ".".join(str(o) for o in asn_to_prefix(asn))


def prefix_str_to_asn(prefix_str: str) -> int:
    """Parse a dotted prefix string and return the ASN."""
    parts = prefix_str.split(".")
    if len(parts) != 4:
        raise InvalidAddressError(f"Routing prefix must have 4 octets, got {len(parts)}")
    octets = tuple(int(p) for p in parts)
    return prefix_to_asn(octets)  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class IPv8Address:
    """Immutable IPv8 address with a 4-octet routing prefix and a 4-octet host part."""

    routing_prefix: tuple[int, int, int, int]
    host_part: tuple[int, int, int, int]

    # --- derived properties ---------------------------------------------------

    @property
    def asn(self) -> int:
        return prefix_to_asn(self.routing_prefix)

    @property
    def prefix_str(self) -> str:
        return ".".join(str(o) for o in self.routing_prefix)

    @property
    def host_str(self) -> str:
        return ".".join(str(o) for o in self.host_part)

    @property
    def full_notation(self) -> str:
        """Full 8-octet dotted notation: r.r.r.r.n.n.n.n"""
        return f"{self.prefix_str}.{self.host_str}"

    @property
    def asn_notation(self) -> str:
        """ASN dot notation: ASN.n.n.n.n"""
        return f"{self.asn}.{self.host_str}"

    # --- draft-thain-ipv8-04 view ----------------------------------------------

    @property
    def route_number(self) -> int:
        """The 32-bit Route Number (RN), the upper half of the address (-04 Section 2)."""
        return self.asn

    @property
    def local_address(self) -> str:
        """The Local Address (LA), the lower half, as a dotted IPv4 quad (-04 Section 2)."""
        return self.host_str

    @property
    def locator(self) -> str:
        """Canonical -04 locator ``<RN>-<LA>`` with asn-simplification enabled (Section 3)."""
        return self.to_locator()

    def to_locator(self, *, asn_simplification: bool = True) -> str:
        """Render the -04 locator; with *asn_simplification* off the RN is always dotted (Section 3.5)."""
        return _locator.render_locator(
            self.route_number, self.to_int() & 0xFFFF_FFFF, asn_simplification=asn_simplification
        )

    @property
    def route_space(self) -> _locator.RouteSpace:
        """The -04 route space of this address's RN (Section 4.2)."""
        return _locator.route_space(self.route_number)

    @property
    def rn_block(self) -> _locator.RNBlock:
        """The -04 Table 1 block of this address's RN (Section 5.4)."""
        return _locator.rn_block(self.route_number)

    # --- address class classification ------------------------------------------
    #
    # Under -02 (Section 4 of -02) these look at the -02 conventions.  Under -04
    # (``ipv8lab --draft 04``, ``IPV8LAB_DRAFT=04`` or ``draft.use("04")``) they
    # follow Sections 4.2, 5.4 and 6 of -04: RINE is 200.r.r.r, 222.r.r.r is a
    # scoped RN, 224 and 255 are the system space, and the -02 interop prefix and
    # private ASNs no longer exist.

    def is_ipv4_compatible(self) -> bool:
        """True if routing prefix is 0.0.0.0 (Section 3.3)."""
        return self.routing_prefix == (0, 0, 0, 0)

    def is_internal_zone(self) -> bool:
        """True if r.r.r.r is in 127.0.0.0/8 (Section 3.5)."""
        return self.routing_prefix[0] == 127

    def is_interop_prefix(self) -> bool:
        """-02: r.r.r.r is 127.127.0.0, the inter-company interop DMZ (Section 3.6).

        -04: always False; -03 removed the prefix in favour of the two-XLATE8 model.
        """
        if _draft.is_04():
            return False
        return self.routing_prefix == (127, 127, 0, 0)

    def is_rine_prefix(self) -> bool:
        """-02: r.r.r.r in 100.0.0.0/8 (Section 3.9).  -04: the RN's leading octet is 200 (Section 5.4)."""
        return self.routing_prefix[0] == (200 if _draft.is_04() else 100)

    def is_interior_link(self) -> bool:
        """-02: n.n.n.n in 222.0.0.0/8 (Section 3.10).  -04: the RN is a scoped RN, 222.r.r.r (Section 4.2)."""
        if _draft.is_04():
            return self.routing_prefix[0] == 222
        return self.host_part[0] == 222

    def is_broadcast(self) -> bool:
        """r.r.r.r is ff.ff.ff.ff: -02 broadcast (Section 12); -04 the broadcast RN, an ARP8 target only."""
        return self.routing_prefix == (255, 255, 255, 255)

    def is_multicast(self) -> bool:
        """-02: r.r.r.r in ff.ff.00.00/16, cross-ASN multicast (Section 10.2).

        -04: always False; 255.r.r.r is the system route space and is dropped (Section 4.2).
        """
        if _draft.is_04():
            return False
        return self.routing_prefix[0] == 255 and self.routing_prefix[1] == 255

    def is_system(self) -> bool:
        """-04: the RN is in the system route space (224 or 255); such packets are dropped."""
        return _locator.is_system_rn(self.route_number)

    def is_la_broadcast(self) -> bool:
        """The LA is 255.255.255.255: local subnet broadcast, never forwarded across an RN boundary (-04 6.4)."""
        return self.host_part == (255, 255, 255, 255)

    def is_intra_asn_multicast(self) -> bool:
        """True if IPv4-compat and n.n.n.n in 224.0.0.0/4 (Section 10.1)."""
        return self.is_ipv4_compatible() and 224 <= self.host_part[0] <= 239

    def is_unicast(self) -> bool:
        """True if address is a regular unicast address (-02 Section 4, -04 Section 6.1)."""
        if _draft.is_04():
            return self.route_number != 0 and not self.is_system() and not self.is_la_broadcast()
        return (
            not self.is_ipv4_compatible()
            and not self.is_internal_zone()
            and not self.is_rine_prefix()
            and not self.is_broadcast()
            and not self.is_multicast()
        )

    def is_private_peering_asn(self) -> bool:
        """-02: ASN 65534, private inter-company BGP8 peering (Section 3.8).  -04: no such reservation."""
        return not _draft.is_04() and self.asn == 65534

    def is_documentation_asn(self) -> bool:
        """-02: ASN 65533, documentation and testing (Section 3.8).  -04: no such reservation."""
        return not _draft.is_04() and self.asn == 65533

    @property
    def address_class(self) -> str:
        """The address class: -02 Section 4, or under -04 the route space and block of the RN."""
        if _draft.is_04():
            return self._address_class_04()
        if self.is_broadcast():
            return "broadcast"
        if self.is_multicast():
            return "cross-asn-multicast"
        if self.is_intra_asn_multicast():
            return "intra-asn-multicast"
        if self.is_ipv4_compatible():
            return "ipv4-compatible"
        if self.is_internal_zone():
            return "internal-zone"
        if self.is_rine_prefix():
            return "rine-peering"
        return "asn-unicast"

    def _address_class_04(self) -> str:
        rn = self.route_number
        if self.is_system():
            return "broadcast-rn" if rn == _locator.BROADCAST_RN else "system"
        if rn == 0:
            return "ipv4-compatible"
        octet = rn >> 24
        return {
            127: "private",
            200: "rine-peering",
            201: "route-connect",
            222: "scoped",
            223: "experimental",
        }.get(octet, "unicast")

    def to_int(self) -> int:
        """Pack the full 8-octet address into a 64-bit integer."""
        octets = self.routing_prefix + self.host_part
        value = 0
        for o in octets:
            value = (value << 8) | o
        return value

    @staticmethod
    def from_int(value: int) -> "IPv8Address":
        """Unpack a 64-bit integer into an IPv8Address."""
        octets = []
        for _ in range(8):
            octets.append(value & 0xFF)
            value >>= 8
        octets.reverse()
        return IPv8Address(
            routing_prefix=tuple(octets[:4]),  # type: ignore[arg-type]
            host_part=tuple(octets[4:]),  # type: ignore[arg-type]
        )

    # --- parsing --------------------------------------------------------------

    @classmethod
    def parse(cls, text: str) -> "IPv8Address":
        """Parse an IPv8 address from a string.

        Supported formats:
        - Locator (-04 canonical): ``<RN>-<LA>``, RN decimal or dotted
        - Full 8-octet: ``r.r.r.r.n.n.n.n``
        - ASN dot notation: ``ASN.n.n.n.n``
        """
        if _locator.is_locator(text):
            return cls.from_locator(text)
        parts = text.strip().split(".")
        if len(parts) == 8:
            return cls._parse_full(parts)
        if len(parts) == 5:
            return cls._parse_asn_notation(parts)
        raise InvalidAddressError(
            f"Expected 5 parts (ASN notation) or 8 parts (full notation), got {len(parts)}: {text}"
        )

    @classmethod
    def from_locator(cls, text: str) -> "IPv8Address":
        """Parse a -04 locator ``<RN>-<LA>``."""
        rn, la = _locator.parse_locator(text)
        return cls.from_int((rn << 32) | la)

    @classmethod
    def _parse_full(cls, parts: list[str]) -> "IPv8Address":
        try:
            octets = [int(p) for p in parts]
        except ValueError as exc:
            raise InvalidAddressError(f"Non-integer octet in address: {exc}") from exc
        for i, o in enumerate(octets):
            validate_octet(o, label=f"octet {i}")
        return cls(
            routing_prefix=tuple(octets[:4]),  # type: ignore[arg-type]
            host_part=tuple(octets[4:]),  # type: ignore[arg-type]
        )

    @classmethod
    def _parse_asn_notation(cls, parts: list[str]) -> "IPv8Address":
        try:
            asn = int(parts[0])
        except ValueError as exc:
            raise InvalidAddressError(f"Invalid ASN value: {exc}") from exc
        if not 0 <= asn <= MAX_ASN:
            raise InvalidASNError(f"ASN must be 0-{MAX_ASN}, got {asn}")
        prefix = asn_to_prefix(asn)
        try:
            host = tuple(int(p) for p in parts[1:])
        except ValueError as exc:
            raise InvalidAddressError(f"Non-integer octet in host part: {exc}") from exc
        for i, o in enumerate(host):
            validate_octet(o, label=f"host octet {i}")
        return cls(routing_prefix=prefix, host_part=host)  # type: ignore[arg-type]

    # --- dunder ---------------------------------------------------------------

    def __str__(self) -> str:
        """-02: full 8-octet notation.  -04: the locator, which implementations MUST emit (Section 3)."""
        return self.locator if _draft.is_04() else self.full_notation

    def __repr__(self) -> str:
        return f"IPv8Address({self})"


def address_key(address: "str | IPv8Address") -> int:
    """A key for an address that does not depend on how it is written.

    ``str()`` of an address follows the current draft revision, so strings must
    not be used as keys: ``64500-10.0.0.1``, ``64500.10.0.0.1`` and
    ``0.0.251.244.10.0.0.1`` are the same address and get the same key.
    """
    if isinstance(address, IPv8Address):
        return address.to_int()
    return IPv8Address.parse(address).to_int()

