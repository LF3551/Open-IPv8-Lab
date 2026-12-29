# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""BGP8 per draft-thain-routing-protocols-00 Part I (Sections 3.1-3.3, 3.5-3.8).

BGP8 is BGP-4 carrying IPv8 reachability. Three forms carry a route, and a
receiving BGP8 router installs the same <RN>-<LA> route whichever delivered it:

- VPNv4 (3.2.1, the default): the route of the VRF ipv8-<RN> with route
  distinguisher and route target <RN>:65535 (RD type 2) and a label;
- Native NLRI8 (3.2.2): Multiprotocol BGP with AFI 8888 / SAFI 1, the NLRI a
  <length, prefix> over the 64-bit address with the RN whole (length >= 32), the
  next hop a 4-octet IPv4 address;
- community-encoded (3.2.3): IPv4 NLRI with the large community
  4288888888:8:<RN> (asn-ibgp-path), public RNs only, off until configured per
  neighbour, stripped from eBGP by default after outbound policy (3.2.4).

Plain BGP4 routes are RN 0 (3.2.6). The route-space rules (3.5) are those of
:class:`ipv8lab.route_space_protection.RouteSpaceGuard`. Route origin validation
(3.6) marks by default and drops invalid routes only when strict. Sessions use
TCP-AO; TCP MD5 only for legacy equipment (3.8). Across an IPv4-only span a
packet goes 8-over-4 to the RN's anycast ingress (3.7).
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator, route8
from ipv8lab.errors import IPv8LabError
from ipv8lab.route_space_protection import Action, RouteSpaceGuard, Session, SessionKind
from ipv8lab.shim import PROTO_IPV8_IN_IPV4

AFI_IPV8 = 8888
SAFI_UNICAST = 1
AFI_IPV4 = 1
SAFI_MPLS_VPN = 128
ATTR_MP_REACH_NLRI = 14
ATTR_LARGE_COMMUNITY = 32
ATTR_FLAGS_OPTIONAL = 0x80
ATTR_FLAGS_TRANSITIVE = 0x40
ATTR_FLAGS_EXTENDED_LENGTH = 0x10


class BGP8Error(IPv8LabError):
    """A malformed BGP8 encoding or a refused configuration."""


@dataclass(frozen=True, slots=True)
class Prefix8:
    """An IPv8 prefix: the RN whole and an LA prefix."""

    rn: int
    la: ipaddress.IPv4Network

    def __str__(self) -> str:
        return f"{locator.render_rn(self.rn)}-{self.la}"


# --- Native NLRI8 (3.2.2) -------------------------------------------------------------------------


def nlri8_encode(prefix: Prefix8) -> bytes:
    length = 32 + prefix.la.prefixlen
    value = (prefix.rn << 32) | int(prefix.la.network_address)
    octets = (length + 7) // 8
    return bytes([length]) + value.to_bytes(8, "big")[:octets]


def nlri8_decode(data: bytes) -> list[Prefix8]:
    out = []
    i = 0
    while i < len(data):
        length = data[i]
        if length < 32:
            raise BGP8Error(f"NLRI8 length {length} is below 32: the Route Number is carried whole")
        if length > 64:
            raise BGP8Error(f"NLRI8 length {length} is above 64")
        octets = (length + 7) // 8
        raw = data[i + 1 : i + 1 + octets]
        if len(raw) != octets:
            raise BGP8Error("Truncated NLRI8")
        value = int.from_bytes(raw + bytes(8 - octets), "big")
        la_len = length - 32
        la = ipaddress.IPv4Network((value & 0xFFFF_FFFF, la_len), strict=False)
        if int(la.network_address) != value & 0xFFFF_FFFF:
            raise BGP8Error("NLRI8 has bits set beyond its length")
        out.append(Prefix8(value >> 32, la))
        i += 1 + octets
    return out


def mp_reach_nlri8(next_hop: int, prefixes: list[Prefix8]) -> bytes:
    """The MP_REACH_NLRI attribute (RFC 4760) for AFI 8888 / SAFI 1 with a 4-octet next hop."""
    value = struct.pack("!HBB", AFI_IPV8, SAFI_UNICAST, 4) + next_hop.to_bytes(4, "big") + b"\x00"
    value += b"".join(nlri8_encode(p) for p in prefixes)
    return _attribute(ATTR_MP_REACH_NLRI, ATTR_FLAGS_OPTIONAL, value)


def parse_mp_reach_nlri8(attribute: bytes) -> tuple[int, list[Prefix8]]:
    code, value = _parse_attribute(attribute)
    if code != ATTR_MP_REACH_NLRI:
        raise BGP8Error(f"Attribute {code} is not MP_REACH_NLRI")
    afi, safi, nh_len = struct.unpack("!HBB", value[:4])
    if (afi, safi) != (AFI_IPV8, SAFI_UNICAST):
        raise BGP8Error(f"AFI/SAFI {afi}/{safi} is not IPv8 unicast")
    if nh_len != 4:
        raise BGP8Error("The IPv8 next hop is a 4-octet IPv4 address")
    next_hop = int.from_bytes(value[4:8], "big")
    return next_hop, nlri8_decode(value[9:])


def _attribute(code: int, flags: int, value: bytes) -> bytes:
    if len(value) > 255:
        return struct.pack("!BBH", flags | ATTR_FLAGS_EXTENDED_LENGTH, code, len(value)) + value
    return struct.pack("!BBB", flags, code, len(value)) + value


def _parse_attribute(data: bytes) -> tuple[int, bytes]:
    if len(data) < 3:
        raise BGP8Error("Truncated attribute")
    flags, code = data[0], data[1]
    if flags & ATTR_FLAGS_EXTENDED_LENGTH:
        (length,) = struct.unpack("!H", data[2:4])
        value = data[4 : 4 + length]
    else:
        length = data[2]
        value = data[3 : 3 + length]
    if len(value) != length:
        raise BGP8Error("Truncated attribute")
    return code, value


# --- VPNv4 (3.2.1) ------------------------------------------------------------------------------------


def route_target(rn: int) -> bytes:
    """Route target <RN>:65535 as a four-octet-AS-specific extended community (RFC 5668)."""
    return struct.pack("!BBIH", 0x02, 0x02, rn, route8.RD_ASSIGNED_NUMBER)


def vpnv4_encode(prefix: Prefix8, label: int) -> bytes:
    """A VPNv4 NLRI (RFC 4364, RFC 8277): label, RD <RN>:65535, the LA prefix."""
    if not 0 <= label < 2**20:
        raise BGP8Error("An MPLS label is 20 bits")
    bits = 24 + 64 + prefix.la.prefixlen
    la_octets = (prefix.la.prefixlen + 7) // 8
    stack = ((label << 4) | 1).to_bytes(3, "big")  # bottom of stack
    return (
        bytes([bits])
        + stack
        + route8.route_distinguisher_bytes(prefix.rn)
        + prefix.la.network_address.packed[:la_octets]
    )


def vpnv4_decode(data: bytes) -> tuple[Prefix8, int]:
    bits = data[0]
    if bits < 88 or bits > 120:
        raise BGP8Error(f"VPNv4 NLRI length {bits} out of range")
    la_len = bits - 88
    la_octets = (la_len + 7) // 8
    if len(data) != 1 + 3 + 8 + la_octets:
        raise BGP8Error("Truncated VPNv4 NLRI")
    label = int.from_bytes(data[1:4], "big") >> 4
    rn = route8.rn_from_route_distinguisher(data[4:12])
    address = int.from_bytes(data[12:] + bytes(4 - la_octets), "big")
    return Prefix8(rn, ipaddress.IPv4Network((address, la_len))), label


# --- Community-encoded form (3.2.3) -------------------------------------------------------------------


def large_community_attribute(rn: int) -> bytes:
    return _attribute(
        ATTR_LARGE_COMMUNITY,
        ATTR_FLAGS_OPTIONAL | ATTR_FLAGS_TRANSITIVE,
        route8.asn_ibgp_path_bytes(rn),
    )


def rn_from_large_communities(value: bytes) -> int | None:
    """The RN of the asn-ibgp-path community among large communities, or None."""
    if len(value) % 12:
        raise BGP8Error("Large communities are 12 octets each")
    for i in range(0, len(value), 12):
        ga, ld1, ld2 = struct.unpack("!III", value[i : i + 12])
        if ga == route8.ASN_IBGP_PATH_GA and ld1 == 8:
            return ld2
    return None


# --- Sessions, forms and the pipeline -------------------------------------------------------------------


class Form(str, Enum):
    NATIVE = "native-nlri8"
    VPNV4 = "vpnv4"
    COMMUNITY = "community"


class Auth(str, Enum):
    TCP_AO = "tcp-ao"
    TCP_MD5 = "tcp-md5"
    NONE = "none"


class Validity(str, Enum):
    VALID = "valid"
    INVALID = "invalid"
    NOT_FOUND = "not-found"


@dataclass(frozen=True, slots=True)
class Peer:
    """A BGP session as BGP8 sees it."""

    session: Session
    negotiated_ipv8_afi: bool = False
    carries_vpnv4: bool = True
    community_form: bool = False  # off until configured per neighbour
    keep_community_on_ebgp: bool = False  # a deliberate bilateral override
    add_path: bool = False
    auth: Auth = Auth.TCP_AO

    @property
    def ebgp(self) -> bool:
        return self.session.kind is SessionKind.EBGP8


def session_problems(peer: Peer) -> list[str]:
    """Section 3.8: TCP-AO; MD5 tolerated for legacy equipment; nothing else."""
    if peer.auth is Auth.NONE:
        return [f"{peer.session.name}: BGP8 sessions MUST use TCP-AO"]
    return []


def session_warnings(peer: Peer) -> list[str]:
    if peer.auth is Auth.TCP_MD5:
        return [f"{peer.session.name}: TCP MD5 is for legacy equipment only, NOT RECOMMENDED"]
    return []


def select_form(peer: Peer) -> Form | None:
    """Section 3.2.5: native where negotiated, VPNv4 otherwise, community where configured on plain BGP4."""
    if peer.negotiated_ipv8_afi:
        return Form.NATIVE
    if peer.carries_vpnv4:
        return Form.VPNV4
    if peer.community_form:
        return Form.COMMUNITY
    return None


@dataclass(frozen=True, slots=True)
class ROA:
    """A validated ROA payload over the 64-bit IPv8 address (RN whole, then LA)."""

    prefix: Prefix8
    max_length: int  # of the LA
    origin_as: int


def validate_origin(prefix: Prefix8, origin_as: int, roas: list[ROA]) -> Validity:
    """RFC 6811 applied to an IPv8 prefix."""
    covering = [r for r in roas if r.prefix.rn == prefix.rn and prefix.la.subnet_of(r.prefix.la)]
    if not covering:
        return Validity.NOT_FOUND
    for r in covering:
        if r.origin_as == origin_as and prefix.la.prefixlen <= r.max_length and origin_as != 0:
            return Validity.VALID
    return Validity.INVALID


def anycast_announcement_ok(prefix: ipaddress.IPv4Network, roa_max_length: int) -> bool:
    """3.7.2: the anycast ingress is a /24 (or inside one) under a ROA with maxLength 24."""
    return prefix.prefixlen <= 24 and roa_max_length == 24


@dataclass(frozen=True, slots=True)
class Route:
    prefix: Prefix8
    next_hop: int
    origin_as: int
    validity: Validity = Validity.NOT_FOUND
    learned_on: str = ""
    use_for_routing: bool = True


@dataclass
class Speaker:
    """One BGP8 router's receive and advertise pipeline."""

    asn: int
    roas: list[ROA] = field(default_factory=list)
    strict_rov: bool = False
    guard: RouteSpaceGuard = field(default_factory=RouteSpaceGuard)
    route8_table: dict[Prefix8, Route] = field(default_factory=dict)
    ipv4_table: dict[ipaddress.IPv4Network, Route] = field(default_factory=dict)
    log: list[str] = field(default_factory=list)

    def receive(
        self,
        peer: Peer,
        prefix: Prefix8 | ipaddress.IPv4Network,
        next_hop: int,
        origin_as: int,
        *,
        community_rn: int | None = None,
    ) -> Route | None:
        """Install a received route. A bare IPv4 prefix is BGP4 (RN 0) unless asn-ibgp-path names an RN."""
        use = True
        if isinstance(prefix, ipaddress.IPv4Network):
            if community_rn is None:
                route = Route(Prefix8(0, prefix), next_hop, origin_as, learned_on=peer.session.name)
                self.ipv4_table[prefix] = route  # plain BGP4: RN 0, the main IPv4 table
                return route
            if peer.ebgp and not peer.keep_community_on_ebgp:
                use = False  # propagated, never used to route
            prefix = Prefix8(community_rn, prefix)  # never into the IPv4 table
        decision = self.guard.receive_advertisement(prefix.rn, peer.session)
        if decision.action is not Action.ACCEPT:
            self.log.append(f"Rejected {prefix} from {peer.session.name}: {decision.reason}")
            return None
        validity = validate_origin(prefix, origin_as, self.roas)
        must_drop = self.strict_rov or peer.session.rine_peer
        if validity is Validity.INVALID and must_drop:
            self.log.append(f"Dropped {prefix} from {peer.session.name}: RPKI invalid")
            return None
        route = Route(prefix, next_hop, origin_as, validity, peer.session.name, use)
        if use:
            self.route8_table[prefix] = route
        else:
            self.log.append(
                f"{prefix} from eBGP {peer.session.name}: asn-ibgp-path not used to route"
            )
        return route

    def advertise(
        self, route: Route, to: Peer, learned_on: Session | None = None
    ) -> tuple[Form, bytes] | None:
        """Encode a route for *to*, after the route-space rules; None when it may not go there."""
        prefix = route.prefix
        if learned_on is not None:
            decision = self.guard.readvertise(prefix.rn, learned_on, to.session)
        else:
            decision = self.guard.receive_advertisement(
                prefix.rn, to.session
            )  # same space rules on origin
        if decision.action is not Action.ACCEPT:
            return None
        form = select_form(to)
        if form is Form.NATIVE:
            return form, mp_reach_nlri8(route.next_hop, [prefix])
        if form is Form.VPNV4:
            return form, vpnv4_encode(prefix, label=16)
        if form is Form.COMMUNITY:
            if locator.route_space(prefix.rn) is not locator.RouteSpace.PUBLIC:
                return None  # the community form carries public RNs only
            nlri = (
                bytes([prefix.la.prefixlen])
                + prefix.la.network_address.packed[: (prefix.la.prefixlen + 7) // 8]
            )
            if to.ebgp and not to.keep_community_on_ebgp:
                return form, nlri  # stripped after outbound policy
            return form, nlri + large_community_attribute(prefix.rn)
        return None

    def community_overlaps(self, peer: Peer, routes: list[Route]) -> list[str]:
        """One prefix per session: LAs overlapping across RNs need ADD-PATH or one session per VRF."""
        if peer.add_path:
            return []
        seen: dict[ipaddress.IPv4Network, int] = {}
        out = []
        for r in routes:
            other = seen.setdefault(r.prefix.la, r.prefix.rn)
            if other != r.prefix.rn:
                out.append(
                    f"{r.prefix.la} in RNs {locator.render_rn(other)} and {locator.render_rn(r.prefix.rn)}"
                )
        return out


# --- IPv8 across IPv4 (3.7.3) ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Outer:
    source: int
    destination: int
    protocol: int = PROTO_IPV8_IN_IPV4


def per_hop_8over4(
    router_ipv4: int, destination_rn: int, *, own_as_next_hop: int | None, anycast: int | None
) -> Outer:
    """Inside the AS the outer destination is the BGP next-hop loopback; across ASes the RN's anycast ingress."""
    if own_as_next_hop is not None:
        return Outer(router_ipv4, own_as_next_hop)
    if anycast is None:
        raise BGP8Error(f"No anycast ingress for {locator.render_rn(destination_rn)}")
    return Outer(router_ipv4, anycast)
