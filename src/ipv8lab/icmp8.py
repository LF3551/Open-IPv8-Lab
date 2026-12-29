# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""ICMP for IPv8 devices, per draft-thain-support8-00 Part II (ICMPv8).

An IPv8 packet is an IPv4 packet behind a shim, so ICMP inside it is ordinary
ICMP [RFC 792].  ICMPv8 defines no new message types and no new header (the
36-octet header of an earlier working text is withdrawn).  It specifies:

- which Route Numbers go in the shim of an ICMP message (Section 3.2): an error
  goes from the responder's RN to the original packet's Source RN, the quoted
  original is the IPv4 header and first 8 octets of its payload, not the shim,
  and a router MUST NOT use a Route Number it does not hold;
- Echo (3.3): unchanged; ping8 of a plain IPv4 address sends bare ICMP;
- Redirect (3.4): valid only within one segment, never across an RN boundary,
  dropped (with a NetLog8 E3 event) when received on an external interface;
- path MTU (3.5): Fragmentation Needed reports the MTU net of the shim, 32
  octets less for 8-over-4; reports below 576 are ignored and repeated
  reductions from one source raise an E3 event;
- traceroute8 markers (3.6).

Packets are built in the -04 format whatever the current revision; this module
is the -04 counterpart of :mod:`ipv8lab.icmpv8`.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from enum import IntEnum

from ipv8lab import locator, shim
from ipv8lab.address import IPv8Address
from ipv8lab.errors import InvalidPacketError

PROTO_ICMP = 1
MIN_REPORTED_MTU = 576


class Type(IntEnum):
    ECHO_REPLY = 0
    DESTINATION_UNREACHABLE = 3
    REDIRECT = 5
    ECHO_REQUEST = 8
    TIME_EXCEEDED = 11
    PARAMETER_PROBLEM = 12


ERROR_TYPES = frozenset(
    {Type.DESTINATION_UNREACHABLE, Type.REDIRECT, Type.TIME_EXCEEDED, Type.PARAMETER_PROBLEM}
)
FRAGMENTATION_NEEDED = 4  # Destination Unreachable code


def _split(addr: IPv8Address) -> tuple[int, int]:
    value = addr.to_int()
    return value >> 32, value & 0xFFFF_FFFF


def _icmp(type_: int, code: int, rest_of_header: bytes, body: bytes) -> bytes:
    if len(rest_of_header) != 4:
        raise ValueError("The rest of the ICMP header is 4 octets")
    message = struct.pack("!BBH", type_, code, 0) + rest_of_header + body
    return message[:2] + struct.pack("!H", shim.internet_checksum(message)) + message[4:]


@dataclass(frozen=True, slots=True)
class ICMPMessage:
    """An ICMP message carried in an IPv8 (or bare IPv4) packet."""

    source: tuple[int | None, int]  # (RN, LA); RN is None for bare IPv4
    destination: tuple[int | None, int]
    type: int
    code: int
    rest_of_header: bytes
    body: bytes
    ttl: int

    @property
    def identifier(self) -> int:
        return struct.unpack("!H", self.rest_of_header[:2])[0]

    @property
    def sequence(self) -> int:
        return struct.unpack("!H", self.rest_of_header[2:])[0]

    @property
    def next_hop_mtu(self) -> int:
        return struct.unpack("!H", self.rest_of_header[2:])[0]

    @property
    def gateway(self) -> int:
        return struct.unpack("!I", self.rest_of_header)[0]

    @property
    def quoted_ipv4(self) -> shim.IPv4Header:
        """The quoted original IPv4 header; only it and 8 octets are quoted, so the length is not checked."""
        if len(self.body) < 20 or self.body[0] >> 4 != 4:
            raise InvalidPacketError("The ICMP body does not quote an IPv4 header")
        vihl, _tos, total, ident, ff, ttl, proto, cks, src, dst = struct.unpack(
            "!BBHHHBBHII", self.body[:20]
        )
        return shim.IPv4Header(
            ihl=vihl & 0x0F,
            total_length=total,
            identification=ident,
            flags=ff >> 13,
            fragment_offset=ff & 0x1FFF,
            ttl=ttl,
            protocol=proto,
            checksum=cks,
            source=src,
            destination=dst,
        )

    def source_text(self) -> str:
        rn, la = self.source
        return str(ipaddress.IPv4Address(la)) if rn is None else locator.render_locator(rn, la)


def parse(data: bytes) -> ICMPMessage:
    """Parse an IPv8 packet (or a bare IPv4 packet) that carries ICMP; verifies the ICMP checksum."""
    if data and data[0] >> 4 == 4:
        rns: tuple[int | None, int | None] = (None, None)
        inner = data
    else:
        packet = shim.receive(data)
        rns = (packet.shim.source_rn, packet.shim.destination_rn)
        inner = packet.ipv4
    header = shim.parse_ipv4(inner)
    if header.protocol != PROTO_ICMP:
        raise InvalidPacketError(f"Not ICMP: IPv4 Protocol {header.protocol}")
    icmp = inner[header.header_length : header.total_length]
    if len(icmp) < 8:
        raise InvalidPacketError(f"ICMP message shorter than 8 octets: {len(icmp)}")
    if shim.internet_checksum(icmp) != 0:
        raise InvalidPacketError("ICMP checksum mismatch")
    return ICMPMessage(
        source=(rns[0], header.source),
        destination=(rns[1], header.destination),
        type=icmp[0],
        code=icmp[1],
        rest_of_header=icmp[4:8],
        body=icmp[8:],
        ttl=header.ttl,
    )


# --- Echo (Section 3.3) --------------------------------------------------------------


def echo_request(
    source: IPv8Address,
    target: IPv8Address | str,
    *,
    identifier: int = 1,
    sequence: int = 1,
    payload: bytes = b"",
    ttl: int = 64,
) -> bytes:
    """ping8: an Echo Request with the shim set to the sender's RN and the target's RN.

    A target written as a plain IPv4 address (``"192.0.2.1"``) gets bare ICMP, no shim.
    """
    message = _icmp(Type.ECHO_REQUEST, 0, struct.pack("!HH", identifier, sequence), payload)
    src_rn, src_la = _split(source)
    if isinstance(target, str) and not locator.is_locator(target) and target.count(".") == 3:
        return shim.build_ipv4(
            src_la, int(ipaddress.IPv4Address(target)), message, protocol=PROTO_ICMP, ttl=ttl
        )
    dst = target if isinstance(target, IPv8Address) else IPv8Address.parse(target)
    return shim.build((src_rn, src_la), _split(dst), message, protocol=PROTO_ICMP, ttl=ttl)


def echo_reply(request: bytes, *, ttl: int = 64) -> bytes:
    """The Echo Reply to *request*: addresses swapped, identifier, sequence and data kept."""
    msg = parse(request)
    if msg.type != Type.ECHO_REQUEST:
        raise InvalidPacketError(f"Not an Echo Request: type {msg.type}")
    reply = _icmp(Type.ECHO_REPLY, 0, msg.rest_of_header, msg.body)
    (src_rn, src_la), (dst_rn, dst_la) = msg.destination, msg.source
    if src_rn is None or dst_rn is None:
        return shim.build_ipv4(src_la, dst_la, reply, protocol=PROTO_ICMP, ttl=ttl)
    return shim.build((src_rn, src_la), (dst_rn, dst_la), reply, protocol=PROTO_ICMP, ttl=ttl)


# --- Errors (Section 3.2) ------------------------------------------------------------


def error_allowed(original: bytes) -> tuple[bool, str]:
    """May an ICMP error be generated about *original*? (RFC 792 / RFC 1122 rules.)"""
    try:
        packet = shim.receive(original, verify_checksum=False)
    except shim.PacketDropped as exc:
        return False, f"dropped on receipt: {exc}"
    header = packet.header
    if header.fragment_offset != 0:
        return False, "not the first fragment"
    if header.destination == 0xFFFF_FFFF or 224 <= header.destination >> 24 <= 239:
        return False, "sent to a broadcast or multicast address"
    if header.protocol == PROTO_ICMP:
        inner = packet.ipv4[header.header_length :]
        if inner and inner[0] in ERROR_TYPES:
            return False, "about an ICMP error message"
    return True, ""


def error(
    original: bytes,
    responder: IPv8Address,
    type_: int,
    code: int = 0,
    *,
    rest_of_header: bytes = b"\x00\x00\x00\x00",
    held_rns: frozenset[int] | None = None,
    ttl: int = 64,
) -> bytes:
    """An ICMP error about the IPv8 packet *original*, from *responder* (Section 3.2).

    The shim goes from the responder's RN to the original Source RN; the IPv4
    header from the responder's LA to the original Source LA; the body quotes
    the original IPv4 header and first 8 octets of its payload, not the shim.
    If *held_rns* is given, the responder's RN must be one of them.
    """
    if type_ not in ERROR_TYPES:
        raise ValueError(f"Type {type_} is not an ICMP error")
    resp_rn, resp_la = _split(responder)
    if held_rns is not None and resp_rn not in held_rns:
        raise ValueError(
            f"A router MUST NOT use a Route Number it does not hold: {locator.render_rn(resp_rn)}"
        )
    if locator.is_system_rn(resp_rn):
        raise ValueError("The system route space is never used as a source Route Number")
    allowed, why = error_allowed(original)
    if not allowed:
        raise ValueError(f"No ICMP error is sent: {why}")
    packet = shim.receive(original, verify_checksum=False)
    header = packet.header
    quoted = packet.ipv4[: header.header_length + 8]
    body = _icmp(type_, code, rest_of_header, quoted)
    return shim.build(
        (resp_rn, resp_la),
        (packet.shim.source_rn, header.source),
        body,
        protocol=PROTO_ICMP,
        ttl=ttl,
    )


def time_exceeded(original: bytes, router: IPv8Address, **kwargs: object) -> bytes:
    """Time Exceeded (Type 11, code 0) from *router*: what traceroute8 sees per hop."""
    return error(original, router, Type.TIME_EXCEEDED, 0, **kwargs)  # type: ignore[arg-type]


# --- Redirect (Section 3.4) ----------------------------------------------------------


def redirect(
    original: bytes, router: IPv8Address, gateway: IPv8Address, code: int = 1, *, ttl: int = 64
) -> bytes:
    """A Redirect, valid only within one segment: router, host and gateway share one RN."""
    packet = shim.receive(original, verify_checksum=False)
    host_rn = packet.shim.source_rn
    router_rn, _ = _split(router)
    gateway_rn, gateway_la = _split(gateway)
    if not router_rn == host_rn == gateway_rn:
        raise ValueError("A router MUST NOT send Redirect across a Route Number boundary")
    header = packet.header
    body = _icmp(
        Type.REDIRECT, code, struct.pack("!I", gateway_la), packet.ipv4[: header.header_length + 8]
    )
    return shim.build(_split(router), (host_rn, header.source), body, protocol=PROTO_ICMP, ttl=ttl)


@dataclass(frozen=True, slots=True)
class Event:
    """A NetLog8 event raised by ICMP handling."""

    severity: str
    message: str


def accept_redirect(data: bytes, *, external_interface: bool) -> tuple[bool, Event | None]:
    """Process a received Redirect: dropped with an E3 event on an external interface or across RNs."""
    msg = parse(data)
    if msg.type != Type.REDIRECT:
        raise InvalidPacketError(f"Not a Redirect: type {msg.type}")
    if external_interface:
        return False, Event(
            "E3", f"Redirect from {msg.source_text()} on an external interface dropped"
        )
    if msg.source[0] is not None and msg.source[0] != msg.destination[0]:
        return False, Event(
            "E3", f"Redirect across a Route Number boundary from {msg.source_text()} dropped"
        )
    return True, None


# --- Path MTU (Section 3.5) ----------------------------------------------------------


def fragmentation_needed(
    original: bytes, router: IPv8Address, link_mtu: int, *, over4: bool = False, **kwargs: object
) -> bytes:
    """Fragmentation Needed for a DF packet that does not fit *link_mtu*.

    The reported MTU is the IPv4 packet the link can carry, net of the shim; a
    Zone Server relaying it for 8-over-4 reduces it by 32.
    """
    if shim.receive(original, verify_checksum=False).header.dont_fragment is False:
        raise ValueError(
            "Fragmentation Needed is only for packets with DF set; others are fragmented"
        )
    mtu = shim.max_inner_packet(link_mtu, over4=over4)
    return error(
        original,
        router,
        Type.DESTINATION_UNREACHABLE,
        FRAGMENTATION_NEEDED,
        rest_of_header=struct.pack("!HH", 0, mtu),
        **kwargs,  # type: ignore[arg-type]
    )


@dataclass
class PathMTUCache:
    """Applies received Fragmentation Needed reports to a per-destination path MTU."""

    default_mtu: int = shim.DEFAULT_IPV8_MTU - shim.NATIVE_OVERHEAD
    _mtu: dict[int, int] = field(default_factory=dict)
    _reductions: dict[str, int] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list)

    def mtu_for(self, destination_la: int) -> int:
        return self._mtu.get(destination_la, self.default_mtu)

    def report(self, data: bytes) -> bool:
        """Apply a Fragmentation Needed message; returns True if the path MTU changed."""
        msg = parse(data)
        if msg.type != Type.DESTINATION_UNREACHABLE or msg.code != FRAGMENTATION_NEEDED:
            raise InvalidPacketError("Not a Fragmentation Needed message")
        mtu = msg.next_hop_mtu
        if mtu < MIN_REPORTED_MTU:
            return False  # MUST be ignored
        destination = msg.quoted_ipv4.destination
        if mtu >= self.mtu_for(destination):
            return False
        self._mtu[destination] = mtu
        source = msg.source_text()
        self._reductions[source] = self._reductions.get(source, 0) + 1
        if self._reductions[source] > 1:
            self.events.append(Event("E3", f"Repeated MTU reductions from {source} (now {mtu})"))
        return True


# --- traceroute8 markers (Section 3.6) -------------------------------------------------


def hop_markers(
    previous: IPv8Address | None, hop: IPv8Address, *, destination: bool = False
) -> list[str]:
    """Markers for a traceroute8 hop: RN change, RINE, XLATE8 boundary, scoped link, destination."""
    markers: list[str] = []
    rn = hop.route_number
    if previous is not None:
        prev_rn = previous.route_number
        if (prev_rn == 0) != (rn == 0):
            markers.append("XLATE8")
        elif prev_rn != rn:
            markers.append("RN change")
    if rn >> 24 == 200:
        markers.append("RINE")
    if rn >> 24 == 222:
        markers.append("scoped link")
    if destination:
        markers.append("destination")
    return markers
