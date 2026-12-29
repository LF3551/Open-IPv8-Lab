# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""The IPv8 packet of draft-thain-ipv8-04: a 12-octet shim in front of an IPv4 packet.

Section 7.1 layout::

     0                   1                   2                   3
     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |Version|  Rsvd |                Cost Factor (CF)               |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                     Source Route Number                       |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                  Destination Route Number                     |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                      IPv4 packet [RFC791]                     |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

The Source and Destination Local Addresses are the source and destination of
the IPv4 header.  Prepending the shim and stripping it never touch the IPv4
header or its checksum.  The -02 28-octet header lives on in
:mod:`ipv8lab.packet`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum

from ipv8lab import locator
from ipv8lab.errors import InvalidPacketError

SHIM_LEN = 12
SHIM_FMT = "!III"

IPV8_TEST_VERSION = 8
"""Version value used until IANA assigns one (Sections 7.1 and 11.1); for testing only."""

MAX_COST_FACTOR = 0xFF_FFFF

ETH_P_IP = 0x0800
ETH_P_IPV8 = 0x88B5
"""IEEE 802 Local Experimental Ethertype 1, used until an EtherType is assigned (Section 7.2)."""

PROTO_IPV8_IN_IPV4 = 253
"""IPv4 Protocol for 8-over-4, from the experimental range pending assignment (Section 7.3)."""

IPV4_MIN_HEADER = 20
NATIVE_OVERHEAD = SHIM_LEN
OVER4_OVERHEAD = IPV4_MIN_HEADER + SHIM_LEN
DEFAULT_IPV8_MTU = 9000
"""IPv8 interfaces default to jumbo frames (Section 7.5)."""

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17


class PacketDropped(InvalidPacketError):
    """A received packet that the draft says MUST be dropped."""


# --- IPv4 (RFC 791) -------------------------------------------------------------


def internet_checksum(data: bytes) -> int:
    """The 16-bit one's complement checksum of RFC 1071."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


@dataclass(frozen=True, slots=True)
class IPv4Header:
    """The fields of an IPv4 header that the IPv8 code needs."""

    ihl: int
    total_length: int
    identification: int
    flags: int
    fragment_offset: int
    ttl: int
    protocol: int
    checksum: int
    source: int
    destination: int

    @property
    def header_length(self) -> int:
        return self.ihl * 4

    @property
    def dont_fragment(self) -> bool:
        return bool(self.flags & 0b010)


def build_ipv4(
    source: int,
    destination: int,
    payload: bytes = b"",
    *,
    protocol: int = PROTO_UDP,
    ttl: int = 64,
    identification: int = 0,
    dont_fragment: bool = True,
) -> bytes:
    """Build an IPv4 packet with a 20-octet header and a correct header checksum."""
    for name, value, top in (
        ("source", source, 0xFFFF_FFFF),
        ("destination", destination, 0xFFFF_FFFF),
        ("protocol", protocol, 0xFF),
        ("ttl", ttl, 0xFF),
        ("identification", identification, 0xFFFF),
    ):
        if not 0 <= value <= top:
            raise InvalidPacketError(f"IPv4 {name} out of range: {value}")
    total_length = IPV4_MIN_HEADER + len(payload)
    if total_length > 0xFFFF:
        raise InvalidPacketError(f"IPv4 packet too long: {total_length} octets")
    flags_fragment = (0b010 << 13) if dont_fragment else 0
    header = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        source,
        destination,
    )
    checksum = internet_checksum(header)
    return header[:10] + struct.pack("!H", checksum) + header[12:] + payload


def parse_ipv4(data: bytes, *, verify_checksum: bool = True) -> IPv4Header:
    """Parse and sanity-check an IPv4 header at the start of *data*."""
    if len(data) < IPV4_MIN_HEADER:
        raise InvalidPacketError(f"IPv4 packet shorter than {IPV4_MIN_HEADER} octets: {len(data)}")
    version_ihl, _tos, total_length, ident, flags_frag, ttl, proto, checksum, src, dst = (
        struct.unpack("!BBHHHBBHII", data[:IPV4_MIN_HEADER])
    )
    if version_ihl >> 4 != 4:
        raise InvalidPacketError(f"Inner packet is not IPv4: version {version_ihl >> 4}")
    ihl = version_ihl & 0x0F
    if ihl < 5:
        raise InvalidPacketError(f"IPv4 IHL below 5: {ihl}")
    if len(data) < ihl * 4:
        raise InvalidPacketError(
            f"IPv4 header truncated: IHL {ihl} needs {ihl * 4} octets, have {len(data)}"
        )
    if total_length < ihl * 4 or total_length > len(data):
        raise InvalidPacketError(
            f"IPv4 Total Length {total_length} does not fit the {len(data)} octets present"
        )
    if verify_checksum and internet_checksum(data[: ihl * 4]) != 0:
        raise InvalidPacketError("IPv4 header checksum mismatch")
    return IPv4Header(
        ihl=ihl,
        total_length=total_length,
        identification=ident,
        flags=flags_frag >> 13,
        fragment_offset=flags_frag & 0x1FFF,
        ttl=ttl,
        protocol=proto,
        checksum=checksum,
        source=src,
        destination=dst,
    )


def decrement_ttl(packet: bytes) -> bytes:
    """Forward an IPv4 packet one hop: TTL minus one and a new header checksum, as IPv4 does."""
    header = parse_ipv4(packet)
    if header.ttl <= 1:
        raise PacketDropped("TTL expired in transit")
    hlen = header.header_length
    raw = bytearray(packet[:hlen])
    raw[8] = header.ttl - 1
    raw[10:12] = b"\x00\x00"
    raw[10:12] = struct.pack("!H", internet_checksum(bytes(raw)))
    return bytes(raw) + packet[hlen:]


# --- The shim (Section 7.1) ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Shim:
    """The 12-octet shim.  Reserved bits are not kept: they are sent as zero and ignored on receipt."""

    source_rn: int
    destination_rn: int
    version: int = IPV8_TEST_VERSION
    cost_factor: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.version <= 0xF:
            raise InvalidPacketError(f"Version must fit in 4 bits, got {self.version}")
        if not 0 <= self.cost_factor <= MAX_COST_FACTOR:
            raise InvalidPacketError(f"Cost Factor must fit in 24 bits, got {self.cost_factor}")
        for name, value in (("Source", self.source_rn), ("Destination", self.destination_rn)):
            if not 0 <= value <= locator.MAX_RN:
                raise InvalidPacketError(f"{name} Route Number out of range: {value}")

    def pack(self) -> bytes:
        first_word = (self.version << 28) | self.cost_factor  # Rsvd bits 4-7 are zero
        return struct.pack(SHIM_FMT, first_word, self.source_rn, self.destination_rn)

    @classmethod
    def unpack(cls, data: bytes) -> Shim:
        if len(data) < SHIM_LEN:
            raise InvalidPacketError(f"Shim needs {SHIM_LEN} octets, got {len(data)}")
        first_word, source_rn, destination_rn = struct.unpack(SHIM_FMT, data[:SHIM_LEN])
        return cls(
            source_rn=source_rn,
            destination_rn=destination_rn,
            version=first_word >> 28,
            cost_factor=first_word & MAX_COST_FACTOR,
        )


@dataclass(frozen=True, slots=True)
class IPv8Packet:
    """A received IPv8 packet: the shim and the unchanged IPv4 packet behind it."""

    shim: Shim
    ipv4: bytes

    @property
    def header(self) -> IPv4Header:
        return parse_ipv4(self.ipv4, verify_checksum=False)

    @property
    def source(self) -> tuple[int, int]:
        """Source address as ``(RN, LA)``: the RN from the shim, the LA from the IPv4 header."""
        return self.shim.source_rn, self.header.source

    @property
    def destination(self) -> tuple[int, int]:
        return self.shim.destination_rn, self.header.destination

    @property
    def is_ipv4_compatible(self) -> bool:
        """Destination RN 0: plain IPv4, delivered through the main IPv4 table (Section 7.4)."""
        return self.shim.destination_rn == 0

    def to_bytes(self) -> bytes:
        return prepend_shim(self.ipv4, self.shim.source_rn, self.shim.destination_rn)


def prepend_shim(
    ipv4_packet: bytes, source_rn: int, destination_rn: int, *, version: int = IPV8_TEST_VERSION
) -> bytes:
    """Form an IPv8 packet from an IPv4 packet.  The IPv4 bytes are not changed.

    The Cost Factor is sent as zero, as -04 requires until a later document specifies it.
    """
    parse_ipv4(ipv4_packet, verify_checksum=False)
    return Shim(source_rn, destination_rn, version=version).pack() + ipv4_packet


def receive(
    data: bytes, *, version: int = IPV8_TEST_VERSION, verify_checksum: bool = True
) -> IPv8Packet:
    """Parse a received IPv8 packet and apply the drop rules of Sections 4.2, 5.4 and 7.1.

    Raises :class:`PacketDropped` for a shim with another Version or a system-space
    Route Number, and :class:`InvalidPacketError` for anything malformed.  The
    reserved bits and the Cost Factor are ignored.
    """
    shim = Shim.unpack(data)
    if shim.version != version:
        raise PacketDropped(f"Shim Version {shim.version} is not the IPv8 value {version}")
    if locator.drop_on_receipt(shim.source_rn, shim.destination_rn):
        raise PacketDropped(
            "Source or Destination Route Number is in the system route space (224 or 255)"
        )
    inner = data[SHIM_LEN:]
    header = parse_ipv4(inner, verify_checksum=verify_checksum)
    return IPv8Packet(
        shim=Shim(shim.source_rn, shim.destination_rn, version=shim.version),
        ipv4=inner[: header.total_length],
    )


def strip_shim(data: bytes) -> bytes:
    """Recover the IPv4 packet: everything after the 12 octets, byte for byte."""
    if len(data) < SHIM_LEN:
        raise InvalidPacketError(f"Shim needs {SHIM_LEN} octets, got {len(data)}")
    return data[SHIM_LEN:]


def build(
    source: tuple[int, int],
    destination: tuple[int, int],
    payload: bytes = b"",
    *,
    protocol: int = PROTO_UDP,
    ttl: int = 64,
    identification: int = 0,
) -> bytes:
    """Build an IPv8 packet between two ``(RN, LA)`` addresses."""
    (src_rn, src_la), (dst_rn, dst_la) = source, destination
    inner = build_ipv4(
        src_la, dst_la, payload, protocol=protocol, ttl=ttl, identification=identification
    )
    return prepend_shim(inner, src_rn, dst_rn)


def build_from_locators(
    source: str, destination: str, payload: bytes = b"", **kwargs: int
) -> bytes:
    """Build an IPv8 packet between two locators such as ``64500-192.0.2.1``."""
    return build(
        locator.parse_locator(source), locator.parse_locator(destination), payload, **kwargs
    )


def forward(data: bytes) -> bytes:
    """Forward an IPv8 packet one hop: the inner TTL and checksum change as in IPv4, the shim does not."""
    return data[:SHIM_LEN] + decrement_ttl(strip_shim(data))


# --- 8-over-4 (Section 7.3) --------------------------------------------------------


def wrap_8over4(
    ipv8_packet: bytes, outer_source: int, outer_destination: int, *, ttl: int = 64
) -> bytes:
    """Carry an IPv8 packet over IPv4: an outer IPv4 header with Protocol 253 in front of it."""
    receive(ipv8_packet, verify_checksum=False)
    return build_ipv4(
        outer_source, outer_destination, ipv8_packet, protocol=PROTO_IPV8_IN_IPV4, ttl=ttl
    )


def unwrap_8over4(data: bytes) -> bytes:
    """Strip the outer IPv4 header of an 8-over-4 packet and return the IPv8 packet."""
    outer = parse_ipv4(data)
    if outer.protocol != PROTO_IPV8_IN_IPV4:
        raise InvalidPacketError(
            f"Outer IPv4 Protocol is {outer.protocol}, not IPv8-in-IPv4 ({PROTO_IPV8_IN_IPV4})"
        )
    return data[outer.header_length : outer.total_length]


# --- Wire rule and frames (Sections 7.2 and 7.4) -------------------------------------


class FrameKind(str, Enum):
    IPV8 = "ipv8"
    IPV4 = "ipv4"


@dataclass(frozen=True, slots=True)
class Frame:
    ethertype: int
    payload: bytes


def frame_for(ipv8_packet: bytes, *, neighbour_is_ipv4_only: bool = False) -> Frame:
    """Choose the frame an IPv8 speaker sends (Section 7.4).

    Every packet goes out with the shim as an ETH_P_IPV8 frame, including packets
    with Destination Route Number 0.  Only to a neighbour that has proved itself
    IPv4-only is the shim stripped and the packet sent as bare IPv4.
    """
    if neighbour_is_ipv4_only:
        return Frame(ETH_P_IP, strip_shim(ipv8_packet))
    return Frame(ETH_P_IPV8, ipv8_packet)


def classify_frame(frame: Frame) -> tuple[FrameKind, IPv8Packet | IPv4Header]:
    """Interpret a received frame: an ETH_P_IP frame is plain IPv4 with no Route Number."""
    if frame.ethertype == ETH_P_IP:
        return FrameKind.IPV4, parse_ipv4(frame.payload)
    if frame.ethertype == ETH_P_IPV8:
        return FrameKind.IPV8, receive(frame.payload)
    raise InvalidPacketError(f"Not an IPv4 or IPv8 EtherType: {frame.ethertype:#06x}")


# --- MTU (Section 7.5) ----------------------------------------------------------------


def max_inner_packet(link_mtu: int, *, over4: bool = False) -> int:
    """Largest IPv4 packet that fits a link MTU once the shim (and outer header) is added."""
    overhead = OVER4_OVERHEAD if over4 else NATIVE_OVERHEAD
    if link_mtu <= overhead + IPV4_MIN_HEADER:
        raise InvalidPacketError(f"MTU {link_mtu} cannot carry an IPv8 packet")
    return link_mtu - overhead
