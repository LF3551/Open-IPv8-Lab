# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""IPv8 packets: one logical packet, encoded by the current draft revision.

Under draft-thain-ipv8-02 (the default) :meth:`IPv8Packet.to_bytes` writes the
28-octet header of -02 Section 5.1, described below.  Under -04 (``ipv8lab
--draft 04`` or :func:`ipv8lab.draft.use`) it writes the 12-octet shim followed
by an IPv4 packet (-04 Section 7): TOS, Identification, Flags, Fragment Offset,
TTL and Protocol are the fields of that IPv4 header, the Local Addresses are its
source and destination, and the checksum is the IPv4 header checksum.

-02 header (Section 5.1 of -02):

Header layout (32 bytes):

    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |Version|  IHL  |Type of Service|         Total Length          |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |         Identification        |Flags|      Fragment Offset    |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |  Time to Live |    Protocol   |         Header Checksum       |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  Source ASN Prefix (r.r.r.r)                  |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  Source Host Address (n.n.n.n)                |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |               Destination ASN Prefix (r.r.r.r)               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                Destination Host Address (n.n.n.n)             |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

Fields packed as: !BBHHHBBHIIII  (32 bytes)
  B  = version_ihl   (version << 4 | ihl)
  B  = tos
  H  = total_length
  H  = identification
  H  = flags_frag    (flags << 13 | frag_offset)
  B  = ttl
  B  = protocol
  H  = header_checksum
  I  = src_asn_prefix
  I  = src_host
  I  = dst_asn_prefix
  I  = dst_host
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from ipv8lab import draft as _draft
from ipv8lab import locator as _locator
from ipv8lab import shim as _shim
from ipv8lab.address import IPv8Address
from ipv8lab.checksum import crc32_checksum
from ipv8lab.errors import ChecksumMismatchError, InvalidPacketError

# !BBHHHBBHIIII = 1+1+2+2+2+1+1+2+4+4+4+4 = 28... no.
# Let's count: B(1)+B(1)+H(2)+H(2)+H(2)+B(1)+B(1)+H(2)+I(4)+I(4)+I(4)+I(4) = 28
# But the spec says 32 bytes (IPv4 20 + 8 extra for 64-bit addresses).
# The difference: IPv4 has 2x32-bit addr = 8 bytes; IPv8 has 4x32-bit = 16 bytes.
# So IPv4(20) - 8(addrs) + 16(addrs) = 28. Wait, that's 28.
# Actually: IPv4 header minimum = 20 bytes with 2x 32-bit addresses.
#   IPv8 replaces each 32-bit address with 2x 32-bit (ASN+host) = 64-bit.
#   So 20 - 8 + 16 = 28 bytes. The spec says "8 octets longer" = 20+8 = 28.
# Our current header is also 28 bytes but with wrong field layout. Let's fix.

HEADER_FMT = "!BBHHHBBHIIII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 28 bytes

IPV8_VERSION = 8
IPV8_IHL = 7  # 28 / 4 = 7 (header length in 32-bit words)

HEADER_SIZE_04 = _shim.SHIM_LEN + _shim.IPV4_MIN_HEADER  # 32: shim + IPv4 header
IPV4_IHL = 5


def header_size() -> int:
    """Octets in front of the payload under the current revision: 28 for -02, 32 for -04."""
    return HEADER_SIZE_04 if _draft.is_04() else HEADER_SIZE


def _default_ihl() -> int:
    return IPV4_IHL if _draft.is_04() else IPV8_IHL


def _split(addr: IPv8Address) -> tuple[int, int]:
    value = addr.to_int()
    return value >> 32, value & 0xFFFF_FFFF

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_EXPERIMENTAL = 253


@dataclass(slots=True)
class IPv8Packet:
    """IPv8 packet per draft-thain-ipv8-02 Section 5.1."""

    src: IPv8Address
    dst: IPv8Address
    payload: bytes = b""
    version: int = IPV8_VERSION
    ihl: int = field(default_factory=_default_ihl)
    tos: int = 0
    identification: int = 0
    flags: int = 0
    fragment_offset: int = 0
    ttl: int = 64
    protocol: int = PROTO_EXPERIMENTAL

    # computed on serialization
    _checksum: int = field(default=0, init=False, repr=False)

    def to_bytes(self) -> bytes:
        """Serialize the packet: the -02 header, or under -04 the shim and an IPv4 packet."""
        if _draft.is_04():
            return self._to_bytes_04()
        total_length = HEADER_SIZE + len(self.payload)
        version_ihl = (self.version << 4) | (self.ihl & 0x0F)
        flags_frag = ((self.flags & 0x07) << 13) | (self.fragment_offset & 0x1FFF)
        src_asn = (self.src.routing_prefix[0] << 24 | self.src.routing_prefix[1] << 16
                   | self.src.routing_prefix[2] << 8 | self.src.routing_prefix[3])
        src_host = (self.src.host_part[0] << 24 | self.src.host_part[1] << 16
                    | self.src.host_part[2] << 8 | self.src.host_part[3])
        dst_asn = (self.dst.routing_prefix[0] << 24 | self.dst.routing_prefix[1] << 16
                   | self.dst.routing_prefix[2] << 8 | self.dst.routing_prefix[3])
        dst_host = (self.dst.host_part[0] << 24 | self.dst.host_part[1] << 16
                    | self.dst.host_part[2] << 8 | self.dst.host_part[3])

        # Build header with checksum=0 to compute CRC
        header_no_cksum = struct.pack(
            HEADER_FMT,
            version_ihl, self.tos, total_length,
            self.identification, flags_frag,
            self.ttl, self.protocol, 0,
            src_asn, src_host, dst_asn, dst_host,
        )
        self._checksum = crc32_checksum(header_no_cksum + self.payload)

        header = struct.pack(
            HEADER_FMT,
            version_ihl, self.tos, total_length,
            self.identification, flags_frag,
            self.ttl, self.protocol, self._checksum & 0xFFFF,
            src_asn, src_host, dst_asn, dst_host,
        )
        return header + self.payload

    def _to_bytes_04(self) -> bytes:
        src_rn, src_la = _split(self.src)
        dst_rn, dst_la = _split(self.dst)
        total_length = _shim.IPV4_MIN_HEADER + len(self.payload)
        if total_length > 0xFFFF:
            raise InvalidPacketError(f"IPv4 packet too long: {total_length} octets")
        for name, value, top in (("tos", self.tos, 0xFF), ("identification", self.identification, 0xFFFF),
                                 ("ttl", self.ttl, 0xFF), ("protocol", self.protocol, 0xFF),
                                 ("flags", self.flags, 0x7), ("fragment_offset", self.fragment_offset, 0x1FFF)):
            if not 0 <= value <= top:
                raise InvalidPacketError(f"{name} out of range for an IPv4 header: {value}")
        flags_frag = (self.flags << 13) | self.fragment_offset
        header = struct.pack(
            "!BBHHHBBHII", 0x45, self.tos, total_length, self.identification, flags_frag,
            self.ttl, self.protocol, 0, src_la, dst_la,
        )
        self._checksum = _shim.internet_checksum(header)
        header = header[:10] + struct.pack("!H", self._checksum) + header[12:]
        return _shim.Shim(src_rn, dst_rn, version=self.version).pack() + header + self.payload

    @classmethod
    def _from_bytes_04(cls, data: bytes, *, verify: bool) -> "IPv8Packet":
        if len(data) < HEADER_SIZE_04:
            raise InvalidPacketError(f"Packet too short: {len(data)} bytes, need at least {HEADER_SIZE_04}")
        shim = _shim.Shim.unpack(data)
        if shim.version != IPV8_VERSION:
            raise _shim.PacketDropped(f"Shim Version {shim.version} is not the IPv8 value {IPV8_VERSION}")
        if _locator.drop_on_receipt(shim.source_rn, shim.destination_rn):
            raise _shim.PacketDropped("Source or Destination Route Number is in the system route space (224 or 255)")
        inner = data[_shim.SHIM_LEN:]
        header = _shim.parse_ipv4(inner, verify_checksum=False)
        if verify and _shim.internet_checksum(inner[: header.header_length]) != 0:
            raise ChecksumMismatchError("IPv4 header checksum verification failed")
        pkt = cls(
            src=IPv8Address.from_int((shim.source_rn << 32) | header.source),
            dst=IPv8Address.from_int((shim.destination_rn << 32) | header.destination),
            payload=inner[header.header_length : header.total_length],
            version=shim.version,
            ihl=header.ihl,
            tos=inner[1],
            identification=header.identification,
            flags=header.flags,
            fragment_offset=header.fragment_offset,
            ttl=header.ttl,
            protocol=header.protocol,
        )
        pkt._checksum = header.checksum
        return pkt

    @classmethod
    def from_bytes(cls, data: bytes, *, verify: bool = True) -> "IPv8Packet":
        """Deserialize a packet: the -02 header, or under -04 the shim and an IPv4 packet."""
        if _draft.is_04():
            return cls._from_bytes_04(data, verify=verify)
        if len(data) < HEADER_SIZE:
            raise InvalidPacketError(
                f"Packet too short: {len(data)} bytes, need at least {HEADER_SIZE}"
            )
        (
            version_ihl, tos, total_length,
            identification, flags_frag,
            ttl, protocol, checksum,
            src_asn, src_host, dst_asn, dst_host,
        ) = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])

        version = (version_ihl >> 4) & 0x0F
        ihl = version_ihl & 0x0F
        flags = (flags_frag >> 13) & 0x07
        fragment_offset = flags_frag & 0x1FFF

        payload_length = total_length - HEADER_SIZE
        if payload_length < 0:
            payload_length = 0

        expected_total = HEADER_SIZE + payload_length
        if len(data) < expected_total:
            raise InvalidPacketError(
                f"Packet truncated: have {len(data)} bytes, header says {expected_total}"
            )

        payload = data[HEADER_SIZE:HEADER_SIZE + payload_length]

        if verify:
            header_no_cksum = struct.pack(
                HEADER_FMT,
                version_ihl, tos, total_length,
                identification, flags_frag,
                ttl, protocol, 0,
                src_asn, src_host, dst_asn, dst_host,
            )
            expected = crc32_checksum(header_no_cksum + payload) & 0xFFFF
            if expected != checksum:
                raise ChecksumMismatchError("Packet checksum verification failed")

        def _u32_to_tuple(v: int) -> tuple[int, int, int, int]:
            return ((v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF)

        pkt = cls(
            src=IPv8Address(routing_prefix=_u32_to_tuple(src_asn), host_part=_u32_to_tuple(src_host)),
            dst=IPv8Address(routing_prefix=_u32_to_tuple(dst_asn), host_part=_u32_to_tuple(dst_host)),
            payload=payload,
            version=version,
            ihl=ihl,
            tos=tos,
            identification=identification,
            flags=flags,
            fragment_offset=fragment_offset,
            ttl=ttl,
            protocol=protocol,
        )
        pkt._checksum = checksum
        return pkt

    @property
    def checksum(self) -> int:
        return self._checksum
