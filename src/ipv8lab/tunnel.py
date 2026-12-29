# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Carrying IPv8 over IPv4-only paths: -02 8to4 frames, or -04 8-over-4.

Under draft-thain-ipv8-04 (``ipv8lab --draft 04``) this is 8-over-4 (-04
Section 7.3, support8 Section 4.7): the IPv8 packet is the payload of an outer
IPv4 packet with Protocol 253.  8-over-4 "is not a tunnel": there is no frame
header, no port and no encryption.  Encrypted paths are WireGuard tunnels
between Zone Servers (support8 Section 4.8, [ZONESERVER]).

-02 8to4 frame format (this lab's framing for -02 Section 13.3):
  Magic (4 bytes): "8TO4"
  Flags (1 byte):  bit 0 = encrypted
  Reserved (1 byte)
  Payload length (2 bytes, big-endian)
  Payload (N bytes): full IPv8 packet
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

from ipv8lab import draft as _draft
from ipv8lab import shim as _shim
from ipv8lab.packet import IPv8Packet

_MAGIC = b"8TO4"
_HEADER_FMT = "!4sBBH"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)  # 8 bytes

FLAG_ENCRYPTED = 0x01


@dataclass(frozen=True, slots=True)
class TunnelEndpoint:
    """An 8to4 tunnel endpoint (IPv4 address + port)."""

    ipv4_address: str
    port: int = 8418  # default 8to4 port (-02); 8-over-4 has no port, it is IPv4 Protocol 253


@dataclass(frozen=True, slots=True)
class TunnelFrame:
    """An encapsulated 8to4 frame."""

    packet: IPv8Packet
    encrypted: bool = False
    src_endpoint: TunnelEndpoint | None = None
    dst_endpoint: TunnelEndpoint | None = None


def _ipv4(endpoint: TunnelEndpoint) -> int:
    try:
        return int(ipaddress.IPv4Address(endpoint.ipv4_address))
    except ValueError as exc:
        raise ValueError(f"Invalid outer IPv4 address {endpoint.ipv4_address!r}: {exc}") from exc


def encapsulate(
    packet: IPv8Packet,
    *,
    encrypted: bool = False,
    src_endpoint: TunnelEndpoint | None = None,
    dst_endpoint: TunnelEndpoint | None = None,
    ttl: int = 64,
) -> bytes:
    """Carry an IPv8 packet over IPv4.

    -02: an 8to4 frame.  -04: 8-over-4, an outer IPv4 header (Protocol 253)
    from *src_endpoint* to *dst_endpoint*, which are required; *encrypted* is
    refused because 8-over-4 carries no encryption.
    """
    if _draft.is_04():
        if encrypted:
            raise ValueError(
                "8-over-4 is not a tunnel and carries no encryption; "
                "use a WireGuard tunnel between Zone Servers (support8 Section 4.8)"
            )
        if src_endpoint is None or dst_endpoint is None:
            raise ValueError("8-over-4 needs the outer IPv4 source and destination (src_endpoint, dst_endpoint)")
        return _shim.wrap_8over4(packet.to_bytes(), _ipv4(src_endpoint), _ipv4(dst_endpoint), ttl=ttl)
    ipv8_bytes = packet.to_bytes()
    flags = FLAG_ENCRYPTED if encrypted else 0
    header = struct.pack(_HEADER_FMT, _MAGIC, flags, 0, len(ipv8_bytes))
    return header + ipv8_bytes


def _decapsulate_04(data: bytes, verify_packet: bool) -> TunnelFrame:
    try:
        outer = _shim.parse_ipv4(data)
        inner = _shim.unwrap_8over4(data)
    except _shim.InvalidPacketError as exc:
        raise ValueError(f"Not an 8-over-4 packet: {exc}") from exc
    return TunnelFrame(
        packet=IPv8Packet.from_bytes(inner, verify=verify_packet),
        encrypted=False,
        src_endpoint=TunnelEndpoint(str(ipaddress.IPv4Address(outer.source)), port=0),
        dst_endpoint=TunnelEndpoint(str(ipaddress.IPv4Address(outer.destination)), port=0),
    )


def decapsulate(data: bytes, *, verify_packet: bool = True) -> TunnelFrame:
    """Recover the IPv8 packet: from an 8to4 frame (-02) or an 8-over-4 packet (-04)."""
    if _draft.is_04():
        return _decapsulate_04(data, verify_packet)
    if len(data) < _HEADER_SIZE:
        msg = f"8to4 frame too short: {len(data)} bytes, need {_HEADER_SIZE}"
        raise ValueError(msg)

    magic, flags, _reserved, payload_len = struct.unpack(
        _HEADER_FMT, data[:_HEADER_SIZE]
    )

    if magic != _MAGIC:
        msg = f"Invalid 8to4 magic: {magic!r}, expected {_MAGIC!r}"
        raise ValueError(msg)

    expected = _HEADER_SIZE + payload_len
    if len(data) < expected:
        msg = f"8to4 frame truncated: have {len(data)}, need {expected}"
        raise ValueError(msg)

    payload = data[_HEADER_SIZE:_HEADER_SIZE + payload_len]
    packet = IPv8Packet.from_bytes(payload, verify=verify_packet)
    encrypted = bool(flags & FLAG_ENCRYPTED)

    return TunnelFrame(packet=packet, encrypted=encrypted)


def is_8to4_frame(data: bytes) -> bool:
    """-02: data starts with the 8to4 magic.  -04: data is an IPv4 packet with Protocol 253."""
    if _draft.is_04():
        try:
            return _shim.parse_ipv4(data, verify_checksum=False).protocol == _shim.PROTO_IPV8_IN_IPV4
        except _shim.InvalidPacketError:
            return False
    return len(data) >= 4 and data[:4] == _MAGIC
