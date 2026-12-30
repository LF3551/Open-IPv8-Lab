# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""PCAP export and a Wireshark dissector for draft-thain-ipv8-04 packets.

-04 packets travel in ordinary Ethernet frames, so the capture uses
LINKTYPE_ETHERNET:

* native IPv8: EtherType 0x88B5 (Section 7.2), then the shim and the IPv4 packet;
* 8-over-4: EtherType 0x0800, an outer IPv4 header with Protocol 253, then the
  IPv8 packet (Section 7.3).

The Lua dissector registers on both, decodes the 12-octet shim and hands the
inner IPv4 packet to Wireshark's own IPv4 dissector.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from ipv8lab import locator, shim
from ipv8lab.errors import InvalidPacketError
from ipv8lab.pcap_export import PcapStats, PcapWriter

LINKTYPE_ETHERNET = 1

DEFAULT_SRC_MAC = bytes.fromhex("020000000001")
DEFAULT_DST_MAC = bytes.fromhex("020000000002")


def ethernet_frame(
    payload: bytes,
    *,
    ethertype: int,
    src_mac: bytes = DEFAULT_SRC_MAC,
    dst_mac: bytes = DEFAULT_DST_MAC,
) -> bytes:
    """An Ethernet II frame without FCS, as captures store it."""
    if len(src_mac) != 6 or len(dst_mac) != 6:
        raise InvalidPacketError("MAC addresses must be 6 octets")
    if not 0x0600 <= ethertype <= 0xFFFF:
        raise InvalidPacketError(f"Not an EtherType: {ethertype:#x}")
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload


def native_frame(ipv8_packet: bytes, **macs: bytes) -> bytes:
    """A native IPv8 frame: EtherType 0x88B5 and the packet as is."""
    shim.receive(ipv8_packet, verify_checksum=False)
    return ethernet_frame(ipv8_packet, ethertype=shim.ETH_P_IPV8, **macs)


def over4_frame(
    ipv8_packet: bytes, outer_source: int, outer_destination: int, **macs: bytes
) -> bytes:
    """An 8-over-4 frame: plain IPv4 (0x0800) whose Protocol 253 payload is the IPv8 packet."""
    return ethernet_frame(
        shim.wrap_8over4(ipv8_packet, outer_source, outer_destination),
        ethertype=shim.ETH_P_IP,
        **macs,
    )


def write_frames(
    path: str | Path, frames: list[bytes], *, interval_ns: int = 500_000_000
) -> PcapStats:
    """Write Ethernet frames to a LINKTYPE_ETHERNET pcap file."""
    writer = PcapWriter(link_type=LINKTYPE_ETHERNET)
    for i, frame in enumerate(frames):
        writer.add_raw(frame, timestamp_ns=i * interval_ns)
    return writer.save(path)


def udp_datagram(source_port: int, destination_port: int, payload: bytes) -> bytes:
    """A UDP datagram with checksum 0 ("not computed", allowed over IPv4 by RFC 768)."""
    for port in (source_port, destination_port):
        if not 0 <= port <= 0xFFFF:
            raise InvalidPacketError(f"UDP port out of range: {port}")
    length = 8 + len(payload)
    if length > 0xFFFF:
        raise InvalidPacketError(f"UDP datagram too long: {length}")
    return struct.pack("!HHHH", source_port, destination_port, length, 0) + payload


@dataclass(frozen=True, slots=True)
class DemoPacket:
    description: str
    frame: bytes


def demo_packets() -> list[DemoPacket]:
    """A short conversation that shows the -04 cases: public, private, scoped, RN 0 and 8-over-4."""
    out: list[DemoPacket] = []

    def add(description: str, src: str, dst: str, payload: bytes, *, over4: bool = False) -> None:
        datagram = udp_datagram(40000 + len(out), 8008, payload)
        packet = shim.build_from_locators(src, dst, datagram, identification=len(out) + 1)
        frame = over4_frame(packet, 0xC6336401, 0xC6336402) if over4 else native_frame(packet)
        out.append(DemoPacket(f"{description}: {src} -> {dst}", frame))

    add("Public RN to public RN", "64496-10.0.1.1", "64497-10.0.1.100", b"GET /index.html")
    add("Reply", "64497-10.0.1.100", "64496-10.0.1.1", b"HTTP/1.1 200 OK")
    add("Private RN 127.x", "127.10.60.10-10.0.0.1", "127.10.60.10-10.0.0.2", b"internal")
    add("Scoped RN 222.x", "222.0.0.1-10.1.1.1", "222.0.0.1-10.1.1.2", b"interior link")
    add(
        "To the IPv4 Internet (RN 0)",
        "1115169-10.1.1.10",
        "0-203.0.113.7",
        b"plain IPv4 destination",
    )
    add(
        "8-over-4 across an IPv4-only path",
        "64496-10.0.1.1",
        "64499-10.0.1.42",
        b"carried over IPv4",
        over4=True,
    )
    return out


def write_demo(path: str | Path) -> tuple[PcapStats, list[DemoPacket]]:
    packets = demo_packets()
    return write_frames(path, [p.frame for p in packets]), packets


# ---------------------------------------------------------------------------
# Reading captures
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DecodedFrame:
    """One record of a -04 Ethernet capture, as the receive rules see it."""

    encapsulation: str  # "native", "8-over-4" or "other"
    source: str | None
    destination: str | None
    status: str  # "ok", "dropped: ...", "malformed: ..." or "not IPv8"


def decode_frame(frame: bytes) -> DecodedFrame:
    """Decode an Ethernet frame holding a native or 8-over-4 IPv8 packet."""
    if len(frame) < 14:
        return DecodedFrame("other", None, None, "malformed: shorter than an Ethernet header")
    ethertype = struct.unpack("!H", frame[12:14])[0]
    payload = frame[14:]

    if ethertype == shim.ETH_P_IPV8:
        encapsulation, packet_bytes = "native", payload
    elif ethertype == shim.ETH_P_IP:
        try:
            outer = shim.parse_ipv4(payload)
        except InvalidPacketError as exc:
            return DecodedFrame("other", None, None, f"malformed: {exc}")
        if outer.protocol != shim.PROTO_IPV8_IN_IPV4:
            return DecodedFrame("other", None, None, "not IPv8")
        encapsulation, packet_bytes = "8-over-4", shim.unwrap_8over4(payload)
    else:
        return DecodedFrame("other", None, None, "not IPv8")

    try:
        packet = shim.receive(packet_bytes)
    except shim.PacketDropped as exc:
        return DecodedFrame(encapsulation, None, None, f"dropped: {exc}")
    except InvalidPacketError as exc:
        return DecodedFrame(encapsulation, None, None, f"malformed: {exc}")
    return DecodedFrame(
        encapsulation,
        locator.render_locator(*packet.source),
        locator.render_locator(*packet.destination),
        "ok",
    )


def read_capture(path: str | Path) -> tuple[int, list[bytes]]:
    """Read a classic pcap file and return its link type and raw records."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise InvalidPacketError(f"PCAP too short: {len(data)} bytes")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise InvalidPacketError("Not a classic pcap file")
    link_type = struct.unpack(f"{endian}I", data[20:24])[0]
    out, pos = [], 24
    while pos + 16 <= len(data):
        _sec, _usec, incl, _orig = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if pos + incl > len(data):
            raise InvalidPacketError("PCAP record truncated")
        out.append(data[pos : pos + incl])
        pos += incl
    return link_type, out


# ---------------------------------------------------------------------------
# Wireshark dissector
# ---------------------------------------------------------------------------

LUA_DISSECTOR_04 = """\
-- Wireshark dissector for the IPv8 shim of draft-thain-ipv8-04 (Section 7)
-- Generated by Open-IPv8-Lab. Load with:  wireshark -X lua_script:ipv8_dissector_04.lua
--
-- Native IPv8 uses EtherType 0x88B5 (IEEE 802 Local Experimental 1) and
-- 8-over-4 uses IPv4 Protocol 253, until IANA and the IEEE assign values.

local ipv8 = Proto("ipv8", "IPv8 shim (draft-thain-ipv8-04)")

local f_version = ProtoField.uint32("ipv8.version", "Version", base.DEC, nil, 0xF0000000)
local f_rsvd    = ProtoField.uint32("ipv8.reserved", "Reserved", base.HEX, nil, 0x0F000000)
local f_cf      = ProtoField.uint32("ipv8.cost_factor", "Cost Factor", base.DEC, nil, 0x00FFFFFF)
local f_src_rn  = ProtoField.uint32("ipv8.src_rn", "Source Route Number", base.DEC)
local f_dst_rn  = ProtoField.uint32("ipv8.dst_rn", "Destination Route Number", base.DEC)
local f_src     = ProtoField.string("ipv8.src", "Source locator")
local f_dst     = ProtoField.string("ipv8.dst", "Destination locator")
local f_space   = ProtoField.string("ipv8.dst_space", "Destination route space")

ipv8.fields = { f_version, f_rsvd, f_cf, f_src_rn, f_dst_rn, f_src, f_dst, f_space }

local e_version = ProtoExpert.new("ipv8.bad_version", "Shim Version is not 8: the packet must be dropped",
    expert.group.MALFORMED, expert.severity.WARN)
local e_system = ProtoExpert.new("ipv8.system_rn",
    "Route Number in the system space (224 or 255): the packet must be dropped",
    expert.group.PROTOCOL, expert.severity.WARN)
local e_short = ProtoExpert.new("ipv8.short", "Shorter than the 12-octet shim",
    expert.group.MALFORMED, expert.severity.ERROR)
ipv8.experts = { e_version, e_system, e_short }

local function dotted(v)
    return string.format("%d.%d.%d.%d", (v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF)
end

-- Section 3.1: decimal when the leading octet is zero, dotted otherwise.
local function rn_text(rn)
    if (rn >> 24) == 0 then return tostring(rn) end
    return dotted(rn)
end

local function space(rn)
    local lead = rn >> 24
    if lead == 127 then return "private" end
    if lead == 201 then return "route-connect" end
    if lead == 222 then return "scoped" end
    if lead == 224 or lead == 255 then return "system" end
    return "public"
end

local ip_dissector = Dissector.get("ip")

function ipv8.dissector(buffer, pinfo, tree)
    local len = buffer:len()
    local subtree = tree:add(ipv8, buffer(0, math.min(len, 12)), "IPv8 shim (draft-thain-ipv8-04)")
    if len < 12 then
        subtree:add_proto_expert_info(e_short)
        return len
    end
    local first = buffer(0, 4):uint()
    local version = first >> 28
    local src_rn = buffer(4, 4):uint()
    local dst_rn = buffer(8, 4):uint()

    subtree:add(f_version, buffer(0, 4))
    subtree:add(f_rsvd, buffer(0, 4))
    subtree:add(f_cf, buffer(0, 4))
    subtree:add(f_src_rn, buffer(4, 4)):append_text(" (" .. rn_text(src_rn) .. ")")
    subtree:add(f_dst_rn, buffer(8, 4)):append_text(" (" .. rn_text(dst_rn) .. ")")

    local src, dst = rn_text(src_rn), rn_text(dst_rn)
    if len >= 32 then
        src = src .. "-" .. dotted(buffer(24, 4):uint())
        dst = dst .. "-" .. dotted(buffer(28, 4):uint())
    end
    subtree:add(f_src, src)
    subtree:add(f_dst, dst)
    subtree:add(f_space, space(dst_rn))

    if version ~= 8 then subtree:add_proto_expert_info(e_version) end
    if space(src_rn) == "system" or space(dst_rn) == "system" then
        subtree:add_proto_expert_info(e_system)
    end

    if len > 12 then ip_dissector:call(buffer(12):tvb(), pinfo, tree) end

    pinfo.cols.protocol = "IPv8"
    pinfo.cols.info = src .. " -> " .. dst
    return len
end

DissectorTable.get("ethertype"):add(0x88B5, ipv8)
DissectorTable.get("ip.proto"):add(253, ipv8)
"""


def generate_lua_dissector_04() -> str:
    return LUA_DISSECTOR_04


def save_lua_dissector_04(path: str | Path) -> None:
    Path(path).write_text(LUA_DISSECTOR_04, encoding="utf-8")
