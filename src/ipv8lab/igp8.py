# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""OSPF8 and IS-IS8 per draft-thain-routing-protocols-00 Section 3.4.

Both carry IPv8 reachability by flood-and-ignore: upgraded routers read and
install the entries, others flood them unread. Packet formats, adjacencies, SPF
and native metrics are unchanged.

- OSPF8 (3.4.1): an area-scope opaque LSA (type 10) with opaque type 248, holding
  20-octet entries: RN, LA, LA length, flags, metric, originator Router ID,
  originator loopback. Route codes O8 (internal: the path to the originator),
  O8-1 (metric plus that path) and O8-2 (the metric alone, the default for
  redistribution); internal beats type 1 beats type 2.
- IS-IS8 (3.4.2): TLV 248 with 22-octet entries (the System ID is 6 octets);
  route code I8.

An entry is originated only where the prefix enters the area or level, never
re-originated under another router's ID.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass
from enum import IntFlag

from ipv8lab import locator
from ipv8lab.errors import IPv8LabError

OSPF_OPAQUE_AREA_LSA = 10
OSPF8_OPAQUE_TYPE = 248
ISIS8_TLV = 248
OSPF8_ENTRY = struct.Struct("!IIBBHII")  # 20 octets
ISIS8_ENTRY = struct.Struct("!IIBBH6sI")  # 22 octets


class IGP8Error(IPv8LabError):
    """A malformed OSPF8 or IS-IS8 encoding."""


class Flags(IntFlag):
    VALID = 0x01
    EXTERNAL = 0x02
    EXTERNAL_TYPE_2 = 0x04


@dataclass(frozen=True, slots=True)
class Entry:
    rn: int
    la: ipaddress.IPv4Network
    flags: Flags
    metric: int
    originator: bytes  # 4-octet OSPF Router ID or 6-octet IS-IS System ID
    loopback: int  # the recursive next hop and the 8-over-4 outer destination

    def __post_init__(self) -> None:
        locator.render_rn(self.rn)
        if not 0 <= self.metric <= 0xFFFF:
            raise IGP8Error("The metric is 16 bits")

    @property
    def prefix(self) -> str:
        return f"{locator.render_rn(self.rn)}-{self.la}"


# --- OSPF8 ------------------------------------------------------------------------------------------


def opaque_lsa_id(instance: int) -> int:
    """The Link State ID of an OSPF8 opaque LSA: opaque type 248 and a 24-bit instance."""
    if not 0 <= instance < 2**24:
        raise IGP8Error("The opaque ID is 24 bits")
    return (OSPF8_OPAQUE_TYPE << 24) | instance


def ospf8_encode(entries: list[Entry]) -> bytes:
    out = b""
    for e in entries:
        if len(e.originator) != 4:
            raise IGP8Error("An OSPF Router ID is 4 octets")
        out += OSPF8_ENTRY.pack(
            e.rn,
            int(e.la.network_address),
            e.la.prefixlen,
            int(e.flags),
            e.metric,
            int.from_bytes(e.originator, "big"),
            e.loopback,
        )
    return out


def ospf8_decode(body: bytes) -> list[Entry]:
    if len(body) % OSPF8_ENTRY.size:
        raise IGP8Error(f"OSPF8 entries are {OSPF8_ENTRY.size} octets")
    out = []
    for i in range(0, len(body), OSPF8_ENTRY.size):
        rn, la, length, flags, metric, router_id, loopback = OSPF8_ENTRY.unpack_from(body, i)
        out.append(
            Entry(
                rn,
                _network(la, length),
                Flags(flags),
                metric,
                router_id.to_bytes(4, "big"),
                loopback,
            )
        )
    return out


def _network(la: int, length: int) -> ipaddress.IPv4Network:
    if length > 32:
        raise IGP8Error(f"LA length {length} above 32")
    try:
        return ipaddress.IPv4Network((la, length))
    except ValueError as exc:
        raise IGP8Error(f"LA has bits set beyond /{length}") from exc


# --- IS-IS8 ------------------------------------------------------------------------------------------


def isis8_tlvs(entries: list[Entry]) -> bytes:
    """TLV 248, split so that no TLV exceeds 255 octets (11 entries)."""
    per_tlv = 255 // ISIS8_ENTRY.size
    out = b""
    for start in range(0, len(entries), per_tlv):
        chunk = b""
        for e in entries[start : start + per_tlv]:
            if len(e.originator) != 6:
                raise IGP8Error("An IS-IS System ID is 6 octets")
            if e.flags & Flags.EXTERNAL_TYPE_2:
                raise IGP8Error("IS-IS8 flags are valid and external only")
            chunk += ISIS8_ENTRY.pack(
                e.rn,
                int(e.la.network_address),
                e.la.prefixlen,
                int(e.flags),
                e.metric,
                e.originator,
                e.loopback,
            )
        out += bytes([ISIS8_TLV, len(chunk)]) + chunk
    return out


def isis8_decode(tlvs: bytes) -> list[Entry]:
    """Read the IS-IS8 entries from a run of TLVs; other TLVs are skipped."""
    out = []
    i = 0
    while i < len(tlvs):
        if i + 2 > len(tlvs):
            raise IGP8Error("Truncated TLV")
        kind, length = tlvs[i], tlvs[i + 1]
        value = tlvs[i + 2 : i + 2 + length]
        if len(value) != length:
            raise IGP8Error("Truncated TLV")
        if kind == ISIS8_TLV:
            if length % ISIS8_ENTRY.size:
                raise IGP8Error(f"IS-IS8 entries are {ISIS8_ENTRY.size} octets")
            for j in range(0, length, ISIS8_ENTRY.size):
                rn, la, plen, flags, metric, system_id, loopback = ISIS8_ENTRY.unpack_from(value, j)
                out.append(Entry(rn, _network(la, plen), Flags(flags), metric, system_id, loopback))
        i += 2 + length
    return out


# --- Installing (3.4.1, 3.4.2) ---------------------------------------------------------------------------

PREFERENCE = {"O8": 0, "O8-1": 1, "O8-2": 2}


@dataclass(frozen=True, slots=True)
class Installed:
    prefix: str
    code: str
    cost: int
    next_hop: int


def route_code(entry: Entry) -> str:
    """The OSPF8 kind of an entry; IS-IS8 entries have the same meanings and show as I8."""
    if not entry.flags & Flags.EXTERNAL:
        return "O8"
    return "O8-2" if entry.flags & Flags.EXTERNAL_TYPE_2 else "O8-1"


def cost(entry: Entry, path: int) -> int:
    """O8: the path to the originator; O8-1: metric plus path; O8-2: the metric alone."""
    kind = route_code(entry)
    if kind == "O8":
        return path
    return entry.metric + path if kind == "O8-1" else entry.metric


def install(
    entries: list[Entry], path_cost: dict[bytes, int], *, upgraded: bool = True, isis: bool = False
) -> list[Installed]:
    """What a router installs in Route8. An unupgraded router floods and installs nothing.

    *path_cost* is the SPF cost to each originator; an unreachable originator's entries are
    skipped. Of several entries for one prefix, internal beats type 1 beats type 2, then the
    lowest cost.
    """
    if not upgraded:
        return []
    best: dict[str, tuple[int, int, Installed]] = {}
    for e in entries:
        if not e.flags & Flags.VALID or e.originator not in path_cost:
            continue
        kind = route_code(e)
        c = cost(e, path_cost[e.originator])
        key = (PREFERENCE[kind], c)
        candidate = Installed(e.prefix, "I8" if isis else kind, c, e.loopback)
        if e.prefix not in best or key < best[e.prefix][:2]:
            best[e.prefix] = (*key, candidate)
    return sorted((v[2] for v in best.values()), key=lambda r: r.prefix)


def may_originate(entry: Entry, own_id: bytes, *, enters_here: bool) -> bool:
    """Originate only where the prefix enters the area or level, and only under the router's own ID."""
    return enters_here and entry.originator == own_id
