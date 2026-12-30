# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""ARP8 per draft-thain-support8-00 Part I.

ARP8 is ARP [RFC 826] with an 8-octet protocol address (Route Number, then
Local Address) and protocol type 0x88B5, carried in ARP frames (EtherType
0x0806).  It is how a neighbour proves whether it is an IPv8 speaker:

- resolution in three steps (Section 2.3): ARP8 for the Route Number asked, at
  50 ms ARP8 to any Route Number, at 100 ms plain ARP under two conditions.  An
  answer for another Route Number fails the entry: packets for it are dropped,
  never sent as bare IPv4;
- a cache whose mode (ipv8 / ipv4) is fixed for the life of the entry, re-
  confirmed every 30 s while in use and removed after 300 s idle (2.4, 2.5);
- the segment's subnet table and a neighbour's Route Number (2.6);
- duplicate address detection, defence and validation on receipt (2.7-2.9).

Time is simulated in milliseconds so the behaviour can be tested exactly.
"""

from __future__ import annotations

import ipaddress
import random
import struct
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, IntEnum

from ipv8lab import locator, shim
from ipv8lab.errors import InvalidPacketError

ETH_P_ARP = 0x0806
HTYPE_ETHERNET = 1
ARP8_PTYPE = shim.ETH_P_IPV8  # 0x88B5; 0x86DD8 and 0x8080 are withdrawn
ARP_PTYPE = shim.ETH_P_IP
BROADCAST_RN = locator.BROADCAST_RN
ANY_LA = 0xFFFF_FFFF
ZERO_MAC = bytes(6)
BROADCAST_MAC = b"\xff" * 6

STEP_ANY_RN_MS = 50
STEP_ARP_MS = 100
RECONFIRM_MS = 30_000
RECONFIRM_LIMIT = 3
IDLE_MS = 300_000
MAX_SUBNETS = 255
MAX_SECONDARIES = 254
"""Section 2.6.5: more than 254 secondary IPv8 addresses on one interface are refused."""
MAX_FAILED_ENTRIES = 256
"""Section 2.8: no unbounded state for unanswered requests; the oldest failed entries go first."""
MAX_LIMITED_SOURCES = 1024
"""Senders tracked by the answer rate limit; the table itself must stay bounded."""
DEFEND_INTERVAL_MS = 10_000  # RFC 5227


class Op(IntEnum):
    REQUEST = 1
    REPLY = 2
    SUBNET_REQUEST = 26
    SUBNET_REPLY = 27


# --- Packets (Section 2.2) --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ARPPacket:
    """An ARP8 packet (protocol addresses are (RN, LA)) or a plain ARP packet (RN is None)."""

    op: int
    sender_mac: bytes
    sender: tuple[int | None, int]
    target_mac: bytes
    target: tuple[int | None, int]

    @property
    def is_arp8(self) -> bool:
        return self.sender[0] is not None

    def pack(self) -> bytes:
        if len(self.sender_mac) != 6 or len(self.target_mac) != 6:
            raise InvalidPacketError("MAC addresses are 6 octets")
        if self.is_arp8:
            (srn, sla), (trn, tla) = self.sender, self.target
            if trn is None:
                raise InvalidPacketError("An ARP8 target needs a Route Number")
            return struct.pack("!HHBBH", HTYPE_ETHERNET, ARP8_PTYPE, 6, 8, self.op) + (
                self.sender_mac
                + struct.pack("!II", srn, sla)
                + self.target_mac
                + struct.pack("!II", trn, tla)
            )
        if self.op not in (Op.REQUEST, Op.REPLY):
            raise InvalidPacketError(f"Plain ARP has no operation {self.op} here")
        return struct.pack("!HHBBH", HTYPE_ETHERNET, ARP_PTYPE, 6, 4, self.op) + (
            self.sender_mac
            + struct.pack("!I", self.sender[1])
            + self.target_mac
            + struct.pack("!I", self.target[1])
        )

    def frame(self, dst_mac: bytes = b"\xff" * 6) -> bytes:
        """The packet in an Ethernet frame of EtherType 0x0806 (ARP), like any ARP packet."""
        return dst_mac + self.sender_mac + struct.pack("!H", ETH_P_ARP) + self.pack()


def unpack(data: bytes) -> ARPPacket:
    """Parse an ARP8 or ARP packet."""
    if len(data) < 8:
        raise InvalidPacketError(f"ARP packet shorter than 8 octets: {len(data)}")
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", data[:8])
    if htype != HTYPE_ETHERNET or hlen != 6:
        raise InvalidPacketError(f"Unsupported hardware type {htype} / length {hlen}")
    if op in (3, 4):
        raise InvalidPacketError("Operations 3 and 4 are RARP's and are not used")
    if ptype == ARP8_PTYPE and plen == 8:
        if len(data) < 8 + 2 * (6 + 8):
            raise InvalidPacketError("ARP8 packet truncated")
        if op not in iter(Op):
            raise InvalidPacketError(f"Unknown ARP8 operation {op}")
        sha, spa, tha, tpa = data[8:14], data[14:22], data[22:28], data[28:36]
        s_rn, s_la = struct.unpack("!II", spa)
        t_rn, t_la = struct.unpack("!II", tpa)
        return ARPPacket(op, sha, (s_rn, s_la), tha, (t_rn, t_la))
    if ptype == ARP_PTYPE and plen == 4:
        if len(data) < 8 + 2 * (6 + 4):
            raise InvalidPacketError("ARP packet truncated")
        sha, spa, tha, tpa = data[8:14], data[14:18], data[18:24], data[24:28]
        return ARPPacket(
            op, sha, (None, struct.unpack("!I", spa)[0]), tha, (None, struct.unpack("!I", tpa)[0])
        )
    raise InvalidPacketError(f"Unknown protocol type {ptype:#06x} / length {plen}")


# --- Events ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Event:
    """A NetLog8 event raised by ARP8."""

    cls: str  # NetLog8 class: SEC-ALERT, E2, P2
    event: str
    severity: int
    detail: dict[str, str] = field(default_factory=dict)


# --- Segment model -----------------------------------------------------------------------


@dataclass
class Device:
    """A device on one segment: a MAC, its addresses on that interface, and whether it speaks IPv8."""

    mac: bytes
    addresses: list[tuple[int, int]]  # (RN, LA); an IPv4-only device's RN is ignored
    ipv8: bool = True
    answers_per_second: int | None = None
    """Section 2.8 (SHOULD): answers per source MAC per second; None answers every request."""
    _answered: OrderedDict[bytes, deque[int]] = field(default_factory=OrderedDict, repr=False)

    def __post_init__(self) -> None:
        if len(self.addresses) > 1 + MAX_SECONDARIES:
            raise InvalidPacketError(
                f"At most {MAX_SECONDARIES} secondary IPv8 addresses on one interface (Section 2.6.5)"
            )

    def add_address(self, rn: int, la: int) -> None:
        """Configure one more address; the 255th secondary is refused."""
        if len(self.addresses) >= 1 + MAX_SECONDARIES:
            raise InvalidPacketError(
                f"At most {MAX_SECONDARIES} secondary IPv8 addresses on one interface (Section 2.6.5)"
            )
        self.addresses.append((rn, la))

    def _within_rate(self, sender: bytes, now_ms: int) -> bool:
        if self.answers_per_second is None:
            return True
        window = self._answered.pop(sender, None) or deque()
        while window and now_ms - window[0] >= 1000:
            window.popleft()
        allowed = len(window) < self.answers_per_second
        if allowed:
            window.append(now_ms)
        self._answered[sender] = window  # most recent last
        while len(self._answered) > MAX_LIMITED_SOURCES:
            self._answered.popitem(last=False)
        return allowed

    def holds_la(self, la: int) -> tuple[int, int] | None:
        for rn, address_la in self.addresses:
            if address_la == la:
                return rn, address_la
        return None

    def answer(self, request: ARPPacket, now_ms: int = 0) -> ARPPacket | None:
        """Answer as Section 2.3 says: only for addresses configured on this interface."""
        if request.op != Op.REQUEST:
            return None
        if not self._within_rate(request.sender_mac, now_ms):
            return None
        if request.is_arp8:
            if not self.ipv8:
                return None  # protocol type unknown to an IPv4-only device (RFC 826)
            target_rn, target_la = request.target
            assert target_rn is not None  # ARP8 protocol addresses always carry a Route Number
            held: tuple[int, int] | None
            if target_rn == BROADCAST_RN:
                held = self.holds_la(target_la)  # answered once, with the address holding the LA
            else:
                held = (target_rn, target_la) if (target_rn, target_la) in self.addresses else None
            if held is None:
                return None
            return ARPPacket(Op.REPLY, self.mac, held, request.sender_mac, request.sender)
        held = self.holds_la(request.target[1])
        if held is None:
            return None  # an IPv8 device also answers plain ARP for its Local Address
        return ARPPacket(Op.REPLY, self.mac, (None, held[1]), request.sender_mac, request.sender)


@dataclass
class Segment:
    """One broadcast domain."""

    devices: list[Device] = field(default_factory=list)
    log: list[tuple[int, ARPPacket]] = field(default_factory=list)

    def broadcast(self, now_ms: int, request: ARPPacket) -> list[ARPPacket]:
        self.log.append((now_ms, request))
        return [
            a
            for d in self.devices
            if d.mac != request.sender_mac and (a := d.answer(request, now_ms))
        ]


# --- Subnet table (Section 2.6) ------------------------------------------------------------


@dataclass
class SubnetTable:
    """The segment's subnets by Route Number, built from configured addresses and subnet replies."""

    own_rn: int
    subnets: list[tuple[int, ipaddress.IPv4Network]] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    _raised: set[str] = field(default_factory=set)
    _ambiguous: set[int] = field(default_factory=set)

    THRESHOLDS = (
        (32, "E2", 2, "ARP8-SUBNET-ALARM"),
        (16, "E2", 4, "ARP8-SUBNET-ALERT"),
        (8, "P2", 6, "ARP8-SUBNET-HIGH"),
    )

    def add(self, rn: int, network: ipaddress.IPv4Network) -> bool:
        """Record a subnet; a full table keeps what it has. Never stops the segment."""
        if (rn, network) in self.subnets:
            return False
        if len(self.subnets) >= MAX_SUBNETS:
            return False
        self.subnets.append((rn, network))
        for limit, cls, severity, name in self.THRESHOLDS:
            if len(self.subnets) > limit and name not in self._raised:
                self._raised.add(name)
                self.events.append(Event(cls, name, severity, {"subnets": str(len(self.subnets))}))
        return True

    def clear(self) -> None:
        """On link loss."""
        self.subnets.clear()
        self._raised.clear()
        self._ambiguous.clear()

    def neighbour_rn(self, la: int) -> int | None:
        """The Route Number of an IPv4 neighbour at *la*, or None when it is unknown or ambiguous."""
        if not self.subnets:
            return self.own_rn  # nothing heard on the segment
        address = ipaddress.IPv4Address(la)
        matches = [(net.prefixlen, rn) for rn, net in self.subnets if address in net]
        if not matches:
            return None  # reached as IPv4 only, never over IPv8
        if len({rn for _, rn in matches}) > 1:
            if la not in self._ambiguous:
                self._ambiguous.add(la)
                self.events.append(
                    Event("E2", "ARP8-SUBNET-AMBIGUOUS", 4, {"address": str(address)})
                )
            return None  # MUST NOT guess
        return max(matches)[1]

    def is_segment_rn(self, rn: int, la: int) -> bool:
        return rn == self.own_rn or self.neighbour_rn(la) == rn


# --- Cache and resolution (Sections 2.3-2.5) ------------------------------------------------


class Mode(str, Enum):
    IPV8 = "ipv8"
    IPV4 = "ipv4"
    FAILED = "failed"


@dataclass
class Entry:
    rn: int
    la: int
    mode: Mode
    mac: bytes | None
    last_used_ms: int
    last_confirmed_ms: int
    missed: int = 0
    duplicate: bool = False
    reason: str = ""

    @property
    def locator(self) -> str:
        return locator.render_locator(self.rn, self.la)


@dataclass
class ARP8Resolver:
    """One interface's ARP8 cache, resolving on a :class:`Segment`."""

    mac: bytes
    address: tuple[int, int]
    segment: Segment
    subnets: SubnetTable | None = None
    cache: dict[tuple[int, int], Entry] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.subnets is None:
            self.subnets = SubnetTable(own_rn=self.address[0])

    # resolution ----------------------------------------------------------------------

    def resolve(self, rn: int, la: int, now_ms: int = 0) -> Entry:
        """Resolve (rn, la) for the first time: the three steps of Section 2.3."""
        assert self.subnets is not None
        me = self.address
        answers = self.segment.broadcast(
            now_ms, ARPPacket(Op.REQUEST, self.mac, me, ZERO_MAC, (rn, la))
        )
        exact = [a for a in answers if a.sender == (rn, la)]
        if exact:
            return self._record(rn, la, Mode.IPV8, exact[0].sender_mac, now_ms)

        t = now_ms + STEP_ANY_RN_MS
        answers = self.segment.broadcast(
            t, ARPPacket(Op.REQUEST, self.mac, me, ZERO_MAC, (BROADCAST_RN, la))
        )
        other_rns = {a.sender[0] for a in answers if a.sender[0] is not None and a.sender[0] != rn}
        if any(a.sender == (rn, la) for a in answers):
            mac = next(a.sender_mac for a in answers if a.sender == (rn, la))
            return self._record(rn, la, Mode.IPV8, mac, t)
        if other_rns:
            other = locator.render_rn(min(other_rns))
            return self._record(
                rn, la, Mode.FAILED, None, t, reason=f"{locator.render_la(la)} is RN {other}'s"
            )

        t = now_ms + STEP_ARP_MS
        if not self.subnets.is_segment_rn(rn, la):
            return self._record(
                rn,
                la,
                Mode.FAILED,
                None,
                t,
                reason="RN is neither the interface's nor the subnet's",
            )
        answers = self.segment.broadcast(
            t, ARPPacket(Op.REQUEST, self.mac, (None, me[1]), ZERO_MAC, (None, la))
        )
        if answers:
            subnet_rn = self.subnets.neighbour_rn(la)
            record_rn = subnet_rn if subnet_rn is not None else rn
            return self._record(record_rn, la, Mode.IPV4, answers[0].sender_mac, t)
        return self._record(rn, la, Mode.FAILED, None, t, reason="no answer")

    def _record(
        self, rn: int, la: int, mode: Mode, mac: bytes | None, now_ms: int, *, reason: str = ""
    ) -> Entry:
        entry = Entry(rn, la, mode, mac, now_ms, now_ms, reason=reason)
        if mode is not Mode.FAILED:
            existing = self._entry_for_la(la)
            if existing is not None and existing.mac != mac:
                # Two MACs for one LA on one segment, in any RNs: the established entry is defended.
                entry.duplicate = True
                self.events.append(
                    self._duplicate_event(locator.render_locator(rn, la), existing.mac, mac)
                )
        self.cache[(rn, la)] = entry
        if mode is Mode.FAILED:
            failed = [k for k, e in self.cache.items() if e.mode is Mode.FAILED]
            for key in sorted(failed, key=lambda k: self.cache[k].last_used_ms)[
                : max(0, len(failed) - MAX_FAILED_ENTRIES)
            ]:
                del self.cache[key]
        return entry

    def _entry_for_la(self, la: int) -> Entry | None:
        for entry in self.cache.values():
            if entry.la == la and entry.mode is not Mode.FAILED and not entry.duplicate:
                return entry
        return None

    def _duplicate_event(self, address: str, existing: bytes | None, other: bytes | None) -> Event:
        return Event(
            "SEC-ALERT",
            "ARP8-DUPLICATE",
            2,
            {
                "proposed_address": address,
                "existing_mac": (existing or ZERO_MAC).hex(":"),
                "our_mac": self.mac.hex(":"),
                "other_mac": (other or ZERO_MAC).hex(":"),
            },
        )

    # sending ------------------------------------------------------------------------------

    def frame_kind(self, rn: int, la: int) -> shim.FrameKind | None:
        """How to send to (rn, la): shimmed, bare IPv4, or not at all (None)."""
        entry = self.cache.get((rn, la))
        if entry is None or entry.mode is Mode.FAILED or entry.duplicate:
            return None
        return shim.FrameKind.IPV8 if entry.mode is Mode.IPV8 else shim.FrameKind.IPV4

    def use(self, rn: int, la: int, now_ms: int) -> None:
        if (rn, la) in self.cache:
            self.cache[(rn, la)].last_used_ms = now_ms

    # timers (Section 2.5) ----------------------------------------------------------------

    def tick(self, now_ms: int) -> None:
        """Expire idle entries and re-confirm entries in use, in the recorded mode."""
        for key, entry in list(self.cache.items()):
            if now_ms - entry.last_used_ms >= IDLE_MS:
                del self.cache[key]
                continue
            if entry.mode is Mode.FAILED or now_ms - entry.last_confirmed_ms < RECONFIRM_MS:
                continue
            if self._reconfirm(entry, now_ms):
                entry.missed = 0
            else:
                entry.missed += 1
                if entry.missed >= RECONFIRM_LIMIT:
                    del self.cache[key]
                    self.resolve(entry.rn, entry.la, now_ms)
                    continue
            entry.last_confirmed_ms = now_ms

    def _reconfirm(self, entry: Entry, now_ms: int) -> bool:
        if entry.mode is Mode.IPV8:
            request = ARPPacket(
                Op.REQUEST, self.mac, self.address, entry.mac or ZERO_MAC, (entry.rn, entry.la)
            )
        else:
            request = ARPPacket(
                Op.REQUEST,
                self.mac,
                (None, self.address[1]),
                entry.mac or ZERO_MAC,
                (None, entry.la),
            )
        self.segment.log.append((now_ms, request))
        for device in self.segment.devices:
            if device.mac == entry.mac:
                return device.answer(request) is not None
        return False

    # gratuitous ARP8 (Section 2.7) --------------------------------------------------------

    def receive_gratuitous(self, packet: ARPPacket, now_ms: int) -> None:
        """A gratuitous ARP8 creates or updates an ipv8 entry; a gratuitous ARP never downgrades one."""
        if packet.is_arp8:
            rn, la = packet.sender
            assert rn is not None
            entry = self.cache.get((rn, la))
            if (
                entry is not None
                and entry.mode is not Mode.FAILED
                and entry.mac != packet.sender_mac
            ):
                # The established entry is defended: kept, and the claimant is reported.
                self.events.append(
                    self._duplicate_event(entry.locator, entry.mac, packet.sender_mac)
                )
                return
            self.cache[(rn, la)] = Entry(rn, la, Mode.IPV8, packet.sender_mac, now_ms, now_ms)
            return
        for entry in self.cache.values():
            if entry.mac == packet.sender_mac and entry.mode is Mode.IPV8:
                return  # a gratuitous ARP from an ipv8 neighbour does not change its mode


# --- Duplicate address detection and defence (Sections 2.7-2.8) -----------------------------


def probe_sequence(mac: bytes, rn: int, la: int) -> list[tuple[int, ARPPacket]]:
    """The probes before using an address: ARP8 probe at 0 ms, ARP probe [RFC 5227] at 50 ms."""
    return [
        (0, ARPPacket(Op.REQUEST, mac, (0, 0), ZERO_MAC, (rn, la))),
        (STEP_ANY_RN_MS, ARPPacket(Op.REQUEST, mac, (None, 0), ZERO_MAC, (None, la))),
    ]


def announce(mac: bytes, rn: int, la: int) -> list[ARPPacket]:
    """Gratuitous ARP8 and gratuitous ARP at 100 ms when no probe was answered."""
    return [
        ARPPacket(Op.REQUEST, mac, (rn, la), ZERO_MAC, (rn, la)),
        ARPPacket(Op.REQUEST, mac, (None, la), ZERO_MAC, (None, la)),
    ]


def detect_duplicate(
    segment: Segment, mac: bytes, rn: int, la: int
) -> tuple[bool, list[ARPPacket], Event | None]:
    """Probe (rn, la) on *segment*. Returns (duplicate, packets sent, event).

    The ARP probe is required even on an all-IPv8 segment: Local Addresses are
    unique per broadcast domain whatever their Route Numbers.
    """
    sent: list[ARPPacket] = []
    for at, probe in probe_sequence(mac, rn, la):
        sent.append(probe)
        answers = [a for d in segment.devices if d.mac != mac and (a := d.answer(probe))]
        segment.log.append((at, probe))
        if answers:
            event = Event(
                "SEC-ALERT",
                "ARP8-DUPLICATE",
                2,
                {
                    "proposed_address": locator.render_locator(rn, la),
                    "existing_mac": answers[0].sender_mac.hex(":"),
                    "our_mac": mac.hex(":"),
                },
            )
            return True, sent, event
    sent.extend(announce(mac, rn, la))
    return False, sent, None


@dataclass
class Defender:
    """RFC 5227 defence of a device's own identities, without an announcement storm."""

    mac: bytes
    identities: set[tuple[int, int]]
    last_defence_ms: int | None = None
    events: list[Event] = field(default_factory=list)

    def receive(self, packet: ARPPacket, now_ms: int) -> list[ARPPacket]:
        """Returns the defending announcements to send (at most one per defence interval)."""
        claimed = packet.sender if packet.is_arp8 else None
        own = [
            i
            for i in self.identities
            if claimed == i or (not packet.is_arp8 and packet.sender[1] == i[1])
        ]
        if not own or packet.sender_mac == self.mac:
            return []
        rn, la = own[0]
        self.events.append(
            Event(
                "SEC-ALERT",
                "ARP8-DUPLICATE",
                2,
                {
                    "proposed_address": locator.render_locator(rn, la),
                    "existing_mac": self.mac.hex(":"),
                    "other_mac": packet.sender_mac.hex(":"),
                },
            )
        )
        if self.last_defence_ms is not None and now_ms - self.last_defence_ms < DEFEND_INTERVAL_MS:
            return []  # logged, not fought
        self.last_defence_ms = now_ms
        return announce(self.mac, rn, la)[:1]


# --- Validation on receipt (Section 2.9) -----------------------------------------------------


@dataclass
class ReceiveValidator:
    """Drops reserved RNs, applies an optional per-link trust list, flags unexpected RNs (rate-limited)."""

    interface_rn: int
    subnets: SubnetTable | None = None
    trust_list: frozenset[int] | None = None
    dropped: int = 0
    events: list[Event] = field(default_factory=list)
    _last_event_ms: dict[bytes, int] = field(default_factory=dict)
    _first_event_ms: dict[bytes, int] = field(default_factory=dict)

    HOUR_MS = 3_600_000
    FIRST_HOUR_EVERY_MS = 300_000
    AFTER_EVERY_MS = 86_400_000

    def accept(self, packet: ARPPacket, now_ms: int) -> bool:
        if not packet.is_arp8:
            return True
        rn, la = packet.sender
        assert rn is not None
        if locator.is_system_rn(rn):
            self.dropped += 1
            return False
        if self.trust_list is not None and rn not in self.trust_list:
            self.dropped += 1
            return False
        known = rn == self.interface_rn or (
            self.subnets is not None
            and any(subnet_rn == rn for subnet_rn, _ in self.subnets.subnets)
        )
        if not known:
            self._unexpected(packet, now_ms)
        return True

    def _unexpected(self, packet: ARPPacket, now_ms: int) -> None:
        mac = packet.sender_mac
        first = self._first_event_ms.setdefault(mac, now_ms)
        last = self._last_event_ms.get(mac)
        every = self.FIRST_HOUR_EVERY_MS if now_ms - first < self.HOUR_MS else self.AFTER_EVERY_MS
        if last is not None and now_ms - last < every:
            return
        self._last_event_ms[mac] = now_ms
        rn, la = packet.sender
        assert rn is not None
        self.events.append(
            Event(
                "E2",
                "ARP8-UNEXPECTED-RN",
                4,
                {
                    "sender_ipv8": locator.render_locator(rn, la),
                    "sender_mac": mac.hex(":"),
                    "received_rn": locator.render_rn(rn),
                    "action": "accepted",
                },
            )
        )


# --- Subnet query (Section 2.6.3) --------------------------------------------------------------


def subnet_request(mac: bytes, rn: int = 0, la: int = 0) -> ARPPacket:
    """Operation 26: any Route Number, any Local Address."""
    return ARPPacket(Op.SUBNET_REQUEST, mac, (rn, la), ZERO_MAC, (BROADCAST_RN, ANY_LA))


def subnet_replies(
    device_mac: bytes, asker_mac: bytes, networks: list[tuple[int, ipaddress.IPv4Interface]]
) -> list[ARPPacket]:
    """Operation 27: one reply per IPv8 address on the interface, target LA = subnet mask."""
    return [
        ARPPacket(
            Op.SUBNET_REPLY,
            device_mac,
            (rn, int(iface.ip)),
            asker_mac,
            (0, int(iface.network.netmask)),
        )
        for rn, iface in networks
    ]


SUBNET_REPLY_WINDOW_MS = 100
SUBNET_REQUEST_REPEATS = (0, 1000, 2000)
"""Section 2.6.3: sent when the interface comes up without a lease, then twice more a second apart."""


def subnet_request_schedule(start_ms: int) -> list[int]:
    """When a device with no DHCP lease and no DHCPINFORM answer sends its subnet requests."""
    return [start_ms + t for t in SUBNET_REQUEST_REPEATS]


@dataclass
class SubnetResponder:
    """Section 2.6.3: one question should not draw one answer from every device.

    A device waits a random 0 to 100 ms, sends its replies to the Ethernet broadcast
    address, and stays silent for a subnet whose reply it heard from another device
    in that time.
    """

    mac: bytes
    networks: list[tuple[int, ipaddress.IPv4Interface]]
    random_ms: Callable[[int], int] = lambda limit: random.randint(0, limit)
    _due_ms: int | None = None
    _asker: bytes = ZERO_MAC
    _heard: set[tuple[int, ipaddress.IPv4Network]] = field(default_factory=set)

    def request(self, packet: ARPPacket, now_ms: int) -> int:
        """A subnet request arrived: returns when the replies are due."""
        if packet.op != Op.SUBNET_REQUEST:
            raise InvalidPacketError("Not a subnet request")
        self._asker = packet.sender_mac
        self._heard.clear()
        self._due_ms = now_ms + self.random_ms(SUBNET_REPLY_WINDOW_MS)
        return self._due_ms

    def hear(self, reply: ARPPacket) -> None:
        """Another device's subnet reply, heard while waiting."""
        if reply.op != Op.SUBNET_REPLY or reply.sender_mac == self.mac or self._due_ms is None:
            return
        rn, la = reply.sender
        assert rn is not None
        self._heard.add(
            (
                rn,
                ipaddress.IPv4Network(
                    (la, str(ipaddress.IPv4Address(reply.target[1]))), strict=False
                ),
            )
        )

    def due(self, now_ms: int) -> list[tuple[bytes, ARPPacket]]:
        """The (destination MAC, reply) frames to send now: broadcast, the heard subnets left out."""
        if self._due_ms is None or now_ms < self._due_ms:
            return []
        self._due_ms = None
        keep = [
            (rn, iface) for rn, iface in self.networks if (rn, iface.network) not in self._heard
        ]
        return [(BROADCAST_MAC, r) for r in subnet_replies(self.mac, self._asker, keep)]


def learn_subnet(table: SubnetTable, reply: ARPPacket) -> bool:
    """Add the subnet a subnet reply announces. A reply is never a claim on an address (no DAD use)."""
    if reply.op != Op.SUBNET_REPLY or not reply.is_arp8:
        raise InvalidPacketError("Not a subnet reply")
    rn, la = reply.sender
    assert rn is not None
    mask = reply.target[1]
    network = ipaddress.IPv4Network((la, str(ipaddress.IPv4Address(mask))), strict=False)
    return table.add(rn, network)
