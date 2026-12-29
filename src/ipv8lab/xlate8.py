# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""XLATE8 per draft-thain-zoneserver-00 Section 5.

The Zone Server's translation engine: five modes over one state table.

- Native: IPv8 to IPv8 inside one route space, forwarded by Route8, no state (5.3).
- 4-to-8: an IPv4-only host reaches another Route Number through a handle that
  DNS8 bound when it answered (5.4).
- 8-to-4: Destination Route Number 0, the IPv4 Internet; NAT at an outside
  interface, endpoint-independent mapping and filtering (5.5).
- 8-to-8 NAPT: a private source leaving on a session that has not agreed it, a
  scoped source leaving through an outside interface, and published services (5.6).
- 8-over-IPv4: carriage, not translation; private and scoped destinations only
  over a session that agreed them (5.8).

The state table is shared by both members of a pair (4.3): an entry belongs to
the member of its host's parity, and a reply reaching the other member is
translated identically (5.9).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace
from enum import Enum

from ipv8lab import locator
from ipv8lab.dns8 import HandlePool, is_handle
from ipv8lab.errors import IPv8LabError
from ipv8lab.route_space_protection import Session, outside_egress_problem

TCP, UDP, ICMP = 6, 17, 1
# RFC 4787 REQ-5 (UDP, at least 2 min, default 5), RFC 5382 REQ-5 (established TCP at
# least 2 h 4 min, transitory at least 4 min), RFC 5508 REQ-1 (ICMP queries, at least 60 s).
DEFAULT_TIMEOUTS = {UDP: 300.0, TCP: 7440.0, ICMP: 60.0}
MINIMUM_TIMEOUTS = {UDP: 120.0, TCP: 7440.0, ICMP: 60.0}
TCP_TRANSITORY_S = 240.0
PORTS = range(1024, 65536)


class XLATE8Error(IPv8LabError):
    """A configuration XLATE8 refuses."""


class Mode(str, Enum):
    NATIVE = "native"
    FOUR_TO_EIGHT = "4-to-8"
    EIGHT_TO_FOUR = "8-to-4"
    EIGHT_TO_EIGHT = "8-to-8"
    EIGHT_OVER_FOUR = "8-over-IPv4"


@dataclass(frozen=True, slots=True)
class Endpoint:
    """<RN>-<LA> and a port (or ICMP identifier). RN 0 for bare IPv4."""

    rn: int
    la: int
    port: int

    def __str__(self) -> str:
        return f"{locator.render_locator(self.rn, self.la)}:{self.port}"


@dataclass(frozen=True, slots=True)
class Packet:
    """A packet as XLATE8 sees it; ``shim`` False is bare IPv4 (the RNs are then 0)."""

    src: Endpoint
    dst: Endpoint
    protocol: int = UDP
    shim: bool = True


@dataclass
class Entry:
    """One flow in both directions (Table 4)."""

    protocol: int
    inside: Endpoint
    outside: Endpoint
    remote: Endpoint
    inside_view: Endpoint  # what the inside host uses for the far end
    interface: str
    modes: tuple[Mode, ...]
    parity: str  # "even" or "odd": the member that created it
    last_used_s: float
    inside_shim: bool = True  # False when the inside host speaks bare IPv4
    established: bool = False  # TCP: a reply has been seen
    handle: int | None = None
    endpoint_independent: bool = False  # 8-to-4 filtering

    def expires_s(self, timeouts: dict[int, float]) -> float:
        if self.protocol == TCP and not self.established:
            return self.last_used_s + TCP_TRANSITORY_S
        return self.last_used_s + timeouts.get(self.protocol, timeouts[UDP])


@dataclass
class StateTable:
    """The entries both members of a pair hold."""

    entries: list[Entry] = field(default_factory=list)

    def outbound(self, protocol: int, inside: Endpoint, inside_view: Endpoint) -> Entry | None:
        for e in self.entries:
            if (e.protocol, e.inside, e.inside_view) == (protocol, inside, inside_view):
                return e
        return None

    def inbound(self, protocol: int, remote: Endpoint, outside: Endpoint) -> Entry | None:
        loose = None
        for e in self.entries:
            if e.protocol != protocol or e.outside != outside:
                continue
            if e.remote == remote:
                return e
            if e.endpoint_independent and loose is None:
                loose = e
        return loose

    def used_ports(self, protocol: int, rn: int, la: int) -> set[int]:
        return {
            e.outside.port
            for e in self.entries
            if e.protocol == protocol and (e.outside.rn, e.outside.la) == (rn, la)
        }

    def handles_in_use(self, interface: str) -> frozenset[int]:
        return frozenset(
            e.handle for e in self.entries if e.interface == interface and e.handle is not None
        )

    def expire(self, now_s: float, timeouts: dict[int, float]) -> int:
        before = len(self.entries)
        self.entries = [e for e in self.entries if now_s < e.expires_s(timeouts)]
        return before - len(self.entries)


@dataclass(frozen=True, slots=True)
class Segment:
    """A segment interface and the Route Number of its subnet (the per-segment RN invariant)."""

    interface: str
    subnet: ipaddress.IPv4Network
    rn: int


@dataclass(frozen=True, slots=True)
class Egress:
    """Where a packet leaves: an outside interface (with its own address) or a session."""

    name: str
    outside_address: int | None = None
    session: Session | None = None

    @property
    def outside(self) -> bool:
        return self.outside_address is not None


@dataclass(frozen=True, slots=True)
class Result:
    packet: Packet | None
    entry: Entry | None = None
    reason: str = ""

    @property
    def forwarded(self) -> bool:
        return self.packet is not None


def _space(rn: int) -> locator.RouteSpace:
    return locator.route_space(rn)


@dataclass
class XLATE8:
    """One Zone Server's XLATE8; give both members of a pair the same ``table``."""

    own_rn: int
    own_las: list[int]
    segments: list[Segment] = field(default_factory=list)
    member: str = "even"
    table: StateTable = field(default_factory=StateTable)
    timeouts: dict[int, float] = field(default_factory=lambda: dict(DEFAULT_TIMEOUTS))
    pools: dict[str, HandlePool] = field(default_factory=dict)
    published: dict[tuple[int, Endpoint], Endpoint] = field(default_factory=dict)
    events: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.member not in ("even", "odd"):
            raise XLATE8Error("A member is even or odd")
        if _space(self.own_rn) is not locator.RouteSpace.PUBLIC:
            raise XLATE8Error("The Zone Server's own Route Number must be public")
        if not self.own_las:
            raise XLATE8Error("8-to-8 needs at least one own Local Address")
        for proto, minimum in MINIMUM_TIMEOUTS.items():
            if self.timeouts.get(proto, minimum) < minimum:
                raise XLATE8Error(f"Idle timer for protocol {proto} below {minimum:.0f} s")
        for seg in self.segments:
            self.pool(seg.interface)

    # -- configuration -----------------------------------------------------------------------

    def pool(self, interface: str) -> HandlePool:
        if interface not in self.pools:
            p = HandlePool(interface, in_use=lambda: self.table.handles_in_use(interface))
            self.pools[interface] = p
        return self.pools[interface]

    def segment_rn(self, interface: str, la: int) -> int:
        """The Route Number of the subnet holding *la* on *interface*."""
        for seg in self.segments:
            if seg.interface == interface and ipaddress.IPv4Address(la) in seg.subnet:
                return seg.rn
        raise XLATE8Error(f"No segment on {interface} holds {ipaddress.IPv4Address(la)}")

    def publish(self, protocol: int, public: Endpoint, private: Endpoint) -> None:
        """A service in a private RN published under one of the own public addresses (5.6)."""
        if (public.rn, public.la) != (self.own_rn, public.la) or public.la not in self.own_las:
            raise XLATE8Error(f"{public} is not one of this Zone Server's public addresses")
        if _space(private.rn) is not locator.RouteSpace.PRIVATE:
            raise XLATE8Error(f"{private} is not in a private Route Number")
        self.published[(protocol, public)] = private

    # -- DNS8 for IPv4-only clients (5.4) ------------------------------------------------------

    def dns_answer(
        self, interface: str, client_la: int, name: tuple[int, int], ttl_s: float, now_s: float
    ) -> int:
        """The IPv4 address DNS8 returns to an IPv4-only client: a handle for another RN."""
        client_rn = self.segment_rn(interface, client_la)
        return self.pool(interface).answer(
            str(ipaddress.IPv4Address(client_la)), client_rn, name[0], name[1], now_s, ttl_s=ttl_s
        )

    # -- outbound --------------------------------------------------------------------------------

    def outbound(self, interface: str, packet: Packet, egress: Egress, now_s: float) -> Result:
        """A packet from a host on *interface* leaving by *egress*."""
        self.expire(now_s)
        modes: list[Mode] = []
        inside = packet.src
        view = packet.dst
        handle = None
        if not packet.shim:
            if not is_handle(packet.dst.la):
                return self._drop("A bare IPv4 packet to a non-handle address is not XLATE8's")
            client = str(ipaddress.IPv4Address(packet.src.la))
            target = self.pool(interface).translate(client, packet.dst.la, now_s)
            if target is None:
                return self._drop(
                    f"No handle binding for {client} -> {ipaddress.IPv4Address(packet.dst.la)} on {interface}"
                )
            inside = Endpoint(
                self.segment_rn(interface, packet.src.la), packet.src.la, packet.src.port
            )
            packet = Packet(
                inside, Endpoint(target[0], target[1], packet.dst.port), packet.protocol
            )
            handle = view.la
            modes.append(Mode.FOUR_TO_EIGHT)

        existing = self.table.outbound(packet.protocol, inside, view)
        if existing is not None:
            existing.last_used_s = now_s
            return Result(self._out(existing, packet), existing)

        src, dst = packet.src, packet.dst
        src_space = _space(src.rn)
        outside_ep = src
        if dst.rn == 0:
            modes.append(Mode.EIGHT_TO_FOUR)
            if egress.outside:
                assert egress.outside_address is not None
                outside_ep = self._map(packet.protocol, src, 0, egress.outside_address)
            else:
                outside_ep = Endpoint(0, src.la, src.port)
        elif src_space is locator.RouteSpace.PRIVATE and not (
            egress.session and egress.session.agrees(src.rn)
        ):
            modes.append(Mode.EIGHT_TO_EIGHT)
            outside_ep = self._map(packet.protocol, src, self.own_rn)
        elif src_space is locator.RouteSpace.SCOPED and egress.outside:
            modes.append(Mode.EIGHT_TO_EIGHT)
            outside_ep = self._map(packet.protocol, src, self.own_rn)
        elif src_space is locator.RouteSpace.SCOPED and _space(dst.rn) is locator.RouteSpace.PUBLIC:
            return self._drop(
                "A scoped Route Number reaches the public space only through NAT at an outside interface"
            )

        problem = outside_egress_problem(outside_ep.rn, outside_ep.la) if egress.outside else None
        if problem:
            return self._drop(
                f"Untranslated inside source {outside_ep} at {egress.name}: {problem}"
            )

        if not modes:
            return Result(packet, None, "native: forwarded by Route8, no state")
        entry = Entry(
            packet.protocol,
            inside,
            outside_ep,
            dst,
            view,
            interface,
            tuple(modes),
            "even" if inside.la % 2 == 0 else "odd",
            now_s,
            inside_shim=Mode.FOUR_TO_EIGHT not in modes,
            handle=handle,
            endpoint_independent=Mode.EIGHT_TO_FOUR in modes,
        )
        self.table.entries.append(entry)
        return Result(self._out(entry, packet), entry)

    def _out(self, entry: Entry, packet: Packet) -> Packet:
        return Packet(entry.outside, entry.remote, packet.protocol, shim=entry.remote.rn != 0)

    def _map(self, protocol: int, src: Endpoint, rn: int, la: int | None = None) -> Endpoint:
        """Endpoint-independent mapping: one inside endpoint, one outside endpoint, any remote."""
        for e in self.table.entries:
            if (
                e.protocol == protocol
                and e.inside == src
                and e.outside.rn == rn
                and (la is None or e.outside.la == la)
            ):
                return e.outside
        for candidate_la in [la] if la is not None else self.own_las:
            used = self.table.used_ports(protocol, rn, candidate_la)
            if src.port not in used and src.port in PORTS:
                return Endpoint(rn, candidate_la, src.port)  # keep the port where it is free
            for port in PORTS:
                if port not in used:
                    return Endpoint(rn, candidate_la, port)
        raise XLATE8Error("No free outside port")

    # -- inbound ----------------------------------------------------------------------------------

    def inbound(self, packet: Packet, now_s: float) -> Result:
        """A packet arriving from outside: a reply to an entry, or a flow to a published service.

        The published service's own replies go out through ``outbound``: they match the entry
        the inbound flow created.
        """
        self.expire(now_s)
        remote = packet.src if packet.shim else Endpoint(0, packet.src.la, packet.src.port)
        outside = packet.dst if packet.shim else Endpoint(0, packet.dst.la, packet.dst.port)
        entry = self.table.inbound(packet.protocol, remote, outside)
        if entry is None:
            private = self.published.get((packet.protocol, packet.dst))
            if private is None:
                return self._drop(f"No XLATE8 entry for {remote} -> {outside}")
            entry = Entry(
                packet.protocol,
                private,
                packet.dst,
                remote,
                remote,
                "published",
                (Mode.EIGHT_TO_EIGHT,),
                "even" if private.la % 2 == 0 else "odd",
                now_s,
            )
            self.table.entries.append(entry)
            return Result(Packet(remote, private, packet.protocol), entry)
        entry.last_used_s = now_s
        entry.established = True
        # Endpoint-independent filtering lets another remote reply; it is shown as itself.
        source = (
            entry.inside_view
            if entry.remote == remote
            else replace(entry.inside_view, la=remote.la, port=remote.port)
        )
        inside = entry.inside if entry.inside_shim else replace(entry.inside, rn=0)  # bare IPv4 back
        return Result(Packet(source, inside, packet.protocol, shim=entry.inside_shim), entry)

    # -- 8-over-IPv4 (5.8) ----------------------------------------------------------------------

    def accept_8over4(self, dst_rn: int, session: Session | None) -> bool:
        """Private and scoped destinations only over a session that agreed them, even our own."""
        if _space(dst_rn) in (locator.RouteSpace.PRIVATE, locator.RouteSpace.SCOPED):
            if session is None or not session.agrees(dst_rn):
                self.events.append(
                    f"8-over-4 to {locator.render_rn(dst_rn)} refused: not agreed on this session"
                )
                return False
        return True

    # -- housekeeping -----------------------------------------------------------------------------

    def expire(self, now_s: float) -> int:
        removed = self.table.expire(now_s, self.timeouts)
        for p in self.pools.values():
            p.expire(now_s)
        return removed

    def _drop(self, reason: str) -> Result:
        self.events.append(reason)
        return Result(None, None, reason)
