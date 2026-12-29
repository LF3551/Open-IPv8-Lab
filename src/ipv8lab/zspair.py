# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""The Zone Server pair per draft-thain-zoneserver-00 Section 4 (and 8.4, 12.3).

- Addressing (4.1): the pair is the two highest usable hosts of the segment's
  subnet, even and odd; DHCP8 lists both, the client's active gateway first; a
  /31 or /32 has one Zone Server.
- Active-active (4.2): TCP keeps the parity chosen at establishment, UDP follows
  the source host's parity per datagram. On a failure the survivor takes both
  parities, answers ARP and ARP8 for the failed gateway and announces it
  gratuitously; a returning member takes its parity back only once synchronised.
  On a partition both members take both parities and keep every binding they hold.
- Synchronisation (4.3): an authenticated, encrypted channel reserved for the
  pair. Leases, registrations, handle bindings and sessions are replicated before
  they are relied on unless the peer is unreachable; XLATE8 entries MAY go in
  batches; a revocation is acknowledged only when both hold it (8.4).
- Upgrades (12.3): one member at a time hands its parity over and takes it back.

Configuration committed while the peer is unreachable is queued for it and applied
when it synchronises, before it takes its parity back (a choice of this lab: the
draft says only "one configuration, committed to both").
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import arp8, route8
from ipv8lab.errors import IPv8LabError

PARITIES = ("even", "odd")


class PairError(IPv8LabError):
    """An operation the pair refuses."""


class Kind(str, Enum):
    """The state Table 2 requires both members to share."""

    LEASE = "dhcp8-lease"
    REGISTRATION = "dns8-registration"
    HANDLE = "handle-binding"
    XLATE8 = "xlate8-entry"
    SESSION = "oauth8-session"
    REVOCATION = "oauth8-revocation"
    ACL8 = "acl8-policy"
    CONFIG = "configuration"


# Replicated before they are relied on (4.3); XLATE8 entries MAY be batched.
BEFORE_USE = frozenset({Kind.LEASE, Kind.REGISTRATION, Kind.HANDLE, Kind.SESSION, Kind.REVOCATION})


@dataclass(frozen=True, slots=True)
class SyncChannel:
    """The synchronisation channel as configured."""

    authenticated: bool
    encrypted: bool
    routed_beyond_pair: bool = False
    used_for_inter_site: bool = False

    def problems(self) -> list[str]:
        out = []
        if not self.authenticated:
            out.append("the synchronisation channel MUST be authenticated")
        if not self.encrypted:
            out.append("the synchronisation channel MUST be encrypted")
        if self.routed_beyond_pair:
            out.append("the synchronisation channel MUST NOT be routed beyond the pair")
        if self.used_for_inter_site:
            out.append(
                "inter-site exchange uses BGP over tunnels, never the synchronisation channel"
            )
        return out


class Status(str, Enum):
    UP = "up"
    DOWN = "down"
    SYNCING = "syncing"  # back, but not yet synchronised
    UPGRADING = "upgrading"


@dataclass
class Member:
    name: str
    parity: str
    mac: bytes
    gateway: int
    status: Status = Status.UP
    state: dict[Kind, dict[str, object]] = field(default_factory=lambda: {k: {} for k in Kind})
    pending: list[tuple[Kind, str, object]] = field(default_factory=list)
    """Changes made while the peer was unreachable, for the peer."""
    batch: list[tuple[str, object]] = field(default_factory=list)
    """XLATE8 entries not yet sent."""


@dataclass(frozen=True, slots=True)
class Outcome:
    ok: bool
    acknowledged: bool = True
    replicated: bool = True
    reason: str = ""


@dataclass
class ZSPair:
    """The Zone Server pair of one segment; a /31 or /32 has one member."""

    subnet: ipaddress.IPv4Network
    rn: int
    channel: SyncChannel
    macs: tuple[bytes, ...] = (b"\x02\x00\x00\x00\x00\xfe", b"\x02\x00\x00\x00\x00\xfd")
    link_up: bool = True
    events: list[str] = field(default_factory=list)
    members: dict[str, Member] = field(default_factory=dict)
    _tcp: dict[tuple[object, ...], str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        problems = self.channel.problems()
        if problems:
            raise PairError("; ".join(problems))
        if self.subnet.prefixlen > 30:
            only = int(self.subnet.broadcast_address)
            self.members["even"] = Member("single", "even", self.macs[0], only)
            return
        even, odd = route8.gateway_pair(self.subnet)
        self.members["even"] = Member("even", "even", self.macs[0], even)
        self.members["odd"] = Member("odd", "odd", self.macs[1], odd)

    # -- 4.1 ----------------------------------------------------------------------------------------

    @property
    def single(self) -> bool:
        return len(self.members) == 1

    def router_option(self, la: int) -> list[int]:
        """DHCP8 Router option: both gateways, the client's active gateway first."""
        if self.single:
            return [self.members["even"].gateway]
        active, failover = route8.gateways_for(la, self.subnet)
        return [active, failover]

    # -- who forwards (4.2) -------------------------------------------------------------------------

    def _peer(self, m: Member) -> Member:
        return self.members["odd" if m.parity == "even" else "even"]

    def owners(self, parity: str) -> list[Member]:
        """The members forwarding a parity now: its own, the survivor, or both on a partition."""
        if parity not in PARITIES:
            raise PairError(f"Parity is even or odd, got {parity!r}")
        if self.single:
            return [self.members["even"]]
        own, peer = self.members[parity], self._peer(self.members[parity])
        own_up = own.status is Status.UP
        peer_up = peer.status is Status.UP
        if own_up and peer_up and not self.link_up:
            return [own, peer]  # a partition: both take both parities and compete
        if own_up:
            return [own]
        if peer_up:
            return [peer]
        return []

    def forwarder(
        self, protocol: int, src: tuple[int, int, int], dst: tuple[int, int, int]
    ) -> Member | None:
        """TCP: the path chosen at establishment, for life. Others: the source host's parity."""
        parity = "even" if src[1] % 2 == 0 else "odd"
        if protocol == 6 and (src, dst) in self._tcp:
            parity = self._tcp[(src, dst)]  # the member that carried it at establishment
        owners = self.owners(parity)
        if not owners:
            return None
        if protocol == 6:
            self._tcp.setdefault((src, dst), owners[0].parity)
        return owners[0]

    def close_tcp(self, src: tuple[int, int, int], dst: tuple[int, int, int]) -> None:
        self._tcp.pop((src, dst), None)

    def answers_arp_for(self, gateway: int) -> Member | None:
        """Which member answers ARP and ARP8 for a gateway address."""
        for m in self.members.values():
            if m.gateway == gateway:
                owners = self.owners(m.parity)
                return owners[0] if owners else None
        return None

    # -- failure, return, partition, upgrade (4.2, 12.3) -----------------------------------------------

    def fail(self, parity: str) -> list[arp8.ARPPacket]:
        """A member fails: the survivor takes both parities and announces the failed gateway."""
        failed = self.members[parity]
        failed.status = Status.DOWN
        failed.batch.clear()  # entries not yet sent are lost with the packets in flight
        return self._takeover(failed)

    def _takeover(self, failed: Member) -> list[arp8.ARPPacket]:
        if self.single:
            self.events.append(f"{failed.name} down: the segment has no Zone Server")
            return []
        survivor = self._peer(failed)
        if survivor.status is not Status.UP:
            self.events.append("Both members down")
            return []
        self.events.append(f"{survivor.name} takes parity {failed.parity}")
        return arp8.announce(survivor.mac, self.rn, failed.gateway)

    def recover(self, parity: str) -> None:
        """A failed member returns; it forwards nothing until it has synchronised."""
        m = self.members[parity]
        if m.status is not Status.DOWN:
            raise PairError(f"{m.name} is not down")
        m.status = Status.SYNCING

    def synchronise(self, parity: str) -> list[arp8.ARPPacket]:
        """Bring a returning member up to date, then let it take its own parity back."""
        m = self.members[parity]
        if m.status not in (Status.SYNCING, Status.UPGRADING):
            raise PairError(f"{m.name} is neither returning nor upgrading")
        if not self.link_up:
            raise PairError("Cannot synchronise over a broken synchronisation channel")
        peer = self._peer(m)
        self._acknowledge(m.pending + peer.pending)
        for kind in Kind:
            # A union: what only the returning member holds (a revocation) is not lost.
            merged = {**m.state[kind], **peer.state[kind]}
            m.state[kind] = merged
            peer.state[kind] = dict(merged)
        peer.pending.clear()
        m.pending.clear()
        m.status = Status.UP
        self.events.append(f"{m.name} synchronised, takes parity {m.parity} back")
        return arp8.announce(m.mac, self.rn, m.gateway)

    def begin_upgrade(self, parity: str) -> list[arp8.ARPPacket]:
        """Upgrades go one member at a time: hand the parity to the peer first."""
        if self.single:
            raise PairError("A single Zone Server cannot hand its parity over")
        m = self.members[parity]
        if any(x.status is not Status.UP for x in self.members.values()):
            raise PairError("Upgrade one member at a time, with the other up")
        self.flush(parity)
        m.status = Status.UPGRADING
        return self._takeover(m)

    def partition(self) -> None:
        self.link_up = False
        self.events.append("Partition: both members take both parities")

    def heal(self) -> list[str]:
        """The channel is back: exchange what each held; conflicts are reported, nothing is taken away."""
        self.link_up = True
        conflicts: list[str] = []
        if self.single:
            return conflicts
        even, odd = self.members["even"], self.members["odd"]
        for kind in Kind:
            for key in set(even.state[kind]) & set(odd.state[kind]):
                if even.state[kind][key] != odd.state[kind][key]:
                    conflicts.append(f"{kind.value} {key}")
            for a, b in ((even, odd), (odd, even)):
                for key, value in a.state[kind].items():
                    b.state[kind].setdefault(key, value)
        self._acknowledge(even.pending + odd.pending)
        even.pending.clear()
        odd.pending.clear()
        for c in conflicts:
            self.events.append(f"Conflict after partition: {c}")
        return conflicts

    # -- 4.3: replicate before use -------------------------------------------------------------------------

    def _peer_reachable(self, m: Member) -> bool:
        return (
            not self.single and self.link_up and self._peer(m).status in (Status.UP, Status.SYNCING)
        )

    def commit(self, parity: str, kind: Kind, key: str, value: object) -> Outcome:
        """Record a change at a member; what must be replicated first is, unless the peer is unreachable."""
        m = self.members[parity]
        if m.status is not Status.UP:
            return Outcome(False, False, False, f"{m.name} is {m.status.value}")
        if kind is Kind.XLATE8:
            m.state[kind][key] = value
            m.batch.append((key, value))
            return Outcome(True, True, False, "batched")
        if self._peer_reachable(m):
            peer = self._peer(m)
            peer.state[kind][key] = value  # the peer holds it before it is relied on
            m.state[kind][key] = value
            return Outcome(True)
        m.state[kind][key] = value
        if not self.single:
            m.pending.append((kind, key, value))
        acknowledged = kind is not Kind.REVOCATION or self.single
        return Outcome(True, acknowledged, False, "peer unreachable")

    def _acknowledge(self, pending: list[tuple[Kind, str, object]]) -> None:
        for kind, key, _ in pending:
            if kind is Kind.REVOCATION:
                self.events.append(f"Token {key} revocation acknowledged: both members hold it")

    def flush(self, parity: str) -> int:
        """Send a member's batched XLATE8 entries to its peer."""
        m = self.members[parity]
        if not self._peer_reachable(m):
            return 0
        peer = self._peer(m)
        for key, value in m.batch:
            peer.state[Kind.XLATE8][key] = value
        sent = len(m.batch)
        m.batch.clear()
        return sent

    def revoke(self, parity: str, jti: str) -> Outcome:
        """Section 8.4: acknowledged only when both members hold the revocation."""
        outcome = self.commit(parity, Kind.REVOCATION, jti, True)
        self.events.append(
            f"Token {jti} revoked" + ("" if outcome.acknowledged else ", awaiting the pair member")
        )
        return outcome

    def refused(self, parity: str, jti: str) -> bool:
        return bool(self.members[parity].state[Kind.REVOCATION].get(jti))
