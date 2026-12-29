# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Route Space Protection of draft-thain-ipv8-04 (Section 10.3).

The route spaces of Section 4.2 must be kept apart.  Revision -04 states the
per-block rules as instances of that one rule; this module checks each of them
for three things a router or Zone Server sees:

* an advertisement received on a session, and whether it may be re-advertised;
* a packet leaving an interface declared outside;
* an 8-over-4 packet arriving at a Zone Server.

Every rejection is recorded as a NetLog8 SEC-ALERT ("these rejections SHOULD be
logged via NetLog8").  The -02 RINE (100.x) and interior link (222 in the LA)
filters stay in :mod:`ipv8lab.rine_protection` and :mod:`ipv8lab.ilink_protection`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator
from ipv8lab.locator import RouteSpace

PRIVATE_OCTET = 127
RINE_OCTET = 200
ROUTE_CONNECT_OCTET = 201
SCOPED_OCTET = 222

RFC1918 = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class SessionKind(str, Enum):
    IBGP8 = "ibgp8"  # within the operator
    EBGP8 = "ebgp8"  # inter-AS


@dataclass(frozen=True, slots=True)
class Session:
    """A routing session as Section 10.3 sees it."""

    name: str
    kind: SessionKind
    rine_peer: bool = False
    agreed_rns: frozenset[int] = frozenset()
    """Scoped, private or Route Connect RNs agreed on this session."""

    def agrees(self, rn: int) -> bool:
        return rn in self.agreed_rns


@dataclass(frozen=True, slots=True)
class Interface:
    """An interface as the border rules see it: outside only when declared so."""

    name: str
    outside: bool = False
    public_address: bool = False
    allow_private: bool = False
    """The explicit operator override ``ip nat outside allow private addresses``."""


class Action(str, Enum):
    ACCEPT = "accept"
    REJECT = "reject"  # a route
    DROP = "drop"  # a packet


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """A NetLog8 SEC-ALERT for a route space violation."""

    source: str
    where: str
    rule: str
    detail: str
    severity: str = "SEC-ALERT"

    def to_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "source": self.source,
            "where": self.where,
            "rule": self.rule,
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    action: Action
    reason: str
    rule: str = ""
    alert: SecurityAlert | None = None

    @property
    def accepted(self) -> bool:
        return self.action is Action.ACCEPT

    def to_dict(self) -> dict[str, object]:
        return {
            "action": self.action.value,
            "reason": self.reason,
            "rule": self.rule,
            "alert": self.alert.to_dict() if self.alert else None,
        }


def _octet(rn: int) -> int:
    return locator.leading_octet(rn)


def _rn_text(rn: int) -> str:
    return locator.render_rn(rn)


def outside_egress_problem(rn: int, la: int) -> str | None:
    """Why an address may not leave an outside interface with a public address, or None.

    Private (127) and scoped (222) RNs, and RFC 1918 addresses in RN 0, never
    leave such an interface unless the operator override is set (Section 10.3).
    """
    octet = _octet(rn)
    if octet in (PRIVATE_OCTET, SCOPED_OCTET):
        space = "private" if octet == PRIVATE_OCTET else "scoped"
        return f"is in the {space} route space and MUST NOT leave an outside interface with a public address"
    if rn == 0 and any(ipaddress.IPv4Address(la) in net for net in RFC1918):
        return "is an RFC 1918 address in RN 0 and MUST NOT leave an outside interface with a public address"
    return None


@dataclass
class RouteSpaceGuard:
    """Applies the Section 10.3 rules and keeps the alerts it raised."""

    router_id: str = "border-1"
    _alerts: list[SecurityAlert] = field(default_factory=list, init=False)

    # -- helpers -------------------------------------------------------------------

    def _deny(self, action: Action, where: str, rule: str, reason: str) -> Decision:
        alert = SecurityAlert(source=self.router_id, where=where, rule=rule, detail=reason)
        self._alerts.append(alert)
        return Decision(action, reason, rule, alert)

    @property
    def alerts(self) -> list[SecurityAlert]:
        return list(self._alerts)

    def clear_alerts(self) -> int:
        count = len(self._alerts)
        self._alerts.clear()
        return count

    # -- advertisements --------------------------------------------------------------

    def receive_advertisement(self, rn: int, session: Session) -> Decision:
        """May a route for *rn* received on *session* be accepted?"""
        where = f"session {session.name}"
        octet = _octet(rn)
        space = locator.route_space(rn)
        text = _rn_text(rn)
        if space is RouteSpace.SYSTEM:
            return self._deny(
                Action.REJECT, where, "4.2", f"RN {text} is in the system route space, never routed"
            )
        if octet == PRIVATE_OCTET and session.kind is SessionKind.EBGP8:
            return self._deny(
                Action.REJECT,
                where,
                "10.3",
                f"Private RN {text} in an inter-AS advertisement MUST be rejected",
            )
        if octet == RINE_OCTET and not session.rine_peer:
            return self._deny(
                Action.REJECT,
                where,
                "10.3",
                f"RINE RN {text} from a non-RINE peer MUST be rejected",
            )
        if octet == SCOPED_OCTET:
            if not session.agrees(rn):
                return self._deny(
                    Action.REJECT,
                    where,
                    "10.3",
                    f"Scoped RN {text} is accepted only on a session where it was agreed",
                )
            return Decision(
                Action.ACCEPT,
                f"Scoped RN {text} agreed on this session: install only into its bound table, never re-advertise",
                "10.3",
            )
        if octet == ROUTE_CONNECT_OCTET:
            if not session.agrees(rn):
                return self._deny(
                    Action.REJECT,
                    where,
                    "10.3",
                    f"Route Connect RN {text} is used only on sessions where it is agreed",
                )
            return Decision(
                Action.ACCEPT,
                f"Route Connect RN {text} agreed: install only into its own table",
                "10.3",
            )
        return Decision(Action.ACCEPT, f"RN {text} ({space.value}) accepted")

    def readvertise(self, rn: int, learned_on: Session, to: Session) -> Decision:
        """May a route for *rn* learned on *learned_on* be advertised on *to*?"""
        where = f"session {to.name}"
        octet = _octet(rn)
        text = _rn_text(rn)
        if locator.is_system_rn(rn):
            return self._deny(
                Action.REJECT, where, "4.2", f"RN {text} is in the system route space, never routed"
            )
        if octet == SCOPED_OCTET and to.name != learned_on.name:
            return self._deny(
                Action.REJECT,
                where,
                "10.3",
                f"Scoped RN {text} MUST NOT be re-advertised on any other session",
            )
        if octet == PRIVATE_OCTET and to.kind is SessionKind.EBGP8:
            return self._deny(
                Action.REJECT,
                where,
                "4.2",
                f"Private RN {text} is never advertised on an inter-AS session",
            )
        if octet == ROUTE_CONNECT_OCTET and not to.agrees(rn):
            return self._deny(
                Action.REJECT,
                where,
                "10.3",
                f"Route Connect RN {text} MUST NOT be redistributed beyond the sessions where it is agreed",
            )
        return Decision(Action.ACCEPT, f"RN {text} may be advertised on {to.name}")

    # -- packets at an outside interface -------------------------------------------------

    def egress(
        self, source: tuple[int, int], destination: tuple[int, int], interface: Interface
    ) -> Decision:
        """May a packet with these ``(RN, LA)`` addresses leave *interface*? Checked after NAT."""
        where = f"interface {interface.name}"
        for label, (rn, _la) in (("source", source), ("destination", destination)):
            if locator.is_system_rn(rn):
                return self._deny(
                    Action.DROP,
                    where,
                    "10.3",
                    f"{label} RN {_rn_text(rn)} is in the system route space",
                )
        if not (interface.outside and interface.public_address) or interface.allow_private:
            return Decision(
                Action.ACCEPT, "Not an outside interface with a public address, or override set"
            )
        for label, (rn, la) in (("source", source), ("destination", destination)):
            problem = outside_egress_problem(rn, la)
            if problem:
                return self._deny(Action.DROP, where, "10.3", f"{label} {locator.render_locator(rn, la)} {problem}")
        return Decision(
            Action.ACCEPT, "Public source and destination may leave the outside interface"
        )

    # -- 8-over-4 at a Zone Server -------------------------------------------------------

    def accept_8over4(self, destination_rn: int, session: Session) -> Decision:
        """May a Zone Server accept an 8-over-4 packet for *destination_rn* over *session*?"""
        where = f"session {session.name}"
        text = _rn_text(destination_rn)
        if locator.is_system_rn(destination_rn):
            return self._deny(
                Action.DROP, where, "10.3", f"Destination RN {text} is in the system route space"
            )
        space = locator.route_space(destination_rn)
        if space in (RouteSpace.PRIVATE, RouteSpace.SCOPED) and not session.agrees(destination_rn):
            return self._deny(
                Action.DROP,
                where,
                "10.3",
                f"8-over-4 to {space.value} RN {text} is accepted only over a session where it was agreed",
            )
        return Decision(Action.ACCEPT, f"8-over-4 to RN {text} accepted")

    @staticmethod
    def needs_source_translation(source_rn: int, session: Session) -> bool:
        """True if a Zone Server MUST translate (XLATE8 8-to-8) this Source RN before sending on *session*.

        A private Source RN is translated to the Zone Server's own public RN on any
        session where that private RN has not been agreed; otherwise the reply would
        carry a private Destination RN that cannot cross back.
        """
        return locator.route_space(source_rn) is RouteSpace.PRIVATE and not session.agrees(
            source_rn
        )

    def summary(self) -> dict[str, object]:
        return {"router_id": self.router_id, "alert_count": len(self._alerts)}
