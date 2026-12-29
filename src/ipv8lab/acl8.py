# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""ACL8 per draft-thain-support8-00 Part IV.

ACL8 is enforced on every interface of every IPv8 device; the Zone Server builds
and distributes the policy.  Implemented here:

- the three-layer model (5.2): the operator's manual list, the auto-ACL from an
  authenticated device's JWT claims (with program and service identity, 5.3),
  and default deny with a NetLog8 SEC-ALERT;
- the rule syntax (5.4): ``<RN>-<LA>`` with a prefix or a wildcard mask, the RN
  exact, wildcarded as a whole or (private, scoped, RINE only) octet by octet,
  plain IPv4 as RN 0, an implicit deny at the end, DNS names refreshed on TTL
  and kept on failure;
- the DNS policy normal / strict (5.5) with the Policy_Strict list;
- logging, loading and the protected management port (5.6).
"""

from __future__ import annotations

import ipaddress
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator
from ipv8lab.errors import IPv8LabError
from ipv8lab.route8 import RNPattern

PROTOCOLS = {"ip": None, "icmp": 1, "tcp": 6, "udp": 17}
DNS_RETRY_S = 60.0


class ACL8Error(IPv8LabError):
    """A rule or a policy operation ACL8 refuses."""


class Action(str, Enum):
    PERMIT = "permit"
    DENY = "deny"


# --- Address specs (5.4) ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AddressSpec:
    """A source or destination: an RN pattern (None = any RN) and an LA network with a wildcard mask."""

    rn: RNPattern | None
    la: int
    wildcard: int  # bits set = don't care, as in Cisco wildcard masks
    name: str = ""  # a DNS name, resolved at application

    def matches(self, rn: int, la: int) -> bool:
        if self.rn is not None and not self.rn.matches(rn):
            return False
        return (la & ~self.wildcard) & 0xFFFF_FFFF == self.la & ~self.wildcard & 0xFFFF_FFFF


ANY = AddressSpec(None, 0, 0xFFFF_FFFF)
# An address is digits, dots, stars, one hyphen and an optional /len; a DNS name has a letter.
_ADDRESS = re.compile(r"[\d.*]+(-[\d.]+)?(/\d+)?")
_MASK = re.compile(r"\d+\.\d+\.\d+\.\d+")
_HOSTNAME = re.compile(
    r"(?=.*[A-Za-z])[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?"
)


def _rn_part(text: str) -> RNPattern | None:
    if text == "*":
        return None  # wildcarded as a whole
    if "*" in text:
        try:
            return RNPattern.parse(text)  # octet wildcards: private, scoped, RINE only
        except (ValueError, IPv8LabError) as exc:
            raise ACL8Error(str(exc)) from exc
    try:
        return RNPattern.exact(locator.parse_rn(text))
    except IPv8LabError as exc:
        raise ACL8Error(f"Bad Route Number {text!r}: {exc}") from exc


def _la_part(text: str) -> tuple[int, int | None]:
    """An LA with an optional /len; returns (address, wildcard or None)."""
    if "/" in text:
        address, _, length = text.partition("/")
        try:
            network = ipaddress.IPv4Network(f"{address}/{length}", strict=False)
        except ValueError as exc:
            raise ACL8Error(f"Bad prefix {text!r}: {exc}") from exc
        return int(network.network_address), int(network.hostmask)
    try:
        return int(ipaddress.IPv4Address(text)), None
    except ValueError as exc:
        raise ACL8Error(f"Bad Local Address {text!r}") from exc


def parse_address(tokens: list[str]) -> tuple[AddressSpec, int]:
    """Parse one address from *tokens*; returns the spec and how many tokens it used.

    Forms: ``any`` | ``host <addr>`` | ``<addr>/<len>`` | ``<addr> <wildcard-mask>`` |
    a DNS name; ``<addr>`` is ``<RN>-<LA>`` or a plain IPv4 address (RN 0).
    """
    if not tokens:
        raise ACL8Error("Missing address")
    head = tokens[0]
    if head == "any":
        return ANY, 1
    host = head == "host"
    if host:
        if len(tokens) < 2:
            raise ACL8Error("host needs an address")
        head = tokens[1]
    if _HOSTNAME.fullmatch(head) and not _ADDRESS.fullmatch(head):
        return AddressSpec(None, 0, 0, name=head.lower().rstrip(".")), 2 if host else 1
    if "-" in head:
        rn_text, _, la_text = head.partition("-")
        rn = _rn_part(rn_text)
    else:
        rn, la_text = RNPattern.exact(0), head  # IPv4 rules are RN 0
    la, wildcard = _la_part(la_text)
    used = 2 if host else 1
    if host:
        wildcard = 0
    elif wildcard is None:
        if len(tokens) > 1 and _MASK.fullmatch(tokens[1]):
            # A bare address followed by a dotted quad takes it as its wildcard mask, as in IOS.
            try:
                wildcard = int(ipaddress.IPv4Address(tokens[1]))
            except ValueError as exc:
                raise ACL8Error(f"Bad wildcard mask {tokens[1]!r}") from exc
            used = 2
        else:
            wildcard = 0
    return AddressSpec(rn, la & ~wildcard & 0xFFFF_FFFF, wildcard), used


# --- Rules --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Flow:
    """What ACL8 looks at: addresses, protocol, destination port, and the process identity."""

    src: tuple[int, int]
    dst: tuple[int, int]
    protocol: int = 6
    dst_port: int | None = None
    program: str | None = None
    service: str | None = None


@dataclass(frozen=True, slots=True)
class Rule:
    action: Action
    protocol: str
    src: AddressSpec
    dst: AddressSpec
    port: int | None = None
    program: str | None = None
    service: str | None = None
    log: bool = False
    text: str = ""

    def matches(self, flow: Flow, resolved: dict[str, list[tuple[int, int]]] | None = None) -> bool:
        proto = PROTOCOLS[self.protocol]
        if proto is not None and flow.protocol != proto:
            return False
        for spec, (rn, la) in ((self.src, flow.src), (self.dst, flow.dst)):
            if spec.name:
                if (rn, la) not in (resolved or {}).get(spec.name, []):
                    return False
            elif not spec.matches(rn, la):
                return False
        if self.port is not None and flow.dst_port != self.port:
            return False
        if self.program is not None and flow.program != self.program:
            return False  # a process masquerading on the port is not the declared program
        if self.service is not None and flow.service != self.service:
            return False
        return True


def _port(text: str) -> int:
    if not text.isdigit() or not 0 <= int(text) <= 65535:
        raise ACL8Error(f"Bad port {text!r}")
    return int(text)


def _claim_list(claims: dict[str, object], key: str) -> list[str]:
    value = claims.get(key) or []
    if not isinstance(value, list):
        raise ACL8Error(f"{key} must be a list")
    return [str(v) for v in value]


def parse_rule(line: str) -> tuple[str, Rule]:
    """Parse ``access-list <n> <permit|deny> <protocol> <src> <dst> [eq p] [program x] [service y] [log]``."""
    text = line.split("!")[0].strip()
    tokens = text.split()
    if tokens[:1] == ["access-list"]:
        if len(tokens) < 2:
            raise ACL8Error("access-list needs a name")
        name, tokens = tokens[1], tokens[2:]
    else:
        name = ""
    if len(tokens) < 4:
        raise ACL8Error(f"Incomplete rule: {line!r}")
    try:
        action = Action(tokens[0])
    except ValueError as exc:
        raise ACL8Error(f"Rule action must be permit or deny, got {tokens[0]!r}") from exc
    protocol = tokens[1]
    if protocol not in PROTOCOLS:
        raise ACL8Error(f"Unknown protocol {protocol!r}")
    rest = tokens[2:]
    src, used = parse_address(rest)
    rest = rest[used:]
    dst, used = parse_address(rest)
    rest = rest[used:]
    port = program = service = None
    log = False
    while rest:
        word = rest.pop(0)
        if word == "log":
            log = True
        elif word in ("eq", "program", "service"):
            if not rest:
                raise ACL8Error(f"{word} needs a value")
            value = rest.pop(0)
            if word == "eq":
                port = _port(value)
            elif word == "program":
                program = value
            else:
                service = value
        else:
            raise ACL8Error(f"Unexpected {word!r} in {line!r}")
    if port is not None and protocol not in ("tcp", "udp"):
        raise ACL8Error("A port needs tcp or udp")
    return name, Rule(action, protocol, src, dst, port, program, service, log, text)


@dataclass
class AccessList:
    """An ordered list of rules; the last rule of every list is an implicit deny."""

    name: str
    rules: list[Rule] = field(default_factory=list)

    @classmethod
    def from_lines(cls, name: str, lines: list[str]) -> AccessList:
        acl = cls(name)
        for line in lines:
            if line.split("!")[0].strip():
                acl.rules.append(parse_rule(line)[1])
        return acl

    def evaluate(
        self, flow: Flow, resolved: dict[str, list[tuple[int, int]]] | None = None
    ) -> Rule | None:
        for rule in self.rules:
            if rule.matches(flow, resolved):
                return rule
        return None


# --- The auto-ACL from a JWT declaration (5.2) ----------------------------------------------------


def auto_acl(
    device: tuple[int, int], claims: dict[str, object], *, authenticated: bool
) -> AccessList:
    """Layer 2: what an authenticated device declared in its ipv8: claims. Nothing otherwise."""
    acl = AccessList("auto")
    if not authenticated:
        return acl  # confined to the holding RN; it cannot declare its way out
    me = AddressSpec(RNPattern.exact(device[0]), device[1], 0)
    program = claims.get("ipv8:program")
    service = claims.get("ipv8:service")
    prog = str(program) if program else None
    serv = str(service) if service else None
    for port in _claim_list(claims, "ipv8:accept-ports"):
        acl.rules.append(
            Rule(Action.PERMIT, "tcp", ANY, me, _port(port), prog, serv, text=f"accept {port}")
        )
    destinations = _claim_list(claims, "ipv8:initiate-destinations")
    for port in _claim_list(claims, "ipv8:initiate-ports"):
        for target in [AddressSpec(None, 0, 0, name=d) for d in destinations] or [ANY]:
            label = f"initiate {port} to {target.name or 'any'}"
            acl.rules.append(
                Rule(Action.PERMIT, "tcp", me, target, _port(port), prog, serv, text=label)
            )
    return acl


# --- Events -------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Event:
    cls: str  # SEC-ALERT, E3, POLICY, ERROR
    message: str


class DNSPolicy(str, Enum):
    NORMAL = "normal"
    STRICT = "strict"


@dataclass(frozen=True, slots=True)
class Verdict:
    action: Action
    layer: int  # 1 manual, 2 auto, 3 default deny, 0 not loaded / DNS policy
    reason: str
    rule: Rule | None = None


# --- The enforcer (5.2, 5.5, 5.6) -------------------------------------------------------------------


@dataclass
class ACL8:
    """One device's ACL8 enforcement."""

    manual: AccessList = field(default_factory=lambda: AccessList("manual"))
    auto: AccessList = field(default_factory=lambda: AccessList("auto"))
    loaded: bool = False
    dns_policy: DNSPolicy = DNSPolicy.NORMAL
    interface_policy: dict[str, DNSPolicy] = field(default_factory=dict)
    resolver: Callable[[str], tuple[list[tuple[int, int]], float] | None] | None = None
    surge_threshold: int = 20
    surge_window_s: float = 10.0
    events: list[Event] = field(default_factory=list)
    _resolved: dict[str, list[tuple[int, int]]] = field(default_factory=dict)
    _expires: dict[str, float] = field(default_factory=dict)
    _retry_at: dict[str, float] = field(default_factory=dict)
    _dns_flows: set[tuple[tuple[int, int], tuple[int, int]]] = field(default_factory=set)
    _rpki_invalid: set[int] = field(default_factory=set)
    _denies: dict[tuple[int, int], deque[float]] = field(default_factory=dict)
    _surged: set[tuple[int, int]] = field(default_factory=set)
    management_rules: AccessList = field(default_factory=lambda: AccessList("management"))

    # -- loading (5.6) ---------------------------------------------------------------------------

    def load(
        self,
        manual_lines: list[str],
        *,
        device: tuple[int, int] | None = None,
        claims: dict[str, object] | None = None,
        authenticated: bool = False,
        now_s: float = 0.0,
    ) -> bool:
        """Load the policy. Until it loads, nothing passes; a failed load keeps the drop in place."""
        try:
            manual = AccessList.from_lines("manual", manual_lines)
        except ACL8Error as exc:
            self.events.append(Event("ERROR", f"ACL8 policy failed to load: {exc}"))
            return False
        self.manual = manual
        self.auto = (
            auto_acl(device, claims or {}, authenticated=authenticated)
            if device
            else AccessList("auto")
        )
        self.loaded = True
        self.refresh(now_s)
        return True

    def set_management_rules(self, lines: list[str], *, via_management_interface: bool) -> None:
        """Rules protecting the management port MUST NOT be modifiable through the management interface."""
        if via_management_interface:
            raise ACL8Error(
                "Management port rules cannot be changed through the management interface"
            )
        self.management_rules = AccessList.from_lines("management", lines)

    # -- DNS names in rules (5.4) -------------------------------------------------------------------

    def _names(self) -> set[str]:
        return {
            spec.name
            for acl in (self.manual, self.auto)
            for rule in acl.rules
            for spec in (rule.src, rule.dst)
            if spec.name
        }

    def refresh(self, now_s: float) -> None:
        """Resolve names at application and on TTL expiry; keep the last result on failure."""
        if self.resolver is None:
            return
        for name in self._names():
            if now_s < self._expires.get(name, float("-inf")) or now_s < self._retry_at.get(
                name, float("-inf")
            ):
                continue
            answer = self.resolver(name)
            if answer is None:
                self.events.append(
                    Event("ERROR", f"DNS resolution of {name} failed; keeping the last result")
                )
                self._retry_at[name] = now_s + DNS_RETRY_S
                continue
            addresses, ttl = answer
            self._resolved[name] = list(addresses)
            self._expires[name] = now_s + ttl
            self._retry_at.pop(name, None)

    # -- DNS policy (5.5) ------------------------------------------------------------------------------

    def policy_for(self, interface: str) -> DNSPolicy:
        return self.interface_policy.get(interface, self.dns_policy)

    def configure_dns_policy(self, command: str, interface: str | None = None) -> str:
        """``dns-lookup mode normal|strict [whois]``; the whois keyword is reserved and changes nothing."""
        words = command.split()
        if words[:2] != ["dns-lookup", "mode"] or len(words) < 3:
            raise ACL8Error(f"Expected 'dns-lookup mode normal|strict', got {command!r}")
        try:
            policy = DNSPolicy(words[2])
        except ValueError as exc:
            raise ACL8Error(f"Unknown DNS policy {words[2]!r}") from exc
        extra = words[3:]
        if extra and extra != ["whois"] or (extra and policy is not DNSPolicy.STRICT):
            raise ACL8Error(f"Unexpected {' '.join(extra)!r}")
        if interface is None:
            self.dns_policy = policy
        else:
            self.interface_policy[interface] = policy
        return "whois is reserved for future use; nothing changed" if extra else "ok"

    def record_dns_answer(self, client: tuple[int, int], answer: tuple[int, int]) -> None:
        """A DNS8 answer produced a flow from *client* to *answer*."""
        self._dns_flows.add((client, answer))

    def mark_rpki_invalid(self, rn: int) -> None:
        self._rpki_invalid.add(rn)

    # -- evaluation -------------------------------------------------------------------------------------

    def check(self, flow: Flow, *, interface: str = "eth0", now_s: float = 0.0) -> Verdict:
        if not self.loaded:
            return self._deny(
                Verdict(Action.DENY, 0, "ACL8 policy not loaded"), flow, now_s, log=False
            )
        self.refresh(now_s)
        if self.policy_for(interface) is DNSPolicy.STRICT:
            if (flow.src, flow.dst) not in self._dns_flows:
                return self._deny(
                    Verdict(Action.DENY, 0, "Policy_Strict: no DNS answer produced this flow"),
                    flow,
                    now_s,
                )
            if flow.dst[0] in self._rpki_invalid:
                return self._deny(
                    Verdict(Action.DENY, 0, "Policy_Strict: route marked invalid by RPKI"),
                    flow,
                    now_s,
                )
        protected = self.management_rules.evaluate(flow, self._resolved)
        if protected is not None:
            verdict = Verdict(protected.action, 1, protected.text, protected)
            if verdict.action is Action.DENY:
                return self._deny(verdict, flow, now_s, log=protected.log)
            return verdict
        manual = self.manual.evaluate(flow, self._resolved)
        auto = self.auto.evaluate(flow, self._resolved)
        if manual is not None:
            if auto is not None and auto.action is not manual.action:
                self.events.append(
                    Event(
                        "POLICY", f"Layer 1 '{manual.text}' overrides the declaration '{auto.text}'"
                    )
                )
            verdict = Verdict(manual.action, 1, manual.text, manual)
            if verdict.action is Action.DENY:
                return self._deny(verdict, flow, now_s, log=manual.log)
            return verdict
        if auto is not None:
            return Verdict(auto.action, 2, auto.text, auto)
        return self._deny(Verdict(Action.DENY, 3, "default deny"), flow, now_s, alert=True)

    def _deny(
        self, verdict: Verdict, flow: Flow, now_s: float, *, log: bool = False, alert: bool = False
    ) -> Verdict:
        source = locator.render_locator(*flow.src)
        if alert:
            self.events.append(
                Event("SEC-ALERT", f"Default deny {source} -> {locator.render_locator(*flow.dst)}")
            )
        if log:
            self.events.append(
                Event(
                    "E3",
                    f"Denied {source} -> {locator.render_locator(*flow.dst)}: {verdict.reason}",
                )
            )
        window = self._denies.setdefault(flow.src, deque())
        window.append(now_s)
        while window and now_s - window[0] > self.surge_window_s:
            window.popleft()
        if len(window) < self.surge_threshold:
            self._surged.discard(flow.src)
        elif flow.src not in self._surged:
            self._surged.add(flow.src)
            self.events.append(Event("SEC-ALERT", f"Surge of denies from {source}"))
        return verdict
