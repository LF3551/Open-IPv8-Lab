# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""BGP8x per draft-thain-routing-protocols-00 Part II.

BGP8x is BGP8 with the Cost Factor (CF) and Sun Tzu. No code points are
assigned yet (Section 7.2: capability, CF and GEO attributes, IGP export
carriers are all TBD), so this module is the logic only, no wire encoding.

- CFv1 (4.2.1-4.2.3): the neutral 2^31 plus RTT, loss, congestion, stability,
  capacity, economic and geographic components, clamped to 32 bits.
- Accumulation (4.2.5, 4.2.6, 4.2.9): CF_out = CF_in + configured + measured;
  IPv4 hops add nothing and never subtract; routes without CF start neutral.
- IGP export (4.2.8, 4.2.10): (cost - 10) x 5,000, with cf-range as the
  stability band that suppresses IBGP8 updates; CF_total = external + intra-zone.
- Path selection (4.2.1, 4.5): the top N (4) paths per destination ASN by CF,
  a path replaced only past the stability band (+2,000 worse, -5,000 better).
- Load distribution (4.4.1): proportional to (Total_CF - Path_CF), normalised.
- Anomalies (4.6): RTT faster than the geographic floor, a drop of more than
  50,000,000 within 60 s, advertised CF more than 100,000,000 from computed.
- Sun Tzu (4.7): trust modes off / warn (default) / enforce per speaker and per
  neighbour; states PROBATIONARY, VERIFIED, PENALIZED, BLOCKED from a sliding
  window of variance ratios; forced states; CF-TRUST-CHANGE events in both warn
  and enforce; the show commands.

Where the draft's formulas and its examples disagree, the formulas are followed
(see the tests): the 400 Gbps capacity of the London-New York example, the
economic range against the "last resort" example, the cost-to-CF table, and
Table 4 of load distribution.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab.errors import IPv8LabError

NEUTRAL = 2**31
MAX_CF = 2**32 - 1
BAND_WORSE = 2_000
BAND_BETTER = 5_000
GEO_WEIGHT = 333
ECONOMIC_RANGE = (-500_000_000, 500_000_000)
RETAINED_PATHS = 4
DROP_LIMIT = 50_000_000
DROP_WINDOW_S = 60.0
MANIPULATION_LIMIT = 100_000_000
SEVERE_ANOMALY = 500_000_000
DAY_S = 86_400.0


class BGP8xError(IPv8LabError):
    """A configuration BGP8x refuses."""


def _clamp(value: int) -> int:
    return max(0, min(MAX_CF, value))


# --- CFv1 (4.2.2, 4.2.3) ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Measurements:
    rtt_us: float
    loss_pct: float = 0.0
    cwnd: float = 1.0
    max_cwnd: float = 1.0  # maximum observed over 300 s
    session_days: float = 0.0
    link_gbps: float = 1.0
    economic: int = 0
    great_circle_km: float = 0.0


@dataclass(frozen=True, slots=True)
class Components:
    rtt: int
    loss: int
    congestion: int
    stability: int
    capacity: int
    economic: int
    geographic: int

    @property
    def total(self) -> int:
        return (
            self.rtt
            + self.loss
            + self.congestion
            + self.stability
            + self.capacity
            + self.economic
            + self.geographic
        )

    @property
    def cf(self) -> int:
        return _clamp(NEUTRAL + self.total)

    @property
    def implausible(self) -> bool:
        """4.2.3: RTT below the physics floor of the great-circle distance."""
        return self.rtt < self.geographic


def components(m: Measurements) -> Components:
    if m.max_cwnd <= 0 or not 0 <= m.cwnd <= m.max_cwnd:
        raise BGP8xError("CWND must be between 0 and the maximum observed")
    if m.link_gbps <= 0:
        raise BGP8xError("Link capacity must be positive")
    return Components(
        rtt=round(m.rtt_us * 100),
        loss=round(m.loss_pct**2 * 10_000_000),
        congestion=round((m.max_cwnd - m.cwnd) / m.max_cwnd * 5_000_000),
        stability=-round(min(m.session_days, 30) * 10_000),
        capacity=-round(math.log10(m.link_gbps) * 100_000),
        economic=m.economic,
        geographic=round(m.great_circle_km * GEO_WEIGHT),
    )


def cfv1(m: Measurements) -> int:
    return components(m).cf


@dataclass(frozen=True, slots=True)
class Telemetry:
    """The mandatory TCP session telemetry of Section 4.3."""

    tcp_rtt_us: float
    tcp_retransmit_rate: float  # %, over 60 s
    tcp_cwnd: float
    tcp_rwnd: float
    tcp_session_uptime_s: float


def measurements(
    t: Telemetry, *, max_cwnd: float, link_gbps: float, economic: int = 0, km: float = 0.0
) -> Measurements:
    return Measurements(
        t.tcp_rtt_us,
        t.tcp_retransmit_rate,
        t.tcp_cwnd,
        max_cwnd,
        t.tcp_session_uptime_s / DAY_S,
        link_gbps,
        economic,
        km,
    )


@dataclass
class RttAverage:
    """The 60-second exponential moving average of RTT (4.2.3)."""

    time_constant_s: float = 60.0
    value: float | None = None
    _last_s: float | None = None

    def add(self, rtt_us: float, now_s: float) -> float:
        if self.value is None or self._last_s is None:
            self.value = rtt_us
        else:
            alpha = 1 - math.exp(-max(0.0, now_s - self._last_s) / self.time_constant_s)
            self.value += alpha * (rtt_us - self.value)
        self._last_s = now_s
        return self.value


def cf_contribution(peer_asn: int, value: int) -> tuple[int, int]:
    """``peer <asn> cf-contribution <value>``: the economic component, within its range."""
    low, high = ECONOMIC_RANGE
    if not low <= value <= high:
        raise BGP8xError(f"cf-contribution must be {low:,} to {high:,}")
    return peer_asn, value


# --- Accumulation (4.2.5, 4.2.6, 4.2.9) -------------------------------------------------------------------


def accumulate(
    cf_in: int | None, *, configured: int = 0, measured_delta: int = 0, ipv4_hop: bool = False
) -> int:
    """CF_out = CF_in + CF_configured + CF_measured_delta; a route without CF starts neutral.

    An IPv4-only hop measures nothing and MUST NOT lower the CF: only a positive
    economic penalty may be configured on it.
    """
    start = NEUTRAL if cf_in is None else cf_in
    if ipv4_hop:
        if configured < 0:
            raise BGP8xError("An IPv4 hop MUST NOT have a negative CF contribution")
        return _clamp(start + configured)
    return _clamp(start + configured + measured_delta)


# --- IGP CF export (4.2.8, 4.2.10) -----------------------------------------------------------------------


def igp_cf(cost: int) -> int:
    """4.2.10.1: CF_contribution = (IGP_cost - 10) x 5,000."""
    if not 1 <= cost <= 65535:
        raise BGP8xError("An IGP cost is 1-65535")
    return (cost - 10) * 5_000


@dataclass
class IGPExport:
    """One IGP instance exporting intra-zone CF to IBGP8; cf-range is the stability band."""

    exporting: bool = True
    band_worse: int = BAND_WORSE
    band_better: int = BAND_BETTER
    advertised: int | None = None

    def update(self, cost: int) -> int | None:
        """The new intra-zone CF when it moves past the band (an IBGP8 update), else None."""
        if not self.exporting:
            return None
        value = igp_cf(cost)
        if self.advertised is not None:
            delta = value - self.advertised
            if -self.band_better <= delta <= self.band_worse:
                return None
        self.advertised = value
        return value

    def intrazone(self) -> int:
        """An instance that exports nothing contributes the neutral value (4.2.10.4)."""
        return self.advertised if self.exporting and self.advertised is not None else NEUTRAL


def cf_total(external: int, intrazone: int) -> int:
    return _clamp(external + intrazone)


# --- Path selection and load distribution (4.2.1, 4.4, 4.5) -------------------------------------------


@dataclass
class PathSelector:
    """Per destination ASN: the top N paths, and the current one changed only past the band."""

    retained: int = RETAINED_PATHS
    current: dict[int, tuple[str, int]] = field(default_factory=dict)

    def top(self, paths: dict[str, int]) -> list[tuple[str, int]]:
        return sorted(paths.items(), key=lambda p: (p[1], p[0]))[: self.retained]

    def select(self, asn: int, paths: dict[str, int]) -> str | None:
        ranked = self.top(paths)
        if not ranked:
            self.current.pop(asn, None)
            return None
        best_name, best_cf = ranked[0]
        held = self.current.get(asn)
        if held is not None and held[0] in paths:
            name, installed_cf = held
            now_cf = paths[name]
            if now_cf - installed_cf <= BAND_WORSE and now_cf - best_cf <= BAND_BETTER:
                self.current[asn] = (name, installed_cf)
                return name  # within the band: stay
        self.current[asn] = (best_name, best_cf)
        return best_name


def load_shares(paths: dict[str, int]) -> dict[str, float]:
    """4.4.1, normalised so that the shares add up to 100: lower CF, more traffic."""
    if not paths:
        return {}
    if len(paths) == 1:
        return {name: 100.0 for name in paths}
    total = sum(paths.values())
    weights = {name: total - cf for name, cf in paths.items()}
    weight_sum = sum(weights.values())
    return {name: w / weight_sum * 100 for name, w in weights.items()}


# --- Anomalies (4.6) ------------------------------------------------------------------------------------


@dataclass
class AnomalyDetector:
    history: dict[int, deque[tuple[float, int]]] = field(default_factory=dict)

    def check(
        self,
        peer_asn: int,
        advertised: int,
        computed: Components,
        now_s: float,
        timestamp_us: int = 0,
    ) -> list[dict[str, object]]:
        events = []
        computed_cf = computed.cf

        def event(reason: str) -> dict[str, object]:
            return {
                "class": "SEC-ALERT",
                "event": "CF-ANOMALY",
                "severity": 2,
                "peer_asn": str(peer_asn),
                "cf_advertised": advertised,
                "cf_computed": computed_cf,
                "cf_geographic_floor": computed.geographic,
                "delta": abs(advertised - computed_cf),
                "reason": reason,
                "timestamp_us": str(timestamp_us),
            }

        if computed.implausible:
            events.append(event("implausible"))
        seen = self.history.setdefault(peer_asn, deque())
        while seen and now_s - seen[0][0] >= DROP_WINDOW_S:
            seen.popleft()
        if any(earlier - advertised > DROP_LIMIT for _, earlier in seen):
            events.append(event("injection"))
        seen.append((now_s, advertised))
        if abs(advertised - computed_cf) > MANIPULATION_LIMIT:
            events.append(event("manipulation"))
        return events


# --- Sun Tzu (4.7) ---------------------------------------------------------------------------------------


class Mode(str, Enum):
    OFF = "off"
    WARN = "warn"
    ENFORCE = "enforce"
    INHERIT = "inherit"


class State(str, Enum):
    PROBATIONARY = "PROBATIONARY"
    VERIFIED = "VERIFIED"
    PENALIZED = "PENALIZED"
    BLOCKED = "BLOCKED"


ACCEPTANCE = {
    State.PROBATIONARY: "local",
    State.VERIFIED: "advertised",
    State.PENALIZED: "local",
    State.BLOCKED: "rejected",
}


@dataclass
class Thresholds:
    window: int = 100
    probationary: int = 50
    verified: float = 80
    penalize: float = 60
    block: float = 30
    recovery: float = 75
    recovery_window: int = 100


@dataclass
class Neighbor:
    address: str
    asn: int
    mode: Mode = Mode.INHERIT
    state: State = State.PROBATIONARY  # the algorithmic state
    forced: State | None = None
    ratios: deque[float] = field(default_factory=deque)
    count: int = 0
    recovered: int = 0
    anomalies: deque[float] = field(default_factory=deque)
    advertised: int | None = None
    local: int | None = None

    @property
    def effective_state(self) -> State:
        return self.forced or self.state

    @property
    def score(self) -> float | None:
        if not self.ratios:
            return None
        return 100 - sum(self.ratios) / len(self.ratios) * 100


@dataclass
class SunTzu:
    mode: Mode = Mode.WARN
    thresholds: Thresholds = field(default_factory=Thresholds)
    neighbors: dict[str, Neighbor] = field(default_factory=dict)
    events: list[dict[str, object]] = field(default_factory=list)
    detector: AnomalyDetector = field(default_factory=AnomalyDetector)
    _blocked: set[str] = field(default_factory=set)  # persists across resets and reboots

    def __post_init__(self) -> None:
        if self.mode is Mode.INHERIT:
            raise BGP8xError("The global trust-mode is off, warn or enforce")

    def effective_mode(self, n: Neighbor) -> Mode:
        return self.mode if n.mode is Mode.INHERIT else n.mode

    def establish(self, address: str, asn: int, mode: Mode = Mode.INHERIT) -> Neighbor:
        """Session establishment: PROBATIONARY, unless the neighbour is BLOCKED."""
        n = self.neighbors.get(address) or Neighbor(address, asn, mode)
        n.mode = mode
        n.ratios.clear()
        n.count = n.recovered = 0
        self.neighbors[address] = n
        if address in self._blocked:
            n.state = State.BLOCKED
            return n
        n.state = State.PROBATIONARY
        if self.effective_mode(n) is not Mode.OFF:
            # The draft's trigger list (score_drop|anomaly|operator|timeout) has no value for
            # session establishment or for a rising score; the lab uses timeout and score_drop.
            self._event(n, None, State.PROBATIONARY, "timeout", 6)
        return n

    def advertisement(
        self,
        address: str,
        advertised: int,
        local: int,
        now_s: float,
        *,
        anomaly_delta: int | None = None,
        computed: Components | None = None,
    ) -> int | None:
        """Score one advertisement; return the CF used for path selection, or None when routes are rejected.

        Given the locally *computed* components, the CF-ANOMALY checks of Section 4.6 run
        here, and an anomaly triggers the trust transition at once (Section 4.6: MUST).
        """
        n = self.neighbors[address]
        n.advertised, n.local = advertised, local
        mode = self.effective_mode(n)
        if mode is Mode.OFF:
            return advertised
        if computed is not None:
            found = self.detector.check(n.asn, advertised, computed, now_s)
            self.events.extend(found)
            if found:
                delta = abs(advertised - computed.cf)
                anomaly_delta = delta if anomaly_delta is None else max(anomaly_delta, delta)
        if local <= 0:
            raise BGP8xError("The local calculated CF must be positive")
        n.ratios.append(abs(advertised - local) / local)
        while len(n.ratios) > self.thresholds.window:
            n.ratios.popleft()
        n.count += 1
        if anomaly_delta is not None:
            n.anomalies.append(now_s)
        while n.anomalies and now_s - n.anomalies[0] >= DAY_S:
            n.anomalies.popleft()
        self._transition(n, anomaly_delta)
        return self.accepted(n)

    def route_space_violation(self, address: str, now_s: float) -> None:
        """A route-space rejection of this peer's advertisement (Section 5.2, SHOULD) counts as an anomaly."""
        n = self.neighbors[address]
        if self.effective_mode(n) is Mode.OFF:
            return
        n.anomalies.append(now_s)
        while n.anomalies and now_s - n.anomalies[0] >= DAY_S:
            n.anomalies.popleft()
        if n.state is State.PENALIZED and len(n.anomalies) >= 3:
            self._move(n, State.BLOCKED, "anomaly", 2)

    def accepted(self, n: Neighbor) -> int | None:
        if self.effective_mode(n) is not Mode.ENFORCE:
            return n.advertised
        kind = ACCEPTANCE[n.effective_state]
        if kind == "rejected":
            return None
        return n.advertised if kind == "advertised" else n.local

    def _transition(self, n: Neighbor, anomaly_delta: int | None) -> None:
        t = self.thresholds
        score = n.score
        assert score is not None
        before = n.state
        if before is State.PROBATIONARY and n.count >= t.probationary and score > t.verified:
            self._move(n, State.VERIFIED, "score_drop", 4)
        elif before is State.VERIFIED:
            if anomaly_delta is not None and anomaly_delta > SEVERE_ANOMALY:
                self._move(n, State.PENALIZED, "anomaly", 2)
            elif score < t.penalize:
                self._move(n, State.PENALIZED, "score_drop", 2)
        elif before is State.PENALIZED:
            if len(n.anomalies) >= 3:
                self._move(n, State.BLOCKED, "anomaly", 2)
            elif score < t.block:
                self._move(n, State.BLOCKED, "score_drop", 2)
            else:
                n.recovered = n.recovered + 1 if score > t.recovery else 0
                if n.recovered >= t.recovery_window:
                    self._move(n, State.VERIFIED, "score_drop", 4)

    def _move(self, n: Neighbor, new: State, trigger: str, severity: int) -> None:
        old = n.state
        n.state = new
        n.recovered = 0
        if new is State.BLOCKED:
            self._blocked.add(n.address)
        if n.forced is None:
            self._event(n, old, new, trigger, severity)

    def _event(
        self, n: Neighbor, old: State | None, new: State, trigger: str, severity: int
    ) -> None:
        affects = old is not None and ACCEPTANCE[old] != ACCEPTANCE[new]
        score = n.score
        self.events.append(
            {
                "class": "SEC-ALERT",
                "event": "CF-TRUST-CHANGE",
                "severity": severity,
                "peer_asn": str(n.asn),
                "peer_address": n.address,
                "previous_state": old.value if old else None,
                "new_state": new.value,
                "trust_score": None if score is None else round(score),
                "trigger": trigger,
                "effective_mode": self.effective_mode(n).value,
                "would_affect_routing": affects,
            }
        )

    # -- operator actions (4.7.9) -------------------------------------------------------------------------

    def force(self, address: str, state: State | None) -> None:
        """``trust force-verified|force-penalized|force-blocked``, or ``trust clear`` with None."""
        n = self.neighbors[address]
        old = n.effective_state
        if state is None:
            n.forced = None
            if n.state is State.BLOCKED:  # BLOCKED leaves by operator action only
                n.state = State.PROBATIONARY
                self._blocked.discard(address)
        else:
            n.forced = state
        new = n.effective_state
        if new is not old:
            self._event(
                n, old, new, "operator", 2 if new in (State.PENALIZED, State.BLOCKED) else 4
            )

    # -- show commands (4.7.7) ---------------------------------------------------------------------------

    def summary(self) -> list[str]:
        lines = [
            f"Global trust-mode: {self.mode.value}",
            f"{'Neighbor':<18}{'ASN':<8}{'Mode':<10}{'State':<15}Score",
        ]
        for n in self.neighbors.values():
            score = (
                "--"
                if n.effective_state is State.PROBATIONARY or n.score is None
                else f"{round(n.score)}%"
            )
            lines.append(
                f"{n.address:<18}{n.asn:<8}{n.mode.value:<10}{n.effective_state.value:<15}{score}"
            )
        return lines

    def detail(self, address: str) -> list[str]:
        n = self.neighbors[address]
        accepted = self.accepted(n)
        variance = None if n.advertised is None or n.local is None else n.local - n.advertised
        return [
            f"Neighbor Address...... {n.address}",
            f"Remote ASN............ {n.asn}",
            f"Trust Mode............ {self.effective_mode(n).value} (global: {self.mode.value})",
            f"Advertised CF......... {n.advertised:,}"
            if n.advertised is not None
            else "Advertised CF......... --",
            f"Local Calculated CF... {n.local:,}"
            if n.local is not None
            else "Local Calculated CF... --",
            f"Variance.............. {variance:+,}"
            if variance is not None
            else "Variance.............. --",
            f"Trust Status.......... {n.effective_state.value}",
            f"Sun Tzu Score......... {round(n.score)}%"
            if n.score is not None
            else "Sun Tzu Score......... --",
            f"Accepted CF........... {accepted:,}"
            if accepted is not None
            else "Accepted CF........... rejected",
        ]
