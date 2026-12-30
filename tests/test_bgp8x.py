# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.bgp8x (routing-protocols-00 Part II)."""

from __future__ import annotations

import math

import pytest

from ipv8lab import bgp8x
from ipv8lab.bgp8x import (
    MAX_CF,
    NEUTRAL,
    AnomalyDetector,
    BGP8xError,
    IGPExport,
    Measurements,
    Mode,
    PathSelector,
    State,
    SunTzu,
    Telemetry,
    Thresholds,
)

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


# --- CFv1 (4.2.3, 4.2.4) ----------------------------------------------------------------------------


class TestCFv1:
    def test_component_examples(self):
        c = lambda **kw: bgp8x.components(Measurements(**{"rtt_us": 0, **kw}))  # noqa: E731
        assert [c(rtt_us=us).rtt for us in (1_000, 10_000, 50_000, 150_000, 300_000)] == [
            100_000,
            1_000_000,
            5_000_000,
            15_000_000,
            30_000_000,
        ]
        assert [c(loss_pct=p).loss for p in (0.0, 0.1, 0.5, 1.0, 5.0)] == [
            0,
            100_000,
            2_500_000,
            10_000_000,
            250_000_000,
        ]
        assert [c(cwnd=w, max_cwnd=100).congestion for w in (100, 50, 10)] == [
            0,
            2_500_000,
            4_500_000,
        ]
        assert [c(session_days=d).stability for d in (1, 7, 30, 365)] == [
            -10_000,
            -70_000,
            -300_000,
            -300_000,
        ]
        assert [c(link_gbps=g).capacity for g in (1, 10, 100, 1000)] == [
            0,
            -100_000,
            -200_000,
            -300_000,
        ]
        assert [c(great_circle_km=k).geographic for k in (600, 5_500, 10_800, 16_900)] == [
            199_800,
            1_831_500,
            3_596_400,
            5_627_700,
        ]

    def test_london_frankfurt_exactly(self):
        m = Measurements(8_000, 0.01, 95, 100, 180, 100, -50_000, 600)
        assert bgp8x.cfv1(m) == 2_148_184_448

    def test_london_new_york_follows_the_formula(self):
        """The draft rounds log10(400) x 100,000 to 260,000; the formula gives 260,206."""
        m = Measurements(75_000, 0.02, 90, 100, 365, 400, 0, 5_500)
        assert bgp8x.components(m).capacity == -260_206
        assert bgp8x.cfv1(m) == 2_156_759_148 - 206

    def test_london_sydney_is_not_clamped(self):
        """The draft says clamped to 4,294,967,295; its own components add up to less."""
        m = Measurements(600_000, 0.5, 40, 100, 2, 1, 2_000_000_000, 16_900)
        assert bgp8x.cfv1(m) == 4_218_591_348 < MAX_CF

    def test_clamped_both_ways(self):
        assert bgp8x.cfv1(Measurements(10**9)) == MAX_CF
        assert bgp8x.cfv1(Measurements(0, economic=-(2**32))) == 0
        assert bgp8x.cfv1(Measurements(0)) == NEUTRAL

    def test_implausible(self):
        assert bgp8x.components(
            Measurements(1_000, great_circle_km=600)
        ).implausible  # 1 ms, 600 km
        assert not bgp8x.components(Measurements(8_000, great_circle_km=600)).implausible
        at_floor = bgp8x.components(Measurements(999, great_circle_km=300))
        assert at_floor.rtt == at_floor.geographic == 99_900 and not at_floor.implausible

    def test_bad_measurements(self):
        with pytest.raises(BGP8xError, match="CWND"):
            bgp8x.components(Measurements(1, cwnd=2, max_cwnd=1))
        with pytest.raises(BGP8xError, match="CWND"):
            bgp8x.components(Measurements(1, max_cwnd=0))
        with pytest.raises(BGP8xError, match="CWND"):
            bgp8x.components(Measurements(1, cwnd=-1))
        with pytest.raises(BGP8xError, match="capacity"):
            bgp8x.components(Measurements(1, link_gbps=0))

    def test_telemetry(self):
        t = Telemetry(75_000, 0.02, 90, 65_535, 365 * 86_400)
        m = bgp8x.measurements(t, max_cwnd=100, link_gbps=400, km=5_500)
        assert m == Measurements(75_000, 0.02, 90, 100, 365.0, 400, 0, 5_500)

    def test_rtt_average(self):
        avg = bgp8x.RttAverage()
        assert avg.add(10_000, 0) == 10_000
        after = avg.add(20_000, 60)
        assert after == pytest.approx(10_000 + (1 - math.exp(-1)) * 10_000)
        assert avg.add(20_000, 60) == pytest.approx(after)  # no time passed, no change

    def test_economic_range(self):
        assert bgp8x.cf_contribution(64500, -500_000_000) == (64500, -500_000_000)
        assert bgp8x.cf_contribution(64500, 500_000_000) == (64500, 500_000_000)
        with pytest.raises(BGP8xError, match="cf-contribution"):
            bgp8x.cf_contribution(64500, 2_000_000_000)  # the draft's own "last resort" example


# --- Accumulation (4.2.5, 4.2.6, 4.2.9) -----------------------------------------------------------------


class TestAccumulation:
    def test_routes_without_cf_start_neutral(self):
        assert bgp8x.accumulate(None) == NEUTRAL
        assert bgp8x.accumulate(None, measured_delta=5) == NEUTRAL + 5

    def test_cf_out(self):
        assert bgp8x.accumulate(1_000, configured=100, measured_delta=10) == 1_110
        assert bgp8x.accumulate(MAX_CF, measured_delta=1) == MAX_CF
        assert bgp8x.accumulate(5, measured_delta=-10) == 0

    def test_ipv4_hops(self):
        assert (
            bgp8x.accumulate(1_000, measured_delta=999, ipv4_hop=True) == 1_000
        )  # contributes nothing
        assert bgp8x.accumulate(1_000, configured=50, ipv4_hop=True) == 1_050  # an explicit penalty
        with pytest.raises(BGP8xError, match="negative"):
            bgp8x.accumulate(1_000, configured=-1, ipv4_hop=True)


# --- IGP CF export (4.2.8, 4.2.10) --------------------------------------------------------------------


class TestIGPExport:
    def test_cost_to_cf(self):
        assert [bgp8x.igp_cf(c) for c in (5, 10, 50)] == [-25_000, 0, 200_000]
        # Table 2 says -50,000, +500,000 and +2,000,000,000; the formula says otherwise.
        assert [bgp8x.igp_cf(c) for c in (1, 100, 65535)] == [-45_000, 450_000, 327_625_000]
        with pytest.raises(BGP8xError):
            bgp8x.igp_cf(0)
        with pytest.raises(BGP8xError):
            bgp8x.igp_cf(65536)

    def test_band_suppresses_updates(self):
        e = IGPExport()
        assert e.update(10) == 0
        assert e.update(10) is None  # no change
        assert e.update(9) is None  # -5,000: within the band
        assert e.update(8) == -10_000  # -10,000: past it
        assert e.update(8) is None
        assert e.update(9) == -5_000  # +5,000 worse: past the +2,000 side of the band
        assert e.advertised == -5_000

    def test_band_worse(self):
        e = IGPExport(band_worse=5_000)
        e.update(10)
        assert e.update(11) is None and e.update(12) == 10_000

    def test_intrazone(self):
        e = IGPExport()
        assert e.intrazone() == NEUTRAL  # nothing exported yet
        e.update(50)
        assert e.intrazone() == 200_000
        off = IGPExport(exporting=False)
        assert off.update(50) is None and off.intrazone() == NEUTRAL

    def test_cf_total(self):
        assert bgp8x.cf_total(1_000, 200) == 1_200 and bgp8x.cf_total(MAX_CF, 1) == MAX_CF


# --- Path selection and load (4.2.1, 4.4, 4.5) ----------------------------------------------------------


class TestPaths:
    def test_top_four(self):
        s = PathSelector()
        paths = {f"p{i}": 100 * i for i in range(1, 7)}
        assert [name for name, _ in s.top(paths)] == ["p1", "p2", "p3", "p4"]

    def test_stability_band(self):
        s = PathSelector()
        assert s.select(15169, {"a": 1_000_000, "b": 1_010_000}) == "a"
        assert (
            s.select(15169, {"a": 1_000_000, "b": 995_000}) == "a"
        )  # 5,000 better: not past the band
        assert s.select(15169, {"a": 1_000_000, "b": 994_999}) == "b"  # past it
        assert s.select(15169, {"a": 990_000, "b": 996_000}) == "a"  # a is 6,000 better
        assert s.select(15169, {"a": 991_999, "b": 990_000}) == "a"  # a 1,999 worse: stays
        assert s.select(15169, {"a": 992_001, "b": 990_000}) == "b"  # 2,001 worse: re-selected

    def test_current_path_gone_or_none(self):
        s = PathSelector()
        s.select(1, {"a": 10, "b": 20})
        assert s.select(1, {"b": 20}) == "b"
        assert s.select(1, {}) is None and 1 not in s.current

    def test_load_shares(self):
        shares = bgp8x.load_shares(
            {"1": 1_000_000_000, "2": 1_500_000_000, "3": 2_000_000_000, "4": 3_000_000_000}
        )
        assert sum(shares.values()) == pytest.approx(100)
        assert shares["1"] > shares["2"] > shares["3"] > shares["4"]
        assert shares["1"] == pytest.approx(6.5 / 22.5 * 100)  # not the 45% of Table 4
        assert bgp8x.load_shares({"only": 5}) == {"only": 100.0}
        assert bgp8x.load_shares({}) == {}


# --- Anomalies (4.6) ------------------------------------------------------------------------------------


class TestAnomalies:
    def ny(self) -> bgp8x.Components:
        return bgp8x.components(Measurements(75_000, 0.02, 90, 100, 365, 400, 0, 5_500))

    def test_manipulation_example(self):
        d = AnomalyDetector()
        events = d.check(13335, 1_000_000_000, self.ny(), 0, timestamp_us=7)
        assert [e["reason"] for e in events] == ["manipulation"]
        e = events[0]
        assert (e["class"], e["event"], e["severity"], e["peer_asn"]) == (
            "SEC-ALERT",
            "CF-ANOMALY",
            2,
            "13335",
        )
        assert e["cf_computed"] == self.ny().cf and e["cf_geographic_floor"] == 1_831_500
        assert e["delta"] == self.ny().cf - 1_000_000_000 and e["timestamp_us"] == "7"

    def test_within_bounds(self):
        assert AnomalyDetector().check(1, self.ny().cf + 100_000_000, self.ny(), 0) == []

    def test_implausible(self):
        fast = bgp8x.components(Measurements(1_000, great_circle_km=5_500))
        assert [e["reason"] for e in AnomalyDetector().check(1, fast.cf, fast, 0)] == [
            "implausible"
        ]

    def test_sudden_drop(self):
        d, c = AnomalyDetector(), self.ny()
        assert d.check(1, c.cf, c, 0) == []
        assert [e["reason"] for e in d.check(1, c.cf - 50_000_001, c, 59)] == ["injection"]
        d2 = AnomalyDetector()
        d2.check(1, c.cf, c, 0)
        assert d2.check(1, c.cf - 50_000_001, c, 60) == []  # not within 60 s
        d3 = AnomalyDetector()
        d3.check(1, c.cf, c, 0)
        assert d3.check(1, c.cf - 50_000_000, c, 1) == []  # not more than 50,000,000


# --- Sun Tzu (4.7) ----------------------------------------------------------------------------------------

LOCAL = 2_000_000_000


def feed(s: SunTzu, address: str, ratio: float, times: int, start: float = 0.0, **kw) -> int | None:
    out = None
    for i in range(times):
        out = s.advertisement(address, round(LOCAL * (1 + ratio)), LOCAL, start + i, **kw)
    return out


class TestSunTzu:
    def test_defaults(self):
        s = SunTzu()
        assert s.mode is Mode.WARN and s.thresholds == Thresholds()
        n = s.establish("203.0.113.1", 13335)
        assert n.state is State.PROBATIONARY and n.mode is Mode.INHERIT
        e = s.events[0]
        assert (e["new_state"], e["severity"], e["would_affect_routing"], e["effective_mode"]) == (
            "PROBATIONARY",
            6,
            False,
            "warn",
        )
        with pytest.raises(BGP8xError):
            SunTzu(mode=Mode.INHERIT)

    def test_probationary_to_verified_after_50(self):
        s = SunTzu(mode=Mode.ENFORCE)
        s.establish("a", 1)
        assert feed(s, "a", 0.01, 49) == LOCAL  # local CF only while probationary
        assert s.neighbors["a"].state is State.PROBATIONARY
        assert feed(s, "a", 0.01, 1) == round(LOCAL * 1.01)  # the 50th: advertised accepted
        assert s.neighbors["a"].state is State.VERIFIED
        e = s.events[-1]
        assert (e["previous_state"], e["new_state"], e["severity"], e["would_affect_routing"]) == (
            "PROBATIONARY",
            "VERIFIED",
            4,
            True,
        )

    def test_score(self):
        s = SunTzu()
        s.establish("a", 1)
        feed(s, "a", 0.05, 10)
        assert s.neighbors["a"].score == pytest.approx(95)
        assert SunTzu().establish("b", 2).score is None

    def test_low_scores_stay_probationary(self):
        s = SunTzu()
        s.establish("a", 1)
        feed(s, "a", 0.25, 60)  # score 75
        assert s.neighbors["a"].state is State.PROBATIONARY

    def test_verified_to_penalized_by_score(self):
        s = SunTzu(mode=Mode.ENFORCE, thresholds=Thresholds(window=10, probationary=10))
        s.establish("a", 1)
        feed(s, "a", 0.0, 10)
        feed(s, "a", 0.5, 8)  # mean ratio 0.4: score 60, not below
        assert s.neighbors["a"].state is State.VERIFIED
        feed(s, "a", 0.5, 1)  # 0.45: score 55
        assert s.neighbors["a"].state is State.PENALIZED and s.events[-1]["trigger"] == "score_drop"
        assert s.accepted(s.neighbors["a"]) == LOCAL

    def test_severe_anomaly_penalizes_at_once(self):
        s = SunTzu(thresholds=Thresholds(probationary=1))
        s.establish("a", 1)
        feed(s, "a", 0.0, 1)
        feed(s, "a", 0.0, 1, anomaly_delta=500_000_000)
        assert s.neighbors["a"].state is State.VERIFIED  # not more than 500,000,000
        feed(s, "a", 0.0, 1, anomaly_delta=500_000_001)
        assert s.neighbors["a"].state is State.PENALIZED and s.events[-1]["trigger"] == "anomaly"

    def penalized(self, mode: Mode = Mode.ENFORCE, **t) -> SunTzu:
        s = SunTzu(mode=mode, thresholds=Thresholds(probationary=1, **t))
        s.establish("a", 1)
        feed(s, "a", 0.0, 1)
        feed(s, "a", 0.0, 1, anomaly_delta=600_000_000)
        assert s.neighbors["a"].state is State.PENALIZED
        return s

    def test_recovery_is_slow(self):
        s = self.penalized(recovery_window=5)
        feed(s, "a", 0.0, 4)
        assert s.neighbors["a"].state is State.PENALIZED
        feed(s, "a", 0.0, 1)
        assert s.neighbors["a"].state is State.VERIFIED and s.events[-1]["severity"] == 4

    def test_recovery_resets_on_a_low_score(self):
        s = self.penalized(window=4, recovery_window=3)
        feed(s, "a", 0.0, 2)
        feed(s, "a", 1.0, 1)  # mean of [0,0,0,1]: score 75, not above
        feed(s, "a", 0.0, 3)  # the spike is still in the window: 75 each time
        feed(s, "a", 0.0, 2)  # out of the window: two scores of 100
        assert s.neighbors["a"].state is State.PENALIZED
        feed(s, "a", 0.0, 1)  # the third
        assert s.neighbors["a"].state is State.VERIFIED

    def test_blocked_by_score(self):
        s = self.penalized(window=2)
        feed(s, "a", 0.8, 2)  # score 20
        n = s.neighbors["a"]
        assert n.state is State.BLOCKED and s.accepted(n) is None
        e = s.events[-1]
        assert (e["new_state"], e["severity"], e["would_affect_routing"]) == ("BLOCKED", 2, True)

    def test_blocked_by_three_anomalies_in_a_day(self):
        s = self.penalized()
        feed(s, "a", 0.0, 1, start=10, anomaly_delta=1)
        assert s.neighbors["a"].state is State.PENALIZED  # two so far
        feed(s, "a", 0.0, 1, start=20, anomaly_delta=1)
        assert s.neighbors["a"].state is State.BLOCKED

    def test_anomalies_older_than_a_day_do_not_count(self):
        s = self.penalized()
        feed(s, "a", 0.0, 1, start=86_399, anomaly_delta=1)
        feed(s, "a", 0.0, 1, start=86_400 + 10, anomaly_delta=1)  # the first one (t=1) has aged out
        assert s.neighbors["a"].state is State.PENALIZED

    def test_blocked_persists_across_resets_until_cleared(self):
        s = self.penalized(window=2)
        feed(s, "a", 0.8, 2)
        assert s.establish("a", 1).state is State.BLOCKED
        feed(s, "a", 0.0, 200)
        assert s.neighbors["a"].state is State.BLOCKED  # only the operator lets it out
        s.force("a", None)
        assert (
            s.neighbors["a"].state is State.PROBATIONARY and s.events[-1]["trigger"] == "operator"
        )
        assert s.establish("a", 1).state is State.PROBATIONARY

    def test_warn_mode_never_changes_routing(self):
        s = self.penalized(mode=Mode.WARN, window=2)
        feed(s, "a", 0.8, 2)
        n = s.neighbors["a"]
        assert n.state is State.BLOCKED and s.accepted(n) == round(LOCAL * 1.8)
        e = s.events[-1]
        assert e["effective_mode"] == "warn" and e["would_affect_routing"] is True

    def test_off_mode(self):
        s = SunTzu(mode=Mode.OFF)
        s.establish("a", 1)
        assert feed(s, "a", 0.9, 100) == round(LOCAL * 1.9)
        assert s.events == [] and s.neighbors["a"].count == 0

    def test_per_neighbour_mode(self):
        s = SunTzu(mode=Mode.WARN)
        s.establish("pilot", 7018, Mode.ENFORCE)
        s.establish("other", 174)
        assert feed(s, "pilot", 0.01, 1) == LOCAL  # enforce: probationary uses local CF
        assert feed(s, "other", 0.01, 1) == round(LOCAL * 1.01)
        assert s.effective_mode(s.neighbors["pilot"]) is Mode.ENFORCE

    def test_forced_states(self):
        s = SunTzu(mode=Mode.ENFORCE)
        s.establish("a", 1)
        s.force("a", State.VERIFIED)
        assert feed(s, "a", 0.01, 1) == round(LOCAL * 1.01) and s.events[-1]["severity"] == 4
        s.force("a", State.BLOCKED)
        assert s.accepted(s.neighbors["a"]) is None and s.events[-1]["severity"] == 2
        s.force("a", State.BLOCKED)  # no change, no event
        assert s.events[-1]["new_state"] == "BLOCKED" and len(s.events) == 3
        s.force("a", None)
        assert s.neighbors["a"].effective_state is State.PROBATIONARY

    def test_a_transition_that_keeps_routing_says_so(self):
        s = SunTzu(mode=Mode.ENFORCE)
        s.establish("a", 1)
        s.force("a", State.PENALIZED)  # local CF before and after
        e = s.events[-1]
        assert (e["previous_state"], e["new_state"], e["would_affect_routing"]) == (
            "PROBATIONARY",
            "PENALIZED",
            False,
        )

    def test_forced_state_hides_algorithmic_events(self):
        s = SunTzu(thresholds=Thresholds(probationary=1))
        s.establish("a", 1)
        s.force("a", State.PENALIZED)
        count = len(s.events)
        feed(s, "a", 0.0, 1)  # algorithmic PROBATIONARY -> VERIFIED underneath
        assert s.neighbors["a"].state is State.VERIFIED and len(s.events) == count

    def test_local_cf_must_be_positive(self):
        s = SunTzu()
        s.establish("a", 1)
        with pytest.raises(BGP8xError):
            s.advertisement("a", 1, 0, 0)

    def test_show_commands(self):
        s = SunTzu()
        s.establish("203.0.113.1", 13335)
        s.establish("192.0.2.10", 174)
        s.advertisement("203.0.113.1", 2_081_440_000, 2_094_180_000, 0)
        lines = s.summary()
        assert lines[0] == "Global trust-mode: warn"
        assert lines[2].startswith("203.0.113.1") and lines[2].endswith("--")  # probationary
        detail = s.detail("203.0.113.1")
        assert "Trust Mode............ warn (global: warn)" in detail
        assert "Advertised CF......... 2,081,440,000" in detail
        assert "Variance.............. +12,740,000" in detail
        assert "Accepted CF........... 2,081,440,000" in detail  # warn: the advertised value
        empty = s.detail("192.0.2.10")
        assert "Advertised CF......... --" in empty and "Sun Tzu Score......... --" in empty
        assert "Local Calculated CF... --" in empty and "Variance.............. --" in empty

    def test_show_verified_score_and_rejected(self):
        s = SunTzu(mode=Mode.ENFORCE, thresholds=Thresholds(probationary=1))
        s.establish("a", 1)
        feed(s, "a", 0.06, 1)
        assert s.summary()[2].endswith("94%")
        s.force("a", State.BLOCKED)
        assert "Accepted CF........... rejected" in s.detail("a")


# --- Anomalies drive trust (4.6 MUST) and route-space rejections count (5.2 SHOULD) ------------


class TestAnomaliesDriveTrust:
    def ny(self) -> bgp8x.Components:
        return bgp8x.components(Measurements(75_000, 0.02, 90, 100, 365, 400, 0, 5_500))

    def verified(self) -> SunTzu:
        s = SunTzu(mode=Mode.ENFORCE, thresholds=Thresholds(probationary=1))
        s.establish("a", 13335)
        s.advertisement("a", self.ny().cf, self.ny().cf, 0, computed=self.ny())
        assert s.neighbors["a"].state is State.VERIFIED
        return s

    def test_a_severe_anomaly_penalizes_at_once(self):
        s = self.verified()
        cf = self.ny().cf
        s.advertisement("a", cf - 600_000_000, cf, 1, computed=self.ny())  # manipulation, delta 6e8
        assert s.neighbors["a"].state is State.PENALIZED
        kinds = [e["event"] for e in s.events]
        assert "CF-ANOMALY" in kinds and kinds[-1] == "CF-TRUST-CHANGE"
        assert s.events[-1]["trigger"] == "anomaly"

    def test_a_smaller_anomaly_is_logged_and_counted(self):
        s = self.verified()
        cf = self.ny().cf
        s.advertisement("a", cf - 200_000_000, cf, 1, computed=self.ny())  # > 1e8: manipulation
        assert s.neighbors["a"].state is State.VERIFIED and len(s.neighbors["a"].anomalies) == 1
        assert s.events[-1]["reason"] == "manipulation"

    def test_no_anomaly_no_count(self):
        s = self.verified()
        s.advertisement("a", self.ny().cf, self.ny().cf, 1, computed=self.ny())
        assert not s.neighbors["a"].anomalies

    def test_explicit_delta_still_works_alongside(self):
        s = self.verified()
        cf = self.ny().cf
        s.advertisement("a", cf - 200_000_000, cf, 1, computed=self.ny(), anomaly_delta=900_000_000)
        assert s.neighbors["a"].state is State.PENALIZED

    def test_route_space_violations_count_towards_blocking(self):
        s = self.verified()
        cf = self.ny().cf
        s.advertisement("a", cf - 600_000_000, cf, 1, computed=self.ny())  # PENALIZED, one anomaly
        s.route_space_violation("a", 2)
        assert s.neighbors["a"].state is State.PENALIZED
        s.route_space_violation("a", 3)
        assert s.neighbors["a"].state is State.BLOCKED and s.events[-1]["new_state"] == "BLOCKED"

    def test_violations_older_than_a_day_do_not_count(self):
        s = self.verified()
        cf = self.ny().cf
        s.advertisement("a", cf - 600_000_000, cf, 0, computed=self.ny())
        s.route_space_violation("a", 86_400)
        s.route_space_violation("a", 86_401)
        assert s.neighbors["a"].state is State.PENALIZED  # the first anomaly has aged out

    def test_off_mode_ignores_everything(self):
        s = SunTzu(mode=Mode.OFF)
        s.establish("a", 1)
        s.route_space_violation("a", 0)
        assert s.advertisement("a", 1, self.ny().cf, 0, computed=self.ny()) == 1
        assert s.events == [] and not s.neighbors["a"].anomalies
