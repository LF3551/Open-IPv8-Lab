# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.route8 (draft-thain-support8-00 Part III)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import route8
from ipv8lab.route8 import Action, NextHop, Route, Route8, Route8Error, RNPattern

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def net(text: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(text)


RN = 1115169
OTHER = 64500
PRIVATE = ip("127.10.10.10")
SCOPED = ip("222.1.1.1")
RC = ip("201.0.251.244")
GW = NextHop(RN, ip("10.10.8.254"))


def route(pattern, prefix: str, protocol: str = "static", hops=(GW,), **kw) -> Route:
    p = pattern if isinstance(pattern, RNPattern) else RNPattern.parse(pattern)
    return Route(p, net(prefix), protocol, tuple(hops), **kw)


# --- VRF names, RDs, large community (4.3, 4.4, 4.10) -------------------------------------------


class TestNames:
    @pytest.mark.parametrize(
        ("rn", "name", "device"),
        [
            (ip("127.1.1.1"), "ipv8-127.1.1.1", "ipv8-7f01-0101"),
            (1115169, "ipv8-1115169", "ipv8-0011-0421"),
        ],
    )
    def test_vrf_names_from_section_4_4(self, rn, name, device):
        assert route8.vrf_name(rn) == name
        assert route8.vrf_device_name(rn) == device and len(device) == 14
        assert route8.parse_vrf_name(name) == route8.parse_vrf_name(device) == rn

    def test_two_spellings_are_one_vrf(self):
        assert (
            route8.parse_vrf_name("ipv8-0.17.4.33")
            == route8.parse_vrf_name("ipv8-1115169")
            == 1115169
        )

    @pytest.mark.parametrize("name", ["Mgmt-vrf", "ipv8-", "ipv8-zzz", "ipv8-1.2.3"])
    def test_other_vrfs(self, name):
        assert route8.parse_vrf_name(name) is None

    def test_device_name_validates(self):
        from ipv8lab.errors import IPv8LabError

        with pytest.raises(IPv8LabError):
            route8.vrf_device_name(2**32)

    def test_route_distinguisher_type_2(self):
        assert route8.route_distinguisher(RN) == "1115169:65535"
        rd = route8.route_distinguisher_bytes(RN)
        assert rd == bytes.fromhex("000200110421ffff") and len(rd) == 8
        assert route8.rn_from_route_distinguisher(rd) == RN
        with pytest.raises(Route8Error):
            route8.rn_from_route_distinguisher(bytes.fromhex("000000110421ffff"))
        with pytest.raises(Route8Error):
            route8.rn_from_route_distinguisher(bytes.fromhex("0002001104210001"))

    def test_asn_ibgp_path(self):
        assert route8.asn_ibgp_path(RN) == (4_288_888_888, 8, RN)
        assert route8.asn_ibgp_path_bytes(RN) == bytes.fromhex("ffa340380000000800110421")


# --- Wildcard RNs (4.9) -------------------------------------------------------------------------


class TestPatterns:
    def test_wildcards_for_private_scoped_and_rine(self):
        for text in ("127.10.*.*", "222.*.*.*", "200.12.*.7"):
            p = RNPattern.parse(text)
            assert p.is_wildcard and str(p) == text
        assert RNPattern.parse("127.10.*.*").matches(ip("127.10.3.4"))
        assert not RNPattern.parse("127.10.*.*").matches(ip("127.11.3.4"))
        assert RNPattern.parse("127.10.*.*").fixed == 2

    @pytest.mark.parametrize("text", ["0.0.*.*", "201.*.*.*", "64.*.*.*", "*.*.*.*"])
    def test_never_for_rns_carrying_an_as_number(self, text):
        with pytest.raises(Route8Error, match="no structure"):
            RNPattern.parse(text)

    @pytest.mark.parametrize("text", ["127.*.*", "127.300.*.*", "127.x.*.*"])
    def test_malformed(self, text):
        with pytest.raises(Route8Error):
            RNPattern.parse(text)

    def test_exact(self):
        p = RNPattern.parse("1115169")
        assert not p.is_wildcard and p.rn == RN and str(p) == "1115169" and RNPattern.parse(RN) == p
        with pytest.raises(Route8Error):
            _ = RNPattern.parse("127.*.*.*").rn


# --- Dispatch (4.2) ------------------------------------------------------------------------------


class TestDispatch:
    def test_order(self):
        r = Route8()
        r.add(route(OTHER, "192.0.2.0/24"))
        r.bind(1115172, "ipv8-1115172", "Vlan10")
        assert r.dispatch(ip("224.0.0.1"), OTHER, 1).action is Action.DROP
        assert r.dispatch(RN, ip("255.0.0.1"), 1).step == 0
        assert r.dispatch(RN, 0, ip("8.8.8.8")).action is Action.IPV4_MAIN
        d = r.dispatch(RN, 1115172, 1)
        assert (d.action, d.step, d.target) == (Action.TARGET, 2, "ipv8-1115172")
        d = r.dispatch(RN, OTHER, ip("192.0.2.9"))
        assert (d.action, d.step) == (Action.ROUTE, 3)
        assert r.counters["reserved_rn_drops"] == 2

    def test_rn_matched_exactly(self):
        r = Route8()
        r.add(route(OTHER, "192.0.2.0/24"))
        assert r.dispatch(RN, OTHER + 1, ip("192.0.2.9")).action is Action.DROP
        assert r.counters["no_route_drops"] == 1

    def test_longest_prefix_then_distance(self):
        r = Route8()
        wide = route(OTHER, "192.0.0.0/16")
        narrow = route(OTHER, "192.0.2.0/24", "ospf8")
        narrow_static = route(OTHER, "192.0.2.0/24", "static")
        for x in (wide, narrow, narrow_static):
            r.add(x)
        assert r.lookup(OTHER, ip("192.0.2.1")) is narrow_static  # distance 1 beats 110
        assert r.lookup(OTHER, ip("192.0.9.1")) is wide

    def test_default_routes_by_space(self):
        r = Route8()
        master_default = route(0, "0.0.0.0/0")
        r.add(master_default)
        assert r.dispatch(RN, OTHER, 1).route is master_default  # any other RN: the master's
        assert r.dispatch(RN, PRIVATE, 1).route is master_default  # private RNs live in the master
        assert r.dispatch(RN, SCOPED, 1).action is Action.DROP  # never the master's for a scoped RN
        assert r.dispatch(RN, RC, 1).action is Action.DROP
        scoped_default = route(SCOPED, "0.0.0.0/0", hops=(NextHop(SCOPED, 1),))
        r.add(scoped_default)
        assert r.dispatch(RN, SCOPED, 1).route is scoped_default

    def test_strict_has_no_route_of_last_resort(self):
        r = Route8(strict=True)
        r.add(route(0, "0.0.0.0/0"))
        assert r.dispatch(RN, OTHER, 1).action is Action.DROP

    def test_binding_one_rn_one_target(self):
        r = Route8()
        r.bind(RN, "ipv8-1115169", "Vlan10")
        r.bind(RN, "ipv8-1115169", "Vlan11")
        with pytest.raises(Route8Error, match="one RN has one target"):
            r.bind(RN, "other-vrf", "Vlan12")
        with pytest.raises(Route8Error):
            r.bind(ip("224.0.0.1"), "x", "Vlan1")
        r.unbind(RN, "Vlan10")
        assert RN in r.bindings  # still carried by Vlan11
        r.unbind(RN, "Vlan11")
        assert RN not in r.bindings


# --- Tables and spaces (4.3, 4.9) -------------------------------------------------------------------


class TestTables:
    def test_scoped_and_route_connect_get_their_own_table(self):
        r = Route8()
        r.add(route(SCOPED, "10.0.0.0/8", hops=(NextHop(SCOPED, 1),)))
        r.add(route(RC, "10.0.0.0/8", hops=(NextHop(RC, 1),)))
        r.add(route(PRIVATE, "10.0.0.0/8"))
        assert set(r.tables) == {SCOPED, RC}
        assert [x.pattern.rn for x in r.master] == [PRIVATE]  # private shares the master

    def test_table_freed_with_its_last_route(self):
        r = Route8()
        x = route(SCOPED, "10.0.0.0/8")
        r.add(x)
        r.remove(x)
        assert SCOPED not in r.tables

    def test_per_rn_table_by_choice_warns(self):
        r = Route8()
        r.per_rn_table(OTHER)
        assert OTHER in r.tables and "normal propagation" in r.warnings[0]
        r.add(route(OTHER, "192.0.2.0/24"))
        assert r.tables[OTHER] and not r.master
        assert r.lookup(OTHER, ip("192.0.2.1")) is r.tables[OTHER][0]
        with pytest.raises(Route8Error, match="master"):
            r.per_rn_table(PRIVATE)

    def test_routes_never_join_different_spaces(self):
        r = Route8()
        assert not r.add(route(SCOPED, "10.0.0.0/8"), from_rn=PRIVATE)
        assert r.add(route(ip("222.2.2.2"), "10.0.0.0/8"), from_rn=SCOPED)  # two scoped tables
        assert not r.add(route(ip("224.0.0.1"), "10.0.0.0/8"))
        assert r.counters["scope_violations"] == 2

    def test_wildcards(self):
        r = Route8()
        floor = route(ip("127.10.10.10"), "10.10.10.0/24")
        uplink = route("127.10.*.*", "0.0.0.0/0")
        r.add(floor)
        r.add(uplink)
        assert r.lookup(ip("127.10.10.10"), ip("10.10.10.5")) is floor
        assert r.lookup(ip("127.10.10.10"), ip("10.99.0.1")) is uplink  # the building's uplink
        assert r.lookup(ip("127.10.77.1"), ip("10.10.10.5")) is uplink
        assert r.lookup(ip("127.11.0.1"), ip("10.10.10.5")) is None

    def test_exact_before_longer_pattern_before_shorter(self):
        r = Route8()
        broad = route("127.*.*.*", "10.0.0.0/8")
        narrower = route("127.10.*.*", "10.0.0.0/8")
        exact = route(ip("127.10.1.1"), "10.0.0.0/8")
        for x in (broad, narrower, exact):
            r.add(x)
        assert r.lookup(ip("127.10.1.1"), ip("10.1.1.1")) is exact
        assert r.lookup(ip("127.10.2.2"), ip("10.1.1.1")) is narrower
        assert r.lookup(ip("127.99.2.2"), ip("10.1.1.1")) is broad

    def test_scoped_wildcard_reaches_every_matching_scoped_table(self):
        r = Route8()
        r.add(route("222.1.*.*", "0.0.0.0/0", hops=(NextHop(ip("222.1.0.1"), 1),)))
        assert r.dispatch(RN, ip("222.1.5.5"), 1).action is Action.ROUTE
        assert r.dispatch(RN, ip("222.2.5.5"), 1).action is Action.DROP
        assert not r.master and not r.tables


# --- RN resolution (4.5) ------------------------------------------------------------------------------


class TestResolution:
    def zs(self, rn):
        if rn == OTHER:
            return [NextHop(None, ip("198.51.100.7")), NextHop(None, ip("198.51.100.8"))], 300
        return None

    def test_dns_route_installed_as_8d(self):
        r = Route8(resolver=self.zs)
        d = r.dispatch(RN, OTHER, ip("10.0.0.1"), 0)
        assert (d.action, d.step, d.route.protocol, d.route.distance) == (
            Action.ROUTE,
            4,
            "dns",
            230,
        )
        assert [h.over4 for h in d.route.next_hops] == [True, True]  # equal ZS targets: equal cost
        assert r.dispatch(RN, OTHER, ip("10.0.0.1"), 10).step == 3  # now a route of the RN
        assert r.dispatch(RN, OTHER, ip("10.0.0.1"), 301).step == 4  # TTL expired: resolved again

    def test_learned_routes_replace_dns_routes(self):
        r = Route8(resolver=self.zs)
        r.dispatch(RN, OTHER, 1, 0)
        ibgp = route(OTHER, "0.0.0.0/0", "ibgp8")
        r.add(ibgp)
        assert r.lookup(OTHER, 1, 1) is ibgp  # distance 200 beats 230

    def test_failure_marking_and_retry(self):
        calls = []

        def resolver(rn):
            calls.append(rn)
            return None

        r = Route8(resolver=resolver)
        r.add(route(0, "0.0.0.0/0"))
        assert r.dispatch(RN, 77, 1, 0).step == 5  # to the default route
        r.dispatch(RN, 77, 1, 3)  # within 5 s: not asked again
        r.dispatch(RN, 77, 1, 5)  # every 5 s
        r.dispatch(RN, 77, 1, 61)
        assert calls == [77, 77, 77]

    def test_empty_answer_is_a_failure(self):
        r = Route8(resolver=lambda rn: ([], 300))
        assert r.dispatch(RN, 77, 1, 0).action is Action.DROP

    def test_private_and_scoped_not_resolved_unless_configured(self):
        asked = []
        r = Route8(resolver=lambda rn: asked.append(rn))
        r.dispatch(RN, PRIVATE, 1)
        r.dispatch(RN, SCOPED, 1)
        assert asked == []
        r.resolve_private_and_scoped = True
        r.dispatch(RN, PRIVATE, 1)
        assert asked == [PRIVATE]

    def test_hold_queue(self):
        r = Route8()
        assert all(r.hold(OTHER, bytes([i]), 0) for i in range(3))
        assert not r.hold(OTHER, b"4", 0)  # three per RN
        assert r.hold(OTHER, b"5", 3.5)  # the first three timed out
        assert r.release(OTHER, 4) == [b"5"]
        for rn in range(1024):  # Section 4.5: at most 1024 RNs wait at once
            assert r.hold(rn + 10, b"x", 0)
        assert not r.hold(99_999, b"x", 0)  # at most 1024 RNs wait at once


# --- Transit, duplicates, display, gateways ----------------------------------------------------------


class TestTransitAndSites:
    def test_trust_list(self):
        r = Route8(trust_lists={"Gi1/1": frozenset({RN})})
        assert r.accept_source("Gi1/1", RN) and r.accept_source("Gi1/2", OTHER)
        assert not r.accept_source("Gi1/1", OTHER) and r.counters["source_rn_trust_drops"] == 1

    def test_duplicate_address_across_sites_installs_neither(self):
        r = Route8()
        a = route(RN, "10.1.1.7/32", "ibgp8", hops=(NextHop(RN, ip("10.0.0.1")),))
        b = route(RN, "10.1.1.7/32", "ibgp8", hops=(NextHop(RN, ip("10.0.0.2")),))
        assert r.add(a)
        assert not r.add(b)
        assert r.lookup(RN, ip("10.1.1.7")) is None
        assert r.alarms == ["Duplicate address 1115169-10.1.1.7 across sites"]
        assert r.counters["duplicate_address_conflicts"] == 1

    def test_duplicate_in_a_per_rn_table(self):
        r = Route8()
        for hop in (1, 2):
            r.add(route(SCOPED, "10.1.1.7/32", "ibgp8", hops=(NextHop(SCOPED, hop),)))
        assert r.lookup(SCOPED, ip("10.1.1.7")) is None


def test_display_matches_section_4_13():
    r = Route8(
        resolver=lambda rn: ([NextHop(None, ip("198.51.100.7"))], 300) if rn == 64501 else None
    )
    r.add(Route(RNPattern.exact(RN), net("10.10.8.0/24"), "connected", interface="Gi1/1"))
    r.add(route(RN, "10.10.9.0/24", "ospf8", metric=2))
    r.add(
        route(OTHER, "192.0.2.0/24", "ebgp8", hops=(NextHop(None, ip("203.0.113.1"), over4=True),))
    )
    r.add(
        route(
            0,
            "0.0.0.0/0",
            hops=(
                NextHop(RN, ip("10.10.8.254"), label="even"),
                NextHop(RN, ip("10.10.8.253"), label="odd"),
            ),
        )
    )
    r.dispatch(RN, 64501, 1, 0)
    lines = r.display(0)
    assert "C    1115169-10.10.8.0/24 connected, Gi1/1" in lines
    assert "O8   1115169-10.10.9.0/24 [110/2] via 1115169-10.10.8.254" in lines
    assert "B8   64500-192.0.2.0/24 [20/0] via 203.0.113.1 (8-over-4)" in lines
    assert "8D   64501 [230/0] via 198.51.100.7 (8-over-4, from DNS)" in lines
    assert "S    0-0.0.0.0/0 [1/0] via 1115169-10.10.8.254 even" in lines
    assert (
        lines[lines.index("S    0-0.0.0.0/0 [1/0] via 1115169-10.10.8.254 even") + 1].strip()
        == "via 1115169-10.10.8.253 odd"
    )
    assert all("64501" not in line for line in r.display(301))  # expired 8D routes are not shown


def test_distances():
    assert route8.DISTANCE == {
        "connected": 0,
        "static": 1,
        "ebgp8": 20,
        "ospf8": 110,
        "isis8": 115,
        "ibgp8": 200,
        "dns": 230,
    }


@pytest.mark.parametrize(
    ("la", "active", "failover"), [("10.10.8.10", ".254", ".253"), ("10.10.8.11", ".253", ".254")]
)
def test_even_odd_gateways(la, active, failover):
    act, fail = route8.gateways_for(ip(la), net("10.10.8.0/24"))
    assert str(ipaddress.IPv4Address(act)).endswith(active) and str(
        ipaddress.IPv4Address(fail)
    ).endswith(failover)


def test_rn_specificity_comes_before_the_la_prefix():
    """Section 4.9: the exact RN, then the longest pattern, with the LA by longest prefix."""
    r = Route8()
    exact_short = route(ip("127.10.1.1"), "10.0.0.0/8")
    pattern_long = route("127.10.*.*", "10.1.0.0/16")
    r.add(exact_short)
    r.add(pattern_long)
    assert r.lookup(ip("127.10.1.1"), ip("10.1.2.3")) is exact_short


@pytest.mark.parametrize(
    ("subnet", "even", "odd"),
    [
        ("10.10.8.0/24", "10.10.8.254", "10.10.8.253"),
        ("10.0.0.0/16", "10.0.255.254", "10.0.255.253"),
        ("10.0.0.128/25", "10.0.0.254", "10.0.0.253"),
        ("10.0.0.0/25", "10.0.0.126", "10.0.0.125"),
        ("10.0.0.4/30", "10.0.0.6", "10.0.0.5"),
    ],
)
def test_gateway_pair_is_the_two_highest_hosts(subnet, even, odd):
    """zoneserver-00 Section 4.1: the higher is even, the lower odd, for any subnet size."""
    assert route8.gateway_pair(net(subnet)) == (ip(even), ip(odd))


@pytest.mark.parametrize("subnet", ["10.0.0.0/31", "10.0.0.1/32"])
def test_no_pair_in_a_31_or_32(subnet):
    with pytest.raises(Route8Error, match="one Zone Server"):
        route8.gateway_pair(net(subnet))
