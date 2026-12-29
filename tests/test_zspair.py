# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.zspair (draft-thain-zoneserver-00 Section 4, 8.4, 12.3)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import arp8
from ipv8lab.zspair import BEFORE_USE, Kind, PairError, Status, SyncChannel, ZSPair

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


RN = 64500
GOOD = SyncChannel(authenticated=True, encrypted=True)
EVEN_GW, ODD_GW = ip("10.10.10.254"), ip("10.10.10.253")


def pair(subnet: str = "10.10.10.0/24") -> ZSPair:
    return ZSPair(ipaddress.IPv4Network(subnet), RN, GOOD)


def host(la: str, port: int = 40000) -> tuple[int, int, int]:
    return (RN, ip(la), port)


SERVER = (64501, ip("198.51.100.20"), 443)


# --- 4.1 ---------------------------------------------------------------------------------------------


class TestAddressing:
    def test_gateways_and_router_option(self):
        p = pair()
        assert (p.members["even"].gateway, p.members["odd"].gateway) == (EVEN_GW, ODD_GW)
        assert p.router_option(ip("10.10.10.20")) == [EVEN_GW, ODD_GW]
        assert p.router_option(ip("10.10.10.21")) == [ODD_GW, EVEN_GW]

    def test_other_subnet_sizes(self):
        p = pair("10.10.0.0/16")
        assert p.members["even"].gateway == ip("10.10.255.254") and p.members["odd"].gateway == ip(
            "10.10.255.253"
        )

    @pytest.mark.parametrize("subnet", ["10.0.0.0/31", "10.0.0.1/32"])
    def test_one_zone_server_for_a_31_or_32(self, subnet):
        p = pair(subnet)
        assert p.single and list(p.members) == ["even"]
        assert p.router_option(ip("10.0.0.0")) == [
            int(ipaddress.IPv4Network(subnet).broadcast_address)
        ]
        assert p.owners("odd") == [p.members["even"]]

    @pytest.mark.parametrize(
        ("channel", "match"),
        [
            (SyncChannel(False, True), "authenticated"),
            (SyncChannel(True, False), "encrypted"),
            (SyncChannel(True, True, routed_beyond_pair=True), "routed beyond"),
            (SyncChannel(True, True, used_for_inter_site=True), "BGP over tunnels"),
        ],
    )
    def test_sync_channel(self, channel, match):
        with pytest.raises(PairError, match=match):
            ZSPair(ipaddress.IPv4Network("10.10.10.0/24"), RN, channel)


# --- 4.2 -------------------------------------------------------------------------------------------------


class TestActiveActive:
    def test_both_forward_by_parity(self):
        p = pair()
        assert p.forwarder(17, host("10.10.10.20"), SERVER).parity == "even"
        assert p.forwarder(17, host("10.10.10.21"), SERVER).parity == "odd"

    def test_tcp_keeps_its_parity_for_life(self):
        p = pair()
        flow = (host("10.10.10.20"), SERVER)
        assert p.forwarder(6, *flow).parity == "even"
        p.fail("even")
        assert p.forwarder(6, *flow).parity == "odd"  # carried by the survivor
        p.recover("even")
        p.synchronise("even")
        assert p.forwarder(6, *flow).parity == "even"
        p.close_tcp(*flow)
        p.close_tcp(*flow)  # closing twice is harmless

    def test_tcp_established_on_the_survivor_stays_there(self):
        p = pair()
        p.fail("even")
        flow = (host("10.10.10.20"), SERVER)
        assert p.forwarder(6, *flow).parity == "odd"
        p.recover("even")
        p.synchronise("even")
        assert p.forwarder(6, *flow).parity == "odd"  # the path chosen at establishment
        assert p.forwarder(17, *flow).parity == "even"  # UDP follows the host's parity
        p.close_tcp(*flow)
        assert p.forwarder(6, *flow).parity == "even"  # a new connection

    def test_bad_parity(self):
        with pytest.raises(PairError):
            pair().owners("both")

    def test_failover_announces_the_failed_gateway(self):
        p = pair()
        sent = p.fail("odd")
        even = p.members["even"]
        assert sent == arp8.announce(even.mac, RN, ODD_GW)  # gratuitous ARP8 and ARP
        assert [x.is_arp8 for x in sent] == [True, False]
        assert p.owners("odd") == [even] and p.owners("even") == [even]
        assert p.answers_arp_for(ODD_GW) is even and p.answers_arp_for(EVEN_GW) is even
        assert p.answers_arp_for(ip("10.10.10.1")) is None
        assert p.forwarder(17, host("10.10.10.21"), SERVER) is even

    def test_returning_member_waits_for_synchronisation(self):
        p = pair()
        p.fail("odd")
        p.recover("odd")
        assert p.members["odd"].status is Status.SYNCING
        assert p.owners("odd") == [p.members["even"]]
        sent = p.synchronise("odd")
        assert p.owners("odd") == [p.members["odd"]] and sent == arp8.announce(
            p.members["odd"].mac, RN, ODD_GW
        )

    def test_recover_and_synchronise_preconditions(self):
        p = pair()
        with pytest.raises(PairError, match="not down"):
            p.recover("even")
        with pytest.raises(PairError, match="neither"):
            p.synchronise("even")
        p.fail("even")
        p.recover("even")
        p.partition()
        with pytest.raises(PairError, match="broken"):
            p.synchronise("even")

    def test_both_down(self):
        p = pair()
        p.fail("even")
        assert p.fail("odd") == [] and "Both members down" in p.events
        assert p.owners("even") == [] and p.forwarder(17, host("10.10.10.20"), SERVER) is None
        assert p.answers_arp_for(EVEN_GW) is None

    def test_single_zone_server_failure(self):
        p = pair("10.0.0.0/31")
        assert p.fail("even") == [] and "no Zone Server" in p.events[0]

    def test_partition_both_take_both_parities(self):
        p = pair()
        p.partition()
        assert p.owners("even") == [p.members["even"], p.members["odd"]]
        assert p.owners("odd") == [p.members["odd"], p.members["even"]]


# --- 4.3 ----------------------------------------------------------------------------------------------------


class TestSynchronisation:
    def test_replicated_before_use(self):
        p = pair()
        out = p.commit("even", Kind.LEASE, "10.10.10.20", "aa:bb")
        assert out.ok and out.replicated and out.acknowledged
        assert p.members["odd"].state[Kind.LEASE] == {"10.10.10.20": "aa:bb"}

    def test_before_use_kinds(self):
        assert BEFORE_USE == {
            Kind.LEASE,
            Kind.REGISTRATION,
            Kind.HANDLE,
            Kind.SESSION,
            Kind.REVOCATION,
        }

    def test_peer_unreachable_goes_on_alone(self):
        p = pair()
        p.fail("odd")
        out = p.commit("even", Kind.HANDLE, "198.18.0.1", "64501-198.51.100.20")
        assert out.ok and not out.replicated and out.reason == "peer unreachable"
        assert p.members["even"].pending == [(Kind.HANDLE, "198.18.0.1", "64501-198.51.100.20")]
        p.recover("odd")
        p.synchronise("odd")
        assert p.members["odd"].state[Kind.HANDLE] == {"198.18.0.1": "64501-198.51.100.20"}
        assert p.members["even"].pending == []

    def test_a_member_not_up_cannot_commit(self):
        p = pair()
        p.fail("odd")
        out = p.commit("odd", Kind.LEASE, "x", 1)
        assert not out.ok and "down" in out.reason

    def test_xlate8_entries_in_batches(self):
        p = pair()
        out = p.commit("even", Kind.XLATE8, "flow-1", 1)
        assert out.ok and not out.replicated and out.reason == "batched"
        assert p.members["odd"].state[Kind.XLATE8] == {}
        assert p.flush("even") == 1 and p.members["odd"].state[Kind.XLATE8] == {"flow-1": 1}
        assert p.flush("even") == 0

    def test_unflushed_entries_are_lost_on_failure(self):
        p = pair()
        p.commit("even", Kind.XLATE8, "flow-1", 1)
        p.fail("even")
        assert p.members["even"].batch == [] and p.members["odd"].state[Kind.XLATE8] == {}

    def test_flush_needs_the_peer(self):
        p = pair()
        p.commit("even", Kind.XLATE8, "flow-1", 1)
        p.partition()
        assert p.flush("even") == 0 and p.members["even"].batch

    def test_replicates_to_a_syncing_peer(self):
        p = pair()
        p.fail("odd")
        p.recover("odd")
        assert p.commit("even", Kind.LEASE, "a", 1).replicated

    def test_single_zone_server_needs_no_peer(self):
        p = pair("10.0.0.0/31")
        out = p.commit("even", Kind.REVOCATION, "jti-1", True)
        assert out.ok and out.acknowledged and p.members["even"].pending == []

    def test_partition_keeps_bindings_and_reports_conflicts(self):
        p = pair()
        p.commit("even", Kind.LEASE, "10.10.10.20", "aa")
        p.partition()
        p.commit("even", Kind.LEASE, "10.10.10.30", "cc")
        p.commit("odd", Kind.LEASE, "10.10.10.30", "dd")
        p.commit("odd", Kind.LEASE, "10.10.10.31", "ee")
        assert p.heal() == ["dhcp8-lease 10.10.10.30"]
        even, odd = p.members["even"].state[Kind.LEASE], p.members["odd"].state[Kind.LEASE]
        assert even["10.10.10.30"] == "cc" and odd["10.10.10.30"] == "dd"  # nobody is renumbered
        assert even["10.10.10.31"] == odd["10.10.10.31"] == "ee" and odd["10.10.10.20"] == "aa"
        assert "Conflict after partition: dhcp8-lease 10.10.10.30" in p.events
        assert p.members["even"].pending == p.members["odd"].pending == []

    def test_heal_single(self):
        p = pair("10.0.0.0/31")
        p.partition()
        assert p.heal() == [] and p.link_up


# --- 8.4: revocation -------------------------------------------------------------------------------------------


class TestRevocation:
    def test_acknowledged_when_both_hold_it(self):
        p = pair()
        out = p.revoke("odd", "jti-1")
        assert out.acknowledged and p.refused("even", "jti-1") and p.refused("odd", "jti-1")
        assert p.events[-1] == "Token jti-1 revoked"

    def test_not_acknowledged_until_the_peer_holds_it(self):
        p = pair()
        p.partition()
        out = p.revoke("even", "jti-2")
        assert not out.acknowledged and p.refused("even", "jti-2") and not p.refused("odd", "jti-2")
        assert p.events[-1].endswith("awaiting the pair member")
        p.heal()
        assert p.refused("odd", "jti-2")
        assert "Token jti-2 revocation acknowledged: both members hold it" in p.events

    def test_a_revocation_only_the_returning_member_holds_is_kept(self):
        p = pair()
        p.partition()
        p.revoke("odd", "jti-3")
        p.link_up = True
        p.fail("odd")
        p.recover("odd")
        p.synchronise("odd")
        assert p.refused("even", "jti-3") and p.refused("odd", "jti-3")
        assert "Token jti-3 revocation acknowledged: both members hold it" in p.events

    def test_other_kinds_acknowledged_even_without_the_peer(self):
        p = pair()
        p.partition()
        assert p.commit("even", Kind.LEASE, "a", 1).acknowledged


# --- 12.3: upgrades ---------------------------------------------------------------------------------------------


class TestUpgrade:
    def test_one_member_at_a_time(self):
        p = pair()
        p.commit("even", Kind.XLATE8, "flow-1", 1)
        sent = p.begin_upgrade("even")
        assert p.members["odd"].state[Kind.XLATE8] == {
            "flow-1": 1
        }  # nothing lost on a planned handover
        assert sent == arp8.announce(p.members["odd"].mac, RN, EVEN_GW)
        assert p.owners("even") == [p.members["odd"]]
        with pytest.raises(PairError, match="one member at a time"):
            p.begin_upgrade("odd")
        p.synchronise("even")
        assert p.owners("even") == [p.members["even"]]

    def test_single_cannot_hand_over(self):
        with pytest.raises(PairError, match="single"):
            pair("10.0.0.0/31").begin_upgrade("even")
