# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.route_space_protection (draft-thain-ipv8-04 Section 10.3)."""

import ipaddress

import pytest

from ipv8lab.route_space_protection import (
    Action,
    Interface,
    RouteSpaceGuard,
    Session,
    SessionKind,
)

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly


def rn(dotted: str) -> int:
    return int(ipaddress.IPv4Address(dotted))


def la(dotted: str) -> int:
    return int(ipaddress.IPv4Address(dotted))


PRIVATE = rn("127.10.60.10")
RINE = rn("200.5.3.7")
ROUTE_CONNECT = rn("201.0.251.244")
SCOPED = rn("222.0.0.1")
SYSTEM_224 = rn("224.0.0.1")
BROADCAST = rn("255.255.255.255")

IBGP = Session("ibgp-core", SessionKind.IBGP8)
EBGP = Session("transit", SessionKind.EBGP8)
RINE_PEER = Session("rine-ix", SessionKind.EBGP8, rine_peer=True)
AGREED = Session(
    "bilateral", SessionKind.EBGP8, agreed_rns=frozenset({SCOPED, ROUTE_CONNECT, PRIVATE})
)
OUTSIDE = Interface("wan0", outside=True, public_address=True)


@pytest.fixture
def guard():
    return RouteSpaceGuard(router_id="zs-1")


class TestReceiveAdvertisement:
    def test_public_rn_is_accepted_everywhere(self, guard):
        for session in (IBGP, EBGP, RINE_PEER, AGREED):
            assert guard.receive_advertisement(64500, session).accepted
        assert guard.alerts == []

    def test_private_rejected_inter_as_but_fine_inside(self, guard):
        decision = guard.receive_advertisement(PRIVATE, EBGP)
        assert decision.action is Action.REJECT and decision.rule == "10.3"
        assert "inter-AS" in decision.reason
        assert guard.receive_advertisement(PRIVATE, IBGP).accepted

    def test_rine_only_from_rine_peers(self, guard):
        assert guard.receive_advertisement(RINE, EBGP).action is Action.REJECT
        assert guard.receive_advertisement(RINE, IBGP).action is Action.REJECT
        assert guard.receive_advertisement(RINE, RINE_PEER).accepted

    def test_scoped_only_where_agreed(self, guard):
        assert guard.receive_advertisement(SCOPED, EBGP).action is Action.REJECT
        assert guard.receive_advertisement(SCOPED, IBGP).action is Action.REJECT
        decision = guard.receive_advertisement(SCOPED, AGREED)
        assert decision.accepted and "never re-advertise" in decision.reason
        other_scoped = rn("222.9.9.9")
        assert guard.receive_advertisement(other_scoped, AGREED).action is Action.REJECT

    def test_route_connect_only_where_agreed(self, guard):
        assert guard.receive_advertisement(ROUTE_CONNECT, EBGP).action is Action.REJECT
        assert guard.receive_advertisement(ROUTE_CONNECT, AGREED).accepted

    @pytest.mark.parametrize("system", [SYSTEM_224, BROADCAST, rn("255.0.0.1")])
    def test_system_space_never_routed(self, guard, system):
        decision = guard.receive_advertisement(system, IBGP)
        assert decision.action is Action.REJECT and decision.rule == "4.2"

    def test_experimental_and_reserved_pools_are_public(self, guard):
        for value in (rn("223.0.0.1"), rn("110.0.0.1"), rn("225.0.0.1"), rn("100.0.0.1")):
            assert guard.receive_advertisement(value, EBGP).accepted

    def test_each_rejection_raises_one_alert(self, guard):
        guard.receive_advertisement(PRIVATE, EBGP)
        guard.receive_advertisement(RINE, EBGP)
        guard.receive_advertisement(64500, EBGP)
        alerts = guard.alerts
        assert len(alerts) == 2
        assert alerts[0].severity == "SEC-ALERT" and alerts[0].source == "zs-1"
        assert alerts[0].where == "session transit"
        assert alerts[0].to_dict()["rule"] == "10.3"
        assert guard.summary() == {"router_id": "zs-1", "alert_count": 2}
        assert guard.clear_alerts() == 2 and guard.alerts == []


class TestReadvertise:
    def test_scoped_never_to_another_session(self, guard):
        other = Session("other", SessionKind.IBGP8, agreed_rns=frozenset({SCOPED}))
        assert guard.readvertise(SCOPED, AGREED, other).action is Action.REJECT
        assert guard.readvertise(SCOPED, AGREED, AGREED).accepted

    def test_private_never_inter_as(self, guard):
        assert guard.readvertise(PRIVATE, IBGP, EBGP).action is Action.REJECT
        assert guard.readvertise(PRIVATE, IBGP, IBGP).accepted

    def test_route_connect_not_on_the_public_internet(self, guard):
        assert guard.readvertise(ROUTE_CONNECT, AGREED, EBGP).action is Action.REJECT
        assert guard.readvertise(ROUTE_CONNECT, AGREED, AGREED).accepted

    def test_system_and_public(self, guard):
        assert guard.readvertise(SYSTEM_224, IBGP, IBGP).action is Action.REJECT
        assert guard.readvertise(64500, IBGP, EBGP).accepted


class TestEgress:
    def test_public_traffic_leaves(self, guard):
        assert guard.egress((64500, la("203.0.113.1")), (0, la("8.8.8.8")), OUTSIDE).accepted

    @pytest.mark.parametrize("space_rn", [PRIVATE, SCOPED])
    def test_private_and_scoped_never_leave(self, guard, space_rn):
        for src, dst in (((space_rn, 1), (0, la("8.8.8.8"))), ((64500, 1), (space_rn, 2))):
            decision = guard.egress(src, dst, OUTSIDE)
            assert decision.action is Action.DROP
            assert "MUST NOT leave" in decision.reason

    @pytest.mark.parametrize("address", ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1"])
    def test_rfc1918_in_rn_zero_never_leaves(self, guard, address):
        assert guard.egress((0, la(address)), (0, la("8.8.8.8")), OUTSIDE).action is Action.DROP
        assert guard.egress((0, la("8.8.8.8")), (0, la(address)), OUTSIDE).action is Action.DROP

    @pytest.mark.parametrize("address", ["172.15.255.255", "172.32.0.0", "11.0.0.1", "192.169.0.1"])
    def test_just_outside_rfc1918_is_fine(self, guard, address):
        assert guard.egress((0, la(address)), (0, la("8.8.8.8")), OUTSIDE).accepted

    def test_rfc1918_la_in_a_public_rn_is_fine(self, guard):
        # The RFC 1918 rule applies "in Route Number 0"; a public RN with a 10.x LA is a public address.
        assert guard.egress((64500, la("10.0.0.1")), (0, la("8.8.8.8")), OUTSIDE).accepted

    def test_only_declared_outside_interfaces_with_public_address(self, guard):
        inside = Interface("lan0")
        outside_private = Interface("wan1", outside=True, public_address=False)
        for interface in (inside, outside_private):
            assert guard.egress((PRIVATE, 1), (0, la("10.0.0.1")), interface).accepted

    def test_operator_override(self, guard):
        override = Interface("wan0", outside=True, public_address=True, allow_private=True)
        assert guard.egress((PRIVATE, 1), (0, la("10.0.0.1")), override).accepted

    def test_system_rn_dropped_on_any_interface(self, guard):
        override = Interface("lan0", allow_private=True)
        assert guard.egress((SYSTEM_224, 1), (0, 2), override).action is Action.DROP
        assert guard.egress((0, 1), (BROADCAST, 2), override).action is Action.DROP


class TestZoneServer:
    def test_8over4_to_private_or_scoped_only_when_agreed(self, guard):
        assert guard.accept_8over4(PRIVATE, EBGP).action is Action.DROP
        assert guard.accept_8over4(SCOPED, EBGP).action is Action.DROP
        assert guard.accept_8over4(PRIVATE, AGREED).accepted
        assert guard.accept_8over4(SCOPED, AGREED).accepted

    def test_8over4_to_public_and_system(self, guard):
        assert guard.accept_8over4(64500, EBGP).accepted
        assert guard.accept_8over4(ROUTE_CONNECT, EBGP).accepted
        assert guard.accept_8over4(BROADCAST, AGREED).action is Action.DROP

    def test_private_source_translation(self):
        assert RouteSpaceGuard.needs_source_translation(PRIVATE, EBGP)
        assert not RouteSpaceGuard.needs_source_translation(PRIVATE, AGREED)
        assert not RouteSpaceGuard.needs_source_translation(64500, EBGP)
        assert not RouteSpaceGuard.needs_source_translation(SCOPED, EBGP)

    def test_decision_to_dict(self, guard):
        data = guard.accept_8over4(PRIVATE, EBGP).to_dict()
        assert (
            data["action"] == "drop"
            and data["rule"] == "10.3"
            and data["alert"]["severity"] == "SEC-ALERT"
        )
        assert guard.accept_8over4(64500, EBGP).to_dict()["alert"] is None


# --- CLI ------------------------------------------------------------------------------

import json  # noqa: E402

from typer.testing import CliRunner  # noqa: E402

from ipv8lab.cli.main import app  # noqa: E402

runner = CliRunner()


def cli(*args: str):
    return runner.invoke(app, list(args), terminal_width=200)


def cli_json(*args: str) -> dict:
    result = cli(*args, "--json")
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


class TestSpaceprotCLI:
    def test_adv(self):
        assert cli_json("spaceprot", "adv", "127.10.60.10", "--kind", "ebgp8")["action"] == "reject"
        assert cli_json("spaceprot", "adv", "127.10.60.10", "--kind", "ibgp8")["action"] == "accept"
        assert cli_json("spaceprot", "adv", "200.5.3.7", "--rine-peer")["action"] == "accept"
        data = cli_json(
            "spaceprot", "adv", "222.0.0.1", "--agreed", "222.0.0.1", "--agreed", "201.0.0.1"
        )
        assert data["action"] == "accept" and data["route_space"] == "scoped"
        assert cli_json("spaceprot", "adv", "64500")["route_space"] == "public"
        text = cli("spaceprot", "adv", "127.1.1.1")
        assert (
            "REJECT" in text.output and "Section 10.3" in text.output and "SEC-ALERT" in text.output
        )

    def test_readv(self):
        args = ("spaceprot", "readv", "222.0.0.1", "--learned-on", "a", "--to")
        assert cli_json(*args, "b")["action"] == "reject"
        assert cli_json(*args, "a")["action"] == "accept"
        assert (
            cli_json(
                "spaceprot",
                "readv",
                "127.0.0.1",
                "--learned-on",
                "a",
                "--to",
                "b",
                "--to-kind",
                "ibgp8",
            )["action"]
            == "accept"
        )
        assert (
            cli_json(
                "spaceprot",
                "readv",
                "201.0.0.1",
                "--learned-on",
                "a",
                "--to",
                "b",
                "--to-agreed",
                "201.0.0.1",
            )["action"]
            == "accept"
        )
        assert (
            "ACCEPT" in cli("spaceprot", "readv", "64500", "--learned-on", "a", "--to", "b").output
        )

    def test_egress(self):
        assert cli_json("spaceprot", "egress", "0-10.1.2.3", "0-8.8.8.8")["action"] == "drop"
        assert (
            cli_json("spaceprot", "egress", "0-10.1.2.3", "0-8.8.8.8", "--inside")["action"]
            == "accept"
        )
        assert (
            cli_json("spaceprot", "egress", "0-10.1.2.3", "0-8.8.8.8", "--private-address")[
                "action"
            ]
            == "accept"
        )
        assert (
            cli_json("spaceprot", "egress", "127.1.1.1-10.0.0.1", "0-8.8.8.8", "--allow-private")[
                "action"
            ]
            == "accept"
        )
        assert (
            cli_json("spaceprot", "egress", "64500-203.0.113.1", "0-8.8.8.8")["action"] == "accept"
        )
        assert cli("spaceprot", "egress", "bad", "0-8.8.8.8").exit_code == 1

    def test_over4_and_xlate(self):
        assert cli_json("spaceprot", "over4", "127.1.1.1")["action"] == "drop"
        assert (
            cli_json("spaceprot", "over4", "127.1.1.1", "--agreed", "127.1.1.1")["action"]
            == "accept"
        )
        assert cli_json("spaceprot", "xlate", "127.1.1.1")["translate"] is True
        assert (
            cli_json("spaceprot", "xlate", "127.1.1.1", "--agreed", "127.1.1.1")["translate"]
            is False
        )
        assert "TRANSLATE" in cli("spaceprot", "xlate", "127.1.1.1").output
        assert "NO TRANSLATION" in cli("spaceprot", "xlate", "64500").output

    @pytest.mark.parametrize("bad", ["4294967296", "1.2.3", "-5", "abc"])
    def test_bad_rn(self, bad):
        result = cli("spaceprot", "adv", bad)
        assert result.exit_code in (1, 2)
        if result.exit_code == 1:
            assert "Error" in result.output


class TestDraft04InOldFilters:
    def test_rineprot_bgp8(self):
        assert (
            cli_json("rineprot", "bgp8", "200.5.3.7-10.0.0.0", "--draft", "04")["action"]
            == "reject"
        )
        assert (
            cli_json("rineprot", "bgp8", "200.5.3.7-10.0.0.0", "--draft", "04", "--rine-peer")[
                "action"
            ]
            == "accept"
        )
        # -04 no longer treats 100.x as RINE; -02 still does
        assert (
            cli_json("rineprot", "bgp8", "100.0.0.1-10.0.0.0", "--draft", "04")["action"]
            == "accept"
        )
        assert cli_json("rineprot", "bgp8", "100.0.0.1.10.0.0.0")["action"] == "drop"
        assert "REJECT" in cli("rineprot", "bgp8", "200.5.3.7-10.0.0.0", "--draft", "04").output

    def test_ilinkprot_bgp8(self):
        assert (
            cli_json("ilinkprot", "bgp8", "222.0.0.1-10.0.0.0", "--draft", "04")["action"]
            == "reject"
        )
        assert (
            cli_json(
                "ilinkprot", "bgp8", "222.0.0.1-10.0.0.0", "--draft", "04", "--agreed", "222.0.0.1"
            )["action"]
            == "accept"
        )
        # -02 looked at 222 in the Local Address; -04 looks at the RN
        assert (
            cli_json("ilinkprot", "bgp8", "64500-222.1.1.0", "--draft", "04")["action"] == "accept"
        )
        assert cli_json("ilinkprot", "bgp8", "64500.222.1.1.0")["action"] == "drop"

    def test_errors(self):
        assert cli("rineprot", "bgp8", "nonsense", "--draft", "04").exit_code == 1
        assert (
            cli(
                "ilinkprot", "bgp8", "222.0.0.1-10.0.0.0", "--draft", "04", "--agreed", "x.y"
            ).exit_code
            == 1
        )

    def test_ilinkprot_text_output(self):
        result = cli("ilinkprot", "bgp8", "222.0.0.1-10.0.0.0", "--draft", "04")
        assert "REJECT: 222.0.0.1-10.0.0.0" in result.output


class TestOldFilterCommands:
    """init / check / alerts / status of the -02 filters, which had no CLI tests."""

    @pytest.mark.parametrize("group", ["rineprot", "ilinkprot"])
    def test_init_status_and_alerts(self, group):
        assert "border-7" in cli(group, "init", "--router-id", "border-7").output
        assert cli_json(group, "init", "--router-id", "border-7")["router_id"] == "border-7"
        bad = "100.0.0.1.10.0.0.0" if group == "rineprot" else "64500.222.1.1.0"
        text = cli(group, "bgp8", bad)
        assert "DROP" in text.output
        listing = "alerts" if group == "rineprot" else "traps"
        assert cli(group, listing).exit_code == 0
        listed = json.loads(cli(group, listing, "--json").output)
        assert len(listed) >= 1
        status = cli(group, "status")
        assert status.exit_code == 0
        assert cli_json(group, "status")["router_id"] == "border-7"

    def test_rineprot_check(self):
        assert (
            cli_json("rineprot", "check", "100.0.0.1.10.0.0.1", "--iface-type", "peering")["action"]
            == "accept"
        )
        assert "DROP" in cli("rineprot", "check", "100.0.0.1.10.0.0.1").output

    def test_ilinkprot_packet(self):
        assert cli_json("ilinkprot", "packet", "64500.222.1.1.1")["action"] in ("accept", "drop")
        assert cli("ilinkprot", "packet", "64500.10.1.1.1").exit_code == 0

    @pytest.mark.parametrize(
        ("group", "listing", "empty"),
        [("rineprot", "alerts", "No alerts."), ("ilinkprot", "traps", "No traps.")],
    )
    def test_empty_listing_after_init(self, group, listing, empty):
        cli(group, "init")
        assert empty in cli(group, listing).output

    def test_ilinkprot_packet_text(self):
        result = cli("ilinkprot", "packet", "64500.222.1.1.1", "--interface", "wan0")
        assert result.exit_code == 0
        assert "DROP: 0.0.251.244.222.1.1.1" in result.output
        assert "Section 19.4" in result.output
