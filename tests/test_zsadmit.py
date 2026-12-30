# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.zsadmit (zoneserver-00 Sections 6, 8.3, 8.4, 9)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import ed25519, locator
from ipv8lab.errors import InvalidPacketError
from ipv8lab.oauth8 import Issuer, TokenError
from ipv8lab.zsadmit import (
    BEHAVIOUR,
    HOLDING_LEASE_S,
    OPTION_ACL8_ZONE,
    OPTION_CLASSLESS_ROUTES,
    OPTION_DNS,
    OPTION_MODE,
    OPTION_NTP,
    OPTION_RN,
    OPTION_ROUTER,
    AdmissionError,
    Mode,
    SegmentServer,
)
from ipv8lab.zspair import Kind, SyncChannel, ZSPair

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


SECRET = bytes(range(32))
ISSUER = Issuer("https://zs.example/oauth8", {"k1": ed25519.public_key(SECRET)})
RN = 64500
SUBNET = ipaddress.IPv4Network("10.10.10.0/24")
EVEN, ODD = ip("10.10.10.254"), ip("10.10.10.253")
HOLDING = locator.parse_rn("127.255.0.1")


def token(**changes) -> str:
    claims = {
        "sub": "alice",
        "aud": "zs.example",
        "exp": 5000,
        "iat": 0,
        "jti": "t-1",
        "ipv8:rn": ["64500"],
        "ipv8:device": "laptop-7",
        **changes,
    }
    return ISSUER.issue("k1", SECRET, {k: v for k, v in claims.items() if v is not None})


def server(**kw) -> SegmentServer:
    pair = kw.pop("pair", None) or ZSPair(SUBNET, RN, SyncChannel(True, True))
    return SegmentServer("Vlan10", SUBNET, RN, pair, ISSUER, "zs.example", **kw)


def admitted(s: SegmentServer, mac: str = "aa", now: float = 0, **claims) -> None:
    s.authenticate(mac, token(**claims), now, device="laptop-7")


# --- configuration -------------------------------------------------------------------------------------


class TestConfiguration:
    def test_holding_rn_in_127_255(self):
        with pytest.raises(AdmissionError, match="127.255"):
            server(holding_rn=locator.parse_rn("127.254.0.1"))
        with pytest.raises(AdmissionError, match="not a served"):
            server(served_rns=frozenset({HOLDING}))

    def test_primary_is_served(self):
        assert server(served_rns=frozenset({64501})).served_rns == {RN, 64501}


# --- holding (8.3 step 1, 6) ------------------------------------------------------------------------------


class TestHolding:
    def test_unauthenticated_host_is_held(self):
        s = server(acl8_zone="office")
        lease = s.request("aa", 0)
        assert lease.holding and lease.rn == HOLDING and lease.prefixlen == 32
        assert lease.expires_s == HOLDING_LEASE_S == 60
        assert lease.options[OPTION_RN] == "127.255.0.1" and lease.options[OPTION_MODE] == "guest"
        assert lease.la == ip("10.10.10.1")  # odd: the odd gateway is active
        assert lease.options[OPTION_CLASSLESS_ROUTES] == [
            ("10.10.10.253/32", 0),
            ("10.10.10.254/32", 0),
            ("0.0.0.0/0", ODD),
        ]
        assert (
            s.reachable("aa", "dns8")
            and s.reachable("aa", "authentication")
            and s.reachable("aa", "dhcp8")
        )
        assert not s.reachable("aa", "internet")
        assert not s.reachable("zz", "internet") and s.reachable("zz", "dhcp8")  # unknown hosts too

    def test_holding_lease_is_not_replicated_as_a_binding(self):
        s = server()
        s.request("aa", 0)
        assert s.pair.members["odd"].state[Kind.LEASE] == {}


# --- admission (8.3) --------------------------------------------------------------------------------------


class TestAdmission:
    def test_token_moves_the_host_at_the_next_renewal(self):
        s = server(acl8_zone="office")
        s.request("aa", 0)
        admitted(s)
        lease = s.request("aa", 10, name="alice-laptop.example")
        assert not lease.holding and lease.rn == RN and lease.prefixlen == 24
        o = lease.options
        assert (
            o[OPTION_RN] == "64500"
            and o[OPTION_MODE] == "normal"
            and o[OPTION_ACL8_ZONE] == "office"
        )
        assert o[OPTION_ROUTER] == s.pair.router_option(lease.la)
        assert o[OPTION_DNS] == o[OPTION_NTP] == [EVEN, ODD]
        assert OPTION_CLASSLESS_ROUTES not in o
        assert s.reachable("aa", "internet")
        assert "aa admitted to 64500 as alice" in s.events

    def test_lease_never_outlives_the_token(self):
        s = server()
        admitted(s, exp=1000)
        assert s.request("aa", 100).expires_s == 1000

    def test_long_token_gets_the_default_lease(self):
        s = server()
        admitted(s, exp=10**9)
        assert s.request("aa", 100).expires_s == 100 + 86400

    def test_expired_token_returns_the_host_to_holding(self):
        s = server()
        admitted(s, exp=1000)
        s.request("aa", 100)
        lease = s.request("aa", 1000)
        assert lease.holding and any("expired unrefreshed" in e for e in s.events)

    def test_token_mode_beats_the_interface_mode(self):
        s = server(mode=Mode.NORMAL)
        admitted(s, **{"ipv8:mode": "strict"})
        lease = s.request("aa", 1)
        assert lease.prefixlen == 32 and lease.options[OPTION_MODE] == "strict"
        assert lease.options[OPTION_CLASSLESS_ROUTES][-1] == (
            "0.0.0.0/0",
            lease.options[OPTION_ROUTER][0],
        )

    def test_interface_mode_when_the_token_has_none(self):
        s = server(mode=Mode.STRICT)
        admitted(s)
        assert s.request("aa", 1).prefixlen == 32

    def test_binds_to_the_first_rn(self):
        s = server(served_rns=frozenset({1115169}))
        admitted(s, **{"ipv8:rn": ["0.17.4.33", "64500"]})
        assert s.request("aa", 1).rn == 1115169

    def test_unserved_rn_refused(self):
        s = server()
        with pytest.raises(TokenError, match="not served"):
            admitted(s, **{"ipv8:rn": ["64500", "64501"]})
        assert s.request("aa", 1).holding

    def test_vlan_moved_before_the_renewal_where_the_switch_is_controlled(self):
        s = server(controls_switch=True)
        admitted(s, **{"ipv8:vlan": 30})
        assert s.port_vlan == {"aa": 30}
        t = server()
        admitted(t, **{"ipv8:vlan": 30})
        assert t.port_vlan == {}

    def test_auto_acl_claims(self):
        s = server()
        admitted(s, **{"ipv8:accept-ports": ["443"]})
        assert s.auto_acl_claims("aa")["ipv8:accept-ports"] == ["443"]
        assert s.auto_acl_claims("bb") == {}

    def test_session_replicated_to_the_pair(self):
        s = server()
        admitted(s)
        s.request("aa", 1, name="a.example")
        odd = s.pair.members["odd"].state
        assert (
            "t-1" in odd[Kind.SESSION]
            and "aa" in odd[Kind.LEASE]
            and "a.example" in odd[Kind.REGISTRATION]
        )

    def test_registration_records_the_client_as_seen(self):
        s = server()
        admitted(s)
        lease = s.request("aa", 1, client_as_seen="192.0.2.77", name="a.example")
        assert s.registrations["a.example"] == (RN, lease.la, "192.0.2.77")

    def test_member_down_cannot_admit(self):
        s = server()
        s.pair.fail("even")
        with pytest.raises(AdmissionError, match="down"):
            admitted(s)


# --- tokenless devices (8.3) ------------------------------------------------------------------------------


class TestTokenless:
    def test_stays_held_without_policy(self):
        s = server()
        assert s.request("printer", 0).holding

    def test_mac_authentication_bypass(self):
        s = server(mab={"printer": (RN, True), "camera": (RN, False)}, mode=Mode.NORMAL)
        assert s.request("printer", 0).options[OPTION_MODE] == "pnp"
        assert s.request("camera", 0).options[OPTION_MODE] == "normal"
        assert s.inform("printer", ip("10.10.10.9"))[OPTION_MODE] == "pnp"
        assert s.inform("camera", ip("10.10.10.9"))[OPTION_MODE] == "normal"

    def test_removed_from_policy_goes_back_to_holding(self):
        s = server(mab={"printer": (RN, True)})
        s.request("printer", 0)
        del s.mab["printer"]
        assert s.request("printer", 1).holding


# --- addresses (6) -------------------------------------------------------------------------------------------


class TestAddresses:
    def test_probe_before_offer(self):
        in_use = {ip("10.10.10.1"), ip("10.10.10.2")}
        s = server(probe=lambda rn, la: la in in_use)
        admitted(s)
        assert s.request("aa", 1).la == ip("10.10.10.3")

    def test_renewal_keeps_the_address_when_lower_ones_free_up(self):
        in_use = {ip("10.10.10.1"), ip("10.10.10.2")}
        s = server(probe=lambda rn, la: la in in_use)
        admitted(s)
        assert s.request("aa", 1).la == ip("10.10.10.3")
        in_use.clear()
        s.declined.clear()
        assert s.request("aa", 2).la == ip("10.10.10.3")

    def test_decline(self):
        s = server()
        admitted(s)
        first = s.request("aa", 1).la
        s.decline("aa")
        assert s.request("aa", 2).la != first and any("declined" in e for e in s.events)
        s.decline("zz")  # nothing leased: nothing to do

    def test_renewal_keeps_the_address_and_hosts_do_not_collide(self):
        s = server()
        admitted(s, "aa")
        s.authenticate("bb", token(jti="t-2", **{"ipv8:device": None}), 0)
        a, b = s.request("aa", 1), s.request("bb", 1)
        assert a.la != b.la and s.request("aa", 2).la == a.la

    def test_gateways_never_offered_and_pool_exhaustion(self):
        small = ipaddress.IPv4Network("10.0.0.0/30")  # .1 and .2 are the pair
        pair = ZSPair(small, RN, SyncChannel(True, True))
        s = SegmentServer("Vlan9", small, RN, pair, ISSUER, "zs.example")
        with pytest.raises(AdmissionError, match="No free address"):
            s.request("aa", 0)

    def test_inform_for_static_hosts(self):
        s = server()
        assert s.inform("static", ip("10.10.10.50"))[OPTION_RN] == "127.255.0.1"
        admitted(s, "static", **{"ipv8:mode": "strict"})
        o = s.inform("static", ip("10.10.10.50"))
        assert (
            o[OPTION_RN] == "64500"
            and o[OPTION_MODE] == "strict"
            and OPTION_CLASSLESS_ROUTES not in o
        )


# --- revocation (8.4) -------------------------------------------------------------------------------------------


class TestRevocation:
    def test_revocation_stops_traffic_at_once_and_holds_at_next_exchange(self):
        s = server()
        admitted(s)
        s.request("aa", 1)
        assert s.revoke("t-1")
        assert s.auto_acl_claims("aa") == {}
        assert s.request("aa", 2).holding
        assert any("revoked: back to holding" in e for e in s.events)
        with pytest.raises(TokenError, match="revoked"):
            admitted(s, now=3)

    def test_not_acknowledged_during_a_partition(self):
        s = server()
        s.pair.partition()
        assert not s.revoke("t-9")


# --- interface modes (9) ------------------------------------------------------------------------------------------


def test_mode_behaviour():
    assert BEHAVIOUR[Mode.NORMAL].peer_traffic == "segment" and BEHAVIOUR[Mode.NORMAL].lldp
    strict = BEHAVIOUR[Mode.STRICT]
    assert (strict.peer_traffic, strict.arp_answers, strict.lldp, strict.dns_authorisation) == (
        "via-zone-server",
        "gateways",
        False,
        True,
    )
    assert BEHAVIOUR[Mode.PNP].multicast_discovery and BEHAVIOUR[Mode.PNP].lldp
    assert BEHAVIOUR[Mode.GUEST].walled_garden
    assert not any(BEHAVIOUR[m].multicast_discovery for m in (Mode.NORMAL, Mode.STRICT, Mode.GUEST))


# --- Reduced MTU (support8 3.5) and DHCP snooping (zoneserver 6) ------------------------------


class TestMTUAndSnooping:
    def test_reduced_mtu_on_8_over_4_segments(self):
        s = server(over4_path_mtu=1500)
        admitted(s)
        assert s.request("aa", 1).options[26] == 1500 - 32  # shim and outer IPv4 header
        assert 26 not in server().request("bb", 0).options  # not advertised otherwise
        assert s.request("held", 0).options[26] == 1468  # holding leases too

    def test_path_too_small_is_refused(self):
        with pytest.raises(InvalidPacketError, match="cannot carry"):
            server(over4_path_mtu=40)

    def test_snooping_drops_rogue_server_messages(self):
        s = server(bridges=True)
        assert s.snoop("zone-server", "OFFER") and s.snoop("Gi1/0/7", "DISCOVER")
        assert (
            not s.snoop("Gi1/0/7", "offer")
            and not s.snoop("Gi1/0/7", "ACK")
            and not s.snoop("Gi1/0/7", "NAK")
        )
        assert s.events[-1] == "DHCP snooping dropped a NAK from Gi1/0/7 on Vlan10"
        assert s.config_warnings() == []

    def test_no_snooping_when_not_bridging_or_turned_off(self):
        assert server().snoop("Gi1/0/7", "OFFER")
        off = server(bridges=True, dhcp_snooping=False)
        assert off.snoop("Gi1/0/7", "OFFER") and "SHOULD be on" in off.config_warnings()[0]
