# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.acl8 (draft-thain-support8-00 Part IV)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab.acl8 import (
    ACL8,
    ANY,
    ACL8Error,
    Action,
    AccessList,
    DNSPolicy,
    Flow,
    auto_acl,
    parse_address,
    parse_rule,
)

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


RN = 1115169
WEB = (RN, ip("10.1.1.5"))
DB = (RN, ip("10.2.2.2"))
CLAIMS = {
    "ipv8:accept-ports": ["443", "80"],
    "ipv8:initiate-ports": ["5432"],
    "ipv8:initiate-destinations": ["db.internal"],
    "ipv8:program": "com.company.webserver",
    "ipv8:service": "WebServerService",
    "ipv8:acl-mode": "declared-only",
}
PROG = "com.company.webserver"
SERV = "WebServerService"


def tcp(src, dst, port, program=PROG, service=SERV) -> Flow:
    return Flow(src, dst, 6, port, program, service)


def classes(acl: ACL8) -> list[str]:
    return [e.cls for e in acl.events]


# --- Rule syntax (5.4) ----------------------------------------------------------------------------


class TestSyntax:
    def test_the_three_examples(self):
        name, everything = parse_rule(
            "access-list 10 deny ip 64500-0.0.0.0/0 any        ! everything from RN 64500"
        )
        assert name == "10" and everything.action is Action.DENY and everything.dst is ANY
        assert everything.matches(Flow((64500, ip("203.0.113.9")), WEB, 17))
        assert not everything.matches(Flow((64501, 1), WEB))
        _, ipv4 = parse_rule("deny ip 0-0.0.0.0/0 any")
        assert ipv4.matches(Flow((0, ip("8.8.8.8")), WEB)) and not ipv4.matches(Flow(WEB, WEB))
        _, clients = parse_rule("permit ip 222.*.*.*-0.0.0.0/0 127.10.10.*-0.0.0.0/0")
        assert clients.matches(Flow((ip("222.1.2.3"), 9), (ip("127.10.10.77"), 7)))
        assert not clients.matches(Flow((ip("222.1.2.3"), 9), (ip("127.10.11.77"), 7)))
        assert not clients.matches(Flow((RN, 9), (ip("127.10.10.77"), 7)))

    def test_plain_ipv4_is_rn_0(self):
        _, rule = parse_rule("permit udp 192.0.2.0/24 any eq 53")
        assert rule.matches(Flow((0, ip("192.0.2.9")), WEB, 17, 53))
        assert not rule.matches(Flow((64500, ip("192.0.2.9")), WEB, 17, 53))

    def test_wildcard_masks_on_the_la(self):
        _, rule = parse_rule("permit tcp 1115169-10.1.0.7 0.0.255.0 host 1115169-10.2.2.2 eq 5432")
        assert rule.matches(tcp((RN, ip("10.1.9.7")), DB, 5432))
        assert not rule.matches(tcp((RN, ip("10.1.9.8")), DB, 5432))  # a discontiguous mask
        assert not rule.matches(tcp((RN, ip("10.1.9.7")), (RN, ip("10.2.2.3")), 5432))
        assert not rule.matches(tcp((RN, ip("10.1.9.7")), DB, 5433))

    def test_bare_address_is_one_host(self):
        spec, used = parse_address(["1115169-10.1.1.5", "any"])
        assert (
            used == 1
            and spec.wildcard == 0
            and spec.matches(*WEB)
            and not spec.matches(RN, ip("10.1.1.6"))
        )
        spec, used = parse_address(["1115169-10.1.1.5", "db.int.example.com"])
        assert used == 1 and spec.wildcard == 0  # a name with three dots is not a mask
        with pytest.raises(ACL8Error, match="wildcard mask"):
            parse_address(["1115169-10.1.1.5", "0.0.0.256"])

    def test_host_with_plain_ipv4(self):
        _, rule = parse_rule("permit ip host 192.0.2.1 any")
        assert rule.matches(Flow((0, ip("192.0.2.1")), WEB))
        assert not rule.matches(Flow((0, ip("192.0.2.3")), WEB))
        _, rule = parse_rule("permit ip host 10.0.0.255 any")
        assert not rule.matches(Flow((0, ip("10.0.0.1")), WEB))  # the address is not its own mask

    def test_rn_wildcarded_as_a_whole(self):
        spec, used = parse_address(["*-10.0.0.0/8"])
        assert used == 1 and spec.rn is None and spec.matches(64500, ip("10.9.9.9"))

    @pytest.mark.parametrize(
        "text", ["0.0.*.*-0.0.0.0/0", "201.*.*.*-0.0.0.0/0", "64.*.*.*-0.0.0.0/0"]
    )
    def test_no_octet_wildcard_on_master_or_route_connect(self, text):
        with pytest.raises(ACL8Error, match="no structure"):
            parse_address([text])

    def test_protocols(self):
        _, icmp = parse_rule("permit icmp any any")
        assert icmp.matches(Flow(WEB, DB, 1)) and not icmp.matches(Flow(WEB, DB, 6))
        _, anything = parse_rule("permit ip any any")
        assert anything.matches(Flow(WEB, DB, 47))

    def test_program_and_service(self):
        _, rule = parse_rule(
            "permit tcp any host 1115169-10.1.1.5 eq 443 program com.company.webserver service WebServerService log"
        )
        assert rule.log and rule.program == PROG and rule.service == SERV
        assert rule.matches(tcp(DB, WEB, 443))
        assert not rule.matches(tcp(DB, WEB, 443, program="evil.exe"))
        assert not rule.matches(tcp(DB, WEB, 443, service="Other"))

    def test_dns_names(self):
        _, rule = parse_rule("permit tcp any host DB.Internal. eq 5432")
        assert rule.dst.name == "db.internal"
        assert not rule.matches(tcp(WEB, DB, 5432))
        assert rule.matches(tcp(WEB, DB, 5432), {"db.internal": [DB]})
        _, by_source = parse_rule("deny ip scanner.example any")
        assert by_source.src.name == "scanner.example"

    @pytest.mark.parametrize(
        ("line", "match"),
        [
            ("permit tcp any", "Incomplete"),
            ("allow ip any any", "permit or deny"),
            ("permit gre any any", "protocol"),
            ("permit tcp any any eq 70000", "port"),
            ("permit tcp any any eq", "needs a value"),
            ("permit ip any any eq 80", "tcp or udp"),
            ("permit ip any any bogus", "Unexpected"),
            ("permit ip any any host", "Unexpected"),
            ("permit ip any host", "host needs"),
            ("permit ip 64500-10.1.1.300 any", "Local Address"),
            ("permit ip 64500-10.0.0.0/33 any", "prefix"),
            ("permit ip 1.2.3-10.0.0.0/8 any", "Route Number"),
            ("permit ip 127.*.*-10.0.0.0/8 any", "four"),
            ("access-list", "needs a name"),
        ],
    )
    def test_malformed(self, line, match):
        with pytest.raises(ACL8Error, match=match):
            parse_rule(line)

    def test_missing_address(self):
        with pytest.raises(ACL8Error):
            parse_address([])

    def test_implicit_deny_and_comments(self):
        acl = AccessList.from_lines(
            "10", ["! the clients", "", "permit ip 222.*.*.*-0.0.0.0/0 any"]
        )
        assert len(acl.rules) == 1
        assert acl.evaluate(Flow((RN, 1), WEB)) is None
        assert acl.evaluate(Flow((ip("222.0.0.1"), 1), WEB)) is acl.rules[0]

    def test_first_match_wins(self):
        acl = AccessList.from_lines("10", ["deny ip 64500-0.0.0.0/0 any", "permit ip any any"])
        assert acl.evaluate(Flow((64500, 1), WEB)).action is Action.DENY
        assert acl.evaluate(Flow((64501, 1), WEB)).action is Action.PERMIT


# --- The auto-ACL (5.2) -------------------------------------------------------------------------------


class TestAutoACL:
    def test_declaration(self):
        acl = auto_acl(WEB, CLAIMS, authenticated=True)
        assert [r.text for r in acl.rules] == [
            "accept 443",
            "accept 80",
            "initiate 5432 to db.internal",
        ]
        assert all(r.program == PROG and r.service == SERV for r in acl.rules)

    def test_unauthenticated_gets_nothing(self):
        assert auto_acl(WEB, CLAIMS, authenticated=False).rules == []

    def test_initiate_without_destinations_means_any(self):
        acl = auto_acl(WEB, {"ipv8:initiate-ports": ["53"]}, authenticated=True)
        assert acl.rules[0].dst is ANY and acl.rules[0].program is None

    @pytest.mark.parametrize(
        "claims", [{"ipv8:accept-ports": "443"}, {"ipv8:accept-ports": ["https"]}]
    )
    def test_bad_claims(self, claims):
        with pytest.raises(ACL8Error):
            auto_acl(WEB, claims, authenticated=True)


# --- The enforcer: layers, loading, logging (5.2, 5.6) ------------------------------------------------


def loaded(lines=(), **kw) -> ACL8:
    acl = ACL8(**kw)
    assert acl.load(list(lines), device=WEB, claims=CLAIMS, authenticated=True)
    return acl


class TestEnforcement:
    def test_nothing_passes_until_loaded(self):
        acl = ACL8()
        v = acl.check(tcp(DB, WEB, 443))
        assert (v.action, v.layer) == (Action.DENY, 0) and "not loaded" in v.reason

    def test_failed_load_keeps_the_drop_and_reports(self):
        acl = ACL8()
        assert not acl.load(["permit gre any any"])
        assert not acl.loaded and acl.check(tcp(DB, WEB, 443)).action is Action.DENY
        assert classes(acl) == ["ERROR"]

    def test_load_without_a_device(self):
        acl = ACL8()
        assert acl.load(["permit ip any any"]) and acl.auto.rules == []

    def test_layer_2_permits_the_declaration(self):
        v = loaded().check(tcp(DB, WEB, 443))
        assert (v.action, v.layer, v.reason) == (Action.PERMIT, 2, "accept 443")

    def test_masquerading_process_is_blocked(self):
        acl = loaded()
        v = acl.check(tcp(DB, WEB, 443, program="evil.exe"))
        assert (v.action, v.layer) == (Action.DENY, 3)
        assert classes(acl) == ["SEC-ALERT"]

    def test_layer_1_overrides_layer_2_and_logs_the_conflict(self):
        acl = loaded(["deny tcp any any eq 80"])
        v = acl.check(tcp(DB, WEB, 80))
        assert (v.action, v.layer) == (Action.DENY, 1)
        assert acl.events[0].cls == "POLICY" and "accept 80" in acl.events[0].message
        assert len(acl.events) == 1  # no E3: the rule has no log keyword

    def test_no_conflict_event_when_layers_agree(self):
        acl = loaded(["permit tcp any any eq 443"])
        assert acl.check(tcp(DB, WEB, 443)).layer == 1 and acl.events == []

    def test_deny_with_log_is_an_e3_event(self):
        acl = loaded(["deny ip 64500-0.0.0.0/0 any log"])
        acl.check(Flow((64500, 1), WEB))
        assert classes(acl) == ["E3"]

    def test_layer_1_permit_beyond_the_declaration(self):
        acl = loaded(["permit tcp any any eq 22"])
        assert acl.check(tcp(DB, WEB, 22, program=None)).layer == 1

    def test_surge_of_denies_raises_one_sec_alert(self):
        acl = loaded(["deny ip 64500-0.0.0.0/0 any"], surge_threshold=3, surge_window_s=10)
        for t in (0, 1, 2, 3, 4):
            acl.check(Flow((64500, 1), WEB), now_s=t)
        assert classes(acl) == ["SEC-ALERT"] and "Surge" in acl.events[0].message
        for t in (30, 31, 32):  # the window drained, then a new surge
            acl.check(Flow((64500, 1), WEB), now_s=t)
        assert classes(acl) == ["SEC-ALERT", "SEC-ALERT"]

    def test_surge_window(self):
        acl = loaded(["deny ip 64500-0.0.0.0/0 any"], surge_threshold=3, surge_window_s=10)
        for t in (0, 11, 22):
            acl.check(Flow((64500, 1), WEB), now_s=t)
        assert acl.events == []

    def test_management_port_rules(self):
        acl = loaded(["permit ip any any"])
        with pytest.raises(ACL8Error, match="management interface"):
            acl.set_management_rules(["deny tcp any any eq 22"], via_management_interface=True)
        acl.set_management_rules(
            ["deny tcp any any eq 22 log", "permit tcp 1115169-10.9.0.0/16 any eq 830"],
            via_management_interface=False,
        )
        v = acl.check(tcp(DB, WEB, 22, program=None))
        assert (v.action, v.layer) == (Action.DENY, 1) and classes(acl) == [
            "E3"
        ]  # before the manual permit
        assert acl.check(tcp((RN, ip("10.9.1.1")), WEB, 830, program=None)).action is Action.PERMIT


# --- DNS names (5.4) and the DNS policy (5.5) ---------------------------------------------------------


class TestDNS:
    def test_names_resolved_refreshed_and_kept(self):
        answers = {"db.internal": ([DB], 300)}
        asked = []

        def resolver(name):
            asked.append(name)
            return answers.get(name)

        acl = ACL8(resolver=resolver)
        acl.load([], device=WEB, claims=CLAIMS, authenticated=True, now_s=0)
        assert asked == ["db.internal"]  # resolved at application
        assert acl.check(tcp(WEB, DB, 5432), now_s=1).action is Action.PERMIT
        acl.check(tcp(WEB, DB, 5432), now_s=299)
        assert asked == ["db.internal"]
        answers.clear()
        assert (
            acl.check(tcp(WEB, DB, 5432), now_s=301).action is Action.PERMIT
        )  # failed: last result kept
        assert classes(acl) == ["ERROR"] and asked == ["db.internal"] * 2
        acl.check(tcp(WEB, DB, 5432), now_s=360)
        assert len(asked) == 2  # retried every 60 s
        answers["db.internal"] = ([(RN, ip("10.2.2.3"))], 300)
        acl.check(tcp(WEB, DB, 5432), now_s=361)
        assert (
            acl.check(tcp(WEB, DB, 5432), now_s=362).action is Action.DENY
        )  # the refreshed answer

    def test_no_resolver(self):
        acl = loaded()
        assert acl.check(tcp(WEB, DB, 5432)).action is Action.DENY

    def test_strict_permits_only_flows_a_dns_answer_produced(self):
        acl = loaded(["permit ip any any"])
        acl.configure_dns_policy("dns-lookup mode strict")
        v = acl.check(tcp(WEB, DB, 5432))
        assert (v.action, v.layer) == (Action.DENY, 0) and "Policy_Strict" in v.reason
        acl.record_dns_answer(WEB, DB)
        assert acl.check(tcp(WEB, DB, 5432)).action is Action.PERMIT
        acl.mark_rpki_invalid(RN)
        assert "RPKI" in acl.check(tcp(WEB, DB, 5432)).reason

    def test_per_interface_override(self):
        acl = loaded(["permit ip any any"])
        assert acl.configure_dns_policy("dns-lookup mode strict", interface="wan0") == "ok"
        assert (
            acl.policy_for("wan0") is DNSPolicy.STRICT
            and acl.policy_for("eth0") is DNSPolicy.NORMAL
        )
        assert acl.check(tcp(WEB, DB, 1), interface="eth0").action is Action.PERMIT
        assert acl.check(tcp(WEB, DB, 1), interface="wan0").action is Action.DENY

    def test_whois_is_reserved(self):
        acl = ACL8()
        assert "reserved" in acl.configure_dns_policy("dns-lookup mode strict whois")
        assert acl.dns_policy is DNSPolicy.STRICT

    @pytest.mark.parametrize(
        "command",
        [
            "dns-lookup strict",
            "dns-lookup mode",
            "dns-lookup mode paranoid",
            "dns-lookup mode normal whois",
            "dns-lookup mode strict rpz",
        ],
    )
    def test_bad_dns_policy(self, command):
        with pytest.raises(ACL8Error):
            ACL8().configure_dns_policy(command)
