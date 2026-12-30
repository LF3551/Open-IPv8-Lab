# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""The -04 command groups, and the notices of the groups that run -02 models."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from ipv8lab import draft
from ipv8lab.cli.main import app

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, list(args))


@pytest.fixture(autouse=True)
def _on_04(monkeypatch):
    monkeypatch.setenv("IPV8LAB_DRAFT", "04")
    draft.set_current("04")


class TestRoute8:
    def test_vrf(self):
        out = run("route8", "vrf", "1115169").output
        assert "ipv8-1115169" in out and "ipv8-0011-0421" in out and "1115169:65535" in out
        assert "4288888888:8:1115169" in out
        data = json.loads(run("route8", "vrf", "0.17.4.33", "--json").output)
        assert data["route_number"] == "1115169" and data["rd_bytes"] == "000200110421ffff"

    def test_vrf_bad_rn(self):
        assert run("route8", "vrf", "1.2.3").exit_code == 2

    def test_gateways(self):
        out = run("route8", "gateways", "10.0.0.0/16", "--la", "10.0.3.7").output
        assert "Even gateway    10.0.255.254" in out and "active 10.0.255.253" in out
        assert run("route8", "gateways", "10.0.0.0/31").exit_code == 2

    def test_demo(self):
        out = run("route8", "demo").output
        for text in (
            "step 0: drop",
            "step 1: ipv4-main",
            "step 2: target",
            "step 3: route",
            "step 4: route",
            "step 5: drop",
        ):
            assert text in out
        assert "8D   64501 [230/0] via 198.51.100.7 (8-over-4, from DNS)" in out


class TestACL8:
    def test_parse(self):
        out = run(
            "acl8",
            "parse",
            "access-list 20 permit tcp any host 1115169-10.2.2.2 eq 443 program com.x log",
        ).output
        assert (
            "List      20" in out
            and "Port      443" in out
            and "Program   com.x" in out
            and "NetLog8 E3" in out
        )
        assert run("acl8", "parse", "allow ip any any").exit_code == 2
        assert (
            "DNS name db.internal"
            in run("acl8", "parse", "permit tcp any host db.internal eq 5432").output
        )

    def test_check_layers(self, tmp_path):
        deny = run(
            "acl8",
            "check",
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "1115169-10.1.1.5",
            "--rule",
            "deny ip 64500-0.0.0.0/0 any log",
            "--port",
            "443",
        )
        assert "DENY by Layer 1 (manual)" in deny.output and "E3:" in deny.output
        claims = tmp_path / "claims.json"
        claims.write_text(json.dumps({"ipv8:accept-ports": ["443"], "ipv8:program": "web"}))
        common = [
            "--src",
            "64501-10.0.0.1",
            "--dst",
            "1115169-10.1.1.5",
            "--port",
            "443",
            "--claims",
            str(claims),
            "--device",
            "1115169-10.1.1.5",
        ]
        assert "PERMIT by Layer 2" in run("acl8", "check", *common, "--program", "web").output
        assert "DENY by Layer 3" in run("acl8", "check", *common, "--program", "evil").output
        rules = tmp_path / "rules.txt"
        rules.write_text("permit udp any any eq 53\n")
        assert (
            "PERMIT by Layer 1"
            in run(
                "acl8",
                "check",
                "--src",
                "10.0.0.1",
                "--dst",
                "8.8.8.8",
                "--rules",
                str(rules),
                "--proto",
                "udp",
                "--port",
                "53",
            ).output
        )

    def test_check_errors(self):
        assert run("acl8", "check", "--src", "x", "--dst", "1-1.1.1.1").exit_code == 2
        assert (
            run(
                "acl8", "check", "--src", "1-1.1.1.1", "--dst", "1-1.1.1.1", "--proto", "gre"
            ).exit_code
            == 2
        )
        bad = run(
            "acl8",
            "check",
            "--src",
            "1-1.1.1.1",
            "--dst",
            "1-1.1.1.1",
            "--rule",
            "permit gre any any",
        )
        assert bad.exit_code == 1 and "failed to load" in bad.output

    def test_demo(self):
        out = run("acl8", "demo").output
        assert (
            "another program on port 443       DENY    layer 3" in out
            and "declared web service              PERMIT  layer 2" in out
        )


class TestPseudowire:
    def test_convert_and_check(self, tmp_path):
        a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
        a.write_text("interface Vlan100\n xconnect 1115169-10.1.1.2 100 encapsulation ipv8\n")
        b.write_text("interface Vlan200\n xconnect 1115169-10.1.1.1 100 encapsulation ipv8\n")
        c.write_text("interface Vlan200\n xconnect 1115169-10.1.1.1 101 encapsulation ipv8\n")
        assert "interface pseudowire0100" in run("pseudowire", "convert", str(a)).output
        down = run("pseudowire", "check", str(a), str(b))
        assert down.exit_code == 1 and "no encrypted tunnel" in down.output
        assert (
            "UP, VC 100, MTU 9000"
            in run("pseudowire", "check", str(a), str(b), "--tunnel-up").output
        )
        assert "VC ID mismatch" in run("pseudowire", "check", str(a), str(c), "--tunnel-up").output
        small = run("pseudowire", "check", str(a), str(b), "--tunnel-up", "--path-mtu", "1500")
        assert "scaled back" in small.output

    def test_errors(self, tmp_path):
        bad = tmp_path / "bad"
        bad.write_text("router bgp 1\n")
        assert run("pseudowire", "convert", str(bad)).exit_code == 1
        assert run("pseudowire", "convert", str(tmp_path / "missing")).exit_code == 1
        empty = tmp_path / "empty"
        empty.write_text("")
        a = tmp_path / "a"
        a.write_text("interface Vlan100\n xconnect 10.0.0.2 7 encapsulation ipv8 no encrypt\n")
        assert "the peer has no pseudowire" in run("pseudowire", "check", str(a), str(empty)).output


class TestTrust:
    def test_verify_update_rollback_status(self, tmp_path):
        v1, v2 = tmp_path / "v1.json", tmp_path / "v2.json"
        v1.write_text(json.dumps({"arin": "ta-1", "ripe": "ta-2"}))
        v2.write_text(json.dumps({"arin": "ta-1b"}))
        assert "No trust state installed." in run("trust", "status").output
        assert "+ arin: ta-1" in run("trust", "verify", "rpki", str(v1)).output
        assert (
            "version 1 installed by alice"
            in run("trust", "update", "rpki", str(v1), "--operator", "alice").output
        )
        assert "No change." in run("trust", "verify", "rpki", str(v1)).output
        run("trust", "update", "rpki", str(v2), "--operator", "bob")
        assert "rpki: version 2, 1 entries; retained: 1" in run("trust", "status").output
        assert (
            "replayed as version 3"
            in run("trust", "rollback", "rpki", "1", "--operator", "carol").output
        )
        assert run("trust", "rollback", "rpki", "9", "--operator", "carol").exit_code == 1
        assert "no trust state installed" in run("trust", "status", "rine").output

    def test_errors(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("[1, 2]")
        assert run("trust", "verify", "rpki", str(bad)).exit_code == 2
        assert run("trust", "verify", "rpki", str(tmp_path / "none.json")).exit_code == 2
        good = tmp_path / "g.json"
        good.write_text("{}")
        assert run("trust", "update", "rpki", str(good), "--operator", "").exit_code == 2

    def test_stale_warning_is_shown(self, tmp_path, monkeypatch):
        import time as _time

        from ipv8lab.cli import trust_cli

        v1 = tmp_path / "v1.json"
        v1.write_text("{}")
        run("trust", "update", "rpki", str(v1), "--operator", "alice")
        later = _time.time() + 8 * 86_400
        monkeypatch.setattr(trust_cli.time, "time", lambda: later)
        assert "not refreshed for 8.0 days" in run("trust", "status", "rpki").output


class TestZS:
    def test_xlate8(self):
        out = run("zs", "xlate8").output
        assert (
            "4-to-8 then 8-to-8" in out
            and "127.9.9.9-10.0.0.7:443" in out
            and "203.0.113.1:5000" in out
        )

    def test_pair(self):
        out = run("zs", "pair").output
        assert "odd parity now forwarded by: even" in out and "odd parity forwarded by odd" in out

    def test_token(self):
        assert "ADMITTED: alice bound to Route Number 64500" in run("zs", "token").output
        refused = run("zs", "token", "--rn", "64501")
        assert refused.exit_code == 1 and "not served" in refused.output

    def test_tunnel_key(self):
        assert "Fingerprint  SHA256:" in run("zs", "tunnel-key").output

    def test_config_check(self, tmp_path):
        bad = tmp_path / "z.cfg"
        bad.write_text(
            "interface Vlan30\n ip address 64500-10.1.0.1/24\n ip address 64501-10.2.0.1/24\n"
        )
        out = run("zs", "config-check", str(bad))
        assert out.exit_code == 1 and "REJECT: Vlan30: two Primary" in out.output
        good = tmp_path / "ok.cfg"
        good.write_text(
            "interface Gi1\n leg anycast\ninterface Gi2\n leg native\ninterface Gi0\n leg management\n vrf forwarding Mgmt-vrf\n"
        )
        ok = run("zs", "config-check", str(good))
        assert ok.exit_code == 0 and "may be committed" in ok.output and "anycast Gi1" in ok.output
        assert run("zs", "config-check", str(tmp_path / "missing")).exit_code == 1


class TestBGP8x:
    def test_cf(self):
        out = run(
            "bgp8x",
            "cf",
            "--rtt-us",
            "8000",
            "--loss",
            "0.01",
            "--cwnd",
            "95",
            "--days",
            "180",
            "--gbps",
            "100",
            "--economic",
            "-50000",
            "--km",
            "600",
        ).output
        assert "CF          2,148,184,448" in out
        data = json.loads(run("bgp8x", "cf", "--rtt-us", "1000", "--km", "600", "--json").output)
        assert data["implausible"] is True
        assert "CF-ANOMALY" in run("bgp8x", "cf", "--rtt-us", "1000", "--km", "600").output
        assert run("bgp8x", "cf", "--rtt-us", "1", "--gbps", "0").exit_code == 2

    def test_suntzu(self):
        out = run("bgp8x", "suntzu-demo").output
        assert "VERIFIED -> PENALIZED (anomaly" in out and "BLOCKED" in out
        warn = run("bgp8x", "suntzu-demo", "--mode", "warn").output
        assert "rejected" not in warn
        assert run("bgp8x", "suntzu-demo", "--mode", "inherit").exit_code == 2


class TestBGP8PartI:
    def test_encode(self):
        assert (
            "000101000200110421ffff0a0a08" in run("bgp8", "encode", "1115169-10.10.8.0/24").output
        )
        assert (
            "800e1122b8" in run("bgp8", "encode", "1115169-10.10.8.0/24", "--form", "native").output
        )
        assert (
            "c0200cffa34038"
            in run("bgp8", "encode", "1115169-10.10.8.0/24", "--form", "community").output
        )
        data = json.loads(run("bgp8", "encode", "64500-192.0.2.0/24", "--json").output)
        assert data["form"] == "vpnv4"
        assert run("bgp8", "encode", "127.1.1.1-10.0.0.0/8", "--form", "community").exit_code == 2
        assert run("bgp8", "encode", "1-10.0.0.0/8", "--form", "gre").exit_code == 2
        assert run("bgp8", "encode", "1.2.3-10.0.0.0/8").exit_code == 2

    def test_rov(self):
        args = ["bgp8", "rov", "1115169-10.10.8.0/24"]
        assert "invalid" in run(*args, "64666", "--roa", "1115169-10.10.0.0/16,24,64500").output
        assert "valid" in run(*args, "64500", "--roa", "1115169-10.10.0.0/16,24,64500").output
        assert "not-found" in run(*args, "64500").output
        assert run(*args, "1", "--roa", "nonsense").exit_code == 2

    def test_no_notice_for_part_i_but_for_the_02_selection(self):
        assert "[draft-04]" not in run("bgp8", "encode", "64500-192.0.2.0/24").output


@pytest.mark.parametrize(
    ("args", "replacement"),
    [
        (["zone", "status"], "ipv8lab zs"),
        (["xlate8", "status"], "ipv8lab zs xlate8"),
        (["xlate8lb", "status"], "ipv8lab zs pair"),
        (["bgp8", "status"], "bgp8x"),
        (["cf", "status"], "ipv8lab bgp8x cf"),
        (["route", "simulate", "--config", "examples/two_asn_demo.yaml"], "ipv8lab route8"),
        (["rineprot", "status"], "ipv8lab spaceprot"),
        (["ilinkprot", "status"], "ipv8lab spaceprot"),
        (["vpc", "status"], None),
    ],
)
def test_02_model_groups_say_so_under_04(args, replacement, capsys, monkeypatch):
    from ipv8lab import deprecation

    monkeypatch.setattr(deprecation, "_printed", set())
    if args[-1] == "--help":
        args = args[:-1]
    result = run(*args)
    text = result.output + capsys.readouterr().err
    assert "[draft-04]" in text, text
    if replacement:
        assert replacement in text


def test_no_notice_under_02(monkeypatch, capsys):
    monkeypatch.setenv("IPV8LAB_DRAFT", "02")
    draft.set_current("02")
    result = runner.invoke(app, ["--draft", "02", "zone", "status"])
    assert "[draft-04]" not in result.output + capsys.readouterr().err
