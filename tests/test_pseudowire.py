# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.pseudowire (support8-00 Section 4.6)."""

from __future__ import annotations

import ipaddress
import struct

import pytest
from scapy.contrib.mpls import MPLS

from ipv8lab import locator, pseudowire, shim
from ipv8lab.pseudowire import (
    Encapsulation,
    EoIPv8Receiver,
    Pseudowire,
    PseudowireError,
    agree,
    parse,
    render,
)

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


# The three examples of Section 4.6, verbatim.
EXAMPLE = """interface Vlan100
 ! the VC-ID must match
 xconnect 1115169-10.1.1.2 100 encapsulation ipv8
interface pseudowire0100
 encapsulation ipv8
 ! the VC-ID must match
 neighbor 1115169-10.1.1.2 100
l2vpn xconnect context vc0100
 member Vlan100
 member pseudowire0100
interface GigabitEthernet1/2
 ! the VC-ID must match
 xconnect 203.0.113.9 200 encapsulation mpls
"""

CLASSIC = """interface Vlan100
 xconnect 1115169-10.1.1.2 100 encapsulation ipv8
"""

IOS_XE = """interface pseudowire0100
 encapsulation ipv8
 neighbor 1115169-10.1.1.2 100
l2vpn xconnect context vc0100
 member Vlan100
 member pseudowire0100
"""


def pw(**kw) -> Pseudowire:
    kw.setdefault("name", "pseudowire0100")
    kw.setdefault("encapsulation", Encapsulation.IPV8)
    kw.setdefault("peer", (1115169, ip("10.1.1.2")))
    kw.setdefault("vc_id", 100)
    return Pseudowire(**kw)


def mpls(local: int, remote: int, **kw) -> Pseudowire:
    return pw(
        encapsulation=Encapsulation.MPLS,
        peer=(None, ip("203.0.113.9")),
        local_label=local,
        remote_label=remote,
        **kw,
    )


class TestConfiguration:
    def test_classic_and_ios_xe_are_the_same_pseudowire(self):
        a, b = parse(CLASSIC), parse(IOS_XE)
        pa, pb = a.pseudowires["pseudowire0100"], b.pseudowires["pseudowire0100"]
        assert (pa.peer, pa.vc_id, pa.encapsulation) == (pb.peer, pb.vc_id, pb.encapsulation)
        assert (
            a.contexts["vc0100"].members
            == b.contexts["vc0100"].members
            == ["Vlan100", "pseudowire0100"]
        )
        assert (
            pa.converted_from == "xconnect 1115169-10.1.1.2 100 encapsulation ipv8"
            and pb.converted_from is None
        )

    def test_running_configuration_keeps_the_ios_xe_form(self):
        out = render(parse(CLASSIC))
        assert out.splitlines() == [
            "! converted from: xconnect 1115169-10.1.1.2 100 encapsulation ipv8",
            "interface pseudowire0100",
            " encapsulation ipv8",
            " ! the VC-ID must match",
            " neighbor 1115169-10.1.1.2 100",
            " mtu 9000",
            "!",
            "l2vpn xconnect context vc0100",
            " member Vlan100",
            " member pseudowire0100",
            "!",
        ]
        again = parse(out)
        assert again.pseudowires["pseudowire0100"].peer == (1115169, ip("10.1.1.2"))

    def test_the_section_examples(self):
        """Section 4.6 shows the classic and IOS-XE forms as alternatives, then an mpls one-liner."""
        classic, ios_xe, mpls_line = (
            EXAMPLE.split("interface pseudowire0100")[0],
            "interface pseudowire0100"
            + EXAMPLE.split("interface pseudowire0100")[1].split("interface GigabitEthernet1/2")[0],
            "interface GigabitEthernet1/2" + EXAMPLE.split("interface GigabitEthernet1/2")[1],
        )
        assert parse(classic).pseudowires["pseudowire0100"].encrypt  # ipv8: encrypted by default
        assert parse(ios_xe).contexts["vc0100"].members == ["Vlan100", "pseudowire0100"]
        cfg = parse(mpls_line)
        mp = cfg.pseudowires["pseudowire0200"]
        assert (
            mp.encapsulation is Encapsulation.MPLS
            and mp.peer == (None, ip("203.0.113.9"))
            and not mp.encrypt
        )
        assert cfg.contexts["vc0200"].members == ["GigabitEthernet1/2", "pseudowire0200"]

    def test_both_forms_of_one_vc_together_are_refused(self):
        with pytest.raises(PseudowireError, match="already configured"):
            parse(EXAMPLE)
        with pytest.raises(PseudowireError, match="already configured"):
            parse(IOS_XE + CLASSIC)

    def test_options(self):
        cfg = parse(
            "interface pseudowire0007\n encapsulation ipv8\n neighbor 201.0.0.7-10.9.9.9 7\n mtu 1500\n no encrypt\n cookie 0a0b0c0d\n mtu-mismatch ignore\n"
            "interface pseudowire0008\n encapsulation mpls\n neighbor 198.51.100.8 8\n label local 1000 remote 2000\n control-word\n encrypt\n"
            "interface Gi1\n xconnect 192.0.2.9 9 encapsulation ipv8 no encrypt\n"
        )
        a, b = cfg.pseudowires["pseudowire0007"], cfg.pseudowires["pseudowire0008"]
        assert a.peer[0] == locator.parse_rn("201.0.0.7")  # a Route Connect RN for the peer
        assert (a.mtu, a.encrypt, a.cookie, a.mtu_override) == (
            1500,
            False,
            bytes.fromhex("0a0b0c0d"),
            True,
        )
        assert (b.local_label, b.remote_label, b.control_word, b.encrypt) == (
            1000,
            2000,
            True,
            False,
        )
        assert not cfg.pseudowires["pseudowire0009"].encrypt
        out = render(cfg)
        assert (
            " no encrypt" in out
            and " label local 1000 remote 2000" in out
            and " control-word" in out
        )

    @pytest.mark.parametrize(
        ("text", "match"),
        [
            ("router bgp 1", "Unknown statement"),
            (" encapsulation ipv8", "outside a block"),
            ("interface Gi1\n ip helper 1", "Unknown interface statement"),
            ("l2vpn xconnect context c\n bridge x", "Unknown context statement"),
            ("interface pseudowire0001\n encapsulation gre", "Unknown pseudowire statement"),
            ("interface pseudowire0001\n cookie zz", "hex"),
            ("interface pseudowire0001\n encapsulation ipv8", "needs encapsulation and neighbor"),
            (
                "interface pseudowire0001\n encapsulation ipv8\n neighbor 1.2.3-10.0.0.1 1",
                "Bad peer",
            ),
            ("interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.300 1", "Bad peer"),
            ("interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.1 0", "VC ID"),
            ("interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.1 1\n mtu 63", "MTU"),
            (
                "interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.1 1\n mtu 9217",
                "MTU",
            ),
            (
                "interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.1 1\n cookie 0a0b",
                "cookie",
            ),
            (
                "interface pseudowire0001\n encapsulation ipv8\n neighbor 10.0.0.1 1\n control-word",
                "EoMPLS",
            ),
            (
                "interface pseudowire0001\n encapsulation mpls\n neighbor 10.0.0.1 1\n label local 15 remote 20",
                "labels",
            ),
            ("l2vpn xconnect context c\n member pseudowire0099", "no pseudowire0099"),
            (
                "interface Gi1\n ip address 10.0.0.1/24\n xconnect 10.0.0.2 5 encapsulation ipv8",
                "no Layer 3",
            ),
            (
                "interface Gi1\n xconnect 10.0.0.2 5 encapsulation ipv8\ninterface Gi2\n xconnect 10.0.0.3 5 encapsulation ipv8",
                "already",
            ),
        ],
    )
    def test_refused(self, text, match):
        with pytest.raises(PseudowireError, match=match):
            parse(text)

    def test_duplicate_context_and_plain_interface_lines(self):
        with pytest.raises(PseudowireError, match="Context c is already"):
            parse("l2vpn xconnect context c\nl2vpn xconnect context c\n")
        cfg = parse(
            "interface Gi1\n description to the PE\n mtu 9216\n shutdown\n xconnect 10.0.0.2 5 encapsulation ipv8\n"
        )
        assert "pseudowire0005" in cfg.pseudowires

    @pytest.mark.parametrize("mtu", [64, 9216])
    def test_mtu_range_bounds_accepted(self, mtu):
        assert pw(mtu=mtu).mtu == mtu

    def test_errors_name_the_line(self):
        with pytest.raises(PseudowireError, match="line 2"):
            parse("interface Gi1\n ip helper 1")

    def test_peer_rendering(self):
        assert pseudowire.render_peer((None, ip("192.0.2.1"))) == "192.0.2.1"
        assert pseudowire.render_peer((1115169, ip("10.1.1.2"))) == "1115169-10.1.1.2"


class TestAgreement:
    def test_up_when_vc_id_mtu_and_tunnel_agree(self):
        s = agree(pw(), pw(), tunnel_up=True)
        assert s.up and s.mtu == 9000 and s.reasons == ()

    def test_vc_id_mismatch_is_reported(self):
        s = agree(pw(), pw(vc_id=101), tunnel_up=True)
        assert (
            not s.up and s.reasons == ("VC ID mismatch: 100 here, 101 at the peer",) and s.mtu == 0
        )

    def test_attachment_circuits_need_not_match(self):
        a = parse("interface Vlan103\n xconnect 10.0.0.2 7 encapsulation ipv8 no encrypt\n")
        b = parse("interface Vlan203\n xconnect 10.0.0.1 7 encapsulation ipv8 no encrypt\n")
        assert agree(a.pseudowires["pseudowire0007"], b.pseudowires["pseudowire0007"]).up

    def test_mtu_mismatch_and_override(self):
        assert agree(pw(mtu=1500), pw(), tunnel_up=True).reasons == (
            "MTU mismatch: 1500 here, 9000 at the peer",
        )
        assert not agree(
            pw(mtu=1500, mtu_override=True), pw(), tunnel_up=True
        ).up  # each end decides its side
        both = agree(pw(mtu=1500, mtu_override=True), pw(mtu_override=True), tunnel_up=True)
        assert both.up and both.mtu == 1500

    def test_encrypted_by_default_and_down_without_a_tunnel(self):
        s = agree(pw(), pw())
        assert not s.up and "no encrypted tunnel" in s.reasons[0]
        assert agree(pw(encrypt=False), pw(encrypt=False)).up  # no encrypt carries it bare
        assert "one end only" in agree(pw(encrypt=False), pw(), tunnel_up=True).reasons[0]

    def test_encapsulation_mismatch(self):
        assert "encapsulation mismatch" in agree(pw(), mpls(100, 200)).reasons[0]

    def test_mpls_static_labels_and_control_word(self):
        assert agree(mpls(100, 200), mpls(200, 100)).up  # never needs the tunnel
        assert agree(mpls(100, 200), mpls(100, 200)).reasons == ("static label mismatch",)
        missing = Pseudowire("p", Encapsulation.MPLS, (None, 1), 100)
        assert "static labels missing" in agree(missing, missing).reasons[0]
        cw = agree(mpls(100, 200, control_word=True), mpls(200, 100))
        assert not cw.up and "pass no traffic" in cw.reasons[0]
        assert agree(mpls(100, 200, control_word=True), mpls(200, 100, control_word=True)).up

    def test_path_too_small_is_scaled_back_with_a_warning(self):
        a = pw(encrypt=False)
        need = 9000 + pseudowire.overhead(a)
        assert agree(a, a, path_mtu=need).warnings == ()
        s = agree(a, a, path_mtu=need - 1)
        assert s.up and s.mtu == 8999 and "scaled back" in s.warnings[0]

    def test_overheads(self):
        assert pseudowire.overhead(pw()) == 12 + 20 + 4 + 14
        assert pseudowire.overhead(pw(), over4=True) == 12 + 20 + 20 + 4 + 14
        assert pseudowire.overhead(pw(cookie=bytes(8))) == 12 + 20 + 4 + 8 + 14
        assert pseudowire.overhead(mpls(100, 200)) == 4 + 14
        assert pseudowire.overhead(mpls(100, 200, control_word=True)) == 4 + 4 + 14


FRAME = bytes.fromhex("ffffffffffff 020000000001 0800") + b"payload"


class TestEoIPv8:
    def test_layout(self):
        p = pw(cookie=bytes.fromhex("0a0b0c0d"))
        data = pseudowire.eoipv8_encode(p, (1115169, ip("10.1.1.1")), FRAME)
        packet = shim.receive(data)
        assert (packet.shim.source_rn, packet.shim.destination_rn) == (1115169, 1115169)
        assert packet.header.protocol == 115 and packet.header.destination == ip("10.1.1.2")
        body = packet.ipv4[packet.header.header_length :]
        assert (
            body[:4] == struct.pack("!I", 100)
            and body[4:8] == bytes.fromhex("0a0b0c0d")
            and body[8:] == FRAME
        )

    def test_receive_selects_by_session_and_checks_the_cookie(self):
        p = pw(cookie=bytes.fromhex("0a0b0c0d"))
        rx = EoIPv8Receiver({100: p})
        got = rx.receive(pseudowire.eoipv8_encode(p, (1115169, ip("10.1.1.1")), FRAME))
        assert got == (p, FRAME)
        blind = pw(cookie=bytes.fromhex("deadbeef"))
        assert rx.receive(pseudowire.eoipv8_encode(blind, (1115169, 1), FRAME)) is None
        assert rx.receive(pseudowire.eoipv8_encode(pw(vc_id=7), (1115169, 1), FRAME)) is None
        assert rx.drops == 2

    def test_ipv4_peer_is_rn_0(self):
        data = pseudowire.eoipv8_encode(pw(peer=(None, ip("192.0.2.9"))), (1115169, 1), FRAME)
        assert shim.receive(data).shim.destination_rn == 0

    def test_errors(self):
        with pytest.raises(PseudowireError, match="Not an ipv8"):
            pseudowire.eoipv8_encode(mpls(100, 200), (1, 1), FRAME)
        other = shim.build((1, 1), (2, 2), b"x", protocol=17)
        with pytest.raises(PseudowireError, match="Not an L2TPv3"):
            EoIPv8Receiver({}).receive(other)
        short = shim.build((1, 1), (2, 2), b"ab", protocol=115)
        with pytest.raises(PseudowireError, match="Truncated"):
            EoIPv8Receiver({}).receive(short)


class TestEoMPLS:
    def test_label_checked_by_scapy(self):
        data = pseudowire.eompls_encode(mpls(100, 200), FRAME)
        parsed = MPLS(data)
        assert (parsed.label, parsed.s, parsed.ttl) == (200, 1, 255) and bytes(
            parsed.payload
        ) == FRAME

    def test_round_trip_with_and_without_control_word(self):
        here, there = mpls(100, 200), mpls(200, 100)
        assert pseudowire.eompls_decode(there, pseudowire.eompls_encode(here, FRAME)) == FRAME
        here_cw, there_cw = mpls(100, 200, control_word=True), mpls(200, 100, control_word=True)
        data = pseudowire.eompls_encode(here_cw, FRAME)
        assert data[4:8] == bytes(4) and pseudowire.eompls_decode(there_cw, data) == FRAME

    def test_errors(self):
        with pytest.raises(PseudowireError, match="static labels"):
            pseudowire.eompls_encode(pw(), FRAME)
        with pytest.raises(PseudowireError, match="Truncated"):
            pseudowire.eompls_decode(mpls(1000, 2000), b"\x00")
        with pytest.raises(PseudowireError, match="not this pseudowire"):
            pseudowire.eompls_decode(
                mpls(1000, 2000), pseudowire.eompls_encode(mpls(100, 300), FRAME)
            )
        not_bos = struct.pack("!I", (1000 << 12) | 255) + FRAME
        with pytest.raises(PseudowireError, match="bottom of the stack"):
            pseudowire.eompls_decode(mpls(1000, 2000), not_bos)


class TestStitching:
    def test_attachment_and_multi_segment(self):
        cfg = parse(
            "interface Gi1/2\n xconnect 203.0.113.9 200 encapsulation mpls\n"
            "interface pseudowire0201\n encapsulation ipv8\n neighbor 64501-10.0.0.9 201\n"
            "l2vpn xconnect context stitch\n member pseudowire0200\n member pseudowire0201\n"
        )
        assert cfg.contexts["stitch"].stitched and not cfg.contexts["vc0200"].stitched
        assert pseudowire.forward(cfg, "Gi1/2", FRAME) == ("pseudowire0200", FRAME)
        assert pseudowire.forward(cfg, "pseudowire0201", FRAME) == ("pseudowire0200", FRAME)
        assert pseudowire.forward(cfg, "Gi9", FRAME) is None

    def test_lone_member(self):
        cfg = parse(
            "interface pseudowire0005\n encapsulation ipv8\n neighbor 10.0.0.1 5\nl2vpn xconnect context c\n member pseudowire0005\n"
        )
        assert pseudowire.forward(cfg, "pseudowire0005", FRAME) is None
