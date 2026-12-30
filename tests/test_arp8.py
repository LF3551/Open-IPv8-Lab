# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.arp8 (draft-thain-support8-00 Part I)."""

from __future__ import annotations

import ipaddress
import struct

import pytest

from ipv8lab import arp8, shim
from ipv8lab.arp8 import ARPPacket, ARP8Resolver, Device, Mode, Op, Segment, SubnetTable
from ipv8lab.errors import InvalidPacketError

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision


def ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


def mac(n: int) -> bytes:
    return bytes([2, 0, 0, 0, 0, n])


RN = 1115169
OTHER_RN = 64500
PRIVATE_RN = ip("127.2.3.4")
ME = (RN, ip("10.20.30.1"))


def resolver(*devices: Device, subnets: SubnetTable | None = None) -> ARP8Resolver:
    return ARP8Resolver(mac=mac(1), address=ME, segment=Segment(list(devices)), subnets=subnets)


# --- Packets (2.2) ----------------------------------------------------------------------


class TestPackets:
    def test_arp8_layout(self):
        p = ARPPacket(
            Op.REQUEST, mac(1), (RN, ip("10.0.0.1")), arp8.ZERO_MAC, (OTHER_RN, ip("10.0.0.2"))
        )
        raw = p.pack()
        assert raw[:8] == struct.pack("!HHBBH", 1, 0x88B5, 6, 8, 1)
        assert len(raw) == 8 + 2 * (6 + 8)
        assert raw[14:22] == struct.pack("!II", RN, ip("10.0.0.1"))
        assert arp8.unpack(raw) == p

    def test_plain_arp_layout(self):
        p = ARPPacket(Op.REPLY, mac(1), (None, ip("10.0.0.1")), mac(2), (None, ip("10.0.0.2")))
        raw = p.pack()
        assert raw[:8] == struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) and len(raw) == 28
        assert arp8.unpack(raw) == p

    def test_frame_is_ethertype_0806(self):
        frame = ARPPacket(Op.REQUEST, mac(1), ME, arp8.ZERO_MAC, ME).frame()
        assert frame[:6] == b"\xff" * 6 and frame[12:14] == b"\x08\x06"

    def test_scapy_reads_the_header(self):
        l2 = pytest.importorskip("scapy.layers.l2")
        raw = ARPPacket(Op.REQUEST, mac(1), ME, arp8.ZERO_MAC, (OTHER_RN, 5)).pack()
        p = l2.ARP(raw)
        assert (p.hwtype, p.ptype, p.hwlen, p.plen, p.op) == (1, 0x88B5, 6, 8, 1)
        assert p.hwsrc == "02:00:00:00:00:01"
        arp = l2.ARP(
            ARPPacket(
                Op.REQUEST, mac(1), (None, ip("10.0.0.1")), arp8.ZERO_MAC, (None, ip("10.0.0.2"))
            ).pack()
        )
        assert (arp.psrc, arp.pdst) == ("10.0.0.1", "10.0.0.2")

    @pytest.mark.parametrize(
        "raw",
        [
            b"\x00\x01",
            struct.pack("!HHBBH", 1, 0x88B5, 6, 8, 3) + bytes(28),  # RARP
            struct.pack("!HHBBH", 1, 0x88B5, 6, 8, 1) + bytes(10),  # truncated
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes(5),
            struct.pack("!HHBBH", 1, 0x8080, 6, 8, 1) + bytes(28),  # withdrawn protocol type
            struct.pack("!HHBBH", 6, 0x88B5, 6, 8, 1) + bytes(28),
            struct.pack("!HHBBH", 1, 0x88B5, 6, 8, 9) + bytes(28),
        ],
    )
    def test_unpack_rejects(self, raw):
        with pytest.raises(InvalidPacketError):
            arp8.unpack(raw)

    def test_pack_rejects(self):
        with pytest.raises(InvalidPacketError):
            ARPPacket(Op.REQUEST, b"\x01", ME, arp8.ZERO_MAC, ME).pack()
        with pytest.raises(InvalidPacketError):
            ARPPacket(Op.SUBNET_REQUEST, mac(1), (None, 1), arp8.ZERO_MAC, (None, 2)).pack()
        with pytest.raises(InvalidPacketError):
            ARPPacket(Op.REQUEST, mac(1), ME, arp8.ZERO_MAC, (None, 2)).pack()


# --- Resolution (2.3) --------------------------------------------------------------------


class TestResolution:
    def test_ipv8_neighbour_at_step_one(self):
        r = resolver(Device(mac(2), [(RN, ip("10.20.30.14"))]))
        entry = r.resolve(RN, ip("10.20.30.14"))
        assert (entry.mode, entry.mac, entry.locator) == (Mode.IPV8, mac(2), "1115169-10.20.30.14")
        assert (
            len(r.segment.log) == 1 and r.frame_kind(RN, ip("10.20.30.14")) is shim.FrameKind.IPV8
        )
        ((_, request),) = r.segment.log
        assert (
            request.is_arp8 and request.sender == ME and request.target == (RN, ip("10.20.30.14"))
        )

    def test_secondary_identity_same_mac(self):
        device = Device(mac(2), [(RN, ip("10.20.30.14")), (PRIVATE_RN, ip("10.20.30.14"))])
        r = resolver(device)
        assert r.resolve(PRIVATE_RN, ip("10.20.30.14")).mode is Mode.IPV8

    def test_answer_for_another_rn_fails_and_never_falls_back(self):
        """The leak of Section 2.3: no plain ARP once another RN answered step 2."""
        r = resolver(Device(mac(2), [(OTHER_RN, ip("10.20.30.14"))]))
        entry = r.resolve(RN, ip("10.20.30.14"))
        assert entry.mode is Mode.FAILED and "is RN 64500's" in entry.reason
        assert [t for t, _ in r.segment.log] == [0, 50]
        assert all(p.is_arp8 for _, p in r.segment.log)
        assert r.segment.log[1][1].target == (arp8.BROADCAST_RN, ip("10.20.30.14"))
        assert r.frame_kind(RN, ip("10.20.30.14")) is None

    def test_ipv4_only_neighbour_at_step_three(self):
        r = resolver(Device(mac(3), [(0, ip("10.20.30.10"))], ipv8=False))
        entry = r.resolve(RN, ip("10.20.30.10"))
        assert (entry.mode, entry.rn, entry.mac) == (Mode.IPV4, RN, mac(3))
        assert [t for t, _ in r.segment.log] == [0, 50, 100]
        arp = r.segment.log[2][1]
        assert (
            not arp.is_arp8
            and arp.sender == (None, ME[1])
            and arp.target == (None, ip("10.20.30.10"))
        )
        assert r.frame_kind(RN, ip("10.20.30.10")) is shim.FrameKind.IPV4

    def test_ipv4_neighbour_recorded_in_its_subnet_rn(self):
        table = SubnetTable(own_rn=RN)
        table.add(RN, ipaddress.IPv4Network("10.20.30.0/24"))
        table.add(PRIVATE_RN, ipaddress.IPv4Network("10.20.40.0/24"))
        r = resolver(Device(mac(3), [(0, ip("10.20.40.5"))], ipv8=False), subnets=table)
        entry = r.resolve(PRIVATE_RN, ip("10.20.40.5"))
        assert (entry.mode, entry.rn) == (Mode.IPV4, PRIVATE_RN)

    def test_no_arp_for_a_foreign_rn(self):
        r = resolver(Device(mac(3), [(0, ip("10.20.30.10"))], ipv8=False))
        entry = r.resolve(OTHER_RN, ip("10.20.30.10"))
        assert entry.mode is Mode.FAILED and len(r.segment.log) == 2

    def test_no_answer(self):
        r = resolver()
        assert r.resolve(RN, ip("10.20.30.99")).mode is Mode.FAILED
        assert r.frame_kind(RN, ip("10.20.30.99")) is None and r.frame_kind(RN, 1) is None

    def test_ipv8_device_answers_plain_arp_but_stays_ipv8(self):
        device = Device(mac(2), [(RN, ip("10.20.30.14"))])
        reply = device.answer(
            ARPPacket(Op.REQUEST, mac(1), (None, 1), arp8.ZERO_MAC, (None, ip("10.20.30.14")))
        )
        assert reply is not None and not reply.is_arp8
        assert resolver(device).resolve(RN, ip("10.20.30.14")).mode is Mode.IPV8

    def test_ipv4_device_ignores_arp8(self):
        device = Device(mac(3), [(0, ip("10.0.0.1"))], ipv8=False)
        assert (
            device.answer(ARPPacket(Op.REQUEST, mac(1), ME, arp8.ZERO_MAC, (RN, ip("10.0.0.1"))))
            is None
        )
        assert (
            device.answer(ARPPacket(Op.REPLY, mac(1), ME, arp8.ZERO_MAC, (RN, ip("10.0.0.1"))))
            is None
        )


# --- Cache and timers (2.4, 2.5) --------------------------------------------------------------


class TestTimers:
    def setup_method(self):
        self.device = Device(mac(2), [(RN, ip("10.20.30.14"))])
        self.r = resolver(self.device)
        self.key = (RN, ip("10.20.30.14"))
        self.r.resolve(*self.key, now_ms=0)

    def test_reconfirmed_every_30_s_in_the_recorded_mode(self):
        self.r.use(*self.key, now_ms=29_000)
        self.r.tick(29_000)
        assert len(self.r.segment.log) == 1
        self.r.use(*self.key, now_ms=30_000)
        self.r.tick(30_000)
        assert len(self.r.segment.log) == 2 and self.r.segment.log[-1][1].is_arp8
        assert self.r.segment.log[-1][1].target_mac == mac(2)  # unicast to the recorded MAC

    def test_three_missed_reconfirmations_return_to_full_resolution(self):
        self.r.segment.devices.clear()
        for i in range(1, 4):
            self.r.use(*self.key, now_ms=i * 30_000)
            self.r.tick(i * 30_000)
        assert self.r.cache[self.key].mode is Mode.FAILED  # re-resolved, nobody answers now

    def test_idle_entry_removed_after_300_s(self):
        self.r.tick(299_999)
        assert self.key in self.r.cache
        self.r.tick(300_000)
        assert self.key not in self.r.cache

    def test_used_entry_does_not_expire(self):
        for t in range(30_000, 600_001, 30_000):
            self.r.use(*self.key, now_ms=t)
            self.r.tick(t)
        assert self.r.cache[self.key].mode is Mode.IPV8

    def test_upgraded_device_rediscovered_after_idle(self):
        old = Device(mac(3), [(0, ip("10.20.30.10"))], ipv8=False)
        r = resolver(old)
        assert r.resolve(RN, ip("10.20.30.10"), now_ms=0).mode is Mode.IPV4
        old.ipv8 = True
        old.addresses = [(RN, ip("10.20.30.10"))]
        r.tick(300_000)
        assert r.resolve(RN, ip("10.20.30.10"), now_ms=300_000).mode is Mode.IPV8

    def test_ipv4_entry_reconfirmed_with_plain_arp(self):
        r = resolver(Device(mac(3), [(0, ip("10.20.30.10"))], ipv8=False))
        r.resolve(RN, ip("10.20.30.10"))
        r.use(RN, ip("10.20.30.10"), 30_000)
        r.tick(30_000)
        assert not r.segment.log[-1][1].is_arp8 and r.cache[(RN, ip("10.20.30.10"))].missed == 0


class TestDuplicatesAndGratuitous:
    def test_two_macs_for_one_la_in_any_rns(self):
        first = Device(mac(2), [(RN, ip("10.20.30.14"))])
        second = Device(mac(4), [(PRIVATE_RN, ip("10.20.30.14"))])
        r = resolver(first, second)
        r.resolve(RN, ip("10.20.30.14"))
        claimant = r.resolve(PRIVATE_RN, ip("10.20.30.14"))
        assert claimant.duplicate and r.frame_kind(PRIVATE_RN, ip("10.20.30.14")) is None
        assert r.frame_kind(RN, ip("10.20.30.14")) is shim.FrameKind.IPV8  # established entry kept
        (event,) = r.events
        assert (event.cls, event.event, event.severity) == ("SEC-ALERT", "ARP8-DUPLICATE", 2)
        assert event.detail["proposed_address"] == "127.2.3.4-10.20.30.14"

    def test_gratuitous_arp8_creates_ipv8_and_arp_never_downgrades(self):
        r = resolver()
        r.receive_gratuitous(ARPPacket(Op.REQUEST, mac(5), (RN, 7), arp8.ZERO_MAC, (RN, 7)), 0)
        assert r.cache[(RN, 7)].mode is Mode.IPV8
        r.receive_gratuitous(ARPPacket(Op.REQUEST, mac(5), (None, 7), arp8.ZERO_MAC, (None, 7)), 1)
        assert r.cache[(RN, 7)].mode is Mode.IPV8

    def test_conflicting_gratuitous_arp8_keeps_the_established_entry(self):
        r = resolver()
        r.receive_gratuitous(ARPPacket(Op.REQUEST, mac(5), (RN, 7), arp8.ZERO_MAC, (RN, 7)), 0)
        r.receive_gratuitous(ARPPacket(Op.REQUEST, mac(6), (RN, 7), arp8.ZERO_MAC, (RN, 7)), 1)
        assert r.cache[(RN, 7)].mac == mac(5) and r.events[0].event == "ARP8-DUPLICATE"


# --- DAD and defence (2.7, 2.8) ---------------------------------------------------------------


class TestDAD:
    def test_free_address_is_announced(self):
        dup, sent, event = arp8.detect_duplicate(Segment(), mac(1), RN, ip("10.10.8.44"))
        assert not dup and event is None
        probe8, probe4, grat8, grat4 = sent
        assert (
            probe8.is_arp8 and probe8.sender == (0, 0) and probe8.target == (RN, ip("10.10.8.44"))
        )
        assert (
            not probe4.is_arp8
            and probe4.sender == (None, 0)
            and probe4.target == (None, ip("10.10.8.44"))
        )
        assert grat8.sender == grat8.target == (RN, ip("10.10.8.44")) and grat4.target == (
            None,
            ip("10.10.8.44"),
        )

    def test_arp_probe_catches_the_same_la_in_another_rn(self):
        """Why the ARP probe is required on an all-IPv8 segment."""
        other = Device(mac(9), [(PRIVATE_RN, ip("10.10.8.44"))])
        dup, sent, event = arp8.detect_duplicate(Segment([other]), mac(1), RN, ip("10.10.8.44"))
        assert dup and len(sent) == 2 and not sent[1].is_arp8
        assert event.detail == {
            "proposed_address": "1115169-10.10.8.44",
            "existing_mac": "02:00:00:00:00:09",
            "our_mac": "02:00:00:00:00:01",
        }

    def test_defence_once_per_interval(self):
        d = arp8.Defender(mac(1), {ME})
        claim = ARPPacket(Op.REPLY, mac(7), ME, arp8.ZERO_MAC, ME)
        assert len(d.receive(claim, 0)) == 1
        assert d.receive(claim, 5_000) == []  # logged, not fought
        assert len(d.receive(claim, 10_000)) == 1
        assert len(d.events) == 3
        assert (
            d.receive(ARPPacket(Op.REPLY, mac(1), ME, arp8.ZERO_MAC, ME), 20_000) == []
        )  # our own
        assert (
            d.receive(ARPPacket(Op.REPLY, mac(7), (RN, 5), arp8.ZERO_MAC, ME), 20_000) == []
        )  # not ours
        plain = ARPPacket(Op.REPLY, mac(7), (None, ME[1]), arp8.ZERO_MAC, (None, 1))
        assert len(d.receive(plain, 40_000)) == 1


# --- Validation on receipt (2.9) ----------------------------------------------------------------


class TestReceiveValidation:
    def packet(self, rn: int, sender_mac: bytes = mac(8)) -> ARPPacket:
        return ARPPacket(Op.REQUEST, sender_mac, (rn, ip("10.10.8.44")), arp8.ZERO_MAC, ME)

    @pytest.mark.parametrize("rn", [ip("224.0.0.1"), ip("255.0.0.1"), arp8.BROADCAST_RN])
    def test_reserved_rns_dropped(self, rn):
        v = arp8.ReceiveValidator(interface_rn=RN)
        assert not v.accept(self.packet(rn), 0) and v.dropped == 1

    def test_trust_list(self):
        v = arp8.ReceiveValidator(interface_rn=RN, trust_list=frozenset({RN}))
        assert v.accept(self.packet(RN), 0)
        assert not v.accept(self.packet(OTHER_RN), 0) and v.dropped == 1

    def test_known_rns_raise_nothing(self):
        table = SubnetTable(own_rn=RN)
        table.add(PRIVATE_RN, ipaddress.IPv4Network("10.20.40.0/24"))
        v = arp8.ReceiveValidator(interface_rn=RN, subnets=table)
        assert (
            v.accept(self.packet(RN), 0) and v.accept(self.packet(PRIVATE_RN), 0) and v.events == []
        )
        assert v.accept(ARPPacket(Op.REQUEST, mac(8), (None, 1), arp8.ZERO_MAC, (None, 2)), 0)

    def test_unexpected_rn_is_accepted_and_rate_limited(self):
        v = arp8.ReceiveValidator(interface_rn=RN)
        minute = 60_000
        times = (
            [0, 4 * minute, 5 * minute]
            + [m * minute for m in range(10, 60, 5)]
            + [60 * minute, 55 * minute + 86_400_000]
        )
        for t in times:
            assert v.accept(self.packet(OTHER_RN), t)
        stamps = len(v.events)
        assert stamps == 1 + 1 + 10 + 1  # 0, 5, 10..55 (every 5 min), then one a day later
        event = v.events[0]
        assert (event.cls, event.event, event.severity) == ("E2", "ARP8-UNEXPECTED-RN", 4)
        assert (
            event.detail["sender_ipv8"] == "64500-10.10.8.44"
            and event.detail["action"] == "accepted"
        )
        v.accept(self.packet(OTHER_RN, mac(9)), 1)
        assert len(v.events) == stamps + 1  # per sender


# --- Subnets (2.6) ------------------------------------------------------------------------------


class TestSubnets:
    def test_neighbour_rn_rules(self):
        table = SubnetTable(own_rn=RN)
        assert table.neighbour_rn(ip("10.9.9.9")) == RN  # nothing heard: own RN
        table.add(1115172, ipaddress.IPv4Network("10.10.10.0/24"))
        table.add(PRIVATE_RN, ipaddress.IPv4Network("10.10.20.0/24"))
        table.add(OTHER_RN, ipaddress.IPv4Network("10.10.0.0/16"))
        assert table.neighbour_rn(ip("10.10.10.5")) is None  # in /24 of one RN and /16 of another
        assert table.neighbour_rn(ip("10.10.30.5")) == OTHER_RN
        assert table.neighbour_rn(ip("192.0.2.1")) is None  # in no subnet: IPv4 only
        table.neighbour_rn(ip("10.10.10.5"))
        assert [e.event for e in table.events] == ["ARP8-SUBNET-AMBIGUOUS"]  # once per address

    def test_longest_subnet_of_one_rn(self):
        table = SubnetTable(own_rn=RN)
        table.add(OTHER_RN, ipaddress.IPv4Network("10.0.0.0/8"))
        table.add(OTHER_RN, ipaddress.IPv4Network("10.1.0.0/16"))
        assert table.neighbour_rn(ip("10.1.2.3")) == OTHER_RN
        assert not table.add(OTHER_RN, ipaddress.IPv4Network("10.1.0.0/16"))

    def test_thresholds_once_and_the_segment_keeps_running(self):
        table = SubnetTable(own_rn=RN)
        for i in range(300):
            table.add(i + 1, ipaddress.IPv4Network((ip("10.0.0.0") + (i << 8), 24)))
        assert len(table.subnets) == arp8.MAX_SUBNETS
        assert [(e.event, e.cls, e.severity) for e in table.events] == [
            ("ARP8-SUBNET-HIGH", "P2", 6),
            ("ARP8-SUBNET-ALERT", "E2", 4),
            ("ARP8-SUBNET-ALARM", "E2", 2),
        ]
        assert table.events[0].detail == {"subnets": "9"}
        table.clear()
        for i in range(9):
            table.add(i + 1, ipaddress.IPv4Network((ip("10.0.0.0") + (i << 8), 24)))
        assert [e.event for e in table.events].count("ARP8-SUBNET-HIGH") == 2

    def test_subnet_query(self):
        request = arp8.subnet_request(mac(1))
        assert (request.op, request.sender, request.target) == (
            26,
            (0, 0),
            (arp8.BROADCAST_RN, arp8.ANY_LA),
        )
        assert arp8.unpack(request.pack()) == request
        replies = arp8.subnet_replies(
            mac(2),
            mac(1),
            [
                (1115172, ipaddress.IPv4Interface("10.10.10.254/24")),
                (PRIVATE_RN, ipaddress.IPv4Interface("10.10.20.254/24")),
            ],
        )
        assert [(r.op, r.target) for r in replies] == [(27, (0, ip("255.255.255.0")))] * 2
        table = SubnetTable(own_rn=RN)
        assert all(arp8.learn_subnet(table, r) for r in replies)
        assert table.subnets == [
            (1115172, ipaddress.IPv4Network("10.10.10.0/24")),
            (PRIVATE_RN, ipaddress.IPv4Network("10.10.20.0/24")),
        ]
        with pytest.raises(InvalidPacketError):
            arp8.learn_subnet(table, request)


def test_ipv4_neighbour_takes_the_rn_of_its_subnet_not_the_rn_asked():
    """Section 2.3: on ARP reply, store <subnet RN>-<LA>."""
    table = SubnetTable(own_rn=RN)
    table.add(PRIVATE_RN, ipaddress.IPv4Network("10.20.40.0/24"))
    r = resolver(Device(mac(3), [(0, ip("10.20.40.5"))], ipv8=False), subnets=table)
    entry = r.resolve(RN, ip("10.20.40.5"))  # asked in the interface's RN
    assert (entry.mode, entry.rn) == (Mode.IPV4, PRIVATE_RN)
    assert r.frame_kind(PRIVATE_RN, ip("10.20.40.5")) is shim.FrameKind.IPV4


def test_step_one_lost_resolved_at_step_two():
    class LosesExactRequests(Device):
        def answer(self, request, now_ms=0):
            if request.is_arp8 and request.target[0] != arp8.BROADCAST_RN:
                return None  # the first request was lost
            return super().answer(request, now_ms)

    r = resolver(LosesExactRequests(mac(2), [(RN, ip("10.20.30.14"))]))
    entry = r.resolve(RN, ip("10.20.30.14"))
    assert (entry.mode, entry.last_confirmed_ms) == (Mode.IPV8, 50)


def test_devices_answer_only_for_their_local_addresses():
    device = Device(mac(2), [(RN, ip("10.20.30.14"))])
    assert (
        device.answer(
            ARPPacket(Op.REQUEST, mac(1), ME, arp8.ZERO_MAC, (arp8.BROADCAST_RN, ip("10.20.30.99")))
        )
        is None
    )
    assert (
        device.answer(
            ARPPacket(Op.REQUEST, mac(1), (None, 1), arp8.ZERO_MAC, (None, ip("10.20.30.99")))
        )
        is None
    )


@pytest.mark.wireshark
def test_wireshark_decodes_arp8(tmp_path):
    import shutil
    import subprocess

    from ipv8lab import pcap04

    tshark = shutil.which("tshark")
    if tshark is None:
        pytest.skip("tshark is not installed")
    frames = [
        ARPPacket(
            Op.REQUEST, mac(1), (RN, ip("10.20.30.1")), arp8.ZERO_MAC, (RN, ip("10.20.30.14"))
        ).frame(),
        ARPPacket(Op.REPLY, mac(2), (RN, ip("10.20.30.14")), mac(1), (RN, ip("10.20.30.1"))).frame(
            mac(1)
        ),
        arp8.subnet_request(mac(1)).frame(),
        arp8.subnet_replies(
            mac(2), mac(1), [(1115172, ipaddress.IPv4Interface("10.10.10.254/24"))]
        )[0].frame(),
    ]
    path = tmp_path / "arp8.pcap"
    pcap04.write_frames(path, frames)
    out = subprocess.run(
        [
            tshark,
            "-r",
            str(path),
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-e",
            "eth.type",
            "-e",
            "arp.proto.type",
            "-e",
            "arp.proto.size",
            "-e",
            "arp.opcode",
            "-e",
            "arp.src.proto",
            "-e",
            "_ws.malformed",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout.splitlines()
    assert out == [
        "0x0806|0x88b5|8|1|001104210a141e01|",
        "0x0806|0x88b5|8|2|001104210a141e0e|",
        "0x0806|0x88b5|8|26|0000000000000000|",
        "0x0806|0x88b5|8|27|001104240a0a0afe|",
    ]


# --- Limits (Sections 2.6.5 and 2.8) ------------------------------------------------------


class TestLimits:
    def test_at_most_254_secondaries(self):
        addresses = [(64500, 0x0A000001 + i) for i in range(255)]  # one primary and 254 secondaries
        device = arp8.Device(b"\x02" * 6, addresses)
        with pytest.raises(InvalidPacketError, match="254"):
            device.add_address(64500, 0x0B000001)
        with pytest.raises(InvalidPacketError, match="254"):
            arp8.Device(b"\x02" * 6, [*addresses, (64500, 0x0B000001)])
        small = arp8.Device(b"\x02" * 6, addresses[:254])
        small.add_address(64500, 0x0B000001)
        assert len(small.addresses) == 255

    def test_answers_rate_limited_per_source_mac(self):
        device = arp8.Device(b"\x02" * 6, [(64500, 0x0A000001)], answers_per_second=2)

        def ask(mac: bytes) -> arp8.ARPPacket:
            return arp8.ARPPacket(
                arp8.Op.REQUEST, mac, (64500, 9), arp8.ZERO_MAC, (64500, 0x0A000001)
            )

        a, b = b"\x0a" * 6, b"\x0b" * 6
        assert device.answer(ask(a), 0) and device.answer(ask(a), 500)
        assert device.answer(ask(a), 999) is None  # the third within one second
        assert device.answer(ask(b), 999) is not None  # per source MAC
        assert device.answer(ask(a), 1000) is not None  # the first one has aged out

    def test_the_rate_table_stays_bounded(self):
        device = arp8.Device(b"\x02" * 6, [(64500, 0x0A000001)], answers_per_second=1)
        for i in range(1024 + 50):  # the lab tracks at most 1024 senders
            mac = i.to_bytes(6, "big")
            device.answer(
                arp8.ARPPacket(
                    arp8.Op.REQUEST, mac, (64500, 1), arp8.ZERO_MAC, (64500, 0x0A000001)
                ),
                i,
            )
        assert len(device._answered) == 1024

    def test_unanswered_requests_do_not_grow_state_without_bound(self):
        r = arp8.ARP8Resolver(b"\x01" * 6, (64500, 0x0A000001), arp8.Segment([]))
        for i in range(256 + 100):  # the lab bounds failed entries at 256
            r.resolve(64500, 0x0A100000 + i, now_ms=i)
        failed = [e for e in r.cache.values() if e.mode is arp8.Mode.FAILED]
        assert len(failed) == 256
        assert min(e.la for e in failed) == 0x0A100000 + 100  # the oldest went first

    def test_answered_entries_are_never_evicted_for_failed_ones(self):
        seg = arp8.Segment([arp8.Device(b"\x09" * 6, [(64500, 0x0A000009)])])
        r = arp8.ARP8Resolver(b"\x01" * 6, (64500, 0x0A000001), seg)
        r.resolve(64500, 0x0A000009, now_ms=0)
        for i in range(256 + 10):
            r.resolve(64500, 0x0A100000 + i, now_ms=1 + i)
        assert r.cache[(64500, 0x0A000009)].mode is arp8.Mode.IPV8


# --- Subnet query timing (Section 2.6.3) ----------------------------------------------------


class TestSubnetQueryTiming:
    NETS = [
        (64500, ipaddress.IPv4Interface("10.0.0.5/24")),
        (64501, ipaddress.IPv4Interface("10.0.1.5/24")),
    ]

    def responder(self, wait: int = 40) -> arp8.SubnetResponder:
        return arp8.SubnetResponder(b"\x05" * 6, self.NETS, random_ms=lambda limit: wait)

    def test_request_is_repeated_twice_a_second_apart(self):
        assert arp8.subnet_request_schedule(500) == [500, 1500, 2500]

    def test_waits_a_random_0_to_100_ms_then_broadcasts(self):
        seen = []
        r = arp8.SubnetResponder(
            b"\x05" * 6, self.NETS, random_ms=lambda limit: seen.append(limit) or 40
        )
        assert r.request(arp8.subnet_request(b"\x01" * 6), 1000) == 1040 and seen == [100]
        assert r.due(1039) == []
        frames = r.due(1040)
        assert [dst for dst, _ in frames] == [arp8.BROADCAST_MAC, arp8.BROADCAST_MAC]
        assert [p.sender[0] for _, p in frames] == [64500, 64501]
        assert r.due(1041) == []  # sent once

    def test_default_jitter_is_within_the_window(self):
        r = arp8.SubnetResponder(b"\x05" * 6, self.NETS)
        for _ in range(50):
            assert 0 <= r.request(arp8.subnet_request(b"\x01" * 6), 0) <= 100

    def test_silent_for_a_subnet_already_heard(self):
        r = self.responder()
        r.request(arp8.subnet_request(b"\x01" * 6), 0)
        other = arp8.subnet_replies(
            b"\x07" * 6, b"\x01" * 6, [(64500, ipaddress.IPv4Interface("10.0.0.9/24"))]
        )
        for reply in other:
            r.hear(reply)
        r.hear(
            arp8.subnet_replies(b"\x05" * 6, b"\x01" * 6, self.NETS[1:])[0]
        )  # our own echo is ignored
        frames = r.due(40)
        assert [p.sender[0] for _, p in frames] == [64501]

    def test_heard_before_any_request_does_not_count(self):
        r = self.responder()
        r.hear(arp8.subnet_replies(b"\x07" * 6, b"\x01" * 6, self.NETS[:1])[0])
        r.request(arp8.subnet_request(b"\x01" * 6), 0)
        assert len(r.due(40)) == 2

    def test_only_subnet_requests(self):
        with pytest.raises(InvalidPacketError):
            self.responder().request(arp8.announce(b"\x01" * 6, 64500, 1)[0], 0)
        r = self.responder()
        r.request(arp8.subnet_request(b"\x01" * 6), 0)
        r.hear(arp8.announce(b"\x07" * 6, 64500, 1)[0])  # not a subnet reply
        assert len(r.due(40)) == 2
