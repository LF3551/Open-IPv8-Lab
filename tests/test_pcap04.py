# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.pcap04 and `pcap ... --draft 04`.

Tests marked ``wireshark`` decode the captures with a real tshark and the
generated Lua dissector; they are skipped when tshark is not installed.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ipv8lab import pcap04, shim
from ipv8lab.cli.main import app
from ipv8lab.errors import InvalidPacketError
from ipv8lab.pcap_export import PcapWriter

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly

runner = CliRunner()


def records(path: Path) -> tuple[int, list[bytes]]:
    """Return the link type and the raw records of a classic pcap file."""
    data = path.read_bytes()
    magic, _maj, _min, _zone, _sig, _snap, link_type = struct.unpack("<IHHiIII", data[:24])
    assert magic == 0xA1B2C3D4
    out, pos = [], 24
    while pos < len(data):
        _s, _us, incl, orig = struct.unpack("<IIII", data[pos : pos + 16])
        assert incl == orig
        out.append(data[pos + 16 : pos + 16 + incl])
        pos += 16 + incl
    return link_type, out


def packet_of(frame: bytes) -> bytes:
    """The IPv8 packet inside a native or 8-over-4 Ethernet frame."""
    ethertype = struct.unpack("!H", frame[12:14])[0]
    payload = frame[14:]
    if ethertype == shim.ETH_P_IPV8:
        return payload
    assert ethertype == shim.ETH_P_IP
    return shim.unwrap_8over4(payload)


PACKET = shim.build((64500, 0x0A000001), (64501, 0x0A000002), pcap04.udp_datagram(1, 2, b"hi"))


class TestFrames:
    def test_ethernet_frame_layout(self):
        frame = pcap04.ethernet_frame(b"xyz", ethertype=0x88B5)
        assert frame == pcap04.DEFAULT_DST_MAC + pcap04.DEFAULT_SRC_MAC + b"\x88\xb5xyz"

    def test_custom_macs(self):
        frame = pcap04.ethernet_frame(
            b"", ethertype=0x0800, src_mac=b"\x01" * 6, dst_mac=b"\x02" * 6
        )
        assert frame[:12] == b"\x02" * 6 + b"\x01" * 6

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"ethertype": 0x05DC},
            {"ethertype": 0x10000},
            {"ethertype": 0x0800, "src_mac": b"\x00" * 5},
        ],
    )
    def test_ethernet_frame_rejects(self, kwargs):
        with pytest.raises(InvalidPacketError):
            pcap04.ethernet_frame(b"", **kwargs)

    def test_native_frame(self):
        frame = pcap04.native_frame(PACKET)
        assert frame[12:14] == b"\x88\xb5"
        assert frame[14:] == PACKET

    def test_native_frame_requires_an_ipv8_packet(self):
        with pytest.raises(InvalidPacketError):
            pcap04.native_frame(shim.build_ipv4(1, 2))

    def test_over4_frame(self):
        frame = pcap04.over4_frame(PACKET, 0x0A0A0A01, 0x0A0A0A02)
        assert frame[12:14] == b"\x08\x00"
        outer = shim.parse_ipv4(frame[14:])
        assert outer.protocol == 253
        assert packet_of(frame) == PACKET

    def test_udp_datagram(self):
        assert pcap04.udp_datagram(1, 2, b"ab") == struct.pack("!HHHH", 1, 2, 10, 0) + b"ab"
        with pytest.raises(InvalidPacketError):
            pcap04.udp_datagram(70000, 2, b"")
        with pytest.raises(InvalidPacketError):
            pcap04.udp_datagram(1, 2, b"x" * 65530)


class TestWrite:
    def test_add_raw(self):
        writer = PcapWriter(link_type=pcap04.LINKTYPE_ETHERNET)
        writer.add_raw(b"\x01\x02", timestamp_ns=1_500_000_000)
        data = writer.to_bytes()
        assert struct.unpack("<I", data[20:24])[0] == 1
        assert struct.unpack("<IIII", data[24:40]) == (1, 500_000, 2, 2)
        assert data[40:] == b"\x01\x02"

    def test_write_frames(self, tmp_path):
        path = tmp_path / "f.pcap"
        stats = pcap04.write_frames(path, [pcap04.native_frame(PACKET)] * 3)
        assert stats.packets == 3
        link_type, frames = records(path)
        assert link_type == pcap04.LINKTYPE_ETHERNET
        assert all(packet_of(f) == PACKET for f in frames)

    def test_demo(self, tmp_path):
        stats, demo = pcap04.write_demo(tmp_path / "d.pcap")
        assert stats.packets == len(demo) == 6
        _, frames = records(tmp_path / "d.pcap")
        spaces = []
        for frame in frames:
            packet = shim.receive(packet_of(frame))
            spaces.append(packet.shim.destination_rn >> 24)
            header = packet.header
            udp_len = struct.unpack(
                "!H", packet.ipv4[header.header_length + 4 : header.header_length + 6]
            )[0]
            assert udp_len == header.total_length - header.header_length
        assert 127 in spaces and 222 in spaces and 0 in spaces
        assert frames[-1][12:14] == b"\x08\x00"  # the 8-over-4 frame
        assert any("RN 0" in p.description for p in demo)

    def test_lua_dissector_registrations(self, tmp_path):
        lua = pcap04.generate_lua_dissector_04()
        assert 'DissectorTable.get("ethertype"):add(0x88B5, ipv8)' in lua
        assert 'DissectorTable.get("ip.proto"):add(253, ipv8)' in lua
        pcap04.save_lua_dissector_04(tmp_path / "x.lua")
        assert (tmp_path / "x.lua").read_text() == lua


class TestCLI:
    def run(self, *args: str):
        return runner.invoke(app, list(args), terminal_width=200)

    def test_write_native(self, tmp_path):
        out = tmp_path / "w.pcap"
        result = self.run(
            "pcap",
            "write",
            str(out),
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "64501-10.0.0.2",
            "-n",
            "2",
            "--draft",
            "04",
        )
        assert result.exit_code == 0, result.output
        assert "native" in result.output
        link_type, frames = records(out)
        assert link_type == 1 and len(frames) == 2
        assert [shim.receive(packet_of(f)).header.identification for f in frames] == [0, 1]

    def test_write_over4_json(self, tmp_path):
        out = tmp_path / "w.pcap"
        result = self.run(
            "pcap",
            "write",
            str(out),
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "64501-10.0.0.2",
            "--draft",
            "04",
            "--over4",
            "--json",
        )
        data = json.loads(result.output)
        assert data["encapsulation"] == "8-over-4" and data["link_type"] == "ethernet"
        _, frames = records(out)
        assert shim.parse_ipv4(frames[0][14:]).protocol == 253

    def test_write_errors(self, tmp_path):
        out = str(tmp_path / "w.pcap")
        assert self.run("pcap", "write", out, "--src", "bad", "--draft", "04").exit_code == 1
        assert (
            self.run(
                "pcap",
                "write",
                out,
                "--src",
                "224.0.0.1-10.0.0.1",
                "--dst",
                "64501-10.0.0.2",
                "--draft",
                "04",
            ).exit_code
            == 1
        )

    def test_write_under_02(self, tmp_path):
        out = tmp_path / "w.pcap"
        assert self.run("pcap", "write", str(out)).exit_code == 0
        assert records(out)[0] == 147

    def test_write_by_default_is_04(self, tmp_path, monkeypatch):
        from ipv8lab import draft

        monkeypatch.delenv("IPV8LAB_DRAFT", raising=False)
        draft.set_current(draft.default_for_process())
        out = tmp_path / "w.pcap"
        assert self.run("pcap", "write", str(out)).exit_code == 0
        assert records(out)[0] == 1  # Ethernet, EtherType 0x88B5

    def test_demo(self, tmp_path):
        out = tmp_path / "d.pcap"
        result = self.run("pcap", "demo", "-o", str(out), "--draft", "04")
        assert result.exit_code == 0 and "draft-04" in result.output
        data = json.loads(
            self.run("pcap", "demo", "-o", str(out), "--draft", "04", "--json").output
        )
        assert data["packets"] == 6 and len(data["frames"]) == 6

    def test_dissector(self, tmp_path):
        out = tmp_path / "x.lua"
        assert self.run("pcap", "dissector", "--draft", "04", "-o", str(out)).exit_code == 0
        assert out.read_text() == pcap04.LUA_DISSECTOR_04
        assert "draft-thain-ipv8-04" in self.run("pcap", "dissector", "--draft", "04").output
        old = tmp_path / "old.lua"
        assert self.run("pcap", "dissector", "-o", str(old)).exit_code == 0
        assert "draft-thain-ipv8-02" in old.read_text()


# --- Real Wireshark ---------------------------------------------------------------

TSHARK = shutil.which("tshark")
wireshark = pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")


def tshark_fields(
    pcap: Path, lua: Path, *fields: str, prefs: tuple[str, ...] = ()
) -> list[list[str]]:
    args = [TSHARK, "-X", f"lua_script:{lua}", "-r", str(pcap), "-T", "fields", "-E", "separator=|"]
    for pref in prefs:
        args += ["-o", pref]
    for field in fields:
        args += ["-e", field]
    out = subprocess.run(args, capture_output=True, text=True, check=True, timeout=60).stdout
    return [line.split("|") for line in out.splitlines()]


@pytest.fixture
def lua(tmp_path: Path) -> Path:
    path = tmp_path / "ipv8_04.lua"
    pcap04.save_lua_dissector_04(path)
    return path


@wireshark
@pytest.mark.wireshark
class TestWireshark:
    def test_demo_decodes(self, tmp_path, lua):
        pcap = tmp_path / "d.pcap"
        _, demo = pcap04.write_demo(pcap)
        rows = tshark_fields(
            pcap,
            lua,
            "ipv8.version",
            "ipv8.cost_factor",
            "ipv8.src",
            "ipv8.dst",
            "ipv8.dst_space",
            "ip.checksum.status",
            "_ws.expert",
            "_ws.malformed",
            prefs=("ip.check_checksum:TRUE",),
        )
        assert len(rows) == len(demo)
        expected = [p.description.split(": ", 1)[1].split(" -> ") for p in demo]
        for row, (src, dst) in zip(rows, expected):
            version, cf, got_src, got_dst, _space, checksum, expert, malformed = row
            assert (version, cf) == ("8", "0")
            assert (got_src, got_dst) == (src, dst)
            assert set(checksum.split(",")) == {"1"}  # Wireshark: checksum good
            assert expert == "" and malformed == ""
        assert [r[4] for r in rows] == ["public", "public", "private", "scoped", "public", "public"]

    def test_over4_has_outer_and_inner_ipv4(self, tmp_path, lua):
        pcap = tmp_path / "o.pcap"
        pcap04.write_frames(pcap, [pcap04.over4_frame(PACKET, 0xC6336401, 0xC6336402)])
        (row,) = tshark_fields(pcap, lua, "ip.proto", "ip.src", "ipv8.src")
        assert row == ["253,17", "198.51.100.1,10.0.0.1", "64500-10.0.0.1"]

    def test_experts_flag_packets_to_drop(self, tmp_path, lua):
        bad_version = bytes([0x40]) + PACKET[1:]
        system = shim.Shim(255 << 24, 64501).pack() + PACKET[12:]
        frames = [
            pcap04.ethernet_frame(p, ethertype=0x88B5) for p in (bad_version, system, PACKET[:8])
        ]
        pcap = tmp_path / "bad.pcap"
        pcap04.write_frames(pcap, frames)
        messages = [r[0] for r in tshark_fields(pcap, lua, "_ws.expert.message")]
        assert "Version is not 8" in messages[0]
        assert "system space" in messages[1]
        assert "Shorter than the 12-octet shim" in messages[2]


class TestReadAndInspect:
    def frames(self):
        dropped = shim.Shim(255 << 24, 1).pack() + PACKET[12:]
        return [
            pcap04.native_frame(PACKET),
            pcap04.over4_frame(PACKET, 1, 2),
            pcap04.ethernet_frame(dropped, ethertype=0x88B5),
            pcap04.ethernet_frame(PACKET[:20], ethertype=0x88B5),
            pcap04.ethernet_frame(shim.build_ipv4(1, 2, b"x"), ethertype=0x0800),
            pcap04.ethernet_frame(b"\x45\x00", ethertype=0x0800),
            pcap04.ethernet_frame(b"\x00", ethertype=0x86DD),
            b"\x00" * 10,
        ]

    def test_decode_frame(self):
        decoded = [pcap04.decode_frame(f) for f in self.frames()]
        assert decoded[0] == pcap04.DecodedFrame("native", "64500-10.0.0.1", "64501-10.0.0.2", "ok")
        assert decoded[1].encapsulation == "8-over-4" and decoded[1].status == "ok"
        assert decoded[2].encapsulation == "native" and decoded[2].status.startswith("dropped:")
        assert decoded[3].status.startswith("malformed:")
        assert decoded[4].status == "not IPv8"
        assert decoded[5].status.startswith("malformed:")
        assert decoded[6].status == "not IPv8"
        assert decoded[7].status.startswith("malformed:")

    def test_read_capture_both_byte_orders(self, tmp_path):
        path = tmp_path / "m.pcap"
        pcap04.write_frames(path, self.frames()[:2])
        link_type, recs = pcap04.read_capture(path)
        assert link_type == 1 and len(recs) == 2
        data = path.read_bytes()
        big = bytearray(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        pos = 24
        while pos < len(data):
            s, us, incl, orig = struct.unpack("<IIII", data[pos : pos + 16])
            big += struct.pack(">IIII", s, us, incl, orig) + data[pos + 16 : pos + 16 + incl]
            pos += 16 + incl
        be = tmp_path / "be.pcap"
        be.write_bytes(bytes(big))
        assert pcap04.read_capture(be) == (link_type, recs)

    @pytest.mark.parametrize(
        "data",
        [
            b"short",
            b"\x00" * 24,
            struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 0, 0, 50, 50),
        ],
    )
    def test_read_capture_errors(self, tmp_path, data):
        path = tmp_path / "bad.pcap"
        path.write_bytes(data)
        with pytest.raises(InvalidPacketError):
            pcap04.read_capture(path)

    def test_inspect_04(self, tmp_path):
        path = tmp_path / "m.pcap"
        pcap04.write_frames(path, self.frames())
        result = runner.invoke(app, ["pcap", "inspect", str(path)], terminal_width=250)
        assert result.exit_code == 0
        assert (
            "draft-04" in result.output
            and "64500-10.0.0.1" in result.output
            and "dropped" in result.output
        )
        data = json.loads(runner.invoke(app, ["pcap", "inspect", str(path), "--json"]).output)
        assert [p["status"] for p in data["packets"]][:2] == ["ok", "ok"]
        assert data["packets"][1]["encapsulation"] == "8-over-4"

    def test_inspect_and_export_errors(self, tmp_path):
        assert runner.invoke(app, ["pcap", "inspect", str(tmp_path / "none.pcap")]).exit_code == 1
        garbage = tmp_path / "g.pcap"
        garbage.write_bytes(b"garbage")
        assert runner.invoke(app, ["pcap", "inspect", str(garbage)]).exit_code == 1
        assert (
            runner.invoke(
                app, ["pcap", "export", str(tmp_path / "none.iv8cap"), str(tmp_path / "o.pcap")]
            ).exit_code
            == 1
        )

    def test_inspect_02_capture_still_uses_the_02_reader(self, tmp_path):
        out = tmp_path / "old.pcap"
        assert runner.invoke(app, ["pcap", "demo", "-o", str(out)]).exit_code == 0
        result = runner.invoke(app, ["pcap", "inspect", str(out)], terminal_width=200)
        assert result.exit_code == 0 and "link_type=147" in result.output


def test_shipped_dissector_matches_the_generated_one():
    shipped = Path(__file__).resolve().parent.parent / "ipv8_dissector_04.lua"
    assert shipped.read_text(encoding="utf-8") == pcap04.generate_lua_dissector_04()
