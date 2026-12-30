# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for --draft 04 in the addr and packet commands, and ipv8lab.draft."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from ipv8lab.address import IPv8Address
from ipv8lab.cli.main import app
from ipv8lab import draft, shim
from ipv8lab.draft import DEFAULT_DRAFT, Draft, address_view_04, input_format
from ipv8lab.dump import address_summary

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly

runner = CliRunner()


def run(*args: str):
    return runner.invoke(app, list(args), terminal_width=200)


class TestDraftModule:
    def test_default_is_04(self):
        assert DEFAULT_DRAFT is Draft.D04

    def test_cli_without_option_or_environment_follows_04(self, monkeypatch):
        monkeypatch.delenv("IPV8LAB_DRAFT", raising=False)
        draft.set_current(draft.default_for_process())
        result = run("addr", "parse", "64500-10.0.0.1")
        assert result.exit_code == 0
        assert "Route Number" in result.output and "Local Address" in result.output
        assert "Route space" in result.output

    def test_version_shows_the_default_revision(self, monkeypatch):
        import ipv8lab

        monkeypatch.delenv("IPV8LAB_DRAFT", raising=False)
        result = run("--version")
        assert result.exit_code == 0
        assert (
            result.output.strip()
            == f"open-ipv8-lab {ipv8lab.__version__} (default revision: draft-thain-ipv8-04)"
        )
        monkeypatch.setenv("IPV8LAB_DRAFT", "02")
        assert run("--version").output.strip().endswith("draft-thain-ipv8-02)")

    def test_02_stays_available(self, monkeypatch):
        monkeypatch.setenv("IPV8LAB_DRAFT", "02")
        assert draft.default_for_process() is Draft.D02

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("64500-10.0.0.1", "Locator <RN>-<LA> (draft-04)"),
            ("64500.10.0.0.1", "ASN dot notation"),
            ("0.0.251.244.10.0.0.1", "Full 8-octet notation"),
        ],
    )
    def test_input_format(self, text, expected):
        assert input_format(text) == expected

    def test_view_notes(self):
        assert "IPv4-Compatible" in address_view_04(IPv8Address.parse("0-10.0.0.1"))["note"]
        assert "dropped" in address_view_04(IPv8Address.parse("224.0.0.1-10.0.0.1"))["note"]
        assert "note" not in address_view_04(IPv8Address.parse("64500-10.0.0.1"))

    def test_view_without_simplification(self):
        view = address_view_04(IPv8Address.parse("64500-10.0.0.1"), asn_simplification=False)
        assert view["locator"] == "0.0.251.244-10.0.0.1"
        assert view["route_number"] == "0.0.251.244"
        assert view["route_number_value"] == 64500

    def test_address_summary_names_the_locator_format(self):
        assert address_summary("64500-10.0.0.1")["format"] == "Locator <RN>-<LA> (draft-04)"
        assert address_summary("64500.10.0.0.1")["format"] == "ASN dot notation"


class TestAddrParse:
    def test_02_output_is_unchanged(self):
        result = run("addr", "parse", "64496.192.0.2.1")
        assert result.exit_code == 0
        assert "Full notation" in result.output and "0.0.251.240.192.0.2.1" in result.output
        assert "Locator" not in result.output

    def test_draft_04_table(self):
        result = run("addr", "parse", "64496.192.0.2.1", "--draft", "04")
        assert result.exit_code == 0
        for expected in (
            "64496-192.0.2.1",
            "Route Number",
            "Local Address",
            "public",
            "RIR-allocated",
        ):
            assert expected in result.output

    def test_draft_04_json(self):
        result = run("addr", "parse", "127.10.60.10-10.0.0.1", "--draft", "04", "--json")
        data = json.loads(result.output)
        assert data["draft"] == "04"
        assert data["locator"] == "127.10.60.10-10.0.0.1"
        assert data["route_space"] == "private"
        assert data["rn_block"] == "Private internal"

    def test_draft_04_without_simplification(self):
        result = run(
            "addr", "parse", "64500-10.0.0.1", "--draft", "04", "--no-asn-simplification", "--json"
        )
        assert json.loads(result.output)["locator"] == "0.0.251.244-10.0.0.1"

    def test_draft_04_system_note(self):
        result = run("addr", "parse", "255.255.255.255-10.0.0.1", "--draft", "04")
        assert "System route space" in result.output

    def test_locator_input_under_02(self):
        result = run("addr", "parse", "64500-10.0.0.1")
        assert result.exit_code == 0
        assert "Locator <RN>-<LA> (draft-04)" in result.output
        assert "0.0.251.244.10.0.0.1" in result.output

    def test_bad_locator(self):
        result = run("addr", "parse", "64500-10.0.0", "--draft", "04")
        assert result.exit_code == 1
        assert "Error" in result.output

    def test_unknown_draft_value(self):
        result = run("addr", "parse", "64500-10.0.0.1", "--draft", "03")
        assert result.exit_code == 2


class TestPacketDraft04:
    def test_build_writes_a_valid_shim_packet(self, tmp_path):
        out = tmp_path / "p.bin"
        result = run(
            "packet",
            "build",
            "--src",
            "1115169-10.1.1.10",
            "--dst",
            "0-203.0.113.7",
            "--payload",
            "hello",
            "--draft",
            "04",
            "--ttl",
            "9",
            "--protocol",
            "6",
            "-o",
            str(out),
        )
        assert result.exit_code == 0, result.output
        raw = out.read_bytes()
        assert len(raw) == shim.SHIM_LEN + 20 + 5
        packet = shim.receive(raw)
        assert packet.source == (1115169, 0x0A01010A)
        assert packet.destination == (0, 0xCB007107)
        assert packet.header.ttl == 9 and packet.header.protocol == 6
        assert "IPv4-Compatible" in result.output

    def test_build_json(self):
        result = run(
            "packet",
            "build",
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "222.0.0.1-10.1.1.1",
            "--payload",
            "x",
            "--draft",
            "04",
            "--json",
        )
        data = json.loads(result.output)
        assert data["source"] == "64500-10.0.0.1"
        assert data["destination"] == "222.0.0.1-10.1.1.1"
        assert data["total_size"] == 33
        assert data["shim_hex"].startswith("80000000")
        assert data["ipv4_compatible"] is False

    def test_build_accepts_02_notations_too(self):
        result = run(
            "packet",
            "build",
            "--src",
            "64500.10.0.0.1",
            "--dst",
            "64501.10.0.0.2",
            "--draft",
            "04",
            "--json",
        )
        assert json.loads(result.output)["destination"] == "64501-10.0.0.2"

    def test_build_rejects_system_rn(self):
        result = run(
            "packet",
            "build",
            "--src",
            "224.0.0.1-10.0.0.1",
            "--dst",
            "64500-10.0.0.2",
            "--draft",
            "04",
        )
        assert result.exit_code == 1

    def test_build_rejects_bad_ttl(self):
        result = run(
            "packet",
            "build",
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "64501-10.0.0.2",
            "--draft",
            "04",
            "--ttl",
            "300",
        )
        assert result.exit_code == 1

    def test_parse_round_trip(self, tmp_path):
        out = tmp_path / "p.bin"
        out.write_bytes(shim.build((64500, 1), (64501, 2), b"payload"))
        result = run("packet", "parse", str(out), "--draft", "04", "--json")
        data = json.loads(result.output)
        assert (data["source"], data["destination"]) == ("64500-0.0.0.1", "64501-0.0.0.2")
        assert data["payload"] == "payload"
        table = run("packet", "parse", str(out), "--draft", "04")
        assert "12-octet shim" in table.output

    def test_parse_dropped_packet_exits_2(self, tmp_path):
        out = tmp_path / "drop.bin"
        out.write_bytes(shim.build((255 << 24, 1), (64500, 2)))
        result = run("packet", "parse", str(out), "--draft", "04")
        assert result.exit_code == 2
        assert "Dropped" in result.output

    def test_parse_malformed_exits_1(self, tmp_path):
        out = tmp_path / "bad.bin"
        out.write_bytes(b"\x80" + b"\x00" * 5)
        result = run("packet", "parse", str(out), "--draft", "04")
        assert result.exit_code == 1

    def test_parse_02_packet_with_04_is_rejected(self, tmp_path):
        out = tmp_path / "old.bin"
        assert (
            run(
                "packet",
                "build",
                "--src",
                "64500.10.0.0.1",
                "--dst",
                "64501.10.0.0.2",
                "-o",
                str(out),
            ).exit_code
            == 0
        )
        result = run("packet", "parse", str(out), "--draft", "04")
        assert result.exit_code in (1, 2)

    def test_02_build_is_the_02_header(self, tmp_path):
        out = tmp_path / "old.bin"
        result = run(
            "packet", "build", "--src", "64500.10.0.0.1", "--dst", "64501.10.0.0.2", "-o", str(out)
        )
        assert result.exit_code == 0
        assert "Checksum" in result.output
        assert run("packet", "parse", str(out)).exit_code == 0


class TestExistingAddrAndPacketPaths:
    """The -02 paths of the same two commands, which had no tests."""

    def test_addr_parse_error_and_types(self):
        assert run("addr", "parse", "1.2.3").exit_code == 1
        data = json.loads(run("addr", "parse", "64500.10.0.0.1", "--json").output)
        assert data["format"] == "ASN dot notation" and data["asn"] == 64500
        assert "IPv4-compatible" in run("addr", "parse", "0.0.0.0.10.0.0.1").output
        assert "Internal zone" in run("addr", "parse", "127.0.0.1.10.0.0.1").output

    def test_encode_and_decode(self):
        encoded = run("addr", "encode-asn", "64500")
        assert encoded.exit_code == 0 and "0.0.251.244" in encoded.output
        decoded = run("addr", "decode-prefix", "0.0.251.244")
        assert decoded.exit_code == 0 and "64500" in decoded.output
        assert run("addr", "encode-asn", "4294967296").exit_code == 1
        assert run("addr", "decode-prefix", "1.2.3").exit_code == 1
        assert run("addr", "decode-prefix", "a.b.c.d").exit_code == 1

    def test_packet_build_error_and_json(self):
        assert run("packet", "build", "--src", "bad", "--dst", "64501.10.0.0.2").exit_code == 1
        data = json.loads(
            run(
                "packet", "build", "--src", "64500.10.0.0.1", "--dst", "64501.10.0.0.2", "--json"
            ).output
        )
        assert data["total_size"] > 0

    def test_packet_parse_paths(self, tmp_path):
        assert run("packet", "parse", str(tmp_path / "missing.bin")).exit_code == 1
        assert run("packet", "parse", str(tmp_path / "missing.bin"), "--draft", "04").exit_code == 1
        bad = tmp_path / "bad.bin"
        bad.write_bytes(b"\x00\x01")
        assert run("packet", "parse", str(bad)).exit_code == 1
        good = tmp_path / "good.bin"
        run(
            "packet",
            "build",
            "--src",
            "64500.10.0.0.1",
            "--dst",
            "64501.10.0.0.2",
            "--payload",
            "hi",
            "-o",
            str(good),
        )
        data = json.loads(run("packet", "parse", str(good), "--json").output)
        assert data["payload_text"] == "hi"
        assert data["src_asn"] == 64500 and data["dst_asn"] == 64501

    def test_packet_dump(self, tmp_path):
        assert run("packet", "dump", str(tmp_path / "missing.bin")).exit_code == 1
        out = tmp_path / "p.bin"
        out.write_bytes(shim.build((64500, 1), (64501, 2), b"abc"))
        result = run("packet", "dump", str(out))
        assert result.exit_code == 0
        assert "(35 bytes)" in result.output
        assert (
            "80 00 00 00 00 00 FB F4 00 00 FB F5 45 00" in result.output
        )  # shim, then IPv4 version/IHL 0x45
