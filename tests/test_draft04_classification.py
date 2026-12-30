# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for the current draft revision and the -04 behaviour of IPv8Address."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from ipv8lab import draft
from ipv8lab.address import IPv8Address
from ipv8lab.cli.main import app
from ipv8lab.draft import Draft

pytestmark = pytest.mark.draft02  # these tests choose their revision explicitly

runner = CliRunner()


@pytest.fixture(autouse=True)
def _reset_draft():
    previous = draft.current()
    yield
    draft.set_current(previous)


def A(text: str) -> IPv8Address:
    return IPv8Address.parse(text)


class TestCurrentDraft:
    def test_default_is_02(self):
        assert draft.current() is Draft.D02 and not draft.is_04()

    def test_set_and_use(self):
        assert draft.set_current("04") is Draft.D02
        assert draft.is_04()
        with draft.use(Draft.D02):
            assert draft.current() is Draft.D02
        assert draft.current() is Draft.D04

    def test_use_restores_after_an_exception(self):
        with pytest.raises(RuntimeError), draft.use("04"):
            raise RuntimeError
        assert draft.current() is Draft.D02

    def test_resolve(self):
        assert draft.resolve(Draft.D04) is Draft.D04
        with draft.use("04"):
            assert draft.resolve(None) is Draft.D04
            assert draft.resolve(Draft.D02) is Draft.D02

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("04", Draft.D04),
            ("4", Draft.D04),
            ("draft-04", Draft.D04),
            (" 02 ", Draft.D02),
            ("2", Draft.D02),
            ("", Draft.D04),  # empty: the default
        ],
    )
    def test_environment(self, monkeypatch, value, expected):
        monkeypatch.setenv(draft.ENV_VAR, value)
        assert draft.default_for_process() is expected

    def test_environment_unset(self, monkeypatch):
        monkeypatch.delenv(draft.ENV_VAR, raising=False)
        assert draft.default_for_process() is Draft.D04

    def test_bad_environment(self, monkeypatch):
        monkeypatch.setenv(draft.ENV_VAR, "03")
        with pytest.raises(ValueError, match="IPV8LAB_DRAFT"):
            draft.default_for_process()

    def test_bad_value(self):
        with pytest.raises(ValueError):
            draft.set_current("05")


class TestOutput:
    def test_str_and_repr(self):
        addr = A("64500.10.0.0.1")
        assert str(addr) == "0.0.251.244.10.0.0.1"
        assert repr(addr) == "IPv8Address(0.0.251.244.10.0.0.1)"
        with draft.use("04"):
            assert str(addr) == "64500-10.0.0.1"
            assert repr(addr) == "IPv8Address(64500-10.0.0.1)"
            assert str(A("127.10.60.10-10.0.0.1")) == "127.10.60.10-10.0.0.1"


# (address, -02 class, -04 class)
CLASSES = [
    ("0-10.0.0.1", "ipv4-compatible", "ipv4-compatible"),
    ("64500-10.0.0.1", "asn-unicast", "unicast"),
    ("127.10.60.10-10.0.0.1", "internal-zone", "private"),
    ("100.1.2.3-10.0.0.1", "rine-peering", "unicast"),
    ("200.5.3.7-10.0.0.1", "asn-unicast", "rine-peering"),
    ("201.0.251.244-10.0.0.1", "asn-unicast", "route-connect"),
    ("222.0.0.1-10.0.0.1", "asn-unicast", "scoped"),
    ("223.0.0.1-10.0.0.1", "asn-unicast", "experimental"),
    ("224.0.0.1-10.0.0.1", "asn-unicast", "system"),
    ("255.255.0.1-10.0.0.1", "cross-asn-multicast", "system"),
    ("255.255.255.255-10.0.0.1", "broadcast", "broadcast-rn"),
    ("0-224.0.0.5", "intra-asn-multicast", "ipv4-compatible"),
]


class TestClassification:
    @pytest.mark.parametrize(("text", "class_02", "class_04"), CLASSES)
    def test_address_class(self, text, class_02, class_04):
        assert A(text).address_class == class_02
        with draft.use("04"):
            assert A(text).address_class == class_04

    def test_rine_moved_from_100_to_200(self):
        assert A("100.0.0.1-10.0.0.1").is_rine_prefix()
        assert not A("200.0.0.1-10.0.0.1").is_rine_prefix()
        with draft.use("04"):
            assert not A("100.0.0.1-10.0.0.1").is_rine_prefix()
            assert A("200.0.0.1-10.0.0.1").is_rine_prefix()

    def test_222_moved_from_la_to_rn(self):
        la_222 = A("64500-222.1.1.1")
        rn_222 = A("222.0.0.1-10.0.0.1")
        assert la_222.is_interior_link() and not rn_222.is_interior_link()
        with draft.use("04"):
            assert not la_222.is_interior_link() and rn_222.is_interior_link()

    def test_cross_asn_multicast_is_gone(self):
        addr = A("255.255.0.1-10.0.0.1")
        assert addr.is_multicast()
        with draft.use("04"):
            assert not addr.is_multicast()
            assert addr.is_system()

    def test_broadcast_rn_in_both(self):
        addr = A("255.255.255.255-0.0.0.0")
        assert addr.is_broadcast()
        with draft.use("04"):
            assert addr.is_broadcast() and addr.is_system()

    def test_removed_reservations(self):
        interop = A("127.127.0.0-10.0.0.1")
        assert interop.is_interop_prefix()
        assert A("65534.10.0.0.1").is_private_peering_asn()
        assert A("65533.10.0.0.1").is_documentation_asn()
        with draft.use("04"):
            assert not interop.is_interop_prefix()
            assert interop.address_class == "private"
            assert not A("65534.10.0.0.1").is_private_peering_asn()
            assert not A("65533.10.0.0.1").is_documentation_asn()

    def test_unicast(self):
        assert A("64500-10.0.0.1").is_unicast()
        with draft.use("04"):
            assert A("64500-10.0.0.1").is_unicast()
            assert A("200.5.3.7-10.0.0.1").is_unicast()
            assert not A("0-10.0.0.1").is_unicast()
            assert not A("224.0.0.1-10.0.0.1").is_unicast()
            assert not A("64500-255.255.255.255").is_unicast()

    def test_la_broadcast(self):
        assert A("64500-255.255.255.255").is_la_broadcast()
        assert not A("64500-255.255.255.254").is_la_broadcast()

    def test_unchanged_in_both(self):
        for rev in ("02", "04"):
            with draft.use(rev):
                assert A("127.1.2.3-10.0.0.1").is_internal_zone()
                assert A("0-10.0.0.1").is_ipv4_compatible()


class TestCLIDraftOption:
    def run(self, *args: str, env: dict[str, str] | None = None):
        return runner.invoke(app, list(args), env=env, terminal_width=200)

    def parse_format(self, *args: str, env: dict[str, str] | None = None) -> str:
        result = self.run(*args, env=env)
        assert result.exit_code == 0, result.output
        return (
            "draft-04"
            if "Locator" in result.output and "Route space" in result.output
            else "draft-02"
        )

    def test_precedence(self):
        addr = ("addr", "parse", "64500.10.0.0.1")
        assert self.parse_format(*addr) == "draft-02"
        assert self.parse_format("--draft", "04", *addr) == "draft-04"
        assert self.parse_format(*addr, env={"IPV8LAB_DRAFT": "04"}) == "draft-04"
        assert self.parse_format("--draft", "02", *addr, env={"IPV8LAB_DRAFT": "04"}) == "draft-02"
        assert self.parse_format("--draft", "04", *addr, "--draft", "02") == "draft-02"
        assert self.parse_format("--draft", "02", *addr, "--draft", "04") == "draft-04"

    def test_no_leak_between_invocations(self):
        assert self.parse_format("--draft", "04", "addr", "parse", "64500.10.0.0.1") == "draft-04"
        assert self.parse_format("addr", "parse", "64500.10.0.0.1") == "draft-02"

    def test_global_option_reaches_other_commands(self, tmp_path):
        out = tmp_path / "p.bin"
        result = self.run(
            "--draft",
            "04",
            "packet",
            "build",
            "--src",
            "64500-10.0.0.1",
            "--dst",
            "64501-10.0.0.2",
            "--json",
            "-o",
            str(out),
        )
        assert json.loads(result.output.split("\nWritten")[0])["draft"] == "04"
        assert out.read_bytes()[0] >> 4 == 8 and len(out.read_bytes()) == 32

    def test_rejects_unknown_revision(self):
        assert self.run("--draft", "03", "addr", "parse", "64500.10.0.0.1").exit_code == 2


def test_af_inet8_is_46():
    from ipv8lab.socket_api import AF_INET8

    assert AF_INET8 == 46


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("x.1.2.3.4", "Invalid ASN"),
        ("4294967296.1.2.3.4", "ASN must be"),
        ("64500.1.x.3.4", "Non-integer octet"),
    ],
)
def test_asn_notation_errors(text, error):
    from ipv8lab.errors import IPv8LabError

    with pytest.raises(IPv8LabError, match=error):
        IPv8Address.parse(text)
