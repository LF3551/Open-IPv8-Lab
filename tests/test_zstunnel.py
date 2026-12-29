# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.zstunnel (zoneserver-00 Section 11)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ipv8lab import ed25519, zstunnel
from ipv8lab.oauth8 import Issuer, TokenError
from ipv8lab.zstunnel import (
    ClientTunnels,
    KeyPair,
    ManagementTunnel,
    PeerState,
    SiteEnd,
    TunnelError,
    fingerprint,
    handshake,
    passes,
    pseudowire_up,
    session_kind,
    x25519,
)

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision

h = bytes.fromhex


# --- X25519 (RFC 7748) --------------------------------------------------------------------------------


class TestX25519:
    def test_rfc7748_section_5_2(self):
        assert (
            x25519(
                h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            ).hex()
            == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        )
        assert (
            x25519(
                h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
            ).hex()
            == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        )

    def test_rfc7748_section_6_1(self):
        alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        bob = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        assert (
            zstunnel.public_key(alice).hex()
            == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        )
        assert (
            zstunnel.public_key(bob).hex()
            == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        )
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assert x25519(alice, zstunnel.public_key(bob)).hex() == shared
        assert x25519(bob, zstunnel.public_key(alice)).hex() == shared

    def test_iterated_once(self):
        """RFC 7748 Section 5.2: one iteration from k = u = 9."""
        k = zstunnel.BASE_POINT
        assert (
            x25519(k, k).hex() == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
        )

    @pytest.mark.parametrize("seed", range(4))
    def test_matches_the_cryptography_package(self, seed):
        secret = bytes([seed + 7]) * 32
        theirs = X25519PrivateKey.from_private_bytes(secret)
        raw = theirs.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert zstunnel.public_key(secret) == raw
        other = X25519PrivateKey.from_private_bytes(bytes([seed + 100]) * 32)
        other_pub = other.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        assert x25519(secret, other_pub) == theirs.exchange(
            X25519PublicKey.from_public_bytes(other_pub)
        )

    def test_lengths(self):
        with pytest.raises(TunnelError):
            x25519(bytes(31), zstunnel.BASE_POINT)
        with pytest.raises(TunnelError):
            x25519(bytes(32), bytes(31))

    def test_first_boot_and_fingerprint(self):
        keys = KeyPair.first_boot(lambda n: bytes([5]) * n)
        assert keys.public == zstunnel.public_key(bytes([5]) * 32)
        assert keys.fingerprint.startswith("SHA256:") and "=" not in keys.fingerprint
        assert len(keys.fingerprint) == 7 + 43
        assert KeyPair.first_boot().public != KeyPair.first_boot().public  # os.urandom by default


# --- Site to site (11.2) --------------------------------------------------------------------------------


def ends(**kw) -> tuple[SiteEnd, SiteEnd]:
    a = SiteEnd(
        "zs-a", 64500, KeyPair.first_boot(lambda n: b"a" * n), "203.0.113.9", "Tunnel11", **kw
    )
    b = SiteEnd(
        "zs-b", 64500, KeyPair.first_boot(lambda n: b"b" * n), "198.51.100.9", "Tunnel11", **kw
    )
    return a, b


class TestSiteToSite:
    def test_first_contact_needs_both_confirmations(self):
        a, b = ends()
        assert not handshake(a, b)
        assert a.state is b.state is PeerState.AWAITING_CONFIRMATION
        assert a.shown == b.keys.fingerprint and b.shown == a.keys.fingerprint
        line = a.confirm()
        assert (
            line
            == f"ip remote zoneserver ipv4 203.0.113.9 tunnel 11 encrypt fingerprint {b.keys.fingerprint}"
        )
        assert not passes(a, b)  # b has not confirmed yet
        b.confirm()
        assert passes(a, b) and a.shared_secret() == b.shared_secret()

    def test_rebuilt_zone_server_repairs_without_prompting(self):
        a, b = ends()
        handshake(a, b)
        a.confirm()
        b.confirm()
        rebuilt = SiteEnd("zs-a", 64500, a.keys, "203.0.113.9", "Tunnel11", recorded=a.recorded)
        assert handshake(rebuilt, b) and rebuilt.shown is None and rebuilt.alarms == []

    def test_a_different_key_is_refused_with_an_alarm(self):
        a, b = ends()
        handshake(a, b)
        a.confirm()
        b.confirm()
        new_keys = SiteEnd(
            "zs-a",
            64500,
            KeyPair.first_boot(lambda n: b"x" * n),
            "203.0.113.9",
            "Tunnel11",
            recorded=a.recorded,
        )
        assert not handshake(new_keys, b)
        assert b.state is PeerState.REFUSED and b.alarms and "presented" in b.alarms[0]
        with pytest.raises(TunnelError, match="not been accepted"):
            b.shared_secret()

    def test_confirm_without_a_pending_key(self):
        a, _ = ends()
        with pytest.raises(TunnelError, match="awaits"):
            a.confirm()

    def test_unencrypted_tunnel(self):
        a, b = ends(encrypt=False)
        assert handshake(a, b) and passes(a, b) and a.state is None
        assert a.config_line() == "ip remote zoneserver ipv4 203.0.113.9 tunnel 11"

    def test_encrypt_must_match(self):
        a, _ = ends()
        _, b = ends(encrypt=False)
        with pytest.raises(TunnelError, match="agree"):
            handshake(a, b)

    def test_config_line_before_acceptance(self):
        a, _ = ends()
        assert a.config_line() == "ip remote zoneserver ipv4 203.0.113.9 tunnel 11 encrypt"

    def test_routes_and_pseudowires(self):
        assert session_kind(64500, 64500) == "ibgp" and session_kind(64500, 64501) == "ebgp-vpnv4"
        a, b = ends()
        assert not pseudowire_up(a, None) and not pseudowire_up(None, b)
        handshake(a, b)
        assert not pseudowire_up(a, b)
        a.confirm()
        b.confirm()
        assert pseudowire_up(a, b)


# --- Client tunnels (11.3) ------------------------------------------------------------------------------

SECRET = bytes(range(32))
ISSUER = Issuer("https://zs.example/oauth8", {"k1": ed25519.public_key(SECRET)})
CLAIMS = {
    "sub": "alice",
    "aud": "zs.example",
    "exp": 5000,
    "iat": 0,
    "jti": "t-1",
    "ipv8:rn": ["64500"],
    "ipv8:device": "laptop-7",
}


class TestClientTunnels:
    def tunnels(self) -> ClientTunnels:
        return ClientTunnels(ISSUER, "zs.example", frozenset({64500}))

    def test_key_bound_to_the_token(self):
        t = self.tunnels()
        pub = zstunnel.public_key(b"c" * 32)
        key = t.register(pub, ISSUER.issue("k1", SECRET, CLAIMS), 10, device="laptop-7")
        assert (key.sub, key.device, key.jti, key.rn) == ("alice", "laptop-7", "t-1", 64500)
        assert t.arriving_rn(pub) == 64500 and fingerprint(pub) in t.events[0]

    def test_no_valid_token_no_key(self):
        t = self.tunnels()
        pub = zstunnel.public_key(b"c" * 32)
        with pytest.raises(TokenError):
            t.register(pub, ISSUER.issue("k1", SECRET, CLAIMS), 10, device="phone-2")
        with pytest.raises(TokenError, match="expired"):
            t.register(pub, ISSUER.issue("k1", SECRET, CLAIMS), 6000, device="laptop-7")
        assert t.keys == {}
        with pytest.raises(TunnelError, match="Unknown client key"):
            t.arriving_rn(pub)
        with pytest.raises(TunnelError, match="32 octets"):
            t.register(pub[:31], ISSUER.issue("k1", SECRET, CLAIMS), 10, device="laptop-7")

    def test_removed_on_revocation(self):
        t = self.tunnels()
        one, two = zstunnel.public_key(b"c" * 32), zstunnel.public_key(b"d" * 32)
        t.register(one, ISSUER.issue("k1", SECRET, CLAIMS), 10, device="laptop-7")
        t.register(two, ISSUER.issue("k1", SECRET, {**CLAIMS, "jti": "t-2"}), 10, device="laptop-7")
        assert t.revoke("t-1") == 1 and list(t.keys) == [two]
        assert t.revoke("t-1") == 0


# --- Management tunnels (11.4) ------------------------------------------------------------------------------


def test_management_tunnel():
    m = ManagementTunnel("mgmt.example.net")
    assert not m.inbound_port_needed and m.vrf == "Mgmt-vrf"
    with pytest.raises(TunnelError, match="management table"):
        ManagementTunnel("mgmt.example.net", vrf="default")
    with pytest.raises(TunnelError, match="Layer 2"):
        ManagementTunnel("mgmt.example.net", layer2=True)
