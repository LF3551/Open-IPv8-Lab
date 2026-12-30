# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.ed25519 and ipv8lab.oauth8 (zoneserver-00 Sections 8.1, 8.2)."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ipv8lab import ed25519, oauth8
from ipv8lab.oauth8 import Issuer, TokenError, validate

pytestmark = pytest.mark.draft02  # the modules follow -04 whatever the revision


# --- Ed25519 (RFC 8032) ------------------------------------------------------------------------------

# RFC 8032 Section 7.1, TEST 1, 2 and 3.
VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


class TestEd25519:
    @pytest.mark.parametrize(("secret", "public", "message", "signature"), VECTORS)
    def test_rfc8032_vectors(self, secret, public, message, signature):
        sk, msg = bytes.fromhex(secret), bytes.fromhex(message)
        assert ed25519.public_key(sk).hex() == public
        assert ed25519.sign(sk, msg).hex() == signature
        assert ed25519.verify(bytes.fromhex(public), msg, bytes.fromhex(signature))

    @pytest.mark.parametrize("seed", range(5))
    def test_matches_the_cryptography_package(self, seed):
        sk = bytes([seed]) * 32
        theirs = Ed25519PrivateKey.from_private_bytes(sk)
        message = b"ipv8 token %d" % seed
        assert ed25519.sign(sk, message) == theirs.sign(message)
        pub = ed25519.public_key(sk)
        Ed25519PublicKey.from_public_bytes(pub).verify(
            ed25519.sign(sk, message), message
        )  # raises if bad
        assert ed25519.verify(pub, message, theirs.sign(message))

    def test_rejections(self):
        sk = bytes(32)
        pub, sig = ed25519.public_key(sk), ed25519.sign(sk, b"m")
        assert not ed25519.verify(pub, b"n", sig)
        assert not ed25519.verify(pub, b"m", sig[:-1])
        assert not ed25519.verify(pub, b"m", sig[:63] + bytes([sig[63] ^ 0x01]))
        big_s = sig[:32] + (2**253).to_bytes(32, "little")  # s >= L
        assert not ed25519.verify(pub, b"m", big_s)
        not_a_point = (2).to_bytes(32, "little")  # y = 2 is not on the curve
        assert not ed25519.verify(not_a_point, b"m", sig)
        assert not ed25519.verify(pub, b"m", not_a_point + sig[32:])
        assert not ed25519.verify(ed25519.public_key(bytes([1]) * 32), b"m", sig)
        with pytest.raises(ed25519.Ed25519Error):
            ed25519.verify(pub[:31], b"m", sig)
        with pytest.raises(ed25519.Ed25519Error):
            ed25519.public_key(bytes(31))
        with pytest.raises(ed25519.Ed25519Error):
            ed25519._decompress(bytes(31))

    def test_y_equal_p_is_not_a_point(self):
        assert ed25519._recover_x(ed25519._P, 0) is None

    def test_x_zero(self):
        assert ed25519._recover_x(1, 0) == 0  # (0, 1) is the identity
        assert ed25519._recover_x(1, 1) is None  # -0 is not a valid encoding


# --- OAuth8 tokens ------------------------------------------------------------------------------------

SECRET = bytes(range(32))
OTHER_SECRET = bytes(range(1, 33))
ISSUER = Issuer("https://zs.example/oauth8", {"k1": ed25519.public_key(SECRET)})
SERVED = frozenset({64500, 1115169})
CLAIMS = {
    "sub": "alice",
    "aud": "zs.example",
    "exp": 2000,
    "iat": 1000,
    "jti": "t-1",
    "ipv8:rn": ["64500", "0.17.4.33"],
    "ipv8:mode": "strict",
    "ipv8:device": "laptop-7",
    "ipv8:vlan": 20,
    "ipv8:accept-ports": ["443"],
    "ipv8:program": "com.company.webserver",
}


def token(**changes) -> str:
    claims = {**CLAIMS, **changes}
    claims = {k: v for k, v in claims.items() if v is not None}
    return ISSUER.issue("k1", SECRET, claims)


def check(tok: str, **kw):
    kw.setdefault("audience", "zs.example")
    kw.setdefault("now", 1500)
    kw.setdefault("served_rns", SERVED)
    kw.setdefault("device", "laptop-7")
    return validate(tok, ISSUER, **kw)


def forge(header: dict, body: dict, signature: bytes = b"sig") -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()  # noqa: E731
    sig = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(body)}.{sig}"


class TestTokens:
    def test_valid(self):
        g = check(token())
        assert (g.sub, g.jti, g.exp, g.rns, g.rn) == (
            "alice",
            "t-1",
            2000.0,
            (64500, 1115169),
            64500,
        )
        assert (g.mode, g.device, g.vlan) == ("strict", "laptop-7", 20)
        assert g.claims["ipv8:accept-ports"] == ["443"] and "sub" not in g.claims

    def test_header_is_eddsa(self):
        header = json.loads(base64.urlsafe_b64decode(token().split(".")[0] + "=="))
        assert header == {"alg": "EdDSA", "typ": "JWT", "kid": "k1"}

    def test_aud_list_and_optional_claims(self):
        g = check(
            token(
                aud=["other", "zs.example"],
                **{"ipv8:mode": None, "ipv8:device": None, "ipv8:vlan": None},
            )
        )
        assert g.mode is None and g.device is None and g.vlan is None

    def test_issue_refuses_a_foreign_key(self):
        with pytest.raises(TokenError, match="not this issuer"):
            ISSUER.issue("k1", OTHER_SECRET, CLAIMS)
        with pytest.raises(TokenError, match="not this issuer"):
            ISSUER.issue("k9", SECRET, CLAIMS)

    @pytest.mark.parametrize(
        ("header", "match"),
        [
            ({"alg": "none"}, "Unsigned"),
            ({"alg": "HS256", "kid": "k1"}, "symmetric"),
            ({"alg": "HS512", "kid": "k1"}, "symmetric"),
            ({"alg": "RS256", "kid": "k1"}, "not supported"),
            ({"alg": "EdDSA", "kid": "k2"}, "Unknown key"),
            ({"alg": "EdDSA", "kid": "k1"}, "Bad signature"),
        ],
    )
    def test_algorithms_and_signatures(self, header, match):
        with pytest.raises(TokenError, match=match):
            check(forge(header, {**CLAIMS, "iss": ISSUER.name}))

    def test_empty_signature_is_unsigned(self):
        with pytest.raises(TokenError, match="Unsigned"):
            check(forge({"alg": "EdDSA", "kid": "k1"}, CLAIMS, b""))

    def test_tampered_body(self):
        h, _, s = token().split(".")
        body = (
            base64.urlsafe_b64encode(
                json.dumps({**CLAIMS, "iss": ISSUER.name, "ipv8:rn": ["1115169"]}).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        with pytest.raises(TokenError, match="Bad signature"):
            check(f"{h}.{body}.{s}")

    @pytest.mark.parametrize(
        ("changes", "kw", "match"),
        [
            ({"jti": None}, {}, "Missing claims: jti"),
            ({"sub": None, "iat": None}, {}, "Missing claims: sub, iat"),
            ({"aud": "elsewhere"}, {}, "not issued for"),
            ({}, {"now": 2000}, "expired"),
            ({"exp": "2000"}, {}, "numbers"),
            ({"iat": "1000"}, {}, "numbers"),
            ({}, {"revoked": {"t-1"}}, "revoked"),
            ({}, {"device": "phone-2"}, "another device"),
            ({}, {"device": None}, "another device"),
            ({"ipv8:mode": "pnp"}, {}, "normal or strict"),
            ({"ipv8:vlan": 0}, {}, "1-4094"),
            ({"ipv8:vlan": 4095}, {}, "1-4094"),
            ({"ipv8:vlan": "20"}, {}, "1-4094"),
            ({"ipv8:vlan": True}, {}, "1-4094"),
            ({"ipv8:rn": []}, {}, "non-empty"),
            ({"ipv8:rn": "64500"}, {}, "non-empty"),
            ({"ipv8:rn": None}, {}, "non-empty"),
            ({"ipv8:rn": ["64500", "1.2.3"]}, {}, "Bad Route Number"),
            ({"ipv8:rn": ["64500", "64501"]}, {}, "64501, not served"),
            ({"ipv8:device": 7}, {}, "string"),
            ({"ipv8:program": ["x"]}, {}, "string"),
            ({"ipv8:accept-ports": "443"}, {}, "array"),
            ({"ipv8:initiate-destinations": "db"}, {}, "array"),
        ],
    )
    def test_refused(self, changes, kw, match):
        with pytest.raises(TokenError, match=match):
            check(token(**changes), **kw)

    def test_wrong_issuer(self):
        other = Issuer("https://evil.example", ISSUER.keys)
        with pytest.raises(TokenError, match="Issuer"):
            check(other.issue("k1", SECRET, CLAIMS))

    def test_one_unserved_rn_refuses_the_whole_token(self):
        """Section 8.2: refused, not partially applied."""
        with pytest.raises(TokenError, match="not served"):
            check(token(), served_rns=frozenset({64500}))

    @pytest.mark.parametrize(
        "bad", ["a.b", "a.b.c.d", "!!!.e30.c2ln", "e30.bm90LWpzb24.c2ln", "W10.e30.c2ln"]
    )
    def test_malformed(self, bad):
        with pytest.raises(TokenError, match="Malformed|three parts"):
            check(bad)

    def test_bad_base64(self):
        with pytest.raises(TokenError, match="encoding"):
            oauth8._unb64("a")


# --- The key store (Sections 8.1 and 15) -----------------------------------------------------


class TestKeyStore:
    def store(self) -> oauth8.KeyStore:
        return oauth8.KeyStore("https://zs.example/oauth8", "k1", SECRET)

    def test_issue_and_validate(self):
        ks = self.store()
        assert ks.issuer.keys == {"k1": ed25519.public_key(SECRET)}
        assert (
            validate(
                ks.issue(CLAIMS),
                ks.issuer,
                audience="zs.example",
                now=1500,
                served_rns=SERVED,
                device="laptop-7",
            ).sub
            == "alice"
        )

    def test_never_exported_through_management(self):
        ks = self.store()
        with pytest.raises(TokenError, match="management interface"):
            ks.export(via_management_interface=True)
        assert ks.export(via_management_interface=False) == SECRET  # to the pair member
        assert repr(SECRET) not in repr(ks)  # the key never shows in logs or tracebacks

    def test_rotation_revokes_every_token_of_the_old_key(self):
        ks = self.store()
        old_token = ks.issue(CLAIMS)
        ks.rotate("k2", OTHER_SECRET)
        with pytest.raises(TokenError, match="Unknown key 'k1'"):
            validate(
                old_token,
                ks.issuer,
                audience="zs.example",
                now=1500,
                served_rns=SERVED,
                device="laptop-7",
            )
        new = validate(
            ks.issue(CLAIMS),
            ks.issuer,
            audience="zs.example",
            now=1500,
            served_rns=SERVED,
            device="laptop-7",
        )
        assert new.sub == "alice" and ks.events == [
            "Signing key rotated from k1 to k2: tokens signed by k1 are revoked"
        ]

    def test_rotation_needs_a_new_key_id_and_a_proper_key(self):
        ks = self.store()
        with pytest.raises(TokenError, match="new key ID"):
            ks.rotate("k1", OTHER_SECRET)
        with pytest.raises(TokenError, match="32 octets"):
            ks.rotate("k2", bytes(31))
        with pytest.raises(TokenError, match="32 octets"):
            oauth8.KeyStore("i", "k", bytes(16))
