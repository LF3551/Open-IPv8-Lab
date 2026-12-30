# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""OAuth8 tokens per draft-thain-zoneserver-00 Section 8.1 and 8.2.

Signed JSON Web Tokens with an asymmetric algorithm only: this lab signs with
EdDSA (Ed25519, RFC 8037) through :mod:`ipv8lab.ed25519`. An unsigned token
(``alg: none``) or one with a symmetric algorithm (``HS256`` and the rest) is
refused, as is any algorithm this lab does not verify.

Validation (8.3 step 3) checks the signature against the issuer's keys, the
registered claims iss, sub, aud, exp, iat and jti, revocation, ``ipv8:device``
against the requesting device, the types of the IPv8 claims of Table 6, and
that every Route Number in ``ipv8:rn`` is served on the requesting interface: a
token naming one that is not is refused, not partially applied.

The -02 ``zoneserver.OAuth8Cache`` (HS256) is unchanged.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass, field

from ipv8lab import ed25519, locator
from ipv8lab.errors import IPv8LabError

ALGORITHM = "EdDSA"
REGISTERED = ("iss", "sub", "aud", "exp", "iat", "jti")
MODES = ("normal", "strict")
_ARRAYS = ("ipv8:accept-ports", "ipv8:initiate-ports", "ipv8:initiate-destinations")
_STRINGS = ("ipv8:device", "ipv8:program", "ipv8:service", "ipv8:acl-mode")


class TokenError(IPv8LabError):
    """Why a token is refused."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise TokenError("Malformed token encoding") from exc


@dataclass(frozen=True, slots=True)
class Issuer:
    """One Route Number's issuer: identity and the signing key set its Zone Servers share."""

    name: str
    keys: Mapping[str, bytes]  # kid -> Ed25519 public key

    def issue(self, kid: str, secret: bytes, claims: Mapping[str, object]) -> str:
        if kid not in self.keys or ed25519.public_key(secret) != self.keys[kid]:
            raise TokenError(f"Key {kid!r} is not this issuer's")
        header = {"alg": ALGORITHM, "typ": "JWT", "kid": kid}
        body = {"iss": self.name, **claims}
        signing_input = f"{_b64(json.dumps(header, separators=(',', ':')).encode())}.{_b64(json.dumps(body, separators=(',', ':')).encode())}"
        return f"{signing_input}.{_b64(ed25519.sign(secret, signing_input.encode()))}"


@dataclass
class KeyStore:
    """The Zone Server's signing keys (zoneserver-00 Sections 8.1 and 15).

    Signing keys are held here and never exported through the management interface.
    Rotation installs a new key and drops the old one from the issuer's key set, which
    revokes every token the old key signed.
    """

    name: str
    kid: str
    _secret: bytes = field(repr=False)
    events: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if len(self._secret) != 32:
            raise TokenError("An Ed25519 secret key is 32 octets")

    @property
    def issuer(self) -> Issuer:
        """The issuer identity and the public key set the Zone Servers of one RN share."""
        return Issuer(self.name, {self.kid: ed25519.public_key(self._secret)})

    def issue(self, claims: Mapping[str, object]) -> str:
        return self.issuer.issue(self.kid, self._secret, claims)

    def export(self, *, via_management_interface: bool) -> bytes:
        if via_management_interface:
            raise TokenError("Signing keys are never exported through the management interface")
        return self._secret  # to the pair member's key store, over the synchronisation channel

    def rotate(self, kid: str, secret: bytes) -> None:
        if kid == self.kid:
            raise TokenError("A rotated key needs a new key ID")
        if len(secret) != 32:
            raise TokenError("An Ed25519 secret key is 32 octets")
        old = self.kid
        self.kid, self._secret = kid, secret
        self.events.append(
            f"Signing key rotated from {old} to {kid}: tokens signed by {old} are revoked"
        )


@dataclass(frozen=True, slots=True)
class Grant:
    """What a valid token grants (8.2, 8.3 step 4)."""

    sub: str
    jti: str
    exp: float
    rns: tuple[int, ...]  # the first is the default
    mode: str | None
    device: str | None
    vlan: int | None
    claims: dict[str, object]

    @property
    def rn(self) -> int:
        return self.rns[0]


def _decode(token: str) -> tuple[dict[str, object], dict[str, object], str, bytes]:
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("A token has three parts")
    try:
        header = json.loads(_unb64(parts[0]))
        body = json.loads(_unb64(parts[1]))
    except json.JSONDecodeError as exc:
        raise TokenError("Malformed token JSON") from exc
    if not isinstance(header, dict) or not isinstance(body, dict):
        raise TokenError("Malformed token JSON")
    return header, body, f"{parts[0]}.{parts[1]}", _unb64(parts[2])


def validate(
    token: str,
    issuer: Issuer,
    *,
    audience: str,
    now: float,
    served_rns: frozenset[int],
    device: str | None = None,
    revoked: frozenset[str] | set[str] = frozenset(),
) -> Grant:
    """Validate a token for admission on an interface serving *served_rns*; raise TokenError if refused."""
    header, body, signing_input, signature = _decode(token)
    alg = header.get("alg")
    if alg == "none" or not signature:
        raise TokenError("Unsigned tokens are refused")
    if isinstance(alg, str) and alg.startswith("HS"):
        raise TokenError(
            f"{alg} is a symmetric algorithm; OAuth8 tokens MUST be signed asymmetrically"
        )
    if alg != ALGORITHM:
        raise TokenError(f"Algorithm {alg!r} is not supported")
    key = issuer.keys.get(str(header.get("kid")))
    if key is None:
        raise TokenError(f"Unknown key {header.get('kid')!r}")
    if not ed25519.verify(key, signing_input.encode(), signature):
        raise TokenError("Bad signature")
    missing = [c for c in REGISTERED if c not in body]
    if missing:
        raise TokenError(f"Missing claims: {', '.join(missing)}")
    if body["iss"] != issuer.name:
        raise TokenError(f"Issuer {body['iss']!r} is not {issuer.name!r}")
    aud = body["aud"]
    if audience not in (aud if isinstance(aud, list) else [aud]):
        raise TokenError(f"Token not issued for {audience!r}")
    exp, iat = body["exp"], body["iat"]
    if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
        raise TokenError("exp and iat are numbers")
    if now >= exp:
        raise TokenError("Token expired")
    jti = str(body["jti"])
    if jti in revoked:
        raise TokenError(f"Token {jti} revoked")
    for name in _STRINGS:
        if name in body and not isinstance(body[name], str):
            raise TokenError(f"{name} is a string")
    for name in _ARRAYS:
        if name in body and not isinstance(body[name], list):
            raise TokenError(f"{name} is an array")
    token_device = body.get("ipv8:device")
    if token_device is not None and token_device != device:
        raise TokenError("Token bound to another device")
    mode = body.get("ipv8:mode")
    if mode is not None and mode not in MODES:
        raise TokenError(f"ipv8:mode is normal or strict, got {mode!r}")
    vlan = body.get("ipv8:vlan")
    if vlan is not None and (
        isinstance(vlan, bool) or not isinstance(vlan, int) or not 1 <= vlan <= 4094
    ):
        raise TokenError("ipv8:vlan is an integer 1-4094")
    raw_rns = body.get("ipv8:rn")
    if not isinstance(raw_rns, list) or not raw_rns:
        raise TokenError("ipv8:rn is a non-empty array")
    try:
        rns = tuple(locator.parse_rn(str(r)) for r in raw_rns)
    except IPv8LabError as exc:
        raise TokenError(f"Bad Route Number in ipv8:rn: {exc}") from exc
    unserved = [locator.render_rn(r) for r in rns if r not in served_rns]
    if unserved:
        raise TokenError(f"ipv8:rn names {', '.join(unserved)}, not served on this interface")
    return Grant(
        str(body["sub"]),
        jti,
        float(exp),
        rns,
        str(mode) if mode is not None else None,
        str(token_device) if token_device is not None else None,
        vlan,
        {k: v for k, v in body.items() if k.startswith("ipv8:")},
    )
