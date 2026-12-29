# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Zone Server tunnels per draft-thain-zoneserver-00 Section 11.

- Keys (11.1): each Zone Server generates a WireGuard (Curve25519) key pair at
  first boot; X25519 per RFC 7748 in pure Python, checked against the RFC's
  vectors and the ``cryptography`` package. Not constant-time: for the lab.
- Site to site (11.2): with ``encrypt`` both Zone Servers accept each other's
  key before any traffic passes, as first-contact SSH host keys are accepted;
  the accepted fingerprint is recorded in the configuration, so a rebuilt Zone
  Server re-pairs without prompting, and a peer presenting a different key is
  refused with an alarm. Routes go over the tunnel by iBGP for the same Route
  Number and eBGP over VPNv4 for different ones. A pseudowire between the two
  is carried inside the tunnel and stays down without it.
- Client tunnels (11.3): a client key is accepted only with a valid OAuth8
  token, recorded against ``sub`` and ``ipv8:device``, removed on revocation;
  its traffic arrives in the Route Number the token authorises.
- Management tunnels (11.4): dialled out (no inbound port), in the management
  table, never a Layer 2 pseudowire.

Fingerprints are written ``SHA256:<base64 of SHA-256 of the public key>``, as SSH
writes them; the draft does not fix a format.
"""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from ipv8lab import locator, oauth8
from ipv8lab.errors import IPv8LabError

_P = 2**255 - 19
_A24 = 121665


class TunnelError(IPv8LabError):
    """A tunnel operation the Zone Server refuses."""


# --- X25519 (RFC 7748 Section 5) --------------------------------------------------------------------


def _clamp(k: bytes) -> int:
    if len(k) != 32:
        raise TunnelError("An X25519 scalar is 32 octets")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    if len(u) != 32:
        raise TunnelError("An X25519 u-coordinate is 32 octets")
    scalar = _clamp(k)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    # RFC 7748 ends with a conditional swap on the last bit; clamping makes bit 0 zero,
    # so after the last step swap is always 0 and there is nothing to undo.
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


BASE_POINT = (9).to_bytes(32, "little")


def public_key(secret: bytes) -> bytes:
    return x25519(secret, BASE_POINT)


def fingerprint(public: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(public).digest()).rstrip(b"=").decode()


@dataclass(frozen=True, slots=True)
class KeyPair:
    secret: bytes
    public: bytes

    @classmethod
    def first_boot(cls, random: Callable[[int], bytes] = os.urandom) -> KeyPair:
        secret = random(32)
        return cls(secret, public_key(secret))

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public)


# --- Site to site (11.2) --------------------------------------------------------------------------------


class PeerState(str, Enum):
    AWAITING_CONFIRMATION = "awaiting-confirmation"
    ACCEPTED = "accepted"
    REFUSED = "refused"


@dataclass
class SiteEnd:
    """One Zone Server's end of a site-to-site tunnel."""

    name: str
    rn: int
    keys: KeyPair
    remote_address: str
    tunnel: str
    encrypt: bool = True
    recorded: str | None = None  # the accepted peer fingerprint, from the configuration
    state: PeerState | None = None
    shown: str | None = None  # the fingerprint on the console, awaiting confirmation
    alarms: list[str] = field(default_factory=list)
    _peer_key: bytes | None = None

    def present(self, peer_public: bytes) -> PeerState:
        """The peer presents its key."""
        fp = fingerprint(peer_public)
        if self.recorded is None:
            self.state, self.shown, self._peer_key = (
                PeerState.AWAITING_CONFIRMATION,
                fp,
                peer_public,
            )
        elif fp == self.recorded:
            self.state, self.shown, self._peer_key = PeerState.ACCEPTED, None, peer_public
        else:
            self.state, self.shown, self._peer_key = PeerState.REFUSED, None, None
            self.alarms.append(
                f"{self.tunnel}: {self.remote_address} presented {fp}, recorded {self.recorded}"
            )
        return self.state

    def confirm(self) -> str:
        """The operator accepts the fingerprint on the console; returns the configuration line recording it."""
        if self.state is not PeerState.AWAITING_CONFIRMATION or self.shown is None:
            raise TunnelError("No fingerprint awaits confirmation")
        self.recorded, self.state, self.shown = self.shown, PeerState.ACCEPTED, None
        return self.config_line()

    def config_line(self) -> str:
        number = self.tunnel.lower().removeprefix("tunnel")
        line = f"ip remote zoneserver ipv4 {self.remote_address} tunnel {number}"
        if self.encrypt:
            line += " encrypt"
            if self.recorded:
                line += f" fingerprint {self.recorded}"
        return line

    def shared_secret(self) -> bytes:
        if self.state is not PeerState.ACCEPTED or self._peer_key is None:
            raise TunnelError("The peer's key has not been accepted")
        return x25519(self.keys.secret, self._peer_key)


def handshake(a: SiteEnd, b: SiteEnd) -> bool:
    """Both ends present their keys; traffic passes only when each has accepted the other's."""
    if not (a.encrypt and b.encrypt):
        if a.encrypt or b.encrypt:
            raise TunnelError("Both ends must agree on encrypt")
        return True
    a.present(b.keys.public)
    b.present(a.keys.public)
    return passes(a, b)


def passes(a: SiteEnd, b: SiteEnd) -> bool:
    if not (a.encrypt or b.encrypt):
        return True
    return a.state is PeerState.ACCEPTED and b.state is PeerState.ACCEPTED


def session_kind(local_rn: int, peer_rn: int) -> str:
    """Routes over the tunnel: iBGP for the same Route Number, eBGP over VPNv4 for different ones."""
    return "ibgp" if local_rn == peer_rn else "ebgp-vpnv4"


def pseudowire_up(a: SiteEnd | None, b: SiteEnd | None) -> bool:
    """A pseudowire between two Zone Servers rides inside their tunnel, and is down without one."""
    return a is not None and b is not None and passes(a, b)


# --- Client tunnels (11.3) --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ClientKey:
    public: bytes
    sub: str
    device: str | None
    jti: str
    rn: int


@dataclass
class ClientTunnels:
    issuer: oauth8.Issuer
    audience: str
    served_rns: frozenset[int]
    keys: dict[bytes, ClientKey] = field(default_factory=dict)
    events: list[str] = field(default_factory=list)

    def register(
        self, public: bytes, token: str, now: float, *, device: str | None = None
    ) -> ClientKey:
        """Accept a client key only with a valid token; record it against sub and device."""
        if len(public) != 32:
            raise TunnelError("A WireGuard public key is 32 octets")
        grant = oauth8.validate(
            token,
            self.issuer,
            audience=self.audience,
            now=now,
            served_rns=self.served_rns,
            device=device,
        )
        key = ClientKey(public, grant.sub, grant.device, grant.jti, grant.rn)
        self.keys[public] = key
        self.events.append(
            f"Client key {fingerprint(public)} for {grant.sub} in {locator.render_rn(grant.rn)}"
        )
        return key

    def revoke(self, jti: str) -> int:
        gone = [k for k, v in self.keys.items() if v.jti == jti]
        for k in gone:
            del self.keys[k]
        return len(gone)

    def arriving_rn(self, public: bytes) -> int:
        """Traffic from a client tunnel arrives in the Route Number the token authorises."""
        key = self.keys.get(public)
        if key is None:
            raise TunnelError("Unknown client key")
        return key.rn


# --- Management tunnels (11.4) --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ManagementTunnel:
    remote: str
    vrf: str = "Mgmt-vrf"
    layer2: bool = False

    def __post_init__(self) -> None:
        if self.vrf != "Mgmt-vrf":
            raise TunnelError("A management tunnel is in the management table")
        if self.layer2:
            raise TunnelError("A management tunnel is never a Layer 2 pseudowire")

    @property
    def inbound_port_needed(self) -> bool:
        return False  # the Zone Server dials out
