# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Pseudowires per draft-thain-support8-00 Section 4.6.

A cross-connect is a Layer 2 pseudowire between two devices; an interface in one
carries no Layer 3 address.

- Configuration: the classic line ``xconnect <peer> <vc-id> encapsulation ipv8|mpls
  [encrypt|no encrypt]`` and the IOS-XE form (``interface pseudowireN`` with
  ``encapsulation`` and ``neighbor``, plus ``l2vpn xconnect context``). The running
  configuration keeps the IOS-XE form; a classic line is converted to it, with the
  pseudowire and context numbered after the VC ID and marked as converted, and a
  comment above the VC ID, because a mismatch is the commonest fault. The peer is
  ``<RN>-<LA>`` or an IPv4 address (a Route Connect RN is allowed).
- Agreement: a pseudowire stays down until both ends agree on VC ID and MTU (an
  explicit override may bring it up despite an MTU mismatch), and a mismatch is
  reported with its reason. Attachment circuits need not match.
- Encryption: an ipv8 pseudowire is carried inside the WireGuard tunnel between the
  two Zone Servers by default and stays down without one; ``no encrypt`` carries it
  bare. An mpls pseudowire is never encrypted.
- EoIPv8: the Ethernet frame behind an L2TPv3 data header (session ID = VC ID, an
  optional cookie) in an IPv4 packet (protocol 115) behind the shim; the far end
  selects the pseudowire by session ID, checks the cookie and emits the frame with no
  Layer 3 lookup.
- EoMPLS (RFC 4448), REQUIRED on a Zone Server: static labels, the control word off at
  both ends in this implementation, a control-word mismatch detected and reported.
- MTU: 9000 by default, 64 to 9216, scaled back where the path cannot carry it, with a
  warning.
- Stitching: two pseudowires in one context form a multi-segment pseudowire, and the
  segments may use different encapsulations.
"""

from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ipv8lab import locator, shim
from ipv8lab.errors import IPv8LabError

DEFAULT_MTU = 9000
MTU_RANGE = (64, 9216)
PROTO_L2TPV3 = 115
L2TPV3_OVERHEAD = 4  # session ID; plus the cookie
ETHERNET_HEADER = 14
MPLS_LABEL_RANGE = (16, 2**20 - 1)


class PseudowireError(IPv8LabError):
    """A pseudowire configuration or frame the device refuses."""


class Encapsulation(str, Enum):
    IPV8 = "ipv8"
    MPLS = "mpls"


def parse_peer(text: str) -> tuple[int | None, int]:
    """``<RN>-<LA>`` or a plain IPv4 address (RN None)."""
    try:
        if "-" in text:
            rn_text, _, la_text = text.partition("-")
            return locator.parse_rn(rn_text), int(ipaddress.IPv4Address(la_text))
        return None, int(ipaddress.IPv4Address(text))
    except (ValueError, IPv8LabError) as exc:
        raise PseudowireError(f"Bad peer {text!r}: {exc}") from exc


def render_peer(peer: tuple[int | None, int]) -> str:
    rn, la = peer
    return str(ipaddress.IPv4Address(la)) if rn is None else locator.render_locator(rn, la)


@dataclass
class Pseudowire:
    name: str
    encapsulation: Encapsulation
    peer: tuple[int | None, int]
    vc_id: int
    mtu: int = DEFAULT_MTU
    encrypt: bool = True
    control_word: bool = False
    local_label: int | None = None
    remote_label: int | None = None
    cookie: bytes = b""
    mtu_override: bool = False
    converted_from: str | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.vc_id <= 2**32 - 1:
            raise PseudowireError("A VC ID is 1 to 4294967295")
        if not MTU_RANGE[0] <= self.mtu <= MTU_RANGE[1]:
            raise PseudowireError(f"A pseudowire MTU is {MTU_RANGE[0]} to {MTU_RANGE[1]}")
        if len(self.cookie) not in (0, 4, 8):
            raise PseudowireError("An L2TPv3 cookie is 0, 4 or 8 octets")
        if self.encapsulation is Encapsulation.MPLS:
            self.encrypt = False  # the equipment it meets cannot be assumed to decrypt
            for label in (self.local_label, self.remote_label):
                if label is not None and not MPLS_LABEL_RANGE[0] <= label <= MPLS_LABEL_RANGE[1]:
                    raise PseudowireError("Static labels are 16 to 1048575")
        if self.control_word and self.encapsulation is Encapsulation.IPV8:
            raise PseudowireError("The control word belongs to EoMPLS")


# --- Configuration ---------------------------------------------------------------------------------


@dataclass
class Context:
    name: str
    members: list[str] = field(default_factory=list)  # interfaces and pseudowires

    @property
    def stitched(self) -> bool:
        return sum(1 for m in self.members if m.lower().startswith("pseudowire")) == 2


@dataclass
class L2VPN:
    pseudowires: dict[str, Pseudowire] = field(default_factory=dict)
    contexts: dict[str, Context] = field(default_factory=dict)
    layer3: dict[str, list[str]] = field(default_factory=dict)  # interface -> addresses
    warnings: list[str] = field(default_factory=list)

    def attachment(self, member: str) -> str | None:
        """The other member of *member*'s context: its pseudowire, attachment circuit or stitched segment."""
        for ctx in self.contexts.values():
            if member in ctx.members:
                others = [m for m in ctx.members if m != member]
                return others[0] if others else None
        return None


_CLASSIC = re.compile(
    r"xconnect (?P<peer>\S+) (?P<vc>\d+) encapsulation (?P<enc>ipv8|mpls)(?P<rest>(?: (?:no encrypt|encrypt|manual))*)$"
)


def parse(text: str) -> L2VPN:
    """Parse both forms; the classic line becomes the IOS-XE form, marked as converted."""
    cfg = L2VPN()
    current: tuple[str, str] | None = None  # (kind, name)
    pending: dict[str, dict[str, Any]] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("!")[0].strip()
        if not line:
            if raw.strip().startswith("!") and not raw.startswith(" "):
                current = None
            continue
        indented = raw[:1] in (" ", "\t")
        try:
            if not indented:
                current = _top(cfg, pending, line)
            elif current is None:
                raise PseudowireError(f"Indented line outside a block: {line!r}")
            else:
                _inner(cfg, pending, current, line)
        except PseudowireError as exc:
            raise PseudowireError(f"line {number}: {exc}") from exc
    for name, spec in pending.items():
        if "peer" not in spec or "vc_id" not in spec or "encapsulation" not in spec:
            raise PseudowireError(f"{name}: needs encapsulation and neighbor")
        cfg.pseudowires[name] = Pseudowire(name=name, **spec)
    for ctx in cfg.contexts.values():
        for member in ctx.members:
            if member.lower().startswith("pseudowire"):
                if member not in cfg.pseudowires:
                    raise PseudowireError(f"Context {ctx.name}: no {member}")
            elif cfg.layer3.get(member):
                raise PseudowireError(
                    f"{member} is in a cross-connect and carries no Layer 3 address"
                )
    return cfg


def _top(cfg: L2VPN, pending: dict[str, dict[str, Any]], line: str) -> tuple[str, str]:
    words = line.split()
    if words[:1] == ["interface"] and len(words) == 2:
        name = words[1]
        if name.lower().startswith("pseudowire"):
            if name in pending:
                raise PseudowireError(f"{name} is already configured")
            pending[name] = {}
            return ("pseudowire", name)
        cfg.layer3.setdefault(name, [])
        return ("interface", name)
    if words[:3] == ["l2vpn", "xconnect", "context"] and len(words) == 4:
        if words[3] in cfg.contexts:
            raise PseudowireError(f"Context {words[3]} is already configured")
        cfg.contexts[words[3]] = Context(words[3])
        return ("context", words[3])
    raise PseudowireError(f"Unknown statement {line!r}")


def _inner(
    cfg: L2VPN, pending: dict[str, dict[str, Any]], current: tuple[str, str], line: str
) -> None:
    kind, name = current
    words = line.split()
    if kind == "interface":
        m = _CLASSIC.match(line)
        if m:
            _convert(cfg, pending, name, m, line)
        elif words[:2] == ["ip", "address"]:
            cfg.layer3[name].append(" ".join(words[2:]))
        elif words[0] in ("description", "mtu", "shutdown"):
            pass
        else:
            raise PseudowireError(f"Unknown interface statement {line!r}")
        return
    if kind == "context":
        if words[0] == "member" and len(words) == 2:
            cfg.contexts[name].members.append(words[1])
            return
        raise PseudowireError(f"Unknown context statement {line!r}")
    spec = pending[name]
    if words[0] == "encapsulation" and len(words) == 2 and words[1] in ("ipv8", "mpls"):
        spec["encapsulation"] = Encapsulation(words[1])
    elif words[0] == "neighbor" and len(words) == 3 and words[2].isdigit():
        spec["peer"], spec["vc_id"] = parse_peer(words[1]), int(words[2])
    elif words[0] == "mtu" and len(words) == 2 and words[1].isdigit():
        spec["mtu"] = int(words[1])
    elif words == ["no", "encrypt"]:
        spec["encrypt"] = False
    elif words == ["encrypt"]:
        spec["encrypt"] = True
    elif words == ["control-word"]:
        spec["control_word"] = True
    elif words == ["mtu-mismatch", "ignore"]:
        spec["mtu_override"] = True
    elif words[:2] == ["label", "local"] and len(words) == 5 and words[3] == "remote":
        spec["local_label"], spec["remote_label"] = int(words[2]), int(words[4])
    elif words[0] == "cookie" and len(words) == 2:
        try:
            spec["cookie"] = bytes.fromhex(words[1])
        except ValueError as exc:
            raise PseudowireError("A cookie is hex") from exc
    else:
        raise PseudowireError(f"Unknown pseudowire statement {line!r}")


def _convert(
    cfg: L2VPN, pending: dict[str, dict[str, Any]], interface: str, m: re.Match[str], line: str
) -> None:
    vc = int(m.group("vc"))
    name = f"pseudowire{vc:04d}"
    ctx = f"vc{vc:04d}"
    if name in pending or ctx in cfg.contexts:
        raise PseudowireError(f"VC ID {vc} is already configured")
    rest = m.group("rest")
    spec: dict[str, Any] = {
        "encapsulation": Encapsulation(m.group("enc")),
        "peer": parse_peer(m.group("peer")),
        "vc_id": vc,
        "converted_from": line,
    }
    if " no encrypt" in rest:
        spec["encrypt"] = False
    pending[name] = spec
    cfg.contexts[ctx] = Context(ctx, [interface, name])


def render(cfg: L2VPN) -> str:
    """The running configuration, in the IOS-XE form."""
    out: list[str] = []
    for pw in cfg.pseudowires.values():
        if pw.converted_from:
            out.append(f"! converted from: {pw.converted_from}")
        out.append(f"interface {pw.name}")
        out.append(f" encapsulation {pw.encapsulation.value}")
        out.append(" ! the VC-ID must match")
        out.append(f" neighbor {render_peer(pw.peer)} {pw.vc_id}")
        out.append(f" mtu {pw.mtu}")
        if pw.encapsulation is Encapsulation.IPV8 and not pw.encrypt:
            out.append(" no encrypt")
        if pw.local_label is not None:
            out.append(f" label local {pw.local_label} remote {pw.remote_label}")
        if pw.control_word:
            out.append(" control-word")
        out.append("!")
    for ctx in cfg.contexts.values():
        out.append(f"l2vpn xconnect context {ctx.name}")
        out += [f" member {m}" for m in ctx.members]
        out.append("!")
    return "\n".join(out) + "\n"


# --- Agreement (VC ID, MTU, encryption, labels, control word) ---------------------------------------


@dataclass(frozen=True, slots=True)
class Status:
    up: bool
    reasons: tuple[str, ...] = ()
    mtu: int = 0
    warnings: tuple[str, ...] = ()


def overhead(pw: Pseudowire, *, over4: bool = False) -> int:
    """Octets on the path beyond the frame's payload, the Ethernet header included."""
    if pw.encapsulation is Encapsulation.MPLS:
        return 4 + (4 if pw.control_word else 0) + ETHERNET_HEADER
    ipv4 = shim.IPV4_MIN_HEADER
    return (
        shim.SHIM_LEN
        + (ipv4 if over4 else 0)
        + ipv4
        + L2TPV3_OVERHEAD
        + len(pw.cookie)
        + ETHERNET_HEADER
    )


def agree(
    a: Pseudowire, b: Pseudowire, *, tunnel_up: bool = False, path_mtu: int | None = None
) -> Status:
    """Both ends of one pseudowire: up only when VC ID and MTU agree (and the rest)."""
    reasons: list[str] = []
    warnings: list[str] = []
    if a.vc_id != b.vc_id:
        reasons.append(f"VC ID mismatch: {a.vc_id} here, {b.vc_id} at the peer")
    if a.encapsulation is not b.encapsulation:
        reasons.append(f"encapsulation mismatch: {a.encapsulation.value} / {b.encapsulation.value}")
    if a.mtu != b.mtu and not (a.mtu_override and b.mtu_override):  # each end decides its own side
        reasons.append(f"MTU mismatch: {a.mtu} here, {b.mtu} at the peer")
    if a.encapsulation is Encapsulation.IPV8 and (a.encrypt or b.encrypt):
        if a.encrypt != b.encrypt:
            reasons.append("encrypt at one end only")
        elif not tunnel_up:
            reasons.append("no encrypted tunnel to the peer (ip remote zoneserver ... encrypt)")
    if a.encapsulation is Encapsulation.MPLS and b.encapsulation is Encapsulation.MPLS:
        if None in (a.local_label, a.remote_label, b.local_label, b.remote_label):
            reasons.append("static labels missing (label local <n> remote <n>)")
        elif (a.local_label, a.remote_label) != (b.remote_label, b.local_label):
            reasons.append("static label mismatch")
        if a.control_word != b.control_word:
            reasons.append(
                "control word mismatch: the pseudowire would come up and pass no traffic"
            )
    mtu = min(a.mtu, b.mtu)
    if path_mtu is not None:
        carried = path_mtu - overhead(
            a
        )  # path_mtu: the largest IPv8 packet (or MPLS frame) the path carries
        if carried < mtu:
            warnings.append(
                f"the path carries {carried} octets, less than the configured MTU {mtu}: scaled back"
            )
            mtu = max(carried, 0)
    return Status(not reasons, tuple(reasons), mtu if not reasons else 0, tuple(warnings))


# --- EoIPv8 (L2TPv3 data plane over the shim) -----------------------------------------------------------


def eoipv8_encode(pw: Pseudowire, src: tuple[int, int], frame: bytes, *, ttl: int = 64) -> bytes:
    """The Ethernet frame behind an L2TPv3 data header (RFC 3931 4.1.1.2) in IPv4 behind the shim."""
    if pw.encapsulation is not Encapsulation.IPV8:
        raise PseudowireError("Not an ipv8 pseudowire")
    rn, la = pw.peer
    dst = (rn if rn is not None else 0, la)
    payload = struct.pack("!I", pw.vc_id) + pw.cookie + frame
    return shim.build(src, dst, payload, protocol=PROTO_L2TPV3, ttl=ttl)


@dataclass
class EoIPv8Receiver:
    """The far end: the session ID selects the pseudowire; the cookie guards against blind insertion."""

    sessions: dict[int, Pseudowire]
    drops: int = 0

    def receive(self, data: bytes) -> tuple[Pseudowire, bytes] | None:
        packet = shim.receive(data)
        if packet.header.protocol != PROTO_L2TPV3:
            raise PseudowireError("Not an L2TPv3 packet")
        body = packet.ipv4[packet.header.header_length :]
        if len(body) < 4:
            raise PseudowireError("Truncated L2TPv3 header")
        (session,) = struct.unpack("!I", body[:4])
        pw = self.sessions.get(session)
        if pw is None or body[4 : 4 + len(pw.cookie)] != pw.cookie:
            self.drops += 1
            return None
        return pw, body[4 + len(pw.cookie) :]


# --- EoMPLS (RFC 4448) ------------------------------------------------------------------------------


def eompls_encode(pw: Pseudowire, frame: bytes, *, ttl: int = 255) -> bytes:
    """The PW label (bottom of stack), the control word if enabled, the Ethernet frame (raw mode)."""
    if pw.encapsulation is not Encapsulation.MPLS or pw.remote_label is None:
        raise PseudowireError("Not an mpls pseudowire with static labels")
    label = struct.pack("!I", (pw.remote_label << 12) | (1 << 8) | ttl)
    return label + (bytes(4) if pw.control_word else b"") + frame


def eompls_decode(pw: Pseudowire, data: bytes) -> bytes:
    if len(data) < 4:
        raise PseudowireError("Truncated label stack")
    (word,) = struct.unpack("!I", data[:4])
    if word >> 12 != pw.local_label:
        raise PseudowireError(f"Label {word >> 12} is not this pseudowire's {pw.local_label}")
    if not (word >> 8) & 1:
        raise PseudowireError("The PW label is the bottom of the stack")
    return data[8:] if pw.control_word else data[4:]


# --- Stitching ------------------------------------------------------------------------------------------


def forward(cfg: L2VPN, arrived_on: str, frame: bytes) -> tuple[str, bytes] | None:
    """Where a frame arriving on a member goes: the other member of its context, unchanged.

    For an attachment circuit that is the pseudowire; for a pseudowire, its attachment
    circuit, or the other pseudowire when the context stitches two.
    """
    other = cfg.attachment(arrived_on)
    return (other, frame) if other is not None else None
