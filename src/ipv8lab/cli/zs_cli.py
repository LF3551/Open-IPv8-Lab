# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for the Zone Server (draft-thain-zoneserver-00)."""

from __future__ import annotations

import base64
import ipaddress
import os
from pathlib import Path

import typer

from ipv8lab.errors import IPv8LabError

from ipv8lab import locator, oauth8, zsconfig, zstunnel
from ipv8lab.route_space_protection import Session, SessionKind
from ipv8lab.xlate8 import TCP, UDP, XLATE8, Egress, Endpoint, Packet, Segment
from ipv8lab.zspair import SyncChannel, ZSPair

app = typer.Typer(no_args_is_help=True)


def _ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


@app.command("config-check")
def cmd_config_check(
    config: Path = typer.Argument(help="A Zone Server configuration (Section 12.1 grammar)."),
) -> None:
    """Validate a configuration as the Zone Server does at commit (Section 12.2)."""
    try:
        cfg = zsconfig.parse(config.read_text())
    except (OSError, zsconfig.ConfigError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from exc
    problems = zsconfig.problems(cfg)
    for line in problems:
        typer.echo(f"REJECT: {line}")
    for line in zsconfig.warnings(cfg):
        typer.echo(f"warning: {line}")
    legs = {
        leg: ", ".join(i.name for i in cfg.legs(leg)) or "-"
        for leg in ("anycast", "native", "management")
    }
    typer.echo(
        f"Interfaces: {len(cfg.interfaces)}; legs: "
        + "; ".join(f"{k} {v}" for k, v in legs.items())
    )
    if problems:
        raise typer.Exit(1)
    typer.echo("The configuration may be committed to both members of the pair.")


@app.command("xlate8")
def cmd_xlate8() -> None:
    """XLATE8 (Section 5): 4-to-8 by handle, 8-to-4 through NAT, and the two-XLATE8 example of 5.7."""
    priv_a, priv_b = 0x7F010101, 0x7F090909  # 127.1.1.1 and 127.9.9.9
    a = XLATE8(
        64500,
        [_ip("192.0.2.10")],
        [Segment("Vlan10", ipaddress.IPv4Network("10.0.0.0/24"), priv_a)],
    )
    b = XLATE8(64501, [_ip("198.51.100.20")])
    service = Endpoint(priv_b, _ip("10.0.0.7"), 443)
    b.publish(TCP, Endpoint(64501, _ip("198.51.100.20"), 443), service)
    ebgp = Egress("ebgp", session=Session("isp", SessionKind.EBGP8))

    typer.echo("IPv4-only host 10.0.0.5 in private RN 127.1.1.1 asks DNS8 for B's service:")
    handle = a.dns_answer("Vlan10", _ip("10.0.0.5"), (64501, _ip("198.51.100.20")), 300, 0)
    typer.echo(f"  DNS8 answers the handle {ipaddress.IPv4Address(handle)}")
    out = a.outbound(
        "Vlan10",
        Packet(Endpoint(0, _ip("10.0.0.5"), 40000), Endpoint(0, handle, 443), TCP, shim=False),
        ebgp,
        1,
    )
    assert out.packet is not None and out.entry is not None
    typer.echo(
        f"  A's Zone Server ({' then '.join(m.value for m in out.entry.modes)}): {out.packet.src} -> {out.packet.dst}"
    )
    inside = b.inbound(out.packet, 1)
    assert inside.packet is not None
    typer.echo(f"  B's Zone Server (published service): -> {inside.packet.dst}")
    reply = b.outbound("published", Packet(service, out.packet.src, TCP), ebgp, 2)
    assert reply.packet is not None
    home = a.inbound(reply.packet, 2)
    assert home.packet is not None
    typer.echo(
        f"  The reply reaches the host as bare IPv4 from the handle: {ipaddress.IPv4Address(home.packet.src.la)} -> 10.0.0.5"
    )
    typer.echo("")
    typer.echo("8-to-4: the same host's RN 127.1.1.1 packet to the IPv4 Internet (RN 0):")
    wan = Egress("wan0", outside_address=_ip("203.0.113.1"))
    r4 = a.outbound(
        "Vlan10",
        Packet(Endpoint(priv_a, _ip("10.0.0.5"), 5000), Endpoint(0, _ip("8.8.8.8"), 53), UDP),
        wan,
        3,
    )
    assert r4.packet is not None
    typer.echo(
        f"  leaves wan0 as {ipaddress.IPv4Address(r4.packet.src.la)}:{r4.packet.src.port} -> 8.8.8.8:53 (shim removed, NAT)"
    )


@app.command("pair")
def cmd_pair() -> None:
    """The Zone Server pair (Section 4): even/odd gateways, failover, return after synchronisation."""
    p = ZSPair(
        ipaddress.IPv4Network("10.10.10.0/24"),
        64500,
        SyncChannel(authenticated=True, encrypted=True),
    )
    even, odd = p.members["even"], p.members["odd"]
    typer.echo(
        f"Gateways: even {ipaddress.IPv4Address(even.gateway)}, odd {ipaddress.IPv4Address(odd.gateway)}"
    )
    typer.echo(
        "Host 10.10.10.21 (odd): Router option "
        + ", ".join(str(ipaddress.IPv4Address(g)) for g in p.router_option(_ip("10.10.10.21")))
    )
    sent = p.fail("odd")
    typer.echo(
        f"odd fails: the even member sends {len(sent)} gratuitous announcements (ARP8 and ARP) for {ipaddress.IPv4Address(odd.gateway)}"
    )
    typer.echo(f"  odd parity now forwarded by: {p.owners('odd')[0].name}")
    p.recover("odd")
    typer.echo(f"odd returns: {odd.status.value}, forwards nothing until synchronised")
    p.synchronise("odd")
    typer.echo(f"odd synchronised: odd parity forwarded by {p.owners('odd')[0].name}")
    for event in p.events:
        typer.echo(f"  {event}")


@app.command("token")
def cmd_token(
    sub: str = typer.Option("alice", "--sub", help="The subject."),
    rn: str = typer.Option("64500", "--rn", help="The Route Number the token grants."),
    served: str = typer.Option(
        "64500", "--served", help="Route Numbers served on the interface, comma-separated."
    ),
) -> None:
    """Issue an EdDSA OAuth8 token and validate it as a Zone Server does (Sections 8.1-8.3)."""
    store = oauth8.KeyStore("https://zs.example/oauth8", "k1", os.urandom(32))
    token = store.issue(
        {
            "sub": sub,
            "aud": "zs.example",
            "exp": 4_000_000_000,
            "iat": 0,
            "jti": "demo",
            "ipv8:rn": [rn],
        }
    )
    typer.echo(f"Token (EdDSA): {token[:48]}...")
    try:
        served_rns = frozenset(locator.parse_rn(r) for r in served.split(","))
        grant = oauth8.validate(
            token, store.issuer, audience="zs.example", now=1, served_rns=served_rns
        )
    except (IPv8LabError, ValueError) as exc:
        typer.echo(f"REFUSED: {exc}")
        raise typer.Exit(1) from exc
    typer.echo(f"ADMITTED: {grant.sub} bound to Route Number {locator.render_rn(grant.rn)}")


@app.command("tunnel-key")
def cmd_tunnel_key() -> None:
    """A WireGuard key pair as a Zone Server makes at first boot, and its fingerprint (Section 11)."""
    keys = zstunnel.KeyPair.first_boot()
    typer.echo(f"Public key   {base64.b64encode(keys.public).decode()}")
    typer.echo(f"Fingerprint  {keys.fingerprint}")
