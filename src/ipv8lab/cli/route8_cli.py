# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for Route8 (draft-thain-support8-00 Part III)."""

from __future__ import annotations

import ipaddress
import json

import typer

from ipv8lab.errors import IPv8LabError

from ipv8lab import locator, route8
from ipv8lab.route8 import NextHop, Route, Route8, RNPattern

app = typer.Typer(no_args_is_help=True)


def _rn(text: str) -> int:
    try:
        return locator.parse_rn(text)
    except (ValueError, IPv8LabError) as exc:
        raise typer.BadParameter(str(exc)) from exc


def _ip(text: str) -> int:
    return int(ipaddress.IPv4Address(text))


@app.command("vrf")
def cmd_vrf(
    rn: str = typer.Argument(help="A Route Number, decimal or dotted."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """The VRF, device name, RD/RT and asn-ibgp-path community of a Route Number (4.3, 4.4, 4.10)."""
    value = _rn(rn)
    info = {
        "route_number": locator.render_rn(value),
        "vrf": route8.vrf_name(value),
        "device": route8.vrf_device_name(value),
        "rd_rt": route8.route_distinguisher(value),
        "rd_bytes": route8.route_distinguisher_bytes(value).hex(),
        "asn_ibgp_path": ":".join(str(x) for x in route8.asn_ibgp_path(value)),
    }
    if json_output:
        typer.echo(json.dumps(info))
        return
    for key, label in (
        ("route_number", "Route Number"),
        ("vrf", "VRF"),
        ("device", "Device"),
        ("rd_rt", "RD / RT"),
        ("rd_bytes", "RD (type 2)"),
        ("asn_ibgp_path", "asn-ibgp-path"),
    ):
        typer.echo(f"{label:<16}{info[key]}")


@app.command("gateways")
def cmd_gateways(
    subnet: str = typer.Argument(help="The segment's subnet, e.g. 10.10.8.0/24."),
    la: str = typer.Option(None, "--la", help="A host's Local Address: show its active gateway."),
) -> None:
    """The even/odd default gateway pair of a segment (4.15, zoneserver-00 4.1)."""
    try:
        net = ipaddress.IPv4Network(subnet, strict=False)
        even, odd = route8.gateway_pair(net)
    except (ValueError, IPv8LabError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(f"Even gateway    {ipaddress.IPv4Address(even)}")
    typer.echo(f"Odd gateway     {ipaddress.IPv4Address(odd)}")
    if la:
        active, failover = route8.gateways_for(_ip(la), net)
        typer.echo(
            f"{la}: active {ipaddress.IPv4Address(active)}, failover {ipaddress.IPv4Address(failover)}"
        )


def _demo_router() -> Route8:
    r = Route8(
        resolver=lambda rn: ([NextHop(None, _ip("198.51.100.7"))], 300) if rn == 64501 else None
    )
    rn = 1115169
    r.add(
        Route(
            RNPattern.exact(rn),
            ipaddress.IPv4Network("10.10.8.0/24"),
            "connected",
            interface="Gi1/1",
        )
    )
    r.add(
        Route(
            RNPattern.exact(rn),
            ipaddress.IPv4Network("10.10.9.0/24"),
            "ospf8",
            (NextHop(rn, _ip("10.10.8.254")),),
            metric=2,
        )
    )
    r.add(
        Route(
            RNPattern.exact(64500),
            ipaddress.IPv4Network("192.0.2.0/24"),
            "ebgp8",
            (NextHop(None, _ip("203.0.113.1"), over4=True),),
        )
    )
    r.add(
        Route(
            RNPattern.exact(0),
            ipaddress.IPv4Network("0.0.0.0/0"),
            "static",
            (
                NextHop(rn, _ip("10.10.8.254"), label="even"),
                NextHop(rn, _ip("10.10.8.253"), label="odd"),
            ),
        )
    )
    r.bind(1115172, "ipv8-1115172", "Vlan10")
    return r


@app.command("demo")
def cmd_demo() -> None:
    """Dispatch in the order of Section 4.2, then the route display of Section 4.13."""
    r = _demo_router()
    src = 1115169
    cases = [
        ("224.0.0.1", "10.0.0.1"),
        ("0", "8.8.8.8"),
        ("1115172", "10.20.0.1"),
        ("64500", "192.0.2.9"),
        ("64501", "10.0.0.1"),
        ("222.1.1.1", "10.0.0.1"),
    ]
    typer.echo("Dispatch (Section 4.2):")
    for rn_text, la in cases:
        d = r.dispatch(src, locator.parse_rn(rn_text), _ip(la), 0)
        typer.echo(
            f"  {locator.render_locator(locator.parse_rn(rn_text), _ip(la)):<24} step {d.step}: {d.action.value:<10} {d.reason}"
        )
    typer.echo("")
    typer.echo("Route display (Section 4.13):")
    for line in r.display(0):
        typer.echo(f"  {line}")
