# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for Interior Link Convention Protection per Section 19.4."""

from __future__ import annotations

import json
from typing import Optional

import typer

from ipv8lab import deprecation

from ipv8lab.address import IPv8Address
from ipv8lab.draft import DRAFT_HELP, Draft, resolve
from ipv8lab.errors import IPv8LabError
from ipv8lab.ilink_protection import (
    InteriorLinkFilter,
    is_interior_link_host,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("ilinkprot")

_filter: InteriorLinkFilter | None = None


def _get_filter() -> InteriorLinkFilter:
    global _filter
    if _filter is None:
        _filter = InteriorLinkFilter()
    return _filter


@app.command()
def init(
    router_id: str = typer.Option("border-1", help="Router identifier"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise the interior link filter."""
    global _filter
    _filter = InteriorLinkFilter(router_id=router_id)
    if as_json:
        canonical_echo(json.dumps(_filter.summary()))
    else:
        canonical_echo(f"Interior link filter initialised on {router_id}")


@app.command(name="bgp8")
def check_bgp8(
    prefix: str = typer.Argument(..., help="BGP8 advertised prefix"),
    interface: str = typer.Option("eth0", help="Interface"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
    agreed: Optional[list[str]] = typer.Option(None, "--agreed", help="draft-04: scoped RN agreed on this session."),
) -> None:
    """Check a BGP8 advertisement for 222.0.0.0/8 violations."""
    if resolve(draft) is Draft.D04:
        _check_bgp8_04(prefix, interface, as_json, rine_peer=False, agreed=agreed)
        return
    f = _get_filter()
    addr = IPv8Address.parse(prefix)
    result = f.filter_bgp8_advertisement(addr, interface)
    d = {
        "prefix": str(addr),
        "is_interior_link": is_interior_link_host(addr),
        "action": result.action.value,
        "reason": result.reason,
        "trap": result.trap.to_dict() if result.trap else None,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{result.action.value.upper()}: {str(addr)}")
        if result.reason:
            canonical_echo(f"  {result.reason}")


@app.command(name="packet")
def check_packet(
    address: str = typer.Argument(..., help="IPv8 address"),
    interface: str = typer.Option("eth0", help="Egress interface"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Check an egress packet for 222.0.0.0/8 violations."""
    f = _get_filter()
    addr = IPv8Address.parse(address)
    result = f.filter_packet(addr, interface)
    d = {
        "address": str(addr),
        "action": result.action.value,
        "reason": result.reason,
        "trap": result.trap.to_dict() if result.trap else None,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{result.action.value.upper()}: {str(addr)}")
        if result.reason:
            canonical_echo(f"  {result.reason}")


@app.command()
def traps(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show all E3 trap events."""
    f = _get_filter()
    data = [t.to_dict() for t in f.traps]
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        if not data:
            canonical_echo("No traps.")
        else:
            for t in f.traps:
                canonical_echo(f"  {t.severity}: {t.violation} on {t.interface} ({t.address})")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show filter status."""
    f = _get_filter()
    d = f.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Router: {d['router_id']}")
        canonical_echo(f"Traps:  {d['trap_count']}")

def _check_bgp8_04(prefix: str, interface: str, as_json: bool, *, rine_peer: bool, agreed: list[str] | None) -> None:
    """Apply the draft-04 Section 10.3 rule for the RN of *prefix* received on *interface*."""
    from ipv8lab import locator
    from ipv8lab.route_space_protection import RouteSpaceGuard, Session, SessionKind

    try:
        addr = IPv8Address.parse(prefix)
        agreed_rns = frozenset(locator.parse_rn(a) for a in agreed or [])
    except IPv8LabError as exc:
        canonical_echo(f"Error: {exc}")
        raise typer.Exit(1)
    session = Session(interface, SessionKind.EBGP8, rine_peer=rine_peer, agreed_rns=agreed_rns)
    decision = RouteSpaceGuard(router_id=_get_filter().router_id).receive_advertisement(addr.route_number, session)
    d = {"prefix": addr.locator, "draft": "04", **decision.to_dict()}
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{decision.action.value.upper()}: {addr.locator}")
        canonical_echo(f"  {decision.reason}")
