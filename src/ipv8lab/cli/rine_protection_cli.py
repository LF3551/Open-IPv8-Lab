# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for RINE Prefix Protection per Section 19.3."""

from __future__ import annotations

import json
from typing import Optional

import typer

from ipv8lab import deprecation

from ipv8lab.address import IPv8Address
from ipv8lab.draft import DRAFT_HELP, Draft, resolve
from ipv8lab.errors import IPv8LabError
from ipv8lab.rine_protection import (
    InterfaceType,
    RINEPrefixFilter,
    is_rine_prefix,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("rineprot")

_filter: RINEPrefixFilter | None = None


def _get_filter() -> RINEPrefixFilter:
    global _filter
    if _filter is None:
        _filter = RINEPrefixFilter()
    return _filter


@app.command()
def init(
    router_id: str = typer.Option("border-1", help="Router identifier"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise the RINE prefix filter."""
    global _filter
    _filter = RINEPrefixFilter(router_id=router_id)
    if as_json:
        canonical_echo(json.dumps(_filter.summary()))
    else:
        canonical_echo(f"RINE prefix filter initialised on {router_id}")


@app.command(name="check")
def check_packet(
    address: str = typer.Argument(..., help="IPv8 address to check"),
    interface: str = typer.Option("eth0", help="Interface name"),
    iface_type: str = typer.Option("external", help="Interface type: peering|external|internal"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Check a packet against the RINE prefix filter."""
    f = _get_filter()
    addr = IPv8Address.parse(address)
    result = f.filter_packet(addr, interface, InterfaceType(iface_type))
    d = {
        "address": str(addr),
        "is_rine": is_rine_prefix(addr),
        "action": result.action.value,
        "reason": result.reason,
        "alert": result.alert.to_dict() if result.alert else None,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{result.action.value.upper()}: {str(addr)}")
        if result.reason:
            canonical_echo(f"  {result.reason}")


@app.command(name="bgp8")
def check_bgp8(
    prefix: str = typer.Argument(..., help="BGP8 advertised prefix"),
    interface: str = typer.Option("eth0", help="eBGP8 interface"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    draft: Optional[Draft] = typer.Option(None, "--draft", help=DRAFT_HELP),
    rine_peer: bool = typer.Option(False, "--rine-peer", help="draft-04: the session is with an authorised RINE peer."),
) -> None:
    """Check a BGP8 advertisement against the RINE filter."""
    if resolve(draft) is Draft.D04:
        _check_bgp8_04(prefix, interface, as_json, rine_peer=rine_peer, agreed=None)
        return
    f = _get_filter()
    addr = IPv8Address.parse(prefix)
    result = f.filter_bgp8_advertisement(addr, interface)
    d = {
        "prefix": str(addr),
        "action": result.action.value,
        "reason": result.reason,
        "alert": result.alert.to_dict() if result.alert else None,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{result.action.value.upper()}: {str(addr)}")
        if result.reason:
            canonical_echo(f"  {result.reason}")


@app.command()
def alerts(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show all SEC-ALERT events."""
    f = _get_filter()
    data = [a.to_dict() for a in f.alerts]
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        if not data:
            canonical_echo("No alerts.")
        else:
            for a in f.alerts:
                canonical_echo(f"  {a.severity}: {a.violation} on {a.interface} ({a.address})")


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
        canonical_echo(f"Router:  {d['router_id']}")
        canonical_echo(f"Alerts:  {d['alert_count']}")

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
