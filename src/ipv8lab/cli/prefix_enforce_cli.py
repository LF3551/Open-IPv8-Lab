# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for /16 Minimum Prefix Enforcement at eBGP8 boundaries per Section 19.7."""

from __future__ import annotations

import json

import typer

from ipv8lab import deprecation
from ipv8lab.address import IPv8Address
from ipv8lab.prefix_enforce import (
    MIN_PREFIX_LENGTH,
    BGP8PrefixAd,
    PrefixEnforcer,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("prefixenf")

_enforcer: PrefixEnforcer | None = None


def _get_enforcer() -> PrefixEnforcer:
    global _enforcer
    if _enforcer is None:
        _enforcer = PrefixEnforcer()
    return _enforcer


@app.command()
def init(
    router_id: str = typer.Option("border-1", help="Router identifier"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise the prefix enforcer."""
    global _enforcer
    _enforcer = PrefixEnforcer(router_id=router_id)
    if as_json:
        canonical_echo(json.dumps(_enforcer.summary()))
    else:
        canonical_echo(f"Prefix enforcer initialised on {router_id} (min /{MIN_PREFIX_LENGTH})")


@app.command()
def check(
    prefix: str = typer.Argument(..., help="BGP8 advertised prefix (ASN.n.n.n.n)"),
    length: int = typer.Argument(..., help="Prefix length (e.g. 16, 24)"),
    peer_asn: int = typer.Option(0, help="Peer ASN"),
    interface: str = typer.Option("eth0", help="Interface"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Check a BGP8 prefix advertisement against /16 minimum."""
    e = _get_enforcer()
    addr = IPv8Address.parse(prefix)
    ad = BGP8PrefixAd(prefix=addr, prefix_length=length, peer_asn=peer_asn)
    result = e.filter_advertisement(ad, interface)
    d = {
        "prefix": ad.cidr,
        "prefix_length": ad.prefix_length,
        "min_allowed": MIN_PREFIX_LENGTH,
        "action": result.action.value,
        "reason": result.reason,
        "alert": result.alert.to_dict() if result.alert else None,
    }
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"{result.action.value.upper()}: {ad.cidr}")
        if result.reason:
            canonical_echo(f"  {result.reason}")


@app.command()
def alerts(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show all SEC-ALERT events."""
    e = _get_enforcer()
    data = [a.to_dict() for a in e.alerts]
    if as_json:
        canonical_echo(json.dumps(data))
    else:
        if not data:
            canonical_echo("No alerts.")
        else:
            for a in e.alerts:
                canonical_echo(f"  {a.severity}: {a.violation} on {a.interface} ({a.prefix})")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show enforcer status."""
    e = _get_enforcer()
    d = e.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Router:   {d['router_id']}")
        canonical_echo(f"Min /:    {d['min_prefix_length']}")
        canonical_echo(f"Accepted: {d['accepted']}")
        canonical_echo(f"Rejected: {d['rejected']}")
        canonical_echo(f"Alerts:   {d['alert_count']}")
