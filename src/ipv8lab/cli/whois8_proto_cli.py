# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for standalone WHOIS8 protocol per draft-thain-whois8-00."""

from __future__ import annotations

import json
import time

import typer

from ipv8lab import deprecation
from ipv8lab.whois8_proto import (
    RIR,
    QueryType,
    RouteRecord,
    WHOIS8ASNRecord,
    WHOIS8Client,
    WHOIS8Query,
    WHOIS8Server,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


@app.callback()
def _draft04_notice() -> None:
    deprecation.cli_notice_if_04("whois8")

_server: WHOIS8Server | None = None
_client: WHOIS8Client | None = None


def _get_server() -> WHOIS8Server:
    global _server
    if _server is None:
        _server = WHOIS8Server()
    return _server


def _get_client() -> WHOIS8Client:
    global _client, _server
    if _server is None:
        _server = WHOIS8Server()
    if _client is None:
        _client = WHOIS8Client(server=_server)
    return _client


@app.command()
def init(
    server_id: str = typer.Option("whois8-primary", help="Server identifier"),
    secret: str = typer.Option("", help="Signing secret (empty = no signing)"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Initialise WHOIS8 server and client."""
    global _server, _client
    _server = WHOIS8Server(server_id=server_id, signing_secret=secret)
    _client = WHOIS8Client(server=_server)
    if as_json:
        canonical_echo(json.dumps(_server.summary()))
    else:
        canonical_echo(f"WHOIS8 server '{server_id}' initialised")


@app.command()
def register(
    asn: int = typer.Argument(..., help="ASN to register"),
    holder: str = typer.Argument(..., help="Holder name"),
    country: str = typer.Option("", help="Country code"),
    rir: str = typer.Option("ARIN", help="RIR (ARIN/RIPE/APNIC/LACNIC/AFRINIC)"),
    anycast: str = typer.Option("", help="IPv4 anycast address for 8to4"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Register an ASN in the WHOIS8 registry."""
    s = _get_server()
    record = WHOIS8ASNRecord(
        asn=asn,
        holder=holder,
        country=country,
        rir=RIR(rir),
        anycast_v4=anycast,
        created_at=time.time(),
    )
    try:
        s.register_asn(record)
    except ValueError as e:
        if as_json:
            canonical_echo(json.dumps({"error": str(e)}))
        else:
            canonical_echo(f"ERROR: {e}")
        raise typer.Exit(code=1) from None
    stored = s._registry[asn]  # noqa: SLF001
    if as_json:
        canonical_echo(json.dumps(stored.to_dict()))
    else:
        canonical_echo(f"Registered ASN {asn} ({holder})")


@app.command(name="route")
def register_route(
    asn: int = typer.Argument(..., help="ASN"),
    prefix_length: int = typer.Argument(..., help="Prefix length"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Register a route ownership record."""
    s = _get_server()
    route = RouteRecord(asn=asn, prefix_length=prefix_length)
    try:
        s.register_route(route)
    except ValueError as e:
        if as_json:
            canonical_echo(json.dumps({"error": str(e)}))
        else:
            canonical_echo(f"ERROR: {e}")
        raise typer.Exit(code=1) from None
    if as_json:
        canonical_echo(json.dumps(route.to_dict()))
    else:
        canonical_echo(f"Route /{prefix_length} registered for ASN {asn}")


@app.command()
def lookup(
    asn: int = typer.Argument(..., help="ASN to look up"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Look up an ASN via WHOIS8 client (cached)."""
    c = _get_client()
    resp = c.lookup(asn)
    if as_json:
        canonical_echo(json.dumps(resp.to_dict()))
    else:
        canonical_echo(f"{resp.code.value}: ASN {asn}")
        if resp.reason:
            canonical_echo(f"  {resp.reason}")
        if resp.record:
            canonical_echo(f"  Holder: {resp.record.holder}")


@app.command()
def validate(
    asn: int = typer.Argument(..., help="ASN"),
    prefix_length: int = typer.Argument(8, help="Prefix length"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Validate a BGP8 route advertisement via WHOIS8."""
    c = _get_client()
    resp = c.validate_route(asn, prefix_length)
    if as_json:
        canonical_echo(json.dumps(resp.to_dict()))
    else:
        canonical_echo(f"{resp.code.value}: ASN {asn} /{prefix_length}")
        if resp.reason:
            canonical_echo(f"  {resp.reason}")


@app.command()
def anycast(
    asn: int = typer.Argument(..., help="ASN"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Look up 8to4 anycast address for an ASN."""
    c = _get_client()
    resp = c.anycast_lookup(asn)
    if as_json:
        canonical_echo(json.dumps(resp.to_dict()))
    else:
        canonical_echo(f"{resp.code.value}: ASN {asn}")
        if resp.record and resp.record.anycast_v4:
            canonical_echo(f"  Anycast: {resp.record.anycast_v4}")
        elif resp.reason:
            canonical_echo(f"  {resp.reason}")


@app.command()
def verify(
    asn: int = typer.Argument(..., help="ASN to verify"),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Verify record signature integrity."""
    s = _get_server()
    query = WHOIS8Query(query_type=QueryType.RECORD_VERIFY, asn=asn)
    resp = s.handle_query(query)
    if as_json:
        canonical_echo(json.dumps(resp.to_dict()))
    else:
        canonical_echo(f"{resp.code.value}: ASN {asn}")
        if resp.reason:
            canonical_echo(f"  {resp.reason}")


@app.command(name="list")
def list_asns(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """List all registered ASNs."""
    s = _get_server()
    asns = s.list_asns()
    if as_json:
        canonical_echo(json.dumps({"asns": asns, "count": len(asns)}))
    else:
        if not asns:
            canonical_echo("No ASNs registered.")
        else:
            for a in asns:
                rec = s._registry[a]  # noqa: SLF001
                canonical_echo(f"  ASN {a}: {rec.holder}")


@app.command()
def cache(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show client cache status."""
    c = _get_client()
    d = c.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Cache size: {d['cache_size']}")
        canonical_echo(f"Hits:       {d['cache_hits']}")
        canonical_echo(f"Misses:     {d['cache_misses']}")


@app.command()
def status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON"),
) -> None:
    """Show WHOIS8 server status."""
    s = _get_server()
    d = s.summary()
    if as_json:
        canonical_echo(json.dumps(d))
    else:
        canonical_echo(f"Server:  {d['server_id']}")
        canonical_echo(f"ASNs:    {d['registered_asns']}")
        canonical_echo(f"Routes:  {d['registered_routes']}")
        canonical_echo(f"Queries: {d['queries_served']}")
        canonical_echo(f"Signing: {d['signing_enabled']}")
