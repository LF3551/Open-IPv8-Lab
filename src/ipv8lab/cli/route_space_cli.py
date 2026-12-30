# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for Route Space Protection (draft-thain-ipv8-04 Section 10.3)."""

from __future__ import annotations

import json
from typing import Optional

import typer

from ipv8lab import locator
from ipv8lab.errors import IPv8LabError
from ipv8lab.route_space_protection import (
    Decision,
    Interface,
    RouteSpaceGuard,
    Session,
    SessionKind,
)

from ipv8lab.cli._output import canonical_echo

app = typer.Typer(no_args_is_help=True)


def _rn(text: str) -> int:
    try:
        return locator.parse_rn(text.strip())
    except IPv8LabError as exc:
        canonical_echo(f"Error: {exc}")
        raise typer.Exit(1)


def _session(name: str, kind: SessionKind, rine_peer: bool, agreed: Optional[list[str]]) -> Session:
    return Session(
        name, kind, rine_peer=rine_peer, agreed_rns=frozenset(_rn(a) for a in agreed or [])
    )


def _emit(subject: str, decision: Decision, as_json: bool, **extra: object) -> None:
    if as_json:
        canonical_echo(json.dumps({"subject": subject, **extra, **decision.to_dict()}))
        return
    canonical_echo(f"{decision.action.value.upper()}: {subject}")
    canonical_echo(f"  {decision.reason}" + (f" (Section {decision.rule})" if decision.rule else ""))
    if decision.alert:
        canonical_echo(f"  NetLog8 {decision.alert.severity} at {decision.alert.where}")


KIND_HELP = "Session kind: ibgp8 (within the operator) or ebgp8 (inter-AS)."
AGREED_HELP = "RN agreed on the session (repeatable), decimal or dotted."


@app.command("adv")
def advertisement(
    rn: str = typer.Argument(help="Route Number of the advertised route, decimal or dotted."),
    session: str = typer.Option("peer-1", help="Session name."),
    kind: SessionKind = typer.Option(SessionKind.EBGP8, help=KIND_HELP),
    rine_peer: bool = typer.Option(
        False, "--rine-peer", help="The session is with an authorised RINE peer."
    ),
    agreed: Optional[list[str]] = typer.Option(None, "--agreed", help=AGREED_HELP),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """May an advertisement for RN received on this session be accepted?"""
    value = _rn(rn)
    decision = RouteSpaceGuard().receive_advertisement(
        value, _session(session, kind, rine_peer, agreed)
    )
    _emit(
        f"RN {locator.render_rn(value)} on {session}",
        decision,
        as_json,
        route_space=locator.route_space(value).value,
    )


@app.command("readv")
def readvertisement(
    rn: str = typer.Argument(help="Route Number of the route."),
    learned_on: str = typer.Option(..., help="Session the route was learned on."),
    to: str = typer.Option(..., help="Session to advertise it on."),
    to_kind: SessionKind = typer.Option(SessionKind.EBGP8, help=KIND_HELP),
    to_agreed: Optional[list[str]] = typer.Option(None, "--to-agreed", help=AGREED_HELP),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """May a route learned on one session be advertised on another?"""
    value = _rn(rn)
    learned = Session(learned_on, SessionKind.IBGP8)
    target = _session(to, to_kind, False, to_agreed)
    decision = RouteSpaceGuard().readvertise(value, learned, target)
    _emit(f"RN {locator.render_rn(value)} from {learned_on} to {to}", decision, as_json)


@app.command("egress")
def egress(
    source: str = typer.Argument(help="Source locator <RN>-<LA>, after NAT."),
    destination: str = typer.Argument(help="Destination locator <RN>-<LA>."),
    interface: str = typer.Option("wan0", help="Egress interface."),
    outside: bool = typer.Option(
        True, "--outside/--inside", help="The interface is declared outside."
    ),
    public_address: bool = typer.Option(
        True, "--public/--private-address", help="It has a public address."
    ),
    allow_private: bool = typer.Option(
        False, "--allow-private", help="ip nat outside allow private addresses."
    ),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """May a packet leave this interface?"""
    try:
        src, dst = locator.parse_locator(source), locator.parse_locator(destination)
    except IPv8LabError as exc:
        canonical_echo(f"Error: {exc}")
        raise typer.Exit(1)
    iface = Interface(
        interface, outside=outside, public_address=public_address, allow_private=allow_private
    )
    decision = RouteSpaceGuard().egress(src, dst, iface)
    _emit(
        f"{locator.render_locator(*src)} -> {locator.render_locator(*dst)} via {interface}",
        decision,
        as_json,
    )


@app.command("over4")
def over4(
    destination_rn: str = typer.Argument(help="Destination RN of the inner packet."),
    session: str = typer.Option("internet", help="Session the 8-over-4 packet arrived over."),
    agreed: Optional[list[str]] = typer.Option(None, "--agreed", help=AGREED_HELP),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """May a Zone Server accept an 8-over-4 packet for this RN over this session?"""
    value = _rn(destination_rn)
    decision = RouteSpaceGuard().accept_8over4(
        value, _session(session, SessionKind.EBGP8, False, agreed)
    )
    _emit(f"8-over-4 to RN {locator.render_rn(value)} over {session}", decision, as_json)


@app.command("xlate")
def xlate(
    source_rn: str = typer.Argument(help="Source RN of the packet."),
    session: str = typer.Option("internet", help="Session the packet will be sent on."),
    agreed: Optional[list[str]] = typer.Option(None, "--agreed", help=AGREED_HELP),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Must a Zone Server translate this Source RN (XLATE8 8-to-8) before sending?"""
    value = _rn(source_rn)
    needed = RouteSpaceGuard.needs_source_translation(
        value, _session(session, SessionKind.EBGP8, False, agreed)
    )
    if as_json:
        canonical_echo(
            json.dumps(
                {"source_rn": locator.render_rn(value), "session": session, "translate": needed}
            )
        )
        return
    if needed:
        canonical_echo(
            f"TRANSLATE: private Source RN {locator.render_rn(value)} is not agreed on {session}"
        )
        canonical_echo("  XLATE8 8-to-8 to the Zone Server's own public RN (Section 10.3)")
    else:
        canonical_echo(f"NO TRANSLATION: Source RN {locator.render_rn(value)} may be sent on {session}")
