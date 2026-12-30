# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for ACL8 (draft-thain-support8-00 Part IV)."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import typer

from ipv8lab.errors import IPv8LabError

from ipv8lab import acl8, locator
from ipv8lab.acl8 import ACL8, ACL8Error, Flow

app = typer.Typer(no_args_is_help=True)
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}


def _address(text: str) -> tuple[int, int]:
    try:
        rn_text, _, la_text = text.partition("-") if "-" in text else ("0", "", text)
        return locator.parse_rn(rn_text), int(ipaddress.IPv4Address(la_text))
    except (ValueError, IPv8LabError) as exc:
        raise typer.BadParameter(f"{text!r}: {exc}") from exc


@app.command("parse")
def cmd_parse(
    rule: str = typer.Argument(help="One rule, e.g. 'access-list 10 deny ip 64500-0.0.0.0/0 any'."),
) -> None:
    """Parse one ACL8 rule (Section 5.4)."""
    try:
        name, r = acl8.parse_rule(rule)
    except ACL8Error as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(f"List      {name or '-'}")
    typer.echo(f"Action    {r.action.value}")
    typer.echo(f"Protocol  {r.protocol}")
    for label, spec in (("Source", r.src), ("Dest", r.dst)):
        if spec.name:
            text = f"DNS name {spec.name}"
        else:
            rn = "any RN" if spec.rn is None else str(spec.rn)
            text = f"{rn}, LA {ipaddress.IPv4Address(spec.la)} wildcard {ipaddress.IPv4Address(spec.wildcard)}"
        typer.echo(f"{label:<10}{text}")
    for label, value in (("Port", r.port), ("Program", r.program), ("Service", r.service)):
        if value is not None:
            typer.echo(f"{label:<10}{value}")
    if r.log:
        typer.echo("Log       yes (NetLog8 E3 on deny)")


@app.command("check")
def cmd_check(
    src: str = typer.Option(..., "--src", help="Source <RN>-<LA>."),
    dst: str = typer.Option(..., "--dst", help="Destination <RN>-<LA>."),
    rule: list[str] = typer.Option([], "--rule", help="A Layer 1 rule (repeatable, in order)."),
    rules_file: Path = typer.Option(None, "--rules", help="A file of Layer 1 rules, one per line."),
    protocol: str = typer.Option("tcp", "--proto", help="tcp, udp or icmp."),
    port: int = typer.Option(None, "--port", help="Destination port."),
    program: str = typer.Option(None, "--program", help="The sending program's identity."),
    service: str = typer.Option(None, "--service", help="The sending service's identity."),
    claims_file: Path = typer.Option(
        None, "--claims", help="JSON ipv8: claims of an authenticated device."
    ),
    device: str = typer.Option(
        None, "--device", help="The device the claims belong to (<RN>-<LA>)."
    ),
) -> None:
    """Check one flow against the three layers: manual rules, auto-ACL from claims, default deny (5.2)."""
    lines = list(rule)
    if rules_file:
        lines += rules_file.read_text().splitlines()
    claims = json.loads(claims_file.read_text()) if claims_file else None
    if protocol not in PROTOCOLS:
        raise typer.BadParameter("--proto is tcp, udp or icmp")
    engine = ACL8()
    if not engine.load(
        lines,
        device=_address(device) if device else None,
        claims=claims,
        authenticated=claims is not None,
    ):
        typer.echo(engine.events[-1].message)
        raise typer.Exit(1)
    flow = Flow(_address(src), _address(dst), PROTOCOLS[protocol], port, program, service)
    v = engine.check(flow)
    layer = {
        0: "policy",
        1: "Layer 1 (manual)",
        2: "Layer 2 (auto-ACL)",
        3: "Layer 3 (default deny)",
    }[v.layer]
    typer.echo(f"{v.action.value.upper()} by {layer}: {v.reason}")
    for e in engine.events:
        typer.echo(f"  {e.cls}: {e.message}")


@app.command("demo")
def cmd_demo() -> None:
    """The rule examples of Section 5.4 and the three layers of Section 5.2."""
    rules = [
        "access-list 10 deny ip 64500-0.0.0.0/0 any",
        "access-list 10 deny ip 0-0.0.0.0/0 any",
        "access-list 10 permit ip 222.*.*.*-0.0.0.0/0 127.10.10.*-0.0.0.0/0",
    ]
    web = (1115169, _address("1115169-10.1.1.5")[1])
    claims: dict[str, object] = {
        "ipv8:accept-ports": ["443"],
        "ipv8:program": "com.company.webserver",
    }
    engine = ACL8()
    engine.load(rules, device=web, claims=claims, authenticated=True)
    flows = [
        ("from RN 64500", Flow((64500, 5), web, 6, 443, "com.company.webserver")),
        ("plain IPv4 (RN 0)", Flow((0, 5), web, 6, 443, "com.company.webserver")),
        (
            "scoped client to the datacentre",
            Flow(_address("222.1.1.1-10.0.0.9"), _address("127.10.10.3-10.0.0.7")),
        ),
        ("declared web service", Flow((64501, 5), web, 6, 443, "com.company.webserver")),
        ("another program on port 443", Flow((64501, 5), web, 6, 443, "evil.exe")),
    ]
    for rule in rules:
        typer.echo(rule)
    typer.echo("")
    for label, flow in flows:
        v = engine.check(flow)
        typer.echo(f"{label:<34}{v.action.value.upper():<8}layer {v.layer}: {v.reason}")
    typer.echo("")
    for e in engine.events:
        typer.echo(f"{e.cls}: {e.message}")
