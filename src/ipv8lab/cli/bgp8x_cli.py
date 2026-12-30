# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI for BGP8x: CFv1 and Sun Tzu (draft-thain-routing-protocols-00 Part II)."""

from __future__ import annotations

import json

import typer

from ipv8lab import bgp8x
from ipv8lab.bgp8x import BGP8xError, Measurements, Mode, SunTzu, Thresholds

app = typer.Typer(no_args_is_help=True)


@app.command("cf")
def cmd_cf(
    rtt_us: float = typer.Option(
        ..., "--rtt-us", help="Round-trip time in microseconds (60 s average)."
    ),
    loss: float = typer.Option(0.0, "--loss", help="Loss in percent."),
    cwnd: float = typer.Option(100.0, "--cwnd", help="Current congestion window."),
    max_cwnd: float = typer.Option(100.0, "--max-cwnd", help="Largest window seen in 300 s."),
    days: float = typer.Option(0.0, "--days", help="Session uptime in days."),
    gbps: float = typer.Option(1.0, "--gbps", help="Link capacity in Gbps."),
    economic: int = typer.Option(0, "--economic", help="Operator cf-contribution."),
    km: float = typer.Option(0.0, "--km", help="Great-circle distance in km."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Compute CFv1 from its seven components (Section 4.2.3)."""
    try:
        c = bgp8x.components(Measurements(rtt_us, loss, cwnd, max_cwnd, days, gbps, economic, km))
    except BGP8xError as exc:
        raise typer.BadParameter(str(exc)) from exc
    parts = {
        "rtt": c.rtt,
        "loss": c.loss,
        "congestion": c.congestion,
        "stability": c.stability,
        "capacity": c.capacity,
        "economic": c.economic,
        "geographic": c.geographic,
    }
    if json_output:
        typer.echo(json.dumps({**parts, "cf": c.cf, "implausible": c.implausible}))
        return
    for key, value in parts.items():
        typer.echo(f"{key.capitalize():<12}{value:+,}")
    typer.echo(f"{'CF':<12}{c.cf:,}")
    if c.implausible:
        typer.echo("CF-ANOMALY: the RTT is below the physics floor of the distance (implausible)")


@app.command("suntzu-demo")
def cmd_suntzu_demo(
    mode: Mode = typer.Option(
        Mode.ENFORCE, "--mode", help="off, warn (the protocol default) or enforce."
    ),
) -> None:
    """A peer earns trust, games its CF, is penalized and blocked (Section 4.7)."""
    if mode is Mode.INHERIT:
        raise typer.BadParameter("--mode is off, warn or enforce")
    local = bgp8x.components(Measurements(75_000, 0.02, 90, 100, 365, 400, 0, 5_500))
    s = SunTzu(mode=mode, thresholds=Thresholds(probationary=5))
    s.establish("203.0.113.1", 13335)
    steps = (
        [("honest", local.cf)] * 5
        + [("gaming", local.cf - 600_000_000)]
        + [("gaming", local.cf - 300_000_000)] * 2
    )
    t = 0.0
    for label, advertised in steps:
        accepted = s.advertisement("203.0.113.1", advertised, local.cf, t, computed=local)
        state = s.neighbors["203.0.113.1"].effective_state
        shown = "rejected" if accepted is None else f"{accepted:,}"
        typer.echo(f"{label:<8} advertised {advertised:>13,}  accepted {shown:>13}  {state.value}")
        t += 60
    s.route_space_violation("203.0.113.1", t)
    typer.echo(f"route-space violation   -> {s.neighbors['203.0.113.1'].effective_state.value}")
    typer.echo("")
    for e in s.events:
        if e["event"] == "CF-TRUST-CHANGE":
            typer.echo(
                f"CF-TRUST-CHANGE {e['previous_state']} -> {e['new_state']} ({e['trigger']}, severity {e['severity']})"
            )
    typer.echo("")
    for line in s.summary():
        typer.echo(line)
