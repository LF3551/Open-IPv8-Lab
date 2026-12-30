# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""CLI commands for BGP8 path selection with CF metric."""

from __future__ import annotations

import json
from typing import Optional

import typer

from ipv8lab.errors import IPv8LabError

from ipv8lab import deprecation
from rich.console import Console
from rich.table import Table

from ipv8lab.bgp8_selection import BGP8PathSelector, build_advertisement
from ipv8lab.companions import BGP8Peer
from ipv8lab.cost_factor import CFComponents

from ipv8lab.cli._output import canonical_echo, canonical_print

app = typer.Typer(no_args_is_help=True)

_LEGACY = {"init", "add-peer", "advertise", "withdraw", "select", "rib", "peers", "status", "demo"}


@app.callback()
def _draft04_notice(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand in _LEGACY:
        deprecation.cli_notice_if_04("bgp8")


@app.command("encode")
def cmd_encode(
    prefix: str = typer.Argument(help="An IPv8 prefix <RN>-<LA>/len, e.g. 1115169-10.10.8.0/24."),
    form: str = typer.Option("vpnv4", "--form", help="native (AFI 8888), vpnv4 (the default) or community."),
    next_hop: str = typer.Option("192.0.2.1", "--next-hop", help="IPv4 next hop (native form)."),
    label: int = typer.Option(16, "--label", help="MPLS label (VPNv4 form)."),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Encode a route in one of the three BGP8 forms (routing-protocols-00 Section 3.2)."""
    import ipaddress

    from ipv8lab import bgp8 as b8
    from ipv8lab import locator

    rn_text, _, la_text = prefix.partition("-")
    try:
        p = b8.Prefix8(locator.parse_rn(rn_text), ipaddress.IPv4Network(la_text))
    except (ValueError, IPv8LabError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    if form == "native":
        data = b8.mp_reach_nlri8(int(ipaddress.IPv4Address(next_hop)), [p])
        what = "MP_REACH_NLRI, AFI 8888 / SAFI 1"
    elif form == "vpnv4":
        data = b8.vpnv4_encode(p, label)
        what = f"VPNv4 NLRI, RD and RT {locator.render_rn(p.rn)}:65535, label {label}"
    elif form == "community":
        if locator.route_space(p.rn) is not locator.RouteSpace.PUBLIC:
            raise typer.BadParameter("The community form carries public Route Numbers only")
        data = bytes([p.la.prefixlen]) + p.la.network_address.packed[: (p.la.prefixlen + 7) // 8]
        data += b8.large_community_attribute(p.rn)
        what = f"IPv4 NLRI + large community 4288888888:8:{p.rn}"
    else:
        raise typer.BadParameter("--form is native, vpnv4 or community")
    if json_output:
        typer.echo(json.dumps({"prefix": str(p), "form": form, "encoding": what, "hex": data.hex()}))
        return
    typer.echo(f"{p}  {what}")
    typer.echo(data.hex())


@app.command("rov")
def cmd_rov(
    prefix: str = typer.Argument(help="An IPv8 prefix <RN>-<LA>/len."),
    origin_as: int = typer.Argument(help="The origin AS of the route."),
    roa: list[str] = typer.Option([], "--roa", help="A ROA as <RN>-<LA>/len,maxLength,AS (repeatable)."),
) -> None:
    """RFC 6811 origin validation of an IPv8 prefix (routing-protocols-00 Section 3.6)."""
    import ipaddress

    from ipv8lab import bgp8 as b8
    from ipv8lab import locator

    def prefix8(text: str) -> b8.Prefix8:
        rn_text, _, la_text = text.partition("-")
        try:
            return b8.Prefix8(locator.parse_rn(rn_text), ipaddress.IPv4Network(la_text))
        except (ValueError, IPv8LabError) as exc:
            raise typer.BadParameter(str(exc)) from exc

    roas = []
    for text in roa:
        parts = text.split(",")
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            raise typer.BadParameter(f"A ROA is <RN>-<LA>/len,maxLength,AS: {text!r}")
        roas.append(b8.ROA(prefix8(parts[0]), int(parts[1]), int(parts[2])))
    validity = b8.validate_origin(prefix8(prefix), origin_as, roas)
    typer.echo(f"{prefix8(prefix)} from AS{origin_as}: {validity.value}")
console = Console()

# Module-level selector state
_selector: BGP8PathSelector | None = None


def _ensure_selector() -> BGP8PathSelector:
    global _selector
    if _selector is None:
        _selector = BGP8PathSelector(local_asn=64496)
    return _selector


@app.command("init")
def init_selector(
    asn: int = typer.Option(64496, "--asn", help="Local ASN."),
    intrazone_cf: int = typer.Option(0, "--intrazone-cf", help="Intrazone CF value."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Initialize a BGP8 path selector."""
    global _selector
    _selector = BGP8PathSelector(local_asn=asn)
    _selector.intrazone_cf = intrazone_cf

    if as_json:
        canonical_echo(json.dumps({
            "status": "initialized",
            "local_asn": asn,
            "intrazone_cf": _selector.intrazone_cf,
        }, indent=2))
        return

    canonical_print(console, f"[green]✓[/green] BGP8 selector initialized (ASN {asn})")


@app.command("add-peer")
def add_peer(
    asn: int = typer.Argument(help="Peer ASN."),
    address: str = typer.Argument(help="Peer IPv8 address string."),
    ebgp: bool = typer.Option(True, "--ebgp/--ibgp", help="eBGP8 or iBGP8."),
    description: str = typer.Option("", "--desc", help="Peer description."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Register a BGP8 peer."""
    sel = _ensure_selector()
    peer = BGP8Peer(asn=asn, address=address, is_ebgp=ebgp, description=description)
    sel.add_peer(peer)

    if as_json:
        canonical_echo(json.dumps({
            "asn": asn, "address": address, "is_ebgp": ebgp,
            "description": description, "total_peers": sel.peer_count,
        }, indent=2))
        return

    kind = "eBGP8" if ebgp else "iBGP8"
    canonical_print(console, f"[green]✓[/green] Peer AS{asn} ({kind}) added")


@app.command("advertise")
def advertise(
    prefix: str = typer.Argument(help="Prefix (e.g. 64496-0.0.0.0/8)."),
    origin_asn: int = typer.Argument(help="Origin ASN."),
    as_path: str = typer.Option("", "--as-path", help="Comma-separated AS path (e.g. 64497,64498)."),
    next_hop: str = typer.Option("", "--next-hop", help="Next hop address."),
    prefix_length: int = typer.Option(8, "--prefix-len", help="Prefix length."),
    hop_cfs: str = typer.Option("", "--hop-cfs", help="Comma-separated per-hop CF values."),
    rtt: float = typer.Option(0.0, "--rtt", help="CF rtt component (0.0–1.0)."),
    packet_loss: float = typer.Option(0.0, "--packet-loss", help="CF packet_loss (0.0–1.0)."),
    congestion: float = typer.Option(0.0, "--congestion", help="CF congestion (0.0–1.0)."),
    stability: float = typer.Option(0.0, "--stability", help="CF stability (0.0–1.0)."),
    capacity: float = typer.Option(0.0, "--capacity", help="CF capacity (0.0–1.0)."),
    economic: float = typer.Option(0.0, "--economic", help="CF economic (0.0–1.0)."),
    geographic: float = typer.Option(0.0, "--geographic", help="CF geographic (0.0–1.0)."),
    distance_km: float = typer.Option(0.0, "--distance-km", help="Physical distance in km."),
    measured_rtt_ms: float = typer.Option(0.0, "--measured-rtt-ms", help="Measured RTT in ms."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Receive a BGP8 advertisement into the RIB."""
    sel = _ensure_selector()

    path_tuple = tuple(int(a) for a in as_path.split(",") if a.strip()) if as_path else ()
    cf_tuple = tuple(int(c) for c in hop_cfs.split(",") if c.strip()) if hop_cfs else ()

    has_cf_components = any([rtt, packet_loss, congestion, stability, capacity, economic, geographic])
    cf_comp: Optional[CFComponents] = None
    if has_cf_components:
        try:
            cf_comp = CFComponents(
                rtt=rtt, packet_loss=packet_loss, congestion=congestion,
                stability=stability, capacity=capacity, economic=economic,
                geographic=geographic,
            )
        except (ValueError, IPv8LabError) as exc:
            canonical_print(console, f"[red]Error:[/red] {exc}")
            raise typer.Exit(1)

    adv, cf_value = build_advertisement(
        prefix=prefix, origin_asn=origin_asn, as_path=path_tuple,
        next_hop=next_hop, cf_components=cf_comp, prefix_length=prefix_length,
    )

    final_hop_cfs = cf_tuple if cf_tuple else ((cf_value,) if cf_value else ())

    ok = sel.receive_advertisement(
        adv, hop_cfs=final_hop_cfs,
        distance_km=distance_km, measured_rtt_ms=measured_rtt_ms,
    )

    if as_json:
        canonical_echo(json.dumps({
            "accepted": ok, "prefix": prefix, "origin_asn": origin_asn,
            "as_path": list(path_tuple), "cf_value": cf_value,
            "hop_cfs": list(final_hop_cfs),
            "rib_size": sel.rib_size(),
        }, indent=2))
        return

    if ok:
        canonical_print(console, f"[green]✓[/green] Advertisement accepted: {prefix} from AS{origin_asn}")
    else:
        canonical_print(console, f"[red]✗[/red] Advertisement rejected: {prefix} from AS{origin_asn}")


@app.command("withdraw")
def withdraw(
    prefix: str = typer.Argument(help="Prefix to withdraw."),
    origin_asn: int = typer.Argument(help="Origin ASN to withdraw."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Withdraw routes from a specific origin ASN."""
    sel = _ensure_selector()
    ok = sel.withdraw(prefix, origin_asn)

    if as_json:
        canonical_echo(json.dumps({
            "withdrawn": ok, "prefix": prefix, "origin_asn": origin_asn,
            "rib_size": sel.rib_size(),
        }, indent=2))
        return

    if ok:
        canonical_print(console, f"[green]✓[/green] Withdrawn: {prefix} from AS{origin_asn}")
    else:
        canonical_print(console, f"[yellow]![/yellow] Nothing to withdraw: {prefix} from AS{origin_asn}")


@app.command("select")
def select_best(
    prefix: str = typer.Argument(help="Prefix to select best path for."),
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Run BGP8 path selection for a prefix."""
    sel = _ensure_selector()
    result = sel.select(prefix)

    if as_json:
        data: dict[str, object] = {
            "prefix": prefix,
            "reason": result.reason,
            "has_anomalies": result.has_anomalies,
            "candidates": len(result.candidates),
            "rejected": len(result.rejected),
        }
        if result.best:
            data["best"] = {
                "origin_asn": result.best.advertisement.origin_asn,
                "as_path": list(result.best.advertisement.as_path),
                "accumulated_cf": result.best.accumulated_cf,
                "as_path_length": result.best.as_path_length,
                "anomaly": result.best.anomaly,
            }
        else:
            data["best"] = None
        canonical_echo(json.dumps(data, indent=2))
        return

    if result.best is None:
        canonical_print(console, f"[yellow]No path for {prefix}:[/yellow] {result.reason}")
        return

    canonical_print(console, f"[bold]Best path for {prefix}:[/bold]")
    b = result.best
    canonical_print(console, f"  Origin: AS{b.advertisement.origin_asn}")
    canonical_print(console, f"  AS-path: {list(b.advertisement.as_path)}")
    canonical_print(console, f"  Accumulated CF: {b.accumulated_cf}")
    if b.anomaly:
        canonical_print(console, "  [red]⚠ CF anomaly detected[/red]")


@app.command("rib")
def show_rib(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Show the full RIB (Routing Information Base)."""
    sel = _ensure_selector()
    prefixes = sel.known_prefixes()

    if as_json:
        data = []
        for p in prefixes:
            result = sel.select(p)
            entry: dict[str, object] = {
                "prefix": p,
                "candidates": sel.candidate_count(p),
                "best_origin_asn": result.best.advertisement.origin_asn if result.best else None,
                "best_cf": result.best.accumulated_cf if result.best else None,
            }
            data.append(entry)
        canonical_echo(json.dumps(data, indent=2))
        return

    if not prefixes:
        canonical_print(console, "[dim]RIB is empty.[/dim]")
        return

    table = Table(title="BGP8 RIB", box=None)
    table.add_column("Prefix", style="bold cyan")
    table.add_column("Candidates")
    table.add_column("Best Origin")
    table.add_column("Best CF")

    for p in prefixes:
        result = sel.select(p)
        best_origin = f"AS{result.best.advertisement.origin_asn}" if result.best else "-"
        best_cf = str(result.best.accumulated_cf) if result.best else "-"
        table.add_row(p, str(sel.candidate_count(p)), best_origin, best_cf)
    canonical_print(console, table)


@app.command("peers")
def show_peers(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Show registered BGP8 peers."""
    sel = _ensure_selector()

    if as_json:
        data = []
        for asn in sorted(sel._peers):
            peer = sel._peers[asn]
            data.append({
                "asn": peer.asn, "address": peer.address,
                "is_ebgp": peer.is_ebgp, "description": peer.description,
            })
        canonical_echo(json.dumps(data, indent=2))
        return

    if not sel._peers:
        canonical_print(console, "[dim]No peers registered.[/dim]")
        return

    table = Table(title="BGP8 Peers", box=None)
    table.add_column("ASN", style="bold cyan")
    table.add_column("Address")
    table.add_column("Type")
    table.add_column("Description")

    for asn in sorted(sel._peers):
        peer = sel._peers[asn]
        table.add_row(
            f"AS{peer.asn}", peer.address,
            "eBGP8" if peer.is_ebgp else "iBGP8",
            peer.description or "-",
        )
    canonical_print(console, table)


@app.command("status")
def show_status(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Show selector status."""
    sel = _ensure_selector()

    data = {
        "local_asn": sel.local_asn,
        "intrazone_cf": sel.intrazone_cf,
        "peers": sel.peer_count,
        "prefixes": len(sel.known_prefixes()),
        "rib_size": sel.rib_size(),
    }

    if as_json:
        canonical_echo(json.dumps(data, indent=2))
        return

    table = Table(title="BGP8 Selector Status", show_header=False, box=None)
    table.add_column(style="bold cyan", min_width=20)
    table.add_column()
    table.add_row("Local ASN", str(data["local_asn"]))
    table.add_row("Intrazone CF", str(data["intrazone_cf"]))
    table.add_row("Peers", str(data["peers"]))
    table.add_row("Prefixes", str(data["prefixes"]))
    table.add_row("RIB size", str(data["rib_size"]))
    canonical_print(console, table)


@app.command("demo")
def run_demo(
    as_json: bool = typer.Option(False, "--json", help="Output as JSON."),
) -> None:
    """Run a demo: 3 peers, 2 prefixes, path selection."""
    global _selector
    _selector = BGP8PathSelector(local_asn=64496)
    sel = _selector

    # Peers
    sel.add_peer(BGP8Peer(asn=64497, address="64497.10.0.1.1"))
    sel.add_peer(BGP8Peer(asn=64498, address="64498.10.0.1.1"))
    sel.add_peer(BGP8Peer(asn=64499, address="64499.10.0.1.1"))

    # Prefix 1: 64497.0.0.0.0/8 — two paths via 64497 and 64498
    adv1, cf1 = build_advertisement(
        prefix="64497.0.0.0.0/8", origin_asn=64497,
        as_path=(64497,), next_hop="64497.10.0.1.1",
        cf_components=CFComponents(rtt=0.1, packet_loss=0.05),
        prefix_length=8,
    )
    sel.receive_advertisement(adv1, hop_cfs=(cf1,))

    adv2, cf2 = build_advertisement(
        prefix="64497.0.0.0.0/8", origin_asn=64497,
        as_path=(64498, 64497), next_hop="64498.10.0.1.1",
        cf_components=CFComponents(rtt=0.3, packet_loss=0.1),
        prefix_length=8,
    )
    sel.receive_advertisement(adv2, hop_cfs=(cf2,))

    # Prefix 2: 64499.0.0.0.0/8 — one path
    adv3, cf3 = build_advertisement(
        prefix="64499.0.0.0.0/8", origin_asn=64499,
        as_path=(64499,), next_hop="64499.10.0.1.1",
        cf_components=CFComponents(rtt=0.2, geographic=0.3),
        prefix_length=8,
    )
    sel.receive_advertisement(adv3, hop_cfs=(cf3,))

    results = sel.select_all()

    if as_json:
        data = {}
        for pfx, res in results.items():
            entry: dict[str, object] = {
                "candidates": len(res.candidates),
                "reason": res.reason,
            }
            if res.best:
                entry["best"] = {
                    "origin_asn": res.best.advertisement.origin_asn,
                    "as_path": list(res.best.advertisement.as_path),
                    "accumulated_cf": res.best.accumulated_cf,
                }
            data[pfx] = entry
        canonical_echo(json.dumps({
            "local_asn": sel.local_asn,
            "peers": sel.peer_count,
            "prefixes": data,
        }, indent=2))
        return

    canonical_print(console, "[bold]BGP8 Path Selection Demo[/bold]")
    canonical_print(console, f"  Local ASN: {sel.local_asn}")
    canonical_print(console, f"  Peers: {sel.peer_count}")
    canonical_print(console, )
    for pfx, res in results.items():
        canonical_print(console, f"  [cyan]{pfx}[/cyan] — {len(res.candidates)} candidate(s)")
        if res.best:
            b = res.best
            canonical_print(console, f"    [green]Best:[/green] AS{b.advertisement.origin_asn} via {list(b.advertisement.as_path)}, CF={b.accumulated_cf}")
    canonical_print(console, )
    canonical_print(console, "[green bold]Selection complete.[/green bold]")
