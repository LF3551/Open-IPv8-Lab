# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""ipv8lab CLI — main entry point."""

from typing import Optional

import typer

from ipv8lab.cli.addr import app as addr_app
from ipv8lab.cli.addr_usage_cli import app as addr_usage_app
from ipv8lab.cli.arp8_cli import app as arp8_app
from ipv8lab.cli.bench_cli import app as bench_app
from ipv8lab.cli.bgp8_cli import app as bgp8_app
from ipv8lab.cli.capture_cli import app as capture_app
from ipv8lab.cli.cf_dashboard_cli import app as cf_dashboard_app
from ipv8lab.cli.cgnat_cli import app as cgnat_app
from ipv8lab.cli.cloud_vpc_cli import app as cloud_vpc_app
from ipv8lab.cli.dashboard_cli import app as dashboard_app
from ipv8lab.cli.docker_cli import app as docker_app
from ipv8lab.cli.frag_cli import app as frag_app
from ipv8lab.cli.fuzzer_cli import app as fuzzer_app
from ipv8lab.cli.ilink_protection_cli import app as ilink_prot_app
from ipv8lab.cli.interior_link_cli import app as ilink_app
from ipv8lab.cli.interop_cli import app as interop_app
from ipv8lab.cli.mtls_cli import app as mtls_app
from ipv8lab.cli.multizone_cli import app as multizone_app
from ipv8lab.cli.nat8_cli import app as nat8_app
from ipv8lab.cli.netflow8_cli import app as netflow8_app
from ipv8lab.cli.netlog8_proto_cli import app as netlog8_proto_app
from ipv8lab.cli.packet_cli import app as packet_app
from ipv8lab.cli.pcap_cli import app as pcap_app
from ipv8lab.cli.prefix_enforce_cli import app as prefix_enforce_app
from ipv8lab.cli.qos_cli import app as qos_app
from ipv8lab.cli.rine_protection_cli import app as rine_prot_app
from ipv8lab.cli.route_cli import app as route_app
from ipv8lab.cli.route_space_cli import app as route_space_app
from ipv8lab.cli.socket_api_cli import app as socket_api_app
from ipv8lab.cli.traceroute_cli import app as traceroute_app
from ipv8lab.cli.tui_cli import app as tui_app
from ipv8lab.cli.udp_cli import app as udp_app
from ipv8lab.cli.whois8_proto_cli import app as whois8_proto_app
from ipv8lab.cli.xlate8_cli import app as xlate8_app
from ipv8lab.cli.xlate8_lb_cli import app as xlate8_lb_app
from ipv8lab.cli.zone_cli import app as zone_app
from ipv8lab.cli.acl8_cli import app as acl8_app
from ipv8lab.cli.bgp8x_cli import app as bgp8x_app
from ipv8lab.cli.pseudowire_cli import app as pseudowire_app
from ipv8lab.cli.route8_cli import app as route8_app
from ipv8lab.cli.trust_cli import app as trust_app
from ipv8lab.cli.zs_cli import app as zs_app

from ipv8lab import deprecation
from ipv8lab.errors import IPv8LabError
from ipv8lab.cli import _state
from ipv8lab.draft import Draft, default_for_process, set_current

app = typer.Typer(
    name="ipv8lab",
    help="Open-IPv8-Lab — Experimental userspace IPv8 toolkit.",
    no_args_is_help=True,
)


def _show_version(value: bool) -> None:
    if value:
        import ipv8lab

        revision = default_for_process().value
        typer.echo(
            f"open-ipv8-lab {ipv8lab.__version__} (default revision: draft-thain-ipv8-{revision})"
        )
        raise typer.Exit()


@app.callback()
def main_options(
    ctx: typer.Context,
    draft: Optional[Draft] = typer.Option(
        None,
        "--draft",
        help="draft-thain-ipv8 revision for every command: 02 or 04 (default: IPV8LAB_DRAFT, else 04).",
    ),
    version: bool = typer.Option(
        False,
        "--version",
        callback=_show_version,
        is_eager=True,
        help="Show the version and the default draft revision, then exit.",
    ),
) -> None:
    """Open-IPv8-Lab — Experimental userspace IPv8 toolkit."""
    # Set on every invocation, so that one command's --draft never leaks into the next.
    set_current(draft if draft is not None else default_for_process())
    deprecation.install_cli_warning_printer()
    group = ctx.invoked_subcommand
    if group in _state.STATEFUL:
        _state.load(group)
        ctx.call_on_close(lambda: _state.save(group))

app.add_typer(addr_app, name="addr", help="IPv8 address operations.")
app.add_typer(addr_usage_app, name="usage", help="Address Usage Model table.")
app.add_typer(arp8_app, name="arp8", help="ARP8-driven version selection (Section 2).")
app.add_typer(bench_app, name="bench", help="Performance benchmarks.")
app.add_typer(bgp8_app, name="bgp8", help="BGP8: encode and rov (routing-protocols-00 Part I); path selection (draft-02 Section 8.4).")
app.add_typer(packet_app, name="packet", help="IPv8 Lab packet operations.")
app.add_typer(pcap_app, name="pcap", help="PCAP export for Wireshark.")
app.add_typer(route_app, name="route", help="Two-tier routing simulation (draft-02 Sections 8.7, 8.8; -04: route8).")
app.add_typer(traceroute_app, name="traceroute", help="Traceroute8 diagnostic utility.")
app.add_typer(udp_app, name="udp", help="UDP transport experiments.")
app.add_typer(capture_app, name="capture", help="Packet capture and replay.")
app.add_typer(cf_dashboard_app, name="cf", help="CF dashboard (draft-02 Section 1.6; -04: bgp8x cf).")
app.add_typer(frag_app, name="frag", help="Packet fragmentation and reassembly.")
app.add_typer(fuzzer_app, name="fuzz", help="Packet fuzzer for protocol security testing.")
app.add_typer(dashboard_app, name="dashboard", help="Web UI dashboard.")
app.add_typer(docker_app, name="docker", help="Docker-based multi-node testbed.")
app.add_typer(zone_app, name="zone", help="Zone Server (draft-02 Section 1.3; -04: zs).")
app.add_typer(multizone_app, name="multizone", help="Multi-zone simulation.")
app.add_typer(nat8_app, name="nat8", help="NAT8 address translation gateway (lab extension).")
app.add_typer(netflow8_app, name="netflow8", help="NetFlow8 flow monitoring and telemetry.")
app.add_typer(qos_app, name="qos", help="QoS traffic shaping based on TOS field.")
app.add_typer(tui_app, name="tui", help="TUI dashboard (Rich Live / Textual).")
app.add_typer(mtls_app, name="mtls", help="mTLS encryption layer for Zone Server authentication (lab extension).")
app.add_typer(xlate8_app, name="xlate8", help="XLATE8 north-south flow (draft-02 Section 1.4; -04: zs xlate8).")
app.add_typer(xlate8_lb_app, name="xlate8lb", help="XLATE8 even/odd load balancing (draft-02 Section 15.1; -04: zs pair).")
app.add_typer(interop_app, name="interop", help="Inter-Company Interop and Two-XLATE8 model (Sections 4.6-4.7).")
app.add_typer(ilink_app, name="ilink", help="Interior Link Convention (222.0.0.0/8) per Section 4.10.")
app.add_typer(ilink_prot_app, name="ilinkprot", help="Interior link protection (draft-02 Section 19.4; -04: spaceprot).")
app.add_typer(socket_api_app, name="socket", help="Socket API compatibility mock (AF_INET8, sockaddr_in8).")
app.add_typer(cgnat_app, name="cgnat", help="CGNAT Behaviour simulation per Section 15.")
app.add_typer(cloud_vpc_app, name="vpc", help="Cloud provider VPC simulation (draft-02 Section 17).")
app.add_typer(rine_prot_app, name="rineprot", help="RINE 100.r.r.r prefix protection (draft-02 Section 19.3; -04: spaceprot).")
app.add_typer(route_space_app, name="spaceprot", help="draft-04 Route Space Protection (Section 10.3).")
app.add_typer(prefix_enforce_app, name="prefixenf", help="/16 Minimum Prefix Enforcement at eBGP8 boundaries per Section 19.7.")
app.add_typer(whois8_proto_app, name="whois8", help="Standalone WHOIS8 protocol (draft-thain-whois8-00).")
app.add_typer(netlog8_proto_app, name="netlog8proto", help="Standalone NetLog8 protocol (draft-thain-netlog8-00).")
app.add_typer(route8_app, name="route8", help="Route8: VRFs, gateways, dispatch and the route display (support8-00 Part III).")
app.add_typer(acl8_app, name="acl8", help="ACL8: rules, the three layers, DNS policy (support8-00 Part IV).")
app.add_typer(pseudowire_app, name="pseudowire", help="Pseudowires: xconnect, EoIPv8, EoMPLS (support8-00 Section 4.6).")
app.add_typer(zs_app, name="zs", help="Zone Server: XLATE8, the pair, tokens, configuration, tunnels (zoneserver-00).")
app.add_typer(bgp8x_app, name="bgp8x", help="BGP8x: CFv1 and Sun Tzu (routing-protocols-00 Part II).")
app.add_typer(trust_app, name="trust", help="Trust state: verify, update, rollback (draft-04 Sections 4.9, 10.7).")
app.add_typer(_state.app, name="state", help="State kept between invocations (show, reset).")

if __name__ == "__main__":
    app()


def run() -> None:
    """The ``ipv8lab`` entry point: an IPv8 Lab error is a one-line error, not a traceback."""
    try:
        app()
    except IPv8LabError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise SystemExit(1) from exc
