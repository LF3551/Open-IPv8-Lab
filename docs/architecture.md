[← Home](index.md)

# Architecture

## Design Principles

1. **Spec-driven**: every module maps to sections of draft-thain-ipv8-04 and its companion drafts,
   or, for the -02 models, of draft-thain-ipv8-02
2. **One revision switch**: behaviour that differs between revisions follows `ipv8lab.draft`
   (-04 by default; `--draft 02`, `IPV8LAB_DRAFT=02`, `draft.use("02")`)
3. **Userspace only**: everything runs as a normal user process, no kernel modifications
4. **Tested**: the suite runs under both revisions; every normative sentence of the four drafts is
   mapped to code and tests; every documented command is run by the tests
5. **CLI-first**: features are reachable through `ipv8lab`, most with `--json`

## Project Layout

```
Open-IPv8-Lab/
├── src/ipv8lab/           # the package: 82 modules
│   ├── cli/               # Typer CLI: 43 command groups
│   ├── draft.py           # the revision switch
│   ├── locator.py         # <RN>-<LA>, Route Number blocks, route spaces
│   ├── shim.py            # the 12-octet shim and 8-over-4
│   └── ...
├── tests/                 # pytest, run with and without --draft 02
├── docs/                  # MkDocs site
├── examples/              # YAML topologies and demo scripts
└── scripts/               # make_demo_gifs.py, make_examples_md.py
```

## draft-thain-ipv8-04

```
draft.py ──→ locator.py ──→ shim.py ──→ pcap04.py
                 │
                 └──→ route_space_protection.py      deprecation.py   truststate.py
```

- **draft.py**: the current revision and how to choose it
- **locator.py**: locators, prefixes, Route Number blocks, route spaces, the system-space drop
- **shim.py**: the shim, native frames, 8-over-4, MTU arithmetic
- **pcap04.py**: Ethernet captures (EtherType 0x88B5) and the -04 Lua dissector
- **route_space_protection.py**: the route-space rules at sessions, outside interfaces and 8-over-4
- **deprecation.py**: the -02 features -04 removed or replaced, and their notices
- **truststate.py**: verify / update / rollback of trust state

## draft-thain-support8-00

- **arp8.py**: Part I, three-step resolution, the subnet query, duplicate detection and defence
- **icmp8.py**: Part II, ICMPv8 addressed to the source RN, path MTU, traceroute8 markers
- **route8.py**: Part III, dispatch, forwarding modes, VRF names, RN resolution, wildcard RNs
- **pseudowire.py**: Section 4.6, xconnect, EoIPv8, EoMPLS, stitching
- **acl8.py**: Part IV, the three layers, rule syntax, the DNS policy
- **dns8.py**: Part V, A8 and ZS records, handles, availability

## draft-thain-zoneserver-00

```
zspair.py ──→ xlate8.py ──→ dns8.HandlePool
    │
    ├──→ zsadmit.py ──→ oauth8.py ──→ ed25519.py
    ├──→ zsdns8.py
    ├──→ zsconfig.py
    └──→ zstunnel.py (X25519)
```

- **zspair.py**: Section 4, the even/odd pair, failover, synchronisation, upgrades
- **xlate8.py**: Section 5, XLATE8's five modes over one state table
- **zsadmit.py**: Sections 6, 8, 9, DHCP8, admission, revocation, interface modes
- **oauth8.py**, **ed25519.py**: Section 8, EdDSA tokens and the key store
- **zsdns8.py**: Section 7, the DNS8 server, strict-mode authorisation, publication
- **zsconfig.py**: Sections 3, 10, 12, the configuration grammar, validation at commit, self-protection
- **zstunnel.py**: Section 11, WireGuard keys, site, client and management tunnels

## draft-thain-routing-protocols-00

- **bgp8.py**: Part I, VPNv4, native NLRI8 and the community form, route spaces, origin validation
- **igp8.py**: Section 3.4, OSPF8 and IS-IS8 entries
- **bgp8x.py**: Part II, CFv1, accumulation, path selection, anomalies, Sun Tzu

## Modules that follow the revision

These serve both revisions and switch on `draft.current()`: **address.py** (rendering and
classification), **packet.py** (the shim or the 28-octet header), **fragmentation.py**,
**multicast.py**, **validation.py**, **security.py**, **addr_usage.py**, **socket_api.py**
(AF_INET8), **capture.py**, **pcap_export.py**, **fuzzer.py**, **traceroute8.py**, **dump.py**.

## draft-02 models

Kept for `--draft 02`, with a notice under -04: **route.py**, **vrf.py**, **simulator.py**
(two-tier routing), **zoneserver.py**, **dhcp8.py**, **integration.py**, **multizone.py**,
**xlate8_flow.py**, **xlate8_lb.py**, **bgp8_selection.py**, **cost_factor.py**, **cf_dashboard.py**,
**arp8_version.py**, **dns_a8.py**, **tunnel.py** (8to4), **icmpv8.py**, **interop.py**,
**interior_link.py**, **cgnat.py**, **rine_protection.py**, **ilink_protection.py**,
**prefix_enforce.py**, **compliance.py**, **pvrst.py**, **ratelimit.py**, **whois8.py**,
**whois8_proto.py**, **cloud_vpc.py**, **companions.py**, **checksum.py**.

## Lab extensions and tooling

**nat8.py**, **mtls.py**, **netflow8.py**, **qos.py** (not in either draft), **netlog8.py** and
**netlog8_proto.py** (draft-thain-netlog8-00), **transport.py**, **udp_runner.py**, **node.py**,
**dashboard.py**, **tui_dashboard.py**, **docker_testbed.py**, **benchmark.py**, **plugin.py**,
**errors.py**.

## CLI Architecture

```
src/ipv8lab/cli/
├── main.py        # the root app; run() is the entry point
├── _output.py     # writes -02 addresses as locators under -04
├── _state.py      # state kept between invocations (ipv8lab state)
└── *_cli.py       # one module per command group
```

- `run()` prints an `IPv8LabError` as one `Error:` line and exits with 1.
- Stateful groups keep their state in `$IPV8LAB_STATE_DIR` (default `~/.ipv8lab/state`).
- Groups that run -02 models print a one-line `[draft-04]` notice on stderr under -04, so JSON on
  stdout stays valid.
- Every module is testable with `typer.testing.CliRunner`.
