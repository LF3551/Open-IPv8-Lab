[← Home](index.md)

# CLI Reference

All commands support `--json` for machine-readable output.

## Table of Contents

### draft-thain-ipv8-04 and its companions

| Command | Description | Draft, section |
|---------|-------------|----------------|
| [`ipv8lab addr`](#addr) | Addresses: parse, encode, classify | ipv8-04 3–6 |
| [`ipv8lab packet`](#packet) | Packets: build, parse, dump | ipv8-04 7 |
| [`ipv8lab spaceprot`](#spaceprot) | Route Space Protection | ipv8-04 10.3 |
| [`ipv8lab trust`](#trust) | Trust state: verify, update, rollback | ipv8-04 4.9, 10.7 |
| [`ipv8lab route8`](#route8) | Route8: VRFs, gateways, dispatch, route display | support8 Part III |
| [`ipv8lab pseudowire`](#pseudowire) | Pseudowires: xconnect, EoIPv8, EoMPLS | support8 4.6 |
| [`ipv8lab acl8`](#acl8) | ACL8: rules and the three layers | support8 Part IV |
| [`ipv8lab traceroute`](#traceroute) | traceroute8 (`support8`: the -04 markers) | support8 3.6 |
| [`ipv8lab zs`](#zs) | Zone Server: XLATE8, pair, tokens, configuration, tunnels | zoneserver-00 |
| [`ipv8lab bgp8`](#bgp8) | BGP8 `encode` and `rov` | routing-protocols Part I |
| [`ipv8lab bgp8x`](#bgp8x) | BGP8x: CFv1, Sun Tzu | routing-protocols Part II |
| [`ipv8lab pcap`](#pcap) | Captures for Wireshark, the Lua dissector | ipv8-04 7.2 |

### Tools that follow the revision

| Command | Description |
|---------|-------------|
| [`ipv8lab frag`](#frag) | Fragmentation and reassembly |
| [`ipv8lab capture`](#capture) | Packet capture and replay (`.iv8cap`) |
| [`ipv8lab usage`](#usage) | Address Usage Model table |
| [`ipv8lab socket`](#socket) | Socket API compatibility (AF_INET8) |
| [`ipv8lab fuzz`](#fuzz) | Packet fuzzer |
| [`ipv8lab state`](#state) | State kept between invocations |
| [`ipv8lab docker`](#docker), [`tui`](#tui), [`dashboard`](#dashboard), [`bench`](#bench), [`udp`](#udp) | Testbed and tooling |
| [`ipv8lab nat8`](#nat8), [`netflow8`](#netflow8), [`qos`](#qos), [`mtls`](#mtls) | Lab extensions (in neither draft) |
| [`ipv8lab netlog8proto`](#netlog8proto) | NetLog8 protocol (netlog8-00) |

### draft-02 models

These run draft-thain-ipv8-02 behaviour and print a `[draft-04]` notice under -04.

| Command | Description | -02 section | Replaced in -04 by |
|---------|-------------|:-----------:|--------------------|
| [`ipv8lab route`](#route) | Two-tier routing simulation | 8.7, 8.8 | `route8` |
| [`ipv8lab zone`](#zone) | Zone Server management | 1.3 | `zs` |
| [`ipv8lab multizone`](#multizone) | Multi-zone simulation | — | `zs` |
| [`ipv8lab xlate8`](#xlate8) | XLATE8 north-south flow | 1.4 | `zs xlate8` |
| [`ipv8lab xlate8lb`](#xlate8lb) | XLATE8 even/odd load balancing | 15.1 | `zs pair` |
| [`ipv8lab bgp8`](#bgp8) (`init` … `demo`) | BGP8 path selection with the -02 CF | 8.4 | `bgp8x` |
| [`ipv8lab cf`](#cf) | CF dashboard | 1.6 | `bgp8x cf` |
| [`ipv8lab arp8`](#arp8) | ARP8 version selection | 2 | the -04 ARP8 (`ipv8lab.arp8`) |
| [`ipv8lab interop`](#interop) | Inter-Company Interop | 4.6–4.7 | XLATE8 at the Zone Servers |
| [`ipv8lab ilink`](#ilink) | Interior Link Convention | 4.10 | scoped RNs (`spaceprot`) |
| [`ipv8lab cgnat`](#cgnat) | CGNAT behaviour | 15 | Route Connect RNs |
| [`ipv8lab vpc`](#vpc) | Cloud provider VPC mapping | 17 | removed |
| [`ipv8lab rineprot`](#rineprot) | RINE 100.x prefix protection | 19.3 | `spaceprot` |
| [`ipv8lab ilinkprot`](#ilinkprot) | Interior link protection | 19.4 | `spaceprot` |
| [`ipv8lab prefixenf`](#prefixenf) | /16 minimum prefix | 19.7 | removed |
| [`ipv8lab whois8`](#whois8) | WHOIS8 protocol | whois8-00 | RPKI and ASPA |

**Draft revision.** Commands follow draft-thain-ipv8-04 unless told otherwise:
`ipv8lab --draft 02 <command>` for one command, or `IPV8LAB_DRAFT=02` for a shell. Commands that
have their own `--draft` option use it first. The examples below that pass `--draft 04` show it
explicitly; it is the default.

Commands for features that -04 removed or replaced (`whois8`, `prefixenf`, `interop`, `ilink`,
`cgnat`) keep working as -02 features; under -04 they print one `[draft-04]` notice to
stderr, so JSON on stdout stays intact.

---

## addr

Parse, validate, and convert IPv8 addresses.

```bash
# Parse an address (ASN dot notation)
ipv8lab addr parse 64496-192.0.2.1

# Parse full 8-octet notation
ipv8lab addr parse 64496-192.0.2.1

# Encode ASN to routing prefix
ipv8lab addr encode-asn 64496

# Decode prefix back to ASN
ipv8lab addr decode-prefix 0.0.251.240

# JSON output
ipv8lab addr parse 64496-192.0.2.1 --json

# draft-04 view: locator, Route Number, Local Address, route space and RN block
ipv8lab addr parse 64496-192.0.2.1 --draft 04
ipv8lab addr parse 222.0.0.1-10.1.1.1 --draft 04 --json

# draft-04 with asn-simplification off: every RN in dotted form
ipv8lab addr parse 64500-10.0.0.1 --draft 04 --no-asn-simplification
```

`parse` accepts all notations: the -04 locator `<RN>-<LA>` and the -02 forms. `--draft` selects
which view is shown; the default is still `02`.

## packet

Build, parse, and inspect IPv8 packets.

```bash
# Build a packet (and write it to a file)
ipv8lab packet build --src 64496-192.0.2.1 --dst 64497-198.51.100.7 --payload "hello" -o packet.bin

# Parse a packet from binary file
ipv8lab packet parse packet.bin

# Hex dump of a binary packet file
ipv8lab packet dump packet.bin

# draft-04: a 12-octet shim in front of an IPv4 packet
ipv8lab packet build --src 1115169-10.1.1.10 --dst 0-203.0.113.7 --payload "hello" --draft 04 -o p04.bin
ipv8lab packet build --src 64500-10.0.0.1 --dst 64501-10.0.0.2 --draft 04 --ttl 9 --protocol 6 --json
ipv8lab packet parse p04.bin --draft 04
```

With `--draft 04`, `packet parse` applies the receive rules of the draft: a shim with another
Version or a Route Number in the system space (224, 255) is reported as dropped and the command
exits with status 2; a malformed packet exits with status 1.

## route

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab route8`.

Two-tier routing simulation.

```bash
# Simulate routing with YAML config
ipv8lab route simulate --config examples/two_asn_demo.yaml
```

## zone

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab zs`.

Zone Server management: OAuth8, ACL8, VLAN, services.

```bash
# Initialize Zone Server
ipv8lab zone init --prefix 127.1.0.0

# Show status
ipv8lab zone status

# Add ACL rule
ipv8lab zone acl-add "*" gateway --action permit

# Validate VLAN
ipv8lab zone vlan-check 100

# List services
ipv8lab zone service-list
```

## multizone

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab zs`.

Multi-zone simulation with Zone Server pairs.

```bash
# Initialize multi-zone topology
ipv8lab multizone init

# Show topology status
ipv8lab multizone status
```

## bgp8

BGP8 path selection with Cost Factor metric.

Part I of draft-thain-routing-protocols-00:

```bash
ipv8lab bgp8 encode 1115169-10.10.8.0/24                    # VPNv4 (the default form)
ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form native      # MP_REACH_NLRI, AFI 8888
ipv8lab bgp8 encode 1115169-10.10.8.0/24 --form community   # IPv4 NLRI + asn-ibgp-path
ipv8lab bgp8 rov 1115169-10.10.8.0/24 64666 --roa 1115169-10.10.0.0/16,24,64500
```

The path selection subcommands below are the -02 model (Section 8.4); BGP8x replaces them:

```bash
# Initialize BGP8 router
ipv8lab bgp8 init --asn 64496

# Advertise prefix (positional: PREFIX ORIGIN_ASN)
ipv8lab bgp8 advertise 64496-0.0.0.0/8 64496 --next-hop 0.0.251.241

# Show RIB
ipv8lab bgp8 rib

# Path selection (positional: PREFIX)
ipv8lab bgp8 select 64496-0.0.0.0/8

# Run demo
ipv8lab bgp8 demo --json
```

## xlate8

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab zs xlate8`.

XLATE8 north-south traffic flow.

```bash
# Initialize XLATE8 gateway
ipv8lab xlate8 init

# Egress flow: DNS8 → XLATE8 → translate
ipv8lab xlate8 demo --json

# Show translation table
ipv8lab xlate8 table
```

## xlate8lb

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab zs pair`.

XLATE8 Even/Odd Load Balancing per Section 15.1.

```bash
# Initialize load balancer
ipv8lab xlate8lb init

# Show balancing status
ipv8lab xlate8lb status --json
```

## pcap

PCAP export for Wireshark integration.

```bash
# Generate demo PCAP file
ipv8lab pcap demo -o demo.pcap

# Inspect existing PCAP
ipv8lab pcap inspect demo.pcap

# Generate Wireshark Lua dissector
ipv8lab pcap dissector -o ipv8_dissector.lua

# Export .iv8cap to .pcap
ipv8lab capture demo -o trace.iv8cap
ipv8lab pcap export trace.iv8cap trace.pcap

# draft-04: Ethernet captures (EtherType 0x88B5, 8-over-4 as IPv4 Protocol 253)
ipv8lab pcap demo --draft 04 -o demo04.pcap
ipv8lab pcap write w04.pcap --src 64500-10.0.0.1 --dst 222.0.0.1-10.1.1.1 -n 3 --draft 04
ipv8lab pcap write w04o4.pcap --src 64500-10.0.0.1 --dst 222.0.0.1-10.1.1.1 -n 3 --over4   # 8-over-4
ipv8lab pcap dissector --draft 04 -o ipv8_dissector_04.lua
ipv8lab pcap inspect demo04.pcap        # detects the Ethernet link type and applies the receive rules
tshark -X lua_script:ipv8_dissector_04.lua -r demo04.pcap
```

## frag

IPv8 packet fragmentation and reassembly.

```bash
# Fragment a large payload (all options)
ipv8lab frag fragment --src 64496-10.0.1.1 --dst 64497-10.0.1.100 --size 256 --mtu 64

# Fragment & reassemble round-trip
ipv8lab frag reassemble --size 3000 --mtu 1500 --json

# Show fragmentation info
ipv8lab frag info --json

# Run demo
ipv8lab frag demo
```

## traceroute

Traceroute8 diagnostic utility.

```bash
# Trace route (positional: SRC DST)
ipv8lab traceroute run 64496-10.0.0.1 64497-10.0.0.1 --hops 5

# Diamond topology demo
ipv8lab traceroute diamond --json

# Run all demo topologies
ipv8lab traceroute demo
```

## nat8

NAT8 address translation gateway.

```bash
# Initialize NAT8 gateway
ipv8lab nat8 init --mode dynamic

# Add static mapping (positional: INTERNAL EXTERNAL)
ipv8lab nat8 add-static 127.1.0.0-10.0.0.1 64496-192.0.2.1

# Translate a packet
ipv8lab nat8 translate --src 127.1.0.0-10.0.0.1 --dst 64497-198.51.100.7

# Show mappings
ipv8lab nat8 mappings

# Status
ipv8lab nat8 status --json

# Run demo
ipv8lab nat8 demo
```

## netflow8

NetFlow8 flow monitoring and telemetry.

```bash
# Start monitoring
ipv8lab netflow8 init

# Show top flows
ipv8lab netflow8 top

# Export flows
ipv8lab netflow8 export --all --json

# Export to .nf8 binary
ipv8lab netflow8 export -o flows.nf8

# Show protocols
ipv8lab netflow8 protocols

# Status
ipv8lab netflow8 status --json

# Run demo
ipv8lab netflow8 demo
```

## qos

QoS traffic shaping based on TOS field.

```bash
# Initialize QoS engine
ipv8lab qos init

# Classify packet
ipv8lab qos classify --src 64496-10.0.0.1 --dst 64497-10.0.0.2 --tos 46

# Show queues
ipv8lab qos queues

# Status
ipv8lab qos status --json

# Run demo
ipv8lab qos demo
```

## cf

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab bgp8x cf`.

CF (Cost Factor) performance dashboard.

```bash
# Run demo with 4 paths
ipv8lab cf demo --json

# Status
ipv8lab cf status --json
```

## fuzz

Packet fuzzer for protocol security testing.

```bash
# Run fuzzer (1000 iterations)
ipv8lab fuzz run --count 1000

# All strategies
ipv8lab fuzz run --strategy combined --json

# List strategies
ipv8lab fuzz strategies
```

## mtls

mTLS encryption layer for Zone Server authentication.

```bash
# Initialize CA
ipv8lab mtls init

# Issue device certificate
ipv8lab mtls issue my-device

# TLS handshake simulation
ipv8lab mtls handshake my-device

# Encrypt message (positional: DEVICE MESSAGE)
ipv8lab mtls encrypt my-device "secret payload"
```

## docker

Docker-based multi-node testbed.

```bash
# Run demo testbed
ipv8lab docker demo --json

# Create a testbed, then show its status
ipv8lab docker init --topology two-asn
ipv8lab docker status --json
```

## tui

TUI dashboard powered by Rich Live / Textual.

```bash
# Launch TUI
ipv8lab tui run

# Demo data
ipv8lab tui demo --json
```

## bench

Performance benchmarks.

```bash
# Run all benchmarks
ipv8lab bench run

# JSON output
ipv8lab bench run --json
```

## capture

Packet capture and replay (.iv8cap format).

```bash
# Write a small capture
ipv8lab capture demo -o trace.iv8cap

# Read packets from a capture file
ipv8lab capture read trace.iv8cap

# Show capture file info
ipv8lab capture info trace.iv8cap
```

## dashboard

Web UI dashboard (dark theme, JSON API).

```bash
# Launch web dashboard
ipv8lab dashboard serve examples/two_asn_demo.yaml --port 8080
```

## udp

UDP transport experiments.

```bash
# Run UDP transport demo
ipv8lab udp run --config examples/two_asn_demo.yaml
```

## usage

Address Usage Model table per Section 4.11.

```bash
# Show full address space table
ipv8lab usage table

# JSON output
ipv8lab usage table --json

# Classify an address
ipv8lab usage classify 64496-192.0.2.1
```

## arp8

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by the -04 ARP8 (`ipv8lab.arp8`).

ARP8-driven version selection per Section 2.

```bash
# Discover neighbour (positional: TARGET)
ipv8lab arp8 discover 64496-10.0.0.1

# Show version selection (positional: SRC DST)
ipv8lab arp8 select 64496-10.0.0.1 64497-10.0.0.2

# Show ARP8 cache
ipv8lab arp8 cache --json

# Status
ipv8lab arp8 status --json
```

## interop

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by XLATE8 at the Zone Servers.

Inter-Company Interop and Two-XLATE8 model (Sections 4.6–4.7).

```bash
# Initialize interop
ipv8lab interop init

# Show interop status
ipv8lab interop status --json

# Run demo
ipv8lab interop demo --json
```

## ilink

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by scoped Route Numbers (`ipv8lab spaceprot`).

Interior Link Convention (222.0.0.0/8) per Section 4.10.

```bash
# Generate interior link /31 pairs
ipv8lab ilink generate 64496

# Validate address
ipv8lab ilink validate 64496-222.0.0.1

# Summary
ipv8lab ilink summary 64496 --json
```

## socket

Socket API Compatibility mock (AF_INET8) per Section 6.2.

```bash
# Show AF_INET8 info
ipv8lab socket info --json

# Create sockaddr_in8 (positional: ADDRESS)
ipv8lab socket create 64496-10.0.0.1 --json

# Status
ipv8lab socket status --json
```

## cgnat

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by Route Connect Route Numbers.

CGNAT Behaviour simulation per Section 15.

```bash
# Initialize CGNAT
ipv8lab cgnat init

# Translate (positional: ADDRESS)
ipv8lab cgnat translate 64496-10.0.0.1

# Validate translation preserved r.r.r.r (positional: ORIGINAL TRANSLATED)
ipv8lab cgnat validate 64496-10.0.0.1 64496-10.0.0.1

# Show bindings
ipv8lab cgnat bindings

# Status
ipv8lab cgnat status --json
```

## vpc

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by nothing: removed in -04.

Cloud Provider VPC simulation per Section 17.

```bash
# Initialize VPC
ipv8lab vpc init --asn 64496

# Show VPC list
ipv8lab vpc list --json

# Status
ipv8lab vpc status --json
```

## rineprot

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab spaceprot`.

RINE Prefix Protection per Section 19.3.

```bash
# Initialize RINE protection
ipv8lab rineprot init

# Check BGP8 advertisement (positional: PREFIX)
ipv8lab rineprot bgp8 64496-100.0.0.1

# Check packet (positional: ADDRESS)
ipv8lab rineprot check 64496-100.0.0.1

# Show alerts
ipv8lab rineprot alerts --json

# Status
ipv8lab rineprot status --json

# draft-04: RINE is 200.r.r.r, accepted only from an authorised RINE peer (Section 10.3)
ipv8lab rineprot bgp8 200.5.3.7-10.0.0.0 --draft 04              # REJECT
ipv8lab rineprot bgp8 200.5.3.7-10.0.0.0 --draft 04 --rine-peer  # ACCEPT
```

## ilinkprot

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by `ipv8lab spaceprot`.

Interior Link Convention Protection per Section 19.4.

```bash
# Initialize filter
ipv8lab ilinkprot init

# Check BGP8 advertisement (positional: PREFIX)
ipv8lab ilinkprot bgp8 64496-222.0.0.1

# Check egress packet (positional: ADDRESS)
ipv8lab ilinkprot packet 64496-222.0.0.1

# Show traps
ipv8lab ilinkprot traps --json

# Status
ipv8lab ilinkprot status --json

# draft-04: 222.r.r.r is a scoped Route Number, accepted only on a session where it was agreed
ipv8lab ilinkprot bgp8 222.0.0.1-10.0.0.0 --draft 04                        # REJECT
ipv8lab ilinkprot bgp8 222.0.0.1-10.0.0.0 --draft 04 --agreed 222.0.0.1    # ACCEPT
```

## spaceprot

Route Space Protection of draft-thain-ipv8-04 (Section 10.3): the private (127), RINE (200), Route
Connect (201), scoped (222) and system (224, 255) spaces are kept apart. Each rejection is logged as
a NetLog8 SEC-ALERT. RNs are written in decimal or dotted form, addresses as locators.

```bash
# Advertisements received on a session
ipv8lab spaceprot adv 127.10.60.10 --kind ebgp8               # REJECT: private RN inter-AS
ipv8lab spaceprot adv 200.5.3.7 --rine-peer                    # ACCEPT: RINE from a RINE peer
ipv8lab spaceprot adv 222.0.0.1 --agreed 222.0.0.1             # ACCEPT: scoped RN agreed here

# Re-advertising a route learned on another session
ipv8lab spaceprot readv 222.0.0.1 --learned-on a --to b        # REJECT: scoped RNs are never re-advertised

# A packet leaving an outside interface with a public address (checked after NAT)
ipv8lab spaceprot egress 0-10.1.2.3 0-8.8.8.8                  # DROP: RFC 1918 in RN 0
ipv8lab spaceprot egress 127.1.1.1-10.0.0.1 0-8.8.8.8 --allow-private   # ACCEPT: operator override

# Zone Server: 8-over-4 to a private or scoped RN, and source translation
ipv8lab spaceprot over4 127.1.1.1                              # DROP unless agreed (--agreed 127.1.1.1)
ipv8lab spaceprot xlate 127.1.1.1                              # TRANSLATE to the Zone Server's public RN
```

## trust

The trust-state pattern of draft-thain-ipv8-04 Sections 4.9 and 10.7: updates are operator
commands, verify is separate from update, previous versions are kept for rollback. The installed
state is kept between invocations.

```bash
cat > rpki-v1.json <<'EOF'
{"arin": "ta-1", "ripe": "ta-2"}
EOF
ipv8lab trust verify rpki rpki-v1.json                    # the diff; nothing is installed
ipv8lab trust update rpki rpki-v1.json --operator alice   # install it as version 1
ipv8lab trust status                                      # versions, and the 7-day stale warning
ipv8lab trust update rpki rpki-v1.json --operator alice   # version 2
ipv8lab trust rollback rpki 1 --operator alice            # replay a retained version
```

## route8

Route8 of draft-thain-support8-00 Part III.

```bash
ipv8lab route8 vrf 1115169                             # VRF, device name, RD/RT, asn-ibgp-path
ipv8lab route8 vrf 0.17.4.33 --json
ipv8lab route8 gateways 10.10.8.0/24 --la 10.10.8.21   # the even/odd pair, active for this host
ipv8lab route8 demo                                    # dispatch (4.2) and the route display (4.13)
```

## pseudowire

Pseudowires of draft-thain-support8-00 Section 4.6.

```bash
cat > here.cfg <<'EOF'
interface Vlan100
 xconnect 1115169-10.1.1.2 100 encapsulation ipv8
EOF
cat > there.cfg <<'EOF'
interface Vlan200
 xconnect 1115169-10.1.1.1 100 encapsulation ipv8
EOF
ipv8lab pseudowire convert here.cfg                        # the running IOS-XE form
ipv8lab pseudowire check here.cfg there.cfg --tunnel-up    # UP, VC 100, MTU 9000
ipv8lab pseudowire check here.cfg there.cfg                # exits 1: no encrypted tunnel
```

## acl8

ACL8 of draft-thain-support8-00 Part IV.

```bash
ipv8lab acl8 parse "access-list 10 deny ip 64500-0.0.0.0/0 any log"
ipv8lab acl8 check --src 64500-10.0.0.1 --dst 1115169-10.1.1.5 --rule "deny ip 64500-0.0.0.0/0 any log" --port 443
ipv8lab acl8 demo
```

`check` also takes `--rules FILE`, `--proto tcp|udp|icmp`, `--program`, `--service`, and the
`ipv8:` claims of an authenticated device with `--claims FILE --device <RN>-<LA>`.

## zs

The Zone Server of draft-thain-zoneserver-00.

```bash
ipv8lab zs xlate8             # 4-to-8 by handle, 8-to-8, the two-XLATE8 example (5.7), 8-to-4
ipv8lab zs pair               # gateways, failover, return after synchronisation (4)
ipv8lab zs token              # an EdDSA token admitted (8)
ipv8lab zs token --rn 64501   # exits 1: not served on the interface
ipv8lab zs tunnel-key         # a WireGuard key and its fingerprint (11)
```

`ipv8lab zs config-check FILE` validates a configuration as at commit (Section 12.2) and exits 1
on a rejection; see [Examples](examples.md#6-the-zone-server).

## bgp8x

BGP8x of draft-thain-routing-protocols-00 Part II.

```bash
ipv8lab bgp8x cf --rtt-us 8000 --loss 0.01 --cwnd 95 --days 180 --gbps 100 --economic -50000 --km 600
ipv8lab bgp8x cf --rtt-us 1000 --km 600       # CF-ANOMALY: faster than light in fibre
ipv8lab bgp8x suntzu-demo --mode warn         # trust is tracked; routing is not changed
```

## state

Stateful groups keep their state between invocations in `$IPV8LAB_STATE_DIR` (default
`~/.ipv8lab/state`).

```bash
ipv8lab state show
ipv8lab state reset nat8
ipv8lab state reset
```

## prefixenf

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by nothing: removed in -04.

/16 Minimum Prefix Enforcement at eBGP8 boundaries per Section 19.7.

```bash
# Initialize enforcer
ipv8lab prefixenf init

# Check advertisement (positional: PREFIX LENGTH)
ipv8lab prefixenf check 64496-10.1.0.0 24 --peer-asn 64497

# Show alerts
ipv8lab prefixenf alerts --json

# Status
ipv8lab prefixenf status --json
```

## whois8

!!! note "draft-02 model"
    Prints a `[draft-04]` notice under -04. Replaced by RPKI and ASPA.

Standalone WHOIS8 protocol (draft-thain-whois8-00).

```bash
# Initialize WHOIS8 server
ipv8lab whois8 init

# Register ASN (positional: ASN HOLDER)
ipv8lab whois8 register 64496 "Example Corp" --rir ARIN

# Register route (positional: ASN PREFIX_LENGTH)
ipv8lab whois8 route 64496 16

# Lookup ASN (positional: ASN)
ipv8lab whois8 lookup 64496

# Validate route (positional: ASN [PREFIX_LENGTH])
ipv8lab whois8 validate 64496 16

# Anycast lookup (positional: ASN)
ipv8lab whois8 anycast 64496

# Verify record signature (positional: ASN)
ipv8lab whois8 verify 64496

# List all records
ipv8lab whois8 list

# Show cache
ipv8lab whois8 cache --json

# Status
ipv8lab whois8 status --json
```

## netlog8proto

Standalone NetLog8 protocol (draft-thain-netlog8-00).

```bash
# Initialize collector
ipv8lab netlog8proto init

# Log message (positional: MESSAGE)
ipv8lab netlog8proto log "link up" --severity INFO --facility GENERAL

# Security alert (positional: MESSAGE)
ipv8lab netlog8proto sec-alert "spoofed prefix detected"

# E3 trap (positional: MESSAGE)
ipv8lab netlog8proto e3-trap "interior link leak"

# Query logs
ipv8lab netlog8proto query --severity ALERT --event-type SEC_ALERT

# Add alert rule (positional: NAME)
ipv8lab netlog8proto add-rule critical --severity ALERT

# Show alerts
ipv8lab netlog8proto alerts --json

# Export logs
ipv8lab netlog8proto export --fmt jsonl

# Show header info
ipv8lab netlog8proto header-info

# Status
ipv8lab netlog8proto status --json
```
