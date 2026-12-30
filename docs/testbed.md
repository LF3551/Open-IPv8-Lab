[← Home](index.md)

# Testbed & Transport

Tools for running IPv8 traffic in a lab: a routing simulation, UDP transport between processes,
captures, Wireshark, a dashboard and a Docker testbed. Addresses are written `<RN>-<LA>`
(draft-thain-ipv8-04 Section 3).

## Two-network demo

`examples/two_asn_demo.yaml` describes two Route Numbers:

```
RN 64496
  node-a: 64496-192.0.2.1
  router-a

RN 64497
  node-b: 64497-198.51.100.7
  router-b
```

`node-a` sends a packet to `node-b`; `router-a` forwards it to `router-b`, which delivers it.

```bash
ipv8lab route simulate --config examples/two_asn_demo.yaml
ipv8lab route simulate --config examples/three_asn_mesh.yaml
```

The simulator forwards with the -02 two-tier model and says so under -04. The -04 forwarding
model, where the Route Number selects the table, is Route8:

```bash
ipv8lab route8 demo
```

## UDP transport

Nodes run as separate async processes communicating over UDP:

```bash
ipv8lab udp run --config examples/two_asn_demo.yaml
```

UDP framing uses an `IV8L` magic header and a 4-byte length prefix.

## Packet capture

Packets are captured to `.iv8cap` files (one hex packet per line, with a `# Draft: 04` header):

```bash
ipv8lab capture demo -o trace.iv8cap
ipv8lab capture read trace.iv8cap
ipv8lab capture info trace.iv8cap
```

## Wireshark

Captures use EtherType 0x88B5 (IEEE 802 Local Experimental) for native IPv8 and IPv4 protocol 253
for 8-over-4; the generated Lua dissector decodes the shim:

```bash
ipv8lab pcap demo -o demo.pcap
ipv8lab pcap inspect demo.pcap
ipv8lab pcap write w04.pcap --src 64500-10.0.0.1 --dst 222.0.0.1-10.1.1.1 -n 3
ipv8lab capture demo -o trace.iv8cap
ipv8lab pcap export trace.iv8cap trace.pcap
ipv8lab pcap dissector -o ipv8_dissector_04.lua
```

```
wireshark -X lua_script:ipv8_dissector_04.lua demo.pcap
```

The repository root has these two files ready to open, and the -02 pair (`demo_02.pcap`,
`ipv8_dissector_02.lua`, link type DLT_USER0) written by the same commands with `--draft 02`.

## Web dashboard

A minimal web UI for the topology and for sending packets:

```bash
ipv8lab dashboard serve examples/two_asn_demo.yaml --port 8080
```

JSON API: `/api/topology`, `/api/send`.

## Docker testbed

```bash
ipv8lab docker demo --json
ipv8lab docker init --topology two-asn
ipv8lab docker status --json
```

## The Zone Server

The Zone Server of draft-thain-zoneserver-00 is an even/odd pair at the two highest addresses of
each segment (.254 and .253 in a /24). It runs XLATE8, DHCP8 with admission by OAuth8 tokens
(EdDSA only), DNS8 with handles for IPv4-only clients, ACL8, and WireGuard tunnels.

```bash
ipv8lab zs pair
ipv8lab zs xlate8
ipv8lab zs token
ipv8lab zs tunnel-key
```

See [Examples](examples.md#6-the-zone-server) for a configuration check at commit.

## Telemetry

NetLog8 events (SEC-ALERT, E3, POLICY, CF-ANOMALY, CF-TRUST-CHANGE) are raised by the modules that
detect the conditions: ARP8 duplicates, ACL8 denies, route-space rejections, Sun Tzu transitions.
The standalone NetLog8 protocol (draft-thain-netlog8-00) has its own commands:

```bash
ipv8lab netlog8proto status
```

## draft-02 features

The -02 Zone Server (OAuth8 cache with HS256 tokens, the -02 ACL8 engine), the north-south XLATE8
flow, 8to4 tunnelling, the -02 DHCP8 lease and the multi-zone simulation remain available with
`--draft 02`, and say so under -04:

```bash
ipv8lab --draft 02 zone init --prefix 127.1.0.0
ipv8lab --draft 02 xlate8 demo
ipv8lab --draft 02 multizone demo
```
