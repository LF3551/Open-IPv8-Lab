[← Home](index.md)

# Overview

Open-IPv8-Lab is an experimental userspace toolkit implementing
[draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/), the Internet Protocol
Version 8 specification, and its companion drafts draft-thain-support8-00,
draft-thain-zoneserver-00 and draft-thain-routing-protocols-00. The behaviour of the earlier
draft-thain-ipv8-02 remains available with `--draft 02`.

## IPv8 next to IPv4 and IPv6

IPv8 is **not** a successor to IPv6. It is an experimental protocol that puts a 32-bit Route
Number in front of an unchanged IPv4 packet.

| | IPv4 | IPv6 | IPv8 (draft-04) |
|---|------|------|------|
| **Address size** | 32-bit | 128-bit | 64-bit |
| **Address format** | `a.b.c.d` | `xxxx:…:xxxx` | `<RN>-<LA>`, e.g. `64496-192.0.2.1` |
| **Address structure** | CIDR prefix + host | prefix + interface ID | **Route Number** (32 bits, matched whole) + **Local Address** (an IPv4 address) |
| **Packet** | IPv4 header | IPv6 header | a **12-octet shim** (Version, Cost Factor, Source and Destination RN) in front of an unchanged IPv4 packet |
| **Forwarding** | longest prefix | longest prefix | the **RN selects the table**, the LA is looked up by longest prefix inside it (Route8) |
| **Address spaces** | public, RFC 1918 | global, ULA | **route spaces**: public, private (127), scoped (222), Route Connect (201), system (224, 255); routes never cross them |
| **The IPv4 Internet** | itself | via NAT64 / dual stack | **RN 0**: plain IPv4, the shim removed |
| **Across IPv4-only networks** | — | 6to4, tunnels | **8-over-4**: the IPv8 packet in an outer IPv4 header, protocol 253, no tunnel state |
| **Translation** | NAT44 | NAT64 | **XLATE8** at the Zone Server: 4-to-8 (handles for IPv4-only hosts), 8-to-4, 8-to-8 |
| **Host admission** | DHCP | SLAAC / DHCPv6 | **DHCP8** with OAuth8 tokens (EdDSA), a holding RN until admitted |
| **Routing** | BGP-4, IGPs | BGP-4 MP, IGPs | **BGP8** (VPNv4, native NLRI8, a large community), OSPF8, IS-IS8; **BGP8x** adds the measured Cost Factor and Sun Tzu trust verification |
| **Access control** | ACLs | ACLs | **ACL8**: operator rules, the auto-ACL a device declares in its token, default deny |
| **IETF status** | Standard (RFC 791) | Standard (RFC 8200) | **Internet-Draft**, experimental |

> IPv8 is an experimental protocol for research and education. IPv6 is the production successor
> to IPv4 and the IETF standard for next-generation Internet addressing.

## What it does

- Parses and renders `<RN>-<LA>` locators and prefixes, the Route Number blocks and route spaces
- Builds and parses the shim, native frames (EtherType 0x88B5) and 8-over-4, with fragmentation
- Enforces the route-space rules at sessions, outside interfaces and 8-over-4 ingress
- ARP8 (three-step resolution, the subnet query, duplicate detection), ICMPv8 and traceroute8
- Route8: dispatch, Provider Edge VRFs, per-RN tables, RN resolution through DNS, wildcard RNs
- Pseudowires: EoIPv8 and EoMPLS, encrypted inside the Zone Server tunnel
- ACL8 with program and service identity, and the DNS policy normal / strict
- DNS8: A8 and ZS records, handles for IPv4-only clients, availability tracking
- The Zone Server: XLATE8, the even/odd pair, DHCP8 admission with OAuth8, DNS8 server,
  configuration validated at commit, WireGuard tunnels
- BGP8, OSPF8, IS-IS8; BGP8x with CFv1 and Sun Tzu
- The trust-state pattern: verify, operator update, rollback
- Wireshark captures and a Lua dissector; a routing simulator, UDP transport, a dashboard,
  a Docker testbed, a fuzzer and benchmarks

The [draft-04 page](draft-04.md) maps each draft section to its module.

## draft-02 features

Features of draft-thain-ipv8-02 that -04 removed or replaced still work as -02 features and print
a notice under -04: WHOIS8, the /16 minimum prefix, the interop prefix, the interior link
convention, the -02 CGNAT, compliance tiers, PVRST, NIC rate limits, the two-tier routing
simulator, the -02 Zone Server, XLATE8 flow and Cost Factor. `--draft 02` turns the -02 behaviour
on for any command.

## What it does NOT do

- Does not modify the Linux kernel or network stack
- Does not require raw sockets or root access
- Is not production networking software
- Does not claim official IETF endorsement

## Design principles

1. **Spec-driven**: every module maps to sections of the drafts it implements
2. **Userspace only**: everything runs as a normal user process
3. **Tested**: every normative sentence of the four drafts is mapped to code and tests
4. **Safe**: no system modifications, no privilege escalation
