[← Home](index.md)

# draft-thain-ipv8-04

Open-IPv8-Lab follows [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) by
default, together with its companion drafts draft-thain-support8-00, draft-thain-zoneserver-00 and
draft-thain-routing-protocols-00. The -02 behaviour of earlier releases is still available.

## Choosing the revision

| How | Effect |
|-----|--------|
| nothing | draft-04 |
| `ipv8lab --draft 02 <command>` | -02 for that invocation |
| `IPV8LAB_DRAFT=02` | -02 for every invocation in that environment |
| `with ipv8lab.draft.use("02"):` | -02 inside a block of Python code |

Features that -04 removed (WHOIS8, the /16 minimum prefix, the interop prefix, the interior link
convention, the -02 CGNAT, PVRST, compliance tiers, NIC rate limits) still work and print a
`Draft04Warning` once per process under -04.

## What changed from -02

- **Packet:** a 12-octet shim (Version, reserved bits and a 24-bit Cost Factor, then the Source and
  Destination Route Number) in front of an unchanged IPv4 packet, instead of the 28-octet header.
  Across IPv4-only spans the same packet travels inside an outer IPv4 header (8-over-4, protocol
  253).
- **Addresses:** the canonical form is the locator `<RN>-<LA>`: a Route Number (RN) and a Local
  Address (LA). The RN is always matched whole; prefix lengths apply to the LA only.
- **Route spaces:** public, private (127.r.r.r), scoped (222.r.r.r), Route Connect (201.r.r.r) and
  the system space (224, 255). Routes never cross between spaces; traffic crosses only through
  XLATE8 at a Zone Server.
- **Blocks:** RINE moves from 100.r.r.r to 200.r.r.r; 223 is experimental; 225–239 and 240–254 are
  reserved.
- **Frames:** EtherType 0x88B5 (IEEE 802 Local Experimental) until one is assigned.

## Modules

| Draft | Sections | Module |
|-------|----------|--------|
| ipv8-04 | 3–6 addressing, locator, route spaces | `locator` |
| ipv8-04 | 7 shim and 8-over-4 | `shim` |
| ipv8-04 | 7.2 frames and captures | `pcap04` (and the Lua dissector) |
| ipv8-04 | 10.3 route space protection | `route_space_protection` |
| ipv8-04 | removed features | `deprecation` |
| ipv8-04 | 4.9, 10.7 trust-state verify / update / rollback | `truststate` |
| support8-00 | Part I ARP8 | `arp8` |
| support8-00 | Part II ICMPv8, traceroute8 | `icmp8` |
| support8-00 | Part III Route8 | `route8` |
| support8-00 | 4.6 Pseudowires (EoIPv8, EoMPLS) | `pseudowire` |
| support8-00 | Part IV ACL8 | `acl8` |
| support8-00 | Part V DNS8 | `dns8` |
| zoneserver-00 | 4 the Zone Server pair | `zspair` |
| zoneserver-00 | 5 XLATE8 | `xlate8` |
| zoneserver-00 | 6, 8, 9 DHCP8, OAuth8, admission, interface modes | `zsadmit`, `oauth8`, `ed25519` |
| zoneserver-00 | 7, 13 DNS8 server, pool telemetry | `zsdns8` |
| zoneserver-00 | 3, 10, 12 configuration, self-protection | `zsconfig` |
| zoneserver-00 | 11 WireGuard tunnels | `zstunnel` |
| routing-protocols-00 | Part I BGP8 | `bgp8` |
| routing-protocols-00 | Part I OSPF8, IS-IS8 | `igp8` |
| routing-protocols-00 | Part II BGP8x, Cost Factor, Sun Tzu | `bgp8x` |

`ed25519` (RFC 8032) and the X25519 in `zstunnel` (RFC 7748) are pure Python and checked against
the RFCs' test vectors and the `cryptography` package. They are not constant-time: they are for
the lab, not for keys that matter.

## Not yet assigned

The drafts request code points that IANA has not assigned. The lab uses the values the drafts
name for testing: Version 8 in the shim, IPv4 protocol 253 for 8-over-4, EtherType 0x88B5,
AFI 8888 for native NLRI8, the large community Global Administrator 4288888888, OSPF8 opaque
type 248 and IS-IS8 TLV 248. BGP8x has no code points yet, so `bgp8x` implements its logic only.
