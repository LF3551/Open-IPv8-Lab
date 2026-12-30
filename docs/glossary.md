[← Home](index.md)

# Glossary

Terms used in Open-IPv8-Lab. Definitions follow
[draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) Section 2 and its
companion drafts; the [last section](#draft-02-terms) lists terms of
[draft-thain-ipv8-02](https://www.ietf.org/archive/id/draft-thain-ipv8-02.html) and what replaced them.

## Addressing

| Term | Definition |
|------|-----------|
| **Route Number (RN)** | The upper 32 bits of an IPv8 address: the administrative domain within which the lower 32 bits are significant. Compared by exact match; it has no prefix length. It may carry an ASN |
| **Local Address (LA)** | The lower 32 bits: an IPv4 address within the Route Number's space. Prefix lengths (0–32) apply to it only |
| **Locator** | The canonical text form `<RN>-<LA>`, e.g. `64496-192.0.2.1`; implementations accept it on input and emit it on output (-04 Section 3) |
| **asn-simplification** | Rendering an RN whose first octet is 0 as a decimal number (`1115169` rather than `0.17.4.33`); on by default |
| **IPv4-compatible form** | RN 0: `0-n.n.n.n`, plain IPv4; the shim is removed and the packet goes to the main IPv4 table |
| **Route space** | Public, private (127.r.r.r), scoped (222.r.r.r), Route Connect (201.r.r.r) or system (224, 255). Routes never cross between spaces; traffic crosses only through XLATE8 |
| **RINE** | Regional Inter-Network Exchange (draft-thain-rine-00): fifty geographic peering regions; its Route Numbers are 200.r.r.r |

## Packets

| Term | Definition |
|------|-----------|
| **Shim** | 12 octets in front of an unchanged IPv4 packet: Version (8 for testing), reserved bits, a 24-bit Cost Factor (sent as zero), Source and Destination Route Number (-04 Section 7.1) |
| **8-over-4** | The IPv8 packet inside an outer IPv4 header with protocol 253, across a span that cannot carry native IPv8. Carriage, not a tunnel |
| **EtherType 0x88B5** | IEEE 802 Local Experimental, used for native IPv8 frames until one is assigned |
| **AF_INET8** | The socket address family of the compatibility API: 46 (30 is AF_TIPC on Linux) |

## Forwarding and support (support8-00)

| Term | Definition |
|------|-----------|
| **Route8** | The map from Route Number to forwarding target: the main IPv4 table for RN 0, the master table, a per-RN table or a VRF. The RN selects the context; IPv4 longest-prefix forwarding does delivery inside it |
| **VRF `ipv8-<RN>`** | The Provider Edge VRF of a Route Number; route distinguisher and route target `<RN>:65535` |
| **8D route** | A route installed from DNS RN resolution (ZS records, else the anycast record), distance 230 |
| **ARP8** | Address resolution with Route Numbers: the exact (RN, LA), then any RN for the LA, then plain ARP; plus the subnet query and duplicate detection |
| **ICMPv8** | Ordinary ICMP inside the IPv8 packet, sent back to the source Route Number |
| **traceroute8** | traceroute that marks RN changes, RINE, XLATE8 and scoped links |
| **Pseudowire** | A Layer 2 cross-connect between two devices: EoIPv8 (an L2TPv3 data header behind the shim) or EoMPLS (RFC 4448) |
| **ACL8** | Policy with first-class matching on the Route Number: the operator's rules, the auto-ACL a device declares in its token, default deny |
| **DNS8** | DNS with A8 (RN and LA) and ZS (Zone Server, MX-style preference) records under `<RN>.asn.arpa` |
| **Handle** | An address from 198.18.0.0/15 that DNS8 binds for an IPv4-only client to reach another Route Number |

## The Zone Server (zoneserver-00)

| Term | Definition |
|------|-----------|
| **Zone Server** | The network-services platform of a segment, run as an even/odd pair at its two highest addresses (.254 and .253 in a /24): DHCP8, DNS8, OAuth8, ACL8, XLATE8 and Route8 management |
| **XLATE8** | The translation engine at administrative boundaries: native, 4-to-8, 8-to-4, 8-to-8 NAPT and 8-over-IPv4, over one state table |
| **DHCP8** | DHCP with options 222 (the segment's Route Number) and 223 (the interface mode); the arbitrator of a segment's Primary RN |
| **Holding Route Number** | 127.255.r.r: where an unauthenticated host waits with a /32 lease, reaching only authentication, DHCP8 and DNS8 |
| **OAuth8** | The authorization server issuing JWTs signed with an asymmetric algorithm (EdDSA here) with `ipv8:` claims |
| **Interface mode** | normal, strict (/32 leases, traffic through the Zone Server, DNS authorisation), pnp (service discovery) or guest |

## Routing (routing-protocols-00)

| Term | Definition |
|------|-----------|
| **BGP8** | BGP-4 carrying IPv8 reachability: VPNv4 by default, native NLRI8 (AFI 8888) where both peers negotiate it, or the asn-ibgp-path large community `4288888888:8:<RN>` |
| **OSPF8, IS-IS8** | IPv8 reachability in an opaque LSA of type 248 and in TLV 248; routers that do not know them flood them unread |
| **BGP8x** | BGP8 with the Cost Factor and Sun Tzu, negotiated as a separate capability |
| **Cost Factor (CF)** | A measured end-to-end path metric: RTT, loss, congestion, stability, capacity, economic policy and geographic distance in one 32-bit value (CFv1) |
| **Sun Tzu** | BGP8x neighbour trust verification: advertised CF compared with local measurement; PROBATIONARY, VERIFIED, PENALIZED, BLOCKED |
| **Trust state** | RPKI payloads, RINE membership and Sun Tzu baselines, changed only by operator command: verify, update, rollback (-04 Section 4.9) |

## Telemetry and tools

| Term | Definition |
|------|-----------|
| **NetLog8** | Structured telemetry (draft-thain-netlog8-00): SEC-ALERT, E3, POLICY and other event classes |
| **PCAP** | Captures for Wireshark: Ethernet frames with EtherType 0x88B5, decoded by the generated Lua dissector |
| **iv8cap** | Open-IPv8-Lab's own capture format: one hex packet per line, with a `# Draft: 04` header |

## draft-02 terms

These belong to draft-thain-ipv8-02 and the `--draft 02` behaviour.

| -02 term | Meaning in -02 | In -04 |
|----------|----------------|--------|
| **ASN prefix**, **routing prefix** | The upper 32 bits | Route Number |
| **ASN dot notation**, **full notation** | `64496.192.0.2.1`, `0.0.251.240.192.0.2.1` | the locator `64496-192.0.2.1`; still accepted on input |
| **28-octet header** | The -02 IPv8 header | the 12-octet shim |
| **Two-tier routing** | Tier 1 by ASN prefix, Tier 2 by host | Route8 |
| **8to4 tunnel** | IPv8 inside a `8TO4` frame | 8-over-4 |
| **RINE 100.x** | RINE Route Numbers | 200.r.r.r |
| **Interior link** | 222.0.0.0/8 in the Local Address | 222.r.r.r is the scoped route space |
| **Interop prefix** | 127.127.0.0 and ASNs 65534/65533 | removed; two XLATE8s |
| **WHOIS8** | Registry protocol | deprecated for RPKI and ASPA |
| **/16 minimum prefix** | eBGP8 filter | removed |
| **Compliance tiers, PVRST, NIC rate limits** | Device requirements | removed |
| **XLATE8 LB** | Even/odd load balancing | the Zone Server pair |
| **CGNAT** | `r.r.r.r` preservation | Route Connect Route Numbers |
| **VPC** | Cloud zone prefix mapping | removed |
