[← Home](index.md)

# Roadmap

## v0.1 — Addressing core

- [x] IPv8Address class
- [x] ASN to prefix conversion
- [x] Prefix to ASN conversion
- [x] Address validation
- [x] CLI command: `ipv8lab addr`

## v0.2 — Packet format

- [x] IPv8 Lab packet structure
- [x] Packet serialization
- [x] Packet parsing
- [x] CRC32 checksum
- [x] CLI command: `ipv8lab packet`

## v0.3 — Routing simulator

- [x] Route table
- [x] Route lookup
- [x] YAML config loader
- [x] Simple routing simulation
- [x] CLI command: `ipv8lab route simulate`

## v0.4 — Local testbed

- [x] Node abstraction
- [x] Router abstraction
- [x] Two-ASN demo
- [x] Packet tracing
- [x] Example scenarios

## v0.5 — UDP transport experiment

- [x] UDP framing protocol (magic + length)
- [x] Async UDP transport (send/receive)
- [x] UDP node runner with forwarding
- [x] UDP network orchestrator
- [x] CLI command: `ipv8lab udp run`
- [x] UDP demo example

## v0.6 — Developer tooling

- [x] Packet hex dump utility (`ipv8lab packet dump`)
- [x] JSON output mode (`--json` flag)
- [x] Address summary JSON
- [x] Packet summary JSON
- [x] Mypy type checking in CI

## v0.7 — Mesh, capture, dashboard, benchmarks, plugins

- [x] Multi-hop mesh topologies with cycle detection
- [x] Packet capture/replay (.iv8cap format)
- [x] Web UI dashboard (dark theme, JSON API)
- [x] Performance benchmarks (6 benchmarks)
- [x] Plugin system for custom protocols
- [x] Error hierarchy (IPv8LabError)

## v0.8 — draft-thain-ipv8-02 spec compliance

- [x] Address class classification per Section 4
- [x] Spec-compliant packet header `!BBHHHBBHIIII` per Section 5.1
- [x] Prefix validation and routing scope per Sections 3.5, 3.9, 3.10
- [x] Two-tier routing table per Section 8.7
- [x] Multicast/broadcast classification per Sections 10–12
- [x] Border router ingress filtering per Section 18
- [x] ICMPv8 protocol per Section 9
- [x] 8to4 tunnelling per Section 13.3
- [x] Device compliance tiers per Sections 17.1–17.3
- [x] NIC rate limits per Section 17.5
- [x] DNS A8 record type per Section 7
- [x] VRF per Section 8.8
- [x] PVRST per Section 17.4

## v0.9 — Management suite & companion specs

- [x] Cost Factor (CF) metric simulation per Section 1.6
- [x] WHOIS8 mock resolver (ASN validation, route validation)
- [x] DHCP8 lease simulation per Section 1.3 (single-response provisioning)
- [x] Zone Server mock (OAuth8 cache, ACL8 engine) per Sections 1.3, 1.4
- [x] NetLog8 telemetry client (SEC-ALERT, E3 traps) per Section 18
- [x] Companion spec modules:
  - [x] BGP8/IBGP8/OSPF8/IS-IS8 (draft-thain-routing-protocols-00)
  - [x] RINE peering fabric (draft-thain-rine-00)
  - [x] ARP8 with gratuitous announce (draft-thain-support8-00)
  - [x] XLATE8 translation table (draft-thain-zoneserver-00)
  - [x] Update8 and NIC certification (draft-thain-update8-00)
  - [x] WiFi8 protocol (draft-thain-wifi8-00)
  - [x] SNMPv8 MIB (draft-thain-ipv8-mib-00)

## v0.10 — Integration scenarios

- [x] End-to-end integration scenario (DHCP8 → OAuth8 → ACL8 → routing)
- [x] Multi-zone simulation with Zone Server pairs
- [x] BGP8 path selection with CF metric
- [x] XLATE8 north-south traffic flow
- [x] Interactive CLI for Zone Server management (`ipv8lab zone`)
- [x] Multi-zone CLI commands (`ipv8lab multizone`)
- [x] BGP8 path selection CLI (`ipv8lab bgp8`)
- [x] XLATE8 flow CLI (`ipv8lab xlate8`)
- [x] Performance dashboard with CF visualisation (`ipv8lab cf`)
- [x] PCAP export for Wireshark integration (`ipv8lab pcap`)
- [x] IPv8 packet fragmentation and reassembly (`ipv8lab frag`)
- [x] Traceroute8 diagnostic utility (`ipv8lab traceroute`)

## v0.11 — Security, operations & tooling

- [x] NAT8 address translation gateway simulation (`ipv8lab nat8`)
- [x] Flow monitoring and NetFlow8-style telemetry export (`ipv8lab netflow8`)
- [x] QoS / traffic shaping based on TOS field (`ipv8lab qos`)
- [x] Docker-based multi-node testbed (`ipv8lab docker`)
- [x] TUI dashboard — Rich Live / Textual (`ipv8lab tui`)
- [x] Packet fuzzer for protocol security testing (`ipv8lab fuzz`)
- [x] mTLS / encryption layer for Zone Server auth (`ipv8lab mtls`)

## v0.12 — Full spec compliance & companion protocols

- [x] Interior Link Convention Protection (222.0.0.0/8 BGP8 filtering) per Section 19.4 (`ipv8lab ilinkprot`)
- [x] /16 Minimum Prefix Enforcement at eBGP8 boundaries per Section 19.7 (`ipv8lab prefixenf`)
- [x] Companion spec: draft-thain-whois8-00 — standalone WHOIS8 protocol (`ipv8lab whois8`)
- [x] Companion spec: draft-thain-netlog8-00 — standalone NetLog8 protocol (`ipv8lab netlog8proto`)

## Previously completed — draft-thain-ipv8-02 compliance

- [x] ARP8-driven version selection simulation per Section 2
- [x] Inter-Company Interop Prefix (127.127.0.0) and Two-XLATE8 Interop Model per Sections 4.6–4.7
- [x] Private Interop ASN (65534/65533) reservation per Section 4.8
- [x] Interior Link Convention (222.0.0.0/8) address validation per Section 4.10
- [x] Address Usage Model — consolidated address space table per Section 4.11
- [x] Socket API Compatibility mock (AF_INET8, sockaddr_in8) per Section 6.2
- [x] CGNAT Behaviour simulation (r.r.r.r preservation, n.n.n.n-only NAT) per Section 15
- [x] XLATE8 Even/Odd Load Balancing per Section 15.1
- [x] Cloud Provider VPC simulation (zone prefix → VPC mapping) per Section 17
- [x] RINE Prefix Protection (100.x.x.x filtering, SEC-ALERT) per Section 19.3

## v0.20 — draft-thain-ipv8-04 by default

Revisions [-03 and -04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) rework the protocol. The toolkit now follows -04
and its companion drafts by default; the -02 behaviour stays available with `--draft 02`.

### Core

- [x] Wire format: 12-octet shim (Version, reserved bits and 24-bit Cost Factor, then Source and Destination Route Number)
      in front of an unchanged IPv4 packet, replacing the 28-octet header (Section 7)
- [x] 8-over-4: the same packet inside an outer IPv4 header with the IPv8-in-IPv4 protocol number
- [x] Route Number (RN) terminology in place of the ASN prefix (README and documentation; -02 pages marked as such)
- [x] Canonical address notation `<RN>-<LA>`; the dotted eight-octet form accepted on input only
- [x] Route spaces: public, private (127), scoped (222) and Route Connect (201), and the rule that routes never cross them
- [x] Reserved blocks: 223 experimental, 224 internal masking, 225–239 future use, 240–254 IANA-reserved, 255 system use
- [x] RINE moved from `100.r.r.r` to `200.r.r.r`
- [x] EtherType `0x88B5` (IEEE 802 Local Experimental) in PCAP export and the Wireshark dissector

### Companion drafts

- [x] ICMPv8 as ordinary ICMP inside the IPv8 packet, addressed to the source RN (`ipv8lab.icmp8`, support8 Part II)
- [x] traceroute8 markers: RN change, RINE, XLATE8, scoped link (support8 Section 3.6)
- [x] ARP8 three-step resolution and the ARP8 subnet query (`ipv8lab.arp8`, support8 Part I)
- [x] Primary RN in DHCP option 222, server side (`ipv8lab.zsadmit`); the host side is not modelled
- [x] DNS8: A8 and ZS records, handles from `198.18.0.0/15` for IPv4-only clients, availability (`ipv8lab.dns8`, support8 Part V)
- [x] Route8: dispatch, forwarding modes (native, Provider Edge, per-RN table), VRF names, RN resolution through DNS, wildcard RNs (`ipv8lab.route8`, support8 Part III)
- [x] ACL8: three layers (manual, auto-ACL from JWT claims with program and service identity, default deny), `<RN>-<LA>` rules with wildcard masks, DNS policy normal / strict (`ipv8lab.acl8`, support8 Part IV)
- [x] XLATE8 per zoneserver-00 Section 5: native, 4-to-8 by handle, 8-to-4, 8-to-8 NAPT and published services, 8-over-IPv4 acceptance, one state table shared by the pair (`ipv8lab.xlate8`)
- [x] Zone Server pair per zoneserver-00 Section 4: gateways, active-active by parity, failover with gratuitous ARP/ARP8, return after synchronisation, partitions, replicate-before-use, revocation acknowledged by both, upgrades one member at a time (`ipv8lab.zspair`)
- [x] Admission per zoneserver-00 Sections 6, 8, 9: OAuth8 tokens signed with EdDSA only (`ipv8lab.oauth8`, pure-Python Ed25519 in `ipv8lab.ed25519`), the holding Route Number, DHCP8 options 222/223/acl8-zone, strict /32 leases, leases bounded by tokens, MAC Authentication Bypass, revocation (`ipv8lab.zsadmit`)
- [x] The Zone Server's DNS8 server per zoneserver-00 Section 7: answers by client type, own-name lookups, scoped RNs only with agreed sessions, the strict-mode authorisation set, publication, handle pool alarm (`ipv8lab.zsdns8`)
- [x] Zone Server configuration per zoneserver-00 Sections 3.3, 3.4, 10.2, 12: the Section 12.1 grammar, validation at commit, commit to both members, self-protection of the Zone Server (`ipv8lab.zsconfig`)
- [x] Zone Server tunnels per zoneserver-00 Section 11: WireGuard keys at first boot (pure-Python X25519), site-to-site key acceptance with recorded fingerprints, client keys bound to OAuth8 tokens, management tunnels (`ipv8lab.zstunnel`)
- [x] BGP8 as BGP-4 carrying IPv8 reachability: VPNv4, native NLRI8 and the asn-ibgp-path community, eBGP strip, route spaces, origin validation, per-hop 8-over-4 (`ipv8lab.bgp8`); OSPF8 and IS-IS8 (`ipv8lab.igp8`), routing-protocols-00 Part I
- [x] BGP8x: CFv1, accumulation, IGP CF export, path selection with the stability band, load distribution, anomaly detection and Sun Tzu trust verification (`ipv8lab.bgp8x`), routing-protocols-00 Part II
- [x] WHOIS8 marked deprecated in favour of RPKI and ASPA
- [x] Features -04 removed or replaced (/16 minimum prefix, interop prefix and ASNs, interior link
      convention, -02 CGNAT, PVRST, compliance tiers, NIC rate limits) warn under `--draft 04`

- [x] Default revision switched to -04; CI runs the suite under both revisions

## Future

- [x] PyPI package publishing
