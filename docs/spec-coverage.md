[← Home](index.md)

# Spec Coverage

Mapping of the drafts' sections to source modules: draft-thain-ipv8-04 and its companions (the
default), then [draft-thain-ipv8-02](https://www.ietf.org/archive/id/draft-thain-ipv8-02.html)
(`--draft 02`).

## draft-thain-ipv8-04 and its companions

| Draft | Section | Topic | Module |
|-------|:-------:|-------|--------|
| ipv8-04 | 3–6 | Locator `<RN>-<LA>`, Route Number blocks, route spaces | `locator.py` |
| ipv8-04 | 7.1, 7.3 | Shim, 8-over-4 | `shim.py` |
| ipv8-04 | 7.4 | Fragmentation | `packet.py` |
| ipv8-04 | 7.2 | Frames, captures, Wireshark dissector | `pcap04.py` |
| ipv8-04 | 10.3 | Route Space Protection | `route_space_protection.py` |
| ipv8-04 | A.1 | Removed and replaced features | `deprecation.py` |
| ipv8-04 | 4.9, 10.7 | Trust-state operational pattern | `truststate.py` |
| support8-00 | Part I | ARP8 | `arp8.py` |
| support8-00 | Part II | ICMPv8, traceroute8 | `icmp8.py` |
| support8-00 | Part III | Route8 | `route8.py` |
| support8-00 | 4.6 | Pseudowires | `pseudowire.py` |
| support8-00 | Part IV | ACL8 | `acl8.py` |
| support8-00 | Part V | DNS8 | `dns8.py` |
| zoneserver-00 | 4, 8.4, 12.3 | The Zone Server pair | `zspair.py` |
| zoneserver-00 | 5 | XLATE8 | `xlate8.py` |
| zoneserver-00 | 6, 8, 9 | DHCP8, OAuth8, admission, interface modes | `zsadmit.py`, `oauth8.py`, `ed25519.py` |
| zoneserver-00 | 7, 13 | DNS8 server, pool telemetry | `zsdns8.py` |
| zoneserver-00 | 3, 10, 12 | Configuration, self-protection | `zsconfig.py` |
| zoneserver-00 | 11 | WireGuard tunnels | `zstunnel.py` |
| routing-protocols-00 | Part I | BGP8 | `bgp8.py` |
| routing-protocols-00 | 3.4 | OSPF8, IS-IS8 | `igp8.py` |
| routing-protocols-00 | Part II | BGP8x | `bgp8x.py` |

## draft-thain-ipv8-02

| Section | Topic | Module | Tests |
|:-------:|-------|--------|:-----:|
| 1.3 | DHCP8 lease (single-response provisioning) | `dhcp8.py` | ✅ |
| 1.3 | Zone Server (OAuth8 cache, ACL8 engine) | `zoneserver.py` | ✅ |
| 1.4 | XLATE8 north-south traffic flow | `xlate8_flow.py` | ✅ |
| 1.6 | Cost Factor (CF) metric | `cost_factor.py` | ✅ |
| 2 | ARP8-driven version selection | `arp8_version.py` | ✅ |
| 3 | Address format (64-bit, ASN prefix + host) | `address.py` | ✅ |
| 4 | Address classes (unicast, multicast, broadcast, RINE, internal zone) | `address.py` | ✅ |
| 4.6–4.7 | Inter-Company Interop and Two-XLATE8 model | `interop.py` | ✅ |
| 4.10 | Interior Link Convention (222.0.0.0/8) | `interior_link.py` | ✅ |
| 4.11 | Address Usage Model — consolidated address space table | `addr_usage.py` | ✅ |
| 5.1 | Packet header (28-byte, version 8) | `packet.py` | ✅ |
| 5.1 | Packet fragmentation and reassembly (DF/MF, offset) | `fragmentation.py` | ✅ |
| 6 | ASN dot notation | `address.py` | ✅ |
| 6.2 | Socket API Compatibility (AF_INET8, sockaddr_in8) | `socket_api.py` | ✅ |
| 7 | DNS A8 record (even/odd pair, RFC 1918 validation) | `dns_a8.py` | ✅ |
| 8.4 | BGP8 path selection with CF metric | `bgp8_selection.py` | ✅ |
| 8.7 | Two-tier routing table | `route.py` | ✅ |
| 8.8 | VRF (management VLAN 4090, OOB VLAN 4091) | `vrf.py` | ✅ |
| 9 | ICMPv8 (Echo, Unreachable, Redirect, Time Exceeded) | `icmpv8.py` | ✅ |
| 10–12 | Multicast, anycast, broadcast | `multicast.py` | ✅ |
| 13.3 | 8to4 tunnelling | `tunnel.py` | ✅ |
| 15 | CGNAT Behaviour simulation | `cgnat.py` | ✅ |
| 15.1 | XLATE8 Even/Odd Load Balancing | `xlate8_lb.py` | ✅ |
| 17 | Cloud Provider VPC simulation | `cloud_vpc.py` | ✅ |
| 17.1–17.3 | Device compliance tiers | `compliance.py` | ✅ |
| 17.4 | PVRST (Zone Server root election) | `pvrst.py` | ✅ |
| 17.5 | NIC rate limits | `ratelimit.py` | ✅ |
| 18 | Security — ingress filtering, prefix protection | `security.py`, `validation.py` | ✅ |
| 18 | NetLog8 telemetry (SEC-ALERT, E3 traps) | `netlog8.py` | ✅ |
| 19.3 | RINE Prefix Protection (100.x.x.x filtering) | `rine_protection.py` | ✅ |
| 19.4 | Interior Link Convention Protection (222.0.0.0/8) | `ilink_protection.py` | ✅ |
| 19.7 | /16 Minimum Prefix Enforcement at eBGP8 | `prefix_enforce.py` | ✅ |

## Other companion drafts

support8, zoneserver and routing-protocols are mapped section by section in the first table. The
other companion drafts:

| Draft | Topic | Module | Status |
|-------|-------|--------|--------|
| draft-thain-netlog8-00 | NetLog8 protocol: framing, collector, relay | `netlog8_proto.py` | implemented |
| draft-thain-rine-00 | RINE peering | `route_space_protection.py` (200.r.r.r rules), `companions.py` | the -04 rules; the fabric is a stub |
| draft-thain-update8-00 | Update8 and NIC certification | `companions.py` | stub from -02 |
| draft-thain-wifi8-00 | WiFi8 | `companions.py` | stub from -02 |
| draft-thain-ipv8-mib-00 | SNMPv8 MIB | `companions.py` | stub from -02 |
| draft-thain-whois8-00 | WHOIS8 | `whois8_proto.py` | -02; deprecated by -04 for RPKI and ASPA |

## Infrastructure modules

| Module | Purpose |
|--------|---------|
| `checksum.py` | CRC32 of the -02 header |
| `node.py` | Node abstraction for simulation |
| `simulator.py` | Network simulator (YAML config, mesh; -02 two-tier routing) |
| `transport.py` | UDP transport (async send/receive) |
| `udp_runner.py` | Async UDP node orchestration |
| `capture.py` | Packet capture/replay (.iv8cap) |
| `cf_dashboard.py` | -02 CF dashboard (HTML, JSON API) |
| `dashboard.py` | Web dashboard (dark theme) |
| `benchmark.py` | Performance benchmarks |
| `plugin.py` | Plugin system |
| `errors.py` | Error hierarchy |
| `dump.py` | Hex dump & JSON output |
| `whois8.py` | WHOIS8 mock resolver (-02) |
| `integration.py` | End-to-end -02 scenario |
| `multizone.py` | Multi-zone simulation (-02) |
| `nat8.py` | NAT8 address translation gateway |
| `netflow8.py` | NetFlow8 flow monitoring |
| `qos.py` | QoS / traffic shaping |
| `docker_testbed.py` | Docker-based testbed |
| `tui_dashboard.py` | TUI dashboard (Textual) |
| `fuzzer.py` | Packet fuzzer |
| `mtls.py` | mTLS encryption layer |
| `traceroute8.py` | Traceroute8 diagnostic |
| `pcap_export.py` | PCAP export for Wireshark |
