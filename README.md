# Open-IPv8-Lab

<p align="center">
  <img src="https://raw.githubusercontent.com/LF3551/Open-IPv8-Lab/main/assets/logo.png" alt="Open-IPv8-Lab" width="100%">
</p>

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/LF3551/Open-IPv8-Lab/blob/main/LICENSE)
[![SPDX](https://img.shields.io/badge/SPDX-Apache--2.0-brightgreen.svg)](https://spdx.org/licenses/Apache-2.0.html)
[![Tests](https://github.com/LF3551/Open-IPv8-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/LF3551/Open-IPv8-Lab/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/open-ipv8-lab.svg)](https://pypi.org/project/open-ipv8-lab/)
[![Docs](https://readthedocs.org/projects/open-ipv8-lab/badge/?version=latest)](https://open-ipv8-lab.readthedocs.io)
[![codecov](https://codecov.io/gh/LF3551/Open-IPv8-Lab/graph/badge.svg)](https://codecov.io/gh/LF3551/Open-IPv8-Lab)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.20201237.svg)](https://doi.org/10.5281/zenodo.20201237)

Experimental userspace toolkit implementing [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) — the Internet Protocol Version 8 specification — and its companion drafts support8, zoneserver and routing-protocols. **82 modules**, **43 CLI commands**, **3348 tests**.

> **Educational project.** Not an official IPv8 implementation, not production networking software.

> **Spec revision.** Since 0.20.0 the toolkit follows [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) (December 2026) by default; the maintainer of this project has co-authored the draft since -03. -04 puts a 12-octet shim in front of an unchanged IPv4 packet, writes addresses as `<RN>-<LA>` (a Route Number and a Local Address), separates route spaces, moves RINE to `200.r.r.r` and deprecates WHOIS8. The -02 behaviour of earlier releases stays available with `ipv8lab --draft 02` or `IPV8LAB_DRAFT=02`. See **[draft-04](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/draft-04.md)**.

Created and maintained by **Aleksei Aleinikov** ([@LF3551](https://github.com/LF3551)).

---

## Demo

<details>
<summary><b>CLI Overview</b> — <code>&lt;RN&gt;-&lt;LA&gt;</code> addresses, the 12-octet shim, hex dump</summary>

<p align="center">
  <img src="https://raw.githubusercontent.com/LF3551/Open-IPv8-Lab/main/assets/demo-overview.gif" alt="CLI Overview Demo" width="100%">
</p>
</details>

<details open>
<summary><b>traceroute8 and route spaces</b> — RN-change, scoped-link and RINE markers; private and scoped RNs at a session</summary>

<p align="center">
  <img src="https://raw.githubusercontent.com/LF3551/Open-IPv8-Lab/main/assets/demo-traceroute.gif" alt="Traceroute Demo" width="100%">
</p>
</details>

---

## Quick Start

```bash
# Install with Homebrew (macOS)
brew tap LF3551/open-ipv8-lab https://github.com/LF3551/Open-IPv8-Lab
brew install LF3551/open-ipv8-lab/open-ipv8-lab

# Install
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Parse an IPv8 address: <Route Number>-<Local Address>
ipv8lab addr parse 64496-192.0.2.1

# Build a packet: the 12-octet shim in front of an IPv4 packet
ipv8lab packet build --src 64496-192.0.2.1 --dst 64497-198.51.100.7 --payload "hello"

# Route spaces: a private RN never crosses an inter-AS session
ipv8lab spaceprot adv 127.1.1.1

# traceroute8 with the RN-change, scoped-link and RINE markers
ipv8lab traceroute support8

# Export to Wireshark (EtherType 0x88B5) with the Lua dissector; the repository root has both
ipv8lab pcap demo -o demo.pcap
ipv8lab pcap dissector -o ipv8_dissector_04.lua

# Route8 dispatch and the route display, then the Zone Server pair
ipv8lab route8 demo
ipv8lab zs pair

# The -02 behaviour of earlier releases
ipv8lab --draft 02 addr parse 64496.192.0.2.1
ipv8lab --draft 02 whois8 lookup 64496

# JSON output on any command
ipv8lab addr parse 64496-192.0.2.1 --json
```

➜ **[More examples](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/examples.md)** — 10 step-by-step walkthroughs

---

## Features

### draft-thain-ipv8-04 and its companion drafts

Python modules, mapped section by section in **[draft-04](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/draft-04.md)**:

| Draft | Feature | Module |
|-------|---------|--------|
| ipv8-04 | Locator `<RN>-<LA>`, Route Number blocks, route spaces | `locator` |
| ipv8-04 | 12-octet shim, 8-over-4, fragmentation | `shim`, `packet` |
| ipv8-04 | Route Space Protection | `route_space_protection` (`ipv8lab spaceprot`) |
| ipv8-04 | Trust state: verify, operator update, rollback | `truststate` |
| ipv8-04 | Frames and captures, Wireshark dissector | `pcap04` (`ipv8lab pcap`) |
| support8-00 | ARP8, ICMPv8 and traceroute8, Route8, pseudowires (EoIPv8, EoMPLS), ACL8, DNS8 | `arp8`, `icmp8`, `route8`, `pseudowire`, `acl8`, `dns8` |
| zoneserver-00 | XLATE8, the Zone Server pair, DHCP8, OAuth8, DNS8 server, configuration, WireGuard tunnels | `xlate8`, `zspair`, `zsadmit`, `oauth8`, `zsdns8`, `zsconfig`, `zstunnel` |
| routing-protocols-00 | BGP8 (VPNv4, native NLRI8, community form), OSPF8, IS-IS8 | `bgp8`, `igp8` |
| routing-protocols-00 | BGP8x: Cost Factor, Sun Tzu trust verification | `bgp8x` |

### Features from draft-02

These work under both revisions. Those that -04 removed or replaced print a `Draft04Warning`
under -04 and behave as before with `--draft 02`.

#### Core Protocol Stack

| Feature | CLI | Spec |
|---------|-----|:----:|
| IPv8 64-bit addressing (ASN prefix + host) | `ipv8lab addr` | §3, 4, 6 |
| 28-byte packet header | `ipv8lab packet` | §5.1 |
| Packet fragmentation / reassembly | `ipv8lab frag` | §5.1 |
| Two-tier routing with VRF | `ipv8lab route` | §8.7, 8.8 |
| ICMPv8 (Echo, Unreachable, Redirect) | — | §9 |
| Multicast / anycast / broadcast | — | §10–12 |
| 8to4 tunnelling | — | §13.3 |
| DNS A8 records (even/odd pair) | — | §7 |

#### Zone Server & Services

| Feature | CLI | Spec |
|---------|-----|:----:|
| Zone Server (OAuth8, ACL8, DHCP8) | `ipv8lab zone` | §1.3, 1.4 |
| Multi-zone simulation | `ipv8lab multizone` | — |
| mTLS encryption layer | `ipv8lab mtls` | — |
| Cloud Provider VPC mapping | `ipv8lab vpc` | §17 |

#### Routing & Traffic

| Feature | CLI | Spec |
|---------|-----|:----:|
| BGP8 path selection with CF metric | `ipv8lab bgp8` | §8.4 |
| Cost Factor (7-component metric) | `ipv8lab cf` | §1.6 |
| XLATE8 north-south traffic flow | `ipv8lab xlate8` | §1.4 |
| XLATE8 Even/Odd Load Balancing | `ipv8lab xlate8lb` | §15.1 |
| NAT8 address translation | `ipv8lab nat8` | — |
| CGNAT Behaviour simulation | `ipv8lab cgnat` | §15 |
| ARP8-driven version selection | `ipv8lab arp8` | §2 |
| Inter-Company Interop | `ipv8lab interop` | §4.6–4.7 |

#### Security & Compliance

| Feature | CLI | Spec |
|---------|-----|:----:|
| RINE Prefix Protection (100.x.x.x) | `ipv8lab rineprot` | §19.3 |
| Interior Link Protection (222.0.0.0/8) | `ipv8lab ilinkprot` | §19.4 |
| /16 Minimum Prefix Enforcement | `ipv8lab prefixenf` | §19.7 |
| Border router ingress filtering | — | §18 |
| Device compliance tiers | — | §17.1–17.3 |
| PVRST spanning tree | — | §17.4 |
| NIC rate limits | — | §17.5 |

#### Companion Protocols

| Feature | CLI | Draft |
|---------|-----|-------|
| WHOIS8 protocol (server, client, HMAC signing) | `ipv8lab whois8` | whois8-00 |
| NetLog8 protocol (wire framing, collector, relay) | `ipv8lab netlog8proto` | netlog8-00 |
| BGP8, OSPF8, IS-IS8, RINE, ARP8, XLATE8, WiFi8, SNMPv8 | — | 7 companion drafts |

#### Operations & Tooling

| Feature | CLI |
|---------|-----|
| PCAP export for Wireshark | `ipv8lab pcap` |
| Traceroute8 diagnostic | `ipv8lab traceroute` |
| NetFlow8 flow monitoring | `ipv8lab netflow8` |
| QoS / traffic shaping | `ipv8lab qos` |
| Packet fuzzer | `ipv8lab fuzz` |
| Docker multi-node testbed | `ipv8lab docker` |
| TUI dashboard (Textual) | `ipv8lab tui` |
| Web dashboard | `ipv8lab dashboard` |
| Performance benchmarks | `ipv8lab bench` |
| Packet capture / replay | `ipv8lab capture` |
| Socket API mock (AF_INET8) | `ipv8lab socket` |
| Address Usage Model table | `ipv8lab usage` |
| Interior Link Convention | `ipv8lab ilink` |

---

## Example Output

```
$ ipv8lab addr parse 64496-192.0.2.1

Input                 64496-192.0.2.1
Format                Locator <RN>-<LA> (draft-04)
Locator               64496-192.0.2.1
Route Number          64496
Local Address         192.0.2.1
Route space           public
RN block              RIR-allocated conventional ASN pool (Active)
```

---

## Testing

```bash
pytest -v              # draft-04, the default
pytest -v --draft 02   # the same suite starting on draft-02
```

3348 tests covering all 82 modules; CI runs both.

---

## Documentation

| Doc | Description |
|-----|-------------|
| **[draft-04](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/draft-04.md)** | What -04 changed, choosing the revision, module map |
| **[Examples](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/examples.md)** | 10 step-by-step walkthroughs |
| **[CLI Reference](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/cli-reference.md)** | All 43 commands with usage examples |
| **[Python API](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/python-api.md)** | Using ipv8lab as a Python library |
| **[Spec Coverage](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/spec-coverage.md)** | draft-04, its companions and draft-02, section by section |
| **[Architecture](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/architecture.md)** | Module categories & dependencies |
| [Overview](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/overview.md) | Project overview |
| [Addressing](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/addressing.md) | IPv8 address format (Sections 3, 4, 6) |
| [Packet Format](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/packet-format.md) | The -04 shim and the -02 28-byte header |
| [Routing](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/routing-simulator.md) | Route8, BGP8, BGP8x; the -02 two-tier simulator |
| [Testbed](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/testbed.md) | Local testbed setup |
| [Glossary](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/glossary.md) | Key terms and abbreviations |
| [FAQ](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/faq.md) | Frequently asked questions & troubleshooting |
| [Roadmap](https://github.com/LF3551/Open-IPv8-Lab/blob/main/docs/roadmap.md) | Version history & future plans |
| [Changelog](https://github.com/LF3551/Open-IPv8-Lab/blob/main/CHANGELOG.md) | Release-by-release changes |

---

## License

[Apache License 2.0](https://github.com/LF3551/Open-IPv8-Lab/blob/main/LICENSE) · SPDX: `Apache-2.0`

## Attribution

```
IPv8 Lab — Copyright 2026 Aleksei Aleinikov
https://github.com/LF3551/Open-IPv8-Lab
```

Use, modification, and distribution are permitted under the Apache License 2.0,
provided that the original copyright notice and the [NOTICE](https://github.com/LF3551/Open-IPv8-Lab/blob/main/NOTICE) file are preserved.
Attribution to **Aleksei Aleinikov** ([@LF3551](https://github.com/LF3551)) must remain intact.
