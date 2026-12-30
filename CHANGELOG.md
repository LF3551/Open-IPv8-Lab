# Changelog

All notable changes to Open-IPv8-Lab are documented here.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.20.0] — 2026-12-30

Follows draft-thain-ipv8-04 and its companion drafts (support8-00, zoneserver-00,
routing-protocols-00) by default. The -02 behaviour stays available with `--draft 02`.

### Changed
- The repository root follows -04: `demo.pcap` is the -04 demo capture next to
  `ipv8_dissector_04.lua`; the -02 pair is `demo_02.pcap` and `ipv8_dissector_02.lua` (the former
  `demo.pcap` and `ipv8_dissector.lua`).
- **The default revision is now draft-thain-ipv8-04.** Commands, the Python API and the test suite
  start on -04; `ipv8lab --draft 02`, `IPV8LAB_DRAFT=02` and `draft.use("02")` keep the -02
  behaviour of earlier releases. Features that -04 removed still work and warn once under -04.
- `--help` defaults and examples are locators (`frag`, `pcap write`, `socket`, `xlate8`, `interop`,
  `bgp8 advertise` showed -02 notations); a test checks the help of every group and subcommand.
- Documentation describes draft-04 throughout: Overview, Architecture, Routing (formerly Routing
  Simulator), Testbed, FAQ and the Python API were rewritten; the CLI Reference lists the -04
  groups, the tools and the -02 models (with what replaced each) and every example uses
  `<RN>-<LA>`; `docs/examples.md` is generated from real runs by `scripts/make_examples_md.py`;
  `.zenodo.json` names draft-thain-ipv8-04.
- `tests/test_docs_commands.py` runs every `ipv8lab` command in the README and the docs and fails
  on an unexpected exit status or a -02 notation; `tests/test_docs_python.py` runs every Python
  block. 31 documented commands failed before (missing files, a `--address` option that does not
  exist, a literal `[--over4]`, wrong `nat8` arguments).
- Rich tables are written in the canonical form too; the `Input` row of `addr parse` keeps what
  was typed.
- Command groups that run draft-02 models under the -04 default now say so once on stderr and
  name what replaced them: `zone`, `xlate8`, `xlate8lb`, the -02 path selection of `bgp8`, `cf`,
  `route`, `rineprot`, `ilinkprot` and `vpc` (before, only six groups did). The top-level help
  labels each group with its draft and section.
- All CLI output follows the revision: -02 addresses printed by any command are written as
  locators under -04 (`arp8 discover`, `ilink` and others still printed -02 notations).
- The README demo GIFs show draft-04 output and are generated from real runs by
  `scripts/make_demo_gifs.py` (the earlier ones showed -02 notations and could not be
  regenerated); README counts and the -04 feature table are current.
- `pytest` starts on -04 and `pytest --draft 02` on -02; every test now sets `IPV8LAB_DRAFT` to the
  revision it starts on, so CLI invocations inside tests follow it. CI runs the suite under both
  revisions (before, CI ran -02 only).
- README and documentation describe -04: a new [draft-04](docs/draft-04.md) page (choosing the
  revision, what changed, the module map), the shim in Packet Format, -04 terms in the Glossary,
  -04 and companion sections in Spec Coverage; pages that describe -02 say so.
- The package description and keywords on PyPI, the Homebrew formula, the image label and the
  documentation site name draft-thain-ipv8-04; README links are absolute, so they work on the PyPI
  page.

### Added
- `ipv8lab --version`: the version and the default draft revision (the bug report template asked
  for it before it existed); the bug report asks which revision the command followed.
- `ipv8lab capture demo` writes a small `.iv8cap` capture; nothing in the CLI produced one, so the
  documented `capture read`, `capture info` and `pcap export` had no input.
- CLI for the -04 modules, which had a Python API only: `ipv8lab route8` (VRF names, RD/RT,
  gateways, dispatch and the route display), `acl8` (parse, check a flow against the three
  layers, demo), `pseudowire` (convert to the IOS-XE form, check both ends), `zs` (the Zone
  Server: XLATE8, the pair, EdDSA tokens, configuration check, tunnel keys), `bgp8x` (CFv1, a
  Sun Tzu demo), `trust` (verify, update, rollback, status), and `bgp8 encode|rov` for BGP8
  Part I.
- The trust-state operational pattern of draft-thain-ipv8-04 Sections 4.9 and 10.7 in
  `ipv8lab.truststate`: `verify` shows the diff without installing anything, `update` installs
  it as a named operator's action (no background refresh), a console warning after 7 days
  without refresh (configurable), the previous versions retained for `rollback`, and a NetLog8
  event for every update and rollback. It holds RPKI payloads, RINE membership or Sun Tzu
  baselines alike.
- Pseudowires per draft-thain-support8-00 Section 4.6 in `ipv8lab.pseudowire` (REQUIRED on a Zone
  Server, missing until now): the classic `xconnect` line and the IOS-XE form, the classic line
  converted and marked, the VC-ID comment in the running configuration; agreement on VC ID and MTU
  (9000 by default, 64–9216, an override on both ends for an MTU mismatch) with every reason
  reported; ipv8 pseudowires encrypted by default inside the WireGuard tunnel and down without it;
  EoIPv8 with an L2TPv3 data header (session ID = VC ID, cookie) in IPv4 protocol 115 behind the
  shim; EoMPLS (RFC 4448) with static labels and control-word mismatch detection; MTU scaled back
  with a warning where the path is too small; stitching of two pseudowires.
- draft-thain-ipv8-04 addressing in `ipv8lab.locator`: the canonical locator `<RN>-<LA>` (render and
  parse, RN as a decimal integer or four dotted octets, asn-simplification on or off), prefixes
  `<RN>-<LA>/N` with N limited to 0–32, the Route Number blocks of Table 1, the five route spaces of
  Section 4.2 and the drop-on-receipt rule for the system space (224 and 255)
- `IPv8Address.parse()` accepts the -04 locator; new `route_number`, `local_address`, `locator`,
  `to_locator()`, `route_space` and `rn_block` on `IPv8Address`. Existing notations and `str()` are unchanged.
- draft-thain-ipv8-04 packet in `ipv8lab.shim`: the 12-octet shim (Version, reserved bits, 24-bit
  Cost Factor, Source and Destination Route Number) in front of an unchanged IPv4 packet; the receive
  rules (a shim with another Version or a system-space Route Number is dropped, reserved bits and
  Cost Factor ignored); 8-over-4 with IPv4 Protocol 253; the wire rule and EtherType 0x88B5; MTU
  overheads (12 octets native, 32 for 8-over-4); a small RFC 791 / RFC 1071 IPv4 builder and parser.
  The -02 28-octet header in `ipv8lab.packet` is unchanged.
- `--draft 02|04` for `addr parse`, `packet build` and `packet parse` (default `02` for now). With
  `04`, `addr parse` shows the locator, Route Number, Local Address, route space and RN block
  (`--no-asn-simplification` for dotted RNs); `packet build` writes the shim packet (`--ttl`,
  `--protocol`) and `packet parse` applies the receive rules, exiting with status 2 for a dropped packet.
- draft-04 captures in `ipv8lab.pcap04`: Ethernet frames (native, EtherType 0x88B5; 8-over-4,
  IPv4 Protocol 253) in LINKTYPE_ETHERNET pcap files, a demo conversation, a reader, and a
  Wireshark Lua dissector that decodes the shim, hands the inner packet to Wireshark's IPv4
  dissector and flags packets that must be dropped. `pcap demo/write/dissector --draft 04`
  (`write --over4`), and `pcap inspect` now recognises Ethernet captures. `ipv8_dissector_04.lua`
  ships in the repository root.
- draft-04 Route Space Protection in `ipv8lab.route_space_protection` (Section 10.3):
  advertisements per route space (private 127 rejected inter-AS, RINE 200 only from RINE peers,
  scoped 222 and Route Connect 201 only where agreed, system space never routed), no
  re-advertising of scoped RNs, the outside-interface rule (private, scoped and RFC 1918 in RN 0
  never leave, with the operator override), 8-over-4 acceptance at a Zone Server and the private
  source translation rule. Each rejection raises a NetLog8 SEC-ALERT. New `ipv8lab spaceprot`
  command group; `rineprot bgp8` and `ilinkprot bgp8` take `--draft 04`.
- The current revision: `ipv8lab --draft 04 <command>`, `IPV8LAB_DRAFT=04`, or
  `ipv8lab.draft.use("04")` in Python. A command's own `--draft` wins; the setting never carries
  over from one invocation to the next.
- Under -04, `IPv8Address` prints the locator and classifies by -04: RINE is 200, 222 is a scoped
  RN, 255.r.r.r is the system space rather than multicast, and the -02 interop prefix and private
  ASNs are gone. New `is_system()` and `is_la_broadcast()`. Behaviour under -02 is unchanged.
- `IPv8Packet` encodes by the current revision: under -04 `to_bytes()` / `from_bytes()` use the shim
  and an IPv4 packet whose header carries TOS, Identification, Flags, Fragment Offset, TTL and
  Protocol, with the IPv4 header checksum. Every module built on `IPv8Packet` produces -04 packets
  under `--draft 04`. `packet.header_size()` is 28 or 32; fragmentation and `ipv8lab frag` use it,
  so -04 fragments are ordinary IPv4 fragments (checked with scapy and Wireshark).
- `.iv8cap` files written under -04 carry `# Draft: 04` and are read back by that revision; -02
  files are byte for byte as before. `PcapWriter` writes Ethernet frames under -04 and `PcapReader`
  decodes a file by its link type, including 8-over-4 frames.
- Under -04, address usage (`ipv8lab usage`), prefix validation, the border ingress filter and
  multicast classification follow -04 (Sections 4.2, 5.4, 6.4, 10.2, 10.3 and 10.6): a usage table
  per route space and RN block; routing scope from the route space; egress checked with Route Space
  Protection; RN reservations from Table 1 (65534 and 65533 are ordinary RIR-pool RNs); ingress drops
  system-space RNs, keeps private and scoped RNs inside, and stops broadcast and multicast at the
  boundary; 255.r.r.r is the system space rather than multicast, and multicast group names come from
  the IANA IPv4 registry. -04 has no per-packet source RN check (it uses RPKI origin validation of
  advertisements) and no /16 minimum prefix rule, so those -02 checks do not apply under -04.
- 8-over-4 in `ipv8lab.tunnel` under -04: an outer IPv4 header with Protocol 253 between two IPv4
  endpoints, no frame header, no port and no encryption (encrypted paths are WireGuard tunnels,
  support8 Section 4.8). The -02 8to4 frames are unchanged.
- The fuzzer follows the current revision: under -04 it builds shim packets, mutates the IPv4
  fields at their -04 offsets, and also mutates the shim Version, reserved bits, Cost Factor and
  Route Numbers. 20,000 -04 cases: no parser crash, every rejection an `IPv8LabError`. Under -02
  it produces the same cases as before for a given seed.
- `ipv8lab.deprecation`: features -04 removed or replaced (WHOIS8, the /16 rule, the interop
  prefix and ASNs, the interior link convention, the -02 CGNAT model, PVRST, compliance tiers, NIC
  rate limits) keep working as -02 features; under -04 they raise `Draft04Warning`, and their CLI
  groups print one notice to stderr, leaving JSON on stdout intact.
- ICMP for IPv8 per draft-thain-support8-00 Part II in `ipv8lab.icmp8`: ordinary ICMP in the shim
  packet; errors sent from the responder's RN to the original Source RN, quoting the original IPv4
  header and 8 octets (not the shim), never with an RN the router does not hold, and never about
  ICMP errors, broadcast or multicast destinations or non-first fragments; Echo (bare ICMP for a
  plain IPv4 target); Redirect only within one RN and dropped with a NetLog8 E3 event on an
  external interface; Fragmentation Needed net of the shim (32 less for 8-over-4), reports below
  576 ignored and repeated reductions from one source raising E3.
- traceroute8 markers under -04 (RN change, RINE, XLATE8, scoped link, destination) and
  `ipv8lab traceroute support8`, the example path of support8 Section 3.6.
- ARP8 per draft-thain-support8-00 Part I in `ipv8lab.arp8`: ARP8 and ARP packets (protocol type
  0x88B5, 8-octet protocol address, operations 1, 2, 26, 27; RARP operations and the withdrawn
  protocol types refused); three-step resolution at 0/50/100 ms in which an answer for another
  Route Number fails the entry instead of falling back to bare IPv4; a cache whose mode is fixed per
  entry, re-confirmed every 30 s in the recorded mode and removed after 300 s idle; the segment's
  subnet table (longest subnet, ARP8-SUBNET-AMBIGUOUS, thresholds 8/16/32 raised once, at most 255
  subnets, never stopping the segment) and the subnet query; duplicate address detection (ARP8
  probe and ARP probe, ARP8-DUPLICATE), RFC 5227 defence without an announcement storm, gratuitous
  ARP8 handling, and validation on receipt (reserved RNs dropped, per-link trust list,
  ARP8-UNEXPECTED-RN rate-limited). The -02 `arp8` CLI group warns under -04.
- DNS8 per draft-thain-support8-00 Part V in `ipv8lab.dns8`: A8 RDATA (RN then LA) and ZS records
  (MX-style preference and target; RDATA identical to MX), `<RN>.asn.arpa` / `<RN>.asn.openipv8.org`
  and anycast names, RFC 3597 generic notation, target selection (lowest reachable preference,
  equal targets share), the IPv8 view of A-only names (RN 0), per-interface handle pools for
  IPv4-only clients (198.18.0.0/15, 131,072 per interface; own RN and the Internet get real
  addresses, any other RN a sticky handle from the first lookup, keyed on the client, released
  after the last use; no answer for an unagreed scoped RN; self lookups), and availability
  (withdrawn after five minutes without a success, restored on success; default A8 TTL 30 minutes).
- scapy and dnspython in the `dev` extra, so the independent checks run in CI instead of being skipped.
- BGP8x per draft-thain-routing-protocols-00 Part II in `ipv8lab.bgp8x` (logic only: Section 7.2
  assigns no code points yet): CFv1 with its seven components; accumulation with routes without CF
  starting neutral and IPv4 hops adding nothing and never subtracting; the IGP CF export with
  cf-range as the band suppressing IBGP8 updates; the top four paths per destination ASN, a path
  changed only past +2,000 / -5,000; normalised proportional load shares; CF-ANOMALY events for
  implausible RTT, sudden drops and manipulation; Sun Tzu with off / warn (default) / enforce per
  speaker and per neighbour, the four trust states from a sliding window of variance ratios,
  forced states, BLOCKED persisting until cleared, CF-TRUST-CHANGE events in warn and enforce,
  and the `show bgp8x` outputs. The formulas are followed where the draft's examples disagree
  with them (listed in the tests).
- BGP8 per draft-thain-routing-protocols-00 Part I in `ipv8lab.bgp8`: the three forms of carriage
  (VPNv4 with RD and route target `<RN>:65535` and a label; native NLRI8 with AFI 8888, the RN whole
  and a 4-octet next hop in MP_REACH_NLRI; IPv4 NLRI with the asn-ibgp-path large community, public
  RNs only, off until configured), format selection per session, the community stripped from eBGP
  after outbound policy and not used when received there without an arrangement, plain BGP4 routes
  in RN 0, community routes never in the IPv4 table, the route-space rules through
  `RouteSpaceGuard`, RFC 6811 origin validation over the 64-bit prefix (marking by default, strict
  dropping invalid, RINE peers always), the anycast ROA rule, TCP-AO required (MD5 warned), LA
  overlaps across RNs flagged without ADD-PATH, and per-hop 8-over-4 to the anycast ingress or the
  next-hop loopback. Checked against scapy's BGP decoder where it can parse.
- OSPF8 and IS-IS8 per routing-protocols-00 Section 3.4 in `ipv8lab.igp8`: 20-octet entries in
  the opaque LSA of type 248 and 22-octet entries in TLV 248 (split at 255 octets); route codes
  O8, O8-1, O8-2 and I8 with their costs and preference; unupgraded routers install nothing; no
  re-origination under another router's ID.
- Zone Server tunnels per draft-thain-zoneserver-00 Section 11 in `ipv8lab.zstunnel`: a WireGuard
  key pair generated at first boot with a pure-Python RFC 7748 X25519, checked against the RFC's
  vectors and the `cryptography` package (not constant-time); site-to-site tunnels with `encrypt`
  passing traffic only after both ends accept each other's key, the accepted fingerprint recorded
  in the `ip remote zoneserver` line, a rebuilt Zone Server re-pairing without a prompt, a different
  key refused with an alarm; iBGP for the same Route Number, eBGP over VPNv4 for different ones;
  pseudowires inside the tunnel and down without it; client keys accepted only with a valid OAuth8
  token, recorded against sub and device, removed on revocation, arriving in the token's Route
  Number; management tunnels dialled out, in the management table, never Layer 2.
- Zone Server configuration per draft-thain-zoneserver-00 Sections 3.3, 3.4, 10.2 and 12 in
  `ipv8lab.zsconfig`: the grammar of the Section 12.1 example (parsed verbatim); legs declared by
  `leg anycast|native|management` or, as in the example, by their description; the minimum
  service set ACL8, XLATE8, DNS8; validation at commit rejecting two Primary RNs on a segment, an
  RN bound to two forwarding targets, the anycast leg up without the minimum services and a VLAN
  interface in the management table; commit to both pair members (queued for a member that is
  down); run-time conflicts as alarms; self-protection permitting on the anycast leg only 8-over-4
  for served RNs, published services and configured BGP and WireGuard sessions, management only on
  the management port and management tunnels, on segments DHCP8, DNS8, authentication and NTP, and
  denying and logging everything else.
- The Zone Server's DNS8 server per draft-thain-zoneserver-00 Section 7 in `ipv8lab.zsdns8`: A8
  answers and no state for IPv8 clients, the answers of Section 5.4 (real address or handle) for
  IPv4-only clients; a client's own name answered with its own address; scoped RNs answered only
  with an agreed session and no handle minted otherwise; withdrawn addresses left out; the
  strict-mode authorisation set of (client, destination), valid for the longest TTL answered and
  then while an XLATE8 or connection-tracking entry of that client uses it; publication of the ZS
  records (anycast at 10, Zone Servers at 20), the anycast A record and the hosts' A8 records, with a
  warning for an unsigned zone; handle pool use per interface with an alarm above 90% (Section 13).
- OAuth8 per draft-thain-zoneserver-00 Sections 8.1 and 8.2 in `ipv8lab.oauth8`: JWTs signed with
  EdDSA (Ed25519, RFC 8037) only; unsigned and symmetric (HS*) tokens refused; the registered claims
  iss, sub, aud, exp, iat and jti; revocation; `ipv8:device` against the requesting device; the
  types of the IPv8 claims of Table 6; a token naming a Route Number not served on the interface
  refused, not partially applied. `ipv8lab.ed25519` is a pure-Python RFC 8032 Ed25519 checked
  against the RFC's test vectors and the `cryptography` package (new in `[dev]`); it is not
  constant-time. The -02 `zoneserver.OAuth8Cache` (HS256) is unchanged.
- Admission per zoneserver-00 Sections 6, 8.3, 8.4 and 9 in `ipv8lab.zsadmit`: 60-second /32
  holding leases in the holding Route Number 127.255.r.r with only the walled garden reachable;
  admission to the first RN of `ipv8:rn`, the token's mode before the interface's, the VLAN moved
  before the renewal; DHCP8 options 222, 223, acl8-zone, Router (active first), DNS and NTP (the
  pair); DHCPINFORM; strict /32 leases with RFC 3442 routes to the gateways only; leases bounded by
  their tokens; RFC 5227 probes and declines; registration as the client was seen; MAC
  Authentication Bypass for tokenless devices; revocation removing the binding at once and
  acknowledged only when both pair members hold it; the behaviour of each interface mode.
- The Zone Server pair per draft-thain-zoneserver-00 Section 4 in `ipv8lab.zspair`: the gateways
  and the DHCP8 Router option (active first; one Zone Server for a /31 or /32); both members
  forwarding, TCP on the path chosen at establishment for life, UDP by the host's parity; failover
  with the survivor answering ARP/ARP8 for the failed gateway and announcing it gratuitously; a
  returning member forwarding only after synchronisation; partitions with both members taking both
  parities and keeping every binding, conflicts reported on healing; the synchronisation channel
  rules; replication before use unless the peer is unreachable, XLATE8 entries in batches lost
  with a failed member; revocations acknowledged only when both hold them (Section 8.4); upgrades
  one member at a time (Section 12.3).
- XLATE8 per draft-thain-zoneserver-00 Section 5 in `ipv8lab.xlate8`: five modes over one state
  table (Table 4). 4-to-8 by handle (no binding: drop and event; the source RN from the client's
  subnet; replies as bare IPv4 from the handle; no port translated); 8-to-4 with NAT at an outside
  interface, endpoint-independent mapping and filtering, and the shim restored on replies; 8-to-8
  NAPT for private sources on sessions that have not agreed them, for scoped sources at outside
  interfaces, and for published services; 8-over-IPv4 accepted for private and scoped RNs only on
  agreed sessions; modes composed (4-to-8 then 8-to-8); no untranslated inside source leaves an
  outside interface; idle timers per RFC 4787, RFC 5382 and RFC 5508; one table shared by both
  members of a pair, entries owned by parity. The two-XLATE8 inter-organisation example of Section
  5.7 is a test.
- `dns8.HandlePool`: with the A8 TTL a binding lives at least until that TTL and then while XLATE8
  uses it (zoneserver-00 Section 5.4); `in_use` is now the callback for that, the count is `bound`.
- `route8.gateway_pair()`: the Zone Server pair is the two highest usable host addresses of any
  subnet (.254 and .253 in a /24); a /31 or /32 has no pair. `gateways_for()` returned base+254 and
  base+253 for every subnet, wrong outside a /24.
- ACL8 per draft-thain-support8-00 Part IV in `ipv8lab.acl8`: the three-layer model (the manual
  list, the auto-ACL from an authenticated device's `ipv8:` JWT claims, default deny with a
  SEC-ALERT); program and service identity, so a process masquerading on a declared port is
  blocked; the rule syntax of Section 5.4 (`<RN>-<LA>` with prefixes or wildcard masks, the RN
  exact, wildcarded as a whole or by octet in the private, scoped and RINE spaces, plain IPv4 as RN
  0, DNS names kept on failure and retried every 60 s, an implicit deny); the DNS policy normal /
  strict with per-interface overrides and the Policy_Strict drops (no DNS answer, RPKI invalid);
  `whois` accepted as reserved; E3, POLICY and surge SEC-ALERT events; no packets until the policy
  loads; management port rules not changeable through the management interface.
- Route8 per draft-thain-support8-00 Part III in `ipv8lab.route8`: dispatch in the order of Section
  4.2; native, Provider Edge (RD/RT `<RN>:65535`, type 2) and per-RN tables (automatic for 222 and
  201, never for 127); one RN, one target; VRF names `ipv8-<RN>` and devices `ipv8-xxxx-xxxx`; RN
  resolution through DNS as 8D routes at distance 230 for the DNS TTL, equal ZS targets as equal
  cost, failure marking for 60 s with retries every 5 s, and a hold queue (3 packets, 3 s, 1024 RNs);
  strict mode; wildcard RNs for 127/222/200 only, exact RN before patterns before the LA prefix;
  routes never join different spaces; the asn-ibgp-path large community; the per-link source-RN
  trust list; duplicate <RN>-<LA> across sites installing neither route; the route display of
  Section 4.13; even/odd default gateways.
- `address_key()`: a key for an address that does not depend on how it is written.
- `pytest --draft 04` runs the whole test suite on -04.
- CI job that decodes the draft-04 captures with a real tshark (`pytest -m wireshark`).

### Fixed
- The Docker Hub description still said draft-02 and its example repeated `ipv8lab` after the
  image's entrypoint: the workflow passed a non-existent input to build-push-action. A separate
  step now publishes `.github/dockerhub.md`. The PyPI upload skips files that already exist, since
  the tag and the release both trigger it.
- Stateful command groups lost their state between invocations, so documented sequences such as
  `nat8 init` then `nat8 add-static`, or `whois8 register` then `whois8 lookup`, could not work.
  The state of 20 groups is now kept in `$IPV8LAB_STATE_DIR` (default `~/.ipv8lab/state`);
  `ipv8lab state show` and `ipv8lab state reset [group]` manage it.
- An IPv8 Lab error (a bad address, packet or prefix) escaped as a traceback from commands that
  caught only `ValueError`; the `ipv8lab` entry point now prints it as one `Error:` line and exits
  with 1.
- The SHOULD-level gaps of the audit:
  - ARP8 subnet query (support8 2.6.3): replies wait a random 0–100 ms, go to the broadcast
    address and leave out subnets already heard (`SubnetResponder`); requests are repeated twice
    a second apart (`subnet_request_schedule`).
  - DHCP8: a reduced MTU (option 26) on segments mostly carried 8-over-4 (support8 3.5); DHCP
    snooping when the Zone Server bridges the segment, dropping OFFER/ACK/NAK from other ports
    (zoneserver 6).
  - DNS8 server: unvalidated answers refused for zones known to be signed, or always with
    `require_dnssec` (support8 6.3 and 8, zoneserver 15); private and scoped RNs taken only from
    the operator's own DNS; the 8D route primed in Route8 when the answer goes out
    (`Route8.prime`, support8 4.5); a cap on the handles one client holds, logged
    (zoneserver 15); clients that never use their handles reported (support8 8).
- ARP8 (support8 Sections 2.6.5, 2.8): an interface refuses a 255th secondary IPv8 address;
  failed (unanswered) cache entries are bounded at 256, the oldest evicted first, instead of
  growing until the idle timer; answers can be rate-limited per source MAC
  (`Device.answers_per_second`) with the table of senders itself bounded.
- OAuth8 (zoneserver Sections 8.1, 15): `oauth8.KeyStore` keeps the signing key out of `repr`,
  refuses to export it through the management interface, and rotates it; rotation drops the old
  key from the issuer, so every token it signed is refused.
- BGP8x (routing-protocols Section 4.6): CF-ANOMALY events now trigger the trust transition
  themselves: `SunTzu.advertisement(..., computed=...)` runs the anomaly checks and feeds the
  result into the state machine. Route-space rejections of a peer count as anomalies
  (`SunTzu.route_space_violation`, Section 5.2).
- A run-time configuration conflict is a NetLog8 SEC-ALERT (-04 Section 10.4), not an "ALARM".
- draft-thain-ipv8-04 Section 3 says implementations MUST emit the canonical form on output; under
  the -04 default several commands still printed -02 notations: `route simulate`, `bgp8`,
  `xlate8lb`, `interop`, `rineprot`, `multizone`, and messages from validation, security, routing
  and the UDP runner. They use `str()` of the address, which follows the revision, and the
  commands whose -02 modules build address strings themselves pass their output through
  `dump.canonical_text()`. A test runs the CLI under -04 and fails on any -02 notation.
- The dashboard badge read an `asn_notation` field that `address_summary` never had (it showed
  `undefined`); the summary now has `locator` and `display`, and the badge shows `display`.
- The examples (`two_asn_demo.yaml`, `three_asn_mesh.yaml`, the demo scripts) are written as
  locators; `address_examples.txt` lists the locator first.
- Under -04, `IPv8Packet.from_bytes()` did not drop a packet with a system-space Route Number
  (224 or 255), which -04 Section 4.2 requires; found by the -04 fuzzer.
- NAT8 kept its mappings under `str(address)` and XLATE8 matched addresses as strings, so a mapping
  could not be found when the same address was written in another notation, as happens once `str()`
  prints the -04 locator. Both now compare addresses with `address_key()`.
- `AF_INET8` is 46, the value of the Linux reference implementation (draft-04 Section 7.6); it was
  30, which is `AF_TIPC` on Linux. -02 gave no number.
- `addr parse` named a locator input "Full 8-octet notation"; it now says "Locator <RN>-<LA> (draft-04)".
- Under -04 the dashboard node cards showed the full 8-octet notation and its API summarised each
  node from that notation; the cards show the locator and the API follows the revision.
- `docker init` and `docker generate` wrote node addresses in -02 ASN dot notation into
  `docker-compose.yml` and the node configs; under -04 they are locators.
- `addr encode-asn` and `addr decode-prefix` printed the -02 "Routing prefix"; under -04 they print
  the Route Number in both forms. `socket info` describes the `sockaddr_in8` fields as Route Number
  and Local Address and cites -04 Section 7.6 instead of -02 Section 6.2.
- The glossary expanded RINE as "Regional Internet Network Exchange"; -04 Section 2 says
  "Regional Inter-Network Exchange".
- The -02 Lua dissector registered itself in Wireshark's `wtap_encap` table under 147, the DLT
  number, but the table is keyed by Wireshark's own encapsulation (USER0 = 45), so it never decoded
  a frame. It registers under `wtap_encaps.USER0`; a CI test opens both root captures with tshark.
- `pcap demo` and the -04 dissector header told users to load `ipv8_04.lua`, a file that does not
  exist; they name `ipv8_dissector_04.lua`.
- The CLI reference listed `addr classify` and `addr validate`, which do not exist.

## [0.13.0] — 2026-05-17

### Added
- PEP 561 `py.typed` marker for downstream type checking
- `.pre-commit-config.yaml` with ruff lint/format hooks
- `.devcontainer/` for GitHub Codespaces
- `.editorconfig` for consistent code style
- `Makefile` with dev, lint, test, cov, docs targets
- Docs CI workflow (`.github/workflows/docs.yml`)

### Fixed
- Removed `.DS_Store` from repository

## [0.12.9] — 2026-05-17

### Fixed
- PyPI publish now triggers on tag push (was blocked by GITHUB_TOKEN event limitation)

### Changed
- Bumped CI actions: actions/setup-python v6, actions/checkout v6, docker/setup-buildx-action v4, docker/login-action v4, docker/build-push-action v7
- Bumped mkdocs-material to >=9.7.6

## [0.12.8] — 2026-05-15

### Changed
- Fixed release pipeline: Homebrew formula auto-update now works end-to-end

## [0.12.7] — 2026-05-15

### Changed
- Release automation now updates Homebrew formula via auto-generated pull request (compatible with protected main branch)

## [0.12.6] — 2026-05-15

### Added
- Homebrew formula in-repo (`Formula/open-ipv8-lab.rb`) for install via tap

### Changed
- Release workflow now auto-updates Homebrew formula URL and SHA256 on each tag

## [0.12.5] — 2026-05-15

### Added
- Community health files: CODEOWNERS, Code of Conduct, pull request template, and issue templates
- Release visibility enhancements: repository homepage, funding config, and social preview asset

### Changed
- PyPI metadata improved with classifiers for Python versions, license, audience, and topics
- CI uploads coverage to Codecov and README includes coverage badge

## [0.12.0] — 2026-05-15

### Added
- Interior Link Convention Protection (222.0.0.0/8 BGP8 filtering) per §19.4 — `ipv8lab ilinkprot`
- /16 Minimum Prefix Enforcement at eBGP8 boundaries per §19.7 — `ipv8lab prefixenf`
- Standalone WHOIS8 protocol (draft-thain-whois8-00): server, client, HMAC signing — `ipv8lab whois8`
- Standalone NetLog8 protocol (draft-thain-netlog8-00): wire framing, collector, relay — `ipv8lab netlog8proto`

### Fixed
- 33 broken CLI examples across documentation
- 3 broken testbed examples (UDP config, capture, dashboard)
- Navigation: all docs now have ← Back to README link

## [0.11.0] — 2026-05-14

### Added
- NAT8 address translation gateway (static/dynamic/PAT) — `ipv8lab nat8`
- NetFlow8 flow monitoring and telemetry export (.nf8 format) — `ipv8lab netflow8`
- QoS traffic shaping (priority/WFQ/FIFO, token bucket, TOS) — `ipv8lab qos`
- Docker-based multi-node testbed — `ipv8lab docker`
- TUI dashboard (Rich Live / Textual) — `ipv8lab tui`
- Packet fuzzer for protocol security testing — `ipv8lab fuzz`
- mTLS encryption layer for Zone Server auth — `ipv8lab mtls`
- ARP8-driven version selection per §2 — `ipv8lab arp8`
- Inter-Company Interop and Two-XLATE8 model per §4.6–4.7 — `ipv8lab interop`
- Private Interop ASN (65534/65533) reservation per §4.8
- Interior Link Convention (222.0.0.0/8) per §4.10 — `ipv8lab ilink`
- Address Usage Model per §4.11 — `ipv8lab usage`
- Socket API Compatibility mock (AF_INET8, sockaddr_in8) per §6.2 — `ipv8lab socket`
- CGNAT Behaviour simulation per §15 — `ipv8lab cgnat`
- XLATE8 Even/Odd Load Balancing per §15.1 — `ipv8lab xlate8lb`
- Cloud Provider VPC simulation per §17 — `ipv8lab vpc`
- RINE Prefix Protection per §19.3 — `ipv8lab rineprot`
- PyPI and Docker Hub publish workflows

### Changed
- Test count: 1160 → 1827

## [0.10.0] — 2026-05-14

### Added
- End-to-end integration scenario (DHCP8 → OAuth8 → ACL8 → routing)
- Multi-zone simulation with Zone Server pairs — `ipv8lab multizone`
- BGP8 path selection with CF metric — `ipv8lab bgp8`
- XLATE8 north-south traffic flow — `ipv8lab xlate8`
- Interactive Zone Server management CLI — `ipv8lab zone`
- CF performance dashboard with visualisation — `ipv8lab cf`
- PCAP export for Wireshark integration — `ipv8lab pcap`
- IPv8 packet fragmentation and reassembly — `ipv8lab frag`
- Traceroute8 diagnostic utility — `ipv8lab traceroute`

### Changed
- Test count: 680 → 988

## [0.9.0] — 2026-05-14

### Added
- Cost Factor (CF) metric simulation per §1.6
- WHOIS8 mock resolver (ASN validation, route validation)
- DHCP8 lease simulation per §1.3
- Zone Server mock (OAuth8 cache, ACL8 engine) per §1.3–1.4
- NetLog8 telemetry client (SEC-ALERT, E3 traps) per §18
- Companion spec modules: BGP8, IBGP8, OSPF8, IS-IS8, RINE, ARP8, XLATE8, Update8, WiFi8, SNMPv8

### Changed
- Test count: 498 → 680

## [0.8.0] — 2026-05-14

### Added
- Address class classification per §4
- Spec-compliant 28-byte packet header per §5.1
- Prefix validation and routing scope per §3.5, 3.9, 3.10
- Two-tier routing table per §8.7
- Multicast/broadcast classification per §10–12
- Border router ingress filtering per §18
- ICMPv8 protocol per §9
- 8to4 tunnelling per §13.3
- Device compliance tiers per §17.1–17.3
- NIC rate limits per §17.5
- DNS A8 record type per §7
- VRF per §8.8
- PVRST per §17.4

### Changed
- Test count: 320 → 498

## [0.7.0] — 2026-05-14

### Added
- Multi-hop mesh topologies with cycle detection
- Packet capture/replay (.iv8cap format) — `ipv8lab capture`
- Web UI dashboard (dark theme, JSON API) — `ipv8lab dashboard`
- Performance benchmarks (6 benchmarks) — `ipv8lab bench`
- Plugin system for custom protocols
- Error hierarchy (IPv8LabError)

### Changed
- Test count: 200 → 320

## [0.6.0] — 2026-05-14

### Added
- Packet hex dump utility — `ipv8lab packet dump`
- JSON output mode (`--json` flag) on all commands
- Mypy type checking in CI

## [0.5.0] — 2026-05-14

### Added
- UDP framing protocol (magic + length)
- Async UDP transport (send/receive)
- UDP node runner with forwarding — `ipv8lab udp run`
- UDP demo example

## [0.4.0] — 2026-05-14

### Added
- Node and Router abstractions for local testbed
- Two-ASN demo scenario
- Packet tracing through simulated networks

## [0.3.0] — 2026-05-14

### Added
- Route table and route lookup
- YAML config loader for network topologies
- Routing simulation — `ipv8lab route simulate`

## [0.2.0] — 2026-05-14

### Added
- IPv8 packet structure (28-byte header)
- Packet serialization and parsing
- CRC32 checksum
- CLI command — `ipv8lab packet`

## [0.1.0] — 2026-05-14

### Added
- IPv8Address class
- ASN ↔ prefix conversion
- Address validation
- CLI command — `ipv8lab addr`

[0.12.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/LF3551/Open-IPv8-Lab/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/LF3551/Open-IPv8-Lab/releases/tag/v0.1.0
