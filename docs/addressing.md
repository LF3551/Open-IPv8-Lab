[← Home](index.md)

# IPv8 Addressing (Sections 3, 4, 6)

!!! note "draft-04"
    The first three sections describe draft-02. The draft-04 locator `<RN>-<LA>`, ARP8, DNS8, Route8,
    ACL8 and XLATE8 follow from [draft-thain-ipv8-04 locators](#draft-thain-ipv8-04-locators); see also
    [draft-04](draft-04.md).

Per [draft-thain-ipv8-02](https://www.ietf.org/archive/id/draft-thain-ipv8-02.html) Sections 3–4 and 6.

## Address format (Section 3.1)

An IPv8 address is a 64-bit value:

### Full 8-octet notation

```
r.r.r.r.n.n.n.n
```

- `r.r.r.r` — 32-bit ASN Routing Prefix
- `n.n.n.n` — 32-bit Host Address (identical semantics to IPv4)

Example: `0.0.251.240.192.0.2.1`

### ASN dot notation (Section 6)

```
ASN.n.n.n.n
```

Example: `64496.192.0.2.1` = `0.0.251.240.192.0.2.1`

The ASN is encoded as a 32-bit unsigned integer in network byte order (Section 3.4):

```
ASN 64496 → 0x0000FBF0 → 0.0.251.240
```

## Address classes (Section 4)

| r.r.r.r range | Class | Description |
|----------------|-------|-------------|
| `0.0.0.0` | IPv4 Compatible | Route on n.n.n.n using IPv4 rules |
| `0.0.0.1` – `99.255.255.255` | ASN Unicast | Public internet routing via eBGP8 |
| `100.0.0.0/8` | RINE Peering | AS-to-AS peering links; MUST NOT be globally routed |
| `101.0.0.0` – `126.255.255.255` | ASN Unicast | Public internet routing via eBGP8 |
| `127.0.0.0/8` | Internal Zone | MUST NOT be routed externally |
| `127.127.0.0` | Interop Prefix | Inter-company DMZ |
| `128.0.0.0` – `ff.fe.ff.ff` | ASN Unicast | Public internet routing via eBGP8 |
| `ff.ff.00.00` – `ff.ff.ef.ff` | Cross-ASN Multicast | Group assignments |
| `ff.ff.ff.ff` | Broadcast | Maps to L2 broadcast; MUST NOT be routed |

### Special conventions

- **Interior link** (Section 3.10): n.n.n.n `222.0.0.0/8` — router-to-router links within an AS
- **Private peering ASN** (Section 3.8): ASN 65534 (`0.0.255.254`) — private inter-company BGP8
- **Documentation ASN** (Section 3.8): ASN 65533 (`0.0.255.253`) — testing purposes

## Validation rules

- All octets must be in range 0–255
- ASN must be in range 0–4294967295
- Host part must consist of exactly 4 octets
- Full address must consist of exactly 8 octets
- ASN dot notation must consist of ASN + 4 octets
- Internal zone addresses (127.x.x.x) MUST NOT appear on WAN interfaces
- RINE addresses (100.x.x.x) MUST NOT be assigned to end devices

## draft-thain-ipv8-04 locators

Revision -04 renames the halves of the address and gives it a new canonical text form. The
`ipv8lab.locator` module implements it, and the toolkit follows -04 by default (see
[draft-04](draft-04.md)).

- The upper 32 bits are the **Route Number (RN)**, the lower 32 bits the **Local Address (LA)**.
- The canonical form is the **locator** `<RN>-<LA>` (Section 3). An RN whose leading octet is zero
  is written as a decimal integer (`64500-192.0.2.1`); any other RN as four dotted octets
  (`127.10.60.10-10.0.0.1`). With asn-simplification off, every RN is dotted (`0.0.251.244-192.0.2.1`).
- `0-n.n.n.n` is the IPv4-Compatible Form, the plain IPv4 address `n.n.n.n`.
- Prefixes are written `<RN>-<LA>/N` with N from 0 to 32. The RN is matched exactly and is not
  subnettable, so longer prefixes are rejected.

```python
from ipv8lab.address import IPv8Address
from ipv8lab.locator import parse_locator_prefix

addr = IPv8Address.parse("64496-192.0.2.1")   # the -02 forms still parse too
addr.locator                                  # '64496-192.0.2.1'
addr.to_locator(asn_simplification=False)     # '0.0.251.240-192.0.2.1'
addr.route_space                              # RouteSpace.PUBLIC
parse_locator_prefix("64500-10.0.0.0/8").contains(64500, 0x0A000001)   # True
```

### Route spaces (Section 4.2) and Route Number blocks (Section 5.4)

| Leading octet of the RN | Route space | Table 1 designation |
|---|---|---|
| 127 | private | Private internal |
| 200 | public | RINE peering (moved from 100 in -02) |
| 201 | route-connect | Route Connect |
| 222 | scoped | Scoped Route Numbers |
| 223 | public | Experimental |
| 224 | system | Internal Route Number masking |
| 255 | system | System use (255.255.255.255 is the broadcast RN) |
| any other | public | RIR ASN pool (0), reserved pools or IANA-reserved |

A packet whose source or destination RN is in the system space is dropped on receipt
(`ipv8lab.locator.drop_on_receipt`).

### Choosing the revision

Behaviour that differs between revisions follows the *current* revision, which is 04 unless
you choose otherwise:

```bash
ipv8lab addr parse 64500-10.0.0.1                # draft-04, the default
ipv8lab --draft 02 addr parse 64500.10.0.0.1     # -02 for one command
ipv8lab addr parse 64500.10.0.0.1 --draft 02     # a command's own --draft works too
```

`export IPV8LAB_DRAFT=02` selects -02 for every command in a shell.

```python
from ipv8lab import draft
from ipv8lab.address import IPv8Address

str(IPv8Address.parse("64500.10.0.0.1"))         # '64500-10.0.0.1'
with draft.use("02"):
    str(IPv8Address.parse("64500-10.0.0.1"))     # '0.0.251.244.10.0.0.1'
```

Under -04, `IPv8Address` follows Sections 4.2, 5.4 and 6:

| Method | -02 | -04 |
|---|---|---|
| `str()` | `0.0.251.244.10.0.0.1` | `64500-10.0.0.1` (the locator, which implementations MUST emit) |
| `is_rine_prefix()` | RN starts with 100 | RN starts with 200 |
| `is_interior_link()` | LA in 222.0.0.0/8 | RN starts with 222 (scoped) |
| `is_multicast()` | RN in 255.255.x.x | always False: 255.r.r.r is the system space |
| `is_interop_prefix()` | RN is 127.127.0.0 | always False: removed in -03 |
| `is_private_peering_asn()`, `is_documentation_asn()` | ASN 65534, 65533 | always False: not reserved in -04 |
| `address_class` | -02 classes | `ipv4-compatible`, `private`, `rine-peering`, `route-connect`, `scoped`, `experimental`, `system`, `broadcast-rn` or `unicast` |

New in both: `is_system()` (RN 224 or 255) and `is_la_broadcast()` (LA 255.255.255.255, never
forwarded across an RN boundary, Section 6.4).

### Address usage, validation, border filtering and multicast under -04

With `--draft 04`, `ipv8lab usage`, `ipv8lab.validation`, `ipv8lab.security.IngressFilter` and
`ipv8lab.multicast` follow -04:

| Module | Under -04 |
|---|---|
| `usage table` / `usage classify` | one row per route space and RN block: `0-n.n.n.n`, RIR ASN pool, 127 private, 200 RINE (peering), 201 Route Connect, 222 scoped, 223 experimental, reserved pools, 224, the broadcast RN, 255, and LA 255.255.255.255 |
| `validate_prefix` | scope from the route space: public = global, 127 = internal, 201/222 = agreed sessions only, 200 = RINE peers only, 224/255 = never routed, broadcast and multicast LAs = local only |
| `check_egress` | Route Space Protection at an outside interface (Section 10.3) and the broadcast rule (Section 6.4) |
| `check_asn_reservation` | Table 1: only the RIR ASN pool (leading octet 0, RN 0 excluded) is allocatable |
| `IngressFilter` | system RNs dropped; private and scoped RNs not accepted from outside; broadcast and multicast stopped at the boundary |
| `classify_multicast` | 255.r.r.r is the system space; multicast is IPv4 multicast in the LA within one RN, named from the IANA registry |

Two -02 checks have no counterpart in -04: the per-packet "source must be the peer's ASN" rule
(-04 Section 10.2 uses RPKI origin validation of advertisements instead) and the /16 minimum
prefix rule.

## ARP8 under draft-04 (support8 Part I)

`ipv8lab.arp8` implements ARP8 as support8 specifies it. ARP8 is ARP with an 8-octet protocol
address (Route Number, then Local Address) and protocol type 0x88B5, carried in ordinary ARP
frames (EtherType 0x0806). It is how a neighbour proves it speaks IPv8:

| Time | Step |
|---|---|
| 0 ms | ARP8 request for `<RN>-<LA>` |
| 50 ms | ARP8 request to any Route Number, `255.255.255.255-<LA>` |
| 100 ms | plain ARP for `<LA>`, only if `<RN>` is the interface's or the subnet's Route Number and no IPv8 device of another Route Number answered step 2 |

An answer for another Route Number fails the entry: the packets are dropped, never sent as bare
IPv4 into the wrong Route Number. An IPv4-only neighbour is recorded in the Route Number of its
subnet. The mode (`ipv8` / `ipv4`) is fixed for the life of the entry; an entry in use is
re-confirmed every 30 seconds in that mode, and an idle entry is removed after 300 seconds.

Before using an address a device sends an ARP8 probe and an ARP probe; the ARP probe is needed even
on an all-IPv8 segment, because Local Addresses are unique per broadcast domain whatever their
Route Numbers. Received ARP8 packets with a system-space Route Number are dropped, and a Route
Number not seen on the segment raises ARP8-UNEXPECTED-RN, rate-limited.

## DNS8 under draft-04 (support8 Part V)

`ipv8lab.dns8`:

- **A8** RDATA is the Route Number then the Local Address (8 octets). A name may have A and A8
  records; to an IPv8 client, a name with only A records is in Route Number 0.
- **ZS** lists a Route Number's Zone Servers with MX-style preferences under `<RN>.asn.arpa`
  (`<RN>.asn.openipv8.org` until that zone is delegated). The anycast name comes first:

```
1115169.asn.arpa. 3600 IN ZS 10 anycast.1115169.asn.arpa.
1115169.asn.arpa. 3600 IN ZS 20 zs-lon.example.net.
1115169.asn.arpa. 3600 IN ZS 20 zs-nyc.example.net.
```

  A sender uses the lowest preference that still has a reachable target; equal targets share the
  traffic. Unmodified DNS servers carry both types in the RFC 3597 notation (`\# 8 001104210a01010a`).
- **Handles.** An IPv4-only client asking for a name in another Route Number always gets a handle
  from `198.18.0.0/15`, from the first lookup; names in its own Route Number and on the Internet
  get their real addresses. Handles are sticky per client and target, per Zone Server interface,
  and return to the pool after their last use. A scoped Route Number without an agreed session is
  not resolved.
- **Availability.** An A8 address with no successful connection for five minutes is withdrawn
  from answers until successes resume.

## Route8 under draft-04 (support8 Part III)

`ipv8lab.route8` maps a Route Number to a target and forwards by IPv4 longest prefix inside it.
The Route Number is matched exactly: `1115169-192.0.2.0/24`, `64500-192.0.2.0/24` and
`0-192.0.2.0/24` are three different routes. A received shim is dispatched in this order:

1. a source or destination RN in 224.x or 255.x is dropped;
2. RN 0 is plain IPv4 through the main table;
3. an RN bound here goes to its target (a Provider Edge VRF `ipv8-<RN>`, RD and RT `<RN>:65535`);
4. the RN's routes: the exact RN, then the longest wildcard pattern, then the longest LA prefix;
   scoped (222) and Route Connect (201) RNs have tables of their own;
5. no route: the RN is resolved through DNS (ZS records, else anycast) and installed as an 8D route
   at distance 230 for the DNS TTL;
6. still no route: the default route of the RN's space (never the master's for 222 or 201, never
   in strict mode); otherwise the packet is dropped.

The route display follows Section 4.13:

```
C    1115169-10.10.8.0/24 connected, Gi1/1
O8   1115169-10.10.9.0/24 [110/2] via 1115169-10.10.8.254
B8   64500-192.0.2.0/24 [20/0] via 203.0.113.1 (8-over-4)
S    0-0.0.0.0/0 [1/0] via 1115169-10.10.8.254 even
                       via 1115169-10.10.8.253 odd
8D   64501 [230/0] via 198.51.100.7 (8-over-4, from DNS)
```

## ACL8 under draft-04 (support8 Part IV)

`ipv8lab.acl8` enforces three layers: the operator's list, the auto-ACL an authenticated device
declares in its `ipv8:` JWT claims, and default deny. Rules use the `<RN>-<LA>` form:

```
access-list 10 deny ip 64500-0.0.0.0/0 any        ! everything from RN 64500
access-list 10 deny ip 0-0.0.0.0/0 any            ! all plain IPv4 (RN 0) traffic
access-list 10 permit ip 222.*.*.*-0.0.0.0/0 127.10.10.*-0.0.0.0/0
access-list 20 permit tcp any host db.internal eq 5432 program com.company.webserver log
```

A rule with `program` or `service` matches only that process, so malware listening on a declared
port is still denied. Under the strict DNS policy (`dns-lookup mode strict`) a flow passes only if a
DNS8 answer produced it.

## XLATE8 under draft-04 (zoneserver-00 Section 5)

`ipv8lab.xlate8` is the Zone Server's translation engine. Routes never cross a route-space wall;
traffic crosses only through XLATE8, with per-flow state. Two organisations with private Route
Numbers reach each other through two translations (Section 5.7):

```
Org A host 127.1.1.1-10.0.0.5:40000
  A's Zone Server, 8-to-8:  source -> 64500-192.0.2.10:40000
  public:                   64500-192.0.2.10 -> 64501-198.51.100.20:443
  B's Zone Server, 8-to-8:  published 64501-198.51.100.20:443 -> 127.9.9.9-10.0.0.7:443
```

If A's host is IPv4-only it reaches the service through a handle from 198.18.0.0/15 that DNS8
bound for it (4-to-8, then 8-to-8). Destination Route Number 0 is the IPv4 Internet (8-to-4).

