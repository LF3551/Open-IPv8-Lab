[← Home](index.md)

# IPv8 Addressing (Sections 3, 4, 6)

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
`ipv8lab.locator` module implements it; the rest of the toolkit still follows -02 for now (see the
[roadmap](roadmap.md#next-draft-thain-ipv8-04)).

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

