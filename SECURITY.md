# Security Policy

## Scope

Open-IPv8-Lab is an **experimental, educational, userspace-only** toolkit. It does not:

- Handle production network traffic
- Process real authentication credentials or sensitive data
- Modify the kernel, network stack, or system configuration
- Require root, raw sockets, or elevated privileges
- Open external network connections (all demos use localhost)

### In scope

- Packet parser vulnerabilities (malformed input, buffer overflows in pure Python)
- CLI injection via crafted arguments
- Denial-of-service in simulation loops (infinite recursion, memory exhaustion)
- Logic errors in security modules: route-space protection, ACL8, Zone Server admission (OAuth8
  token checks), DNS8 policy, trust-state updates, ingress filtering
- Errors in the pure-Python Ed25519 (`ed25519.py`) and X25519 (`zstunnel.py`) code against
  RFC 8032 and RFC 7748
- Dependency vulnerabilities in `typer`, `rich`, `textual`, `pyyaml`

### Out of scope

- Kernel or OS-level network exploits (this is userspace only)
- Vulnerabilities in the IPv8 specification itself (report to the IETF draft author)
- Social engineering or phishing
- Physical access attacks

## Known limitations

1. **Lab cryptography only.** OAuth8 tokens are signed with real Ed25519 (RFC 8032) and Zone
   Server tunnels use real X25519 (RFC 7748), both in pure Python and checked against the RFC
   vectors and the `cryptography` package, but **not constant-time**. The `mtls` module is a mock
   (HMAC-SHA256 in place of signatures). Do not use any of it for keys that matter.
2. **No input sanitization on YAML configs** — `pyyaml.safe_load()` is used (no arbitrary code execution), but malicious YAML can cause excessive memory usage.
3. **CLI state is stored as Python pickles.** Commands keep their state between invocations in
   `~/.ipv8lab/state` (or `$IPV8LAB_STATE_DIR`), one pickle per command group. Loading a pickle
   runs code, so never point `IPV8LAB_STATE_DIR` at a directory someone else can write to.
   `ipv8lab state show` lists the files and `ipv8lab state reset` removes them.
4. **No rate limiting on CLI** — the fuzzer and benchmark tools can consume significant CPU. This is by design for testing.
5. **WHOIS8 and NetLog8 are mocks.** They simulate the protocols without real network I/O.
   WHOIS8 is a draft-02 feature; draft-04 replaces it with RPKI and ASPA.

## Fuzz testing

The built-in packet fuzzer (`ipv8lab fuzz`) tests protocol robustness with 9 mutation strategies:

| Strategy | Description |
|----------|-------------|
| `bit_flip` | Random bit flips in packet bytes |
| `byte_random` | Replace random bytes with random values |
| `boundary` | Insert boundary values (0x00, 0xFF, max int) |
| `truncate` | Truncate packets to random lengths |
| `extend` | Append random data beyond expected length |
| `checksum` | Corrupt the header checksum (the inner IPv4 header under -04, the CRC32 of the -02 header) |
| `field_mutate` | Mutate individual header and shim fields |
| `fragment` | Generate invalid fragmentation combinations |
| `combined` | All strategies combined (default) |

### Running the fuzzer

```bash
# Default: 100 cases, combined strategy, parser target
ipv8lab fuzz run

# Heavy fuzz: 10,000 cases against all targets
ipv8lab fuzz run --count 10000 --target all

# Reproducible run with seed
ipv8lab fuzz run --count 1000 --seed 42 --json

# Specific strategy
ipv8lab fuzz run --strategy bit_flip --count 500

# List available strategies and targets
ipv8lab fuzz strategies
ipv8lab fuzz targets
```

### Fuzz targets

| Target | What it tests |
|--------|---------------|
| `parser` | Packet deserialization — malformed headers, invalid fields |
| `security` | Ingress filtering, Route Number validation, spoofing detection |
| `fragment` | Fragmentation/reassembly — overlapping fragments, invalid offsets |
| `routing` | Route table lookup — invalid prefixes, unreachable destinations |
| `all` | All targets combined |

## Reporting a vulnerability

If you discover a security issue, please report it via email:

**contact@alekseialeinikov.com**

Please **do not** open a public GitHub issue for security vulnerabilities.

Include:
- Description of the issue
- Steps to reproduce (CLI command, input data, or Python snippet)
- Expected vs actual behaviour
- Impact assessment

## Response

I will acknowledge receipt within 72 hours and provide a timeline for a fix.
