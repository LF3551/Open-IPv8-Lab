[← Home](index.md)

# FAQ & Troubleshooting

## General

### What is Open-IPv8-Lab?

An experimental userspace toolkit implementing [draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/), the Internet Protocol Version 8 specification, and its companion drafts. It is **not** production networking software and does **not** modify your system's network stack. See [Overview](overview.md) for a full description and the [comparison with IPv4 and IPv6](overview.md#ipv8-next-to-ipv4-and-ipv6).

### Which draft revision does it follow?

draft-thain-ipv8-04, by default. The behaviour of draft-thain-ipv8-02 is one option away:
`ipv8lab --draft 02 <command>`, or `IPV8LAB_DRAFT=02` for a shell. `ipv8lab --version` shows the
default. Commands that only exist for -02 print a one-line `[draft-04]` notice when used under -04.
See [draft-04](draft-04.md).

### Does IPv8 replace IPv6?

No. IPv8 is an independent experimental protocol for research and education. IPv6 remains the IETF production standard for next-generation Internet addressing.

### Does this require root / raw sockets?

No. Everything runs in userspace as a normal user process. No kernel modules, no raw sockets, no privilege escalation.

### What operating systems are supported?

Linux, macOS, and Windows (including WSL2). Any platform with Python 3.11+ should work.

### Where is the spec?

[draft-thain-ipv8-04](https://datatracker.ietf.org/doc/draft-thain-ipv8/) and its companions draft-thain-support8-00, draft-thain-zoneserver-00 and draft-thain-routing-protocols-00 on the IETF datatracker; the earlier [draft-thain-ipv8-02](https://www.ietf.org/archive/id/draft-thain-ipv8-02.html) is archived. [Spec Coverage](spec-coverage.md) maps every section to source code.

---

## Installation

### `pip install` fails with "requires Python >= 3.11"

Upgrade Python. On macOS: `brew install python@3.13`. On Ubuntu: `sudo apt install python3.13`. Then recreate the venv:

```bash
python3.13 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### `ipv8lab: command not found` after install

The entry point is installed into the venv's `bin/`. Make sure the venv is activated:

```bash
source .venv/bin/activate
which ipv8lab   # should print .venv/bin/ipv8lab
```

If you installed without `-e`, reinstall in editable mode:

```bash
pip install -e ".[dev]"
```

### `ModuleNotFoundError: No module named 'ipv8lab'`

You're running Python outside the venv. Activate it first:

```bash
source .venv/bin/activate
```

### Dependency conflict with `typer` / `rich` / `textual`

Minimum versions: `typer>=0.12.0`, `rich>=13.0.0`, `textual>=0.60.0`, `pyyaml>=6.0.0`. If you have older versions:

```bash
pip install --upgrade typer rich textual pyyaml
```

---

## CLI Usage

### How do I see all available commands?

```bash
ipv8lab --help
```

This lists all 43 command groups, each with its draft and section. For one group:

```bash
ipv8lab addr --help
ipv8lab zs --help
```

### Commands fail with `Error: Missing argument`

Most commands use **positional arguments**, not `--option` flags. Check `--help` for the correct syntax:

```bash
ipv8lab addr parse --address 64496-192.0.2.1   # exits 2: there is no --address option
ipv8lab addr parse 64496-192.0.2.1             # the address is positional
```

### How do I get JSON output?

Add `--json` to any command:

```bash
ipv8lab addr parse 64496-192.0.2.1 --json
ipv8lab route8 vrf 1115169 --json
ipv8lab bgp8x cf --rtt-us 8000 --json
```

### Does a command remember what an earlier one did?

Yes, for the stateful groups (`nat8`, `whois8`, `trust`, the -02 `zone` and others): their state is
kept between invocations in `$IPV8LAB_STATE_DIR`, by default `~/.ipv8lab/state`.

```bash
ipv8lab state show
ipv8lab state reset
```

### An address prints as `0.0.251.240.10.0.0.1`

That is the -02 notation: the command ran with `--draft 02` or `IPV8LAB_DRAFT=02`. Under -04 every
address is written as a locator, `64496-10.0.0.1`.

### `route simulate` says "config file not found"

The config must be a `.yaml` file. Check it exists:

```bash
ipv8lab route simulate --config examples/two_asn_demo.yaml
```

### TUI dashboard doesn't render properly

Ensure your terminal supports 256 colors and Unicode. Try:

```bash
export TERM=xterm-256color
ipv8lab tui run
```

On Windows, use Windows Terminal (not cmd.exe).

---

## Testing

### How do I run all tests?

```bash
pytest -v
```

The suite starts on -04; run it on -02 too, as CI does:

```bash
pytest -v --draft 02
pytest tests/test_route8.py -v
```

### Tests pass locally but fail in CI

Check Python version — CI uses 3.11+. Also ensure all dev dependencies are installed:

```bash
pip install -e ".[dev]"
```

### How do I run linting and type checks?

```bash
ruff check src/ tests/
mypy src/ipv8lab/ --ignore-missing-imports
```

---

## Common Errors

| Error | Cause | Fix |
|-------|-------|-----|
| `command not found: ipv8lab` | venv not activated | `source .venv/bin/activate` |
| `Missing argument 'ADDRESS'` | Using `--option` instead of positional arg | Check `--help`, use positional args |
| `No such file or directory: '*.yaml'` | Wrong config path | Use `examples/two_asn_demo.yaml` |
| `ModuleNotFoundError` | Wrong Python / no venv | Activate venv or reinstall |
| `TypeError: randbelow()` | Python < 3.11 | Upgrade to Python 3.11+ |
| `ImportError: typer` | Missing dependency | `pip install -e ".[dev]"` |

---

## Still stuck?

1. Check [CLI Reference](cli-reference.md) for exact command syntax
2. Check [Examples](examples.md) for step-by-step walkthroughs
3. Check [Glossary](glossary.md) for unfamiliar terms
4. Open an [issue on GitHub](https://github.com/LF3551/Open-IPv8-Lab/issues)
