#!/usr/bin/env python3
# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Write docs/examples.md from real runs.

    python scripts/make_examples_md.py

Each walkthrough is prose plus shell steps; the steps run in a temporary directory
(with their own ``IPV8LAB_STATE_DIR``) and their real output goes into the page.
Re-run it whenever the CLI output changes; tests/test_docs_commands.py checks that
every documented command still runs.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "examples.md"

# (title, intro, [(prose or None, shell)]) ; a shell starting with "cat >" only creates a file
SECTIONS: list[tuple[str, str, list[tuple[str | None, str]]]] = [
    (
        "Addresses: Route Number and Local Address",
        "An IPv8 address is a Route Number (RN) and a Local Address (LA), written `<RN>-<LA>` "
        "(draft-thain-ipv8-04 Section 3). The -02 notations are still accepted on input.",
        [
            (None, "ipv8lab addr parse 64496-192.0.2.1"),
            (
                "A Route Number can be written as four octets; the RN block tells its route space:",
                "ipv8lab addr parse 127.1.0.0-10.0.0.5",
            ),
            (
                "Input in a -02 notation is read and shown as a locator:",
                "ipv8lab addr parse 64496.192.0.2.1  # -02 notation on input",
            ),
            ("JSON for scripts:", "ipv8lab addr parse 222.1.1.1-10.1.1.1 --json"),
        ],
    ),
    (
        "Route spaces",
        "Public, private (127), scoped (222), Route Connect (201) and system (224, 255) Route Numbers never "
        "mix: a private RN never crosses an inter-AS session, a scoped one only where agreed (-04 Section 10.3).",
        [
            (None, "ipv8lab spaceprot adv 127.1.1.1"),
            (None, "ipv8lab spaceprot adv 222.1.1.1 --agreed 222.1.1.1"),
            (None, "ipv8lab spaceprot adv 200.1.1.1 --kind ebgp8"),
        ],
    ),
    (
        "Packets: the 12-octet shim",
        "An IPv8 packet is a 12-octet shim (Version, Cost Factor, Source and Destination RN) in front of an "
        "unchanged IPv4 packet (-04 Section 7).",
        [
            (
                None,
                'ipv8lab packet build --src 64496-10.0.0.1 --dst 64499-10.0.0.2 --payload "Hi IPv8" -o demo.bin',
            ),
            (None, "ipv8lab packet dump demo.bin"),
            (None, "ipv8lab packet parse demo.bin"),
        ],
    ),
    (
        "Route8",
        "The Route Number selects the table; the Local Address is looked up by longest prefix inside it "
        "(support8-00 Part III).",
        [
            (None, "ipv8lab route8 vrf 1115169"),
            (
                "The even/odd Zone Server pair of a segment:",
                "ipv8lab route8 gateways 10.10.8.0/24 --la 10.10.8.21",
            ),
            (
                "Dispatch in the order of Section 4.2, and the route display of Section 4.13:",
                "ipv8lab route8 demo",
            ),
        ],
    ),
    (
        "ACL8",
        "Three layers: the operator's rules, the auto-ACL a device declares in its token, and default deny "
        "(support8-00 Part IV).",
        [
            (None, "ipv8lab acl8 demo"),
            (
                None,
                'ipv8lab acl8 check --src 64500-10.0.0.1 --dst 1115169-10.1.1.5 --rule "deny ip 64500-0.0.0.0/0 any log" --port 443',
            ),
        ],
    ),
    (
        "The Zone Server",
        "XLATE8, the even/odd pair, admission with EdDSA tokens and configuration checks (zoneserver-00).",
        [
            (
                "XLATE8: an IPv4-only host in a private RN reaches another organisation's service (Section 5.7):",
                "ipv8lab zs xlate8",
            ),
            (
                "The pair: failover and the return of the failed member (Section 4):",
                "ipv8lab zs pair",
            ),
            (
                "A token for a Route Number this interface serves, and one for a Route Number it does not:",
                "ipv8lab zs token\nipv8lab zs token --rn 64501  # exits 1",
            ),
            (
                "A configuration checked as at commit (Section 12.2):",
                "cat > zs.cfg <<'EOF'\n"
                "hostname zs-even\n"
                "interface GigabitEthernet1/1\n"
                " description anycast leg\n"
                " ip address 192.0.2.2/30\n"
                " ip outside\n"
                "interface Vlan30\n"
                " ip address 64500-10.1.0.1/24\n"
                " ip address 64501-10.2.0.1/24\n"
                "EOF\n"
                "ipv8lab zs config-check zs.cfg  # exits 1",
            ),
        ],
    ),
    (
        "Pseudowires",
        "Layer 2 cross-connects between Zone Servers, encrypted inside their WireGuard tunnel (support8-00 Section 4.6).",
        [
            (
                None,
                "cat > here.cfg <<'EOF'\ninterface Vlan100\n xconnect 1115169-10.1.1.2 100 encapsulation ipv8\nEOF\n"
                "cat > there.cfg <<'EOF'\ninterface Vlan200\n xconnect 1115169-10.1.1.1 100 encapsulation ipv8\nEOF\n"
                "ipv8lab pseudowire convert here.cfg",
            ),
            (
                "Down without the encrypted tunnel, up with it:",
                "ipv8lab pseudowire check here.cfg there.cfg  # exits 1\nipv8lab pseudowire check here.cfg there.cfg --tunnel-up",
            ),
        ],
    ),
    (
        "BGP8 and BGP8x",
        "BGP8 carries IPv8 routes as VPNv4, native NLRI8 or the asn-ibgp-path community; BGP8x adds the Cost "
        "Factor and Sun Tzu (routing-protocols-00).",
        [
            (
                None,
                "ipv8lab bgp8 encode 1115169-10.10.8.0/24\nipv8lab bgp8 encode 1115169-10.10.8.0/24 --form native\nipv8lab bgp8 encode 1115169-10.10.8.0/24 --form community",
            ),
            (
                "Route origin validation:",
                "ipv8lab bgp8 rov 1115169-10.10.8.0/24 64666 --roa 1115169-10.10.0.0/16,24,64500",
            ),
            (
                "CFv1 for the London-Frankfurt example of Section 4.2.4:",
                "ipv8lab bgp8x cf --rtt-us 8000 --loss 0.01 --cwnd 95 --days 180 --gbps 100 --economic -50000 --km 600",
            ),
            ("Sun Tzu verifies the CF a neighbour advertises:", "ipv8lab bgp8x suntzu-demo"),
        ],
    ),
    (
        "traceroute8 and Wireshark",
        "traceroute8 marks Route Number changes, RINE and scoped links (support8-00 Section 3.6); captures use "
        "EtherType 0x88B5 and the generated Lua dissector.",
        [
            (None, "ipv8lab traceroute support8"),
            (None, "ipv8lab pcap demo -o demo.pcap\nipv8lab pcap dissector -o ipv8_dissector_04.lua"),
        ],
    ),
    (
        "Trust state",
        "RPKI payloads, RINE membership and Sun Tzu baselines change only by operator command: verify shows the "
        "diff, update installs it, rollback replays a previous version (-04 Sections 4.9, 10.7).",
        [
            (
                None,
                'cat > rpki-v1.json <<\'EOF\'\n{"arin": "ta-1", "ripe": "ta-2"}\nEOF\n'
                'cat > rpki-v2.json <<\'EOF\'\n{"arin": "ta-1b", "apnic": "ta-3"}\nEOF\n'
                "ipv8lab trust update rpki rpki-v1.json --operator alice\n"
                "ipv8lab trust verify rpki rpki-v2.json\n"
                "ipv8lab trust update rpki rpki-v2.json --operator alice\n"
                "ipv8lab trust rollback rpki 1 --operator alice\n"
                "ipv8lab trust status",
            ),
        ],
    ),
]

TAIL = """## The draft-02 behaviour

Everything above follows draft-thain-ipv8-04, the default. The -02 behaviour of earlier releases is one
option away, and the commands that only exist for -02 say so under -04:

```bash
ipv8lab --draft 02 addr parse 64496.192.0.2.1
ipv8lab --draft 02 route simulate --config examples/two_asn_demo.yaml
```

| -02 command group | Replaced in -04 by |
|---|---|
| `zone` | `zs` |
| `xlate8`, `xlate8lb` | `zs xlate8`, `zs pair` |
| `bgp8` path selection, `cf` | `bgp8 encode`, `bgp8 rov`, `bgp8x` |
| `route` (two-tier routing) | `route8` |
| `rineprot`, `ilinkprot` | `spaceprot` |
| `whois8`, `prefixenf`, `interop`, `ilink`, `cgnat`, `vpc` | removed or replaced; see [draft-04](draft-04.md) |

Stateful commands keep their state between invocations in `$IPV8LAB_STATE_DIR` (default
`~/.ipv8lab/state`): `ipv8lab state show`, `ipv8lab state reset`.
"""


def run(shell: str, workdir: str) -> str:
    env = {
        k: v for k, v in os.environ.items() if k not in ("NO_COLOR", "IPV8LAB_DRAFT", "FORCE_COLOR")
    }
    env.update(COLUMNS="100", IPV8LAB_STATE_DIR=str(Path(workdir) / "state"), TERM="dumb")
    script = f'ipv8lab() {{ "{sys.executable}" -m ipv8lab "$@"; }}\n'
    outputs = []
    commands = _commands(shell)
    for cmd, expected in commands:
        done = subprocess.run(
            ["bash", "-c", script + cmd],
            cwd=workdir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != expected:
            sys.exit(
                f"{cmd!r} exited {done.returncode}, expected {expected}:\n{done.stdout}{done.stderr}"
            )
        if not cmd.startswith("cat >"):
            text = "\n".join(
                line.rstrip() for line in (done.stdout + done.stderr).rstrip().splitlines()
            )
            outputs.append(
                f"$ {cmd.split('  #')[0]}\n{text}" if text else f"$ {cmd.split('  #')[0]}"
            )
    return "\n\n".join(outputs)


def _commands(shell: str) -> list[tuple[str, int]]:
    """Split a snippet into commands; a heredoc stays whole. ``# exits N`` gives the expected status."""
    out: list[tuple[str, int]] = []
    lines = shell.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<'EOF'" in line:
            j = lines.index("EOF", i)
            out.append(("\n".join(lines[i : j + 1]), 0))
            i = j + 1
            continue
        found = re.search(r"# exits (\d+)", line)
        expected = int(found.group(1)) if found else 0
        out.append((line, expected))
        i += 1
    return out


def main() -> None:
    parts = [
        "[← Home](index.md)\n",
        "# Examples\n",
        "Step-by-step walkthroughs of draft-thain-ipv8-04 and its companion drafts. Every output on this page "
        "is real: `scripts/make_examples_md.py` runs the commands and writes it.\n",
        "## Table of Contents\n",
    ]
    parts.append(
        "\n".join(f"{n}. [{t}](#{n}-{_anchor(t)})" for n, (t, _, _) in enumerate(SECTIONS, 1))
        + "\n"
    )
    with tempfile.TemporaryDirectory() as workdir:
        for n, (title, intro, steps) in enumerate(SECTIONS, 1):
            parts.append(f"## {n}. {title}\n")
            parts.append(intro + "\n")
            for prose, shell in steps:
                if prose:
                    parts.append(prose + "\n")
                parts.append(f"```bash\n{shell}\n```\n")
                output = run(shell, workdir)
                if output:
                    parts.append(f"```text\n{output}\n```\n")
    parts.append(TAIL)
    OUT.write_text("\n".join(parts))
    print(f"{OUT.relative_to(ROOT)} written")


def _anchor(title: str) -> str:
    keep = "".join(ch for ch in title.lower() if ch.isalnum() or ch in " -")
    return "-".join(keep.split())


if __name__ == "__main__":
    main()
