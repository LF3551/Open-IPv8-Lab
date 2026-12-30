# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Trust-state operational pattern per draft-thain-ipv8-04 Sections 4.9 and 10.7.

Trust-state data (RIR trust anchors and validated ROA payloads, RINE region
membership, Sun Tzu peer trust baselines) is updated by explicit operator command,
never by automatic background refresh:

- ``verify`` shows the diff between the upstream state and the installed state
  without changing anything; ``update`` installs the upstream state. The two stay
  separate (10.7: the separation is load-bearing and SHOULD NOT be removed).
- A console warning is due when the installed state has not been refreshed for a
  configurable interval, 7 days by default.
- The previous N versions are retained, so an operator who sees incident symptoms
  after an update can roll back by replaying a prior version.
- Every update and rollback is a discrete NetLog8 event with its timestamp.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Hashable, Mapping
from dataclasses import dataclass, field

from ipv8lab.errors import IPv8LabError

STALE_AFTER_S = 7 * 86_400.0
RETAINED_VERSIONS = 5


class TrustStateError(IPv8LabError):
    """A trust-state operation that is refused."""


@dataclass(frozen=True, slots=True)
class Diff:
    added: dict[Hashable, object]
    removed: dict[Hashable, object]
    changed: dict[Hashable, tuple[object, object]]  # key -> (installed, upstream)

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def lines(self) -> list[str]:
        out = [f"+ {k}: {v}" for k, v in sorted(self.added.items(), key=lambda i: str(i[0]))]
        out += [f"- {k}: {v}" for k, v in sorted(self.removed.items(), key=lambda i: str(i[0]))]
        out += [
            f"~ {k}: {a} -> {b}"
            for k, (a, b) in sorted(self.changed.items(), key=lambda i: str(i[0]))
        ]
        return out


@dataclass(frozen=True, slots=True)
class Version:
    number: int
    installed_s: float
    data: dict[Hashable, object]


@dataclass
class TrustState:
    """One kind of trust-state data, e.g. ``rpki``, ``rine-membership`` or ``sun-tzu-baselines``."""

    name: str
    stale_after_s: float = STALE_AFTER_S
    retained: int = RETAINED_VERSIONS
    current: Version | None = None
    history: deque[Version] = field(default_factory=deque)
    events: list[dict[str, object]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.stale_after_s <= 0:
            raise TrustStateError("The stale interval must be positive")
        if self.retained < 1:
            raise TrustStateError("At least one previous version is retained")

    @property
    def data(self) -> dict[Hashable, object]:
        return dict(self.current.data) if self.current else {}

    def verify(self, upstream: Mapping[Hashable, object]) -> Diff:
        """What an update would change. Nothing is installed."""
        installed = self.data
        return Diff(
            {k: v for k, v in upstream.items() if k not in installed},
            {k: v for k, v in installed.items() if k not in upstream},
            {
                k: (installed[k], v)
                for k, v in upstream.items()
                if k in installed and installed[k] != v
            },
        )

    def update(self, upstream: Mapping[Hashable, object], now_s: float, *, operator: str) -> Diff:
        """Install the upstream state: an operator action, never a background refresh."""
        if not operator:
            raise TrustStateError("Trust-state updates are operator-initiated: name the operator")
        diff = self.verify(upstream)
        self._install(dict(upstream), now_s)
        self._event("TRUST-STATE-UPDATE", now_s, operator, diff)
        return diff

    def rollback(self, number: int, now_s: float, *, operator: str) -> Diff:
        """Replay a retained previous version as a new update."""
        if not operator:
            raise TrustStateError("Trust-state updates are operator-initiated: name the operator")
        for version in self.history:
            if version.number == number:
                diff = self.verify(version.data)
                self._install(dict(version.data), now_s)
                self._event("TRUST-STATE-ROLLBACK", now_s, operator, diff, replayed=number)
                return diff
        kept = [v.number for v in self.history]
        raise TrustStateError(f"Version {number} is not retained (retained: {kept})")

    def stale_warning(self, now_s: float) -> str | None:
        """The console warning when the installed state has not been refreshed for the interval."""
        if self.current is None:
            return f"{self.name}: no trust state installed"
        age = now_s - self.current.installed_s
        if age >= self.stale_after_s:
            return f"{self.name}: trust state not refreshed for {age / 86_400:.1f} days (run verify, then update)"
        return None

    def _install(self, data: dict[Hashable, object], now_s: float) -> None:
        if self.current is not None:
            self.history.append(self.current)
            while len(self.history) > self.retained:
                self.history.popleft()
        number = self.current.number + 1 if self.current else 1
        self.current = Version(number, now_s, data)

    def _event(self, event: str, now_s: float, operator: str, diff: Diff, **extra: object) -> None:
        assert self.current is not None
        self.events.append(
            {
                "event": event,
                "trust_state": self.name,
                "version": self.current.number,
                "operator": operator,
                "timestamp_s": now_s,
                "added": len(diff.added),
                "removed": len(diff.removed),
                "changed": len(diff.changed),
                **extra,
            }
        )
