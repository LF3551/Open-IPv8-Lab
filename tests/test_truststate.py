# Copyright 2026 Aleksei Aleinikov
# SPDX-License-Identifier: Apache-2.0

"""Tests for ipv8lab.truststate (draft-thain-ipv8-04 Sections 4.9 and 10.7)."""

from __future__ import annotations

import ipaddress

import pytest

from ipv8lab import bgp8
from ipv8lab.truststate import STALE_AFTER_S, TrustState, TrustStateError

pytestmark = pytest.mark.draft02  # the module follows -04 whatever the revision

DAY = 86_400.0
V1 = {"anchor-arin": "ta-1", "anchor-ripe": "ta-2"}
V2 = {"anchor-arin": "ta-1b", "anchor-apnic": "ta-3"}


def ts(**kw) -> TrustState:
    return TrustState("rpki", **kw)


class TestVerifyAndUpdate:
    def test_verify_changes_nothing(self):
        t = ts()
        t.update(V1, 0, operator="alice")
        diff = t.verify(V2)
        assert diff.added == {"anchor-apnic": "ta-3"} and diff.removed == {"anchor-ripe": "ta-2"}
        assert diff.changed == {"anchor-arin": ("ta-1", "ta-1b")}
        assert t.data == V1 and t.current.number == 1  # nothing installed
        assert diff.lines() == [
            "+ anchor-apnic: ta-3",
            "- anchor-ripe: ta-2",
            "~ anchor-arin: ta-1 -> ta-1b",
        ]

    def test_update_installs_and_logs(self):
        t = ts()
        first = t.update(V1, 10, operator="alice")
        assert first.added == V1 and t.data == V1
        t.update(V2, 20, operator="bob")
        assert t.data == V2 and t.current.number == 2 and t.current.installed_s == 20
        e = t.events[-1]
        assert (e["event"], e["version"], e["operator"], e["timestamp_s"]) == (
            "TRUST-STATE-UPDATE",
            2,
            "bob",
            20,
        )
        assert (e["added"], e["removed"], e["changed"]) == (1, 1, 1)

    def test_no_change(self):
        t = ts()
        t.update(V1, 0, operator="alice")
        assert t.verify(dict(V1)).empty and not t.verify(V2).empty

    def test_updates_are_operator_initiated(self):
        with pytest.raises(TrustStateError, match="operator"):
            ts().update(V1, 0, operator="")


class TestStaleness:
    def test_seven_days_by_default(self):
        assert STALE_AFTER_S == 7 * DAY
        t = ts()
        assert "no trust state" in t.stale_warning(0)
        t.update(V1, 0, operator="alice")
        assert t.stale_warning(7 * DAY - 1) is None
        assert "7.0 days" in t.stale_warning(7 * DAY)

    def test_configurable(self):
        t = ts(stale_after_s=DAY)
        t.update(V1, 0, operator="alice")
        assert t.stale_warning(DAY) is not None
        with pytest.raises(TrustStateError):
            ts(stale_after_s=0)


class TestRollback:
    def test_replay_a_previous_version(self):
        t = ts()
        t.update(V1, 0, operator="alice")
        t.update(V2, 10, operator="alice")
        diff = t.rollback(1, 20, operator="carol")
        assert t.data == V1 and t.current.number == 3 and diff.added == {"anchor-ripe": "ta-2"}
        e = t.events[-1]
        assert (e["event"], e["replayed"], e["operator"]) == ("TRUST-STATE-ROLLBACK", 1, "carol")

    def test_only_retained_versions(self):
        t = ts(retained=2)
        for i in range(5):
            t.update({"k": i}, i, operator="alice")
        assert [v.number for v in t.history] == [3, 4]
        with pytest.raises(TrustStateError, match="Version 2 is not retained"):
            t.rollback(2, 9, operator="alice")
        with pytest.raises(TrustStateError, match="operator"):
            t.rollback(3, 9, operator="")
        with pytest.raises(TrustStateError):
            ts(retained=0)


def test_rpki_trust_state_feeds_origin_validation():
    """Validated ROA payloads are trust state: a Speaker validates against what the operator installed."""
    p = bgp8.Prefix8(1115169, ipaddress.IPv4Network("10.10.0.0/16"))
    roa = bgp8.ROA(p, 24, 64500)
    t = TrustState("rpki")
    upstream = {f"{p}-AS{roa.origin_as}": roa}
    assert t.verify(upstream).added  # seen, not yet installed
    speaker = bgp8.Speaker(64500, roas=list(t.data.values()))
    assert bgp8.validate_origin(p, 64666, speaker.roas) is bgp8.Validity.NOT_FOUND
    t.update(upstream, 0, operator="alice")
    speaker.roas = list(t.data.values())
    assert bgp8.validate_origin(p, 64666, speaker.roas) is bgp8.Validity.INVALID
