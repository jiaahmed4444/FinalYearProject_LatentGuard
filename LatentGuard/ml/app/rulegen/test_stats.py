#!/usr/bin/env python3
"""Tests for M9/M10 rule track-record stats (ml/app/rulegen/stats.py).

    docker exec latentguard-ml python -m app.rulegen.test_stats

compute_rule_stats() aggregates over the WHOLE rules_queue/requests
collections, so -- unlike test_store.py/test_promoter.py, which scope
every assertion to their own synthetic rule_ids -- these tests cannot
simply ignore whatever real rows the dev stack already has. Two
precautions:

  1. A synthetic, never-seen-elsewhere provider name
     ("test-provider-stats") isolates drafted_by_provider /
     approval_rate_by_provider assertions from any real openai/stub
     rows already in the queue.
  2. Every requests_blocked_by_ai_rules assertion is a before/after
     DELTA across compute_rule_stats() calls, not an absolute value --
     real live AI-drafted rules already in the dev stack may well be
     racking up their own blocked-request counts concurrently.

Seeds/cleans up against the real Mongo the running stack already talks
to (MONGO_URI inside the container), same discipline as test_promoter.py
and test_store.py. Rule IDs are picked far outside the real miner's
allocation range so a concurrent run on the dev stack can never collide.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from ..db import requests_collection, rules_collection
from .stats import compute_rule_stats

TEST_RULE_IDS = [9_900_201, 9_900_202, 9_900_203, 9_900_204]
TEST_PROVIDER = "test-provider-stats"


def _cleanup():
    rules_collection().delete_many({"rule_id": {"$in": TEST_RULE_IDS}})
    requests_collection().delete_many({"rule_hits": {"$in": TEST_RULE_IDS}})
    requests_collection().delete_many({"request_id": {"$regex": "^test-stats-req-"}})


def _seed_rule(rule_id: int, status: str, provider: str, **extra) -> None:
    now = datetime.now(timezone.utc)
    doc = {
        "rule_id": rule_id,
        "fingerprint": f"test-fp-stats-{rule_id}",
        "rule_text": f"SecRule ARGS \"@contains test\" \"id:{rule_id},deny\"",
        "message": "test rule",
        "tags": ["test"],
        "pattern": {},
        "provider": provider,
        "source": "mining",
        "status": status,
        "notes": "",
        "scoring": {},
        "explanation": None,
        "sample": None,
        "auto_approved": False,
        "created_at": now,
        "updated_at": now,
        "approved_at": None,
        "approved_by": None,
        "promoted_at": None,
        "edit_history": [],
    }
    doc.update(extra)
    rules_collection().insert_one(doc)


_request_counter = 0


def _seed_request(rule_id: int, timestamp: datetime) -> None:
    global _request_counter
    _request_counter += 1
    requests_collection().insert_one(
        {
            "request_id": f"test-stats-req-{rule_id}-{_request_counter}",
            "rule_hits": [rule_id],
            "timestamp": timestamp,
        }
    )


def test_rule_stats_excludes_rules_with_no_promoted_at():
    """A status=live rule with promoted_at=None (shouldn't happen after
    Task 1's fix, but must be defended against) must be excluded from the
    blocked-requests sum rather than treated as an unbounded lower bound --
    i.e. must NOT pull in a request logged against that rule_id."""
    _cleanup()
    try:
        baseline = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        _seed_rule(TEST_RULE_IDS[0], "live", TEST_PROVIDER, promoted_at=None)
        # If the None-promoted_at bug were present, this old request would
        # get summed in as if promoted_at were -infinity.
        _seed_request(TEST_RULE_IDS[0], datetime.now(timezone.utc) - timedelta(days=100))

        after = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        assert after == baseline, (baseline, after)
        print("PASS live rule with promoted_at=None excluded from blocked-requests sum")
    finally:
        _cleanup()


def test_rule_stats_counts_blocked_requests_since_promotion():
    """For every live, non-stub rule with a real promoted_at, sum the
    requests logged against it at/after promoted_at. A request logged
    BEFORE promotion must not count; one at/after must."""
    _cleanup()
    try:
        baseline = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        promoted_at = datetime.now(timezone.utc) - timedelta(days=5)
        _seed_rule(TEST_RULE_IDS[1], "live", TEST_PROVIDER, promoted_at=promoted_at)

        _seed_request(TEST_RULE_IDS[1], promoted_at - timedelta(hours=1))  # before promotion
        _seed_request(TEST_RULE_IDS[1], promoted_at)  # exactly at promotion
        _seed_request(TEST_RULE_IDS[1], promoted_at + timedelta(days=1))  # after promotion

        after = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        assert after - baseline == 2, (baseline, after)
        print("PASS blocked-requests sum counts only requests at/after promoted_at")
    finally:
        _cleanup()


def test_rule_stats_excludes_stub_provider_from_blocked_requests():
    """A live stub-provider rule is not an AI-drafted rule -- it must not
    contribute to requests_blocked_by_ai_rules even with a valid
    promoted_at and matching requests."""
    _cleanup()
    try:
        baseline = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        promoted_at = datetime.now(timezone.utc) - timedelta(days=2)
        _seed_rule(TEST_RULE_IDS[2], "live", "stub", promoted_at=promoted_at)
        _seed_request(TEST_RULE_IDS[2], promoted_at + timedelta(hours=1))

        after = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        assert after == baseline, (baseline, after)
        print("PASS stub-provider live rule excluded from blocked-requests sum")
    finally:
        _cleanup()


def test_rule_stats_reverted_rule_excluded_despite_stale_promoted_at():
    """A rule that was auto-approved (live, promoted_at set) and then
    reverted via undo_auto_approve() goes back to PENDING but -- per
    Task 1's known behaviour -- keeps its stale promoted_at. Because this
    rule is no longer status=live, it must be excluded from the blocked
    sum entirely, even though promoted_at is still a real datetime and
    there are matching requests after it."""
    _cleanup()
    try:
        baseline = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        promoted_at = datetime.now(timezone.utc) - timedelta(days=3)
        # status=pending (reverted), but promoted_at stuck around -- exactly
        # the state undo_auto_approve() leaves behind.
        _seed_rule(TEST_RULE_IDS[3], "pending", TEST_PROVIDER, promoted_at=promoted_at)
        _seed_request(TEST_RULE_IDS[3], promoted_at + timedelta(hours=1))

        after = compute_rule_stats(window_days=30)["requests_blocked_by_ai_rules"]

        assert after == baseline, (baseline, after)
        print("PASS reverted (pending) rule with stale promoted_at excluded")
    finally:
        _cleanup()


def test_rule_stats_drafted_by_provider_and_approval_rate():
    """drafted_by_provider groups rules_queue by provider within the
    window; approval_rate_by_provider is (approved+live)/(approved+live+
    rejected) per provider over the same window. Uses a synthetic
    provider name that cannot collide with real rows in the dev stack,
    so these can be exact (not delta) assertions."""
    _cleanup()
    try:
        _seed_rule(TEST_RULE_IDS[0], "live", TEST_PROVIDER)
        _seed_rule(TEST_RULE_IDS[1], "approved", TEST_PROVIDER)
        _seed_rule(TEST_RULE_IDS[2], "rejected", TEST_PROVIDER)
        _seed_rule(TEST_RULE_IDS[3], "pending", TEST_PROVIDER)

        out = compute_rule_stats(window_days=30)

        assert out["drafted_by_provider"].get(TEST_PROVIDER) == 4, out
        # (live + approved) / (live + approved + rejected) = 2/3
        rate = out["approval_rate_by_provider"].get(TEST_PROVIDER)
        assert rate is not None and abs(rate - (2 / 3)) < 1e-9, out
        print("PASS drafted_by_provider + approval_rate_by_provider computed correctly")
    finally:
        _cleanup()


def test_rule_stats_auto_approved_count():
    """auto_approved_count counts ALL auto_approved=True rows (no window),
    per the brief. Checked as a delta since real auto-approved rows may
    already exist on the dev stack."""
    _cleanup()
    try:
        baseline = compute_rule_stats(window_days=30)["auto_approved_count"]

        _seed_rule(TEST_RULE_IDS[0], "live", TEST_PROVIDER, auto_approved=True)
        _seed_rule(TEST_RULE_IDS[1], "pending", TEST_PROVIDER, auto_approved=False)

        after = compute_rule_stats(window_days=30)["auto_approved_count"]

        assert after - baseline == 1, (baseline, after)
        print("PASS auto_approved_count reflects mark_auto_approved() flag")
    finally:
        _cleanup()


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {t.__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
