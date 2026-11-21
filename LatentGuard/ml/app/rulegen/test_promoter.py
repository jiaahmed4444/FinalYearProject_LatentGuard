#!/usr/bin/env python3
"""Tests for M9/M10 rule promotion (ml/app/rulegen/promoter.py).

    docker exec latentguard-ml python -m app.rulegen.test_promoter

promote_approved() / undo_auto_approve() both drive real state transitions
in rules_queue (store.py) and then rewrite the generated-rules directory on
disk, so -- like test_rule_severity.py's conf-file reads -- these are
thin wrappers around real I/O rather than pure functions. Mocking pymongo
would test the mock, so these seed and clean up against the real Mongo the
running stack already talks to (MONGO_URI inside the container), exactly as
promoter.py's own module docstring describes the disk directory as a
projection of Mongo. Rule IDs used here are picked far outside the real
miner's allocation range (_next_rule_id() walks up from 2,000,000) so a
concurrent run on the dev stack can never collide with these tests.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from ..db import rules_collection
from . import promoter
from .store import RuleStatus

TEST_RULE_IDS = [9_900_001, 9_900_002, 9_900_003]


def _cleanup():
    rules_collection().delete_many({"rule_id": {"$in": TEST_RULE_IDS}})
    for rid in TEST_RULE_IDS:
        path = promoter._file_for_rule(rid)
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def _seed(rule_id: int, status: str, **extra) -> None:
    now = datetime.now(timezone.utc)
    doc = {
        "rule_id": rule_id,
        "fingerprint": f"test-fp-{rule_id}",
        "rule_text": f"SecRule ARGS \"@contains test\" \"id:{rule_id},deny\"",
        "message": "test rule",
        "tags": ["test"],
        "pattern": {},
        "provider": "stub",
        "source": "manual",
        "status": status,
        "notes": "",
        "scoring": {},
        "created_at": now,
        "updated_at": now,
        "approved_at": None,
        "approved_by": None,
        "promoted_at": None,
        "edit_history": [],
    }
    doc.update(extra)
    rules_collection().insert_one(doc)


def test_promote_approved_only_stamps_newly_flipped_rules():
    """Rule A is already live with an old promoted_at (e.g. it was promoted
    in a previous promote_approved() call); rule B is newly approved in this
    one. Before the fix, promote_approved() re-stamped promoted_at for every
    rule currently live on disk -- including A, which did not transition in
    this call at all -- because it iterated `written` (all live rule_ids)
    instead of `flipped` (rule_ids that transitioned in THIS call)."""
    _cleanup()
    try:
        old_promoted_at = datetime.now(timezone.utc) - timedelta(days=3)
        _seed(TEST_RULE_IDS[0], RuleStatus.LIVE, promoted_at=old_promoted_at)
        _seed(TEST_RULE_IDS[1], RuleStatus.APPROVED)
        # Mongo stores datetimes at millisecond precision, so read back what
        # was actually persisted rather than comparing against the
        # microsecond-precision Python value we constructed above.
        seeded_promoted_at = rules_collection().find_one(
            {"rule_id": TEST_RULE_IDS[0]}
        )["promoted_at"]

        promoter.promote_approved()

        a = rules_collection().find_one({"rule_id": TEST_RULE_IDS[0]})
        b = rules_collection().find_one({"rule_id": TEST_RULE_IDS[1]})

        assert a["promoted_at"] == seeded_promoted_at, (
            "rule A did not transition this call -- its promoted_at must "
            f"be untouched, got {a['promoted_at']!r} vs seeded "
            f"{seeded_promoted_at!r}"
        )
        assert b["status"] == RuleStatus.LIVE, b
        assert b["promoted_at"] is not None, "rule B just went live -- must be stamped"
        print("PASS promote_approved only stamps promoted_at for newly-flipped rules")
    finally:
        _cleanup()


def test_undo_auto_approve_reverts_to_pending_and_resyncs_disk():
    """A rule that is live (e.g. because it was auto-approved) can be undone
    back to pending, which must also remove its .conf file from disk since
    it is no longer part of the live set."""
    _cleanup()
    try:
        _seed(
            TEST_RULE_IDS[2],
            RuleStatus.LIVE,
            promoted_at=datetime.now(timezone.utc),
            auto_approved=True,
        )
        # Put the rule's file on disk the way promote_approved()/the live
        # sync would have, so we can verify undo removes it.
        promoter._write_live_rules()
        conf_path = promoter._file_for_rule(TEST_RULE_IDS[2])
        assert conf_path.exists(), "fixture setup: expected live rule's .conf to exist first"

        result = promoter.undo_auto_approve(TEST_RULE_IDS[2], "operator")

        assert result["rule"]["status"] == RuleStatus.PENDING, result["rule"]
        history = result["rule"]["edit_history"]
        assert history, "expected a history entry for the undo"
        last = history[-1]
        assert last["from"] == RuleStatus.LIVE and last["to"] == RuleStatus.PENDING, last
        assert not conf_path.exists(), ".conf must be removed once rule is no longer live"
        assert "sync" in result and "reload" in result["sync"], result
        print("PASS undo_auto_approve reverts to pending and resyncs disk")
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
