#!/usr/bin/env python3
"""Tests for the explanation/sample/auto_approved fields on rules_queue docs
(ml/app/rulegen/store.py).

    docker exec latentguard-ml python -m app.rulegen.test_store

upsert_candidate() and mark_auto_approved() both drive real writes against
rules_queue (store.py) -- like test_promoter.py, mocking pymongo would test
the mock, so these seed/clean up against the real Mongo the running stack
already talks to (MONGO_URI inside the container). Fingerprints here are
test-only strings that cannot collide with real miner output, and
mark_auto_approved's rule_id is picked far outside the real miner's
allocation range (_next_rule_id() walks up from 2,000,000), same discipline
as test_promoter.py's TEST_RULE_IDS.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone

from ..db import rules_collection
from .store import mark_auto_approved, upsert_candidate

TEST_FINGERPRINT_NEW = "test-fp-explain-sample-new"
TEST_FINGERPRINT_DUP = "test-fp-explain-sample-dup"
TEST_MARK_RULE_ID = 9_900_101


def _cleanup():
    rules_collection().delete_many(
        {"fingerprint": {"$in": [TEST_FINGERPRINT_NEW, TEST_FINGERPRINT_DUP]}}
    )
    rules_collection().delete_many({"rule_id": TEST_MARK_RULE_ID})


def test_upsert_candidate_stores_explanation_and_sample():
    _cleanup()
    try:
        doc, inserted = upsert_candidate(
            fingerprint=TEST_FINGERPRINT_NEW,
            rule_text="SecRule ARGS \"@contains test\" \"id:1,deny\"",
            message="test rule",
            tags=["test"],
            pattern={},
            explanation="This pattern matches repeated SQLi probes.",
            sample={"path": "/login", "query": "id=1' OR '1'='1"},
        )
        assert inserted, "expected a fresh insert for a new fingerprint"
        assert doc["explanation"] == "This pattern matches repeated SQLi probes."
        assert doc["sample"] == {"path": "/login", "query": "id=1' OR '1'='1"}
        assert doc["auto_approved"] is False
        print("PASS upsert_candidate stores explanation and sample on insert")
    finally:
        _cleanup()


def test_upsert_candidate_refreshes_explanation_on_duplicate_fingerprint():
    _cleanup()
    try:
        upsert_candidate(
            fingerprint=TEST_FINGERPRINT_DUP,
            rule_text="SecRule ARGS \"@contains test\" \"id:1,deny\"",
            message="test rule",
            tags=["test"],
            pattern={},
            explanation="first explanation",
            sample={"path": "/a", "query": "x=1"},
        )
        doc, inserted = upsert_candidate(
            fingerprint=TEST_FINGERPRINT_DUP,
            rule_text="SecRule ARGS \"@contains test\" \"id:1,deny\"",
            message="test rule",
            tags=["test"],
            pattern={},
            explanation="second explanation",
            sample={"path": "/b", "query": "y=2"},
        )
        assert not inserted, "second call on the same fingerprint must be a refresh"
        assert doc["explanation"] == "second explanation", doc["explanation"]
        assert doc["sample"] == {"path": "/b", "query": "y=2"}, doc["sample"]
        print("PASS upsert_candidate refreshes explanation/sample on duplicate fingerprint")
    finally:
        _cleanup()


def test_mark_auto_approved_sets_flag():
    _cleanup()
    try:
        now = datetime.now(timezone.utc)
        rules_collection().insert_one({
            "rule_id": TEST_MARK_RULE_ID,
            "fingerprint": f"test-fp-{TEST_MARK_RULE_ID}",
            "rule_text": f"SecRule ARGS \"@contains test\" \"id:{TEST_MARK_RULE_ID},deny\"",
            "message": "test rule",
            "tags": ["test"],
            "pattern": {},
            "provider": "stub",
            "source": "manual",
            "status": "pending",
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
        })

        mark_auto_approved(TEST_MARK_RULE_ID)

        doc = rules_collection().find_one({"rule_id": TEST_MARK_RULE_ID})
        assert doc["auto_approved"] is True, doc
        print("PASS mark_auto_approved sets the flag")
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
