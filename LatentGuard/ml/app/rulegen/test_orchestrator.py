#!/usr/bin/env python3
"""Tests for auto-approve + explanation/sample wiring in the orchestrator
(ml/app/rulegen/orchestrator.py).

    docker exec latentguard-ml python -m app.rulegen.test_orchestrator

generate_candidates() drives real writes against rules_queue (store.py),
real reads/writes of the settings collection, and -- when a rule is
auto-approved -- a real promote_approved() call (disk + proxy reload),
exactly like test_promoter.py/test_store.py. Mocking pymongo would test
the mock, so these seed/clean up against the real Mongo the running stack
already talks to.

No mocking framework is used (see test_llm_gemini.py for the precedent):
score_candidate and llm_gemini.is_available/render are monkeypatched
directly as module attributes and restored in a finally block, so a
candidate's measured confidence/FP-rate and LLM provider can be pinned to
exact values without seeding a week of matching audit traffic.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone

from .. import settings
from ..db import rules_collection
from . import llm_gemini, orchestrator, promoter
from .store import RuleStatus

TEST_FP_PREFIX = "test-fp-autoapprove-"

_AUTO_APPROVE_KEYS = (
    "auto_approve_enabled",
    "auto_approve_min_confidence_pct",
    "auto_approve_max_fp_rate_pct",
    "auto_approve_max_per_run",
)


def _cleanup(fingerprints: list[str]) -> None:
    docs = list(rules_collection().find({"fingerprint": {"$in": fingerprints}}))
    for doc in docs:
        rid = doc.get("rule_id")
        if rid:
            try:
                promoter._file_for_rule(rid).unlink()
            except FileNotFoundError:
                pass
    rules_collection().delete_many({"fingerprint": {"$in": fingerprints}})


def _set_auto_approve_settings(**overrides):
    """Save current values for the keys being changed, apply overrides,
    return the saved values so the caller can restore them."""
    before = {k: settings.get(k) for k in _AUTO_APPROVE_KEYS}
    settings.update(overrides, actor="test")
    return before


def _restore_settings(before: dict) -> None:
    settings.update(before, actor="test")


def _fake_score_high(*_args, **_kwargs) -> dict:
    """A pattern already 95% blocked, 2% allowed -- clears every default
    auto-approve threshold with headroom."""
    return {
        "severity": "CRITICAL",
        "severity_rule": 942100,
        "severity_rank": 3,
        "confidence": 0.95,
        "expected_fp_rate": 0.02,
        "scored_at": datetime.now(timezone.utc),
        "scored_sample": 20,
        "scored_matched": 20,
        "scored_lookback_hours": 168,
    }


def _fake_score_perfect(*_args, **_kwargs) -> dict:
    """A pattern that is 100% blocked already -- a MEASURED, genuine 0.0
    expected_fp_rate, not a missing/unscored value. Regression fixture for
    the falsy-zero bug: `0.0 or 100` would wrongly read this as unscored
    and exclude the single best-possible candidate from auto-approval."""
    return {
        "severity": "CRITICAL",
        "severity_rule": 942100,
        "severity_rank": 3,
        "confidence": 1.0,
        "expected_fp_rate": 0.0,
        "scored_at": datetime.now(timezone.utc),
        "scored_sample": 20,
        "scored_matched": 20,
        "scored_lookback_hours": 168,
    }


def _fake_gemini_render(items: list[str], rule_id: int):
    text = (
        f'SecRule ARGS "@contains test" '
        f'"id:{rule_id},phase:2,deny,status:403,severity:\'CRITICAL\','
        f"msg:'LG mined: test',tag:'lg/mined'\"\n"
    )
    return text, "LG mined: test", "Flagged because this itemset repeatedly hit a SQLi rule."


def test_high_confidence_llm_pattern_auto_approves_when_enabled():
    fp = TEST_FP_PREFIX + "high-conf"
    _cleanup([fp])
    before = _set_auto_approve_settings(
        auto_approve_enabled=True,
        auto_approve_min_confidence_pct=90,
        auto_approve_max_fp_rate_pct=5,
        auto_approve_max_per_run=3,
    )
    orig_score = orchestrator.score_candidate
    orig_available = llm_gemini.is_available
    orig_render = llm_gemini.render
    orchestrator.score_candidate = _fake_score_high
    llm_gemini.is_available = lambda: True
    llm_gemini.render = _fake_gemini_render
    try:
        pattern = {"items": ["path:/rest", "rule:942100"], "fingerprint": fp}
        result = orchestrator.generate_candidates([pattern], provider="gemini")

        assert result["inserted"], result
        rule_id = result["inserted"][0]
        assert result["auto_approved"] == [rule_id], result

        doc = rules_collection().find_one({"rule_id": rule_id})
        assert doc["status"] == RuleStatus.LIVE, doc
        assert doc["auto_approved"] is True, doc
        print("PASS high-confidence gemini-drafted pattern auto-approves when enabled")
    finally:
        orchestrator.score_candidate = orig_score
        llm_gemini.is_available = orig_available
        llm_gemini.render = orig_render
        _restore_settings(before)
        _cleanup([fp])


def test_perfect_zero_fp_rate_pattern_still_auto_approves():
    """A measured expected_fp_rate of exactly 0.0 (the best possible score,
    not a missing one) must still clear the max-fp-rate threshold and
    auto-approve -- regression test for the `0.0 or 100` falsy-zero bug."""
    fp = TEST_FP_PREFIX + "perfect-zero-fp"
    _cleanup([fp])
    before = _set_auto_approve_settings(
        auto_approve_enabled=True,
        auto_approve_min_confidence_pct=90,
        auto_approve_max_fp_rate_pct=5,
        auto_approve_max_per_run=3,
    )
    orig_score = orchestrator.score_candidate
    orig_available = llm_gemini.is_available
    orig_render = llm_gemini.render
    orchestrator.score_candidate = _fake_score_perfect
    llm_gemini.is_available = lambda: True
    llm_gemini.render = _fake_gemini_render
    try:
        pattern = {"items": ["path:/rest", "rule:942100"], "fingerprint": fp}
        result = orchestrator.generate_candidates([pattern], provider="gemini")

        assert result["inserted"], result
        rule_id = result["inserted"][0]
        assert result["auto_approved"] == [rule_id], result

        doc = rules_collection().find_one({"rule_id": rule_id})
        assert doc["status"] == RuleStatus.LIVE, doc
        assert doc["auto_approved"] is True, doc
        print("PASS a measured 0.0 expected_fp_rate still auto-approves (not read as unscored)")
    finally:
        orchestrator.score_candidate = orig_score
        llm_gemini.is_available = orig_available
        llm_gemini.render = orig_render
        _restore_settings(before)
        _cleanup([fp])


def test_stub_provider_never_auto_approves_regardless_of_confidence():
    fp = TEST_FP_PREFIX + "stub"
    _cleanup([fp])
    before = _set_auto_approve_settings(
        auto_approve_enabled=True,
        auto_approve_min_confidence_pct=90,
        auto_approve_max_fp_rate_pct=5,
        auto_approve_max_per_run=3,
    )
    orig_score = orchestrator.score_candidate
    orchestrator.score_candidate = _fake_score_high
    try:
        pattern = {"items": ["path:/rest", "rule:942100"], "fingerprint": fp}
        result = orchestrator.generate_candidates([pattern], provider="stub")

        assert result["auto_approved"] == [], result
        rule_id = result["inserted"][0]
        doc = rules_collection().find_one({"rule_id": rule_id})
        assert doc["status"] == RuleStatus.PENDING, doc
        assert doc["auto_approved"] is False, doc
        print("PASS stub provider never auto-approves regardless of confidence")
    finally:
        orchestrator.score_candidate = orig_score
        _restore_settings(before)
        _cleanup([fp])


def test_auto_approve_max_per_run_caps_the_batch():
    fps = [TEST_FP_PREFIX + f"cap-{i}" for i in range(5)]
    _cleanup(fps)
    before = _set_auto_approve_settings(
        auto_approve_enabled=True,
        auto_approve_min_confidence_pct=90,
        auto_approve_max_fp_rate_pct=5,
        auto_approve_max_per_run=3,
    )
    orig_score = orchestrator.score_candidate
    orig_available = llm_gemini.is_available
    orig_render = llm_gemini.render
    orchestrator.score_candidate = _fake_score_high
    llm_gemini.is_available = lambda: True
    llm_gemini.render = _fake_gemini_render
    try:
        patterns = [
            {"items": [f"path:/rest-{i}", "rule:942100"], "fingerprint": fp}
            for i, fp in enumerate(fps)
        ]
        result = orchestrator.generate_candidates(patterns, provider="gemini")

        assert len(result["inserted"]) == 5, result
        assert len(result["auto_approved"]) == 3, result

        live = rules_collection().count_documents(
            {"fingerprint": {"$in": fps}, "status": RuleStatus.LIVE}
        )
        pending = rules_collection().count_documents(
            {"fingerprint": {"$in": fps}, "status": RuleStatus.PENDING}
        )
        assert live == 3, live
        assert pending == 2, pending
        print("PASS auto_approve_max_per_run caps the batch, surplus stays pending")
    finally:
        orchestrator.score_candidate = orig_score
        llm_gemini.is_available = orig_available
        llm_gemini.render = orig_render
        _restore_settings(before)
        _cleanup(fps)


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
