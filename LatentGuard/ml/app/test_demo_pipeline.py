#!/usr/bin/env python3
"""Tests for the Pipeline Demo orchestration endpoint's backend.

Runnable without pytest, matching the style of ml/app/rulegen/test_scoring.py:

    docker exec latentguard-ml python -m app.test_demo_pipeline

These tests monkeypatch the narrow things needed to force each failure
scenario (an unreachable proxy, an empty mining result, no matching
incident) rather than spinning up real containers for the negative cases.
"""
from __future__ import annotations

import json
import sys

from bson import ObjectId

from . import demo_pipeline


def test_run_demo_pipeline_reports_partial_failure_when_proxy_unreachable(monkeypatch=None):
    """A genuinely unreachable PROXY_BASE must exercise the real _send()/
    httpx error-handling path (not a stubbed-out _send that skips it) --
    the pipeline must still return a full result with a named error, no
    exception propagating out."""
    orig_base = demo_pipeline.PROXY_BASE
    orig_mine = demo_pipeline.mine_patterns
    try:
        # Port 1 is reserved/unused -- connection refused, fails fast.
        demo_pipeline.PROXY_BASE = "http://127.0.0.1:1"
        # Mining still runs (over whatever is already in the audit log), but
        # since the burst never actually landed, there's nothing fresh for
        # it to find -- force an empty result so this test only exercises
        # the proxy-unreachable path, not real mining luck.
        demo_pipeline.mine_patterns = lambda *a, **kw: {"ok": True, "transactions": 0, "patterns": []}

        result = demo_pipeline.run_demo_pipeline()

        assert result["classic_attack"] is None, result
        assert result["novel_attacks"] == [], result
        assert any("proxy" in e.lower() or "unreachable" in e.lower() or "classic" in e.lower()
                    for e in result["errors"]), result["errors"]
        print("PASS proxy-unreachable (real connection failure) reports partial failure, no exception")
    finally:
        demo_pipeline.PROXY_BASE = orig_base
        demo_pipeline.mine_patterns = orig_mine


def test_run_demo_pipeline_survives_mining_raising_an_exception():
    """mine_patterns() itself raising (e.g. a Mongo hiccup) must not crash
    the whole endpoint -- the stages already captured (classic/novel
    attacks) must still come back, with mining/candidate/incident reported
    as a named error instead of a 500."""
    orig_send = demo_pipeline._send
    orig_mine = demo_pipeline.mine_patterns
    try:
        fake_row = {"request_id": "r1", "final_action": "block", "ml_action": "block",
                    "source_ip": "9.9.9.9", "rule_hits": [], "path": "/x"}
        demo_pipeline._send = lambda *a, **kw: dict(fake_row)

        def _boom(*_a, **_kw):
            raise RuntimeError("mongo hiccup")
        demo_pipeline.mine_patterns = _boom

        result = demo_pipeline.run_demo_pipeline()

        assert result["classic_attack"] is not None, result
        assert result["novel_attacks"], result
        assert result["candidate"] is None, result
        assert any("mining" in e.lower() for e in result["errors"]), result["errors"]
        print("PASS mine_patterns() raising is caught, reported, doesn't crash the endpoint")
    finally:
        demo_pipeline._send = orig_send
        demo_pipeline.mine_patterns = orig_mine


def test_run_demo_pipeline_reports_zero_patterns_found(monkeypatch=None):
    """mine_patterns finding nothing must leave candidate=None with a named
    error, not a silently-empty candidate the frontend would render as
    broken rather than explained."""
    orig_send = demo_pipeline._send
    orig_mine = demo_pipeline.mine_patterns
    try:
        fake_row = {"request_id": "r1", "final_action": "block", "ml_action": "block"}
        demo_pipeline._send = lambda *a, **kw: dict(fake_row)
        demo_pipeline.mine_patterns = lambda *a, **kw: {"ok": True, "transactions": 5, "patterns": []}

        result = demo_pipeline.run_demo_pipeline()

        assert result["candidate"] is None, result
        assert any("pattern" in e.lower() for e in result["errors"]), result["errors"]
        print("PASS zero-patterns reports named error, candidate stays None")
    finally:
        demo_pipeline._send = orig_send
        demo_pipeline.mine_patterns = orig_mine


def test_run_demo_pipeline_reports_no_matching_incident(monkeypatch=None):
    """build_incidents finding nothing for this run's IP must leave
    incident=None with a named error, independent of whether mining and
    drafting succeeded."""
    orig_send = demo_pipeline._send
    orig_mine = demo_pipeline.mine_patterns
    orig_generate = demo_pipeline.generate_candidates
    orig_build_incidents = demo_pipeline.build_incidents
    try:
        fake_row = {"request_id": "r1", "final_action": "block", "ml_action": "block",
                    "source_ip": "9.9.9.9", "rule_hits": [], "path": "/x"}
        demo_pipeline._send = lambda *a, **kw: dict(fake_row)
        demo_pipeline.mine_patterns = lambda *a, **kw: {
            "ok": True, "transactions": 5,
            "patterns": [{"items": ["path:/x"], "fingerprint": "path:/x", "support": 1.0,
                          "support_count": 5, "length": 1, "sample_request_ids": ["r1"]}],
        }
        demo_pipeline.generate_candidates = lambda *a, **kw: {
            "ok": True, "inserted": [2000999], "refreshed": [], "skipped": [],
        }
        demo_pipeline.get_rule = lambda rid: {
            "_id": "x", "rule_id": rid, "fingerprint": "path:/x", "status": "pending",
        }
        demo_pipeline.build_incidents = lambda *a, **kw: []  # nothing matches

        result = demo_pipeline.run_demo_pipeline()

        assert result["incident"] is None, result
        assert any("incident" in e.lower() for e in result["errors"]), result["errors"]
        print("PASS no-matching-incident reports named error, incident stays None")
    finally:
        demo_pipeline._send = orig_send
        demo_pipeline.mine_patterns = orig_mine
        demo_pipeline.generate_candidates = orig_generate
        demo_pipeline.build_incidents = orig_build_incidents


def test_run_demo_pipeline_result_is_json_serializable_with_a_real_candidate_doc():
    """Regression test: store.get_rule() returns the raw Mongo document,
    whose _id is a bson.ObjectId -- FastAPI/pydantic cannot serialize that
    to JSON. The candidate stage must come back JSON-safe."""
    orig_send = demo_pipeline._send
    orig_mine = demo_pipeline.mine_patterns
    orig_generate = demo_pipeline.generate_candidates
    orig_get_rule = demo_pipeline.get_rule
    orig_build_incidents = demo_pipeline.build_incidents
    try:
        fake_row = {"request_id": "r1", "final_action": "block", "ml_action": "block",
                    "source_ip": "9.9.9.9", "rule_hits": [], "path": "/x"}
        demo_pipeline._send = lambda *a, **kw: dict(fake_row)
        demo_pipeline.mine_patterns = lambda *a, **kw: {
            "ok": True, "transactions": 5,
            "patterns": [{"items": ["path:/x"], "fingerprint": "path:/x", "support": 1.0,
                          "support_count": 5, "length": 1, "sample_request_ids": ["r1"]}],
        }
        demo_pipeline.generate_candidates = lambda *a, **kw: {
            "ok": True, "inserted": [2000999], "refreshed": [], "skipped": [],
        }
        # The real shape store.get_rule() returns: includes a raw ObjectId _id,
        # exactly like a real Mongo find_one() with no projection.
        demo_pipeline.get_rule = lambda rid: {
            "_id": ObjectId(), "rule_id": rid, "fingerprint": "path:/x",
            "message": "test", "status": "pending",
        }
        demo_pipeline.build_incidents = lambda *a, **kw: []

        result = demo_pipeline.run_demo_pipeline()

        assert result["candidate"] is not None, result
        try:
            json.dumps(result["candidate"])
        except TypeError as exc:
            raise AssertionError(f"candidate is not JSON-serializable: {exc}") from exc
        print("PASS candidate doc with a raw ObjectId _id is returned JSON-serializable")
    finally:
        demo_pipeline._send = orig_send
        demo_pipeline.mine_patterns = orig_mine
        demo_pipeline.generate_candidates = orig_generate
        demo_pipeline.get_rule = orig_get_rule
        demo_pipeline.build_incidents = orig_build_incidents


def test_run_demo_pipeline_picks_the_pattern_matching_this_runs_own_burst():
    """mine_patterns() can return multiple patterns (old traffic still
    inside its lookback window, plus this run's own burst). The candidate
    returned must come from the pattern that actually overlaps this run's
    novel-attack item-set, not blindly the first pattern in the list."""
    orig_send = demo_pipeline._send
    orig_mine = demo_pipeline.mine_patterns
    orig_generate = demo_pipeline.generate_candidates
    orig_get_rule = demo_pipeline.get_rule
    orig_build_incidents = demo_pipeline.build_incidents
    try:
        novel_row = {"request_id": "r-novel", "final_action": "block", "ml_action": "block",
                     "rule_action": "allow", "source_ip": "9.9.9.9", "rule_hits": [],
                     "path": "/rest/products/search"}
        demo_pipeline._send = lambda *a, **kw: dict(novel_row)

        unrelated_pattern = {"items": ["path:/login", "rule:941100"],
                              "fingerprint": "unrelated-fp", "support": 0.9,
                              "support_count": 50, "length": 2, "sample_request_ids": ["old1"]}
        matching_pattern = {"items": ["path:/rest"], "fingerprint": "matching-fp",
                             "support": 0.5, "support_count": 10, "length": 1,
                             "sample_request_ids": ["r-novel"]}
        demo_pipeline.mine_patterns = lambda *a, **kw: {
            "ok": True, "transactions": 60,
            "patterns": [unrelated_pattern, matching_pattern],
        }

        seen_patterns = []

        def _fake_generate(patterns, **kw):
            seen_patterns.append(patterns)
            fp = patterns[0]["fingerprint"]
            rid = 3000001 if fp == "matching-fp" else 3000002
            return {"ok": True, "inserted": [rid], "refreshed": [], "skipped": []}
        demo_pipeline.generate_candidates = _fake_generate

        demo_pipeline.get_rule = lambda rid: {
            "_id": "x", "rule_id": rid,
            "fingerprint": "matching-fp" if rid == 3000001 else "unrelated-fp",
            "status": "pending",
        }
        demo_pipeline.build_incidents = lambda *a, **kw: []

        result = demo_pipeline.run_demo_pipeline()

        assert result["candidate"] is not None, result
        assert result["candidate"]["fingerprint"] == "matching-fp", result["candidate"]
        # Only the matched pattern was ever sent to generate_candidates --
        # proves the selection happens before drafting, not just at readback.
        assert all(p[0]["fingerprint"] == "matching-fp" for p in seen_patterns), seen_patterns
        print("PASS candidate matches this run's own burst, not just patterns[0]")
    finally:
        demo_pipeline._send = orig_send
        demo_pipeline.mine_patterns = orig_mine
        demo_pipeline.generate_candidates = orig_generate
        demo_pipeline.get_rule = orig_get_rule
        demo_pipeline.build_incidents = orig_build_incidents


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
