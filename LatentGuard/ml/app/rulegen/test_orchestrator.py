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


def test_allow_auto_approve_false_blocks_auto_approval_even_when_otherwise_eligible():
    """Pipeline Demo (and any future caller that must never promote rules
    unattended) needs a way to opt a single generate_candidates() call out
    of auto-approve entirely, independent of the operator's global
    auto_approve_enabled setting. A candidate that would otherwise clear
    every threshold must stay pending when allow_auto_approve=False."""
    fp = TEST_FP_PREFIX + "no-auto-approve-opt-out"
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
        result = orchestrator.generate_candidates(
            [pattern], provider="gemini", allow_auto_approve=False
        )

        assert result["inserted"], result
        rule_id = result["inserted"][0]
        assert result["auto_approved"] == [], result

        doc = rules_collection().find_one({"rule_id": rule_id})
        assert doc["status"] == RuleStatus.PENDING, doc
        assert doc["auto_approved"] is False, doc
        print("PASS allow_auto_approve=False blocks auto-approval even when otherwise eligible")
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


# --------------------------------------------------------------------------
# Auto-approve hardening: the gate must score only deployable items (Part A)
# and must structurally validate the LLM's rule text (Part B).
# --------------------------------------------------------------------------

_AA_ON = dict(
    auto_approve_enabled=True,
    auto_approve_min_confidence_pct=90,
    auto_approve_max_fp_rate_pct=5,
    auto_approve_max_per_run=3,
)


def _fake_score_inflated_by_rule_items(_collection, items, **_kwargs) -> dict:
    """Item-dependent scorer modelling the real bug: with a `rule:` item in
    the itemset the pattern looks perfect (CRS already caught every match by
    construction); without it -- i.e. what the deployed SecRule actually
    matches -- most of the traffic is legitimate and currently allowed."""
    items = list(items)
    has_rule = any(i.startswith("rule:") for i in items)
    base = _fake_score_perfect()
    if not has_rule:
        base.update({"confidence": 0.40, "expected_fp_rate": 0.60,
                     "scored_matched": 500})
    return base


def _chained_rule(rule_id: int, *, head_action: str = "deny,status:403",
                  id_directive: str | None = None, prefix: str = "") -> str:
    id_part = id_directive if id_directive is not None else f"id:{rule_id},"
    return (
        prefix
        + "# Mined items: path:/login, method:POST\n"
        + 'SecRule REQUEST_URI "@beginsWith /login" \\\n'
        + f'    "{id_part}phase:2,{head_action},severity:\'CRITICAL\',\\\n'
        + "     msg:'LG mined: path:/login AND method:POST',\\\n"
        + "     tag:'lg/mined',tag:'lg/llm',chain\"\n"
        + '    SecRule REQUEST_METHOD "@streq POST" \\\n'
        + '        "t:none"\n'
    )


def _run_gemini_case(fp, items, *, score, render_fn):
    """Run one gemini-provider generate_candidates() with auto-approve on.
    Returns (result, doc)."""
    _cleanup([fp])
    before = _set_auto_approve_settings(**_AA_ON)
    orig_score = orchestrator.score_candidate
    orig_available = llm_gemini.is_available
    orig_render = llm_gemini.render
    orchestrator.score_candidate = score
    llm_gemini.is_available = lambda: True
    llm_gemini.render = render_fn
    try:
        result = orchestrator.generate_candidates(
            [{"items": items, "fingerprint": fp}], provider="gemini"
        )
        doc = None
        if result["inserted"]:
            doc = rules_collection().find_one({"rule_id": result["inserted"][0]})
        return result, doc
    finally:
        orchestrator.score_candidate = orig_score
        llm_gemini.is_available = orig_available
        llm_gemini.render = orig_render
        _restore_settings(before)
        _cleanup([fp])


def _assert_queued_not_auto(result, doc):
    assert result["inserted"], result
    assert result["auto_approved"] == [], result
    assert doc is not None, "candidate must still be inserted for human review"
    assert doc["status"] == RuleStatus.PENDING, doc["status"]
    assert doc["auto_approved"] is False, doc


def test_rule_item_inflated_score_does_not_auto_approve():
    """path:/login + method:POST + rule:942100 scores 100%/0% on the full
    itemset, but the deployed rule only encodes path+method -- scored on
    those it is 40%/60%, so the auto-approve gate must refuse it."""
    def render(items, rule_id):
        return _chained_rule(rule_id), "LG mined: login", "explained"

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "inflated-rule-item",
        ["path:/login", "method:POST", "rule:942100"],
        score=_fake_score_inflated_by_rule_items,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    # The human-facing Sure/Risk numbers are untouched: still the full-itemset
    # score the dashboard has always shown.
    assert doc["scoring"]["confidence"] == 1.0, doc["scoring"]
    assert doc["scoring"]["expected_fp_rate"] == 0.0, doc["scoring"]
    print("PASS rule:-item-inflated score does not auto-approve; displayed score unchanged")


def test_only_non_deployable_items_never_auto_approves():
    def render(items, rule_id):
        return _chained_rule(rule_id), "LG mined: x", "explained"

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "non-deployable-only",
        ["rule:942100", "ae:high", "outlier:high"],
        score=_fake_score_perfect,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    print("PASS pattern with only rule:/ae:/outlier: items is ineligible for auto-approve")


def test_secruleengine_off_response_is_not_auto_approved():
    def render(items, rule_id):
        return _chained_rule(rule_id, prefix="SecRuleEngine Off\n"), "LG mined: x", "e"

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "engine-off",
        ["path:/login", "method:POST"],
        score=_fake_score_perfect,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    assert "SecRuleEngine Off" in doc["rule_text"], "manual-review row keeps the text as drafted"
    print("PASS SecRuleEngine Off response is queued for review, not auto-approved")


def test_pass_instead_of_deny_is_not_auto_approved():
    def render(items, rule_id):
        return _chained_rule(rule_id, head_action="pass,nolog"), "LG mined: x", "e"

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "pass-action",
        ["path:/login", "method:POST"],
        score=_fake_score_perfect,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    print("PASS rule using pass instead of deny is not auto-approved")


def test_mismatched_id_is_not_auto_approved():
    def render(items, rule_id):
        return (_chained_rule(rule_id, id_directive="id:942100,"),
                "LG mined: x", "e")

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "wrong-id",
        ["path:/login", "method:POST"],
        score=_fake_score_perfect,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    print("PASS rule with an invented id is not auto-approved")


def test_missing_id_is_not_auto_approved():
    def render(items, rule_id):
        return _chained_rule(rule_id, id_directive=""), "LG mined: x", "e"

    result, doc = _run_gemini_case(
        TEST_FP_PREFIX + "no-id",
        ["path:/login", "method:POST"],
        score=_fake_score_perfect,
        render_fn=render,
    )
    _assert_queued_not_auto(result, doc)
    print("PASS rule with no id directive is not auto-approved")


def test_well_formed_deployable_candidate_still_auto_approves():
    """Positive control: deployable items only, valid chained SecRule with
    deny and the allocated id -> still auto-approves."""
    def render(items, rule_id):
        return _chained_rule(rule_id), "LG mined: login", "explained"

    fp = TEST_FP_PREFIX + "well-formed"
    _cleanup([fp])
    before = _set_auto_approve_settings(**_AA_ON)
    orig_score = orchestrator.score_candidate
    orig_available = llm_gemini.is_available
    orig_render = llm_gemini.render
    orchestrator.score_candidate = _fake_score_perfect
    llm_gemini.is_available = lambda: True
    llm_gemini.render = render
    try:
        result = orchestrator.generate_candidates(
            [{"items": ["path:/login", "method:POST"], "fingerprint": fp}],
            provider="gemini",
        )
        assert result["inserted"], result
        rule_id = result["inserted"][0]
        assert result["auto_approved"] == [rule_id], result
        doc = rules_collection().find_one({"rule_id": rule_id})
        assert doc["status"] == RuleStatus.LIVE, doc
        assert f"id:{rule_id}," in doc["rule_text"], doc["rule_text"]
        print("PASS well-formed deployable high-confidence candidate still auto-approves")
    finally:
        orchestrator.score_candidate = orig_score
        llm_gemini.is_available = orig_available
        llm_gemini.render = orig_render
        _restore_settings(before)
        _cleanup([fp])


def test_deployable_items_helper():
    got = orchestrator._deployable_items(
        ["path:/login", "rule:942100", "ae:high", "outlier:high",
         "method:POST", "ip/24:10.0.0", "body:present", "body:absent", "junk"]
    )
    assert got == ["path:/login", "method:POST", "ip/24:10.0.0", "body:present"], got
    assert orchestrator._deployable_items(["rule:1", "ae:high"]) == []
    print("PASS _deployable_items keeps only items that become SecRule conditions")


def test_rule_text_validator_unit_cases():
    v = orchestrator.auto_approve_rule_text_problem
    rid = 2000123
    good = _chained_rule(rid)
    assert v(good, rid) is None, v(good, rid)

    bad = {
        "engine off": "SecRuleEngine Off\n" + good,
        "engine off lower": "secruleengine off\n" + good,
        "remove by id": good + "SecRuleRemoveById 942100\n",
        "remove by tag": good + "SecRuleRemoveByTag attack-sqli\n",
        "remove by msg": good + "SecRuleRemoveByMsg foo\n",
        "secaction": good + 'SecAction "id:2000124,phase:1,pass"\n',
        "include": "Include /etc/passwd\n" + good,
        "other Sec directive": "SecDefaultAction \"phase:2,pass\"\n" + good,
        "update action": good + 'SecRuleUpdateActionById 942100 "pass"\n',
        "ctl": good.replace("tag:'lg/llm'", "tag:'lg/llm',ctl:ruleEngine=Off"),
        "pass": _chained_rule(rid, head_action="pass"),
        "allow": _chained_rule(rid, head_action="allow"),
        "allow:phase": _chained_rule(rid, head_action="allow:phase"),
        "deny plus pass": _chained_rule(rid, head_action="deny,status:403,pass"),
        "no deny": _chained_rule(rid, head_action="block"),
        "no id": _chained_rule(rid, id_directive=""),
        "wrong id": _chained_rule(rid, id_directive="id:942100,"),
        "two ids": good.replace('"t:none"', '"id:2000999,t:none"'),
        "same id twice": good.replace('"t:none"', f'"id:{rid},t:none"'),
        "no SecRule": "# just a comment\n",
        "empty": "",
    }
    for name, text in bad.items():
        assert v(text, rid) is not None, f"{name!r} must be rejected"
    # Substring-only lookalikes must NOT trip the directive check.
    assert v(good.replace("lg/llm", "lg/passive-allowance-SecActionable"), rid) is None
    print(f"PASS rule-text validator: accepts well-formed, rejects {len(bad)} unsafe variants")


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
