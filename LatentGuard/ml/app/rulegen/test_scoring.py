#!/usr/bin/env python3
"""Tests for candidate-rule scoring (confidence / expected FP rate / severity).

Runnable without pytest, matching the style of ml/app/test_scoring.py:

    docker exec latentguard-ml python -m app.rulegen.test_scoring

The audit rows below are hand-built so every percentage is checkable by
eye -- that is the whole point. If a number here drifts, the scoring
maths changed.
"""
from __future__ import annotations

import sys

from .scoring import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    severity_for_items,
    tally_pattern,
)


def _row(path, method="GET", rule_hits=(), action="block", ip="172.18.0.5", ae=0.0):
    """One audit doc, shaped the way record_to_items() expects it."""
    return {
        "path": path,
        "method": method,
        "rule_hits": list(rule_hits),
        "final_action": action,
        "source_ip": ip,
        "ml_anomaly_score": ae,
        "ml_outlier_score": 0.0,
    }


# --------------------------------------------------------------------------
# tally_pattern: confidence + expected FP rate
# --------------------------------------------------------------------------

def test_all_matching_rows_blocked_is_full_confidence():
    """4 matching rows, all already blocked -> 100% sure, 0% FP risk."""
    rows = [_row("/rest", rule_hits=[942100]) for _ in range(4)]
    out = tally_pattern(rows, {"path:/rest", "rule:942100"})

    assert out["matched"] == 4, out
    assert out["blocked"] == 4, out
    assert out["allowed"] == 0, out
    assert out["confidence"] == 1.0, out
    assert out["expected_fp_rate"] == 0.0, out
    print("PASS all-blocked -> confidence 1.0 / fp 0.0")


def test_mixed_rows_split_confidence_and_fp():
    """3 blocked + 1 allowed out of 4 matches -> 75% sure, 25% FP risk."""
    rows = [
        _row("/rest", rule_hits=[942100], action="block"),
        _row("/rest", rule_hits=[942100], action="block"),
        _row("/rest", rule_hits=[942100], action="block"),
        _row("/rest", rule_hits=[942100], action="allow"),
    ]
    out = tally_pattern(rows, {"path:/rest", "rule:942100"})

    assert out["matched"] == 4, out
    assert out["blocked"] == 3, out
    assert out["allowed"] == 1, out
    assert out["confidence"] == 0.75, out
    assert out["expected_fp_rate"] == 0.25, out
    print("PASS 3/1 split -> confidence 0.75 / fp 0.25")


def test_non_matching_rows_are_ignored():
    """Rows that lack an item of the pattern must not be counted at all."""
    rows = [
        _row("/rest", rule_hits=[942100], action="block"),   # matches
        _row("/assets", rule_hits=[942100], action="allow"),  # wrong path
        _row("/rest", rule_hits=[920280], action="allow"),    # wrong rule
    ]
    out = tally_pattern(rows, {"path:/rest", "rule:942100"})

    assert out["scanned"] == 3, out
    assert out["matched"] == 1, out
    assert out["confidence"] == 1.0, out
    print("PASS non-matching rows excluded from the ratio")


def test_superset_rows_still_match():
    """A row carrying EXTRA items still matches -- itemset is a subset test.

    This mirrors the preview endpoint's predicate exactly; if the two ever
    disagree, a rule would preview differently from how it scores.
    """
    rows = [_row("/rest", method="POST", rule_hits=[942100, 920280], ae=0.9)]
    out = tally_pattern(rows, {"path:/rest", "rule:942100"})

    assert out["matched"] == 1, out
    print("PASS superset row matches (subset predicate)")


def test_no_matches_returns_none_not_zero():
    """Zero matches must NOT report 0% confidence -- that reads as 'certainly
    bad' on the dashboard. Unknown is unknown."""
    rows = [_row("/assets", rule_hits=[920280])]
    out = tally_pattern(rows, {"path:/admin", "rule:942100"})

    assert out["matched"] == 0, out
    assert out["confidence"] is None, out
    assert out["expected_fp_rate"] is None, out
    print("PASS zero matches -> None, not 0.0")


def test_empty_itemset_scores_nothing():
    """An empty pattern would match every row; refuse to score it."""
    out = tally_pattern([_row("/rest")], set())

    assert out["matched"] == 0, out
    assert out["confidence"] is None, out
    print("PASS empty itemset refuses to score")


# --------------------------------------------------------------------------
# severity_for_items: the CRS FAMILY FALLBACK table
#
# These pass severity_map={} on purpose. That is the degraded path used when
# the rule .conf files are not mounted. The real severities -- which come from
# those files and OVERRIDE this table -- are covered in test_rule_severity.py.
# Asserting the table's guesses against live conf files would be asserting
# that our guess matches OWASP's, which is not something we control.
# --------------------------------------------------------------------------

def test_fallback_sqli_family_is_critical():
    sev, src = severity_for_items({"path:/rest", "rule:942100"}, severity_map={})
    assert sev == SEVERITY_CRITICAL, (sev, src)
    assert src == 942100, (sev, src)
    print("PASS fallback: 942xxx (SQLi) -> CRITICAL")


def test_fallback_xss_family_is_high():
    sev, src = severity_for_items({"rule:941110"}, severity_map={})
    assert sev == SEVERITY_HIGH, (sev, src)
    print("PASS fallback: 941xxx (XSS) -> HIGH")


def test_fallback_protocol_family_is_medium():
    sev, src = severity_for_items({"rule:920280"}, severity_map={})
    assert sev == SEVERITY_MEDIUM, (sev, src)
    print("PASS fallback: 920xxx (protocol) -> MEDIUM")


def test_fallback_worst_family_wins_when_several_fired():
    """A pattern carrying both a protocol hit and a SQLi hit is a SQLi rule."""
    sev, src = severity_for_items(
        {"rule:920280", "rule:942100", "rule:941110"}, severity_map={}
    )
    assert sev == SEVERITY_CRITICAL, (sev, src)
    assert src == 942100, (sev, src)
    print("PASS fallback: worst-of wins across several CRS families")


def test_pattern_with_no_rule_item_is_medium_with_no_source():
    """Nothing to derive a severity from -> MEDIUM, and say so by returning
    no deciding rule, so the UI can explain WHY it is MEDIUM."""
    sev, src = severity_for_items({"path:/rest", "ae:high"}, severity_map={})
    assert sev == SEVERITY_MEDIUM, (sev, src)
    assert src is None, (sev, src)
    print("PASS no rule item -> MEDIUM with no deciding rule")


def test_conf_map_overrides_the_family_table():
    """The whole point of rule_severity.py: a severity declared in the
    operator's .conf wins over our family guess."""
    # 941110 is HIGH in the family table; pretend the conf declares it MEDIUM.
    sev, _ = severity_for_items({"rule:941110"}, severity_map={941110: SEVERITY_MEDIUM})
    assert sev == SEVERITY_MEDIUM, sev
    # And a rule the family table cannot classify at all is resolved by it.
    sev2, src2 = severity_for_items(
        {"rule:1500001"}, severity_map={1500001: SEVERITY_CRITICAL}
    )
    assert sev2 == SEVERITY_CRITICAL, (sev2, src2)
    assert src2 == 1500001, (sev2, src2)
    print("PASS conf-declared severity overrides the family table")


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
