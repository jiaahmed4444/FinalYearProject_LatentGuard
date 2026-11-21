#!/usr/bin/env python3
"""Tests for the FP-Growth miner's per-pattern sample request.

Runnable without pytest, matching the style of ml/app/rulegen/test_scoring.py:

    docker exec latentguard-ml python -m app.mining.test_miner
"""
from __future__ import annotations

import sys

from .miner import MinerConfig, mine_patterns


def _row(path, method="GET", rule_hits=(), request_id="req-1",
         canonical_path=None, canonical_query="", ip="172.18.0.5", ae=0.0):
    """One audit doc, shaped the way record_to_items()/_load_transactions()
    expect -- mirrors test_scoring.py's _row() helper."""
    doc = {
        "request_id": request_id,
        "path": path,
        "method": method,
        "rule_hits": list(rule_hits),
        "final_action": "block",
        "source_ip": ip,
        "canonical_body": "",
        "ml_anomaly_score": ae,
        "ml_outlier_score": 0.0,
        "canonical_query": canonical_query,
    }
    if canonical_path is not None:
        doc["canonical_path"] = canonical_path
    return doc


class _FakeCursor:
    def __init__(self, docs):
        self._docs = list(docs)

    def sort(self, *_args, **_kwargs):
        return self

    def limit(self, *_args, **_kwargs):
        return self

    def __iter__(self):
        return iter(self._docs)


class _FakeCollection:
    def __init__(self, docs):
        self._docs = docs

    def find(self, _query, _projection):
        return _FakeCursor(self._docs)


def test_pattern_sample_includes_query_string():
    """A pattern's sample dict carries the matching transaction's query string."""
    rows = [
        _row("/rest", rule_hits=[942100], request_id="req-sqli-1",
             canonical_query="q=1=1--"),
        _row("/rest", rule_hits=[942100], request_id="req-sqli-2",
             canonical_query="q=1=1--"),
        _row("/rest", rule_hits=[942100], request_id="req-sqli-3",
             canonical_query="q=1=1--"),
        _row("/rest", rule_hits=[942100], request_id="req-sqli-4",
             canonical_query="q=1=1--"),
    ]
    collection = _FakeCollection(rows)
    out = mine_patterns(collection, MinerConfig(min_support=0.5, min_itemset_len=2))

    assert out["ok"], out
    assert out["patterns"], "expected at least one pattern"
    pat = out["patterns"][0]
    assert pat["sample"] is not None, pat
    assert pat["sample"]["query"] == "q=1=1--", pat
    assert pat["sample"]["method"] == "GET", pat
    assert pat["sample"]["path"] == "/rest", pat
    assert pat["sample"]["request_id"] in ("req-sqli-1", "req-sqli-2",
                                            "req-sqli-3", "req-sqli-4"), pat
    print("PASS pattern sample carries the query string")


def test_pattern_with_no_matching_transaction_has_null_sample():
    """An itemset that cannot occur given the fixture data -> sample is None,
    not a crash. We exercise the sample-lookup helper directly against an
    itemset that simply isn't present in the loaded transactions."""
    from .miner import _load_transactions, _sample_for_itemset

    rows = [
        _row("/rest", rule_hits=[942100], request_id="req-1",
             canonical_query="q=1=1--"),
    ]
    collection = _FakeCollection(rows)
    transactions, request_ids, details = _load_transactions(collection, MinerConfig())

    missing_itemset = {"path:/nope", "rule:999999"}
    sample = _sample_for_itemset(missing_itemset, transactions, request_ids, details)
    assert sample is None, sample
    print("PASS no matching transaction -> sample is None")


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
