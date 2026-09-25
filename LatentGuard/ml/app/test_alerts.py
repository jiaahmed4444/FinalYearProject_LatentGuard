#!/usr/bin/env python3
"""Tests for incident grouping and attack-technique classification.

    docker exec latentguard-ml python -m app.test_alerts

The Alerts page turns hundreds of audit rows into one readable story. These
cover the two pieces that decide whether that story is right: which technique
a request represents, and where one incident ends and the next begins.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from .alerts import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    build_incidents,
    build_timeline,
    classify_technique,
    severity_for_incident,
)

NOW = datetime(2026, 9, 25, 12, 0, tzinfo=timezone.utc)


def _row(*, path="/rest/user/login", query="", body="", rules=(), action="block",
         ip="203.0.113.47", minutes_ago=0, ae=0.0, would=False):
    return {
        "source_ip": ip,
        "path": path,
        "canonical_query": query,
        "canonical_body": body,
        "rule_hits": list(rules),
        "final_action": action,
        "would_block": would,
        "ml_anomaly_score": ae,
        "timestamp": NOW - timedelta(minutes=minutes_ago),
    }


# --------------------------------------------------------------------------
# classify_technique
# --------------------------------------------------------------------------

def test_classic_sqli_from_payload():
    t = classify_technique(_row(query="q=' OR 1=1--", rules=[942100]))
    assert t["id"] == "sqli", t
    assert "SQL" in t["label"], t
    print("PASS classic SQLi recognised")


def test_encoded_payload_is_its_own_technique():
    """The same attack URL-encoded is a DIFFERENT technique from the
    operator's point of view -- it shows the attacker adapting."""
    plain = classify_technique(_row(query="q=' OR 1=1--", rules=[942100]))
    enc = classify_technique(_row(query="q=%27%20OR%201%3D1--", rules=[942100]))
    assert enc["id"] != plain["id"], (plain, enc)
    assert "encod" in enc["label"].lower(), enc
    print("PASS encoded variant separates from the plain one")


def test_time_based_blind_injection():
    t = classify_technique(_row(query="id=1' AND SLEEP(5)--", rules=[942100]))
    assert t["id"] == "sqli_blind", t
    print("PASS time-based blind injection recognised")


def test_path_traversal():
    t = classify_technique(_row(path="/../../etc/passwd", rules=[930110]))
    assert t["id"] == "traversal", t
    print("PASS path traversal recognised")


def test_shell_metacharacter_beats_a_traversal_target():
    """';cat /etc/passwd' names a traversal target but is command injection.
    The shell metacharacter is the more serious fact and must win."""
    rce = classify_technique(_row(query="q=;cat /etc/passwd", rules=[932130]))
    assert rce["id"] == "rce", rce
    # Plain traversal has no metacharacter and must still be traversal.
    trav = classify_technique(_row(path="/../../etc/passwd", rules=[930110]))
    assert trav["id"] == "traversal", trav
    print("PASS command injection outranks a traversal target")


def test_xss():
    t = classify_technique(_row(query="q=<script>alert(1)</script>", rules=[941110]))
    assert t["id"] == "xss", t
    print("PASS XSS recognised")


def test_rule_id_used_when_payload_is_unrevealing():
    """Body may be truncated or absent; the CRS family still tells us what
    kind of attack fired."""
    t = classify_technique(_row(query="", body="", rules=[932130]))
    assert t["id"] == "rce", t
    print("PASS falls back to the CRS family when the payload says nothing")


def test_sqli_variants_from_the_real_battery():
    """Payloads taken from the project's own attack battery. These were
    landing as 'Automated scanner' because CRS 913 fired and the payload
    regex missed the double-quoted and comparison forms."""
    for payload in ('q=" or "1"="1',
                    "id=1 and 1=1",
                    "q=' union select null,null,null--",
                    "id=1 or exists(select * from users)",
                    "q=0x27 or '1'='1",
                    "id=1' and select * from information_schema.tables--"):
        t = classify_technique(_row(query=payload, rules=[913100]))
        assert t["id"] in ("sqli", "sqli_encoded"), (payload, t)
    print("PASS real battery SQLi variants classify as SQL injection")


def test_payload_beats_a_scanner_rule():
    """CRS scanner-detection fires on the user-agent while the payload says
    SQL injection. The payload is the more useful answer for an operator."""
    t = classify_technique(_row(query="q=' or 1=1--", rules=[913100, 942100]))
    assert t["id"] == "sqli", t
    print("PASS payload wins over a scanner-detection rule")


def test_unknown_traffic_is_labelled_not_guessed():
    t = classify_technique(_row(query="search=juice", rules=[]))
    assert t["id"] == "other", t
    print("PASS unclassifiable traffic is 'other', not a guess")


# --------------------------------------------------------------------------
# build_incidents
# --------------------------------------------------------------------------

def test_requests_from_one_ip_group_into_one_incident():
    rows = [_row(minutes_ago=m, rules=[942100], query="q=' OR 1=1--") for m in range(5)]
    incidents = build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=3)

    assert len(incidents) == 1, incidents
    inc = incidents[0]
    assert inc["source_ip"] == "203.0.113.47"
    assert inc["requests"] == 5
    assert inc["blocked"] == 5
    print("PASS one IP's requests collapse into a single incident")


def test_separate_ips_are_separate_incidents():
    rows = [_row(ip="203.0.113.47", minutes_ago=1, rules=[942100]),
            _row(ip="198.51.100.12", minutes_ago=1, rules=[942100])]
    incidents = build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=1)
    assert len(incidents) == 2, incidents
    print("PASS different sources stay separate")


def test_quiet_gap_closes_an_incident():
    """A burst now and a burst an hour ago are two events, not one long one."""
    rows = [_row(minutes_ago=m, rules=[942100]) for m in (0, 1, 2)]
    rows += [_row(minutes_ago=m, rules=[942100]) for m in (60, 61, 62)]
    incidents = build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=1)
    assert len(incidents) == 2, [(i["requests"], i["active"]) for i in incidents]
    print("PASS a quiet gap splits one source into two incidents")


def test_below_threshold_is_not_an_incident():
    """Two blocked requests is a person fat-fingering a URL, not an attack."""
    rows = [_row(minutes_ago=0, rules=[942100]), _row(minutes_ago=1, rules=[942100])]
    assert build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=25) == []
    print("PASS traffic under the threshold raises nothing")


def test_active_flag_tracks_recent_traffic():
    recent = [_row(minutes_ago=m, rules=[942100]) for m in range(4)]
    stale = [_row(minutes_ago=m, rules=[942100]) for m in (40, 41, 42, 43)]

    assert build_incidents(recent, now=NOW, idle_minutes=10, burst_threshold=2)[0]["active"] is True
    assert build_incidents(stale, now=NOW, idle_minutes=10, burst_threshold=2)[0]["active"] is False
    print("PASS active vs finished decided by the idle window")


def test_allowed_requests_are_counted_separately():
    """The requests that got THROUGH are the most important number on the
    page; they must never be lumped in with the blocks."""
    rows = [_row(minutes_ago=0, rules=[942100]) for _ in range(8)]
    rows += [_row(minutes_ago=0, rules=[942100], action="allow") for _ in range(3)]
    inc = build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=2)[0]

    assert inc["requests"] == 11, inc
    assert inc["blocked"] == 8, inc
    assert inc["allowed"] == 3, inc
    print("PASS requests that got through are counted on their own")


def test_techniques_counted_per_incident():
    rows = [_row(minutes_ago=3, query="q=' OR 1=1--", rules=[942100]) for _ in range(4)]
    rows += [_row(minutes_ago=1, path="/../../etc/passwd", rules=[930110]) for _ in range(4)]
    inc = build_incidents(rows, now=NOW, idle_minutes=10, burst_threshold=2)[0]

    assert inc["technique_count"] == 2, inc
    print("PASS distinct techniques counted per incident")


# --------------------------------------------------------------------------
# build_timeline
# --------------------------------------------------------------------------

def test_timeline_is_ordered_oldest_first():
    rows = [_row(minutes_ago=4, query="q=' OR 1=1--", rules=[942100]),
            _row(minutes_ago=1, path="/../../etc/passwd", rules=[930110])]
    steps = build_timeline(rows, rule_events=[])
    assert len(steps) == 2, steps
    assert steps[0]["technique"]["id"] == "sqli", steps
    assert steps[1]["technique"]["id"] == "traversal", steps
    print("PASS timeline reads oldest to newest")


def test_timeline_step_reports_what_the_defence_did():
    rows = [_row(minutes_ago=2, query="q=1' AND SLEEP(5)--", rules=[942100]) for _ in range(9)]
    rows += [_row(minutes_ago=2, query="q=1' AND SLEEP(5)--", rules=[942100], action="allow")
             for _ in range(2)]
    step = build_timeline(rows, rule_events=[])[0]

    assert step["requests"] == 11, step
    assert step["blocked"] == 9, step
    assert step["allowed"] == 2, step
    print("PASS each step reports blocked vs got-through")


def test_learning_events_are_threaded_in_by_time():
    """The mined rule is the point of the page -- it has to appear between
    the steps it was learned from, not bolted on the end."""
    rows = [_row(minutes_ago=5, query="q=' OR 1=1--", rules=[942100]),
            _row(minutes_ago=1, path="/../../etc/passwd", rules=[930110])]
    events = [{"kind": "rule_mined", "rule_id": 2000091,
               "at": NOW - timedelta(minutes=3), "detail": "drafted"}]
    steps = build_timeline(rows, rule_events=events)

    kinds = [s["kind"] for s in steps]
    assert kinds == ["attack", "learn", "attack"], kinds
    print("PASS learning events sit between the attack steps in time order")


def test_interleaved_techniques_still_collapse():
    """Real attacks interleave -- a scanner fires SQLi, XSS and traversal in
    the same second. Matching only the previous step gave one step per
    request; the timeline must show phases, not a transcript."""
    rows = []
    for i in range(30):
        rows.append(_row(minutes_ago=5, query="q=' OR 1=1--", rules=[942100]))
        rows.append(_row(minutes_ago=5, query="q=<script>alert(1)</script>", rules=[941110]))

    steps = build_timeline(rows, rule_events=[])
    assert len(steps) == 2, f"expected 2 phases, got {len(steps)}"
    assert {s["technique"]["id"] for s in steps} == {"sqli", "xss"}, steps
    assert sum(s["requests"] for s in steps) == 60, steps
    print("PASS interleaved techniques collapse into one phase each")


def test_returning_to_a_technique_later_is_a_new_phase():
    """Same technique after a long gap is the attacker coming back, which is
    worth seeing -- it must not merge into the earlier phase."""
    rows = [_row(minutes_ago=40, query="q=' OR 1=1--", rules=[942100]),
            _row(minutes_ago=1, query="q=' OR 1=1--", rules=[942100])]
    steps = build_timeline(rows, rule_events=[], merge_window_s=180)
    assert len(steps) == 2, steps
    print("PASS returning to a technique later starts a new phase")


def test_a_batch_of_mined_rules_is_one_event():
    """A mining run drafts 25 rules in the same second. Listing each one
    buries the attack under its own footnotes."""
    base = NOW - timedelta(minutes=3)
    events = [{"kind": "rule_mined", "rule_id": 2000050 + i, "at": base,
               "severity": "MEDIUM", "confidence": 0.5} for i in range(25)]
    events[7]["severity"] = "CRITICAL"
    events[7]["confidence"] = 0.99
    events[7]["rule_id"] = 2000091

    rows = [_row(minutes_ago=5, query="q=' OR 1=1--", rules=[942100])]
    steps = build_timeline(rows, rule_events=events)
    learn = [s for s in steps if s["kind"] == "learn"]

    assert len(learn) == 1, f"expected one learn event, got {len(learn)}"
    assert learn[0]["rule_count"] == 25, learn
    # It should lead with the rule worth looking at, not an arbitrary one.
    assert learn[0]["rule_id"] == 2000091, learn
    print("PASS a batch of mined rules collapses to one event, led by the strongest")


def test_bookkeeping_rules_never_shown_to_the_operator():
    """Rules that fire on every request carry no information. 949152 (CRS
    blocking evaluation) and 1999001 (our own engine-tuning SecAction) both
    appeared as tags on attack steps until they were filtered."""
    from .alerts import is_scaffold_rule

    for noisy in (901100, 913013, 949110, 949152, 980130, 1999001):
        assert is_scaffold_rule(noisy), noisy
    for real in (942100, 941110, 930110, 1000001, 1000021, 2000091):
        assert not is_scaffold_rule(real), real

    rows = [_row(minutes_ago=1, query="q=' OR 1=1--", rules=[1000001, 1999001, 949152])]
    step = build_timeline(rows, rule_events=[])[0]
    assert step["rules"] == [1000001], step
    print("PASS bookkeeping rule IDs filtered out of the timeline")


def test_payload_excerpt_is_the_attack_not_the_path():
    """The excerpt printed the path twice and buried the payload behind it."""
    rows = [_row(minutes_ago=1, path="/rest/products/search",
                 query="q=' OR 1=1--", rules=[942100])]
    step = build_timeline(rows, rule_events=[])[0]
    assert step["sample"].count("/rest/products/search") == 0, step["sample"]
    assert "1=1" in step["sample"], step["sample"]
    print("PASS payload excerpt shows the attack, not a repeated path")


def test_severity_rises_when_requests_get_through():
    caught = {"requests": 40, "blocked": 40, "allowed": 0, "technique_count": 1}
    leaked = {"requests": 40, "blocked": 33, "allowed": 7, "technique_count": 3}
    assert severity_for_incident(caught) == SEVERITY_HIGH, severity_for_incident(caught)
    assert severity_for_incident(leaked) == SEVERITY_CRITICAL, severity_for_incident(leaked)
    print("PASS an attack that got through outranks one fully blocked")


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
