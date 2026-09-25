"""Measured quality numbers for a candidate rule (FR5.5 metadata).

The SRS asks each generated rule to carry a confidence score, an expected
false-positive rate and a severity. Rather than asking the LLM to invent
those figures -- unverifiable, and indefensible under viva questioning --
we measure two of them against the operator's own audit log and derive
the third from OWASP's own classification.

    confidence        of the requests matching this pattern, the share the
                      live engine was ALREADY blocking. High = the pattern
                      really does describe hostile traffic.

    expected_fp_rate  the share currently ALLOWED. Promoting the rule starts
                      blocking those, so this is the false-positive bill the
                      operator is agreeing to pay.

    severity          taken from the OWASP CRS rule ID already present in the
                      pattern items; CRS numbers its rules by attack family.

The match predicate is deliberately identical to the sandbox-preview
endpoint's: a row matches when its derived items are a SUPERSET of the
candidate's itemset. Preview and scoring must never disagree about what a
rule catches.

Scoring runs once, when the candidate is created, and the result is stored
on the rule -- the dashboard then reads numbers instead of re-scanning the
audit log on every page load. `scored_at` and `scored_sample` record when
and over how much traffic, so a stale number is visible as stale.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from ..mining.miner import record_to_items

logger = logging.getLogger("latentguard.ml.rulegen.scoring")

SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"

# Ranked worst-first so "several families fired" resolves deterministically.
_SEVERITY_RANK = {SEVERITY_CRITICAL: 3, SEVERITY_HIGH: 2, SEVERITY_MEDIUM: 1}

# OWASP CRS groups its rules into families by the leading three digits of the
# rule ID; the family IS the attack class. Mapped to the severity CRS itself
# assigns that class in the v4.7.0 rule files we ship.
_CRS_FAMILY_SEVERITY: dict[int, str] = {
    913: SEVERITY_MEDIUM,    # scanner detection
    920: SEVERITY_MEDIUM,    # protocol violation
    921: SEVERITY_HIGH,      # protocol attack (request smuggling, splitting)
    922: SEVERITY_MEDIUM,    # multipart / content-type anomalies
    930: SEVERITY_HIGH,      # local file inclusion / path traversal
    931: SEVERITY_HIGH,      # remote file inclusion
    932: SEVERITY_CRITICAL,  # remote command execution
    933: SEVERITY_HIGH,      # PHP injection
    934: SEVERITY_CRITICAL,  # server-side request forgery / deserialization
    941: SEVERITY_HIGH,      # cross-site scripting
    942: SEVERITY_CRITICAL,  # SQL injection
    943: SEVERITY_HIGH,      # session fixation
    944: SEVERITY_CRITICAL,  # Java / template injection
}

# ModSecurity's own severity vocabulary (EMERGENCY..NOTICE). Our three-level
# operator-facing scale maps onto it so the emitted SecRule carries a severity
# Coraza scores the same way it scores CRS rules -- previously every mined rule
# shipped as WARNING regardless of what it caught.
MODSEC_SEVERITY = {
    SEVERITY_CRITICAL: "CRITICAL",
    SEVERITY_HIGH: "ERROR",
    SEVERITY_MEDIUM: "WARNING",
}

# How much audit history a scoring pass looks at. Matches the preview
# endpoint's default so the two agree on the same window by default.
DEFAULT_LOOKBACK_HOURS = 168
DEFAULT_MAX_ROWS = 20000


def severity_for_items(
    items: Iterable[str], severity_map: dict[int, str] | None = None
) -> tuple[str, int | None]:
    """Severity for a candidate, plus the rule ID that decided it.

    Resolution order per `rule:NNNNNN` item:
      1. the severity declared in the operator's own .conf files, read by
         rule_severity.py -- this is what makes an in-house SQLi rule
         (1000002, declared CRITICAL) come out CRITICAL;
      2. the OWASP CRS family table below, as a fallback when the rules
         directory is not mounted or the rule is not in it.

    Patterns often carry several rule items. The worst wins: a request that
    trips both a protocol check and a SQL-injection check is a SQL-injection
    request. Returns (severity, deciding_rule_id), so the dashboard can show
    *why* a rule carries the severity it does rather than just asserting it.
    """
    if severity_map is None:
        from .rule_severity import get_severity_map
        severity_map = get_severity_map()

    best_sev = SEVERITY_MEDIUM
    best_rule: int | None = None

    for item in items:
        if not isinstance(item, str) or not item.startswith("rule:"):
            continue
        try:
            rule_id = int(item.split(":", 1)[1])
        except (IndexError, ValueError):
            continue
        sev = severity_map.get(rule_id) or _CRS_FAMILY_SEVERITY.get(rule_id // 1000)
        if sev is None:
            # Unknown to both sources: leave it at the MEDIUM default rather
            # than guessing a severity we cannot justify.
            continue
        if best_rule is None or _SEVERITY_RANK[sev] > _SEVERITY_RANK[best_sev]:
            best_sev = sev
            best_rule = rule_id

    return best_sev, best_rule


def tally_pattern(rows: Iterable[dict[str, Any]], items: set[str]) -> dict[str, Any]:
    """Count how a candidate's itemset lands across audit rows.

    Pure function over already-fetched rows so the maths is testable without
    a database. `confidence` and `expected_fp_rate` are None (never 0.0) when
    nothing matched -- on a dashboard, 0% reads as a measured verdict, and we
    have not measured anything.
    """
    scanned = 0
    matched = 0
    blocked = 0
    allowed = 0

    wanted = set(items or ())
    for doc in rows:
        scanned += 1
        if not wanted:
            # An empty itemset is a subset of everything; scoring it would
            # report a meaningless 100%. Keep counting scanned, match nothing.
            continue
        if not wanted.issubset(set(record_to_items(doc))):
            continue
        matched += 1
        if doc.get("final_action") == "block":
            blocked += 1
        else:
            allowed += 1

    if matched:
        confidence: float | None = round(blocked / matched, 4)
        expected_fp_rate: float | None = round(allowed / matched, 4)
    else:
        confidence = None
        expected_fp_rate = None

    return {
        "scanned": scanned,
        "matched": matched,
        "blocked": blocked,
        "allowed": allowed,
        "confidence": confidence,
        "expected_fp_rate": expected_fp_rate,
    }


def score_candidate(
    collection,
    items: Iterable[str],
    lookback_hours: int = DEFAULT_LOOKBACK_HOURS,
    max_rows: int = DEFAULT_MAX_ROWS,
) -> dict[str, Any]:
    """Score one candidate against the audit log; returns the stored shape.

    Never raises on a storage hiccup: a rule that could not be scored shows
    as unscored on the dashboard, which is honest, whereas failing the whole
    mining run because one rule could not be measured is not a trade the
    operator would choose.
    """
    wanted = {i for i in items if isinstance(i, str)}
    severity, severity_rule = severity_for_items(wanted)

    base: dict[str, Any] = {
        "severity": severity,
        "severity_rule": severity_rule,
        # Numeric twin of `severity` so Mongo can sort the queue worst-first.
        # Sorting on the string would order it CRITICAL/HIGH/MEDIUM
        # alphabetically, which is right by luck and wrong the moment a level
        # is added.
        "severity_rank": _SEVERITY_RANK[severity],
        "confidence": None,
        "expected_fp_rate": None,
        "scored_at": None,
        "scored_sample": 0,
        "scored_matched": 0,
        "scored_lookback_hours": lookback_hours,
    }
    if not wanted:
        return base

    since = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    try:
        cursor = (
            collection.find(
                {"timestamp": {"$gte": since}},
                {
                    "_id": 0,
                    "method": 1,
                    "path": 1,
                    "canonical_path": 1,
                    "canonical_body": 1,
                    "source_ip": 1,
                    "rule_hits": 1,
                    "ml_anomaly_score": 1,
                    "ml_outlier_score": 1,
                    "final_action": 1,
                },
            )
            .sort("timestamp", -1)
            .limit(max_rows)
        )
        tally = tally_pattern(cursor, wanted)
    except Exception as exc:  # storage is best-effort here, see docstring
        logger.warning("scoring: could not score candidate %s: %s", sorted(wanted), exc)
        return base

    base.update(
        {
            "confidence": tally["confidence"],
            "expected_fp_rate": tally["expected_fp_rate"],
            "scored_at": datetime.now(timezone.utc),
            "scored_sample": tally["scanned"],
            "scored_matched": tally["matched"],
        }
    )
    return base
