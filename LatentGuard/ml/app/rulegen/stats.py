"""Track-record stats for the AI rule-drafting pipeline (M9/M10).

Separate from orchestrator.py (drafting) because this touches both
rules_collection() and requests_collection() to answer "how well is the
LLM pipeline actually doing" -- drafting itself doesn't need the audit
log at all.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from ..db import requests_collection, rules_collection
from .store import RuleStatus, list_rules

logger = logging.getLogger("latentguard.ml.rulegen.stats")

# Statuses that count as "the draft survived human review" for the
# approval-rate denominator. PENDING/EXPIRED rules are still awaiting (or
# have aged out of) a verdict, so they are excluded from both halves of
# the ratio rather than silently counted as failures.
_APPROVAL_RATE_STATUSES = (RuleStatus.APPROVED, RuleStatus.LIVE, RuleStatus.REJECTED)
_SUCCESS_STATUSES = (RuleStatus.APPROVED, RuleStatus.LIVE)


def compute_rule_stats(window_days: int = 30) -> dict[str, Any]:
    """Aggregate numbers behind the Rules Queue's "is the AI pulling its
    weight" panel.

    Returns:
      drafted_by_provider: count of rules_queue docs per provider whose
        created_at falls within the last `window_days`.
      approval_rate_by_provider: (approved + live) / (approved + live +
        rejected) per provider, same window. A provider with zero
        decided rules in the window is omitted rather than reported as
        0.0 or 1.0 -- neither is true of "no data yet".
      auto_approved_count: total rows ever flagged auto_approved=True
        (not window-scoped -- this is a running total of how many rules
        the auto-approve gate has ever fast-tracked).
      requests_blocked_by_ai_rules: for every status=live, non-stub rule
        with a real promoted_at, the count of audit rows whose rule_hits
        include that rule_id at/after promoted_at, summed across rules.
        A live rule missing promoted_at (defensive -- should not happen)
        is skipped entirely rather than treated as "live since forever".
    """
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=window_days)
    col = rules_collection()

    drafted_by_provider: dict[str, int] = {}
    decided_by_provider: dict[str, dict[str, int]] = {}
    for row in col.find(
        {"created_at": {"$gte": since}},
        {"provider": 1, "status": 1},
    ):
        provider = row.get("provider") or "unknown"
        drafted_by_provider[provider] = drafted_by_provider.get(provider, 0) + 1

        status = row.get("status")
        if status in _APPROVAL_RATE_STATUSES:
            bucket = decided_by_provider.setdefault(provider, {"success": 0, "total": 0})
            bucket["total"] += 1
            if status in _SUCCESS_STATUSES:
                bucket["success"] += 1

    approval_rate_by_provider: dict[str, float] = {}
    for provider, counts in decided_by_provider.items():
        if counts["total"] > 0:
            approval_rate_by_provider[provider] = counts["success"] / counts["total"]

    auto_approved_count = col.count_documents({"auto_approved": True})

    requests_blocked_by_ai_rules = 0
    req_col = requests_collection()
    for rule in list_rules(status=RuleStatus.LIVE, limit=10_000):
        if rule.get("provider") == "stub":
            continue
        promoted_at = rule.get("promoted_at")
        if promoted_at is None:
            # Review Focus #5: never treat a missing promoted_at as an
            # unbounded lower bound. Skip the rule rather than counting
            # every request ever logged against its rule_id.
            continue
        requests_blocked_by_ai_rules += req_col.count_documents(
            {"rule_hits": rule["rule_id"], "timestamp": {"$gte": promoted_at}}
        )

    return {
        "window_days": window_days,
        "drafted_by_provider": drafted_by_provider,
        "approval_rate_by_provider": approval_rate_by_provider,
        "auto_approved_count": auto_approved_count,
        "requests_blocked_by_ai_rules": requests_blocked_by_ai_rules,
    }
