"""Pattern -> ModSecurity rule synthesis.

Pluggable provider:

  stub       built-in template renderer. No external API. Always available.
  openai     deferred -- needs OPENAI_API_KEY. Stub returned if key missing.
  anthropic  deferred -- needs ANTHROPIC_API_KEY. Stub returned if key missing.

The stub provider is good enough to demo the full pipeline:
mining -> candidate -> approval -> live -> blocked-by-mined-rule. The
LLM swap is a one-function change once budget is available.

Rule template strategy:
  Each pattern item becomes a SecRule condition. We combine them with
  chained rules ("chain" action) so the parent fires only when every
  condition matches, mirroring the FP-Growth "all items present"
  semantics. Coraza supports chain natively.
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any

from ..db import requests_collection
from .scoring import MODSEC_SEVERITY, score_candidate
from .store import (
    RULE_ID_BASE,
    RuleStatus,
    approve_rule,
    mark_auto_approved,
    upsert_candidate,
)

logger = logging.getLogger("latentguard.ml.rulegen.orchestrator")


# Attack-class hints we tag a synthesized rule with. Best-effort -- the
# operator can re-tag after the fact. Keyed by Coraza rule-ID prefixes
# we already have in the baseline + CRS attack-rule conventions.
_RULE_ID_TAGS: dict[range, str] = {
    range(1000001, 1000010): "sqli",
    range(1000010, 1000020): "xss",
    range(1000020, 1000030): "lfi",
    range(1000030, 1000040): "rce",
    range(1000040, 1000050): "scanner",
    # OWASP CRS ranges (attack rules, scaffold stripped upstream).
    range(942000, 943000): "sqli",
    range(941000, 942000): "xss",
    range(930000, 931000): "lfi",
    range(932000, 933000): "rce",
    range(913000, 914000): "scanner",
    range(920000, 921000): "protocol",
}


def _classify_rule(rule_id: int) -> str | None:
    for rng, tag in _RULE_ID_TAGS.items():
        if rule_id in rng:
            return tag
    return None


def _classify_pattern(items: list[str]) -> list[str]:
    tags: set[str] = {"lg/mined"}
    for it in items:
        if it.startswith("rule:"):
            try:
                rid = int(it.split(":", 1)[1])
            except ValueError:
                continue
            tag = _classify_rule(rid)
            if tag:
                tags.add("attack-" + tag)
    if "ae:high" in items:
        tags.add("signal-ae")
    if "outlier:high" in items:
        tags.add("signal-outlier")
    return sorted(tags)


def _escape_for_modsec(value: str) -> str:
    # Strip anything that could close the quoted string or inject directives.
    return re.sub(r"[\"\\\r\n]", "", value)


def _conditions_for_items(items: list[str]) -> list[tuple[str, str]]:
    """Return [(variable, operator+pattern), ...] suitable for SecRule chains."""
    conds: list[tuple[str, str]] = []
    for raw in items:
        if ":" not in raw:
            continue
        kind, val = raw.split(":", 1)
        val = _escape_for_modsec(val)
        if kind == "path":
            # Anchor at request URI start so /loginz does not match /login.
            conds.append(("REQUEST_URI", f"@beginsWith {val}"))
        elif kind == "method":
            conds.append(("REQUEST_METHOD", f"@streq {val}"))
        elif kind == "ip/24":
            # @ipMatch accepts a CIDR; expand /24 sentinel back into a network.
            conds.append(("REMOTE_ADDR", f"@ipMatch {val}.0/24"))
        elif kind == "body" and val == "present":
            # REQUEST_BODY length > 0 -- @gt on REQUEST_BODY_LENGTH is the
            # canonical idiom and avoids a regex against arbitrary bodies.
            conds.append(("REQUEST_BODY_LENGTH", "@gt 0"))
        elif kind == "ae" or kind == "outlier":
            # These are ML-only signals; they cannot be expressed in Coraza
            # syntax, so we emit them only as a comment hint on the rule.
            continue
        elif kind == "rule":
            # An item "rule:NNNNN" means an existing rule already fires. Not
            # something we re-encode -- the existing rule still fires on its
            # own; including it as a condition would require Coraza's
            # @containsWord against TX.MATCHED_VAR_NAMES which is messy.
            # We comment it in the rule instead.
            continue
    return conds


def _deployable_items(items: list[str]) -> list[str]:
    """The subset of `items` that actually become enforceable SecRule
    conditions in the rendered rule.

    `rule:`, `ae:` and `outlier:` items (and anything else
    _conditions_for_items() drops) only ever appear as comments in the
    deployed rule. Defined in terms of _conditions_for_items() itself so the
    two can never drift apart.
    """
    return [it for it in items if _conditions_for_items([it])]


# --- Structural validation of LLM rule text for the auto-approve tier -------
#
# Only the no-human-in-the-loop path uses this. Manual approval is unchanged:
# a human reads the rule text there. Matching is deliberately conservative
# (case-insensitive -- Coraza directive names are case-insensitive -- and
# anywhere in the text, including inside msg:'...'): a false rejection only
# sends the rule to the normal review queue, a false acceptance deploys it.

# Directives that switch off, remove, or bypass other rules, or pull in
# arbitrary config. Word-boundary match anywhere in the text.
_FORBIDDEN_DIRECTIVE_RE = re.compile(
    r"\b(SecRuleEngine|SecRuleRemoveById|SecRuleRemoveByTag|SecRuleRemoveByMsg"
    r"|SecAction|Include)\b",
    re.IGNORECASE,
)
# Any line that starts with a Sec* directive must be exactly `SecRule`
# (covers SecDefaultAction, SecRuleUpdate*ById, SecMarker, ... -- every
# directive the denylist above does not name). Also `Include` at line start.
_LINE_DIRECTIVE_RE = re.compile(r"^\s*(Sec[A-Za-z]*|Include\w*)\b", re.IGNORECASE | re.MULTILINE)
# Actions that alter engine behaviour or skip other rules from inside a rule.
_FORBIDDEN_ACTION_RE = re.compile(
    r"\b(ctl|exec|setenv|setvar|skip|skipAfter)\s*:", re.IGNORECASE
)
_NON_BLOCKING_ACTION_RE = re.compile(r"\b(pass|allow)\b", re.IGNORECASE)
_DENY_RE = re.compile(r"\bdeny\b", re.IGNORECASE)
_ID_DIRECTIVE_RE = re.compile(r"\bid\s*:\s*'?([^,'\"\s\\]*)", re.IGNORECASE)
_SECRULE_RE = re.compile(r"\bSecRule\b", re.IGNORECASE)


def auto_approve_rule_text_problem(rule_text: str, rule_id: int) -> str | None:
    """Why `rule_text` may NOT be auto-deployed as rule `rule_id`, or None
    when it passes every structural check."""
    text = rule_text or ""
    if not _SECRULE_RE.search(text):
        return "no SecRule directive"
    m = _FORBIDDEN_DIRECTIVE_RE.search(text)
    if m:
        return f"forbidden directive {m.group(1)!r}"
    for m in _LINE_DIRECTIVE_RE.finditer(text):
        if m.group(1).lower() != "secrule":
            return f"directive {m.group(1)!r} is not SecRule"
    m = _FORBIDDEN_ACTION_RE.search(text)
    if m:
        return f"forbidden action {m.group(1)!r}"
    ids = _ID_DIRECTIVE_RE.findall(text)
    if len(ids) != 1:
        return f"expected exactly one id directive, found {len(ids)}"
    if ids[0] != str(rule_id):
        return f"id {ids[0]!r} does not match allocated rule_id {rule_id}"
    m = _NON_BLOCKING_ACTION_RE.search(text)
    if m:
        return f"non-blocking action {m.group(1)!r}"
    if not _DENY_RE.search(text):
        return "no deny action"
    return None


def _stub_render(
    items: list[str], rule_id: int, modsec_severity: str = "WARNING"
) -> tuple[str, str]:
    """Render a chained SecRule from items. Returns (rule_text, message).

    `modsec_severity` comes from the CRS family the pattern tripped (see
    rulegen/scoring.py). Every mined rule used to ship as WARNING, which made
    a mined SQL-injection rule score identically to a mined protocol nitpick
    in Coraza's anomaly accumulator.
    """
    conds = _conditions_for_items(items)
    if not conds:
        # Nothing concrete enough to translate -- emit a no-op stub the operator
        # can edit by hand. Tag clearly so it does not get promoted by mistake.
        msg = "LG mined pattern (needs operator edit): " + ", ".join(items)
        body = (
            f'# Mined pattern had only ML/rule-id items; rewrite by hand.\n'
            f'# items: {", ".join(items)}\n'
            f'SecRule REQUEST_URI "@unconditionalMatch" \\\n'
            f'    "id:{rule_id},phase:2,pass,nolog,\\\n'
            f'     msg:\'{_escape_for_modsec(msg)}\',\\\n'
            f'     tag:\'lg/mined\',tag:\'lg/needs-edit\'"\n'
        )
        return body, msg

    msg = "LG mined: " + " AND ".join(items)
    head_var, head_op = conds[0]
    tail = conds[1:]

    # Chain marker: head rule carries the action + msg, every link adds
    # "chain". Coraza requires chained rules to NOT repeat the disruptive
    # action; only the head rule denies.
    rule_lines = [
        f'# Mined items: {", ".join(items)}',
        f'SecRule {head_var} "{head_op}" \\',
        f'    "id:{rule_id},phase:2,deny,status:403,severity:\'{modsec_severity}\',\\',
        f'     msg:\'{_escape_for_modsec(msg)}\',\\',
        f'     tag:\'lg/mined\'{"," if tail else ""}{"chain" if tail else ""}"',
    ]
    for i, (var, op) in enumerate(tail):
        is_last = i == len(tail) - 1
        rule_lines.append(f'    SecRule {var} "{op}" \\')
        rule_lines.append(
            f'        "t:none{"" if is_last else ",chain"}"'
        )
    return "\n".join(rule_lines) + "\n", msg


def _render(
    items: list[str], rule_id: int, provider: str, modsec_severity: str = "WARNING"
) -> tuple[str, str, str | None, str]:
    """Returns (rule_text, message, explanation, provider_used).

    Pluggable provider dispatch. Each external provider returns either
    (rule_text, msg, explanation) on success or None on failure -- which
    always falls back to the stub renderer so the pipeline never breaks
    just because an API call timed out or the key expired. The orchestrator
    records the provider that actually produced the rule so the dashboard
    can surface "drafted by gemini" vs "drafted by stub" per candidate.
    The stub renderer has no commentary of its own, so its explanation is
    always None.
    """
    if provider == "gemini":
        from . import llm_gemini
        if not llm_gemini.is_available():
            logger.info("orchestrator: GEMINI_API_KEY missing, falling back to stub")
        else:
            out = llm_gemini.render(items, rule_id)
            if out is not None:
                rule_text, msg, explanation = out
                return rule_text, msg, explanation, "gemini"
            logger.info("orchestrator: gemini render failed, falling back to stub")
    elif provider == "openai" and not os.environ.get("OPENAI_API_KEY"):
        logger.info("orchestrator: OPENAI_API_KEY missing, falling back to stub")
    elif provider == "anthropic" and not os.environ.get("ANTHROPIC_API_KEY"):
        logger.info("orchestrator: ANTHROPIC_API_KEY missing, falling back to stub")
    elif provider not in ("stub", "gemini"):
        logger.warning(
            "orchestrator: provider %r not implemented (openai/anthropic stubs "
            "available -- wire ml/app/rulegen/llm_*.py to enable); using stub",
            provider,
        )
    rule_text, msg = _stub_render(items, rule_id, modsec_severity)
    return rule_text, msg, None, "stub"


def mark_redundant_rules() -> int:
    """Flag every actionable rule whose pattern is contained in another's.

    FP-Growth reports every frequent combination, including all the
    sub-combinations of the ones it already reported. Where one rule's
    itemset is a strict subset of another's, the BROADER rule (fewer items,
    so a looser match) already blocks everything the narrower one would --
    approving both costs an extra rule evaluation per request and a second
    audit entry for one event.

    Two deliberate choices:

    * We compare across the WHOLE queue, not just the batch being emitted.
      Within one run the top patterns are all the same length, and equal-sized
      sets cannot contain one another, so a batch-local check finds nothing.
      The real overlap accumulates between runs with different windows.
    * We flag rather than delete. A broader rule can carry a much higher
      false-positive rate (that is exactly what the sure/risk numbers are
      for), so the narrower variant is sometimes the one worth keeping.
      Dropping it here would take that judgement away from the operator.

    Returns the number of rules currently flagged.
    """
    from ..db import rules_collection

    col = rules_collection()
    # Rejected/expired rules are out of play; comparing against them would
    # point operators at rules they have already dismissed.
    actionable = list(
        col.find(
            {"status": {"$in": [RuleStatus.PENDING, RuleStatus.APPROVED, RuleStatus.LIVE]}},
            {"rule_id": 1, "pattern": 1, "_id": 0},
        )
    )
    sets = [
        (r["rule_id"], frozenset((r.get("pattern") or {}).get("items") or []))
        for r in actionable
    ]

    flagged = 0
    for rule_id, items in sets:
        covering: int | None = None
        covering_items: frozenset[str] | None = None
        if items:
            for other_id, other_items in sets:
                if other_id == rule_id or not other_items:
                    continue
                if other_items < items:
                    # Prefer the broadest container, so a chain of nested
                    # patterns all point at the single most general rule.
                    if covering_items is None or other_items < covering_items:
                        covering, covering_items = other_id, other_items
        # Always write the field, including None: a rule that stops being
        # covered (because its container was rejected) must lose the flag
        # rather than keep a stale pointer.
        col.update_one({"rule_id": rule_id}, {"$set": {"redundant_with": covering}})
        if covering is not None:
            flagged += 1
    return flagged


def _auto_approve_denial(
    items: list[str],
    rule_text: str,
    rule_id: int,
    display_scoring: dict[str, Any],
    lookback_hours: int | None,
    settings_mod,
) -> str | None:
    """Why this fresh LLM-drafted candidate may NOT skip human review, or
    None when it clears every auto-approve check.

    The confidence / FP gate is scored on the DEPLOYABLE items only. The
    displayed Sure/Risk (`display_scoring`, over the full itemset) includes
    `rule:` items -- "CRS already caught it" -- which makes a pattern look
    near-perfect by construction, yet the deployed rule never encodes them,
    so it fires on far more traffic than was scored. The gate has to grade
    the rule that will actually go live.
    """
    problem = auto_approve_rule_text_problem(rule_text, rule_id)
    if problem:
        return f"rule text failed structural check: {problem}"

    deployable = _deployable_items(items)
    if not deployable:
        return "no deployable items (only rule:/ae:/outlier: signals)"

    if set(deployable) == set(items):
        gate_scoring = display_scoring
    else:
        gate_scoring = score_candidate(
            requests_collection(),
            deployable,
            **({"lookback_hours": lookback_hours} if lookback_hours else {}),
        )

    # Missing data must never read as eligible: default the confidence side
    # low and the false-positive side high so an unscored candidate
    # (confidence is None) always fails below. `or` would also catch a
    # MEASURED 0.0 -- a perfect, zero-FP candidate -- because 0.0 is falsy in
    # Python, which is the opposite of what "missing data" should mean. Check
    # for None explicitly so a genuine 0.0 reads as maximally eligible rather
    # than as unscored.
    confidence = gate_scoring.get("confidence")
    confidence_pct = 0.0 if confidence is None else confidence * 100
    fp_rate = gate_scoring.get("expected_fp_rate")
    fp_pct = 100.0 if fp_rate is None else fp_rate * 100
    min_conf = settings_mod.get("auto_approve_min_confidence_pct")
    max_fp = settings_mod.get("auto_approve_max_fp_rate_pct")
    if confidence_pct < min_conf or fp_pct > max_fp:
        return (
            f"deployable-items score {confidence_pct:.1f}% sure / {fp_pct:.1f}% risk "
            f"misses thresholds (>= {min_conf}% sure, <= {max_fp}% risk)"
        )
    return None


def generate_candidates(
    patterns: list[dict[str, Any]],
    *,
    provider: str | None = None,
    max_to_emit: int | None = None,
    lookback_hours: int | None = None,
    allow_auto_approve: bool = True,
) -> dict[str, Any]:
    """Take mining patterns, emit candidate rules into rules_queue.

    Returns a summary of what was inserted vs refreshed vs skipped, plus
    which rule_ids (if any) were auto-promoted straight to live this run.
    """
    from .. import settings

    # Explicit argument wins (the mining form can override per run), then the
    # Settings page, then the legacy env var.
    if not provider:
        provider = str(
            settings.env_fallback("llm_provider", os.environ.get("LLM_PROVIDER"))
            or "stub"
        ).strip().lower()

    inserted: list[int] = []
    refreshed: list[int] = []
    skipped: list[dict[str, Any]] = []
    auto_approved: list[int] = []
    auto_approve_denied: list[dict[str, Any]] = []
    auto_approved_this_run = 0

    if max_to_emit is None:
        from .. import settings as _settings
        max_to_emit = int(_settings.get("mining_emit_cap") or 25)

    emitting = patterns[:max_to_emit]
    fingerprints: dict[int, str] = {}

    for pat_index, pat in enumerate(emitting):
        items: list[str] = list(pat.get("items") or [])
        if not items:
            continue
        fingerprint = pat.get("fingerprint") or "|".join(sorted(items))
        fingerprints[pat_index] = fingerprint
        tags = _classify_pattern(items)

        # FR5.5 metadata: measure the pattern against the audit log before the
        # operator ever sees it, so the queue row can say how much of what this
        # rule catches was already being blocked (confidence) and how much is
        # currently allowed and would newly break (expected FP rate).
        # Score over the SAME window the operator mined. Grading a rule
        # against a week of history when the operator deliberately mined the
        # last two hours measures traffic they did not choose -- and, right
        # after a change to the pipeline, mostly measures the old behaviour.
        scoring = score_candidate(
            requests_collection(),
            items,
            **({"lookback_hours": lookback_hours} if lookback_hours else {}),
        )
        modsec_severity = MODSEC_SEVERITY.get(scoring.get("severity"), "WARNING")

        # We allocate the rule_id during upsert by hitting the store --
        # we do not know it before the insert. Render twice: first
        # with a placeholder to estimate text shape, then re-render
        # once the store gives us the final id. Simpler: render with a
        # placeholder, store it, then patch rule_text with the real id.
        placeholder_id = RULE_ID_BASE
        rule_text, message, explanation, provider_used = _render(
            items, placeholder_id, provider, modsec_severity
        )

        doc, was_inserted = upsert_candidate(
            fingerprint=fingerprint,
            rule_text=rule_text,
            message=message,
            tags=tags,
            pattern=pat,
            provider=provider_used,
            source="mining",
            scoring=scoring,
            modsec_severity=modsec_severity,
            explanation=explanation,
            sample=pat.get("sample"),
        )

        if doc is None:
            skipped.append({"fingerprint": fingerprint, "reason": "upsert returned None"})
            continue

        real_id = int(doc.get("rule_id", placeholder_id))
        # The text that will actually be stored -- and, if promoted, deployed.
        final_rule_text = rule_text
        if was_inserted and real_id != placeholder_id:
            # Patch the rule text so the id directive matches the allocated id.
            final_rule_text = rule_text.replace(
                f"id:{placeholder_id}", f"id:{real_id}", 1
            )
            from ..db import rules_collection
            rules_collection().update_one(
                {"rule_id": real_id},
                {"$set": {"rule_text": final_rule_text}},
            )

        if was_inserted:
            inserted.append(real_id)
            # Auto-approve is a trust tier on top of the normal pending queue:
            # only a fresh insert is eligible, never a refreshed duplicate --
            # an operator may already have looked at that fingerprint, and
            # re-surfacing it should not silently promote it behind their
            # back. The stub renderer never qualifies regardless of how the
            # numbers land, since it has no LLM commentary to show for it.
            if (
                allow_auto_approve
                and settings.get("auto_approve_enabled")
                and provider_used != "stub"
                and auto_approved_this_run < settings.get("auto_approve_max_per_run")
            ):
                denied = _auto_approve_denial(
                    items, final_rule_text, real_id, scoring, lookback_hours, settings
                )
                if denied is None:
                    approve_rule(real_id, actor="system (auto-approve)")
                    mark_auto_approved(real_id)
                    auto_approved.append(real_id)
                    auto_approved_this_run += 1
                else:
                    # Stays a normal pending row for human review; only the
                    # no-human shortcut is refused.
                    logger.info(
                        "orchestrator: rule %d not auto-approved: %s", real_id, denied
                    )
                    auto_approve_denied.append({"rule_id": real_id, "reason": denied})
        else:
            refreshed.append(real_id)

    redundant = mark_redundant_rules()

    if auto_approved:
        # Mirrors the bulk-approve endpoint: promotion to disk + the proxy
        # hot-reload runs ONCE after the whole batch, not once per rule.
        from . import promoter
        promoter.promote_approved()

    return {
        "ok": True,
        "provider": provider,
        "redundant": redundant,
        "patterns_considered": len(patterns),
        "emit_cap": max_to_emit,
        "inserted": inserted,
        "refreshed": refreshed,
        "skipped": skipped,
        "auto_approved": auto_approved,
        "auto_approve_denied": auto_approve_denied,
        "total_patterns": len(patterns),
        "emitted": len(inserted) + len(refreshed),
    }
