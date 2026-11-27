# Rules Queue — AI explainability, trust tiers, track record

Status: draft, awaiting approval.
Owner: Syed Shaheer Khalid. Builder: Claude (this session or a successor).

## Intent / why

The Rules Queue (M8 mining -> M9 LLM drafting -> M10 HITL approval) works,
but today it looks and reads like a raw database dump: a table of SecLang
text with no explanation of *why* a pattern was flagged, no distinction
between a near-certain attack signature and a shaky guess, and no evidence
that the LLM integration is actually doing anything useful. The user wants
this page to read like a real security console and to carry weight in the
FYP report/viva as a demonstrable, evaluable AI contribution — not just "we
called an LLM once."

Mockup reviewed and approved in principle (`.superpowers/brainstorm/532-1795266813/content/rules-queue-v1.html`):
stats strip, per-row plain-English reasoning + sample request, a separate
auto-approved tier.

## Goals

1. Every candidate rule shows *why* it was flagged, in plain English, plus
   one real matching request — not just the raw rule text.
2. High-confidence, LLM-drafted patterns can go live without a manual
   click, while remaining fully reversible and audited.
3. The page carries a live, data-backed track record (drafted / approval
   rate / auto-approved / requests actually blocked) — nothing hardcoded.

## Non-goals

- Not touching M8 (FP-Growth mining) itself — itemset discovery is
  unchanged.
- Not building a second LLM provider (OpenAI/Anthropic) as part of this.
- Not changing the underlying rule-rendering grammar (Coraza SecLang) or
  the rule-ID allocation scheme.
- Not real-time mining (separate, already-flagged future item per
  existing project memory).

## Anti-goals

- A rule must never go live with **no** audit trail of who/what approved
  it, auto or human. "Auto-approved" must be exactly as traceable as a
  manual approval, just without requiring the click.
- The stub (template) provider must keep working with no explanation
  text rather than a fabricated one — showing "no LLM reasoning
  available" is honest; inventing a fake rationale is not.

## Constraints

- `rules_queue`'s existing state machine (`pending -> approved -> live`,
  `live -> pending` legal per `store.RuleStatus.TRANSITIONS`) is reused
  as-is; no new states.
- `promoter._write_live_rules()` already rewrites the Coraza rule
  directory from whatever is `status=live` in Mongo and is idempotent —
  reused for both auto-promote and undo, not reimplemented.
- `scoring.score_candidate()` already computes `confidence` ("sure") and
  `expected_fp_rate` ("risk") per candidate — reused directly, not
  recomputed.
- Gemini is the only real provider wired right now
  (`ml/app/rulegen/llm_gemini.py`, model `gemini-flash-lite-latest`).

## Approaches considered

Only one approach was seriously on the table (laid out and approved in
conversation): build all three pieces (explainability, trust tier,
stats), reusing the existing mining/scoring/promotion machinery rather
than inventing a parallel one. Two things were explicitly weighed and
decided:

- **Auto-approve scope:** limited to patterns drafted by a real LLM
  provider, never the stub/template renderer — a templated rule is a
  mechanical transcription of tags, not something that's been
  "understood," so it doesn't earn the same trust.
- **Undo mechanism:** rather than inventing a new "revert" action,
  auto-approved rules use the *already-legal* `live -> pending`
  transition, then re-run the same disk-sync routine `expire_rule`
  already uses. Zero new state-machine code.

## Design

### 1. LLM reasoning + sample request

`llm_gemini.render()` currently returns a raw text blob, sanity-checked
for a leading `SecRule`. Change the prompt to request a structured JSON
envelope instead:

```json
{"rule_text": "...", "message": "...", "explanation": "..."}
```

Parse defensively: try `json.loads` on the response; if that fails, fall
back to today's raw-text behavior with `explanation=None` rather than
failing the whole candidate (same fail-soft philosophy as the rest of
this module — a response the model didn't format quite right should not
block drafting, it should just arrive without an explanation).

`store.CandidateRule` gains one new optional field: `explanation: str |
None`. `orchestrator.generate_candidates` passes it through to
`upsert_candidate` unchanged otherwise.

Sample request: `mining.Pattern` already carries
`sample_request_ids` (up to 3 real request IDs matching the pattern).
`generate_candidates` already has these in scope — store one, with a
short projection of its `canonical_path`/`canonical_query` (not the full
record), as `pattern.sample_request_id` / a new `sample` sub-field on the
candidate doc. `canonical_query` is not currently in
`_load_transactions`'s projection (`ml/app/mining/miner.py`) — widen that
projection to include it. Cheap (same query, one more field), still no
*new* Mongo round-trip.

Dashboard: each row grows a "Why flagged" block (Gemini's `explanation`,
falling back to "Drafted via template — no LLM reasoning available" for
stub rows) and, when a sample exists, a one-line "sample match" chip.
`scoring.confidence` / `scoring.expected_fp_rate` are already fetched for
every row today (Sure/Risk column) — reused verbatim as the "X% sure / Y%
risk" sentence, no new computation.

### 2. Trust tier / auto-approve

New setting (same pattern as every other operator knob in
`ml/app/settings.py`): `auto_approve_enabled` (bool, default **off** —
the user turns this on deliberately), `auto_approve_min_confidence`
(float, default 0.9), `auto_approve_max_fp_rate` (float, default 0.05),
`auto_approve_max_per_run` (int, default 3 — caps how many one mining run
can auto-promote, so a bad run can't silently flip a pile of rules live
unattended).

In `generate_candidates`, right after a candidate is inserted (not
refreshed — only a fresh pattern is eligible, never one an operator has
already seen and left pending/rejected): if `auto_approve_enabled`,
`provider_used` is a real LLM (not `"stub"`), and the just-computed
`scoring` clears both thresholds, and the per-run auto-approve count is
under the cap — call `store.approve_rule(...)` then
`promoter.promote_approved()`-equivalent for just this one rule,
with `actor="system (auto-approve)"`. This reuses `_transition` for both
hops, so `edit_history` reads exactly like a human did it, just with a
distinguishable actor string the dashboard can badge.

**Undo:** a new `undo_auto_approve(rule_id, actor)` in `store.py`/
`promoter.py`: calls `_transition(rule_id, PENDING, actor, "auto-approve
undone")` (already a legal transition), then calls the same
write-directory + reload routine `remove_expired()` uses today (renamed
to something generic like `sync_live_rules()` since it's no longer
expire-specific, called from both `remove_expired()` and this new path).
The row reappears in "Needs review" exactly like any other pending
candidate — no special-cased UI state.

### 3. Track-record stats

New endpoint `GET /api/rules/stats` (read-only, no new role beyond
existing `rule-op`/viewer access):

- Drafted counts grouped by `provider`, over a configurable window
  (default 30d) — one `aggregate()` over `rules_queue`.
- Approval rate: `(approved + live) / (approved + live + rejected)` per
  provider.
- Auto-approved count: `count_documents({"edit_history.actor":
  "system (auto-approve)"})`.
- Requests blocked by AI-drafted rules since going live: for every
  `status=live` rule with `provider != "stub"`, `count_documents` on
  `requests_collection()` where `rule_hits` contains that `rule_id` and
  `timestamp >= promoted_at`, summed. This is the only genuinely new
  cross-collection query in the whole feature; everything else reads
  fields that already exist.

  **Prerequisite bug fix (found in builder review):** `promoter.py`'s
  `promote_approved()` currently calls `mark_promoted()` on *every*
  `status=live` rule on every promotion run (`_write_live_rules()`
  returns the full live set, not just the newly-flipped ones), so
  `promoted_at` is really "last time the live directory was resynced,"
  not "when this rule first went live." This silently resets every other
  live rule's "since" window back to "now" each time anything new is
  approved — and auto-approve (section 2) will trigger this far more
  often than manual approval does today. Fix as part of this work:
  `mark_promoted()` should only stamp the rules that actually transitioned
  `approved -> live` in that specific call, not the whole resynced set.
  Confirmed by the user — in scope.

Dashboard: a four-tile strip at the top of the Rules Queue view (as
mocked up), fetched on page load alongside the existing candidates list,
refreshed on the same poll cycle the page already uses elsewhere.

## What's left to the builder

- Exact Gemini prompt wording for the `explanation` field (concise,
  operator-facing, one sentence — "why", not a essay).
- Whether the stats endpoint computes on every request or caches briefly
  (other dashboard panels already have a precedent to follow; match it).
- Minor UI layout details (tab/filter chip wording, exact badge colors) —
  the mockup is the reference, pixel-level polish is the builder's call.
