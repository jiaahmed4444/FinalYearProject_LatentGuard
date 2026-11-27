# Rules Queue AI Explainability + Trust Tier + Track Record — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Gemini-drafted candidate rules show their reasoning and a
sample matching request, let sufficiently-confident LLM-drafted rules go
live without a manual click (fully reversible, fully audited), and surface
a live, data-backed track record of how the AI drafting is actually doing.

**Architecture:** All three pieces extend the existing M8 (mining) / M9
(LLM drafting) / M10 (HITL queue) pipeline in place — no new services, no
new collections, no new state-machine states. New fields ride on the
existing `rules_queue` documents; the new trust tier reuses the
already-legal `pending -> approved -> live` and `live -> pending`
transitions; the new stats come from aggregating fields that already
exist (plus one bug fix so `promoted_at` is trustworthy).

**Tech Stack:** Python (FastAPI, pymongo) for the ML service; vanilla JS
for the dashboard. Tests run inside the `latentguard-ml` container via
`docker exec latentguard-ml python -m <module>` (no pytest, no local
Python — see `run_tests.sh`), following the existing
`test_<name>()` + `print("PASS ...")` + a `main()` counting
`N/M passed` convention already used in `ml/app/rulegen/test_scoring.py`.

**Spec:** `docs/superpowers/specs/2026-11-21-rules-queue-ai-explainability-design.md`

## Global Constraints

- Tests run via `docker exec latentguard-ml python -m app.<path>.<module>`, never local `python`/`pytest` (no local Python; `ml/app` isn't volume-mounted — code changes need `docker cp` into the running container to take effect before running tests, same as earlier this session).
- No new Mongo collections; no new rule-queue states.
- Auto-approve only ever applies to candidates drafted by a real LLM provider (`provider != "stub"`), never the template renderer.
- `auto_approve_enabled` defaults to **off**.
- Every new settings key follows the existing `Spec(...)` pattern in `ml/app/settings.py` — only `bool`/`int`/`choice`/`str` kinds exist; no new kind is to be added, so fractional thresholds are expressed as integer percentages (0-100), matching the existing `crs_anomaly_threshold` precedent.
- `_rule_to_payload`/`_serialize` already pass plain str/dict/list fields straight through the FastAPI JSON encoder with no special-casing required (confirmed: nested `datetime` values inside `edit_history` already serialize today without `_serialize` touching them) — no serializer changes needed for the new fields.
- The dashboard's rules-row delegated click handler (`dashboard/js/app.js`, the `els.rulesBody.addEventListener("click", ...)` block) already POSTs to `/api/rules/candidates/{id}/{data-rule-act value}` for any action string except `view`/`delete` — a new `revert` button needs **no new JS wiring**, only the endpoint and the button markup.

## Review Focus

1. **A pattern with zero `sample_request_ids`** (can happen — `Pattern.sample_request_ids` defaults to `[]`) must not crash the new sample-detail lookup or render a broken chip; it should just omit the sample.
2. **Gemini returning malformed/non-JSON output** (model ignores the new envelope format) must still produce a usable candidate with `explanation=None`, not drop the candidate or crash the mining run — same fail-soft contract the code already has for a missing `SecRule`.
3. **A mining run where every freshly-inserted candidate clears the auto-approve thresholds** must respect `auto_approve_max_per_run` and leave the rest pending, not auto-promote an unbounded batch.
4. **Settings validation**: `auto_approve_min_confidence_pct` / `auto_approve_max_fp_rate_pct` must reject out-of-range values (matching how every other `int` Spec already validates via `minimum`/`maximum`) rather than silently clamping or crashing the settings-update call.
5. **A rule with no `promoted_at`** (never promoted, or pre-existing data from before the bug fix) must not break the "requests blocked since going live" stat — it should be excluded from that specific sum, not raise, not count from the Unix epoch.

---

### Task 1: Fix `promoted_at` staleness bug + add `undo_auto_approve`

**Files:**
- Modify: `ml/app/rulegen/promoter.py`
- Test: `ml/app/rulegen/test_promoter.py` (new)

**Interfaces:**
- Consumes: `store.RuleStatus`, `store.list_rules`, `store._transition`, `store.mark_promoted` (all already imported in this file today).
- Produces: `promote_approved() -> dict[str, Any]` (same signature, fixed behavior: `mark_promoted` called only for rules that transitioned in *this* call). `undo_auto_approve(rule_id: int, actor: str) -> dict[str, Any]` (new) — returns `{"ok": bool, "rule": dict, "sync": dict}` where `sync` is `remove_expired()`'s existing return shape.

- [ ] **Step 1: Write the failing test for the `promoted_at` fix**

```python
def test_promote_approved_only_stamps_newly_flipped_rules(monkeypatch):
    # Seed: rule A already live with an old promoted_at; rule B newly approved.
    # After promote_approved(), A's promoted_at must be unchanged; B's must be set.
```
Use a fake/in-memory `rules_collection()` (follow the existing test files'
pattern of hand-built fixtures — `test_scoring.py` builds rows as plain
dicts rather than mocking pymongo; if `promoter.py`'s functions require a
real `Collection`, use `mongomock` if already a dependency, otherwise seed
and clean up against the real `latentguard-ml` test Mongo the way
`test_settings.py` / `test_alerts.py` already do — check those two files
first for the established fixture pattern before inventing a new one).

- [ ] **Step 2: Run test, verify it fails** — `docker exec latentguard-ml python -m app.rulegen.test_promoter`. Expected: FAIL, rule A's `promoted_at` changed.

- [ ] **Step 3: Implement the fix in `promote_approved()`**

Change the loop that calls `_transition(rid, LIVE, ...)` to collect the
successfully-flipped `rid`s into `flipped` (already done today). After
`written = _write_live_rules()`, replace `for rid in written:
mark_promoted(rid)` with `for rid in flipped: mark_promoted(rid)` —
`written` is still used for the return payload (`"written_files":
written`), just no longer drives the stamping.

- [ ] **Step 4: Write the failing test for `undo_auto_approve`**

```python
def test_undo_auto_approve_reverts_to_pending_and_resyncs_disk():
    # rule live with auto_approved=True -> undo_auto_approve(id, "operator")
    # -> status == "pending", edit_history has a "live"->"pending" entry,
    #    and the .conf file for that rule_id is gone from generated_dir()
```

- [ ] **Step 5: Run test, verify it fails** — expected: FAIL, function not defined.

- [ ] **Step 6: Implement `undo_auto_approve`**

```python
def undo_auto_approve(rule_id: int, actor: str) -> dict[str, Any]:
```
Body: `from .store import _transition; doc = _transition(int(rule_id), RuleStatus.PENDING, actor, "auto-approve undone")`, then `sync = remove_expired()` (already rewrites the live directory from whatever is now `status=live`, which no longer includes this rule, and reloads Coraza — reused as-is, no changes to `remove_expired()` itself). Return `{"ok": sync.get("ok", False), "rule": doc, "sync": sync}`.

- [ ] **Step 7: Run tests, verify both pass**

- [ ] **Step 8: Commit** — `git add ml/app/rulegen/promoter.py ml/app/rulegen/test_promoter.py && git commit -m "fix: only stamp promoted_at for newly-live rules; add undo_auto_approve"`

---

### Task 2: Miner captures a sample request's path + query

**Files:**
- Modify: `ml/app/mining/miner.py`
- Test: `ml/app/mining/test_miner.py` (new — check if one already exists first; none was found in the earlier repo scan, so create it)

**Interfaces:**
- Consumes: nothing new.
- Produces: `Pattern.sample: dict[str, Any] | None` — new field, shape `{"request_id": str, "method": str, "path": str, "query": str}` or `None` when the pattern has no matching transaction (Review Focus #1). `Pattern.to_dict()` includes `"sample"` in its output alongside the existing keys.

- [ ] **Step 1: Write the failing test**

```python
def test_pattern_sample_includes_query_string():
    # Build a fake collection/cursor (or call record_to_items + the loader
    # directly against hand-built docs, matching test_scoring.py's _row()
    # helper style) where one doc has canonical_query="q=1=1--".
    # Assert mine_patterns(...)["patterns"][0]["sample"]["query"] == "q=1=1--"

def test_pattern_with_no_matching_transaction_has_null_sample():
    # An itemset combination that cannot occur given the fixture data ->
    # Pattern.sample is None, not a crash.
```

- [ ] **Step 2: Run tests, verify failure** — `docker exec latentguard-ml python -m app.mining.test_miner`

- [ ] **Step 3: Implement**

Widen `_load_transactions`'s projection dict (line ~159-170) to include
`"canonical_query": 1`. Change its return type from `tuple[list[list[str]],
list[str]]` to `tuple[list[list[str]], list[str], list[dict[str, Any]]]`
— the third list holds one `{"request_id":, "method":, "path":,
"query":}` dict per transaction, built from the same `doc` already being
iterated (use `doc.get("path") or doc.get("canonical_path") or ""` for
`path`, matching `record_to_items`'s own fallback). Update `mine_patterns`
(its only caller) to unpack three values instead of two.

Add a new function (or extend `_samples_for_itemset`) that, given an
itemset and the parallel `transactions`/`request_ids`/`details` lists,
returns the **first** matching transaction's detail dict, or `None` if
none match. Set `Pattern.sample` from it in the loop inside
`mine_patterns` where `Pattern(...)` is constructed.

Add `sample: dict[str, Any] | None = None` to the `Pattern` dataclass and
`"sample": self.sample` to `to_dict()`.

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Commit** — `git add ml/app/mining/miner.py ml/app/mining/test_miner.py && git commit -m "feat: mining patterns carry a sample request (path+query) for display"`

---

### Task 3: Gemini returns a structured explanation alongside the rule

**Files:**
- Modify: `ml/app/rulegen/llm_gemini.py`
- Test: `ml/app/rulegen/test_llm_gemini.py` (new)

**Interfaces:**
- Consumes: nothing new from other tasks.
- Produces: `render(items: list[str], rule_id: int) -> tuple[str, str, str | None] | None` — **signature change**: now a 3-tuple `(rule_text, message, explanation)` instead of today's 2-tuple. `explanation` is `None` when the model's response wasn't parseable JSON (fail-soft, Review Focus #2) — this still counts as a successful render (not a `None` return), since a missing explanation is not a reason to fall back to the stub renderer.

- [ ] **Step 1: Write the failing tests**

```python
def test_render_parses_json_envelope_with_explanation(monkeypatch):
    # Mock httpx.post to return {"candidates":[{"content":{"parts":[{"text":
    #   '{"rule_text": "SecRule ...", "message": "...", "explanation": "..."}'
    # }]}}]}
    # Assert render(...) == (rule_text, message, explanation)

def test_render_falls_back_to_none_explanation_on_non_json_output(monkeypatch):
    # Mock httpx.post to return the OLD-style raw SecRule text (no JSON) --
    # must still return (rule_text, msg, None), not None overall.
```

- [ ] **Step 2: Run tests, verify failure**

- [ ] **Step 3: Implement**

Update `_PROMPT` to ask for the JSON envelope `{"rule_text": "...",
"message": "...", "explanation": "..."}` (one sentence, operator-facing,
plain English — explicitly: *why* this pattern was flagged, not a
restatement of the rule syntax) instead of "Return the rule directives
only." Update `render()`: after getting `text` from the response, try
`json.loads(_clean_output(text))`; on success, pull `rule_text`/`message`/
`explanation` from the parsed dict (still sanity-check `"SecRule" in
rule_text` and still force-correct the `id:` the same way as today). On
`json.JSONDecodeError` (or any missing `rule_text` key), fall back to
treating the whole cleaned text as `rule_text` exactly as the current
code does, with `explanation = None`.

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Update the one caller** — `orchestrator._render()` currently returns `(rule_text, message, provider_used)`; change it to `(rule_text, message, explanation, provider_used)`, threading the new value from `llm_gemini.render()`'s 3-tuple through (the `gemini` branch) and `None` through (the `stub` branch, via `_stub_render` which stays a 2-tuple — `_render` just supplies `explanation=None` for that branch). This edit belongs in Task 6, not here — leave `orchestrator.py` untouched in this task so Task 3 stays independently testable; Task 6 is the one that changes `_render`'s call sites.

- [ ] **Step 6: Commit** — `git add ml/app/rulegen/llm_gemini.py ml/app/rulegen/test_llm_gemini.py && git commit -m "feat: gemini provider returns a plain-English explanation alongside the rule"`

---

### Task 4: Candidate documents carry `explanation`, `sample`, `auto_approved`

**Files:**
- Modify: `ml/app/rulegen/store.py`
- Test: extend `ml/app/rulegen/test_scoring.py`'s sibling — create `ml/app/rulegen/test_store.py` (new)

**Interfaces:**
- Consumes: nothing new from other tasks (this task only changes the document shape and the function signatures around it; it does not call `llm_gemini` or `miner` directly).
- Produces: `CandidateRule` gains `explanation: str | None = None`, `sample: dict[str, Any] | None = None`, `auto_approved: bool = False`. `upsert_candidate(..., explanation: str | None = None, sample: dict[str, Any] | None = None)` — two new optional keyword params, both also refreshed on a duplicate-fingerprint match (alongside the existing `message`/`tags` refresh), matching the design doc's call ("LLM commentary is metadata, not an operator edit — refresh it like `message`, not protect it like `rule_text`"). `auto_approved` is **not** a constructor-time concern here — it's set later by the approve step in Task 6 via a direct field update, so add a small helper: `mark_auto_approved(rule_id: int) -> None` that does `rules_collection().update_one({"rule_id": int(rule_id)}, {"$set": {"auto_approved": True}})`.

- [ ] **Step 1: Write the failing tests**

```python
def test_upsert_candidate_stores_explanation_and_sample():
    # New fingerprint -> doc has explanation, sample as passed in; auto_approved defaults False.

def test_upsert_candidate_refreshes_explanation_on_duplicate_fingerprint():
    # Same fingerprint twice, second call with a different explanation ->
    # stored explanation is the SECOND call's value (refreshed), matching
    # how message/tags already refresh today.

def test_mark_auto_approved_sets_flag():
```

- [ ] **Step 2: Run tests, verify failure**

- [ ] **Step 3: Implement** — add the three fields to `CandidateRule` and `to_doc()`; add the two new keyword params to `upsert_candidate`, including them in `refreshed_fields` (always, not conditionally — unlike `scoring` which is conditionally refreshed because it's sometimes not recomputed, `explanation`/`sample` are recomputed every time a pattern resurfaces so they're set unconditionally, same as `message`/`tags`); add `mark_auto_approved`.

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Commit** — `git add ml/app/rulegen/store.py ml/app/rulegen/test_store.py && git commit -m "feat: candidate docs carry explanation, sample, and an auto_approved flag"`

---

### Task 5: Auto-approve settings

**Files:**
- Modify: `ml/app/settings.py`
- Test: extend `ml/app/test_settings.py` (existing file — follow its established pattern for asserting a new Spec validates/round-trips)

**Interfaces:**
- Consumes: nothing.
- Produces: four new keys in `SETTING_SPECS`: `auto_approve_enabled` (bool, default `False`), `auto_approve_min_confidence_pct` (int, default `90`, minimum `50`, maximum `100`, unit `"%"`), `auto_approve_max_fp_rate_pct` (int, default `5`, minimum `0`, maximum `50`, unit `"%"`), `auto_approve_max_per_run` (int, default `3`, minimum `1`, maximum `50`, unit `"rules"`). Read elsewhere via the existing `settings.get("auto_approve_enabled")` etc. — no new accessor function needed, `get()` already works generically.

- [ ] **Step 1: Write the failing test** — `test_auto_approve_specs_validate_and_round_trip()`: call `settings.update({"auto_approve_enabled": True, "auto_approve_min_confidence_pct": 95}, actor="test")`, assert no errors, assert `settings.get("auto_approve_enabled") is True` and `settings.get("auto_approve_min_confidence_pct") == 95`; also assert an out-of-range value (e.g. `auto_approve_max_fp_rate_pct: 999`) returns a validation error (Review Focus #4), matching how an existing out-of-range `int` Spec test already asserts this for a different key — copy that pattern.

- [ ] **Step 2: Run test, verify failure**

- [ ] **Step 3: Implement** — add the four `Spec(...)` entries under a new `# ---- rule drafting trust tier ----` comment block near `llm_provider`/`mining_emit_cap`.

- [ ] **Step 4: Run test, verify pass**

- [ ] **Step 5: Commit** — `git add ml/app/settings.py ml/app/test_settings.py && git commit -m "feat: operator-configurable auto-approve thresholds for LLM-drafted rules"`

---

### Task 6: Wire auto-approve + explanation/sample into the orchestrator

**Files:**
- Modify: `ml/app/rulegen/orchestrator.py`

**Interfaces:**
- Consumes: `llm_gemini.render()`'s new 3-tuple (Task 3), `store.upsert_candidate(..., explanation=, sample=)` (Task 4), `store.mark_auto_approved`, `store.approve_rule` (already exists, unchanged), `promoter.promote_approved` (already exists; Task 1's fix applies automatically), `settings.get(...)` for the four new keys (Task 5), `Pattern.to_dict()`'s new `"sample"` key (Task 2).
- Produces: `generate_candidates(...)`'s return dict gains one new key: `"auto_approved": list[int]` (rule IDs that were auto-promoted this run), alongside the existing `inserted`/`refreshed`/`skipped`.

- [ ] **Step 1: Write the failing test**

Extend (or create) `ml/app/rulegen/test_orchestrator.py`:
```python
def test_high_confidence_llm_pattern_auto_approves_when_enabled():
    # settings: auto_approve_enabled=True, min_confidence_pct=90, max_fp_rate_pct=5
    # pattern scoring: confidence=0.95, expected_fp_rate=0.02; provider="gemini"
    # -> generate_candidates(...) result["auto_approved"] contains the rule_id,
    #    and the stored doc's status == "live", auto_approved == True

def test_stub_provider_never_auto_approves_regardless_of_confidence():
    # Same high scoring, but provider resolves to "stub" (no key configured)
    # -> rule stays "pending", result["auto_approved"] == []

def test_auto_approve_max_per_run_caps_the_batch():
    # 5 patterns all clearing the threshold, auto_approve_max_per_run=3
    # -> exactly 3 end up live, the other 2 stay pending
```

- [ ] **Step 2: Run tests, verify failure**

- [ ] **Step 3: Implement**

In `_render()`, change the gemini branch to unpack 3 values from
`llm_gemini.render(...)` and return a 4-tuple `(rule_text, message,
explanation, "gemini")`; the stub branch (`_stub_render`) still returns
2 values, so wrap it as `(rule_text, msg, None, "stub")`. Update
`_render`'s own return type annotation accordingly.

In `generate_candidates`, after computing `scoring` and before/around the
existing `upsert_candidate` call: pass `explanation=explanation,
sample=pat.get("sample")` through. After the `was_inserted` branch,
if `was_inserted` (never for a refreshed duplicate — an operator may
already have looked at it) and `settings.get("auto_approve_enabled")` and
`provider_used != "stub"` and a running `auto_approved_this_run` counter
is still under `settings.get("auto_approve_max_per_run")`:
compute `confidence_pct = (scoring.get("confidence") or 0) * 100` and
`fp_pct = (scoring.get("expected_fp_rate") or 100) * 100` (treat an
unscored candidate — `confidence is None` — as ineligible, i.e. default
the FP side high and confidence side low so missing data never
auto-approves); if `confidence_pct >= settings.get("auto_approve_min_confidence_pct")`
and `fp_pct <= settings.get("auto_approve_max_fp_rate_pct")`: call
`store.approve_rule(real_id, actor="system (auto-approve)")`, then
`store.mark_auto_approved(real_id)`, append `real_id` to a local
`auto_approved: list[int]` and increment the counter.

After the main `for pat_index, pat in enumerate(emitting)` loop (not
inside it — mirrors the existing bulk-approve endpoint's comment that
Coraza promotion "runs ONCE after the batch rather than per rule"): if
`auto_approved` is non-empty, call `promoter.promote_approved()` once to
flip every just-approved rule to live, write the directory, and
hot-reload.

Add `"auto_approved": auto_approved` to the function's return dict.

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Commit** — `git add ml/app/rulegen/orchestrator.py ml/app/rulegen/test_orchestrator.py && git commit -m "feat: auto-approve high-confidence LLM-drafted rules, capped per run"`

---

### Task 7: API — revert endpoint, auto-approved filter, stats endpoint

**Files:**
- Modify: `ml/app/api.py`

**Interfaces:**
- Consumes: `promoter.undo_auto_approve` (Task 1), `store.list_rules` (existing, extended usage), `requests_collection()` / `rules_collection()` (existing).
- Produces: `POST /rules/candidates/{rule_id}/revert` (role-gated same as approve/reject); `GET /rules/candidates?auto_approved=true` filter support; `GET /rules/stats?window_days=30`.

- [ ] **Step 1: Write the failing tests**

Follow the existing test convention for API-layer logic in this codebase
— these modules don't spin up a FastAPI TestClient today (no such pattern
found in the repo scan); instead, test the **query-building / aggregation
logic** as a plain function extracted from the route, the way
`rules_candidates_list` already delegates to `list_rules()`. Concretely:
- `test_list_rules_filters_by_auto_approved()` — exercise `store.list_rules` directly with the new optional filter (see Step 3 below for exactly what changes there).
- `test_rule_stats_excludes_rules_with_no_promoted_at()` (Review Focus #5) and `test_rule_stats_counts_blocked_requests_since_promotion()` — exercise a new, separately-testable function `compute_rule_stats(window_days: int) -> dict` (defined in `ml/app/rulegen/orchestrator.py` or a new small `ml/app/rulegen/stats.py` — put it in a new file since it touches both `rules_collection()` and `requests_collection()` and doesn't belong in `orchestrator.py`'s drafting concerns) with hand-built Mongo fixtures, same style as `test_scoring.py`.

- [ ] **Step 2: Run tests, verify failure**

- [ ] **Step 3: Implement**

`store.list_rules(status=..., limit=..., auto_approved: bool | None =
None)` — add the optional kwarg; when not `None`, add `{"auto_approved":
auto_approved}` to the query dict.

New file `ml/app/rulegen/stats.py`:
```python
def compute_rule_stats(window_days: int = 30) -> dict[str, Any]:
```
Returns: `drafted_by_provider: dict[str, int]` (group `rules_queue` by
`provider` where `created_at >= now - window_days`), `approval_rate_by_provider: dict[str, float]`
(`(approved+live) / (approved+live+rejected)` per provider, same window),
`auto_approved_count: int` (`count_documents({"auto_approved": True})`),
`requests_blocked_by_ai_rules: int` — iterate `list_rules(status="live")`
where `provider != "stub"` **and `promoted_at is not None`** (Review
Focus #5 — skip rules missing it rather than treating `None` as an
unbounded lower bound), sum
`requests_collection().count_documents({"rule_hits": rule["rule_id"],
"timestamp": {"$gte": rule["promoted_at"]}})` per rule.

In `api.py`: extend `rules_candidates_list` with `auto_approved:
bool | None = Query(default=None)`, threaded into `list_rules(...)`.
Add:
```python
@router.post("/rules/candidates/{rule_id}/revert", ...,
             dependencies=[Depends(require_role(*Role.RULE_OPERATORS))])
def rules_candidates_revert(rule_id: int, request: Request) -> dict[str, Any]:
```
Body: `actor = _request_actor(request)`, call
`promoter.undo_auto_approve(rule_id, actor)`, 404/409 on `KeyError`/
`ValueError` exactly like the sibling approve/reject routes.
```python
@router.get("/rules/stats", ..., dependencies=[Depends(require_role(*Role.RULE_VIEWERS))])
def rules_stats(window_days: int = Query(default=30, ge=1, le=365)) -> dict[str, Any]:
    from .rulegen.stats import compute_rule_stats
    return compute_rule_stats(window_days)
```
(Use whatever read-only role constant the rest of the GET routes in this
file already use for the rules area — check `Role.RULE_OPERATORS` vs a
separate viewer-level constant before picking; match the existing
`GET /rules/candidates` route's own `dependencies` exactly, since stats
should be at least as visible as the queue itself.)

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Commit** — `git add ml/app/api.py ml/app/rulegen/stats.py ml/app/rulegen/store.py ml/app/rulegen/test_stats.py && git commit -m "feat: revert endpoint, auto-approved filter, and /rules/stats"`

---

### Task 8: Dashboard — stats strip, reasoning in the modal, revert button

**Files:**
- Modify: `dashboard/index.html`, `dashboard/js/app.js`

**Interfaces:**
- Consumes: `GET /api/rules/stats` (Task 7), the new `explanation`/`sample`/`auto_approved` fields already present in every `/api/rules/candidates` row payload (Task 4, flows through automatically — no payload-shaping changes needed per the Global Constraints note on `_serialize`).
- Produces: nothing further consumed by later tasks (last task in the plan).

- [ ] **Step 1: Add the stats strip markup**

In `dashboard/index.html`, inside `#view-rules`, above the existing
`.rules-filters` card: four `.lg-stat`-equivalent tiles reusing this
dashboard's own existing stat-tile CSS class (check `dashboard/assets/style.css`
for whatever class the topbar health pills or metrics KPI tiles already
use — reuse it rather than inventing new CSS, per "follow established
patterns" in this project's own CLAUDE.md-equivalent conventions)
showing: drafted (by provider), approval rate, auto-approved count,
requests blocked by AI rules. Static placeholders initially (`-`), filled
by JS.

- [ ] **Step 2: Add `refreshRuleStats()` in `dashboard/js/app.js`**

Follow the exact pattern of `refreshThreatIntel()` (fetch, null-check,
update a handful of `els.*` text nodes) — add it to the same place other
per-tab refresh functions are invoked from (the view-switch / poll-cycle
logic that already calls `refreshRules()` when the Rules tab is shown).

- [ ] **Step 3: Add the "Why flagged" section to `openRuleModal`**

In the `ruleModal.body.innerHTML` template (around the existing `Verdict
aid` section), add a new `.modal-section` rendering `r.explanation` (or
"Drafted via template — no LLM reasoning available" when null/stub) and,
when `r.sample` is present, a one-line sample chip (`r.sample.method`,
`r.sample.path`, `r.sample.query`).

- [ ] **Step 4: Add the revert action for auto-approved live rules**

In `renderRuleActions(r)`: in the branch handling `r.status === "live"`
(alongside whatever that branch already renders), when `r.auto_approved`
is true, add `<button class="btn btn-sm" data-rule-act="revert" ...>Undo auto-approve</button>` — no new click-handler code needed (Global
Constraints note), the existing delegated handler already POSTs to
`/api/rules/candidates/{id}/revert`.

- [ ] **Step 5: Add the "Auto-approved" filter chip**

In `.rules-filters`, add one more `<button class="chip" data-rule-status="live" data-auto-only="1">` alongside the existing status chips; the
chip-click handler (wherever `data-rule-status` is currently read to set
`rulesState.status`) needs a one-line addition to also set an
`rulesState.autoOnly` flag and have `refreshRules()` add `&auto_approved=true`
to its query string when set.

- [ ] **Step 6: Manual verification (no JS test harness in this repo)**

Per this project's own standing rule ("verify visually, not just by
reading code" — UI bugs have shipped invisible before): run the stack,
trigger a mining run with a high-confidence Gemini-drafted pattern and
`auto_approve_enabled=true`, confirm in the browser that (a) it appears
directly under "Auto-approved" with an "Undo" button, not in "Needs
review"; (b) clicking Undo moves it back to pending and the corresponding
`.conf` file is gone from the generated-rules volume; (c) the stats strip
shows non-zero, non-hardcoded numbers that change after the above.
Screenshot both states.

- [ ] **Step 7: Commit** — `git add dashboard/index.html dashboard/js/app.js && git commit -m "feat: Rules Queue shows AI reasoning, auto-approve tier, and track-record stats"`
