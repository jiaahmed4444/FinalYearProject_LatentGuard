# Pipeline Demo Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One new dashboard page with a "Run demo" button that fires real
traffic through the real system and shows, in order, each layer catching
or learning from it: rule-engine block, AI-only block, mined pattern,
drafted rule, logged incident.

**Architecture:** One new backend endpoint orchestrates the whole
sequence server-side (real HTTP calls to the live proxy, then in-process
calls into the existing mining/drafting/alerts code — no new detection
logic), returns one JSON result; one new frontend page renders it as five
stage cards.

**Tech Stack:** Python/FastAPI (backend), vanilla JS (dashboard), httpx
for the outbound attack requests.

**Spec:** `docs/superpowers/specs/2026-11-25-pipeline-demo-page-design.md`

## Global Constraints

- Real traffic only — no synthetic/fake IP. Use the real machine's real
  IP for `X-Forwarded-For`, same convention as `attacks/run_attacks.py`.
- No tagging/exclusion of demo results from real aggregates — they count
  as real data in Alerts, Rules Queue, and `/api/rules/stats`, per the
  user's explicit choice.
- Classic attack payload (verified live, `rule_action: block`,
  `ml_action` never set): `GET /?q=%27%20OR%201=1--`
- Novel attack payload (verified live against the current model,
  `rule_action: allow`, `final_action: block`, `ml_action: block`,
  `normalized_score: 0.8455`): `GET /rest/products/search?q=<90-char
  random alphanumeric string>` — generate a fresh random string per
  request (not the same literal string every time, so repeated sends
  aren't trivially deduplicated anywhere and each is a genuine distinct
  request).
- Repetition count N for the novel attack is NOT a fixed constant — read
  `settings.get("alert_burst_threshold")` (default 8) at run time and use
  `N = burst_threshold + 3` (a small margin so the real incident gate
  reliably clears even with off-by-one timing).
- Nothing gets committed — leave all changes uncommitted, same as every
  other change sitting in the tree right now.
- No new Mongo collections, no new detection/scoring logic, no changes to
  Coraza rules or the AE/HDBSCAN model.

## Review Focus

1. **The proxy or ML service is unreachable when the demo runs** (e.g. a
   container restarted mid-demo) — the endpoint must return a clear
   partial-failure result (which stages succeeded, which didn't), not a
   500 that loses everything already accomplished.
2. **Mining finds zero patterns** (e.g. `min_support` set too high, or the
   burst didn't actually repeat identically) — the endpoint must say so
   plainly in its response, not silently return an empty "candidate"
   stage that the frontend renders as broken.
3. **No incident matches afterward** (burst threshold raised by an
   operator between settings read and alert computation, or the real
   local IP can't be determined) — same: report this stage as
   "not found" rather than crashing the whole response.
4. **The frontend's "Run demo" button double-clicked** while a run is
   already in flight — must disable itself during the call so a second
   overlapping run can't fire a confusing double burst.
5. **A fresh page load before any demo has ever been run** — the five
   stage cards must show an obvious empty/placeholder state, not blank
   space or a JS error trying to render `undefined`.

---

### Task 1: Backend orchestration endpoint

**Files:**
- Create: `ml/app/demo_pipeline.py`
- Modify: `ml/app/api.py` (new route)
- Test: `ml/app/test_demo_pipeline.py`

**Interfaces:**
- Consumes: `ml/app/mining/miner.py`'s `MinerConfig`, `mine_patterns`;
  `ml/app/rulegen/orchestrator.py`'s `generate_candidates`; `ml/app/alerts.py`'s
  `build_incidents`; `ml/app/settings.py`'s `get`; `ml/app/db.py`'s
  `requests_collection`.
- Produces: `run_demo_pipeline() -> dict[str, Any]` with keys
  `classic_attack` (the audit row dict or `None` if unreachable),
  `novel_attacks` (list of audit row dicts actually captured),
  `novel_block_summary` (`{"sent": int, "blocked_by_ml": int}`),
  `mining` (the raw `mine_patterns` result dict),
  `candidate` (the matching rule doc from `generate_candidates`'s
  `inserted`/`refreshed` lists, or `None`), `incident` (the matching
  incident dict from `build_incidents`, or `None`), and `errors`
  (`list[str]`, one entry per stage that didn't complete, empty on full
  success).

- [ ] **Step 1: Write the failing tests**

```python
def test_run_demo_pipeline_reports_partial_failure_when_proxy_unreachable(monkeypatch):
    # Point PROXY_BASE at an unused port; assert classic_attack is None,
    # novel_attacks is [], and errors contains a message naming the stage.

def test_run_demo_pipeline_reports_zero_patterns_found(monkeypatch):
    # Monkeypatch mine_patterns to return {"patterns": [], ...}; assert
    # candidate is None and errors contains a message saying mining found
    # nothing, not a silently-empty candidate.

def test_run_demo_pipeline_reports_no_matching_incident(monkeypatch):
    # Monkeypatch build_incidents to return []; assert incident is None
    # and errors names that stage, rest of the result is still populated.
```

Follow this codebase's existing no-framework test style (plain
`test_*()` functions + `print("PASS ...")`, see
`ml/app/rulegen/test_orchestrator.py` for the closest precedent:
real Mongo-backed calls with hand-seeded/cleaned-up fixtures, monkeypatch
only the narrow things each test needs to force (reuse whatever
monkeypatch mechanism `ml/app/rulegen/test_llm_gemini.py` already
established for mocking `httpx.post`, applied here to mock
unreachable-proxy / empty-mining-result scenarios instead of a real
down container).

- [ ] **Step 2: Run tests, verify they fail**

`docker exec latentguard-ml python -m app.test_demo_pipeline`
Expected: FAIL, `run_demo_pipeline` not defined.

- [ ] **Step 3: Implement `ml/app/demo_pipeline.py`**

```python
def _local_ip() -> str: ...  # port attacks/run_attacks.py's get_local_ip() logic verbatim
def _send(proxy_base: str, path: str, client_ip: str) -> dict[str, Any] | None: ...
    # One httpx.get with X-Forwarded-For=client_ip, User-Agent same as
    # attacks/run_attacks.py's UA_DEFAULT; on success, read back the audit
    # row via requests_collection().find_one({"request_id": ...}) keyed off
    # the X-LatentGuard-Request-ID response header; return None (not raise)
    # on any connection error, so the caller can record a partial failure.
def run_demo_pipeline() -> dict[str, Any]: ...
```

Body follows the spec's Approach section numbered steps 1-5 exactly:
classic attack once, novel attack `N = settings.get("alert_burst_threshold") + 3`
times (fresh random 90-char alnum string each send), `mine_patterns`
scoped to a short lookback (1 hour) with a low `min_support` (0.02) so
the dominant repeated burst clears it trivially, `generate_candidates`
on the result, then `build_incidents` filtered to this run's
`client_ip`. Every stage wrapped so a failure appends to `errors` and
leaves that key `None`/empty rather than raising past it — the function
must always return a result dict, never propagate an exception for a
single stage's failure.

- [ ] **Step 4: Run tests, verify they pass**

- [ ] **Step 5: Add the route in `ml/app/api.py`**

```python
@router.post("/demo/pipeline/run", tags=["demo"],
             summary="Fire a real classic + real novel attack, mine/draft/alert on the result",
             dependencies=[Depends(require_role(*Role.RULE_OPERATORS))])
def demo_pipeline_run() -> dict[str, Any]:
    from .demo_pipeline import run_demo_pipeline
    return run_demo_pipeline()
```

Match the role dependency `/mining/run` already uses exactly (read it
from the file, don't guess).

- [ ] **Step 6: Commit**

```bash
git add ml/app/demo_pipeline.py ml/app/test_demo_pipeline.py ml/app/api.py
git commit -m "feat: pipeline-demo backend orchestration endpoint"
```

---

### Task 2: Dashboard page

**Files:**
- Modify: `dashboard/index.html` (new sidebar link + `#view-pipeline` section)
- Modify: `dashboard/js/app.js` (new render function + click handler)

**Interfaces:**
- Consumes: `POST /api/demo/pipeline/run`'s response shape from Task 1
  (`classic_attack`, `novel_attacks`, `novel_block_summary`, `mining`,
  `candidate`, `incident`, `errors`).
- Produces: nothing consumed by a later task (last task in this plan).

- [ ] **Step 1: Add the sidebar link and page markup**

In `dashboard/index.html`: a new `<a class="sidebar-link"
data-route="pipeline">Pipeline Demo</a>` alongside the existing nav
links, and a new `<section id="view-pipeline" class="view">` with a
"Run demo" button and five empty stage-card placeholders (reuse the
`.lg-row`/`.lg-badge`/`card` classes already built for the Rules Queue
rebuild — no new CSS needed unless a genuinely new shape comes up during
implementation).

- [ ] **Step 2: Add the JS wiring in `dashboard/js/app.js`**

```js
async function runPipelineDemo() { ... }
function renderPipelineResult(result) { ... }
```

`runPipelineDemo()`: disable the button, `await fetchJSON("/api/demo/pipeline/run", {method: "POST", ...})`,
re-enable the button in a `finally`, call `renderPipelineResult` with
the response (or render an error state if `fetchJSON` returned `null`).
`renderPipelineResult(result)`: fills each of the five stage cards from
the response's fields — "not found"/"no pattern found"/etc. placeholder
text for any field that's `None` because `result.errors` named that
stage, not a blank card. Link the candidate card to the Rules Queue
(e.g. `#rules` route) and the incident card to Alerts, rather than
duplicating their full detail inline.

- [ ] **Step 3: Manual live verification**

Run the stack, click "Run demo" for real, confirm: the classic-attack
card shows a real blocked request with no ML involvement; the
novel-attack card shows the real block-by-ML-only summary; the mined
pattern, drafted candidate, and incident cards link through to real,
freshly-created rows in Rules Queue and Alerts. Click it a second time
immediately after and confirm the button disables during the call and
the second run's results don't visually mix with stale first-run data.

- [ ] **Step 4: Commit**

```bash
git add dashboard/index.html dashboard/js/app.js
git commit -m "feat: Pipeline Demo page — one click, five real stages"
```

## Self-review notes

- Spec coverage: all five Approach steps (classic send, novel send,
  mining, drafting, incident lookup) map to Task 1's `run_demo_pipeline`;
  the dedicated-page requirement maps to Task 2. The "resolved during
  builder check" items (live threshold read, shared incident, real IP)
  are all pinned as exact values/behavior in Global Constraints and
  Task 1 Step 3, not left open.
- Review Focus: all 5 items map to Task 1's three failing tests (items
  1-3) and Task 2's manual verification step (items 4-5, which are UI
  button-state/empty-state behavior no backend test can cover).
