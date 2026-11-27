# Pipeline Demo page

Status: draft, awaiting approval.

## Intent / why

The user wants to actually *see* LatentGuard's layers work together as one
story, not just trust that each piece works in isolation: a classic attack
with a known signature gets stopped by the rule engine alone; a novel
attack with no matching signature slips past the rule engine but gets
caught by the ML layer; that burst gets mined into a pattern; a rule gets
drafted from it into the Rules Queue; an incident shows up in Alerts. This
needs to be a dedicated page, with a single button, showing real backend
data at every stage — not a slideshow, not canned numbers. It should be
re-runnable (for a supervisor meeting or the viva), not a one-off script.

## Goals

1. One new dashboard page, one "Run demo" button.
2. Clicking it genuinely fires real HTTP traffic at the real proxy, picks
   up real audit rows, runs a real FP-Growth mining pass, and surfaces
   whatever that mining pass actually produced.
3. The page shows, concretely: (a) the classic attack's audit row and that
   it was blocked with zero ML involvement; (b) the novel attack's audit
   rows and that the rule engine allowed each one while the ML layer
   blocked it; (c) the mining pattern that was found; (d) the candidate
   rule it drafted, linked into the Rules Queue; (e) the resulting Alerts
   incident/timeline.
4. Nothing here auto-approves the drafted rule — that stays the operator's
   own click in the Rules Queue, same as any other mined candidate. The
   demo's job is to make the pipeline visible, not to shortcut HITL.

## Non-goals

- Not CI/CD, not a build/deploy pipeline — unrelated meaning of the word.
- Not changing any detection logic (Coraza rules, AE/HDBSCAN, consensus
  thresholds) to make the demo "work better." The two example payloads
  are chosen to suit the *existing*, unmodified system.
- Not a real-time/streaming UI (WebSocket push, step-by-step server
  events). The whole sequence runs server-side in one request and
  returns one result; the page reveals the five stages from that single
  response. The sequence itself (bare HTTP calls + one mining pass) is
  fast enough — well under half a minute — that a staged reveal on return
  still reads as "watching it happen," without the complexity of a live
  push channel for a demo feature.

## Anti-goals

- The demo must never auto-approve or promote anything — it only creates
  a *pending* candidate, exactly like the existing miner.
- The demo's synthetic traffic must not quietly poison future training
  data in a way nobody can trace — it needs an identifiable User-Agent
  (matching the project's existing convention for the benign crawler and
  the red-team traffic generator) so it can be filtered out or audited
  later if needed.

## Constraints

- Reuses `ml/app/mining/miner.py` (`mine_patterns`) and
  `ml/app/rulegen/orchestrator.py` (`generate_candidates`) exactly as the
  existing `/api/mining/run` route already does — no new mining/drafting
  logic.
- Reuses `ml/app/alerts.py`'s existing `build_incidents`/`build_timeline`
  to surface the resulting incident — no new alerting logic.
- The two example payloads must be real, live-verified against the
  current trained model before this is called done: the classic attack
  must show `rule_action: block`; the novel attack must show
  `rule_action: allow` and `final_action: block` on the *current* running
  model, confirmed by actually sending it and reading the audit row —
  not assumed from feature theory alone.
- Dashboard: follow established patterns (`fetchJSON`, the existing
  sidebar nav / `data-route` convention, existing card/badge CSS classes
  added for the Rules Queue rebuild earlier tonight).
- Nothing in this feature gets committed until the user says so,
  consistent with every other uncommitted change sitting in the tree
  right now.

## Approach

Single new backend endpoint, `POST /api/demo/pipeline/run`
(role-gated the same way `/api/mining/run` already is), implemented in a
new small module `ml/app/demo_pipeline.py` (mirrors the existing
`stats.py` precedent: new cross-cutting read/orchestration logic gets its
own file rather than bloating `api.py` or `orchestrator.py`). It:

1. Sends the classic attack payload once via `httpx` directly to the
   live proxy, with a distinct User-Agent (e.g.
   `LatentGuard-PipelineDemo/1.0`), waits briefly, then reads back its
   own audit row by `request_id` (the proxy returns
   `X-LatentGuard-Request-ID` on every response — already used
   elsewhere in this codebase for the copy-as-curl feature).
2. Sends the novel payload N times the same way (N determined during
   build — enough for FP-Growth's `min_support` to treat it as frequent
   given the current audit log size), reads back each audit row.
3. Calls `mine_patterns` + `generate_candidates` directly (not over HTTP
   — same in-process call the `/mining/run` route itself makes),
   scoped to a short lookback window so it mines exactly this fresh
   burst, not the whole historical log.
4. Looks up whichever candidate(s) that mining pass inserted/refreshed
   whose pattern contains this run's items, and whichever alert
   incident now covers this burst's source identity.
5. Returns one JSON object: the classic-attack row, the novel-attack
   rows + a block-rate summary, the mining result, the matching
   candidate rule(s), and the matching incident — everything the page
   needs to render all five stages from a single response.

Frontend: new sidebar entry (`data-route="pipeline"`), a new
`#view-pipeline` section with a "Run demo" button and five stage cards
(empty/placeholder until a run completes), populated from the one
endpoint's response with a brief staggered CSS reveal between stages.
Each stage links to the relevant existing page (Request Log row, Rules
Queue candidate, Alerts incident) rather than duplicating their full
detail.

Two things were considered and set aside:
- **A literal standalone script** (the original plan, before the user
  asked for a dedicated page) — set aside because the user explicitly
  asked for a page, not a terminal tool.
- **A streaming/live-updating UI** (watch each stage happen in real
  time via polling or a websocket) — set aside as more engineering than
  the goal needs; the whole sequence is fast enough that "run, then
  reveal" reads the same as "watch it happen" without the extra
  machinery, and this can be revisited later if it turns out to feel
  too static in practice.

## What's left to the builder

- The exact novel-payload shape — must be empirically verified live
  against the current model (see Constraints) before considered done,
  not designed purely on paper.
- Exact card/stage visual design — reuse the badge/card CSS already
  built for the Rules Queue tonight; no new visual language needed.
- Exact lookback window passed to the scoped mining call.

## Resolved during builder check

- **Repetition count N is not a fixed constant.** A second, independent
  gate exists beyond FP-Growth's `min_support`: `ml/app/alerts.py`'s
  `build_incidents()` only promotes a burst to a visible incident once
  one source accumulates `settings.get("alert_burst_threshold")`
  hostile requests (default 8, but a live operator setting that can
  change). `demo_pipeline.py` must read that setting (and
  `alert_incident_idle_minutes`, to keep requests close enough together
  in time) at run time and size N with a small safety margin above it
  (e.g. threshold + 2), rather than hardcoding a number tuned to
  today's default.
- **One shared identity, one incident.** The classic attack and the
  novel burst are sent from the same synthetic source so they merge into
  a single incident/timeline — this directly matches the stated goal
  ("I want to see the whole thing work together... one page tells the
  whole story"), not two disconnected ones.
- **Source identity: the real machine's real IP**, same convention
  `run_attacks.py` already uses (`get_local_ip()` + `X-Forwarded-For`) —
  the user explicitly asked for real traffic throughout, not a synthetic
  address. Consequence, stated plainly rather than hidden: running the
  demo twice in close succession will read as one longer incident
  (more activity from the same real source) rather than two separate
  ones — which is arguably correct behavior, not a bug: a real attacker
  probing twice in a row would genuinely merge the same way.

## Open question for the user

Should the demo's traffic/candidate/incident be indistinguishable from
real operator data (sits permanently in the real Alerts feed, the real
Rules Queue, and counts toward the real `stats.py` "AI track record"
numbers — the ones flagged earlier tonight as "likely to be quoted in
the FYP paper"), or should it be tagged/excluded from those aggregates
so repeated demo runs can't quietly skew the real numbers over time?
This changes whether the feature stays a single new file or needs small,
deliberate edits to `alerts.py`'s query and `stats.py`'s aggregation to
exclude rows carrying the demo's User-Agent.
