# Start here

Ten documents live in this folder. This page says which one you want.

If you have never seen this project before, read the repository root
[`README.md`](../README.md) first — it explains what LatentGuard is in a
page. Then come back here.

---

## Pick by who you are

### "I am marking or supervising this project"

1. [`../README.md`](../README.md) — what it is, one page.
2. [`architecture.md`](architecture.md) — how the eleven modules fit
   together, with the data flow.
3. [`verified-states.md`](verified-states.md) — what was actually observed
   running, newest first. This is the evidence, not the claims.
4. [`auth-and-settings.md`](auth-and-settings.md) and
   [`rules-queue-and-alerts.md`](rules-queue-and-alerts.md) — the design
   decisions, including **where the build deliberately diverges from the
   SRS and why**. Read these before asking why something is missing.
5. [`defense-notes.md`](defense-notes.md) — the honest gaps, written down
   on purpose rather than hidden.

### "I am about to work on the code"

1. [`architecture.md`](architecture.md) — the reference. What lives where.
2. [`gotchas.md`](gotchas.md) — **60 landmines, each with the reason.** Grep
   it by area tag (`[PROXY]`, `[ML]`, `[INFRA]`, `[UI]`, `[DATA]`,
   `[DESIGN]`) before touching that area. Several entries exist because the
   same mistake was made twice.
3. [`preferences.md`](preferences.md) — branch conventions, commit style,
   how the project owner wants to work.
4. [`verified-states.md`](verified-states.md) — the last known-good state
   and how to reproduce it.

### "I am preparing for the viva"

1. [`study-plan.md`](study-plan.md) — the topic checklist. If you can explain
   every line without notes, you can defend the project.
2. [`defense-notes.md`](defense-notes.md) — likely questions and the honest
   answers.
3. [`auth-and-settings.md`](auth-and-settings.md) — has report-ready wording
   for the FR1.3 divergence.
4. [`rules-queue-and-alerts.md`](rules-queue-and-alerts.md) — the Host
   header bug is the best "what did you learn" story in the project.

### "I just want to know what is left to do"

[`../todo.md`](../todo.md), then [`roadmap.md`](roadmap.md).

---

## Every file, one line each

| File | What it is |
|---|---|
| [`architecture.md`](architecture.md) | The reference: modules, data flow, collections, subsystems, repo layout. |
| [`gotchas.md`](gotchas.md) | 60 numbered landmines with the *why*. Read before changing an area. |
| [`verified-states.md`](verified-states.md) | Live checkpoints with re-verify recipes. Newest at the top is the truth. |
| [`rules-queue-and-alerts.md`](rules-queue-and-alerts.md) | Design notes for the Rules Queue and Alerts pages, and the engine bugs behind them. |
| [`auth-and-settings.md`](auth-and-settings.md) | Login, MFA, recovery, operator settings — and the SRS divergences, stated plainly. |
| [`study-plan.md`](study-plan.md) | Self-contained topic checklist for viva preparation. |
| [`defense-notes.md`](defense-notes.md) | Viva framing and the deferred improvements, honestly listed. |
| [`roadmap.md`](roadmap.md) | Phase plan, binding UI constraints, gaps to soften in the report. |
| [`preferences.md`](preferences.md) | Branch conventions, commit style, working-style notes. |
| [`branch-comparison.md`](branch-comparison.md) | What changed between the FYP-I 30% submission and FYP-II. |

Also in the repository root: [`CLAUDE.md`](../CLAUDE.md) (orientation for an
AI assistant, but a fair summary of project state for a human too) and
[`todo.md`](../todo.md) (the backlog, plus a research-paper roadmap).

---

## Vocabulary, if a document assumes too much

The design documents were written for someone already inside the project.
These are the terms they lean on:

| Term | Plain meaning |
|---|---|
| **Coraza / CRS** | The rule-based half of the firewall. Coraza is the engine, OWASP CRS is the public rule set it runs. |
| **The audit log** | The Mongo `requests` collection. Every request and the decision made about it. It is also the training data. |
| **Autoencoder (M4)** | A neural network trained only on normal traffic. It reconstructs what it sees; a request it reconstructs badly is unusual. |
| **HDBSCAN (M5)** | Clusters requests by shape. A request that fits no cluster is an outlier. |
| **Consensus (M6)** | Combines the rule score, autoencoder score and cluster score into one allow/block verdict, with tunable weights. |
| **FP-Growth / mining (M8)** | Finds combinations of features that keep appearing together in attacks, e.g. "this path + this rule fired + high anomaly". |
| **Candidate rule (M9/M10)** | A firewall rule the system drafted from a mined pattern. It does nothing until a human approves it. |
| **HITL** | Human-in-the-loop: the system proposes, a person decides. |
| **Drift (M11)** | Traffic has changed enough that the models no longer describe it well. |
| **Engine mode** | Whether the firewall blocks, only watches and logs, or is switched off entirely. |
| **Incident** | Many hostile requests from one source, grouped into one thing an operator can act on. |
