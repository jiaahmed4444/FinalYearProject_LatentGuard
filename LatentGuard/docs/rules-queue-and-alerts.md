# Rules Queue and Alerts

Design notes for the two operator pages built on 2026-09-24/25, including
the decisions that are worth defending in a viva and the bugs that shaped
them.

Companion docs: `auth-and-settings.md` (settings, auth, recovery),
`gotchas.md` (the landmines, numbered), `verified-states.md` (what was
observed live).

---

## The Host header bug, and why it matters to both pages

Found while asking why every mined rule came out MEDIUM.

Go's `net/http` removes the `Host` header from `r.Header` and promotes it to
`r.Host`. The proxy looped over `r.Header` when feeding Coraza, so **every
request reached the rule engine with no Host header** and CRS 920280
("Request Missing a Host Header") fired on 100% of traffic — 10,440 of
10,440 rows, attacks and benign alike.

Consequences, in order of how badly they hurt:

1. **Mining was poisoned.** 920280 appeared in every pattern the miner
   found, because a signal present in all traffic passes any support
   threshold. Rules built on it measured **93% false-positive risk** — one
   would have blocked ~645 legitimate requests.
2. **Anomaly scores were inflated** on every legitimate request.
3. **Severity looked broken.** Every pattern's deciding rule was a protocol
   nitpick, so everything was MEDIUM.

One line fixed it (`tx.AddRequestHeader("Host", r.Host)`). After a re-mine
on clean traffic the severity spread went from 0 CRITICAL to 22, and the
strongest rules measured 100% confidence / 0% FP risk.

**The transferable lesson, and the best answer to "what did you learn":**
a signal present in *all* traffic carries no information. If mining keeps
surfacing the same rule ID, check whether it fires on benign requests too.

---

## Rules Queue

### What a queue row now carries

| Column | Meaning |
|---|---|
| Severity | From the CRS/in-house rule inside the pattern, read from the `.conf` files |
| Sure | Share of matching requests the engine was **already blocking** |
| Risk | Share currently **allowed** — what approving would newly block |
| Support | How common the pattern is (unchanged) |
| `dupe of N` | This pattern is contained in rule N's, which is broader |

**Sure and risk are measured, not estimated.** Each candidate's pattern is
replayed over the audit log using the *same subset predicate* the sandbox
preview uses, so the two can never disagree about what a rule catches. An
unscored rule shows `--`; 0% would read as a measured verdict.

Scoring uses the **same lookback window the operator mined**. It previously
hardcoded 168 hours: you mined 2 hours of clean traffic and the grades came
from a week of mostly pre-fix data. Setting one paper and marking a
different one.

### Severity comes from the conf files

`rulegen/rule_severity.py` parses `id:` and `severity:` out of every `.conf`
in the mounted rule tree (340 severities from CRS + `10-latentguard-baseline.conf`).

The earlier approach — a table of CRS family prefixes in Python — knew
nothing about LatentGuard's own `1000xxx` rules, which are declared
CRITICAL in the operator's own file and are the rules catching the most
attacks here. Every one of them was labelled MEDIUM.

The family table survives only as a fallback for an unmounted directory.
Rule text is re-stamped on refresh so the badge and the `SecRule` cannot
drift apart — but only for rules no human has edited; an operator's edit
always wins.

### Redundant rules are flagged, not deleted

FP-Growth reports every frequent combination, including the
sub-combinations of ones it already reported. Where one rule's itemset is a
strict subset of another's, the broader rule already blocks everything the
narrower one would.

Two deliberate choices:

- **Compared across the whole queue, not per batch.** Within one run the top
  patterns are all the same length, and equal-sized sets cannot contain one
  another, so a batch-local check finds nothing (it found 0; the queue-wide
  check found 11). The overlap accumulates *between* runs.
- **Flagged, not dropped.** A broader rule can carry a much higher
  false-positive rate — which is exactly what the risk number measures — so
  the narrower variant is sometimes the one worth keeping. A
  "Reject duplicates" action exists for when the operator agrees.

### Mining is visible now

`mining_runs` records each execution. The status strip shows Idle /
Running / Completed / Failed, last-run time, transactions scanned, patterns
found, rules created **and the cap** — "25 (cap 25)" with a tooltip saying
the remaining patterns were never examined. Reporting "383 patterns → 25
rules" without the cap reads as "358 were rejected", which is untrue.

---

## Alerts

### The one rule the page obeys

> **An alert covers many requests, never one.**

The Request Log already lists every request. An Alerts page that did the
same with colours would be decoration. Every row states its aggregation
("148 requests → 1 alert") as a standing reminder of that constraint.

### Three parts

1. **Live incident banner** — appears only while an attack is in progress.
   Who, what they are doing, and five numbers, of which *got through* is the
   one that matters. Collapses to a calm green line when nothing is active.
2. **Timeline** — the page's reason to exist. Attacker on the left, defence
   on the right, learning loop in purple, down a shared time rail. It reads
   as a narrative: tried classic SQLi → blocked all 21 → switched to
   time-based blind → blocked all 8 → traversal → blocked all 6.
3. **Feed** — four alert kinds only: attack burst, brute force, drift,
   blocking-is-off. Every console with a dozen kinds ends up with an
   operator who reads none of them.

### Why the timeline is the differentiating feature

Commercial WAFs tell you what they blocked. None of them can show a rule
being *written from the attack while it is still happening*, because none
of them mine rules. The purple row is the adaptive loop — this project's
actual contribution — visible during an incident.

It is also honest: it shows the requests that **got through** and why
(e.g. consensus 0.61 against a 0.65 threshold). A dashboard that only shows
wins is a dashboard nobody believes.

### Grouping and classification

- **Incidents** group hostile rows per source, split by an idle window
  (default 10 min): a burst now and a burst an hour ago are two events.
- **Bursts below the threshold are dropped** (default 8): two blocked
  requests is somebody fat-fingering a URL, and alerting on that trains the
  operator to ignore alerts. It was 25, which meant a short hand-run attack
  raised nothing at all.
- **Techniques** come from the payload first (it can tell a blind injection
  from a classic one, which no rule ID can), then the CRS family. Encoding
  is a technique in its own right — the same payload URL-encoded is the
  attacker adapting, and showing that change is the point.
- **A shell metacharacter outranks a traversal target**: `;cat /etc/passwd`
  is command injection, not path traversal.
- **Timeline steps merge by technique within a window**, not by adjacency.
  Real attacks interleave (a scanner fires SQLi, XSS and traversal in the
  same second), and adjacency-matching produced one step per request — 164
  steps for 168 requests. Window-merging gives 14.
- **A batch of mined rules is one event**, led by the strongest, rather than
  35 footnotes burying the attack story.

### Severity

CRITICAL when requests got through, or when the attacker has used three or
more techniques. A fully-blocked burst is HIGH: worth telling the operator,
but the system handled it.

---

## Bugs worth remembering

| Symptom | Cause |
|---|---|
| Every rule MEDIUM / `WARNING` | Host header never reached Coraza; severity table ignored the operator's own conf files |
| Rules created seconds ago showed "5 hr ago" | pymongo returns naive datetimes; JS parses an offset-less ISO string as local time (UTC+5) |
| Acknowledge looked like it did nothing | Alert id embedded the incident start, which shifts as rows age out of the lookback window — a new id every few minutes silently discarded the ack |
| Two bursts from one IP merged into one row | Over-correcting the above by keying on the address alone |
| Timeline froze during an attack | Refetched only when the *attacker* changed, so an ongoing incident never updated — precisely when the page must be alive |
| "System: alerts down" in the topbar | Attack state wired into the system-health rollup. Being attacked is not being unhealthy |
| `rule:949152` tagged on every step | CRS blocking-evaluation scaffolding (and our own `1999001` settings rule) fire on all traffic |
| Recovery form and MFA field always visible | Class-level `display` beat the HTML `hidden` attribute — gotcha #28, hit three separate times, now fixed globally with `[hidden] { display: none !important }` |

The last one is the argument for screenshotting the rendered page rather
than reading the code: the JavaScript was setting `hidden` correctly every
time, and the browser was ignoring it.
