"""Incidents and alerts: hundreds of audit rows turned into one story.

The Request Log already lists every request. An Alerts page that did the same
thing with colours would be decoration, so this module obeys one rule:

    **an alert covers many requests, never one.**

148 requests from one source become a single incident with a timeline of what
the attacker tried and what LatentGuard did about it -- including the part no
commercial WAF can show, where the mining loop drafts a rule mid-attack.

Everything is computed on demand from the audit log rather than by a
background worker. The data is already there, the queries are indexed, and a
worker would add a second source of truth that could disagree with the log.
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import unquote_plus

logger = logging.getLogger("latentguard.ml.alerts")

SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_INFO = "INFO"

_SEV_RANK = {SEVERITY_CRITICAL: 3, SEVERITY_HIGH: 2, SEVERITY_MEDIUM: 1, SEVERITY_INFO: 0}


# ---------------------------------------------------------------------------
# technique classification
# ---------------------------------------------------------------------------
#
# Two sources, in order: the payload itself (most specific -- it can tell a
# blind injection from a classic one, which no rule ID can), then the CRS
# family that fired (always present, even when the body was truncated).

_BLIND_RE = re.compile(r"\b(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(", re.I)
_SQLI_RE = re.compile(
    r"("
    r"\b(or|and)\b\s*['\"]?\s*\d+\s*=\s*\d+"   # or 1=1 / or '1'='1 / and 1=1
    r"|['\"]\s*(or|and)\s*['\"]"                # ' or ' / " or "
    r"|\bunion\b\s+(all\s+)?\bselect\b"
    r"|\bselect\b.{0,40}\bfrom\b"
    r"|\binformation_schema\b|\bload_file\s*\(|\bexists\s*\(\s*select"
    r"|\bdrop\s+table\b|\bwaitfor\b|0x27"
    r"|--\s*$|--\s"                             # trailing SQL comment
    r")",
    re.I,
)
_XSS_RE = re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<img[^>]+src)", re.I)
_TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|boot\.ini|%2e%2e)", re.I)
_RCE_RE = re.compile(r"(;\s*(cat|ls|id|whoami|curl|wget|nc)\b|\|\s*(cat|sh|bash)\b|\$\(|`)", re.I)
_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")

# CRS families, used when the payload is unrevealing.
_FAMILY_TECHNIQUE = {
    930: ("traversal", "Path traversal"),
    931: ("rfi", "Remote file inclusion"),
    932: ("rce", "Command execution"),
    933: ("rce", "Code injection"),
    941: ("xss", "Cross-site scripting"),
    942: ("sqli", "SQL injection"),
    943: ("session", "Session fixation"),
    944: ("rce", "Java / template injection"),
    913: ("scanner", "Automated scanner"),
    921: ("protocol", "Protocol attack"),
}

_LABELS = {
    "sqli": "SQL injection",
    "sqli_encoded": "SQL injection, URL-encoded",
    "sqli_blind": "Time-based blind SQL injection",
    "xss": "Cross-site scripting",
    "traversal": "Path traversal",
    "rce": "Command execution",
    "rfi": "Remote file inclusion",
    "scanner": "Automated scanner",
    "session": "Session fixation",
    "protocol": "Protocol attack",
    "other": "Unclassified",
}


def is_scaffold_rule(rule_id: int) -> bool:
    """CRS bookkeeping rules that fire on every request.

    Same ranges the miner filters (see mining/miner.py): the 901xxx setup
    block, the 949xxx blocking-evaluation rules, the 980xxx correlation
    rules, and each file's own xxx013-style initialiser. Showing these to an
    operator is noise -- 949152 fires on benign traffic too, so tagging an
    attack step with it says nothing.
    """
    if 900000 <= rule_id < 902000:
        return True
    if 949000 <= rule_id < 950000:
        return True
    if 980000 <= rule_id < 990000:
        return True
    if 900000 <= rule_id < 1000000 and rule_id % 1000 < 100:
        return True
    # 1999xxx is LatentGuard's own bookkeeping band: the engine-tuning
    # SecAction the Settings page writes (1999001) is a phase-1 pass rule
    # that matches every request, so it tells an operator nothing. Mined
    # rules start at 2000000 and are deliberately left visible.
    if 1999000 <= rule_id < 2000000:
        return True
    return False


def _payload_of(doc: dict[str, Any]) -> tuple[str, str]:
    """Return (raw, decoded) request text to match techniques against.

    Deduplicated: `path` and `canonical_path` are usually the same string,
    and joining both printed the path twice in every payload excerpt.
    """
    parts: list[str] = []
    for key in ("path", "canonical_path", "canonical_query", "canonical_body"):
        value = str(doc.get(key) or "").strip()
        if value and value not in parts:
            parts.append(value)
    raw = " ".join(parts)
    try:
        decoded = unquote_plus(raw)
    except Exception:
        decoded = raw
    return raw, decoded


def _attack_excerpt(doc: dict[str, Any]) -> str:
    """The part of the request worth showing: the query or body if either
    carries the payload, otherwise the path."""
    for key in ("canonical_query", "canonical_body"):
        value = str(doc.get(key) or "").strip()
        if value:
            try:
                return unquote_plus(value)
            except Exception:
                return value
    return str(doc.get("path") or "/")


def classify_technique(doc: dict[str, Any]) -> dict[str, str]:
    """What kind of attack this request represents.

    Encoding is treated as a technique in its own right: the same payload sent
    URL-encoded is the attacker *adapting*, and showing that change is the
    entire point of the timeline.
    """
    raw, decoded = _payload_of(doc)
    was_encoded = bool(_ENCODED_RE.search(raw))

    tid: str | None = None
    if _BLIND_RE.search(decoded):
        tid = "sqli_blind"
    elif _RCE_RE.search(decoded):
        # Checked BEFORE traversal: ";cat /etc/passwd" contains a traversal
        # target but is command injection, and the shell metacharacter is the
        # more serious fact. Plain "../../etc/passwd" has no metacharacter, so
        # it still falls through to traversal below.
        tid = "rce"
    elif _TRAVERSAL_RE.search(decoded):
        tid = "traversal"
    elif _XSS_RE.search(decoded):
        tid = "xss"
    elif _SQLI_RE.search(decoded):
        tid = "sqli_encoded" if was_encoded else "sqli"
    elif _RCE_RE.search(decoded):
        tid = "rce"

    if tid is None:
        # Nothing in the payload; ask the rules that fired.
        for rid in doc.get("rule_hits") or []:
            try:
                family = int(rid) // 1000
            except (TypeError, ValueError):
                continue
            hit = _FAMILY_TECHNIQUE.get(family)
            if hit:
                tid = hit[0]
                break

    if tid is None:
        tid = "other"

    return {"id": tid, "label": _LABELS.get(tid, tid)}


# ---------------------------------------------------------------------------
# incidents
# ---------------------------------------------------------------------------

def _as_aware(value: Any) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def build_incidents(
    rows: Iterable[dict[str, Any]],
    *,
    now: datetime | None = None,
    idle_minutes: int = 10,
    burst_threshold: int = 25,
) -> list[dict[str, Any]]:
    """Group hostile requests into incidents, one per source per burst.

    A quiet gap longer than `idle_minutes` ends an incident: a burst now and a
    burst an hour ago are two events, not one long one. Bursts smaller than
    `burst_threshold` are dropped -- two blocked requests is somebody
    fat-fingering a URL, and an alert for that trains the operator to ignore
    alerts.
    """
    now = now or datetime.now(timezone.utc)
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for doc in rows:
        ip = doc.get("source_ip") or "unknown"
        by_ip.setdefault(ip, []).append(doc)

    incidents: list[dict[str, Any]] = []
    for ip, docs in by_ip.items():
        docs = [d for d in docs if _as_aware(d.get("timestamp"))]
        docs.sort(key=lambda d: _as_aware(d["timestamp"]))

        bucket: list[dict[str, Any]] = []
        previous: datetime | None = None
        for doc in docs:
            ts = _as_aware(doc["timestamp"])
            if previous and (ts - previous) > timedelta(minutes=idle_minutes):
                incidents.append(_summarise(ip, bucket, now, idle_minutes))
                bucket = []
            bucket.append(doc)
            previous = ts
        if bucket:
            incidents.append(_summarise(ip, bucket, now, idle_minutes))

    incidents = [i for i in incidents if i["requests"] >= burst_threshold]
    # Active first, then most recent -- the thing happening now goes on top.
    incidents.sort(key=lambda i: (i["active"], i["last_seen"]), reverse=True)
    return incidents


def _summarise(
    ip: str, docs: list[dict[str, Any]], now: datetime, idle_minutes: int
) -> dict[str, Any]:
    blocked = sum(1 for d in docs if d.get("final_action") == "block")
    # In detection-only nothing is blocked, but would_block records the verdict.
    # Counting those as "got through" would be true but misleading: the WAF
    # caught them, the operator had switched enforcement off.
    would = sum(1 for d in docs if d.get("would_block"))
    allowed = sum(
        1 for d in docs
        if d.get("final_action") != "block" and not d.get("would_block")
    )

    techniques: list[str] = []
    for doc in docs:
        tid = classify_technique(doc)["id"]
        if tid not in techniques:
            techniques.append(tid)

    rules: dict[int, int] = {}
    paths: dict[str, int] = {}
    for doc in docs:
        for rid in doc.get("rule_hits") or []:
            try:
                rid = int(rid)
            except (TypeError, ValueError):
                continue
            if is_scaffold_rule(rid):
                continue  # CRS bookkeeping fires on everything
            rules[rid] = rules.get(rid, 0) + 1
        p = doc.get("path") or "/"
        paths[p] = paths.get(p, 0) + 1

    first = _as_aware(docs[0]["timestamp"])
    last = _as_aware(docs[-1]["timestamp"])
    summary = {
        "source_ip": ip,
        "requests": len(docs),
        "blocked": blocked,
        "would_block": would,
        "allowed": allowed,
        "techniques": techniques,
        "technique_count": len(techniques),
        "top_rules": sorted(rules.items(), key=lambda kv: -kv[1])[:3],
        "top_path": max(paths.items(), key=lambda kv: kv[1])[0] if paths else "/",
        "started_at": first,
        "last_seen": last,
        "active": (now - last) <= timedelta(minutes=idle_minutes),
        "duration_s": int((last - first).total_seconds()),
    }
    summary["severity"] = severity_for_incident(summary)
    return summary


def severity_for_incident(inc: dict[str, Any]) -> str:
    """CRITICAL when something got through, or when the attacker is adapting.

    A fully-blocked burst is HIGH: worth telling the operator, but the system
    handled it. Requests reaching the application, or an attacker switching
    technique repeatedly, is the case that needs a human now.
    """
    if inc.get("allowed", 0) > 0:
        return SEVERITY_CRITICAL
    if inc.get("technique_count", 0) >= 3:
        return SEVERITY_CRITICAL
    return SEVERITY_HIGH


# ---------------------------------------------------------------------------
# timeline
# ---------------------------------------------------------------------------

def build_timeline(
    rows: Iterable[dict[str, Any]],
    rule_events: Iterable[dict[str, Any]] | None = None,
    *,
    merge_window_s: int = 180,
    max_learn_events: int = 3,
) -> list[dict[str, Any]]:
    """The story of one incident: what was tried, what happened, what we learned.

    Consecutive requests using the same technique collapse into one step, so
    31 identical injections read as "Classic SQL injection x31" rather than 31
    rows. Learning-loop events are threaded in by timestamp so a rule mined
    mid-attack appears between the steps it was learned from.
    """
    docs = [d for d in rows if _as_aware(d.get("timestamp"))]
    docs.sort(key=lambda d: _as_aware(d["timestamp"]))

    steps: list[dict[str, Any]] = []
    for doc in docs:
        tech = classify_technique(doc)
        ts = _as_aware(doc["timestamp"])
        blocked = doc.get("final_action") == "block"
        would = bool(doc.get("would_block"))

        # Real attacks interleave: a scanner fires SQLi, XSS and traversal
        # within the same second. Matching only the PREVIOUS step produced one
        # step per request. Merge into the most recent step of the same
        # technique while it is still within the window, so the timeline reads
        # as phases of an attack rather than a transcript of it.
        open_step = None
        for candidate in reversed(steps):
            if candidate["kind"] != "attack" or candidate["technique"]["id"] != tech["id"]:
                continue
            # Most recent step of this technique. Merge only if it is still
            # open; otherwise the attacker returned to it later, which is a
            # new phase worth showing.
            if (ts - candidate["ended_at"]).total_seconds() <= merge_window_s:
                open_step = candidate
            break

        if open_step is not None:
            step = open_step
            step["requests"] += 1
            step["blocked"] += 1 if blocked else 0
            step["would_block"] += 1 if would else 0
            step["allowed"] += 0 if (blocked or would) else 1
            step["ended_at"] = ts
        else:
            excerpt = _attack_excerpt(doc)
            steps.append({
                "kind": "attack",
                "technique": tech,
                "started_at": ts,
                "ended_at": ts,
                "requests": 1,
                "blocked": 1 if blocked else 0,
                "would_block": 1 if would else 0,
                "allowed": 0 if (blocked or would) else 1,
                "sample": _sample_payload(excerpt),
                "path": doc.get("path") or "/",
                "rules": sorted({
                    int(r) for r in (doc.get("rule_hits") or [])
                    if str(r).isdigit() and not is_scaffold_rule(int(r))
                })[:3],
                "ml_anomaly": round(float(doc.get("ml_anomaly_score") or 0.0), 2),
            })

    # A mining run drafts a batch of rules in the same second. Listing each
    # one buries the attack story under its own footnotes, so a batch becomes
    # a single event: "the loop produced N rules from this traffic", leading
    # with the strongest one the operator should look at.
    batches: list[list[dict[str, Any]]] = []
    for event in sorted(
        (e for e in (rule_events or []) if _as_aware(e.get("at"))),
        key=lambda e: _as_aware(e["at"]),
    ):
        at = _as_aware(event["at"])
        if batches and (at - _as_aware(batches[-1][-1]["at"])).total_seconds() <= merge_window_s:
            batches[-1].append(event)
        else:
            batches.append([event])

    def _rank(e: dict[str, Any]) -> tuple[int, float]:
        sev = {SEVERITY_CRITICAL: 3, SEVERITY_HIGH: 2}.get(e.get("severity"), 1)
        return (sev, float(e.get("confidence") or 0))

    for batch in batches[-max_learn_events:]:
        best = max(batch, key=_rank)
        at = _as_aware(batch[-1]["at"])
        steps.append({
            "kind": "learn",
            "started_at": at,
            "ended_at": at,
            "rule_id": best.get("rule_id"),
            "rule_count": len(batch),
            "detail": best.get("detail", ""),
            "severity": best.get("severity"),
            "confidence": best.get("confidence"),
            "expected_fp_rate": best.get("expected_fp_rate"),
        })

    steps.sort(key=lambda s: s["started_at"])
    return steps


def _sample_payload(text: str, limit: int = 90) -> str:
    """A short, readable excerpt of what was sent.

    Returned as data for the dashboard to render with textContent -- it
    contains attack payloads, and gotcha #49 exists because one of those was
    once rendered as HTML inside the operator's own console.
    """
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"
