from __future__ import annotations

import logging
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from pymongo.errors import PyMongoError

from .auth import require_role
from .consensus import ConsensusConfig, ConsensusMode, get_config, save_config
from .db import get_db, requests_collection, rules_collection
from .mining import MinerConfig, mine_patterns, runs
from .mining.miner import record_to_items
from .models import get_store
from . import settings
from .rulegen import (
    RuleStatus,
    approve_rule,
    delete_rule,
    edit_rule,
    expire_rule,
    generate_candidates,
    get_rule,
    list_rules,
    reject_rule,
)
from .rulegen.promoter import promote_approved, remove_expired, undo_auto_approve
from .users import Role

logger = logging.getLogger("latentguard.ml.api")

router = APIRouter(prefix="/api")

ML_DIR = Path(__file__).resolve().parents[1]


def _serialize(doc: dict[str, Any]) -> dict[str, Any]:
    from datetime import timezone
    out = dict(doc)
    if "_id" in out:
        out["_id"] = str(out["_id"])
    if "timestamp" in out and out["timestamp"] is not None:
        ts = out["timestamp"]
        if hasattr(ts, "isoformat"):
            # Ensure timezone-aware. If naive, assume UTC.
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            out["timestamp"] = ts.isoformat()
    # Overrides (FR4.5) carry a datetime each. Serialize so the dashboard
    # can render relative times without parsing BSON.
    if "overrides" in out and isinstance(out["overrides"], list):
        cleaned = []
        for o in out["overrides"]:
            o = dict(o)
            at = o.get("at")
            if hasattr(at, "isoformat"):
                # Ensure timezone-aware. If naive, assume UTC.
                if at.tzinfo is None:
                    at = at.replace(tzinfo=timezone.utc)
                o["at"] = at.isoformat()
            cleaned.append(o)
        out["overrides"] = cleaned
    return out


@router.get("/metrics", tags=["dashboard"], summary="Top-line KPI counters (total / blocked / block rate / p95 latency)")
def get_metrics() -> dict[str, Any]:
    try:
        col = requests_collection()
        total = col.count_documents({})
        blocked = col.count_documents({"final_action": "block"})
        allowed = col.count_documents({"final_action": "allow"})
        block_rate = round(blocked / total, 4) if total else 0.0
        # 95th-percentile latency over the last 1000 requests.
        last = list(
            col.find({}, {"latency_ms": 1, "_id": 0})
            .sort("timestamp", -1)
            .limit(1000)
        )
        latencies = sorted(d["latency_ms"] for d in last if "latency_ms" in d)
        p95 = latencies[int(0.95 * (len(latencies) - 1))] if latencies else 0

        # Detection-only mode records attacks as allowed with would_block set,
        # so they never touch `blocked` -- correct, but it makes the mode look
        # like a dip in the stats rather than a catch. Count them separately so
        # the dashboard can show what enforcing WOULD have caught.
        would_block = col.count_documents({"would_block": True})
        would_block_recent = col.count_documents({
            "would_block": True,
            "timestamp": {"$gte": datetime.now(timezone.utc) - timedelta(hours=24)},
        })

        return {
            "total_requests": total,
            "blocked": blocked,
            "allowed": allowed,
            "block_rate": block_rate,
            "p95_latency_ms": p95,
            "would_block": would_block,
            "would_block_24h": would_block_recent,
            "engine_mode": settings.engine_mode(),
        }
    except PyMongoError as exc:
        logger.warning("metrics: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


@router.get("/logs", tags=["dashboard"], summary="Paginated, filterable audit log slice")
def get_logs(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None, regex="^(allow|block)$"),
    method: str | None = Query(default=None, regex="^[A-Z]{3,7}$"),
    source_ip: str | None = Query(default=None, max_length=64),
    path_contains: str | None = Query(default=None, max_length=200),
    request_id: str | None = Query(default=None, max_length=64),
) -> dict[str, Any]:
    """Paginated, filterable audit-log slice.

    Returns ``{rows, total, offset, limit, has_more}``. ``rows`` lists
    timestamp-descending records matching every supplied filter; ``total``
    is the unpaginated match count so the dashboard can render "N-M of K".
    Backwards-compat: callers that previously got a bare list now get a
    dict; the dashboard handles both shapes.
    """
    try:
        col = requests_collection()
        query: dict[str, Any] = {}
        if action:
            query["final_action"] = action
        if method:
            query["method"] = method.upper()
        if source_ip:
            query["source_ip"] = source_ip
        if request_id:
            query["request_id"] = request_id
        if path_contains:
            # Escape regex specials so user input is a literal substring.
            import re

            query["path"] = {"$regex": re.escape(path_contains), "$options": "i"}

        total = col.count_documents(query)
        cursor = col.find(query).sort("timestamp", -1).skip(offset).limit(limit)
        rows = [_serialize(doc) for doc in cursor]
        return {
            "rows": rows,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": offset + len(rows) < total,
        }
    except PyMongoError as exc:
        logger.warning("logs: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


class OverridePayload(BaseModel):
    verdict: Literal["allow", "block"]
    reason: str = Field(min_length=3, max_length=500)


@router.post(
    "/logs/{request_id}/override",
    tags=["dashboard"],
    summary="FR4.5 decision override: flag a past verdict as wrong with a reason. Annotation only -- live engine state unchanged.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def post_log_override(
    request_id: str, payload: OverridePayload, request: Request
) -> dict[str, Any]:
    """Decision override (FR4.5): an admin or security-operator flags a past
    audit row as wrong-verdict with a reason. Stored on the audit doc itself
    so it round-trips through the existing /api/logs reader. The override
    does NOT replay against the live engine -- it is a labelled annotation
    that informs future training and provides a compliance trail. Future
    work: feed overrides into auto-FP-correction (6.2.9).
    """
    actor = _request_actor(request)
    try:
        col = requests_collection()
        from datetime import datetime, timezone
        override_doc = {
            "verdict": payload.verdict,
            "reason": payload.reason,
            "actor": actor,
            "at": datetime.now(timezone.utc),
        }
        result = col.update_one(
            {"request_id": request_id},
            {"$push": {"overrides": override_doc}},
        )
        if result.matched_count == 0:
            raise HTTPException(status_code=404, detail="request_id not found")
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc
    return {"ok": True, "override": _serialize_override(override_doc)}


def _serialize_override(o: dict[str, Any]) -> dict[str, Any]:
    out = dict(o)
    at = out.get("at")
    if hasattr(at, "isoformat"):
        out["at"] = at.isoformat()
    return out


@router.get("/logs/{request_id}", tags=["dashboard"], summary="Single audit record with full canonicals, features, rule hits, reasons, overrides")
def get_log_detail(request_id: str) -> dict[str, Any]:
    """Single full audit record by request_id. Returns 404 if missing."""
    try:
        col = requests_collection()
        doc = col.find_one({"request_id": request_id})
        if not doc:
            raise HTTPException(status_code=404, detail="request_id not found")
        return _serialize(doc)
    except PyMongoError as exc:
        logger.warning("logs/detail: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


@router.get("/rules", tags=["rules"], summary="Deprecated: use /rules/candidates", deprecated=True)
def get_rules(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
    try:
        col = rules_collection()
        query: dict[str, Any] = {}
        if status:
            query["status"] = status
        return [_serialize(doc) for doc in col.find(query).sort("created_at", -1).limit(500)]
    except PyMongoError as exc:
        logger.warning("rules: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


@router.get("/timeseries", tags=["dashboard"], summary="Per-minute allow/block counts for the traffic chart")
def get_timeseries(minutes: int = Query(default=60, ge=5, le=1440)) -> dict[str, Any]:
    """Per-minute request counts split by final_action for the dashboard chart."""
    try:
        from datetime import datetime, timedelta, timezone

        since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        col = requests_collection()
        pipeline = [
            {"$match": {"timestamp": {"$gte": since}}},
            {
                "$group": {
                    "_id": {
                        "minute": {
                            "$dateTrunc": {"date": "$timestamp", "unit": "minute"}
                        },
                        "action": "$final_action",
                    },
                    "count": {"$sum": 1},
                }
            },
            {"$sort": {"_id.minute": 1}},
        ]
        rows = list(col.aggregate(pipeline))
        series: dict[str, list[dict[str, Any]]] = {"allow": [], "block": []}
        for r in rows:
            action = r["_id"]["action"]
            if action in series:
                series[action].append(
                    {"t": r["_id"]["minute"].isoformat(), "n": r["count"]}
                )
        return series
    except PyMongoError as exc:
        logger.warning("timeseries: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


class ConsensusConfigPayload(BaseModel):
    mode: Literal["weighted", "majority", "strict"] = "weighted"
    weight_autoencoder: int = Field(ge=0, le=100, default=40)
    weight_hdbscan: int = Field(ge=0, le=100, default=30)
    weight_rule: int = Field(ge=0, le=100, default=30)
    threshold: float = Field(ge=0.0, le=1.0, default=0.65)
    per_model_threshold: float = Field(ge=0.0, le=1.0, default=0.5)


def _config_to_payload(cfg: ConsensusConfig) -> dict[str, Any]:
    return {
        "mode": cfg.mode.value if isinstance(cfg.mode, ConsensusMode) else cfg.mode,
        "weight_autoencoder": cfg.weight_autoencoder,
        "weight_hdbscan": cfg.weight_hdbscan,
        "weight_rule": cfg.weight_rule,
        "threshold": cfg.threshold,
        "per_model_threshold": cfg.per_model_threshold,
    }


@router.get("/consensus/config", tags=["models"], summary="Current consensus engine configuration (mode + weights + thresholds)")
def consensus_config_get() -> dict[str, Any]:
    return _config_to_payload(get_config())


@router.put(
    "/consensus/config",
    tags=["models"],
    summary="Update the consensus engine (admin / ml-engineer only). Persisted to Mongo, read per scoring decision.",
    dependencies=[Depends(require_role(*Role.MODEL_OPERATORS))],
)
def consensus_config_put(payload: ConsensusConfigPayload) -> dict[str, Any]:
    cfg = ConsensusConfig(
        mode=ConsensusMode(payload.mode),
        weight_autoencoder=payload.weight_autoencoder,
        weight_hdbscan=payload.weight_hdbscan,
        weight_rule=payload.weight_rule,
        threshold=payload.threshold,
        per_model_threshold=payload.per_model_threshold,
    )
    try:
        save_config(cfg)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc
    return _config_to_payload(cfg)


@router.get(
    "/alerts",
    tags=["alerts"],
    summary="Active incidents plus the alert feed. One alert covers many requests, never one.",
)
def alerts_list(
    lookback_minutes: int = Query(default=180, ge=5, le=1440),
) -> dict[str, Any]:
    """Everything the Alerts page needs in one call.

    Computed from the audit log on demand rather than by a background worker:
    the data is already there and indexed, and a worker would create a second
    source of truth that could disagree with the log it was derived from.
    """
    from . import alerts as alerts_mod

    since = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    burst = int(settings.get("alert_burst_threshold") or 25)
    idle = int(settings.get("alert_incident_idle_minutes") or 10)

    try:
        col = requests_collection()
        # Only hostile traffic: blocked, or caught-but-not-enforced while the
        # engine is in detection-only. Benign requests are the Request Log's job.
        rows = list(
            col.find(
                {"timestamp": {"$gte": since},
                 "$or": [{"final_action": "block"}, {"would_block": True}]},
                {"_id": 0, "source_ip": 1, "path": 1, "canonical_path": 1,
                 "canonical_query": 1, "canonical_body": 1, "rule_hits": 1,
                 "final_action": 1, "would_block": 1, "ml_anomaly_score": 1,
                 "timestamp": 1},
            ).sort("timestamp", 1).limit(20000)
        )
    except PyMongoError as exc:
        logger.warning("alerts: mongo error %s", exc)
        raise HTTPException(status_code=503, detail="storage unavailable") from exc

    incidents = alerts_mod.build_incidents(
        rows, idle_minutes=idle, burst_threshold=burst
    )
    acks = _alert_acks()
    feed: list[dict[str, Any]] = []

    for inc in incidents:
        # Keying on the exact start time minted a new id whenever an old
        # request aged out of the lookback window, silently discarding the
        # operator's acknowledgement. Keying on the address alone merged two
        # separate bursts from one attacker into a single row. Bucketing the
        # start by the idle window gives both: stable while an incident is
        # open, distinct for bursts that are (by definition) further apart
        # than that window.
        bucket = int(inc["started_at"].timestamp()) // max(60, idle * 60)
        key = f"incident:{inc['source_ip']}:{bucket}"
        feed.append({
            "id": key,
            "kind": "attack",
            "severity": inc["severity"],
            "title": f"Attack in progress — {inc['source_ip']}" if inc["active"]
                     else f"Attack from {inc['source_ip']}",
            "detail": (
                f"{inc['technique_count']} technique"
                f"{'s' if inc['technique_count'] != 1 else ''}, "
                f"{inc['requests']} requests, {inc['allowed']} got through."
            ),
            "rollup": f"{inc['requests']} requests → 1 alert",
            "at": inc["last_seen"].isoformat(),
            "acknowledged": _ack_if_newer(acks.get(key), inc["started_at"]),
            "incident": _serialize_incident(inc),
        })

    feed.extend(_derived_alerts(acks))
    feed.sort(key=lambda a: (alerts_mod._SEV_RANK.get(a["severity"], 0), a["at"]), reverse=True)

    active = next((i for i in incidents if i["active"]), None)
    return {
        "active_incident": _serialize_incident(active) if active else None,
        "alerts": feed,
        "new_count": sum(1 for a in feed if not a.get("acknowledged")),
        "lookback_minutes": lookback_minutes,
    }


def _serialize_incident(inc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not inc:
        return None
    out = dict(inc)
    for key in ("started_at", "last_seen"):
        if hasattr(out.get(key), "isoformat"):
            out[key] = out[key].isoformat()
    out["top_rules"] = [{"rule_id": r, "count": c} for r, c in out.get("top_rules", [])]
    return out


@router.get(
    "/alerts/incident/{source_ip}",
    tags=["alerts"],
    summary="The timeline for one incident: what was tried, what happened, what was learned",
)
def alerts_incident(
    source_ip: str,
    lookback_minutes: int = Query(default=180, ge=5, le=1440),
) -> dict[str, Any]:
    from . import alerts as alerts_mod

    since = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    try:
        rows = list(
            requests_collection().find(
                {"timestamp": {"$gte": since}, "source_ip": source_ip,
                 "$or": [{"final_action": "block"}, {"would_block": True}]},
                {"_id": 0, "source_ip": 1, "path": 1, "canonical_path": 1,
                 "canonical_query": 1, "canonical_body": 1, "rule_hits": 1,
                 "final_action": 1, "would_block": 1, "ml_anomaly_score": 1,
                 "timestamp": 1},
            ).sort("timestamp", 1).limit(20000)
        )
        # Rules drafted during the window are the learning loop responding to
        # this traffic -- the part of the story only LatentGuard can tell.
        rule_rows = list(
            rules_collection().find(
                {"created_at": {"$gte": since}},
                {"_id": 0, "rule_id": 1, "created_at": 1, "scoring": 1, "message": 1},
            ).sort("created_at", 1).limit(50)
        )
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc

    events = [{
        "kind": "rule_mined",
        "rule_id": r.get("rule_id"),
        "at": r.get("created_at"),
        "detail": r.get("message", ""),
        "severity": (r.get("scoring") or {}).get("severity"),
        "confidence": (r.get("scoring") or {}).get("confidence"),
        "expected_fp_rate": (r.get("scoring") or {}).get("expected_fp_rate"),
    } for r in rule_rows]

    steps = alerts_mod.build_timeline(rows, rule_events=events)
    for step in steps:
        for key in ("started_at", "ended_at"):
            if hasattr(step.get(key), "isoformat"):
                step[key] = step[key].isoformat()

    return {"source_ip": source_ip, "steps": steps, "total_requests": len(rows)}


class AlertAck(BaseModel):
    alert_id: str = Field(min_length=1, max_length=200)


@router.post(
    "/alerts/acknowledge",
    tags=["alerts"],
    summary="Acknowledge an alert (recorded with actor and time for the audit trail)",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def alerts_acknowledge(payload: AlertAck, request: Request) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        get_db()["alert_acks"].update_one(
            {"_id": payload.alert_id},
            {"$set": {"actor": actor, "at": datetime.now(timezone.utc)}},
            upsert=True,
        )
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc
    logger.info("alerts: %s acknowledged %s", actor, payload.alert_id)
    return {"ok": True}


def _ack_if_newer(ack: dict[str, Any] | None, started_at: datetime) -> dict[str, Any] | None:
    """Only count an acknowledgement made AFTER this incident began.

    Keeps the id stable across polls while making sure a fresh attack from an
    address you dismissed last week still arrives as new.
    """
    if not ack or not ack.get("at"):
        return None
    try:
        acked = datetime.fromisoformat(str(ack["at"]))
    except ValueError:
        return None
    if acked.tzinfo is None:
        acked = acked.replace(tzinfo=timezone.utc)
    return ack if acked >= started_at else None


def _alert_acks() -> dict[str, Any]:
    try:
        rows = get_db()["alert_acks"].find({}, {"actor": 1, "at": 1})
        return {
            r["_id"]: {"actor": r.get("actor"),
                       "at": r["at"].isoformat() if hasattr(r.get("at"), "isoformat") else None}
            for r in rows
        }
    except PyMongoError:
        return {}


def _derived_alerts(acks: dict[str, Any]) -> list[dict[str, Any]]:
    """The three non-incident alert types, read from what already exists.

    Kept to three on purpose. Every console with a dozen alert types ends up
    with an operator who reads none of them.
    """
    from . import alerts as alerts_mod
    now = datetime.now(timezone.utc).isoformat()
    out: list[dict[str, Any]] = []

    # 1. Brute-force login attempts (SEC-10)
    try:
        from .users import brute_force_alerts
        for hit in brute_force_alerts() or []:
            key = f"bruteforce:{hit.get('ip')}"
            out.append({
                "id": key, "kind": "bruteforce", "severity": alerts_mod.SEVERITY_HIGH,
                "title": "Brute-force login attempts",
                "detail": f"{hit.get('failures')} failed logins from {hit.get('ip')} in 5 minutes.",
                "rollup": f"{hit.get('failures')} attempts → 1 alert",
                "at": now, "acknowledged": acks.get(key),
            })
    except Exception as exc:
        logger.debug("alerts: brute-force source unavailable: %s", exc)

    # 2. Model drift (M11)
    try:
        drift = models_drift()
        if drift.get("drift_detected"):
            key = f"drift:{drift.get('window', {}).get('n', 0)}"
            out.append({
                "id": key, "kind": "drift", "severity": alerts_mod.SEVERITY_HIGH,
                "title": "Model drift detected",
                "detail": (f"Reconstruction error z-score {drift.get('z_score')} "
                           f"against the baseline."),
                "rollup": "rolling window",
                "at": now, "acknowledged": acks.get(key),
            })
    except Exception as exc:
        logger.debug("alerts: drift source unavailable: %s", exc)

    # 3. Blocking switched off -- the one an operator creates themselves
    mode = settings.engine_mode()
    if mode != settings.ENGINE_BLOCK:
        key = f"engine:{mode}"
        try:
            would = requests_collection().count_documents({"would_block": True})
        except PyMongoError:
            would = 0
        out.append({
            "id": key, "kind": "engine", "severity": alerts_mod.SEVERITY_MEDIUM,
            "title": f"Blocking is off — engine is in {mode}",
            "detail": (f"{would} attacks would have been blocked."
                       if mode == "detect" else "Requests are not being inspected at all."),
            "rollup": f"{would} would-blocks" if mode == "detect" else "no inspection",
            "at": now, "acknowledged": acks.get(key),
        })

    return out


@router.get(
    "/settings",
    tags=["settings"],
    summary="Operator settings with their specs (bounds, help, units). Secrets are redacted.",
)
def settings_get() -> dict[str, Any]:
    return {
        "values": settings.public_values(),
        "specs": settings.describe(),
        # Seconds until engine mode auto-reverts, so the dashboard can show a
        # countdown rather than leaving the operator to remember.
        "engine_mode_expires_in": settings.engine_mode_expires_in(),
    }


class SettingsUpdate(BaseModel):
    values: dict[str, Any] = Field(default_factory=dict)


@router.put(
    "/settings",
    tags=["settings"],
    summary="Update operator settings (admin only). Rejects the whole batch if any value is invalid.",
    dependencies=[Depends(require_role(Role.ADMIN))],
)
def settings_update(payload: SettingsUpdate, request: Request) -> dict[str, Any]:
    actor = _request_actor(request)
    # An empty string for a secret means "leave it alone", not "erase it" --
    # the UI never receives the current value, so it cannot echo it back.
    values = {
        k: v for k, v in (payload.values or {}).items()
        if not (settings.SETTING_SPECS.get(k) and settings.SETTING_SPECS[k].secret and v == "")
    }
    _after, errors = settings.update(values, actor=actor)
    if errors:
        raise HTTPException(status_code=400, detail="; ".join(errors))
    return {"ok": True, "values": settings.public_values()}


@router.get(
    "/settings/system",
    tags=["settings"],
    summary="Read-only build and runtime facts for the Settings page",
)
def settings_system() -> dict[str, Any]:
    """Versions, upstream and uptime -- the answers to 'what are you running?'."""
    import os
    import time as _time

    store = get_store()
    status = store.status()
    crs_version = "unknown"
    version_file = Path("/app/coraza-rules/90-crs/VERSION")
    try:
        if version_file.exists():
            crs_version = version_file.read_text(encoding="utf-8").strip()
    except OSError:
        pass

    return {
        "crs_version": crs_version,
        "autoencoder_version": (status.get("autoencoder") or {}).get("version"),
        "hdbscan_version": (status.get("hdbscan") or {}).get("version"),
        "upstream": os.environ.get("PROXY_UPSTREAM", "unknown"),
        "mongo_db": os.environ.get("MONGO_DB", "latentguard"),
        "ml_uptime_seconds": int(_time.time() - _PROCESS_STARTED),
    }


_PROCESS_STARTED = __import__("time").time()


@router.get("/models/status", tags=["models"], summary="AE + HDBSCAN load status, training metadata, thresholds")
def models_status() -> dict[str, Any]:
    return get_store().status()


_RETRAIN_MODULES = {
    "autoencoder": "training.train_autoencoder",
    "hdbscan": "training.train_hdbscan",
}


def _run_training(module: str) -> None:
    log_path = ML_DIR / "models" / f"{module.split('.')[-1]}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    # gotcha #20 (docs/gotchas.md): CSIC is tens of thousands of long-path
    # rows; loaded uncapped it drowns the much smaller benign-crawler
    # sample and the scaler never learns real short paths like "/", so the
    # AE blocks ordinary browser traffic after retraining. Mirrors the cap
    # applied in model_promotion.TRAIN_MAX_SAMPLES for the candidate path.
    from .model_promotion import AE_THRESHOLD_PCT, TRAIN_MAX_SAMPLES
    cmd = [sys.executable, "-m", module, "--max", str(TRAIN_MAX_SAMPLES)]
    if module == _RETRAIN_MODULES["autoencoder"]:
        cmd += ["--threshold-pct", str(AE_THRESHOLD_PCT)]
    logger.info("retrain: launching %s", " ".join(cmd))
    with open(log_path, "wb") as fp:
        rc = subprocess.call(cmd, cwd=str(ML_DIR), stdout=fp, stderr=subprocess.STDOUT)
    logger.info("retrain: %s exited %d (log: %s)", module, rc, log_path)
    if rc == 0 and module == _RETRAIN_MODULES["autoencoder"]:
        from .model_promotion import recluster
        if recluster() != 0:
            logger.warning("retrain: re-cluster failed; HDBSCAN still fits the previous autoencoder")
    if rc == 0:
        try:
            get_store().reload()
            from .scoring import reset_scorer
            reset_scorer()
        except Exception as exc:
            logger.warning("retrain: reload failed: %s", exc)


@router.get("/models/training-progress", tags=["models"], summary="FR7.4 live training loss JSONL tail (one row per epoch)")
def models_training_progress(
    model: Literal["autoencoder", "hdbscan"] = Query("autoencoder"),
    tail: int = Query(default=200, ge=1, le=2000),
) -> dict[str, Any]:
    """FR7.4: stream the per-epoch loss JSONL the trainer is writing.

    Returns the last `tail` rows so the dashboard can render an
    incrementally-growing Chart.js line during a live retrain. When no
    training has run since boot the file is absent -> we return empty.
    `is_active` is a heuristic: file was written to within the last 60s.
    """
    name = f"{model}.progress.jsonl"
    path = ML_DIR / "models" / name
    if not path.exists():
        return {"rows": [], "is_active": False, "file": name}
    import time as _t
    mtime = path.stat().st_mtime
    is_active = (_t.time() - mtime) < 60
    rows: list[dict[str, Any]] = []
    try:
        with path.open("r") as fp:
            lines = fp.readlines()[-tail:]
        import json as _j
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(_j.loads(line))
            except _j.JSONDecodeError:
                continue
    except OSError as exc:
        raise HTTPException(status_code=503, detail=f"read failed: {exc}") from exc
    return {"rows": rows, "is_active": is_active, "file": name}


# Latent-view helpers, rebuilt whenever the loaded HDBSCAN model object changes.
_VIZ_CACHE: dict[str, Any] = {"model_id": None}

# Inside a cluster but the autoencoder can't reconstruct it -> anomaly.
# Benign traffic tops out around 0.12 on this scale; the SQLi login is 0.19.
_AE_ANOMALY_SCORE = 0.5
# Outside every cluster: "outlier" when the nearest training point is this many
# times further away than benign points typically sit from their neighbours.
_OUTLIER_DISTANCE_RATIO = 3.0

_FEATURE_ORDER = (
    "length", "entropy", "token_count", "special_ratio", "digit_ratio",
    "uppercase_ratio", "method_is_post", "ngram3_entropy", "ngram3_unique_ratio",
    "ngram4_entropy", "ngram4_unique_ratio",
)


def _viz_state(store) -> dict[str, Any]:
    """Projection and neighbour index, fitted once per loaded model so a
    request lands on the same spot on every refresh.

    The 2-D view is a PCA of the protected app's own benign traffic (the rows
    HDBSCAN was augmented with), centred on it. Projecting on the whole CSIC
    training set instead squeezed the app's traffic into one corner."""
    import numpy as np
    from sklearn.decomposition import PCA
    from sklearn.neighbors import NearestNeighbors
    from training.mongo_loader import DEFAULT_UA

    if _VIZ_CACHE["model_id"] == id(store.hdb_model):
        return _VIZ_CACHE
    ref = np.asarray(store.hdb_model.prediction_data_.raw_data, dtype="float64")
    nn = NearestNeighbors(n_neighbors=2).fit(ref)
    rng = np.random.default_rng(0)
    sample = ref[rng.choice(len(ref), min(2000, len(ref)), replace=False)]
    d, _ = nn.kneighbors(sample, n_neighbors=2)
    typical = max(float(np.percentile(d[:, 1], 99)), 1e-6)

    rows = [r["features"] for r in requests_collection().find(
        {"headers.user-agent": DEFAULT_UA, "features.ngram3_entropy": {"$exists": True}},
        {"features": 1}).limit(5000)]
    if rows:
        x = np.array([[float(f.get(k, 0) or 0) for k in _FEATURE_ORDER] for f in rows], dtype="float32")
        base = np.asarray(store.ae_encoder(store.ae_scaler.transform(x).astype("float32"),
                                           training=False), dtype="float64")
    else:
        base = sample
    pca = PCA(n_components=2).fit(base)
    proj = pca.transform(base)
    center = np.median(proj, axis=0)
    scale = np.maximum(np.percentile(np.abs(proj - center), 95, axis=0), 1e-9)
    _VIZ_CACHE.update(model_id=id(store.hdb_model), pca=pca, center=center, scale=scale,
                      nn=nn, typical=typical)
    return _VIZ_CACHE


def _to_plot(viz: dict[str, Any], z):
    """Latent points -> 0..100 plot coordinates. tanh keeps benign traffic
    spread across the middle while far-off points ease toward the edges
    instead of being clipped onto the border in a pile."""
    import numpy as np
    u = (viz["pca"].transform(np.asarray(z, dtype="float64")) - viz["center"]) / viz["scale"]
    return 50.0 + 45.0 * np.tanh(u * 0.8)


@router.get("/models/hdbscan-clusters", tags=["models"], summary="Recent requests in HDBSCAN latent space, with the models' verdict")
def models_hdbscan_clusters(
    limit: int = Query(default=200, ge=10, le=2000),
) -> dict[str, Any]:
    """Recent requests projected into the latent space HDBSCAN clusters in.

    The category is the models' opinion, not the WAF's final decision (which
    also weighs Coraza rules): benign = inside a cluster and reconstructable;
    anomaly = inside a cluster but the autoencoder rejects it; noise / outlier =
    outside every cluster, near to or far from known traffic. Identical
    requests share a coordinate, so they are grouped with a count.
    """
    try:
        import hdbscan
        import numpy as np

        store = get_store()
        if store.ae_encoder is None or store.hdb_model is None:
            return {"points": [], "count": 0}

        # Only rows carrying all 11 features; older rows lack the n-gram stats.
        docs = list(requests_collection().find(
            {"features.ngram3_entropy": {"$exists": True}},
            {"request_id": 1, "features": 1, "method": 1, "path": 1},
        ).sort("_id", -1).limit(limit))
        if not docs:
            return {"points": [], "count": 0}

        x = np.array([[float(d["features"].get(k, 0) or 0) for k in _FEATURE_ORDER]
                      for d in docs], dtype="float32")
        xs = store.ae_scaler.transform(x).astype("float32")
        recon = np.asarray(store.ae_model(xs, training=False))
        ae = np.minimum(1.0, np.mean((xs - recon) ** 2, axis=1)
                        / (2.0 * (store.ae_threshold or 1e-6)))
        z = np.asarray(store.ae_encoder(xs, training=False))
        labels, _ = hdbscan.approximate_predict(store.hdb_model, z)

        viz = _viz_state(store)
        dist, _ = viz["nn"].kneighbors(z, n_neighbors=1)
        far = dist[:, 0] / viz["typical"] >= _OUTLIER_DISTANCE_RATIO
        xy = _to_plot(viz, z)

        groups: dict[tuple, dict[str, Any]] = {}
        for i, d in enumerate(docs):  # newest first, so each group keeps its newest id
            if labels[i] == -1:
                cat = "outlier" if far[i] else "noise"
            elif ae[i] >= _AE_ANOMALY_SCORE:
                cat = "anomaly"
            else:
                cat = "benign"
            key = (round(float(xy[i, 0]), 1), round(float(xy[i, 1]), 1), cat)
            if key in groups:
                groups[key]["count"] += 1
                continue
            groups[key] = {
                "x": key[0],
                "y": key[1],
                "cluster": cat,
                "verdict": "Allowed" if cat == "benign" else "Blocked",
                "request_id": d.get("request_id"),
                "sample": f"{d.get('method', '')} {d.get('path', '')}",
                "count": 1,
            }

        return {"points": list(groups.values()), "count": len(docs)}
    except Exception as exc:
        logger.warning("hdbscan-clusters: %s", exc)
        raise HTTPException(status_code=503, detail=f"error: {str(exc)}") from exc


@router.post(
    "/models/retrain",
    tags=["models"],
    summary="Trigger an asynchronous retrain (admin / ml-engineer only). Watch /api/models/training-progress for live loss curve.",
    dependencies=[Depends(require_role(*Role.MODEL_OPERATORS))],
)
def models_retrain(
    bg: BackgroundTasks,
    model: Literal["autoencoder", "hdbscan"] = Query(...),
) -> dict[str, Any]:
    module = _RETRAIN_MODULES[model]
    bg.add_task(_run_training, module)
    return {"status": "started", "model": model}


# ---------------------------------------------------------------------------
# M8 + M9: mining + candidate-rule synthesis
# ---------------------------------------------------------------------------


class MineRequest(BaseModel):
    min_support: float = Field(default=0.05, ge=0.001, le=1.0)
    min_itemset_len: int = Field(default=2, ge=1, le=8)
    max_itemset_len: int = Field(default=4, ge=1, le=8)
    lookback_hours: int = Field(default=168, ge=1, le=24 * 60)
    max_transactions: int = Field(default=20000, ge=10, le=200000)
    only_blocked: bool = True
    emit_candidates: bool = True
    provider: str | None = None  # stub|openai|anthropic; defaults to LLM_PROVIDER env


@router.post(
    "/mining/run",
    tags=["mining"],
    summary="Run FP-Growth over the audit log; optionally emit candidate rules from the resulting patterns",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def mining_run(req: MineRequest) -> dict[str, Any]:
    cfg = MinerConfig(
        min_support=req.min_support,
        min_itemset_len=req.min_itemset_len,
        max_itemset_len=req.max_itemset_len,
        lookback_hours=req.lookback_hours,
        max_transactions=req.max_transactions,
        only_blocked=req.only_blocked,
    )
    # FR5.1: record the run so the dashboard can report mining state after a
    # reload. Bookkeeping never fails the run itself (see mining/runs.py).
    run_id = runs.start_run(
        source="manual",
        config={
            "min_support": req.min_support,
            "lookback_hours": req.lookback_hours,
            "min_itemset_len": req.min_itemset_len,
            "max_itemset_len": req.max_itemset_len,
            "only_blocked": req.only_blocked,
            "emit_candidates": req.emit_candidates,
        },
    )
    try:
        result = mine_patterns(requests_collection(), cfg)
    except PyMongoError as exc:
        runs.fail_run(run_id, error=f"storage error: {exc}")
        raise HTTPException(status_code=503, detail=f"storage error: {exc}") from exc
    except Exception as exc:
        runs.fail_run(run_id, error=str(exc))
        raise
    if req.emit_candidates and result.get("patterns"):
        try:
            result["synthesis"] = generate_candidates(
                result["patterns"],
                provider=req.provider,
                lookback_hours=req.lookback_hours,
            )
        except PyMongoError as exc:
            runs.fail_run(run_id, error=f"storage error: {exc}")
            raise HTTPException(status_code=503, detail=f"storage error: {exc}") from exc
    runs.finish_run(run_id, result=result)
    return result


@router.get(
    "/mining/status",
    tags=["mining"],
    summary="FR5.1 mining state: idle / running / completed / failed, with last-run counts",
)
def mining_status() -> dict[str, Any]:
    """Last miner execution, or an idle marker when it has never run.

    Cheap enough for the dashboard to poll: one indexed lookup of the most
    recent run document, never a re-scan of the audit log.
    """
    doc = runs.last_run()
    if not doc:
        return {"status": "idle", "never_run": True}
    doc["never_run"] = False
    return doc


# ---------------------------------------------------------------------------
# M10: candidate rule queue (approve / reject / edit / expire / promote)
# ---------------------------------------------------------------------------


def _rule_to_payload(doc: dict[str, Any]) -> dict[str, Any]:
    return _serialize(doc)


@router.get("/rules/candidates", tags=["rules"], summary="List candidate rules with optional status filter")
def rules_candidates_list(
    status: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    auto_approved: bool | None = Query(default=None),
) -> dict[str, Any]:
    if status and status not in RuleStatus.ALL:
        raise HTTPException(status_code=400, detail=f"unknown status {status!r}")
    try:
        rows = list_rules(status=status, limit=limit, auto_approved=auto_approved)
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc
    return {
        "rows": [_rule_to_payload(r) for r in rows],
        "total": len(rows),
        "statuses": RuleStatus.ALL,
    }


@router.get("/rules/stats", tags=["rules"], summary="Track-record stats for the AI rule-drafting pipeline")
def rules_stats(window_days: int = Query(default=30, ge=1, le=365)) -> dict[str, Any]:
    from .rulegen.stats import compute_rule_stats

    try:
        return compute_rule_stats(window_days)
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc


@router.get("/rules/candidates/{rule_id}")
def rules_candidates_get(rule_id: int) -> dict[str, Any]:
    doc = get_rule(rule_id)
    if doc is None:
        raise HTTPException(status_code=404, detail="rule_id not found")
    return _rule_to_payload(doc)


class TransitionPayload(BaseModel):
    note: str | None = None


class BulkTransitionPayload(BaseModel):
    rule_ids: list[int] = Field(..., min_length=1, max_length=200)
    note: str | None = None


# NOTE: declared BEFORE the /{rule_id}/... routes on purpose. FastAPI matches
# in declaration order, so with this below them "/rules/candidates/bulk/approve"
# binds to /{rule_id}/approve with rule_id="bulk" and 422s on int parsing.
@router.post(
    "/rules/candidates/reject-duplicates",
    tags=["rules"],
    summary="Reject every pending rule whose pattern is already covered by a broader rule",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_reject_duplicates(request: Request) -> dict[str, Any]:
    """Clear out the sub-patterns FP-Growth emits alongside their parents.

    Only PENDING rules are touched: a duplicate that an operator already
    approved is live in Coraza, and quietly retiring it here would change
    what the WAF enforces without anyone asking for that.
    """
    actor = _request_actor(request)
    from .rulegen.orchestrator import mark_redundant_rules

    mark_redundant_rules()  # refresh flags before acting on them
    try:
        rows = list_rules(status=RuleStatus.PENDING, limit=1000)
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc

    rejected: list[int] = []
    failed: list[dict[str, Any]] = []
    for row in rows:
        covering = row.get("redundant_with")
        if not covering:
            continue
        rid = int(row["rule_id"])
        try:
            reject_rule(rid, actor=actor, note=f"superseded by broader rule {covering}")
            rejected.append(rid)
        except (KeyError, ValueError) as exc:
            failed.append({"rule_id": rid, "error": str(exc)})

    logger.info("rules: %s rejected %d duplicate candidates", actor, len(rejected))
    return {"rejected": rejected, "failed": failed, "count": len(rejected)}


@router.post(
    "/rules/candidates/bulk/{action}",
    tags=["rules"],
    summary="FR5.7 bulk approve/reject of selected candidates. Partial success is reported per rule.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_bulk(
    action: Literal["approve", "reject"],
    payload: BulkTransitionPayload,
    request: Request,
) -> dict[str, Any]:
    """Apply one transition across many candidates in a single operator action.

    Every rule is audited individually with the same actor(role) string a
    single approve writes, so a bulk action is indistinguishable from N
    deliberate ones in the audit trail -- the shortcut is in the UI, not in
    the accountability.

    One bad rule ID does not abort the batch: each rule reports its own
    outcome, because failing 40 approvals because the 7th was already live
    would be a worse trade for the operator.
    """
    actor = _request_actor(request)
    handler = approve_rule if action == "approve" else reject_rule

    succeeded: list[int] = []
    failed: list[dict[str, Any]] = []
    # De-duplicate while keeping the operator's ordering, so the audit trail
    # reads in the order the rules appeared on screen.
    seen: set[int] = set()
    ordered = [r for r in payload.rule_ids if not (r in seen or seen.add(r))]

    for rid in ordered:
        try:
            handler(rid, actor=actor, note=payload.note)
            succeeded.append(rid)
        except KeyError:
            failed.append({"rule_id": rid, "error": "not found"})
        except ValueError as exc:
            failed.append({"rule_id": rid, "error": str(exc)})
        except PyMongoError as exc:
            failed.append({"rule_id": rid, "error": f"storage error: {exc}"})

    # Promotion rewrites the whole lg-generated/ directory and hot-reloads
    # Coraza, so it runs ONCE after the batch rather than per rule.
    promote = promote_approved() if (action == "approve" and succeeded) else None

    return {
        "action": action,
        "requested": len(ordered),
        "succeeded": succeeded,
        "failed": failed,
        "promote": promote,
    }


@router.post(
    "/rules/candidates/{rule_id}/approve",
    tags=["rules"],
    summary="Approve a candidate rule. Automatically promotes to live + writes to disk + hot-reloads Coraza.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_approve(
    rule_id: int, payload: TransitionPayload, request: Request
) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        doc = approve_rule(rule_id, actor=actor, note=payload.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    promote = promote_approved()
    return {"rule": _rule_to_payload(get_rule(rule_id) or doc), "promote": promote}


@router.post(
    "/rules/candidates/{rule_id}/reject",
    tags=["rules"],
    summary="Reject a candidate rule with optional note. Stays in the queue for review.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_reject(
    rule_id: int, payload: TransitionPayload, request: Request
) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        doc = reject_rule(rule_id, actor=actor, note=payload.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _rule_to_payload(doc)


@router.post(
    "/rules/candidates/{rule_id}/expire",
    tags=["rules"],
    summary="Expire a live rule. Removes from disk + reloads Coraza.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_expire(
    rule_id: int, payload: TransitionPayload, request: Request
) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        doc = expire_rule(rule_id, actor=actor, note=payload.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    sync = remove_expired()
    return {"rule": _rule_to_payload(get_rule(rule_id) or doc), "sync": sync}


@router.post(
    "/rules/candidates/{rule_id}/revert",
    tags=["rules"],
    summary="Revert an auto-approved rule back to pending. Removes from disk + reloads Coraza.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_revert(rule_id: int, request: Request) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        result = undo_auto_approve(rule_id, actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result


class EditPayload(BaseModel):
    rule_text: str | None = None
    message: str | None = None
    notes: str | None = None


@router.put(
    "/rules/candidates/{rule_id}",
    tags=["rules"],
    summary="Edit rule text / message / notes. Sends the rule back to pending so the edit goes through approval again.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_edit(
    rule_id: int, payload: EditPayload, request: Request
) -> dict[str, Any]:
    actor = _request_actor(request)
    try:
        doc = edit_rule(
            rule_id,
            actor=actor,
            rule_text=payload.rule_text,
            message=payload.message,
            notes=payload.notes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _rule_to_payload(doc)


class PreviewRequest(BaseModel):
    lookback_hours: int = Field(default=168, ge=1, le=24 * 60)
    limit: int = Field(default=50, ge=1, le=500)


@router.post(
    "/rules/candidates/{rule_id}/preview",
    tags=["rules"],
    summary="FR5.5 sandbox-test: replay this candidate's pattern against the audit log to preview matches before approving",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_preview(
    rule_id: int, payload: PreviewRequest
) -> dict[str, Any]:
    """FR5.5 sandbox-test: replay the candidate's pattern items against
    recent audit rows and show which would have matched.

    Semantics: a candidate rule's items are an itemset (path, method,
    fired rule IDs, IP /24, signal bands, body-present). A row "matches"
    when its derived items are a superset of the candidate's items --
    exactly the same predicate the miner used to surface the pattern.
    This keeps preview and promotion logic consistent: anything that
    would-have-matched here WILL match in Coraza once the synthesized
    rule is live.

    Returned `caught_new` is the count of matched rows whose
    final_action was "allow" -- i.e., requests the live engine missed
    that this candidate would now catch. That number is the headline
    "value of approving this rule".
    """
    from datetime import datetime, timedelta, timezone

    rule = get_rule(rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="rule_id not found")
    cand_items = set((rule.get("pattern") or {}).get("items") or [])
    if not cand_items:
        return {
            "candidate_items": [],
            "matched": [],
            "total_matched": 0,
            "total_scanned": 0,
            "caught_new": 0,
            "note": "candidate has no items to match against -- edit by hand to refine",
        }

    since = datetime.now(timezone.utc) - timedelta(hours=payload.lookback_hours)
    try:
        col = requests_collection()
        cursor = (
            col.find(
                {"timestamp": {"$gte": since}},
                {
                    "_id": 0,
                    "request_id": 1,
                    "timestamp": 1,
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
            .limit(20000)
        )
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail="storage unavailable") from exc

    matched: list[dict[str, Any]] = []
    total_scanned = 0
    caught_new = 0
    for doc in cursor:
        total_scanned += 1
        row_items = set(record_to_items(doc))
        if cand_items.issubset(row_items):
            would_change = doc.get("final_action") == "allow"
            if would_change:
                caught_new += 1
            if len(matched) < payload.limit:
                ts = doc.get("timestamp")
                matched.append({
                    "request_id": doc.get("request_id"),
                    "timestamp": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
                    "method": doc.get("method"),
                    "path": doc.get("path"),
                    "final_action": doc.get("final_action"),
                    "would_change": would_change,
                })

    return {
        "candidate_items": sorted(cand_items),
        "matched": matched,
        "total_matched": len(matched) if len(matched) < payload.limit else None,
        "total_scanned": total_scanned,
        "caught_new": caught_new,
        "lookback_hours": payload.lookback_hours,
    }


@router.delete(
    "/rules/candidates/{rule_id}",
    tags=["rules"],
    summary="Hard-delete a candidate rule. Prefer Expire for live rules so the audit trail survives.",
    dependencies=[Depends(require_role(*Role.RULE_OPERATORS))],
)
def rules_candidates_delete(rule_id: int) -> dict[str, Any]:
    if not delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="rule_id not found")
    sync = remove_expired()
    return {"deleted": rule_id, "sync": sync}


def _request_actor(request: Request) -> str:
    """Pull the username (with role) from require_auth's request.state.

    Returns "<username>(<role>)" so the edit_history audit trail in
    rules_queue captures both who acted and the privilege under which
    they acted. Compliance answer: "who did what, with what permission,
    when".
    """
    user = getattr(request.state, "user", None) or "unknown"
    role = getattr(request.state, "role", None) or "?"
    return f"{user}({role})"


# ---------------------------------------------------------------------------
# M11 (partial): autoencoder drift watch
# ---------------------------------------------------------------------------


@router.get("/siem/status", tags=["siem"], summary="SI-6 CEF/Syslog forwarder status (enabled / events / errors)")
def siem_status() -> dict[str, Any]:
    """SI-6: CEF/Syslog forwarder status -- enabled flags, last export,
    error counters. No-auth-role-gating beyond require_auth (operational
    state, any signed-in role can read)."""
    from . import siem
    return siem.status()


@router.get("/models/accuracy", tags=["models"], summary="FR-MON-1 model accuracy from operator-labelled overrides (precision/recall/F1/FPR + alert flags)")
def models_accuracy(
    lookback_hours: int = Query(default=168, ge=1, le=24 * 60),
    fpr_alert: float = Query(default=0.05, ge=0.0, le=1.0),
    recall_alert: float = Query(default=0.90, ge=0.0, le=1.0),
) -> dict[str, Any]:
    """FR-MON-1: model accuracy panel.

    Ground truth: we treat the operator-supplied decision overrides
    (#5 FR4.5) as labels:
        original=block + override.verdict=allow  -> false positive
        original=allow + override.verdict=block  -> false negative
        no override at all                       -> trust the verdict
    This is weak supervision -- operators only override what they
    notice -- but it's the only labelled signal we have without a
    formal red-team campaign. Numbers should be interpreted as a
    *floor* on accuracy, not an absolute.

    Computed metrics over the lookback window:
        TP  blocks not overridden (or overridden again to block)
        TN  allows not overridden (or overridden again to allow)
        FP  blocks overridden to allow
        FN  allows overridden to block
        precision = TP / (TP + FP)
        recall    = TP / (TP + FN)
        FPR       = FP / (FP + TN)
        F1        = 2 * P * R / (P + R)

    `alert.fpr_high` and `alert.recall_low` boolean flags are wired
    so the dashboard can flip a pill colour without re-thresholding
    client-side.
    """
    try:
        from datetime import datetime, timedelta, timezone
        since = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
        col = requests_collection()
        cursor = col.find(
            {"timestamp": {"$gte": since}},
            {"_id": 0, "final_action": 1, "overrides": 1},
        )
        tp = tn = fp = fn = total = 0
        for row in cursor:
            total += 1
            action = row.get("final_action")
            overrides = row.get("overrides") or []
            # Latest override (if any) is the operator's authoritative label.
            label = action
            if overrides:
                last = overrides[-1]
                if isinstance(last, dict) and last.get("verdict") in ("allow", "block"):
                    label = last["verdict"]
            if action == "block" and label == "block":
                tp += 1
            elif action == "allow" and label == "allow":
                tn += 1
            elif action == "block" and label == "allow":
                fp += 1
            elif action == "allow" and label == "block":
                fn += 1
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        fpr = fp / (fp + tn) if (fp + tn) > 0 else None
        f1 = (2 * precision * recall / (precision + recall)
              if precision and recall and (precision + recall) > 0 else None)

        fpr_high = fpr is not None and fpr > fpr_alert
        recall_low = recall is not None and recall < recall_alert
        return {
            "lookback_hours": lookback_hours,
            "total": total,
            "tp": tp, "tn": tn, "fp": fp, "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "false_positive_rate": fpr,
            "alert": {
                "fpr_high": fpr_high,
                "recall_low": recall_low,
                "fpr_threshold": fpr_alert,
                "recall_threshold": recall_alert,
            },
        }
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail=f"storage error: {exc}") from exc


@router.get("/models/candidates", tags=["models"], summary="M11-full model-promotion queue (pending / live / rejected / failed)")
def models_candidates_list() -> dict[str, Any]:
    from . import model_promotion
    rows = model_promotion.serialize_candidates(model_promotion.list_candidates())
    return {"rows": rows, "total": len(rows)}


@router.post(
    "/models/candidates/retrain",
    tags=["models"],
    summary="Manually trigger a candidate retrain (admin / ml-engineer). Auto-drift uses the same path with source='auto-drift'.",
    dependencies=[Depends(require_role(*Role.MODEL_OPERATORS))],
)
async def models_candidates_retrain() -> dict[str, Any]:
    from . import model_promotion
    return await model_promotion.trigger_candidate_retrain(source="manual")


@router.post(
    "/models/candidates/{candidate_id}/approve",
    tags=["models"],
    summary="Promote candidate to live (atomic file swap + in-memory reload). Admin / ml-engineer only.",
    dependencies=[Depends(require_role(*Role.MODEL_OPERATORS))],
)
def models_candidates_approve(candidate_id: str, request: Request) -> dict[str, Any]:
    from . import model_promotion
    actor = _request_actor(request)
    try:
        return model_promotion.promote(candidate_id, actor=actor) or {}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post(
    "/models/candidates/{candidate_id}/reject",
    tags=["models"],
    summary="Reject a candidate -- deletes the .candidate.* artifacts and leaves the live model untouched.",
    dependencies=[Depends(require_role(*Role.MODEL_OPERATORS))],
)
def models_candidates_reject(
    candidate_id: str, request: Request, payload: TransitionPayload | None = None,
) -> dict[str, Any]:
    from . import model_promotion
    actor = _request_actor(request)
    note = (payload.note if payload else None) if payload else None
    return model_promotion.reject(candidate_id, actor=actor, note=note) or {}


@router.get("/models/drift", tags=["models"], summary="M11 anomaly-score drift z-score over a rolling window vs baseline")
def models_drift(
    window_min: int = Query(default=60, ge=5, le=1440),
    baseline_min: int = Query(default=24 * 60, ge=60, le=14 * 24 * 60),
    z_threshold: float = Query(default=2.0, ge=0.5, le=10.0),
) -> dict[str, Any]:
    """Reconstruction-error drift: compare last `window_min` to baseline window.

    Baseline is the slice [now - baseline_min - window_min, now - window_min)
    so the two windows do not overlap. z = (window_mean - baseline_mean) /
    baseline_std. drift_detected when |z| >= z_threshold AND we have enough
    samples (>=30) in both windows -- below that the stats are noise.
    """
    try:
        from datetime import datetime, timedelta, timezone
        import math

        col = requests_collection()
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(minutes=window_min)
        baseline_end = window_start
        baseline_start = baseline_end - timedelta(minutes=baseline_min)

        def stats(start, end):
            cursor = col.find(
                {"timestamp": {"$gte": start, "$lt": end}},
                {"_id": 0, "ml_anomaly_score": 1},
            )
            xs = [
                float(d.get("ml_anomaly_score") or 0.0)
                for d in cursor
            ]
            n = len(xs)
            if n == 0:
                return {"n": 0, "mean": 0.0, "std": 0.0}
            mean = sum(xs) / n
            var = sum((x - mean) ** 2 for x in xs) / max(1, n - 1)
            return {"n": n, "mean": mean, "std": math.sqrt(var)}

        window = stats(window_start, now)
        baseline = stats(baseline_start, baseline_end)

        z = None
        drift_detected = False
        if baseline["n"] >= 30 and window["n"] >= 30 and baseline["std"] > 1e-9:
            z = (window["mean"] - baseline["mean"]) / baseline["std"]
            drift_detected = abs(z) >= z_threshold

        # Training baseline pulled from autoencoder.json -- a static reference
        # for the operator, separate from the rolling baseline computed above.
        ae_meta = get_store().status().get("autoencoder", {})

        return {
            "window_minutes": window_min,
            "baseline_minutes": baseline_min,
            "window": window,
            "baseline": baseline,
            "z_score": z,
            "z_threshold": z_threshold,
            "drift_detected": drift_detected,
            "training_threshold": ae_meta.get("threshold"),
            "training_version": ae_meta.get("version"),
        }
    except PyMongoError as exc:
        raise HTTPException(status_code=503, detail=f"storage error: {exc}") from exc
