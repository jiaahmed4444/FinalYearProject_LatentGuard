"""FR5.1: durable record of miner executions.

The dashboard used to get one transient line of text when a miner run
finished -- reload the page and there was no way to tell whether mining had
ever run, let alone when or with what result. This records each run so the
Rule Queue page can answer "when did this last run, and what did it find?"
after a restart.

Deliberately *not* tied to the operator pressing a button: `source` labels
what triggered the run ("manual" today, "auto" or "stream" when continuous
mining lands), following the same shape model_promotion.py uses for
manual-vs-drift retrains. A run is written as `running` up front and closed
out as `completed` or `failed`, so a crashed run stays visibly unfinished
rather than silently vanishing.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from pymongo import DESCENDING

from ..db import mining_runs_collection

logger = logging.getLogger("latentguard.ml.mining.runs")

STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"

# A run older than this with no finish is assumed dead (container restarted
# mid-run), so the dashboard does not show "Running" for ever.
STALE_RUNNING_SECONDS = 600


def start_run(*, source: str = "manual", config: dict[str, Any] | None = None) -> Any:
    """Record a run beginning. Returns the doc _id, or None if storage failed."""
    doc = {
        "status": STATUS_RUNNING,
        "source": source,
        "config": dict(config or {}),
        "started_at": datetime.now(timezone.utc),
        "finished_at": None,
        "transactions": 0,
        "patterns_found": 0,
        "candidates_new": 0,
        "candidates_refreshed": 0,
        "duration_ms": None,
        "error": None,
    }
    try:
        return mining_runs_collection().insert_one(doc).inserted_id
    except Exception as exc:
        # Never fail a mining run because bookkeeping failed.
        logger.warning("mining runs: could not record start: %s", exc)
        return None


def finish_run(run_id: Any, *, result: dict[str, Any]) -> None:
    """Close out a successful run with the miner's own result summary."""
    if run_id is None:
        return
    synthesis = result.get("synthesis") or {}
    started = result.get("started_at")
    patterns = result.get("patterns") or []
    fields = {
        "status": STATUS_COMPLETED,
        "finished_at": datetime.now(timezone.utc),
        "transactions": int(result.get("transactions") or 0),
        "patterns_found": int(result.get("total_patterns") or len(patterns)),
        "candidates_new": len(synthesis.get("inserted") or []),
        "candidates_refreshed": len(synthesis.get("refreshed") or []),
        # The generator only turns the top N patterns into rules. Recording
        # the cap keeps the dashboard honest: "491 patterns -> 25 rules" reads
        # as "466 were rejected" unless it says the rest were never examined.
        "emit_cap": synthesis.get("emit_cap"),
        "redundant": synthesis.get("redundant"),
        "duration_ms": result.get("elapsed_ms"),
        # Keep only the strongest few patterns: this doc is read on every
        # dashboard poll, and the full 491-pattern list belongs in the run
        # response, not in a document fetched every few seconds.
        "top_patterns": [
            {"items": p.get("items"), "support": p.get("support")}
            for p in patterns[:5]
        ],
    }
    if started is not None:
        fields["started_at"] = started
    try:
        mining_runs_collection().update_one({"_id": run_id}, {"$set": fields})
    except Exception as exc:
        logger.warning("mining runs: could not record finish: %s", exc)


def fail_run(run_id: Any, *, error: str) -> None:
    if run_id is None:
        return
    try:
        mining_runs_collection().update_one(
            {"_id": run_id},
            {
                "$set": {
                    "status": STATUS_FAILED,
                    "finished_at": datetime.now(timezone.utc),
                    "error": str(error)[:500],
                }
            },
        )
    except Exception as exc:
        logger.warning("mining runs: could not record failure: %s", exc)


def last_run() -> dict[str, Any] | None:
    """Most recent run, with a dead `running` doc demoted to failed.

    Returns None when mining has never run -- the dashboard shows "Idle".
    """
    try:
        doc = mining_runs_collection().find_one(sort=[("started_at", DESCENDING)])
    except Exception as exc:
        logger.warning("mining runs: could not read last run: %s", exc)
        return None
    if not doc:
        return None

    doc.pop("_id", None)
    if doc.get("status") == STATUS_RUNNING:
        started = doc.get("started_at")
        if started is not None:
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - started).total_seconds()
            if age > STALE_RUNNING_SECONDS:
                doc["status"] = STATUS_FAILED
                doc["error"] = "run did not finish (service restarted mid-run?)"
    return doc
