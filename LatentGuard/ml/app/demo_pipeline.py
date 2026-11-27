"""Pipeline Demo: fire two real example attacks through the real proxy,
then run the real mining/drafting/alerting code over the result, so the
dashboard's "Run demo" button can show every layer working together in
one pass. No new detection logic -- this file only orchestrates existing
pieces (mine_patterns, generate_candidates, build_incidents) and reads
back what they actually produced.

Payloads (both verified live against the running model before this was
written -- see docs/superpowers/specs/2026-11-25-pipeline-demo-page-design.md):
  classic : GET /?q=%27%20OR%201=1--              -- rule_action=block, ML never consulted
  novel   : GET /rest/products/search?q=<random>  -- rule_action=allow, final_action=block (ML only)

Real traffic, real IP (X-Forwarded-For is the actual machine's address,
same convention as attacks/run_attacks.py) -- nothing here is simulated.
"""
from __future__ import annotations

import logging
import secrets
import socket
import string
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from . import settings
from .alerts import build_incidents
from .db import requests_collection
from .mining import MinerConfig, mine_patterns
from .mining.miner import record_to_items
from .rulegen.orchestrator import generate_candidates
from .rulegen.store import get_rule

logger = logging.getLogger("latentguard.ml.demo_pipeline")

PROXY_BASE = "http://proxy:8080"
UA = "LatentGuard-PipelineDemo/1.0"
CLASSIC_PATH = "/?q=%27%20OR%201=1--"
NOVEL_PATH_TEMPLATE = "/rest/products/search?q={rand}"


def _local_ip() -> str:
    """Real machine IP, not loopback -- ported from attacks/run_attacks.py's
    get_local_ip() so the demo's traffic attributes the same way manual
    attack-battery runs already do."""
    try:
        hostname = socket.gethostname()
        pc_ip = socket.gethostbyname(hostname)
        if pc_ip and not pc_ip.startswith("127."):
            return pc_ip
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        result = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5)
        for line in result.stdout.split("\n"):
            if "IPv4 Address" in line:
                parts = line.split(":")
                if len(parts) > 1:
                    ip = parts[1].strip()
                    if ip and not ip.startswith("127."):
                        return ip
    except Exception:
        pass
    return "127.0.0.1"


def _send(path: str, client_ip: str) -> dict[str, Any] | None:
    """Fire one real request at the live proxy, read back its own audit
    row. Returns None (never raises) on any connection problem, so a
    down proxy shows up as a named stage error, not a crashed endpoint."""
    try:
        resp = httpx.get(
            f"{PROXY_BASE}{path}",
            headers={"User-Agent": UA, "X-Forwarded-For": client_ip},
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        logger.warning("demo_pipeline: request to %s failed: %s", path, exc)
        return None
    request_id = resp.headers.get("X-LatentGuard-Request-ID")
    if not request_id:
        return None
    # The audit write is async (pipeline.go does `go store.Append(...)`),
    # so the row may not be there the instant the HTTP response returns.
    for _ in range(10):
        row = requests_collection().find_one({"request_id": request_id}, {"_id": 0})
        if row:
            return row
        time.sleep(0.2)
    return None


def _random_query_value(length: int = 90) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def run_demo_pipeline() -> dict[str, Any]:
    errors: list[str] = []
    client_ip = _local_ip()

    classic_attack = _send(CLASSIC_PATH, client_ip)
    if classic_attack is None:
        errors.append("Classic attack: could not reach the proxy or read back its audit row")

    burst_threshold = int(settings.get("alert_burst_threshold") or 8)
    n = burst_threshold + 3
    novel_attacks: list[dict[str, Any]] = []
    for _ in range(n):
        row = _send(NOVEL_PATH_TEMPLATE.format(rand=_random_query_value()), client_ip)
        if row is not None:
            novel_attacks.append(row)
    if not novel_attacks:
        errors.append("Novel attack: could not reach the proxy or read back any audit row")
    novel_block_summary = {
        "sent": n,
        "blocked_by_ml": sum(
            1 for r in novel_attacks
            if r.get("final_action") == "block" and r.get("rule_action") == "allow"
        ),
    }

    # Scoped to a short lookback so this mining pass finds exactly this
    # fresh burst, not the whole historical audit log. min_support is low
    # because within a 1-hour window the repeated novel request dominates
    # the transaction count trivially.
    mining: dict[str, Any] = {"ok": False, "patterns": []}
    try:
        mining = mine_patterns(
            requests_collection(),
            MinerConfig(min_support=0.02, lookback_hours=1, only_blocked=True),
        )
        if not mining.get("patterns"):
            errors.append("Mining: no patterns found in this burst")
    except Exception as exc:
        logger.warning("demo_pipeline: mining stage failed: %s", exc)
        errors.append(f"Mining: {exc}")

    candidate: dict[str, Any] | None = None
    if mining.get("patterns"):
        try:
            # mine_patterns() may return patterns from older, unrelated
            # traffic still inside its lookback window -- pick the one that
            # actually matches THIS run's novel burst (by item-set overlap),
            # not blindly patterns[0], so the drafted rule the demo shows is
            # provably about the attack it just sent.
            burst_items: set[str] = set()
            for row in novel_attacks:
                burst_items.update(record_to_items(row))
            matched_pattern = None
            if burst_items:
                matched_pattern = max(
                    mining["patterns"],
                    key=lambda p: len(burst_items & set(p.get("items") or [])),
                )
                if not (burst_items & set(matched_pattern.get("items") or [])):
                    matched_pattern = None
            if matched_pattern is None:
                matched_pattern = mining["patterns"][0]
            target_fingerprint = matched_pattern.get("fingerprint") or "|".join(
                sorted(matched_pattern.get("items") or [])
            )

            gen = generate_candidates([matched_pattern], max_to_emit=5, allow_auto_approve=False)
            for rule_id in (gen.get("inserted") or []) + (gen.get("refreshed") or []):
                doc = get_rule(rule_id)
                if doc and doc.get("fingerprint") == target_fingerprint:
                    doc = dict(doc)
                    doc["_id"] = str(doc["_id"])  # ObjectId isn't JSON-serializable
                    candidate = doc
                    break
            if candidate is None:
                errors.append("Drafting: mining found a pattern but no candidate rule was produced")
        except Exception as exc:
            logger.warning("demo_pipeline: drafting stage failed: %s", exc)
            errors.append(f"Drafting: {exc}")

    incident: dict[str, Any] | None = None
    try:
        since = datetime.now(timezone.utc) - timedelta(minutes=180)
        rows = list(
            requests_collection().find(
                {"timestamp": {"$gte": since},
                 "$or": [{"final_action": "block"}, {"would_block": True}]},
                {"_id": 0, "source_ip": 1, "path": 1, "canonical_path": 1,
                 "canonical_query": 1, "canonical_body": 1, "rule_hits": 1,
                 "final_action": 1, "would_block": 1, "ml_anomaly_score": 1,
                 "timestamp": 1},
            ).sort("timestamp", 1).limit(20000)
        )
        idle = int(settings.get("alert_incident_idle_minutes") or 10)
        incidents = build_incidents(rows, idle_minutes=idle, burst_threshold=burst_threshold)
        incident = next((i for i in incidents if i["source_ip"] == client_ip), None)
        if incident is None:
            errors.append("Incident: no matching incident found for this run's source")
    except Exception as exc:
        logger.warning("demo_pipeline: incident stage failed: %s", exc)
        errors.append(f"Incident: {exc}")

    return {
        "classic_attack": classic_attack,
        "novel_attacks": novel_attacks,
        "novel_block_summary": novel_block_summary,
        "mining": mining,
        "candidate": candidate,
        "incident": incident,
        "errors": errors,
    }
