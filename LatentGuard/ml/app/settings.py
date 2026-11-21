"""Operator settings, stored in Mongo and editable from the dashboard.

Every value here previously lived in `docker-compose.yml`, which meant
changing a lockout threshold or a drift interval required editing a file on
the host and restarting a container -- not an answer that survives a viva
question about operating the system.

Three rules the rest of the code depends on:

* **One spec per setting.** `SETTING_SPECS` declares the type, bounds and
  default. Validation, the API schema and the dashboard hints all derive
  from it, so they cannot drift apart.
* **Reads are live.** Consumers call `get(key)` at the point of use rather
  than caching at import, so a saved change takes effect on the next
  request without a restart. The cache below is invalidated on write and
  has a short TTL so a change made in another replica still lands.
* **Nothing silently defaults.** An unparseable value is an error returned
  to the operator, never a quiet fallback -- saving something other than
  what was typed, and reporting success, is worse than refusing.

Settings deliberately NOT here: CRS paranoia level, the anomaly score
threshold and the request-body inspection limit. Those live in Coraza's own
config files and would need the rule tree regenerated and reloaded to take
effect; exposing them as editable fields that quietly do nothing would be a
lie told in a settings page. They are noted in the UI as file-level config
until that work is done.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

from pymongo.errors import PyMongoError

from .db import get_db

logger = logging.getLogger("latentguard.ml.settings")

ENGINE_BLOCK = "block"
ENGINE_DETECT = "detect"
ENGINE_OFF = "off"
ENGINE_MODES = (ENGINE_BLOCK, ENGINE_DETECT, ENGINE_OFF)

_DOC_ID = "operator-settings"
_CACHE_TTL_SECONDS = 5


@dataclass(frozen=True)
class Spec:
    kind: str                      # "choice" | "int" | "bool" | "str"
    default: Any
    help: str
    # Operator-facing name. Without it the dashboard title-cases the key and
    # produces "Jwt Ttl Hours" and "Crs Paranoia Level" -- a database schema
    # rather than a console.
    label: str = ""
    choices: tuple[str, ...] | None = None
    minimum: int | None = None
    maximum: int | None = None
    secret: bool = False           # redacted in API responses
    restart: bool = False          # takes effect only after a restart
    unit: str = ""


SETTING_SPECS: dict[str, Spec] = {
    # ---- protection -------------------------------------------------
    "engine_mode": Spec(
        label="Engine mode",
        kind="choice", default=ENGINE_BLOCK, choices=ENGINE_MODES,
        help="Blocking refuses attacks; detection-only scores and logs without "
             "blocking; off proxies straight through without inspection.",
    ),
    "engine_mode_revert_minutes": Spec(
        label="Auto-revert to blocking after",
        kind="int", default=0, minimum=0, maximum=1440, unit="minutes",
        help="Automatically return to blocking this many minutes after switching to "
             "detection-only or off. 0 disables the timer. Guards against a mode "
             "flipped for a demo and then forgotten.",
    ),
    "alert_burst_threshold": Spec(
        label="Alert on attack burst",
        kind="int", default=8, minimum=2, maximum=10000, unit="requests",
        help="Raise a CRITICAL alert when one source has this many hostile requests "
             "within a single burst. Too low and the operator learns to ignore alerts; "
             "too high and a short hand-run attack raises nothing at all.",
    ),
    "alert_incident_idle_minutes": Spec(
        label="Incident stays open for",
        kind="int", default=10, minimum=1, maximum=240, unit="minutes",
        help="How long without new hostile traffic before an incident is treated as "
             "over. A burst now and a burst an hour ago are two events, not one.",
    ),
    "threatintel_enabled": Spec(
        label="Threat-intel blocking",
        kind="bool", default=True,
        help="Block source IPs listed on the threat-intel feed at Coraza phase 1.",
    ),
    "crs_paranoia_level": Spec(
        label="CRS paranoia level",
        kind="choice", default="1", choices=("1", "2", "3", "4"),
        help="How aggressive the OWASP CRS rules are. Higher levels catch more and "
             "block more legitimate traffic. Written to a Coraza override file and "
             "hot-reloaded.",
    ),
    "crs_anomaly_threshold": Spec(
        label="Anomaly score threshold",
        kind="int", default=5, minimum=1, maximum=200, unit="points",
        help="Cumulative CRS score at which a request is blocked. CRS default inbound "
             "is 5; raising it blocks less.",
    ),
    "request_body_limit_kb": Spec(
        label="Request body inspection limit",
        kind="choice", default="32", choices=("16", "32", "48", "64", "128"),
        help="How much of a request body is inspected. Anything past this is invisible "
             "to the rule engine.",
    ),
    # ---- machine learning -------------------------------------------
    "auto_retrain_on_drift": Spec(
        label="Auto-retrain on drift",
        kind="bool", default=False,
        help="Train a candidate model when drift is detected. It still waits for "
             "operator approval before going live.",
    ),
    "drift_check_interval_s": Spec(
        label="Drift check interval",
        kind="int", default=300, minimum=30, maximum=86400, unit="seconds",
        help="How often recent reconstruction error is compared with the baseline.",
    ),
    "llm_provider": Spec(
        label="Rule-writing LLM",
        kind="choice", default="stub", choices=("stub", "gemini", "openai", "anthropic"),
        help="Provider used to draft rules from mined patterns. Falls back to the "
             "built-in stub renderer when no key is set.",
    ),
    "llm_api_key": Spec(
        label="LLM API key",
        kind="str", default="", secret=True,
        help="Stored server-side and never returned to the browser once saved.",
    ),
    "mining_emit_cap": Spec(
        label="Max rules per mining run",
        kind="int", default=25, minimum=5, maximum=200, unit="rules",
        help="Most rules one miner run may create. The run reports how many patterns "
             "it found, so a cap that hides most of them is visible rather than silent.",
    ),
    # ---- rule drafting trust tier -----------------------------------
    "auto_approve_enabled": Spec(
        label="Auto-approve LLM-drafted rules",
        kind="bool", default=False,
        help="Promote LLM-drafted rules straight to live when they clear every "
             "threshold below. Off by default: every rule waits for an operator.",
    ),
    "auto_approve_min_confidence_pct": Spec(
        label="Minimum confidence to auto-approve",
        kind="int", default=90, minimum=50, maximum=100, unit="%",
        help="A drafted rule must reach at least this confidence before it can be "
             "auto-approved. Lower values let more rules through unreviewed.",
    ),
    "auto_approve_max_fp_rate_pct": Spec(
        label="Maximum false-positive rate to auto-approve",
        kind="int", default=5, minimum=0, maximum=50, unit="%",
        help="Highest estimated false-positive rate a drafted rule may carry and "
             "still be auto-approved. Measured against recent benign traffic.",
    ),
    "auto_approve_max_per_run": Spec(
        label="Max auto-approvals per run",
        kind="int", default=3, minimum=1, maximum=50, unit="rules",
        help="Most rules one run may auto-approve. Any surplus stays pending for "
             "operator review, so a single run cannot change the rule set in bulk.",
    ),
    # ---- logging & retention ----------------------------------------
    "audit_retention_days": Spec(
        label="Audit log retention",
        kind="int", default=90, minimum=1, maximum=3650, unit="days",
        help="How long request records are kept before Mongo expires them (SEC-8). "
             "Applied immediately by modifying the TTL index.",
    ),
    "siem_enabled": Spec(
        label="SIEM forwarding",
        kind="bool", default=True,
        help="Forward audit events as CEF over syslog. Events are stored either way.",
    ),
    # ---- security policy --------------------------------------------
    "jwt_ttl_hours": Spec(
        label="Session length",
        kind="int", default=12, minimum=1, maximum=168, unit="hours",
        help="How long a normal sign-in lasts. Applies to tokens issued from now on.",
    ),
    "remember_me_days": Spec(
        label="Stay-signed-in length",
        kind="int", default=30, minimum=1, maximum=365, unit="days",
        help="Session length when 'stay signed in' is ticked at login (FR1.4).",
    ),
    "lockout_threshold": Spec(
        label="Lock account after",
        kind="int", default=5, minimum=1, maximum=50, unit="failures",
        help="Failed logins before an account is locked (SEC-4).",
    ),
    "lockout_minutes": Spec(
        label="Lockout duration",
        kind="int", default=15, minimum=1, maximum=1440, unit="minutes",
        help="How long a lockout lasts. An admin can clear it early.",
    ),
    "admin_mfa_required": Spec(
        label="Require MFA for admins",
        kind="bool", default=False,
        help="SEC-1. Warns non-compliant admins rather than barring the door, so a "
             "lost authenticator cannot strand the only account.",
    ),
    "reset_code_ttl_minutes": Spec(
        label="Reset code lifetime",
        kind="int", default=30, minimum=1, maximum=1440, unit="minutes",
        help="Lifetime of an admin-issued recovery code. Backup codes do not expire.",
    ),
}

DEFAULTS: dict[str, Any] = {k: s.default for k, s in SETTING_SPECS.items()}

_cache: dict[str, Any] | None = None
_cache_at: float = 0.0


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def coerce_and_validate(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return (clean_values, errors). Unknown keys are dropped silently;
    bad values are reported, never coerced to a default."""
    clean: dict[str, Any] = {}
    errors: list[str] = []

    for key, raw in (payload or {}).items():
        spec = SETTING_SPECS.get(key)
        if spec is None:
            continue  # not a setting; ignore rather than fail the whole save

        if spec.kind == "bool":
            clean[key] = _as_bool(raw)

        elif spec.kind == "int":
            try:
                value = int(str(raw).strip())
            except (TypeError, ValueError):
                errors.append(f"{key}: '{raw}' is not a whole number")
                continue
            if spec.minimum is not None and value < spec.minimum:
                errors.append(f"{key}: must be at least {spec.minimum}")
                continue
            if spec.maximum is not None and value > spec.maximum:
                errors.append(f"{key}: must be at most {spec.maximum}")
                continue
            clean[key] = value

        elif spec.kind == "choice":
            value = str(raw).strip().lower()
            if value not in (spec.choices or ()):
                errors.append(f"{key}: must be one of {', '.join(spec.choices or ())}")
                continue
            clean[key] = value

        else:  # str
            clean[key] = str(raw)

    return clean, errors


def merge_with_defaults(stored: dict[str, Any] | None) -> dict[str, Any]:
    """Defaults overlaid with whatever is stored, restricted to known keys."""
    merged = dict(DEFAULTS)
    for key, value in (stored or {}).items():
        if key in SETTING_SPECS:
            merged[key] = value
    return merged


# ---------------------------------------------------------------------------
# persistence
# ---------------------------------------------------------------------------

def _collection():
    return get_db()["settings"]


def get_all(refresh: bool = False) -> dict[str, Any]:
    """Current settings. Cached briefly so per-request reads stay cheap."""
    global _cache, _cache_at
    now = time.time()
    if not refresh and _cache is not None and (now - _cache_at) < _CACHE_TTL_SECONDS:
        return _cache
    try:
        doc = _collection().find_one({"_id": _DOC_ID}) or {}
    except PyMongoError as exc:
        # Storage down: fall back to defaults rather than failing the request
        # that happened to need a setting. Logged so it is not invisible.
        logger.warning("settings: read failed (%s); using defaults", exc)
        return dict(DEFAULTS)
    doc.pop("_id", None)
    _cache = merge_with_defaults(doc.get("values") if "values" in doc else doc)
    _cache_at = now
    return _cache


def get(key: str) -> Any:
    """One setting, read live at the point of use."""
    return get_all().get(key, DEFAULTS.get(key))


def update(values: dict[str, Any], actor: str = "unknown") -> tuple[dict[str, Any], list[str]]:
    """Validate and persist. Returns (settings_after, errors).

    Nothing is written when there are errors: a half-applied save leaves the
    operator unsure which of their changes took.
    """
    clean, errors = coerce_and_validate(values)
    if errors:
        return get_all(), errors
    if not clean:
        return get_all(), []

    try:
        _collection().update_one(
            {"_id": _DOC_ID},
            {"$set": {f"values.{k}": v for k, v in clean.items()}},
            upsert=True,
        )
    except PyMongoError as exc:
        logger.warning("settings: write failed: %s", exc)
        return get_all(), [f"could not save: {exc}"]

    # Log which keys changed, never the values -- one of them is an API key.
    logger.info("settings: %s updated %s", actor, ", ".join(sorted(clean)))
    after = get_all(refresh=True)
    _apply_side_effects(clean, after)
    return get_all(refresh=True), []


# ---------------------------------------------------------------------------
# side effects: a saved value that changes nothing is a lie
# ---------------------------------------------------------------------------

def _apply_side_effects(changed: dict[str, Any], after: dict[str, Any]) -> None:
    """Push saved values into the systems that actually enforce them.

    Each applier is best-effort and logs its own failure: a Coraza reload
    that cannot reach the proxy must not roll back a stored setting the
    operator can see in the UI, but it must not fail silently either.
    """
    if "audit_retention_days" in changed:
        _apply_retention(int(after["audit_retention_days"]))

    if {"engine_mode", "engine_mode_revert_minutes"} & set(changed):
        _arm_engine_revert(after)

    if {"crs_paranoia_level", "crs_anomaly_threshold", "request_body_limit_kb"} & set(changed):
        apply_coraza_overrides(after)


def _apply_retention(days: int) -> None:
    """Change the TTL on the requests collection in place.

    collMod edits the existing index rather than dropping and rebuilding it,
    so no audit data is exposed to a window with no expiry, and a large
    collection is not re-indexed just to change a number.
    """
    try:
        get_db().command(
            "collMod",
            "requests",
            index={"keyPattern": {"timestamp": -1}, "expireAfterSeconds": days * 86400},
        )
        logger.info("settings: audit retention now %d days", days)
    except PyMongoError as exc:
        logger.warning("settings: could not change retention TTL: %s", exc)


def _arm_engine_revert(after: dict[str, Any]) -> None:
    """Stamp (or clear) the deadline for returning to blocking mode."""
    minutes = int(after.get("engine_mode_revert_minutes") or 0)
    mode = after.get("engine_mode")
    try:
        if mode != ENGINE_BLOCK and minutes > 0:
            deadline = time.time() + minutes * 60
            _collection().update_one(
                {"_id": _DOC_ID}, {"$set": {"engine_mode_expires_at": deadline}}, upsert=True
            )
            logger.info("settings: engine mode %s reverts to block in %d min", mode, minutes)
        else:
            _collection().update_one(
                {"_id": _DOC_ID}, {"$unset": {"engine_mode_expires_at": ""}}, upsert=True
            )
    except PyMongoError as exc:
        logger.warning("settings: could not arm engine revert: %s", exc)


CORAZA_OVERRIDE_FILENAME = "00-lg-settings.conf"


def apply_coraza_overrides(values: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write the operator's engine tuning into a Coraza override file, reload.

    The file lands in the same shared directory the promoted rules use, which
    the proxy already re-reads on /__reload. Paranoia level and the anomaly
    threshold are set in a phase-1 SecAction: it runs before any phase-2 CRS
    rule evaluates, which is what those variables gate on.
    """
    values = values or get_all()
    try:
        from .rulegen.promoter import generated_dir, _trigger_proxy_reload
    except Exception as exc:  # pragma: no cover - import guard
        logger.warning("settings: cannot reach promoter to write overrides: %s", exc)
        return {"ok": False, "error": str(exc)}

    pl = str(values.get("crs_paranoia_level", "1"))
    anomaly = int(values.get("crs_anomaly_threshold", 5))
    body_kb = int(values.get("request_body_limit_kb", 32))

    body = f"""# Generated by LatentGuard Settings -- do not edit by hand.
# Rewritten whenever an operator changes engine tuning on the Settings page.
SecRequestBodyLimit {body_kb * 1024}
SecRequestBodyNoFilesLimit {body_kb * 1024}

# Phase 1 so these are in place before any phase-2 CRS rule is evaluated.
SecAction \\
    "id:1999001,\\
     phase:1,\\
     pass,\\
     nolog,\\
     t:none,\\
     setvar:tx.blocking_paranoia_level={pl},\\
     setvar:tx.detection_paranoia_level={pl},\\
     setvar:tx.inbound_anomaly_score_threshold={anomaly},\\
     setvar:tx.outbound_anomaly_score_threshold={anomaly}"
"""
    try:
        path = generated_dir() / CORAZA_OVERRIDE_FILENAME
        path.write_text(body, encoding="utf-8")
    except OSError as exc:
        logger.warning("settings: could not write Coraza overrides: %s", exc)
        return {"ok": False, "error": str(exc)}

    result = _trigger_proxy_reload()
    logger.info(
        "settings: coraza overrides written (PL%s, anomaly %d, body %dKB); reload ok=%s",
        pl, anomaly, body_kb, result.get("ok"),
    )
    return result


def describe() -> list[dict[str, Any]]:
    """Spec metadata for the dashboard: bounds, help text, units, flags."""
    out = []
    for key, spec in SETTING_SPECS.items():
        out.append({
            "key": key,
            "label": spec.label or key.replace("_", " ").capitalize(),
            "kind": spec.kind,
            "choices": list(spec.choices) if spec.choices else None,
            "min": spec.minimum,
            "max": spec.maximum,
            "unit": spec.unit,
            "help": spec.help,
            "secret": spec.secret,
            "restart": spec.restart,
            "default": "" if spec.secret else spec.default,
        })
    return out


def public_values() -> dict[str, Any]:
    """Settings with secrets redacted to a boolean 'is it set'."""
    values = dict(get_all())
    for key, spec in SETTING_SPECS.items():
        if spec.secret:
            values[key] = ""
            values[f"{key}_is_set"] = bool(get_all().get(key))
    return values


# Convenience wrappers so consumers read intent, not dictionary keys.
def engine_mode() -> str:
    """Current mode, honouring the auto-revert deadline.

    Checked here rather than on a timer because this is read on every proxy
    heartbeat: if the deadline has passed we flip back to blocking and
    persist it, so the revert survives a restart and is visible on the
    Settings page rather than only in the proxy's memory.
    """
    mode = get("engine_mode")
    if mode not in ENGINE_MODES:
        return ENGINE_BLOCK
    if mode == ENGINE_BLOCK:
        return ENGINE_BLOCK

    try:
        doc = _collection().find_one({"_id": _DOC_ID}, {"engine_mode_expires_at": 1}) or {}
    except PyMongoError:
        return mode  # storage hiccup: keep the operator's choice
    deadline = doc.get("engine_mode_expires_at")
    if not deadline or time.time() < float(deadline):
        return mode

    logger.warning("settings: engine mode %s expired, reverting to block", mode)
    try:
        _collection().update_one(
            {"_id": _DOC_ID},
            {"$set": {"values.engine_mode": ENGINE_BLOCK},
             "$unset": {"engine_mode_expires_at": ""}},
            upsert=True,
        )
    except PyMongoError as exc:
        logger.warning("settings: could not persist auto-revert: %s", exc)
        return mode
    get_all(refresh=True)
    return ENGINE_BLOCK


def engine_mode_expires_in() -> int | None:
    """Seconds until auto-revert, or None when no timer is armed."""
    try:
        doc = _collection().find_one({"_id": _DOC_ID}, {"engine_mode_expires_at": 1}) or {}
    except PyMongoError:
        return None
    deadline = doc.get("engine_mode_expires_at")
    if not deadline:
        return None
    remaining = int(float(deadline) - time.time())
    return remaining if remaining > 0 else None


def env_fallback(key: str, env_value: str | None, cast: Callable[[str], Any] | None = None) -> Any:
    """Stored setting wins; otherwise the old environment variable.

    Keeps existing compose files working during the transition instead of
    silently ignoring an env var an operator still believes in.
    """
    stored = get_all().get(key)
    if stored not in (None, ""):
        return stored
    if env_value in (None, ""):
        return DEFAULTS.get(key)
    return cast(env_value) if cast else env_value
