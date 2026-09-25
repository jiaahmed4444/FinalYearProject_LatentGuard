"""User store + role matrix backing RBAC + MFA + brute-force defence.

Multi-role authentication on top of the existing JWT machinery. The
JWT payload's `role` claim now comes from the user record (Mongo
`users` collection), not a hard-coded "admin" string. A FastAPI
dependency `require_role(*roles)` wraps `require_auth` and 403s
when the caller's role is not in the allowed set.

Roles:

    admin                full control + user management
    security-operator    approve / reject / expire rules; cannot retrain
                         models or change consensus
    ml-engineer          retrain models + tune consensus; cannot approve
                         rules
    auditor              read-only everywhere

Bootstrap: if the users collection is empty (fresh deployment), we
seed the first admin from the BOOTSTRAP_ADMIN_USER /
BOOTSTRAP_ADMIN_PASSWORD_HASH env vars. The pre-RBAC env names
ADMIN_USER / ADMIN_PASSWORD_HASH are accepted as fallbacks so
existing compose files keep working.

A reserved "ml-service" identity exists implicitly: tokens minted
with sub="ml-service" by `auth.issue_token` carry role=admin so the
ML side can call the proxy's /__reload without a user record. The
proxy verifier accepts any of (admin, security-operator) for reload.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

import bcrypt
from pymongo import ASCENDING
from pymongo.errors import PyMongoError

from .db import get_db
from .password_policy import assert_password_ok
from .password_reset import (
    expiry_from_now,
    find_matching_code,
    generate_backup_codes,
    generate_code,
    hash_code,
    is_expired,
    verify_code,
)

logger = logging.getLogger("latentguard.ml.users")


class Role:
    ADMIN = "admin"
    SECURITY_OPERATOR = "security-operator"
    ML_ENGINEER = "ml-engineer"
    AUDITOR = "auditor"

    ALL = (ADMIN, SECURITY_OPERATOR, ML_ENGINEER, AUDITOR)

    # Convenience role sets for the endpoint matrix. Used as
    # require_role(*Role.RULE_OPERATORS) at route declaration.
    RULE_OPERATORS = (ADMIN, SECURITY_OPERATOR)
    MODEL_OPERATORS = (ADMIN, ML_ENGINEER)
    READ_ANY = ALL


def is_valid_role(role: str) -> bool:
    return role in Role.ALL


@dataclass(frozen=True)
class UserRecord:
    username: str
    role: str
    active: bool
    created_at: datetime | None
    last_login: datetime | None

    def to_payload(self) -> dict[str, Any]:
        return {
            "username": self.username,
            "role": self.role,
            "active": self.active,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }


# ---------------------------------------------------------------------------
# Collection helpers
# ---------------------------------------------------------------------------


def _collection():
    return get_db()["users"]


_INDEXES_READY = False


def _maybe_init() -> None:
    global _INDEXES_READY
    if _INDEXES_READY:
        return
    try:
        col = _collection()
        col.create_index([("username", ASCENDING)], unique=True)
        _INDEXES_READY = True
    except PyMongoError as exc:
        logger.warning("users: index init failed: %s", exc)


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception as exc:
        logger.warning("bcrypt verify error: %s", exc)
        return False


# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------


def _bootstrap_env() -> tuple[str, str | None]:
    """Return (username, password_hash_or_None). Accepts both BOOTSTRAP_*
    (preferred, RBAC-aware naming) and ADMIN_* (pre-RBAC, backwards-compat).
    """
    user = (
        os.environ.get("BOOTSTRAP_ADMIN_USER")
        or os.environ.get("ADMIN_USER")
        or "admin"
    ).strip() or "admin"
    pwd_hash = (
        os.environ.get("BOOTSTRAP_ADMIN_PASSWORD_HASH")
        or os.environ.get("ADMIN_PASSWORD_HASH")
        or ""
    ).strip() or None
    return user, pwd_hash


def ensure_bootstrap_admin() -> dict[str, Any] | None:
    """If the users collection is empty, seed the first admin from env.

    Idempotent -- subsequent calls do nothing once any user exists.
    Returns the bootstrapped doc, or None if the collection was already
    populated.
    """
    _maybe_init()
    try:
        col = _collection()
        if col.estimated_document_count() > 0:
            return None
        user, pwd_hash = _bootstrap_env()
        if not pwd_hash:
            # Fall back to the same DEFAULT_ADMIN_HASH used in auth.py so
            # a fresh container still has a working login. The demo
            # password is documented in the deployment notes.
            from .auth import DEFAULT_ADMIN_HASH
            pwd_hash = DEFAULT_ADMIN_HASH
            logger.warning(
                "users: bootstrapping admin with default hash -- override "
                "BOOTSTRAP_ADMIN_PASSWORD_HASH before exposing this stack"
            )
        doc = {
            "username": user,
            "password_hash": pwd_hash,
            "role": Role.ADMIN,
            "active": True,
            "created_at": datetime.now(timezone.utc),
            "created_by": "bootstrap",
            "last_login": None,
            "updated_at": datetime.now(timezone.utc),
        }
        col.insert_one(doc)
        logger.info("users: bootstrapped admin=%s", user)
        return doc
    except PyMongoError as exc:
        logger.warning("users: bootstrap failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


def get_user(username: str) -> dict[str, Any] | None:
    _maybe_init()
    try:
        return _collection().find_one({"username": username})
    except PyMongoError as exc:
        logger.warning("users.get: %s", exc)
        return None


def list_users() -> list[dict[str, Any]]:
    _maybe_init()
    try:
        return list(_collection().find({}, {"password_hash": 0}).sort("username", ASCENDING))
    except PyMongoError as exc:
        logger.warning("users.list: %s", exc)
        return []


def create_user(
    *,
    username: str,
    password: str,
    role: str,
    created_by: str,
) -> dict[str, Any]:
    _maybe_init()
    if not is_valid_role(role):
        raise ValueError(f"unknown role {role!r}")
    if not username or len(username) > 64:
        raise ValueError("username must be 1..64 chars")
    # FR1.1 enforced in the store, not in each endpoint's request model, so
    # admin-create, admin-reset and self-service change cannot drift apart.
    assert_password_ok(password, username)
    col = _collection()
    if col.find_one({"username": username}):
        raise ValueError(f"user {username!r} already exists")
    doc = {
        "username": username,
        "password_hash": hash_password(password),
        "role": role,
        "active": True,
        "created_at": datetime.now(timezone.utc),
        "created_by": created_by,
        "last_login": None,
        "updated_at": datetime.now(timezone.utc),
    }
    col.insert_one(doc)
    return doc


def update_user(
    username: str,
    *,
    role: str | None = None,
    active: bool | None = None,
    password: str | None = None,
    actor: str = "unknown",
) -> dict[str, Any]:
    _maybe_init()
    col = _collection()
    current = col.find_one({"username": username})
    if not current:
        raise KeyError(f"user {username!r} not found")
    sets: dict[str, Any] = {"updated_at": datetime.now(timezone.utc)}
    if role is not None:
        if not is_valid_role(role):
            raise ValueError(f"unknown role {role!r}")
        sets["role"] = role
    if active is not None:
        sets["active"] = bool(active)
    if password is not None:
        assert_password_ok(password, username)
        sets["password_hash"] = hash_password(password)
    sets["updated_by"] = actor
    col.update_one({"username": username}, {"$set": sets})
    return col.find_one({"username": username})


def delete_user(username: str) -> bool:
    """Hard-delete. Prefer update_user(active=False) to preserve audit trail."""
    _maybe_init()
    res = _collection().delete_one({"username": username})
    return res.deleted_count > 0


def record_login(username: str) -> None:
    _maybe_init()
    try:
        _collection().update_one(
            {"username": username},
            {"$set": {"last_login": datetime.now(timezone.utc)}},
        )
    except PyMongoError as exc:
        logger.warning("users.record_login: %s", exc)


# ---------------------------------------------------------------------------
# Lookup for the login flow
# ---------------------------------------------------------------------------


def authenticate(username: str, password: str) -> tuple[bool, dict[str, Any] | None]:
    """Returns (ok, user_doc_without_hash).

    Constant-ish-time: always run bcrypt even on missing/inactive users
    so wall-clock comparison cannot enumerate accounts. We do this by
    falling back to a "throwaway" hash that always fails compare.
    """
    _maybe_init()
    user = get_user(username)
    if user is None or not user.get("active", True):
        _ = verify_password(password, "$2b$12$" + "x" * 53)
        return False, None
    if not verify_password(password, user.get("password_hash", "")):
        return False, None
    safe = {k: v for k, v in user.items() if k != "password_hash"}
    return True, safe


# ---------------------------------------------------------------------------
# Account lockout + brute-force defence (SEC-4, SEC-10)
# ---------------------------------------------------------------------------

# Defaults; the live values come from the Settings page via the helpers
# below, so an operator can tighten or relax SEC-4 without a redeploy.
MAX_FAILED_BEFORE_LOCKOUT = 5
LOCKOUT_MINUTES = 15


def _lockout_threshold() -> int:
    from . import settings
    return int(settings.get("lockout_threshold") or MAX_FAILED_BEFORE_LOCKOUT)


def _lockout_minutes() -> int:
    from . import settings
    return int(settings.get("lockout_minutes") or LOCKOUT_MINUTES)
IP_ALERT_WINDOW_SECONDS = 300  # 5-minute window
IP_ALERT_THRESHOLD = 10        # >10 fails / 5 min triggers alert


def is_locked(user_doc: dict[str, Any] | None) -> bool:
    if not user_doc:
        return False
    locked_until = user_doc.get("locked_until")
    if not locked_until:
        return False
    if isinstance(locked_until, str):
        try:
            locked_until = datetime.fromisoformat(locked_until)
        except ValueError:
            return False
    return datetime.now(timezone.utc) < locked_until


def record_failure(username: str) -> dict[str, Any] | None:
    """Increment failed_login_count; lock the account on the threshold."""
    _maybe_init()
    try:
        col = _collection()
        current = col.find_one({"username": username})
        if not current:
            return None
        fails = int(current.get("failed_login_count", 0)) + 1
        sets = {"failed_login_count": fails, "last_failed_login": datetime.now(timezone.utc)}
        threshold = _lockout_threshold()
        minutes = _lockout_minutes()
        if fails >= threshold:
            sets["locked_until"] = datetime.now(timezone.utc) + timedelta(minutes=minutes)
            logger.warning("users: locking %s for %d min after %d failures",
                           username, minutes, fails)
        col.update_one({"username": username}, {"$set": sets})
        return col.find_one({"username": username})
    except PyMongoError as exc:
        logger.warning("users.record_failure: %s", exc)
        return None


def issue_reset_code(username: str, actor: str = "unknown") -> tuple[str, datetime]:
    """FR1.3: mint a one-time reset code for `username`.

    Returns (plaintext_code, expires_at). The plaintext is returned exactly
    once, to the admin who issued it -- only its hash is stored, so nobody
    (including a later admin reading the database) can recover it.

    Issuing supersedes any previous code: a user who asks twice can only
    redeem the newest one.
    """
    _maybe_init()
    col = _collection()
    if not col.find_one({"username": username}):
        raise KeyError(f"user {username!r} not found")

    code = generate_code()
    expires_at = expiry_from_now()
    col.update_one(
        {"username": username},
        {"$set": {
            "reset_code_hash": hash_code(code),
            "reset_code_expires": expires_at,
            "reset_code_issued_by": actor,
            "reset_code_issued_at": datetime.now(timezone.utc),
        }},
    )
    logger.info("users: reset code issued for %s by %s", username, actor)
    return code, expires_at


def issue_backup_codes(username: str) -> list[str]:
    """FR1.3 self-service: generate a fresh sheet of recovery codes.

    Returned in plaintext exactly once, to the user who asked for them --
    only hashes are stored, so nobody can read them back later, an admin
    included. Generating replaces any previous sheet, so a user who thinks
    their codes leaked can invalidate them by making new ones.
    """
    _maybe_init()
    col = _collection()
    if not col.find_one({"username": username}):
        raise KeyError(f"user {username!r} not found")

    codes = generate_backup_codes()
    col.update_one(
        {"username": username},
        {"$set": {
            "backup_code_hashes": [hash_code(c) for c in codes],
            "backup_codes_issued_at": datetime.now(timezone.utc),
        }},
    )
    logger.info("users: %d backup codes issued for %s", len(codes), username)
    return codes


def backup_codes_remaining(username: str) -> int:
    _maybe_init()
    user = _collection().find_one({"username": username}) or {}
    return len(user.get("backup_code_hashes") or [])


def consume_reset_code(username: str, code: str, new_password: str) -> None:
    """FR1.3: redeem a code and set a new password. Raises ValueError.

    Deliberately gives ONE error message for every failure mode -- unknown
    user, wrong code, expired code. Distinguishing them would turn this
    unauthenticated endpoint into a way to enumerate usernames.

    On success the code is cleared and any lockout lifted: someone who has
    just proven possession of the code should not then be told to wait 15
    minutes because they had guessed at their old password first.
    """
    _maybe_init()
    col = _collection()
    user = col.find_one({"username": username})
    generic = "invalid or expired reset code"

    if not user:
        raise ValueError(generic)

    # Two kinds of code redeem through this one path, because the person
    # typing it should not have to know which kind they hold:
    #   1. an admin-issued code -- single, expiring;
    #   2. one of the user's own backup codes -- no expiry, self-service.
    sets: dict[str, Any] = {}
    admin_hash = user.get("reset_code_hash")
    used_backup: str | None = None

    if admin_hash and not is_expired(user.get("reset_code_expires")) and verify_code(code, admin_hash):
        sets["reset_code_hash"] = None
        sets["reset_code_expires"] = None
    else:
        used_backup = find_matching_code(code, user.get("backup_code_hashes") or [])
        if not used_backup:
            raise ValueError(generic)

    # Policy applies here too; a recovery path must not be a way around it.
    assert_password_ok(new_password, username)

    sets.update({
        "password_hash": hash_password(new_password),
        "updated_at": datetime.now(timezone.utc),
        "failed_login_count": 0,
        "locked_until": None,
    })
    update: dict[str, Any] = {"$set": sets}
    if used_backup:
        # Spend only the code that was used; the rest of the sheet stays
        # valid, which is the entire point of having a sheet.
        update["$pull"] = {"backup_code_hashes": used_backup}

    col.update_one({"username": username}, update)
    logger.info(
        "users: password reset for %s via %s",
        username,
        "backup code" if used_backup else "admin-issued code",
    )


def reset_failures(username: str) -> None:
    _maybe_init()
    try:
        _collection().update_one(
            {"username": username},
            {"$set": {"failed_login_count": 0, "locked_until": None}},
        )
    except PyMongoError as exc:
        logger.warning("users.reset_failures: %s", exc)


def record_ip_attempt(ip: str, ok: bool, username: str | None) -> int:
    """Append to a small login_attempts collection. Returns the running
    failure count for this IP within IP_ALERT_WINDOW_SECONDS.

    The collection has a TTL index so entries auto-evict; brute-force
    counting is just a windowed find().count() against the live data.
    """
    if not ip:
        return 0
    _maybe_init_attempts()
    now = datetime.now(timezone.utc)
    try:
        col = get_db()["login_attempts"]
        col.insert_one({"ip": ip, "username": username, "ok": ok, "at": now})
        if ok:
            return 0
        window_start = now - timedelta(seconds=IP_ALERT_WINDOW_SECONDS)
        return col.count_documents(
            {"ip": ip, "ok": False, "at": {"$gte": window_start}}
        )
    except PyMongoError as exc:
        logger.warning("users.record_ip_attempt: %s", exc)
        return 0


_ATTEMPTS_READY = False


def _maybe_init_attempts() -> None:
    global _ATTEMPTS_READY
    if _ATTEMPTS_READY:
        return
    try:
        col = get_db()["login_attempts"]
        col.create_index([("ip", ASCENDING), ("at", ASCENDING)])
        # TTL of one hour -- far above the alert window; we never need
        # records older than that.
        col.create_index([("at", ASCENDING)], expireAfterSeconds=3600)
        _ATTEMPTS_READY = True
    except PyMongoError as exc:
        logger.warning("login_attempts: index init failed: %s", exc)


def brute_force_alerts(limit: int = 20) -> list[dict[str, Any]]:
    """Return IPs with > IP_ALERT_THRESHOLD failed logins in the window."""
    _maybe_init_attempts()
    try:
        col = get_db()["login_attempts"]
        window_start = datetime.now(timezone.utc) - timedelta(seconds=IP_ALERT_WINDOW_SECONDS)
        pipeline = [
            {"$match": {"ok": False, "at": {"$gte": window_start}}},
            {"$group": {"_id": "$ip", "count": {"$sum": 1},
                        "last": {"$max": "$at"},
                        "usernames": {"$addToSet": "$username"}}},
            {"$match": {"count": {"$gt": IP_ALERT_THRESHOLD}}},
            {"$sort": {"count": -1}},
            {"$limit": limit},
        ]
        out = []
        for row in col.aggregate(pipeline):
            out.append({
                "ip": row["_id"],
                "count": row["count"],
                "last": row["last"].isoformat() if row.get("last") else None,
                "usernames": [u for u in row.get("usernames", []) if u],
            })
        return out
    except PyMongoError as exc:
        logger.warning("users.brute_force_alerts: %s", exc)
        return []


# ---------------------------------------------------------------------------
# MFA (TOTP, SEC-1)
# ---------------------------------------------------------------------------


def generate_mfa_secret(username: str) -> tuple[str, str]:
    """Mint a fresh TOTP secret for the user, store as PENDING (not enabled
    until the user confirms with a valid code). Returns (secret, otpauth_uri)
    so the dashboard can render a QR code or pasteable secret.
    """
    import pyotp
    _maybe_init()
    secret = pyotp.random_base32()
    uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name="LatentGuard"
    )
    _collection().update_one(
        {"username": username},
        {"$set": {"mfa_secret_pending": secret, "updated_at": datetime.now(timezone.utc)}},
    )
    return secret, uri


def enable_mfa(username: str, code: str) -> bool:
    """Confirm enrollment: code must validate against the pending secret.
    On success, promotes pending -> active secret and flips mfa_enabled.
    """
    import pyotp
    _maybe_init()
    user = get_user(username)
    if not user:
        raise KeyError(username)
    pending = user.get("mfa_secret_pending")
    if not pending:
        raise ValueError("no pending MFA enrollment; call generate first")
    totp = pyotp.TOTP(pending)
    if not totp.verify(code, valid_window=1):
        return False
    _collection().update_one(
        {"username": username},
        {
            "$set": {
                "mfa_enabled": True,
                "mfa_secret": pending,
                "updated_at": datetime.now(timezone.utc),
            },
            "$unset": {"mfa_secret_pending": ""},
        },
    )
    return True


def disable_mfa(username: str) -> None:
    _maybe_init()
    _collection().update_one(
        {"username": username},
        {
            "$set": {"mfa_enabled": False, "updated_at": datetime.now(timezone.utc)},
            "$unset": {"mfa_secret": "", "mfa_secret_pending": ""},
        },
    )


def verify_mfa(user_doc: dict[str, Any], code: str) -> bool:
    if not user_doc.get("mfa_enabled"):
        return True  # MFA off -> no check needed
    import pyotp
    secret = user_doc.get("mfa_secret")
    if not secret:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)
