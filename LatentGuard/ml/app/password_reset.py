"""One-time password-reset codes (FR1.3).

The SRS describes email-based recovery. This deployment has no mail server
and no verified addresses, so the recovery path is an admin-issued one-time
code: the admin generates it on the Users tab, reads it to the user out of
band, and the user redeems it on the login page to set a new password.

That keeps the property FR1.3 is actually after -- a locked-out user can get
back in without an admin ever learning their new password -- while being
honest about the infrastructure that exists. What it is NOT is self-service:
it still needs an admin, which is the right trade for a single-operator
console and is noted as such in the docs.

Design notes:

* The stored value is a SHA-256 hash, not the code. A leaked users
  collection must not hand over working codes. bcrypt (used for passwords)
  buys nothing here: the code is 100 bits of randomness, so there is no
  dictionary to slow an attacker down, and the login path stays fast.
* Codes expire, default 30 minutes, and are cleared the moment one is used.
* Verification normalises case, spaces and separators because these get
  read aloud and retyped by hand.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone

# Crockford-ish alphabet: no 0/O or 1/I, which are the pairs people mishear
# and mistype. 28 symbols x 20 characters ~= 96 bits of entropy.
_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CODE_GROUPS = 4
CODE_GROUP_LEN = 5

DEFAULT_TTL_MINUTES = 30


def generate_code() -> str:
    """A fresh code, e.g. 'K3M9Q-7TZAP-WX24N-HRJ6D'."""
    groups = [
        "".join(secrets.choice(_ALPHABET) for _ in range(CODE_GROUP_LEN))
        for _ in range(CODE_GROUPS)
    ]
    return "-".join(groups)


# Backup codes are the self-service half of FR1.3: a user generates a sheet
# of them in advance, stores them somewhere safe, and redeems one to reset
# their own password with no admin involved. Ten is the usual number -- few
# enough to print on one line each, many enough to survive losing a few.
BACKUP_CODE_COUNT = 10


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> list[str]:
    """A fresh sheet of single-use recovery codes."""
    return [generate_code() for _ in range(count)]


def find_matching_code(code: str, stored_hashes: list[str]) -> str | None:
    """Return the stored hash this code matches, or None.

    Returning the hash rather than a bool lets the caller delete exactly the
    code that was spent, leaving the rest of the sheet usable.
    """
    for stored in stored_hashes or []:
        if verify_code(code, stored):
            return stored
    return None


def _normalise(code: str) -> str:
    """Upper-case, strip separators and whitespace, so a hand-typed code
    matches the issued one."""
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_code(code: str) -> str:
    return hashlib.sha256(_normalise(code).encode("utf-8")).hexdigest()


def verify_code(code: str, stored_hash: str) -> bool:
    if not code or not stored_hash:
        return False
    # Constant-time compare: the timing signal is negligible against a
    # random code, but comparing digests this way costs nothing.
    return hmac.compare_digest(hash_code(code), stored_hash)


def ttl_minutes() -> int:
    # Settings page first, then the legacy env var, then the default.
    # Imported lazily: settings imports the db layer, and this module is
    # pulled in by users.py during its own import.
    try:
        from . import settings
        stored = settings.get("reset_code_ttl_minutes")
        if stored:
            return max(1, int(stored))
    except Exception:  # settings unavailable -- fall through to env
        pass
    raw = os.environ.get("RESET_CODE_TTL_MINUTES", str(DEFAULT_TTL_MINUTES))
    try:
        return max(1, int(raw))
    except ValueError:
        return DEFAULT_TTL_MINUTES


def expiry_from_now() -> datetime:
    return datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes())


def is_expired(expires_at: datetime | None) -> bool:
    """Missing expiry counts as expired -- a code with no deadline would
    otherwise be a permanent backdoor."""
    if not expires_at:
        return True
    if isinstance(expires_at, str):
        try:
            expires_at = datetime.fromisoformat(expires_at)
        except ValueError:
            return True
    if expires_at.tzinfo is None:
        # Records written before tz_aware was set on the Mongo client come
        # back naive; they were UTC.
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= expires_at
