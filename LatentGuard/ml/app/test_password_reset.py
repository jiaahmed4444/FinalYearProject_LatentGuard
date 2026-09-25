#!/usr/bin/env python3
"""Tests for one-time password-reset codes (FR1.3).

    docker exec latentguard-ml python -m app.test_password_reset

No mail server exists for this deployment, so "password recovery" is an
admin-issued one-time code handed to the user out of band (in person, over
the phone) and redeemed on the login page.
"""
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone

from .password_reset import (
    BACKUP_CODE_COUNT,
    CODE_GROUPS,
    CODE_GROUP_LEN,
    find_matching_code,
    generate_backup_codes,
    generate_code,
    hash_code,
    is_expired,
    verify_code,
)


def test_code_is_readable_and_grouped():
    """The code gets read aloud or typed from a sticky note, so it is
    grouped and avoids characters people confuse."""
    code = generate_code()
    groups = code.split("-")
    assert len(groups) == CODE_GROUPS, code
    assert all(len(g) == CODE_GROUP_LEN for g in groups), code
    for bad in "01IO":
        assert bad not in code, f"{bad!r} is ambiguous when read aloud: {code}"
    print("PASS code is grouped and avoids ambiguous characters")


def test_codes_are_unique():
    codes = {generate_code() for _ in range(200)}
    assert len(codes) == 200, f"collisions in 200 draws: {200 - len(codes)}"
    print("PASS codes do not collide")


def test_hash_is_not_the_code():
    """A leaked database must not hand over working reset codes."""
    code = generate_code()
    h = hash_code(code)
    assert code not in h, "hash contains the plaintext code"
    assert h != code, "code stored verbatim"
    assert len(h) >= 32, h
    print("PASS stored hash does not reveal the code")


def test_verify_accepts_the_right_code_only():
    code = generate_code()
    h = hash_code(code)
    assert verify_code(code, h) is True
    assert verify_code(generate_code(), h) is False
    assert verify_code("", h) is False
    assert verify_code(code, "") is False
    print("PASS verify accepts only the issued code")


def test_verify_is_case_and_space_insensitive():
    """People retype these by hand; a lowercase or spaced version of the
    right code is the right code."""
    code = generate_code()
    h = hash_code(code)
    assert verify_code(code.lower(), h) is True
    assert verify_code(f"  {code}  ", h) is True
    assert verify_code(code.replace("-", " "), h) is True
    print("PASS verify tolerates case, spacing and separators")


def test_expiry_window():
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    future = datetime.now(timezone.utc) + timedelta(minutes=1)
    assert is_expired(past) is True
    assert is_expired(future) is False
    # A missing expiry must read as expired, never as "valid forever".
    assert is_expired(None) is True
    print("PASS expiry window, with missing expiry treated as expired")


def test_naive_datetime_from_mongo_is_handled():
    """Older records can carry a naive datetime; treat it as UTC rather
    than raising mid-login."""
    naive_future = (datetime.now(timezone.utc) + timedelta(minutes=5)).replace(tzinfo=None)
    assert is_expired(naive_future) is False
    naive_past = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(tzinfo=None)
    assert is_expired(naive_past) is True
    print("PASS naive timestamps are treated as UTC")


# --------------------------------------------------------------------------
# Backup codes -- the self-service half of FR1.3
# --------------------------------------------------------------------------

def test_backup_sheet_has_distinct_codes():
    codes = generate_backup_codes()
    assert len(codes) == BACKUP_CODE_COUNT, codes
    assert len(set(codes)) == BACKUP_CODE_COUNT, "duplicate codes on one sheet"
    print("PASS a backup sheet holds distinct codes")


def test_matching_code_identifies_which_one_was_spent():
    """The caller deletes exactly the code that was used, so the rest of the
    sheet keeps working."""
    codes = generate_backup_codes(5)
    hashes = [hash_code(c) for c in codes]

    spent = find_matching_code(codes[2], hashes)
    assert spent == hashes[2], (spent, hashes[2])

    remaining = [h for h in hashes if h != spent]
    assert len(remaining) == 4, remaining
    # The spent code no longer works; its siblings still do.
    assert find_matching_code(codes[2], remaining) is None
    assert find_matching_code(codes[0], remaining) == hashes[0]
    print("PASS spending one backup code leaves the others usable")


def test_unknown_code_matches_nothing():
    hashes = [hash_code(c) for c in generate_backup_codes(3)]
    assert find_matching_code(generate_code(), hashes) is None
    assert find_matching_code("", hashes) is None
    print("PASS an unissued code matches nothing")


def test_backup_lookup_on_empty_sheet_is_safe():
    """A user who never generated codes must not crash the reset path."""
    assert find_matching_code(generate_code(), []) is None
    assert find_matching_code(generate_code(), None) is None
    print("PASS empty/absent backup sheet handled")


def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for t in tests:
        try:
            t()
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {t.__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
