#!/usr/bin/env python3
"""Tests for the password policy (FR1.1).

    docker exec latentguard-ml python -m app.test_password_policy

The policy exists in exactly one place so the three call sites -- admin
creates a user, admin resets a password, user changes their own -- cannot
drift apart. Before this, creating a user accepted a one-character password
while changing your own required eight.
"""
from __future__ import annotations

import sys

from .password_policy import POLICY_RULES, check_password, describe_policy


def test_strong_password_passes():
    assert check_password("Correct-Horse9") == [], check_password("Correct-Horse9")
    print("PASS a strong password has no failures")


def test_too_short_is_rejected():
    fails = check_password("Ab1!x")
    assert any("8 characters" in f for f in fails), fails
    print("PASS short password rejected")


def test_each_character_class_is_required():
    assert any("lower" in f for f in check_password("ABCDEFG1!")), "missing lowercase"
    assert any("upper" in f for f in check_password("abcdefg1!")), "missing uppercase"
    assert any("number" in f for f in check_password("Abcdefgh!")), "missing digit"
    assert any("symbol" in f for f in check_password("Abcdefg1")), "missing symbol"
    print("PASS each character class is required")


def test_all_failures_reported_at_once():
    """Report every problem, not just the first -- a form that reveals one
    rule per attempt is a form people fight with."""
    fails = check_password("abc")
    assert len(fails) >= 3, fails
    print("PASS every failure is reported together")


def test_password_cannot_contain_the_username():
    """'shaheerkj' inside 'Shaheerkj-2026!' passes every character rule while
    being the first thing an attacker tries."""
    fails = check_password("Shaheerkj-2026!", username="shaheerkj")
    assert any("username" in f for f in fails), fails
    # Same password is fine for a different account.
    assert check_password("Shaheerkj-2026!", username="alice") == []
    print("PASS password containing the username is rejected")


def test_username_check_is_case_insensitive():
    fails = check_password("SHAHEERKJ-2026!", username="shaheerkj")
    assert any("username" in f for f in fails), fails
    print("PASS username match ignores case")


def test_empty_password_is_rejected_not_crashing():
    fails = check_password("")
    assert fails, "empty password must fail"
    print("PASS empty password rejected cleanly")


def test_policy_is_describable_for_the_ui():
    """The dashboard shows the rules as you type, so they must come from the
    same source as the enforcement rather than being retyped in JS."""
    described = describe_policy()
    assert len(described) == len(POLICY_RULES), (described, POLICY_RULES)
    assert all(isinstance(d, str) and d for d in described), described
    print("PASS policy rules are exposed for the UI")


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
