#!/usr/bin/env python3
"""Tests for the operator settings store.

    docker exec latentguard-ml python -m app.test_settings

Only the pure parts are covered here -- defaults, coercion and validation.
Persistence is a thin Mongo read/write verified live against the running
stack, because mocking pymongo would test the mock.
"""
from __future__ import annotations

import sys

from .settings import (
    DEFAULTS,
    SETTING_SPECS,
    coerce_and_validate,
    merge_with_defaults,
)


def test_defaults_cover_every_spec():
    """Every declared setting must have a default, or a fresh install starts
    with a hole in its configuration."""
    missing = [k for k in SETTING_SPECS if k not in DEFAULTS]
    assert not missing, f"specs without defaults: {missing}"
    extra = [k for k in DEFAULTS if k not in SETTING_SPECS]
    assert not extra, f"defaults with no spec: {extra}"
    print("PASS every setting has exactly one default")


def test_merge_fills_missing_keys():
    """A stored document written before a setting existed must still yield a
    complete config, not a KeyError at the point of use."""
    merged = merge_with_defaults({"engine_mode": "detect"})
    assert merged["engine_mode"] == "detect"
    assert merged["jwt_ttl_hours"] == DEFAULTS["jwt_ttl_hours"]
    assert set(merged) == set(DEFAULTS)
    print("PASS stored values merge over defaults, missing keys filled")


def test_unknown_keys_are_dropped():
    """Keys that are not settings never reach the database."""
    ok, errors = coerce_and_validate({"engine_mode": "off", "haxx": 1})
    assert not errors, errors
    assert "haxx" not in ok, ok
    print("PASS unknown keys dropped")


def test_engine_mode_choices():
    ok, errors = coerce_and_validate({"engine_mode": "detect"})
    assert ok["engine_mode"] == "detect" and not errors, (ok, errors)

    _, errors = coerce_and_validate({"engine_mode": "paranoid"})
    assert errors and "engine_mode" in errors[0], errors
    print("PASS engine_mode accepts only the three modes")


def test_numbers_are_coerced_from_strings():
    """Form fields arrive as strings; 12 and '12' must mean the same thing."""
    ok, errors = coerce_and_validate({"jwt_ttl_hours": "24"})
    assert not errors, errors
    assert ok["jwt_ttl_hours"] == 24 and isinstance(ok["jwt_ttl_hours"], int)
    print("PASS numeric strings coerced to numbers")


def test_numbers_outside_range_are_rejected():
    _, errors = coerce_and_validate({"jwt_ttl_hours": 0})
    assert errors, "0 hours should be rejected"
    _, errors = coerce_and_validate({"lockout_threshold": 999})
    assert errors, "999 failed logins should be rejected"
    print("PASS out-of-range numbers rejected")


def test_nonsense_number_is_rejected_not_defaulted():
    """A bad value must be an error the operator sees, never a silent
    fallback to the default -- that would save something they did not ask
    for and report success."""
    _, errors = coerce_and_validate({"drift_check_interval_s": "soon"})
    assert errors and "drift_check_interval_s" in errors[0], errors
    print("PASS unparseable number errors instead of defaulting")


def test_booleans_accept_form_values():
    for truthy in (True, "true", "on", 1, "1"):
        ok, errors = coerce_and_validate({"auto_retrain_on_drift": truthy})
        assert not errors and ok["auto_retrain_on_drift"] is True, (truthy, ok, errors)
    for falsy in (False, "false", "", 0, "0"):
        ok, errors = coerce_and_validate({"auto_retrain_on_drift": falsy})
        assert not errors and ok["auto_retrain_on_drift"] is False, (falsy, ok, errors)
    print("PASS booleans accept the shapes a form sends")


def test_secret_settings_are_flagged():
    """The LLM API key must be marked secret so the API can redact it on the
    way out; a key echoed back to the browser is a key in every log."""
    assert SETTING_SPECS["llm_api_key"].secret is True
    assert SETTING_SPECS["jwt_ttl_hours"].secret is False
    print("PASS secret settings are marked as such")


def test_auto_approve_specs_validate_and_round_trip():
    """The four auto-approve thresholds are plain Specs: valid values pass
    coercion, and out-of-range values are reported, not defaulted."""
    ok, errors = coerce_and_validate({
        "auto_approve_enabled": True,
        "auto_approve_min_confidence_pct": "95",
    })
    assert not errors, errors
    assert ok["auto_approve_enabled"] is True, ok
    assert ok["auto_approve_min_confidence_pct"] == 95, ok
    assert DEFAULTS["auto_approve_enabled"] is False
    assert DEFAULTS["auto_approve_min_confidence_pct"] == 90
    assert DEFAULTS["auto_approve_max_fp_rate_pct"] == 5
    assert DEFAULTS["auto_approve_max_per_run"] == 3

    _, errors = coerce_and_validate({"auto_approve_max_fp_rate_pct": 999})
    assert errors and "auto_approve_max_fp_rate_pct" in errors[0], errors
    _, errors = coerce_and_validate({"auto_approve_min_confidence_pct": 49})
    assert errors and "auto_approve_min_confidence_pct" in errors[0], errors
    _, errors = coerce_and_validate({"auto_approve_max_per_run": 0})
    assert errors and "auto_approve_max_per_run" in errors[0], errors
    print("PASS auto-approve settings validate, round-trip, and reject out-of-range")


def test_several_errors_reported_together():
    _, errors = coerce_and_validate({"engine_mode": "nope", "jwt_ttl_hours": -5})
    assert len(errors) >= 2, errors
    print("PASS all validation errors reported at once")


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
