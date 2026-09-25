#!/usr/bin/env python3
"""Tests for reading rule severities out of the Coraza .conf files.

    docker exec latentguard-ml python -m app.rulegen.test_rule_severity

The point of the parser is that the operator's own rule files are the single
source of truth. A rule added to 10-latentguard-baseline.conf tomorrow must
get the right severity with no code change -- the previous hard-coded table
silently labelled every in-house SQLi rule MEDIUM.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from .rule_severity import (
    load_severity_map,
    parse_severities,
)
from .scoring import (
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    severity_for_items,
)

# Shaped exactly like 10-latentguard-baseline.conf, including the line
# continuations and the quoting style the real file uses.
SAMPLE_CONF = """
# comment line that should be ignored
SecRule ARGS "@rx (?i)union\\s+select" \\
    "id:1000002,phase:2,deny,status:403,severity:'CRITICAL',\\
     msg:'SQLi: UNION SELECT injection',\\
     tag:'attack-sqli'"

SecRule ARGS "@rx (?i)\\.\\./" \\
    "id:1000020,phase:2,deny,status:403,severity:'ERROR',\\
     msg:'Path traversal sequence'"

SecRule REQUEST_HEADERS:Host "@rx ^$" \\
    "id:920280,phase:1,pass,severity:'NOTICE',\\
     msg:'Request Missing a Host Header'"

# A rule with no severity at all must simply be absent from the map.
SecRule ARGS "@rx nothing" \\
    "id:1009999,phase:2,pass,msg:'no severity here'"
"""


def _write_conf(tmpdir: str, name: str, text: str) -> Path:
    p = Path(tmpdir) / name
    p.write_text(text, encoding="utf-8")
    return p


def test_parses_id_and_severity_across_continuations():
    """id: and severity: sit on different physical lines of one directive."""
    got = parse_severities(SAMPLE_CONF)
    assert got[1000002] == "CRITICAL", got
    assert got[1000020] == "ERROR", got
    assert got[920280] == "NOTICE", got
    print("PASS parses id/severity across line continuations")


def test_rule_without_severity_is_absent():
    got = parse_severities(SAMPLE_CONF)
    assert 1009999 not in got, got
    print("PASS rule with no severity is not invented")


def test_modsec_severity_maps_onto_operator_scale():
    """ModSecurity has 8 levels; the operator-facing badge has 3."""
    with tempfile.TemporaryDirectory() as tmp:
        _write_conf(tmp, "10-baseline.conf", SAMPLE_CONF)
        m = load_severity_map([tmp])

    assert m[1000002] == SEVERITY_CRITICAL, m   # CRITICAL -> CRITICAL
    assert m[1000020] == SEVERITY_HIGH, m       # ERROR    -> HIGH
    assert m[920280] == SEVERITY_MEDIUM, m      # NOTICE   -> MEDIUM
    print("PASS ModSecurity severities collapse onto the 3-level scale")


def test_in_house_sqli_rule_is_critical_not_medium():
    """The regression this whole module exists for.

    A pattern whose only rule item is the operator's own SQLi rule used to
    fall through the CRS-family table and be labelled MEDIUM.
    """
    with tempfile.TemporaryDirectory() as tmp:
        _write_conf(tmp, "10-baseline.conf", SAMPLE_CONF)
        m = load_severity_map([tmp])

    sev, src = severity_for_items({"path:/rest", "rule:1000002"}, severity_map=m)
    assert sev == SEVERITY_CRITICAL, (sev, src)
    assert src == 1000002, (sev, src)
    print("PASS in-house SQLi rule -> CRITICAL (was MEDIUM)")


def test_worst_rule_still_wins_with_a_loaded_map():
    with tempfile.TemporaryDirectory() as tmp:
        _write_conf(tmp, "10-baseline.conf", SAMPLE_CONF)
        m = load_severity_map([tmp])

    sev, src = severity_for_items({"rule:920280", "rule:1000020", "rule:1000002"}, severity_map=m)
    assert sev == SEVERITY_CRITICAL, (sev, src)
    assert src == 1000002, (sev, src)
    print("PASS worst rule wins when several fired")


def test_falls_back_to_crs_families_when_rule_not_in_map():
    """An unparsed/unknown rule still gets the CRS family default, so a
    missing mount degrades to the old behaviour rather than to nothing."""
    sev, src = severity_for_items({"rule:942100"}, severity_map={})
    assert sev == SEVERITY_CRITICAL, (sev, src)

    sev2, src2 = severity_for_items({"rule:1000002"}, severity_map={})
    assert sev2 == SEVERITY_MEDIUM, (sev2, src2)
    print("PASS unknown rule falls back to CRS family table")


def test_missing_directory_is_not_fatal():
    """If the rules dir is not mounted, we log and carry on unscored rather
    than crash the mining run."""
    m = load_severity_map(["/definitely/not/here"])
    assert m == {}, m
    print("PASS missing rules directory returns an empty map")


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
