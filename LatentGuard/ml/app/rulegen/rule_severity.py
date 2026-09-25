"""Read rule severities straight out of the Coraza .conf files.

A mined pattern's severity should be the severity of the rule that fired.
The obvious shortcut -- a table of OWASP CRS family prefixes in Python --
got this wrong for every in-house rule: LatentGuard's own 1000xxx rules are
declared CRITICAL ("SQLi: UNION SELECT injection") in
`10-latentguard-baseline.conf`, but a family table that only knows 9xxxxx
CRS prefixes fell through to MEDIUM. The rules catching the most attacks
were labelled the least serious.

So the conf files are the source of truth. The rules directory is mounted
read-only into the ML container and parsed once at import; adding a rule to
the conf tomorrow needs no code change here.

Falls back to the CRS family table (see scoring.py) for any rule not found,
so an unmounted directory degrades to the previous behaviour rather than
breaking mining.
"""
from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Iterable

logger = logging.getLogger("latentguard.ml.rulegen.rule_severity")

# Where the Coraza rule tree is mounted in the ML container. Overridable so
# tests and local runs can point somewhere else.
DEFAULT_RULES_DIRS = [
    os.environ.get("CORAZA_RULES_DIR", "/app/coraza-rules"),
]

# ModSecurity's 8-level severity vocabulary collapsed onto the 3 levels an
# operator actually triages by. EMERGENCY/ALERT/CRITICAL all mean "stop
# everything"; NOTICE and below are informational.
_MODSEC_TO_SCALE = {
    "EMERGENCY": "CRITICAL",
    "ALERT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "NOTICE": "MEDIUM",
    "INFO": "MEDIUM",
    "DEBUG": "MEDIUM",
}

# A SecRule directive spans several physical lines joined by trailing
# backslashes, with id: and severity: typically on different ones. Rather
# than parse ModSecurity syntax properly, join continuations and then pull
# the pairs out of each logical directive.
_ID_RE = re.compile(r"\bid:(\d+)")
_SEVERITY_RE = re.compile(r"\bseverity:'?\"?([A-Za-z]+)'?\"?")


def parse_severities(text: str) -> dict[int, str]:
    """Map rule_id -> raw ModSecurity severity string for one conf file."""
    out: dict[int, str] = {}
    # Join line continuations so one directive is one logical line.
    joined = text.replace("\\\n", " ")
    for line in joined.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        id_match = _ID_RE.search(stripped)
        if not id_match:
            continue
        sev_match = _SEVERITY_RE.search(stripped)
        if not sev_match:
            # A rule with no severity declared is left out entirely -- the
            # caller falls back rather than being handed an invented value.
            continue
        severity = sev_match.group(1).upper()
        if severity not in _MODSEC_TO_SCALE:
            continue
        out[int(id_match.group(1))] = severity
    return out


def load_severity_map(dirs: Iterable[str] | None = None) -> dict[int, str]:
    """Walk the rule directories and build rule_id -> operator-scale severity.

    Never raises: a missing or unreadable directory yields an empty map and a
    warning, because failing to read a severity file is not a reason to fail
    a mining run.
    """
    scale: dict[int, str] = {}
    files_read = 0
    for d in (dirs if dirs is not None else DEFAULT_RULES_DIRS):
        root = Path(d)
        if not root.is_dir():
            logger.info("rule_severity: %s not present, skipping", d)
            continue
        for path in sorted(root.rglob("*.conf")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                logger.warning("rule_severity: cannot read %s: %s", path, exc)
                continue
            files_read += 1
            for rule_id, modsec_sev in parse_severities(text).items():
                scale[rule_id] = _MODSEC_TO_SCALE[modsec_sev]

    if scale:
        logger.info(
            "rule_severity: loaded %d rule severities from %d conf files",
            len(scale),
            files_read,
        )
    else:
        logger.warning(
            "rule_severity: no severities loaded (looked in %s); "
            "falling back to the CRS family table",
            list(dirs if dirs is not None else DEFAULT_RULES_DIRS),
        )
    return scale


_cached_map: dict[int, str] | None = None


def get_severity_map(refresh: bool = False) -> dict[int, str]:
    """Process-wide cache. The conf files only change on a proxy redeploy."""
    global _cached_map
    if _cached_map is None or refresh:
        _cached_map = load_severity_map()
    return _cached_map
