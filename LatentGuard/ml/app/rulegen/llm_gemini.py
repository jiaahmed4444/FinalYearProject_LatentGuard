"""Google Gemini provider for M9 rule synthesis.

Uses Gemini Flash-Lite via the public REST API (no SDK pulled in --
httpx is already a dependency for the proxy /__reload call). The
free tier (15 req/min, 1,500 req/day, 1M tokens/min) is more than
enough for a demo and the keys are issued at aistudio.google.com.

Enable by setting LLM_PROVIDER=gemini and GEMINI_API_KEY=<your key>
in infra/docker-compose.yml. If either is missing the orchestrator
falls back to the stub renderer -- the pipeline still works end-to-end
without a key, just with less polished rule prose.

Prompt design: we hand the model the FP-Growth itemset plus the
constraints a candidate must satisfy (Coraza SecLang syntax, rule_id
band, msg + tag conventions). Output is parsed defensively: we accept
either a raw rule block or a fenced code block, strip both, and
sanity-check that the result starts with `SecRule` before returning.
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import httpx

logger = logging.getLogger("latentguard.ml.rulegen.llm_gemini")

# "-latest" alias tracks whatever Google currently points it at, so this
# doesn't go stale the way a pinned version (e.g. "gemini-1.5-flash-latest")
# eventually does when that model generation is retired. flash-lite over
# plain flash: as of this writing flash-latest returns 503 "high demand"
# consistently on the free tier, while flash-lite-latest responds reliably
# and is plenty for a short rule-drafting prompt. Override with GEMINI_MODEL
# for a specific pinned version or the Pro tier.
DEFAULT_MODEL = "gemini-flash-lite-latest"
GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

_PROMPT = """You are a defensive web-application-firewall engineer.
Given a frequent attack-pattern itemset mined from the audit log,
produce a single ModSecurity / Coraza SecLang rule (with chained
sub-rules as needed) that would block matching requests.

PATTERN ITEMS (every item must influence the rule):
{items}

CONSTRAINTS:
- Use rule_id = {rule_id} exactly (do not invent another).
- phase:2, deny, status:403.
- Provide a short, accurate msg: starting with 'LG mined:'.
- Add tags: 'lg/mined' and 'lg/llm' plus one attack-class tag
  (attack-sqli, attack-xss, attack-lfi, attack-rce, attack-scanner,
  attack-protocol) if the items imply one.
- For chained predicates use the `chain` action; the HEAD rule is
  the only one with the disruptive action.
- For path items use `REQUEST_URI @beginsWith /value`.
- For method items use `REQUEST_METHOD @streq VALUE`.
- For ip/24 items use `REMOTE_ADDR @ipMatch CIDR/24`.
- For body:present use `REQUEST_BODY_LENGTH @gt 0`.
- For `rule:NNN` items (existing rule already fires) reference them
  ONLY in a leading comment, never in a SecRule (Coraza cannot chain
  off another rule's match by id portably).
- For ae:high / outlier:high items (ML signals) reference ONLY in a
  leading comment.

OUTPUT:
Return a single JSON object, no prose outside it and no code fences,
with exactly these three keys:
  "rule_text": the rule directives only (the first non-comment line
    MUST start with `SecRule`),
  "message": the same short msg text used inside the rule's msg:'...',
  "explanation": one sentence, operator-facing, plain English, explaining
    WHY this pattern was flagged -- i.e. what about the request behaviour
    looked malicious -- not a restatement of the rule syntax.
"""


def _api_key() -> str | None:
    # Settings page first so a key can be added without editing compose;
    # the env var still works for deployments that already set it.
    try:
        from .. import settings
        stored = (settings.get("llm_api_key") or "").strip()
        if stored:
            return stored
    except Exception:
        pass
    return (os.environ.get("GEMINI_API_KEY") or "").strip() or None


def is_available() -> bool:
    return _api_key() is not None


def _model_name() -> str:
    return (os.environ.get("GEMINI_MODEL") or DEFAULT_MODEL).strip()


_FENCE_RE = re.compile(r"^```[a-z]*\s*\n?(.*?)\n?```$", re.DOTALL | re.IGNORECASE)


def _clean_output(text: str) -> str:
    text = (text or "").strip()
    m = _FENCE_RE.match(text)
    if m:
        text = m.group(1).strip()
    return text


# Line breaks of every flavour Python's str.splitlines() honours, plus the
# other C0/C1 control characters. Item values are attacker-influenced (a
# `path:` item is the first segment of a real request path), so a value with
# embedded newlines would otherwise land in the prompt as extra lines that
# read like fresh instructions.
_PROMPT_UNSAFE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")


def _prompt_safe(item: str) -> str:
    return _PROMPT_UNSAFE_RE.sub(" ", str(item))


def render(items: list[str], rule_id: int) -> tuple[str, str, str | None] | None:
    """Render via Gemini. Returns (rule_text, msg, explanation) on success,
    None on failure -- the orchestrator then falls back to the stub
    renderer. explanation is None when the model's response wasn't
    parseable JSON (fail-soft) -- that alone is not a reason to fall back
    to the stub renderer, since rule_text/msg are still usable.
    """
    key = _api_key()
    if key is None:
        return None
    url = f"{GEMINI_BASE}/{_model_name()}:generateContent?key={key}"
    prompt = _PROMPT.format(
        items=", ".join(_prompt_safe(it) for it in items), rule_id=rule_id
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,  # low temp -> more deterministic rule grammar
            "maxOutputTokens": 800,
        },
    }
    try:
        resp = httpx.post(url, json=payload, timeout=15.0)
    except httpx.HTTPError as exc:
        logger.warning("gemini: request failed: %s", exc)
        return None
    if resp.status_code != 200:
        logger.warning("gemini: HTTP %d: %s", resp.status_code, resp.text[:200])
        return None
    try:
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, ValueError) as exc:
        logger.warning("gemini: malformed response: %s", exc)
        return None

    cleaned = _clean_output(text)
    if not cleaned:
        logger.warning("gemini: empty rule text")
        return None

    rule_text: str
    msg: str | None = None
    explanation: str | None = None

    parsed: dict[str, Any] | None = None
    try:
        candidate = json.loads(cleaned)
        if isinstance(candidate, dict):
            parsed = candidate
    except json.JSONDecodeError:
        parsed = None

    if parsed is not None and isinstance(parsed.get("rule_text"), str) and parsed["rule_text"].strip():
        rule_text = parsed["rule_text"].strip()
        msg = parsed.get("message") if isinstance(parsed.get("message"), str) else None
        explanation = parsed.get("explanation") if isinstance(parsed.get("explanation"), str) else None
    else:
        # Not parseable JSON, or missing rule_text -- fall back to today's
        # behaviour: treat the whole cleaned text as the raw rule_text.
        rule_text = cleaned
        explanation = None

    if "SecRule" not in rule_text:
        logger.warning("gemini: output has no SecRule directive -- rejecting")
        return None
    # Force-correct the id if the model invented its own.
    if f"id:{rule_id}" not in rule_text:
        rule_text = re.sub(r"id:\d+", f"id:{rule_id}", rule_text, count=1)

    if not msg:
        msg_match = re.search(r"msg:'([^']+)'", rule_text)
        msg = msg_match.group(1) if msg_match else f"LG mined: {', '.join(items)}"
    return rule_text + ("\n" if not rule_text.endswith("\n") else ""), msg, explanation
