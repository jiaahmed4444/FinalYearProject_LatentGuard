"""Password strength policy (FR1.1), defined once.

The SRS asks for "at least 8 characters with mixed case, numbers, and
special characters". That rule previously existed only as a
`Field(min_length=8)` on the self-service change-password endpoint, which
meant an admin creating an account could set a one-character password while
the account's owner could not later change it to anything under eight. One
definition, three call sites: create user, admin reset, self-service change.

`check_password` returns EVERY failure rather than the first, because a form
that reveals one rule per submission is a form people fight with, and
`describe_policy` hands the same rules to the dashboard so the hints shown
while typing cannot drift from what the server enforces.
"""
from __future__ import annotations

import re
from typing import Callable

MIN_LENGTH = 8
MAX_LENGTH = 256

# Anything that is not a letter or a digit counts as a symbol. Deliberately
# broad: prescribing a specific symbol set pushes people towards "Password1!"
# rather than towards a longer passphrase.
_SYMBOL_RE = re.compile(r"[^A-Za-z0-9]")

# (id, human-readable requirement, test) -- one tuple per rule so the UI and
# the enforcement cannot disagree about what the policy is.
POLICY_RULES: list[tuple[str, str, Callable[[str], bool]]] = [
    ("length", f"at least {MIN_LENGTH} characters", lambda p: len(p) >= MIN_LENGTH),
    ("lower", "a lowercase letter", lambda p: any(c.islower() for c in p)),
    ("upper", "an uppercase letter", lambda p: any(c.isupper() for c in p)),
    ("number", "a number", lambda p: any(c.isdigit() for c in p)),
    ("symbol", "a symbol (anything not a letter or number)", lambda p: bool(_SYMBOL_RE.search(p))),
]


def describe_policy() -> list[str]:
    """The requirements as sentences, for the dashboard to render."""
    return [text for _, text, _ in POLICY_RULES]


def check_password(password: str, username: str | None = None) -> list[str]:
    """Return a list of human-readable failures; empty means acceptable."""
    password = password or ""
    failures = [
        f"Password needs {text}." for _, text, ok in POLICY_RULES if not ok(password)
    ]

    if len(password) > MAX_LENGTH:
        failures.append(f"Password must be at most {MAX_LENGTH} characters.")

    # A password containing the account name passes every character-class
    # rule while being among the first things anyone guesses.
    if username and len(username) >= 3 and username.lower() in password.lower():
        failures.append("Password must not contain the username.")

    return failures


def assert_password_ok(password: str, username: str | None = None) -> None:
    """Raise ValueError listing every failure. Callers map this to HTTP 400."""
    failures = check_password(password, username)
    if failures:
        raise ValueError(" ".join(failures))
