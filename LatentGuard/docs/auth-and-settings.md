# Authentication, recovery and operator settings

What was built, and — where it diverges from the SRS — what was built
*instead* and why. Written so the divergences can be defended in a viva
rather than discovered in one.

Last updated 2026-09-24.

---

## FR1.3 password recovery — divergence, stated plainly

**The SRS says:** "The system shall allow users to initiate password
recovery when requested… Only registered users with verified email
addresses can request password recovery."

**What exists:** recovery without email, by two paths.

1. **Backup recovery codes (self-service).** A user generates ten
   single-use codes from Settings → Accounts, shown once and stored only
   as SHA-256 hashes. If they forget their password they redeem one on the
   login page under "Forgotten your password?", set a new password, and
   any lockout is cleared. **No administrator is involved and nobody
   learns the new password.**
2. **Admin-issued one-time code (fallback).** For a user who never saved
   codes, an admin issues a single code from the Users table, valid 30
   minutes, handed over out of band. It is shown once and never stored in
   plaintext.

**Why the divergence:** the deployment has no mail server and no verified
addresses per user. Building an SMTP path would mean adding credentials to
compose, a delivery dependency, and an email-verification flow for
accounts that are created by an admin in the first place.

**Why this is still FR1.3:** the property the requirement exists to
protect is that *a user who has lost access can regain it without an
administrator learning their credentials*. Backup codes hold that
property. The delivery channel differs — codes saved in advance rather
than a link emailed on demand — and this is the same mechanism GitHub,
Google and AWS offer as account recovery.

**How to state it in the report:** "FR1.3 implemented via pre-issued
single-use recovery codes rather than email delivery; the verified-email
precondition in the business rule is not met by this deployment and the
requirement was satisfied through an equivalent out-of-band channel."

Do not claim email recovery. It does not exist.

---

## What each requirement actually maps to

| Requirement | Status | Notes |
|---|---|---|
| FR1.1 password policy | Built | 8+ chars, upper, lower, digit, symbol, and must not contain the username. Enforced in `users.py` so admin-create, admin-reset and self-service change share one definition. Rules served from `/api/auth/password-policy` so the UI hint cannot drift from enforcement. |
| FR1.2 credential validation | Built | bcrypt, cost 12. |
| FR1.3 password recovery | **Diverged** | See above. |
| FR1.4 remember me | Built | Opt-in at login; 30 days (configurable) versus the normal 12 hours. Expiry is inside the signed JWT, so shortening the setting cannot retroactively shorten a token already issued. |
| SEC-1 MFA for admins | Built, **warn-only** | `admin_mfa_required` on the Settings page. Deliberately warns rather than barring the door: enforcing at login locks the only admin out of the very screen where MFA is enrolled, with no second admin and no mail server to recover through. Turn it on once a second admin exists or backup codes are saved. |
| SEC-4 account lockout | Built | Threshold and duration are operator-configurable (default 5 / 15 min). Locked accounts show a `locked Nm` badge with an Unlock action; the count of failures so far is shown before the lockout, so a struggling user is visible before they are shut out. |
| SEC-10 brute-force alerting | Built | >10 failures / 5 min per IP, surfaced on Settings → Accounts. |

---

## Operator settings

Settings live in Mongo (`settings` collection) and are **read at the point
of use**, so a saved change applies without a restart. Each is declared
once in `ml/app/settings.py` with its type, bounds and help text; the API
and the dashboard form derive from that one declaration, so the form
cannot offer a range the server rejects.

### Engine mode (the control every WAF leads with)

| Mode | Behaviour | Audit record |
|---|---|---|
| `block` | Attacks refused with 403 | `final_action: block` |
| `detect` | Scored and logged, nothing refused | `final_action: allow`, `would_block: true` |
| `off` | No inspection, no ML call | `rule_action: skipped` |

The authoritative value lives in the ML service. The proxy learns it from
the `/healthz` heartbeat it already ran every 5 seconds for safe-mode, so
a change applies within about 5 seconds with no restart and no second
poll. Responses carry `X-LatentGuard-Engine`, and in detection mode
`X-LatentGuard-Would-Block: true`.

**Auto-revert.** `engine_mode_revert_minutes` returns the engine to
blocking after a set time. A mode flipped for a demo and forgotten would
otherwise leave the application undefended indefinitely. The deadline is
persisted, so it survives a restart, and the revert is visible on the
Settings page rather than only in the proxy's memory.

### Applied, not merely stored

A setting that saves but changes nothing is worse than no setting. Each of
these pushes into the system that enforces it:

- **Retention** — `collMod` on the TTL index, so the change is immediate and
  no re-index is triggered on a large collection.
- **Paranoia level / anomaly threshold / body limit** — written to
  `lg-generated/00-lg-settings.conf` (a phase-1 `SecAction` plus
  `SecRequestBodyLimit`) and the proxy is reloaded. Verified empirically: a
  `sqlmap` user-agent is blocked at threshold 5, allowed at 200, blocked
  again at 5, with no restart.
- **Lockout, session length, MFA policy, reset-code TTL** — read live on the
  next login or failure.
- **Drift interval and auto-retrain** — the watcher now runs unconditionally
  and re-reads the setting each pass; previously an env var read once at
  boot decided whether the coroutine existed at all.

### Known limits

- Existing JWTs keep the lifetime they were issued with.
- `llm_api_key` is write-only over the API; the UI shows whether one is set,
  never the value.
- Settings are global. Multi-tenant scoping is not implemented.
