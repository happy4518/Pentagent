---
name: auth
description: >-
  Deep reference for finding and exploiting authentication flaws in web apps
  and APIs during authorized testing. Covers every auth surface (login,
  registration, password reset/forgot, email/phone change, OTP/email/SMS/TOTP
  2FA/MFA, remember-me, session issuance, SSO/OAuth entry points) and every
  attackable flow. Includes credential attacks (brute force, credential
  stuffing, password spraying, default/weak creds), username enumeration
  (message/timing/status/length oracles), account-lockout analysis, a catalog
  of 90+ distinct techniques, password-reset flaws (host-header poisoning,
  token predictability/leak/reuse/non-expiry, reset-to-arbitrary-email, email
  array/2nd-param, IDOR, race), OTP/2FA bypass (brute + rate-limit bypass,
  missing backend validation, response/status manipulation, code reuse, race,
  step-skipping, forced browse, remember-device abuse, backup-code brute, null
  code, enabling attacker 2FA on victim), session/token flaws (fixation, weak
  entropy, no invalidation on logout/reset, excessive lifetime, cookie flags,
  session puzzling), logic/SSO bypass (registration overwrite, email-verify
  bypass, mass-assignment, null/array password, PHP == 0e magic hashes, NoSQL
  $ne/$gt/$regex, pre-account-takeover), rate-limit/defense bypass (XFF/header
  rotation, single-packet race, session/resource rotation, 429 handling),
  account-takeover chains, a copy-paste payload/request library, and a Burp
  Intruder / Turbo Intruder / hydra methodology. Use for auth hunting, ATO
  chaining, reset/OTP/2FA triage, and writeups on in-scope / lab / CTF targets.
---

# Authentication Attacks

Authentication is the set of mechanisms that prove *who* is making a request, and
authentication attacks are the ways those mechanisms can be made to accept the wrong
person — or no person at all. The bug is always one of three shapes: **a secret you
should not know becomes guessable or readable**, **a check that should run is skipped
or trusted to the client**, or **a credential/session/token is not correctly bound to
one identity for the right lifetime.** Mastering it is 20% payloads and 80%
understanding the *state machine* of each flow and where a step can be reordered,
skipped, replayed, or forged.

> **Authorization first.** Only test login/reset/OTP/MFA flows on systems you own or
> are explicitly authorized to test (signed engagement, in-scope bug-bounty program,
> deliberately vulnerable lab, CTF). Use your own test accounts (A = attacker, B =
> victim), cap request volume, never run a full keyspace on production unless the
> program allows it, and stop at the proof ceiling (one session issued / one flag
> flipped / one password changed is enough).

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- enumerate valid usernames/emails and pick a credential-attack strategy,
- break a **login** via logic, type juggling, NoSQL, or response manipulation,
- take over accounts through a **password-reset** flaw (host-header poisoning, token
  leak/reuse, reset-to-arbitrary-email, email array),
- bypass **OTP / 2FA / MFA** (brute force, missing validation, response flip, reuse,
  race, step-skip, enabling attacker 2FA on the victim),
- attack **session** issuance/lifecycle (fixation, weak entropy, no invalidation),
- defeat an **account lockout / rate limit / CAPTCHA** to make the above practical,
- chain any of these into a full **account takeover** for a report.

## The one mental model

```
IDENTIFIER (who you claim to be)
   + PROOF (password / OTP / token / assertion / cookie)
   → [FLOW STATE MACHINE: send → verify → issue]   ← attack the transitions
   → BINDING (is the proof tied to this user, this session, this time, once?)
   → SESSION / TOKEN issued
```

Your job at each stage: *does the server actually verify the proof, is the proof bound
to exactly one identity for a bounded single-use lifetime, and can I reorder/skip/
replay/forge any transition?* A flow that is safe step-by-step is often broken at the
seams — the OTP step can be navigated past, the reset token can be reused, the "verified"
flag can be set by the client. **State and binding are everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-surfaces-and-variants.md` | Every auth surface — login, registration, reset/forgot, email/phone change, OTP/2FA/MFA, remember-me, session issuance, SSO entry — and the variants of each |
| `references/02-credential-attacks.md` | Brute force, credential stuffing, password spraying, default/weak creds, **username enumeration** (message/timing/status/length oracles), lockout analysis |
| `references/03-techniques-catalog.md` | **The enumerated 90+ technique catalog** — the core of this skill |
| `references/04-password-reset-flaws.md` | Host-header/`X-Forwarded-Host` poisoning, token predictability/leak/non-expiry/reuse, token-in-response, IDOR, reset-to-arbitrary-email, email array/2nd-param, race, pre-ATO |
| `references/05-otp-2fa-mfa-bypass.md` | OTP brute + rate-limit bypass, missing backend validation, response/status flip, reuse, race, step-skip/forced-browse, 2FA not enforced, remember-device abuse, backup-code brute, OTP leak, null code, enabling attacker 2FA on victim (integrates the owner's checklist) |
| `references/06-session-and-tokens.md` | Fixation, weak/predictable tokens, no invalidation on logout/reset/pw-change, excessive lifetime, concurrent sessions, cookie flags, session puzzling, JWT cross-ref |
| `references/07-logic-and-sso-bypass.md` | Registration overwrite, email-verify bypass, response-manipulation login, forced browse, mass-assign role, null/array password, PHP `==` type juggling, NoSQL `$ne/$gt/$regex`, SQL/OAuth/SAML cross-refs |
| `references/08-rate-limit-bypass.md` | `X-Forwarded-For`/`X-Real-IP` rotation, header casing, value padding, parallel/single-packet race, new-session rotation, resource-ID rotation, 429 handling, IP-rotation infra |
| `references/09-exploitation-and-impact.md` | Full ATO chains, severity mapping, reporting checklist with two-account evidence |
| `references/10-payloads-and-cheatsheet.md` | Copy-paste payload/request library (OTP values, structural/NoSQL/type-juggling payloads, headers, paths, magic hashes, email tricks) |
| `references/11-methodology-and-tools.md` | End-to-end workflow + tooling (Burp Intruder, Turbo Intruder single-packet race, hydra, ffuf, enumeration recipes) |

## Fast triage decision tree

1. **Map the flow first.** Capture the full happy path for the target surface
   (send → resend → verify → issue), and the exact request/cookie/redirect at each step
   (`01`). Note what proves "passed": a session cookie, a JWT claim, a server flag, a
   hidden field — or nothing.
2. **Build the behavior matrix.** Valid vs invalid vs missing proof, right vs wrong user
   — the differences are your oracle (enumeration `02`, OTP oracles `05`).
3. **Attack binding + state.** Can the proof be replayed, used cross-account, skipped,
   or decided by the client? (`03` §C/§D/§E/§F.)
4. **Make it practical.** If a lockout/rate-limit/CAPTCHA blocks the attack, climb the
   bypass ladder (`08`) — most "unexploitable" brute forces are just un-bypassed limits.
5. **Prove server-side impact, then escalate to ATO** (`09`). A UI change is not a bug;
   a new working session / flipped verification flag / changed password is.

## Core principles that save requests

- **Two accounts, always.** A (attacker) and B (victim), both yours. Nearly every
  high-severity auth bug is proven by doing something to B using A's material.
- **Confirm server-side, not client-side.** Response manipulation that only flips the UI
  is a false positive — re-check with a fresh authenticated request (`05` §manip, `09`).
- **The seams, not the steps.** Reorder/skip/replay transitions; hit the mobile/legacy/
  GraphQL variant of the same action; the newer OTP check is often missing there (`01`).
- **Read, don't guess.** Reset tokens and OTPs leak in responses, headers, emails,
  storage, and source maps far more often than they're brute-forced (`04`, `05`).
- **A limit is a design, not a wall.** Per-IP, per-session, per-account limits each
  rotate away; parallel/single-packet races sidestep counters entirely (`08`).

## Impact ladder (what to aim for in a report)

`login/reset/OTP accepts something it shouldn't` → read victim account data → **reset or
change the victim's password / email** → **disable or re-enroll the victim's MFA** →
**full account takeover of an arbitrary user** → if the victim is admin/staff or the flaw
is pre-authentication and unauthenticated, **mass / tenant-wide ATO**. Always report the
**highest demonstrated** rung with a minimal, reproducible, two-account PoC.

> Keep every demonstration on your own test accounts and your own infrastructure. Use a
> small documented burst to prove a missing limit rather than a full keyspace run, don't
> touch other users' data, and respect program rate limits and out-of-scope lists.
