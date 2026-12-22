---
name: race-conditions
description: >-
  Deep reference for finding and exploiting web race conditions during
  authorized testing. Covers every variant (limit-overrun, multi-endpoint,
  single-endpoint, partial-construction, time-sensitive/deferred, TOCTOU,
  rate-limit overrun) and every race-prone surface (coupon/gift-card/voucher
  redemption, balance/withdrawal/transfer double-spend, points/loyalty,
  vote/like/follow inflation, OTP/2FA brute via no-lock race, 2FA
  enable/disable, single-use token reuse, email-verification and
  email-change misroute, username/account uniqueness, cart price/quantity,
  invite/referral multi-use, approval/moderation, file upload-then-scan,
  concurrent session/role change, trial reset, refund/subscription races). A
  catalog of 55+ distinct techniques, the HTTP/2 single-packet attack (James
  Kettle, "Smashing the state machine"), HTTP/1.1 last-byte synchronization,
  Burp Repeater "send group in parallel", copy-paste Turbo Intruder templates,
  connection warming, server-side latency alignment, sub-state detection,
  impact escalation (double-spend/financial, privesc, auth bypass), and a
  reporting checklist. Use for race-condition hunting, PoC synchronization,
  triage, and writeups on in-scope / lab / CTF targets.
---

# Race Conditions

A race condition is a flaw where the **security of an operation depends on the order
and timing of concurrent requests**, and the application does not enforce that order.
Almost every one has the same shape: a value is **checked, then acted on, in two
non-atomic steps**, and for a tiny window (the *race window*, often ~1ms) a second
request can slip between the check and the act so both see the pre-action state. The
classic framing is **TOCTOU — time-of-check to time-of-use.** Mastering it is 20%
firing requests and 80% understanding *what shared state each request touches and where
the gap between check and commit lives*.

> **Authorization first.** Only run concurrency tests against systems you own or are
> explicitly authorized to test (signed engagement, in-scope bug-bounty program,
> deliberately vulnerable lab, CTF). **Concurrency tests can double-spend money, corrupt
> real balances/inventory, and leave the datastore in an inconsistent state that a
> normal request never would — run them only on authorized targets, and strongly prefer
> a throwaway or your own account with the smallest burst that proves the bug (2–3
> requests), never a production money-moving flow on someone else's account.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- redeem a **coupon / gift card / voucher / credit** more times than allowed,
- **double-spend** a balance, withdrawal, transfer, or refund,
- inflate **votes / likes / follows / ratings / points**,
- **brute an OTP/2FA** code where no per-code lock exists, or bypass a **rate limit**,
- reuse a **single-use token** or race a **2FA enable/disable**, **email-verify**, or
  **username/account-uniqueness** check,
- exploit a **multi-endpoint**, **partial-construction**, or **time-sensitive** race,
- synchronize a burst precisely (single-packet attack / last-byte sync) and turn the
  anomaly into a scored report.

## The one mental model

```
request → [CHECK shared state]  ──gap (race window ~1ms)──  [ACT on shared state]
                 ▲                                                 │
   a 2nd concurrent request reads the SAME pre-action state here ──┘  → both commit
```

Every HTTP request can push the app through hidden **sub-states** it occupies for a
fraction of the request and exits before responding. Two requests *collide* only when
they share a **key** (same user / session / record / token) and touch the same stored
state within that window. Your job: find a security-relevant check-then-act, identify
the shared key, and land ≥2 requests inside the window simultaneously. **State +
timing + a shared key are everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | TOCTOU, limit-overrun, the collision window, sub-states, single- vs multi-endpoint, partial construction, time-sensitive, connection warming, why races exist |
| `references/02-detection.md` | Spotting race-prone endpoints, predict→probe→prove, benchmarking, Burp Repeater "send group in parallel", Turbo Intruder, confirming vs noise, session-lock gotchas |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-attack-patterns.md` | Every race-prone business surface worked end-to-end (limit-overrun, double-spend, OTP/2FA, email, uniqueness, cart, referral, approval, upload-scan, multi-endpoint, time) |
| `references/05-single-packet-attack.md` | HTTP/2 single-packet technique, HTTP/1.1 last-byte sync, Turbo Intruder scripts, Repeater parallel send, jitter/latency handling |
| `references/06-exploitation-and-impact.md` | Financial double-spend, privesc, auth bypass, limit bypass, severity, reporting checklist |
| `references/07-payloads-and-tooling.md` | Copy-paste Turbo Intruder race templates, Burp parallel-group recipes, scripts, raw-socket h2 tools |
| `references/08-methodology.md` | End-to-end workflow + wide-scope approach |

## Fast triage decision tree

1. **Is this endpoint security-relevant *and* does it have collision potential?** It
   touches money, a limit, a uniqueness/validity check, or a privileged flag, *and*
   two requests can operate on the same record (`02` predict step).
2. **How is the state stored?** Persistent server-side (DB/cache) → raceable. Pure
   client-side (JWT, signed cookie) → usually not; the server recomputes each time.
3. **Are we editing or appending?** Edits (decrement, set-flag, mark-used) collide.
   Append-only logs mostly only enable limit-overrun.
4. **Benchmark then probe.** Send the group in **sequence** first (baseline), then in
   **parallel**; look for any deviation — extra success, extra email, duplicate row,
   odd timing (`02`).
5. **Synchronize precisely** (`05`): single-packet attack for HTTP/2, last-byte sync
   for HTTP/1.1. Then **reduce to the minimum requests**, re-confirm, escalate (`06`).

## Core principles that save requests

- **Benchmark in sequence before you fire in parallel.** You cannot recognize a race
  without the normal (serial) response as your control.
- **A limit protected by a lock is still raceable if the lock is in the wrong layer.**
  A DB `UNIQUE`-less check guarded only by a session lock, or a counter read without a
  row lock/transaction, is the whole bug.
- **Second-order clues matter more than the HTTP response.** Two confirmation emails,
  a duplicate row, a balance off by one — the body may say "already used" on all of
  them (`02`).
- **Minimize, then prove.** Land the effect with ~20 requests, then cut to 2–3 to show
  it is the race and not volume. Retry; races are probabilistic.
- **Sub-states are invisible in the happy path.** The bug lives in the millisecond
  *inside* one request where a field is null, a flag not yet set, or a token not yet
  consumed (`01`).
- **Single-packet attack kills jitter.** On HTTP/2 it is 4–10× more reliable than
  last-byte sync; prefer it whenever the target speaks HTTP/2 (`05`).

## Impact ladder (what to aim for in a report)

`two parallel requests both succeed` → **exceed a limit once** (one extra coupon /
rating / follow) → **double-spend one unit of value** (one gift card redeemed twice,
one balance overdrawn by one) → **unbounded** repetition (free money / infinite credit)
→ **auth/authz bypass** (OTP brute, 2FA skip, uniqueness/approval bypass, privilege
flag set during partial construction) → **account takeover / tenant-wide impact**.
Always report the **highest demonstrated** rung with a minimal, reproducible PoC and
the exact synchronization method used.

> Keep every demonstration on your own test accounts and infrastructure. Use the
> smallest burst that proves the flaw, never move real value belonging to another user,
> and remember a failed concurrency test can still corrupt state — stop at the proof
> ceiling and flag any state you may have left inconsistent.
