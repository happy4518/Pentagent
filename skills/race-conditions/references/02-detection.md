# Detection: Predict, Probe, Prove

Finding a race is a three-step loop from PortSwigger's methodology — **predict**
potential collisions, **probe** for clues by firing in parallel, **prove** the concept
by minimizing and re-confirming. The hard part is recognizing the anomaly, not sending
the requests. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Predict — spotting race-prone endpoints

Walk the app and flag every endpoint that is **both security-relevant and has collision
potential.** Ask three questions for each candidate:

1. **Is it security-critical?** Does it move money, enforce a limit, check uniqueness or
   validity, consume a single-use token, or set a privileged/verified flag? If nothing
   security-relevant happens, a race is just a race — low value.
2. **How is the state stored?** Persistent server-side (DB/Redis) → raceable. Pure
   client-side signed state (JWT/HMAC cookie) → skip; the server recomputes each time
   and there is no shared mutable record.
3. **What is the key, and are we editing or appending?** Two requests must share a key
   (user/session/record/token) to collide, and **edits** (decrement, set-flag,
   mark-used) are far more interesting than **appends**.

**High-signal surfaces to hunt first** (worked in `04`):
- Redemption: coupon / discount / gift card / voucher / credit / referral / invite.
- Value movement: withdraw, transfer, refund, cash-out, wallet top-up, in-app currency.
- Counters/limits: ratings, votes, likes, follows, poll answers, loyalty points,
  free-trial/credit claims, download/quota counters.
- Validity/uniqueness: username/email registration, "claim this handle", coupon
  one-time use, single-use/reset/verification tokens, nonce consumption.
- Auth state: OTP/2FA verify (no per-code lock), 2FA enable/disable, email-verify,
  email/phone change, password change, session issuance.
- Workflow: cart/price/quantity, checkout vs basket-edit, multi-step "create → confirm",
  approval/moderation, role/permission change, file upload-then-scan.

---

## 2. Probe — benchmark, then fire in parallel

**★ You cannot recognize a race without the serial baseline.** Always benchmark first.

### Step 1 — benchmark in sequence
Send the request group **in sequence over separate connections** and record the normal
behavior: status codes, body, timing, any side effects (emails, balance, row count).
This is your control — the "what should happen when requests don't collide" picture.
- Burp Repeater: group the tabs → **Send group in sequence (separate connections)**.

### Step 2 — warm the connection (optional, for alignment)
Burp Repeater: **Send group in sequence (single connection)** a few times first to prime
routing/TLS so the real burst isn't penalized on a cold connection (`01` §6).

### Step 3 — send in parallel
Fire the whole group **simultaneously** and diff against the baseline.
- Burp Repeater: **Send group in parallel** — Burp auto-selects the single-packet attack
  (HTTP/2) or last-byte sync (HTTP/1) based on the server (`05`).
- Burp Pro also has a **"Trigger race conditions"** custom action (bambda) for one-click
  parallel send across a selection.

### Step 4 — read the clues (the actual skill)
Look for **any deviation** from the serial baseline, including second-order effects:

| Clue | Likely meaning |
|------|----------------|
| ≥2 success responses where only 1 should succeed | **limit-overrun / double-spend confirmed** |
| Same body ("already used") on all, but **2 emails / 2 rows / balance off** | second-order race — the HTTP response lies; trust the side effect |
| Duplicate DB row, duplicate account, duplicate handle | uniqueness-check race |
| Response arrives **unusually fast** | work was handed to another thread → sub-state exposed |
| Response arrives **unusually slow** | a lock/resource limit engaged → may still be raceable with alignment |
| Inconsistent state (email body ≠ recipient, price ≠ basket) | single-/multi-endpoint data-source mismatch |

⚑ **The response is not the oracle — the state is.** Many races return a uniform
"success" or uniform "already used" to every request; the proof is the *effect*
(balance, row count, email count), not the status line.

⚑ **PHP session lock.** If your parallel single-endpoint test on an authenticated flow
shows perfect serialization, you are probably being blocked by PHP's `PHPSESSID` lock,
not by a real fix. Re-test with a **distinct session per request** (or unauthenticated)
— see `05`/`07` for the Turbo Intruder pattern that varies the cookie.

---

## 3. Prove — minimize and re-confirm

A scanner-grade "it happened once with 30 requests" is not a report.

1. **Understand the mechanism** — which check-then-act, which shared key, which
   sub-state. State it in one sentence.
2. **Remove superfluous requests** — reduce from ~20 to the **minimum** (often 2) that
   still triggers it. This proves it is the *race*, not sheer volume or a retry bug.
3. **Re-confirm / automate** — races are probabilistic; a 2-request attack is more
   timing-sensitive. Use Turbo Intruder to retry the minimized attack across many
   attempts and measure the success rate (`07`).
4. **Capture evidence** — the serial baseline vs the parallel result, the side-effect
   delta (balance before/after, row count, email count), and the synchronization method.

---

## 4. Benchmarking numbers (why synchronization matters)

From Kettle's measurements, a 20-request burst Melbourne→Dublin (~17,000 km):

| Method | Median spread | Std dev | Notes |
|--------|---------------|---------|-------|
| Last-byte sync (HTTP/1.1) | ~4 ms | ~3 ms | jitter-limited |
| **Single-packet attack (HTTP/2)** | **~1 ms** | **~0.3 ms** | jitter eliminated; 4–10× more effective |

On one real target the single-packet attack succeeded in ~30 s where last-byte sync
took over two hours. **If the target speaks HTTP/2, use the single-packet attack.**

---

## 5. Confirming a race vs noise

Distinguish a real race from coincidence/flaky infra:
- **Reproducible delta.** The side-effect delta (e.g. balance −$5 for two accepted $5
  debits leaving +$5) must reproduce across attempts, not appear once.
- **Serial control passes.** The *same* group sent serially must behave correctly. If
  the bug reproduces serially too, it is an idempotency/logic bug, not a race (still
  report it — just classify correctly).
- **Minimized attack still fires.** If only 30-request volume triggers it but 2 never
  do, suspect a retry/duplicate-submit bug rather than a true collision — verify.
- **Timing signature.** Short processing time (thread hand-off) or a clean 2-request
  win are strong signals; a single success in 30 could be a transient.

Tools for this stage: Burp Repeater parallel groups (manual confirm), Turbo Intruder
(automated retry + success-rate measurement), Wireshark (verify the single packet
actually went out as one packet). Full tooling in `07`.
