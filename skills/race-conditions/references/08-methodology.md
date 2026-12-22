# Methodology & Wide-Scope Workflow

A repeatable end-to-end workflow for hunting race conditions, plus how to scale it
across a wide bug-bounty scope. The loop is PortSwigger's **predict → probe → prove**,
wrapped in mapping and escalation. Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## End-to-end workflow

### 1. Map the state-changing surface
Proxy everything through **Burp**; browse the whole app logged-in and logged-out. From
proxy history + a crawler, inventory every endpoint that **writes shared server-side
state**, especially:
- redemption (coupon / gift card / voucher / credit / referral / invite),
- value movement (pay / transfer / withdraw / refund / top-up / in-app currency),
- counters & limits (ratings / votes / likes / follows / points / quotas / trials),
- validity & uniqueness (register / claim-handle / single-use token / nonce),
- auth state (OTP/2FA verify, 2FA enable/disable, email/phone change, password change,
  session issuance),
- workflow (cart/price/quantity, checkout, multi-step create→confirm, approval,
  role/permission change, upload-then-scan).

Note each endpoint's **HTTP version** (HTTP/2 → single-packet available) and whether the
app is **PHP** (session-lock caveat).

### 2. Predict collisions (triage the list)
For each candidate apply the three questions (`02` §1): security-relevant? persistent
server-side state? shared key + editing (not appending)? Keep the ones that pass all
three. Name the suspected **check-then-act** for each in one sentence.

### 3. Benchmark in sequence
For every kept candidate, send the request group **in sequence (separate connections)**
and record status/body/timing/side-effects. This control is non-negotiable — it's how
you'll recognize the anomaly.

### 4. Probe in parallel
Fire the group **in parallel** (single-packet for HTTP/2, last-byte for HTTP/1 — Burp
auto-selects) and diff against the baseline. Read **side effects, not just responses**
(§A11): extra success, extra email/row, balance delta, odd timing. Warm the connection
(§A6) if alignment is flaky; vary the session if a PHP flow looks serialized (§A9).

### 5. Prove & minimize
Reduce the winning burst to the **minimum** (often 2) that still fires, understand the
mechanism, and automate retries to get a reliable success rate (Turbo Intruder, `07`).

### 6. Escalate & report
Walk the impact ladder (`06`): limit → double-spend → unbounded → auth/authz bypass →
ATO/tenant-wide. Report the highest demonstrated rung with the serial-vs-parallel
artifact, the side-effect delta, the synchronization method, and the minimized PoC.

---

## Wide-scope approach (bug bounty)

```
subdomains → live hosts → crawl + proxy history → extract state-changing endpoints
   → triage with the 3 predict-questions (security-relevant? server-side? shared key?)
   → for each: baseline in sequence, then single-packet parallel burst
   → bucket by clue (extra success / extra email / balance delta / timing anomaly)
   → minimize + retry the promising buckets (Turbo Intruder)
   → escalate impact (money > auth bypass > privesc > integrity)
```

Prioritization that pays off:
- **Money endpoints first.** Redemption and value-movement races are the highest EV —
  they jump straight to double-spend severity.
- **Auth state machines next.** OTP/2FA/token/uniqueness races chain to ATO; cross-ref
  the `../auth` skill for the full flow treatment (the race is one vector there).
- **Multi-endpoint / partial-construction last.** Highest effort (alignment,
  sub-states) but highest novelty — the class of findings Kettle's research unlocked.

⚑ **Scanners barely touch this class.** Race conditions are almost entirely manual —
there is no "race scanner" that replaces benchmarking and side-effect reading. The edge
is methodology, not automation.

---

## Confirming vs noise (don't over-report)

- The **serial** group must behave correctly; if the bug reproduces serially too, it's
  an idempotency/logic bug (report it, but classify it right).
- The **minimized** (2-request) attack must still fire; volume-only effects are suspect.
- The **side-effect delta** must reproduce across retries, not appear once.
- A clean 2-request win or a short-processing-time signature is strong; one success in
  30 may be transient — re-run.

---

## Cross-references

- `../auth` — OTP/2FA/reset/rate-limit races inside the full authentication state
  machine (use that skill for the flow, this one for synchronization).
- `../business-logic` — pricing/workflow/coupon flaws where the race is the timing
  vector on top of a logic flaw.
- `../request-smuggling` — shares the HTTP/2 single-packet framing and Turbo Intruder
  single-connection machinery (different bug, overlapping low-level send primitives).
- `../file-upload` — payload side of the upload-then-scan TOCTOU.

---

## One-screen checklist

```
[ ] Mapped state-changing endpoints; noted HTTP version + PHP?
[ ] Triaged with predict questions (security-relevant / server-side / shared key / edit)
[ ] Named the check-then-act for each candidate
[ ] Benchmarked in sequence (baseline recorded)
[ ] Fired in parallel (single-packet HTTP/2 or last-byte HTTP/1)
[ ] Read SIDE EFFECTS, not just responses (emails/rows/balance/timing)
[ ] Varied session on PHP flows; warmed connection if flaky
[ ] Minimized to 2 requests; measured success rate over retries
[ ] Escalated impact to the highest demonstrated rung
[ ] Reported: variant+mechanism, serial-vs-parallel, delta, sync method, minimal PoC
[ ] Stayed on own/throwaway accounts; smallest burst; flagged any inconsistent state
```
