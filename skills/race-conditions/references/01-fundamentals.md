# Fundamentals: TOCTOU, Collision Windows & Sub-states

Everything in this skill rests on one fact: **a web app rarely does a security-relevant
operation atomically.** It checks a condition, then acts on it, in two or more steps
that touch shared state. Between those steps is a gap. If a second request runs in that
gap, both requests see the same *pre-action* state and both proceed as if they were
first. Foundation reading: James Kettle's
[Smashing the state machine: the true potential of web race conditions](https://portswigger.net/research/smashing-the-state-machine)
(PortSwigger, 2023) and the
[Web Security Academy race-conditions topic](https://portswigger.net/web-security/race-conditions).

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. TOCTOU — the universal shape

**Time-Of-Check to Time-Of-Use.** The vulnerable pattern, in pseudocode:

```
if balance >= amount:          # TIME OF CHECK   (reads shared state)
    # ── race window ──        # another request runs the same check here
    balance = balance - amount # TIME OF USE     (writes shared state)
    deliver(amount)
```

Run serially, the second request sees the debited balance and is rejected. Run
concurrently *inside the window*, both read the original balance, both pass the check,
both debit — the account is overdrawn and value is created from nothing. The same
shape covers "is this coupon unused?", "does this username exist?", "has this OTP been
tried?", "is 2FA required?". **Find the check, find the act, find the gap.**

A race condition is a **sub-type of TOCTOU** where the gap is exploited with concurrency
rather than with a filesystem swap (the classic OS symlink TOCTOU). Not every TOCTOU is
a timing race, and not every race is purely TOCTOU (partial construction, below, is a
race without a classic "check"), but the mental model carries everywhere.

---

## 2. The collision window (race window)

The **race window** is the span of time during which a second request can land between
check and act. It is usually tiny — Kettle measures typical sub-states at **~1ms**. The
whole difficulty of exploitation is landing your requests inside it despite:

- **Network jitter** — requests sent "together" arrive spread out by a few ms over the
  internet. This is what defeats naïve parallel sending and what the **single-packet
  attack** eliminates (`05`).
- **Server-side scheduling** — thread pools, connection routing, and per-request setup
  mean "simultaneous" arrival ≠ simultaneous processing.
- **Locks** — a correctly-placed DB transaction / row lock / `SELECT … FOR UPDATE` /
  `UNIQUE` constraint shrinks the window to zero. A lock in the *wrong layer* (e.g. a
  session lock that serializes one user but not a DB row) leaves it open.

A **collision** is two concurrent operations acting on the same shared resource. A race
is only exploitable when a collision is possible, which requires a **shared key**.

---

## 3. The shared key

Two requests collide only if they touch the **same stored record** — they must share a
*key*. Examples of keys: the user ID, the session ID, an order ID, a coupon code, a
reset token, a row primary key. Questions that decide raceability:

- **How is state stored?** Persistent server-side storage (DB, Redis, memcached) is the
  prime target. State held purely client-side (a signed JWT, an HMAC'd cookie) is
  normally *not* raceable — the server recomputes authority from the token on every
  request, so there is no shared mutable record to collide on.
- **Edit or append?** *Editing* an existing value (decrement balance, set `used=true`,
  flip `is_admin`) has collision potential. *Appending* (writing a new log row) mostly
  only enables limit-overrun, not state corruption.
- **Same key?** If request A touches user 1's balance and B touches user 2's, no
  collision. You must drive both at the *same* record.

⚑ **PHP session locking.** PHP serializes requests that share a `PHPSESSID` by default
(`session_start()` takes an exclusive lock). This masks single-endpoint races *for the
same session*. Use a **separate session per request** (or unauthenticated requests) so
they aren't serialized — otherwise you will wrongly conclude the endpoint is safe
(`02`).

---

## 4. Sub-states — the hidden multi-step sequence

Kettle's key reframing: **every endpoint is multi-step internally.** A single HTTP
request can walk the app through several short-lived *sub-states* it enters and exits
before it responds. The happy path never reveals them; they exist only for the
microseconds the request is executing. Exploiting a race means getting a second request
to observe or act on a sub-state the first request is still in. Classic sub-states:

- A counter has been **read** but not yet **written** (limit-overrun).
- A token has been **validated** but not yet **marked consumed** (single-use reuse).
- A session is **authenticated** but the **"require 2FA" flag is not yet set** (MFA
  skip) — login code that sets the session, then separately sets the step-up flag.
- An object row exists but a field (**password hash, owner, role**) is **still null**
  because it is populated in a later step (partial construction).

---

## 5. The variant taxonomy

PortSwigger's categories, which organize the whole class:

**▸ Limit-overrun.** The classic. Exceed a business limit — redeem a single-use
discount/gift card/voucher multiple times, submit multiple ratings, overdraw cash,
reuse a CAPTCHA/OTP allowance, bypass an anti-brute rate limit. One endpoint, fired N
times in parallel; N succeed instead of 1. Pure TOCTOU on a counter/flag.

**▸ Single-endpoint.** One endpoint collides **with itself**, usually in code complex
enough that work is split across threads or data is read from two sources. Example
(GitLab [CVE-2022-4037](https://nvd.nist.gov/vuln/detail/CVE-2022-4037)): two
simultaneous email-change requests caused the confirmation email to be *sent to one
address while its body referenced another*, because the mailer read the recipient from
one source and the body from the database mid-update.

**▸ Multi-endpoint.** Two *different* endpoints collide because they touch shared state.
Example: add an item to a basket in the window **after payment is authorized but before
the order is finalized**, so you pay for a cheaper basket than you receive. Often needs
the two requests **staggered** (one endpoint does more work before reaching its
sub-state) — see *aligning race windows* and *connection warming* below.

**▸ Partial-construction.** An object is created across several writes, leaving a window
where some field is null/empty/default. An attacker sends values that *match the
uninitialized state* — e.g. supplying JSON `null` or an empty array for a password so a
not-yet-set hash compares equal — and authenticates against the half-built object.

**▸ Time-sensitive / deferred.** Timing matters even without true parallelism.
*Time-sensitive*: two requests processed in the same second get the same
timestamp-seeded token/value, so a "random" secret is predictable or duplicated.
*Deferred*: the collision happens later when a batch/cron job processes queued items;
no precise timing needed, detection relies on second-order clues (duplicate emails,
duplicate rows produced by the batch).

---

## 6. Aligning race windows, connection warming, latency abuse

When endpoints or requests reach their sub-state at different times, hitting them
simultaneously is not enough — you must **align** the windows:

- **Connection warming.** Front-ends route and the first request on a fresh connection
  pays extra setup cost (TLS, routing, cache priming). Send a few harmless requests
  first (Burp: *send group in sequence (single connection)*) so timing is smooth before
  the real burst. Prevents the first real request from being penalized.
- **Client-side delay ≠ single-packet.** If one request needs a fixed client-side delay
  (e.g. 90ms) before it can be sent, you *cannot* combine it with the single-packet
  attack (which sends everything at once).
- **Abusing rate/resource limits to stagger server-side.** A *leaky-bucket* rate limit
  or deliberate server-side delay can be used to push one request's processing later,
  letting a single-packet burst effectively stagger inside the server. Counter-intuitive
  but powerful for multi-endpoint alignment.

---

## 7. Why race conditions exist (root causes)

- **Non-atomic check-then-act** over shared mutable state (the universal cause).
- **Wrong-layer concurrency control** — a lock/uniqueness guarantee enforced in the app
  layer, the session, or one datastore while the real write happens in another.
- **Read-modify-write without a transaction** — `x = read(); write(x-1)` instead of an
  atomic `UPDATE … SET x = x-1 WHERE x >= 1`.
- **Last-write-wins multi-step construction** — objects assembled over several writes.
- **Mixing data sources** — reading a recipient from the request and the body from the
  DB mid-update (single-endpoint misroute).
- **Trusting a prior request's state** — assuming a flag set earlier in a flow is still
  consistent when a parallel request mutated it.

Defenses (useful to recognize when a target is *not* vulnerable, and for the report's
remediation section): atomic datastore operations/transactions, `SELECT … FOR UPDATE`
row locks, DB `UNIQUE` constraints as defense-in-depth, idempotency keys, not using one
storage layer to protect another, and keeping multi-step state changes internally
consistent (read all related fields together). See `06` for the reporting remediation
block.
