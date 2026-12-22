# Common Flaw Patterns — the recurring root causes

The catalog (`03`) is organized by *domain*; this file is organized by *root cause* —
the handful of mistakes that produce most logic bugs regardless of the feature. When you
hit a new endpoint, run it against this list: each pattern is "the assumption", "how it
breaks", and "how to confirm". Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha.
Technique IDs point to `03`.

---

## 1. Unconventional numeric input: negative / zero / decimal / overflow ★

**Assumption:** numbers stay within business-sensible bounds (positive, whole, small).
**Breaks:** the value flows into a formula, comparison, or allocation that the designer
only reasoned about for "normal" inputs.

- **Negative** (`03` A2/E48): subtracts from a total, inverts a transfer direction
  (`amount=-1000` sends funds *to* the attacker — PortSwigger's canonical example),
  turns a charge into a credit, or passes a `≥` check it shouldn't.
- **Zero** (A1): free order, no-op that still grants the reward, division edge cases.
- **Decimal/fraction** (A3): pay a fraction for a whole unit; interacts with rounding.
- **Integer overflow/underflow** (A4/A5): a value past the backend's integer width wraps
  to negative/zero (`qty=2147483648`, `price=99999999999999999999`). Different stacks wrap
  differently (two's-complement wrap, saturation, or truncation) — try `INT32_MAX±1`,
  `INT64_MAX±1`, and very long digit strings.

**Confirm:** compare the resulting total/balance/count against the clean baseline; a
negative or absurdly small result on a valid-looking request is the bug. ⚑ Some stacks
reject `-1` but accept `-1.0`, `-0`, `1e-3`, or a quoted `"-1"` — vary the encoding.

## 2. Price & total tampering (server trusts client money) ★

**Assumption:** the price/total we rendered is the price/total that comes back.
**Breaks:** the server reads `price`/`subtotal`/`total`/`shipping`/`tax` from the request
instead of recomputing from the catalog + session cart (`03` A1/A8/A9/A10/A12).

**Confirm:** send a lower value; if checkout completes at *your* number, it's trusted.
⚑ The tell during recon: the browser computes the total in JS and posts it. ⚑ Watch for
a *quote* step and a *commit* step keyed by a client price — tamper between them (A13).

## 3. Client-side-trusted values generally ★

**Assumption:** "the client enforced it, so the server needn't" — the PortSwigger
"excessive trust in client-side controls" category. **Breaks:** anything the browser sends
is attacker-controlled; client-side validation is a UX hint, not a control.

Targets: hidden/readonly/disabled fields (`03` E43), JS-computed values, pre-filled
identifiers (`from`, `owner`, `seller_id`), and any field a role check *hides* rather than
*enforces*. **Confirm:** disable JS / use the proxy, send the "impossible" value, observe
the server accept it. ⚑ `disabled` inputs are *not sent* by the browser — add them back
manually; the server often still binds them.

## 4. Currency / rounding / unit confusion ★

**Assumption:** the amount is in the expected currency and unit, and rounding is
consistent. **Breaks:**
- **Currency swap** (`03` C25): change the currency code, keep the number → charged in a
  weaker currency.
- **Unit confusion** (A7): cents-vs-dollars mismatch between app and gateway → 100× error.
- **Rounding/truncation** (A6): float math or inconsistent rounding across steps lets
  sub-unit amounts round to your favor; many tiny line items each round down.

**Confirm:** diff the final charged amount against the expected amount in the baseline
currency/unit. ⚑ FX and discount math are a rich source — compute a discount in one
currency, apply in another (B19).

## 5. Coupon / discount / credit abuse ★

**Assumption:** a code is single-use, earned, in-window, and bounded by the subtotal.
**Breaks:** redemption state isn't persisted, limits aren't enforced, or apply-time and
checkout-time disagree.

- **Reuse** (`03` B14): re-apply / replay a single-use code.
- **Stacking** (B15): combine multiple codes that should be exclusive.
- **Negative / over-total** (B16): discount > subtotal → negative total → credit.
- **Apply-after-total** (B17): the discount double-counts because apply and finalize are
  separate calls.
- **Threshold-then-remove** (B18): the earned discount survives removing the qualifying
  items.
- **Expired/seasonal** (B21), **personal/birthday farm** (B20), **brute** (B22).
- **Concurrent redemption**: fire the one-use code in a burst → `../race-conditions`.

**Confirm:** the order completes with a discount it shouldn't have (too large, reused,
out-of-window). ⚑ "Apply coupon" returning a new total as a *separate* call from "place
order" is the structural tell for B17/B14.

## 6. Step-skipping / insufficient workflow validation ★

**Assumption:** users complete multi-step flows in order and only once. **Breaks:**
downstream steps don't re-verify that prerequisites completed (`03` D34/D42).

**Confirm:** forced-browse directly to a later step's endpoint (skip verify/payment/
approval) and reach the end-state. ⚑ The clue is an error/debug message when a step is
missing — it proves the sequence is a (weak) control. Map the state machine first (`01`).

## 7. Out-of-order & replayed requests ★

**Assumption:** the request sequence is fixed and each step runs once. **Breaks:** state
is inferred from "last request seen" rather than a validated transition (`03` D35/D36/D37).

**Confirm:** replay captured steps in a different order, repeat a one-time step, or return
to an earlier step after completion, and watch the benefit double or the state re-open.

## 8. Parameter tampering of server-trusted fields

**Assumption:** a value that must be correct (identity, ownership, role, recipient,
tenant) comes from a trustworthy place. **Breaks:** the handler reads it from the request
(`03` E44). **Confirm:** change `from`/`owner`/`recipient`/`tenant`/`role` to your target
and see the action apply there. Overlaps `../idor` (object id) and `../access-control`
(privilege).

## 9. Replay of signed / successful operations

**Assumption:** a signed/authenticated artifact is used once, for one operation. **Breaks:**
the artifact lacks a nonce, expiry, or binding to a single operation (`03` E50/C27).
**Confirm:** reuse a signed receipt / success token / idempotency key / one-time link
across orders or multiple times; the second use succeeds.

## 10. Insufficient server-side validation (the meta-pattern)

Every pattern above is a facet of one meta-cause: **the server did not re-derive or
re-check a fact it needed to be true.** When unsure why something broke, name the fact the
server failed to re-establish (the price, the order, the count, the role, the sequence) —
that sentence *is* the remediation and the report's core.

## 11. TOCTOU / time-of-check-to-time-of-use → `../race-conditions`

**Assumption:** the state checked is the state acted upon. **Breaks:** a gap between check
and use lets concurrent requests act on stale state (`03` E51/E52/C30) — overspend a
balance, redeem a one-use item N times, exceed a limit. **Confirm:** send the capped
action as a tight concurrent burst (single-packet / last-byte sync) and count the extra
successes. **Full treatment: `../race-conditions`.**

## 12. Excessive trust in hidden / readonly fields

A named special case of #3 worth its own line because it's so common: forms ship a hidden
`price`, `account_type`, `max_discount`, `is_free`, or `role` that the server trusts purely
because the UI made it uneditable (`03` E43). **Confirm:** edit it in the proxy; the server
has no independent notion of "the user couldn't have changed this."

## 13. Mass-assignment of logic flags → `../access-control`

**Assumption:** only the UI-exposed fields arrive in a create/update body. **Breaks:** the
ORM auto-binds every posted field, so adding `isPaid`/`isPremium`/`verified`/`approved`/
`role`/`balance` sets them (`03` E45/F58/F59). **Confirm:** add the extra key, then re-read
the object to see the flag stick. **See `../access-control` §mass-assignment.**

## 14. Encryption / signing oracle

**Assumption:** returning encrypted/signed output that the user influenced is harmless.
**Breaks:** the same key+algorithm backs both a readable oracle and a trusted input, so the
user can mint a valid ciphertext/token for arbitrary plaintext (`03` E46).
**Confirm:** get the oracle to encrypt a value you want (e.g. `admin`), then submit the
result where the app expects that algorithm — it validates.

## 15. Domain-specific / designer-intent flaws

Some bugs are only visible if you know the business: a "buy N get margin" promo that's
invertible, a loyalty loop that mints more value than it costs (B24, "infinite money"), a
pricing rule that's wrong at an edge, a shipping/return policy that can be gamed.
**Confirm:** model the economics; find the input that makes the business *lose* money while
every individual request stays legal. This is where domain knowledge beats tooling (`01`).

---

## Using this file

Against any state-changing endpoint, walk 1→15 and ask "does this apply here?" Most real
findings are one of these in a new costume. When one fires, jump to the matching `03`
entry for the concrete abuse, to `05`/`06` for the domain playbook, and to `07` to quantify
and report it.
