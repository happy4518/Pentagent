# Detection Surfaces — where logic flaws live

Logic flaws cluster at the places where the application **computes, trusts, counts, or
sequences** something the attacker can touch. Before tampering, inventory every one of
these surfaces in the target; each row below is "what to look for" and "what to try
first." The golden rule: **follow the money and the state.** Anything that changes a
price, a balance, an account's privileges, or a workflow's position is a candidate.
Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha. Technique IDs point to `03`.

---

## 1. Multi-step workflows & wizards ★

Any flow that spans more than one request assumes a sequence the server rarely
re-validates.

- **Where:** checkout (cart → address → shipping → payment → confirm), registration +
  email verification, password reset, KYC/onboarding, 2FA enrolment, multi-stage
  approvals, "apply → review → submit" forms, file upload → scan → publish.
- **Try first:** forced-browse straight to the final step (`03` D34); submit steps
  out of order (D35); repeat a one-time step (D36); return to an earlier step after
  completion (D37); drop a whole step's request (D39) or one mandatory field (D38).
- **⚑ Tell:** the app shows an error, debug text, or a changed state when a step is
  missing — that means the presence/order of the step *is* a control, and it's testable.

## 2. Pricing, quantity, totals ★

The densest surface in any commerce app. Everything the client sends about money is
suspect.

- **Where:** `price`, `unit_price`, `amount`, `cost`, `subtotal`, `total`,
  `grandTotal`, `quantity`, `qty`, `count`, `items[].price`, `items[].qty`,
  `shipping`, `shipping_cost`, `tax`, `vat`, `handling` — in cart add, cart update,
  checkout, and the payment-intent/create-order call.
- **Try first:** send a lower/zero `price` (`03` A1); `quantity` negative/zero/decimal
  (A2/A3); `quantity` or `price` huge → integer overflow (A4/A5); send `total`/
  `subtotal` directly (A8); `shipping`/`tax` → 0 or negative (A9/A10); swap a line
  item to a cheaper SKU after the price is computed (A13).
- **⚑ Tell:** the browser computes and *posts* the total/price (grep JS for the
  arithmetic). If so, the server likely trusts it.

## 3. Currency, rounding & units ★

- **Where:** `currency`, `currency_code`, `ccy` fields; any amount in cents vs dollars;
  FX-converted prices; per-item vs per-order discount math.
- **Try first:** change the currency code but keep the number — pay 100 "INR" for a
  100 "USD" item (`03` C25); drive sub-cent amounts that round in your favor (A6); feed
  a value that a cents/dollars mismatch misreads by 100× (A7, unit confusion).

## 4. Discounts, coupons, credits, gift cards ★

Anything that *subtracts from* or *adds to* a balance and is meant to be limited.

- **Where:** `coupon`, `promo`, `voucher`, `discount`, `discount_code`, `credit`,
  `store_credit`, `gift_card`, `points`, `loyalty`, `cashback`, `referral_code`,
  and the "apply coupon" / "redeem" endpoints (often separate from checkout).
- **Try first:** reuse a single-use code (`03` B14); stack multiple codes (B15);
  negative discount or discount > total (B16); apply the discount *after* the total is
  locked (B17); hit the threshold then remove items (B18, domain-specific); redeem the
  same code concurrently (→ `../race-conditions`); farm a personal/birthday coupon by
  resetting the profile field (B20); brute short codes (B22).
- **⚑ Tell:** "apply coupon" returns the new total as a *separate* call from "place
  order" → the two may disagree, enabling apply-after-total and replay.

## 5. Roles, privileges, flags & eligibility ★

Logic flags the UI sets that the server should own.

- **Where:** `role`, `roles`, `isAdmin`, `is_staff`, `isPremium`, `isPaid`,
  `plan`, `tier`, `account_type`, `verified`, `is_verified`, `approved`, `status`,
  `active`, `entitlements`, `features[]`, age/DOB/eligibility fields — in registration,
  profile update, and any "upgrade"/"activate" call.
- **Try first:** mass-assign the flag in a create/update body (`03` E45, →
  `../access-control`); set `verified:true`/`approved:true` at signup (`03` F58/F59);
  set a paid `plan`/`tier` directly (F55); falsify age/eligibility (F60).
- **⚑ Tell:** the field appears in a *response* body (the server round-trips the user
  object) → it may bind it on the way in too (mass assignment).

## 6. Client-trusted & hidden/readonly values ★

- **Where:** hidden `<input type=hidden>` fields, `disabled`/`readonly` inputs,
  values the UI renders but the user "can't change", pre-filled identifiers
  (`seller_id`, `owner`, `account`, `from`), and any value computed in JS and posted.
- **Try first:** change the hidden/readonly value and submit (`03` E43); change a
  value the server re-reads from the request instead of the session — price, role,
  `from`-account, recipient (E44); add a field the UI never shows (mass assignment,
  E45).
- **⚑ Tell:** a field marked `disabled` is *not sent* by the browser — but the server
  may still accept it if you add it manually.

## 7. State transitions & status fields

- **Where:** `status`, `state`, `step`, `stage`, `phase`, `next`, order/ticket/case
  status (`pending`→`paid`→`shipped`), `isPaid`, `isComplete`, `confirmed`.
- **Try first:** set the status directly (`03` D41 / E45) — flip `pending`→`paid`,
  `draft`→`published`, `unverified`→`verified`; replay a "mark complete"/"confirm"
  request (D37/C27); carry a pre-auth state into a post-auth step (flawed state
  machine, D41).

## 8. Numeric fields everywhere

Not just money — any integer/decimal the app does math or comparisons on.

- **Where:** quantities, amounts, counts, limits, page sizes, IDs used arithmetically,
  balances, durations, dates-as-numbers, array indices, retry counters.
- **Try first:** the full unconventional-input set — `-1`, `0`, `0.00001`, a huge
  value (overflow, `03` A4/A5), `MAX_INT`/`MAX_INT+1`, wrong type (string for int,
  array for scalar), and empty/missing (`03` E47/E48).

## 9. Time-based logic

- **Where:** trial/subscription expiry, coupon validity windows, "offer ends"
  countdowns, scheduled publishing, cooldowns/rate windows, timestamps the client
  supplies (`created_at`, `expires_at`, `valid_until`).
- **Try first:** supply or tamper a client-controlled timestamp to extend a trial or
  revive an expired coupon (B21); request before/after a window the server trusts the
  client to honor; reset a time-gated benefit by changing the stored date (trial reset,
  `03` F54); exploit a cooldown that resets on a client signal.

## 10. Limits, quotas, tiers & counters

- **Where:** free-tier quotas (API calls, seats, projects, messages), per-account send
  limits, withdrawal/transfer limits, invite counts, redemption caps, download/export
  caps, rate limits.
- **Try first:** reset the counter (trial/quota reset, `03` F56); exceed the limit with
  concurrent requests (→ `../race-conditions`); downgrade a tier but keep the higher
  limit (F55); abuse an invite/seat allocation (F57).

---

## Turning a surface into a target

For every surface you find, capture the **legitimate request and its correct result**
(the "expected" baseline — ideally from a clean run on your own account), and write the
**one assumption** you're about to falsify. That pairing — expected vs tampered — is
what makes the eventual bug unambiguous and quantifiable, and it's what the reporting
checklist in `07` demands: the **rule**, the **break**, and the **impact**. Feed the
whole inventory into the two-account / state-machine workflow in `08`.
