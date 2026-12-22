---
name: business-logic
description: >-
  Deep reference for finding and exploiting business logic / application logic
  flaws in web apps and APIs during authorized testing. Covers every major
  category (excessive trust in client-side controls, failing to handle
  unconventional input, flawed assumptions about user behavior, domain-specific
  flaws, encryption/signing oracles, email-parser discrepancies, multi-step
  workflow & state-machine abuse) and every surface (pricing/quantity/currency,
  discounts/coupons/gift-cards/loyalty, checkout & payment flow, multi-step
  wizards, roles/limits/quotas, numeric & hidden/readonly fields, time-based
  logic). Includes a catalog of 60+ distinct techniques (price & total
  tampering, negative/decimal quantity, integer overflow/underflow,
  rounding/unit confusion, coupon reuse/stacking/negative, step-skipping,
  out-of-order & replayed requests, mass-assignment of logic flags, server-
  trusted field tampering, encryption-oracle abuse, TOCTOU/concurrency), the
  e-commerce & payment playbook (add-after-pay, payment-step bypass, refund >
  paid, partial payment, currency swap, test-card acceptance, loyalty/gift-card
  abuse), account & subscription abuse (referral self-abuse, trial reset via
  email alias, tier/quota bypass, verification/role-grant at signup), financial
  impact quantification and the reporting checklist (demonstrate the rule + the
  break + the impact), and the two-account + state-machine-mapping methodology
  with Burp Repeater/Intruder/match-replace. Overlaps `../race-conditions`
  (TOCTOU/limit bypass), `../access-control` (mass assignment, step-skip authz),
  `../idor`, and `../auth`. Use for logic-flaw hunting, price/coupon/workflow
  abuse, triage, and writeups on in-scope / lab / CTF targets.
---

# Business Logic Vulnerabilities

Business logic flaws are defects in the **design and implementation of an
application's rules** that let an attacker use entirely *legitimate*
functionality to cause unintended behavior
([PortSwigger](https://portswigger.net/web-security/logic-flaws)). Nothing is
"injected" and nothing is malformed in the classic sense: every request is well
formed and every value is syntactically valid. The bug is that the application
**trusted an assumption that the attacker controls** — that the price arrives
unchanged, that steps run in order, that a quantity is positive, that a coupon is
used once, that the client won't send a field the UI hides. Finding them is 20%
tooling and 80% *understanding the business* and then challenging every assumption
baked into it.

This is why scanners miss them. There is no payload signature, no error oracle, no
reflected canary — only a workflow that ends in the wrong state. A scanner does not
know that a bank transfer shouldn't accept a negative amount, that a 10% discount
shouldn't survive emptying the cart, or that "verified: true" shouldn't be settable
at signup. **You** supply the domain model; the tool only moves the bytes.

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Logic testing manipulates money, orders, accounts and
> limits by design — prove it with **your own test accounts and your own test
> payment instruments**, stop at the minimum that demonstrates the broken rule, and
> **never actually transact real money/goods or touch another user's data/balance**
> to "prove" severity. Describe the reachable blast radius instead of exercising it.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- tamper a **price, total, quantity, shipping, tax, or currency** the server trusts,
- abuse **discounts/coupons/gift-cards/loyalty** (reuse, stack, negative, farm),
- **skip, repeat, reorder, or replay** steps in a multi-step workflow or payment flow,
- **mass-assign a logic flag** (`isPaid`, `isPremium`, `verified`, `role`) the UI hides,
- feed **unconventional input** (negative, huge → overflow, decimal, wrong type, empty),
- bypass a **limit / quota / tier / eligibility / approval** check,
- abuse an **encryption/signing oracle** or **email-parser discrepancy**,
- abuse **referral / trial / subscription** logic (self-refer, reset, downgrade-keep),
- turn any of the above into quantified **financial loss or privilege** for a report.

For pure **object access** (`?id=124` → another user's invoice) go to **`../idor`**;
for **reaching a function/role you shouldn't** go to **`../access-control`**; for
**pure timing/concurrency** (redeem a voucher N times in one burst) go to
**`../race-conditions`** — this skill cross-references all three where logic overlaps.

## The one mental model — rule → assumption → break

```
Every business rule rests on an implicit ASSUMPTION the server did not re-verify:
   "the price is the one we sent"      → client re-sends a different price
   "quantity is a positive integer"    → negative / decimal / overflow value
   "steps happen in order"             → forced-browse straight to the last step
   "this coupon is used once"          → replay it / fire it concurrently
   "only the UI can set this field"    → send the hidden/readonly/extra field
   "the amount is in USD"              → switch the currency code, keep the number
   "a verified user stays trusted"     → carry an early-granted state into a later one

FIND THE ASSUMPTION  →  CONTROL THE INPUT IT TRUSTS  →  DRIVE THE APP INTO A STATE
                                                         IT WAS NEVER MEANT TO REACH
```

You are not breaking the parser; you are **breaking the designer's expectations.**
For every state-changing request, ask: *what did the developer assume about this
value, this order, this identity, or this count — and what happens if I make that
assumption false?*

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-methodology.md` | What logic flaws are, why scanners miss them, the assumption-challenging mindset, mapping business rules & state machines, surfacing implicit assumptions |
| `references/02-detection-surfaces.md` | Where to look: multi-step workflows, pricing/quantity/currency, discounts/coupons, roles/limits/quotas, client-trusted values, state transitions, numeric & hidden fields, time-based logic |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-common-flaw-patterns.md` | The recurring root-cause patterns: negative/overflow numbers, price/total tampering, client-trusted values, currency/rounding/unit confusion, coupon abuse, step-skip, out-of-order/replay, server-trusted field tamper, mass-assignment of flags, encryption oracle, TOCTOU, hidden/readonly trust |
| `references/05-ecommerce-and-payment.md` | Cart/price/quantity/shipping/tax tampering, add-after-pay, payment-step bypass, currency manipulation, refund/chargeback abuse, partial payment, loyalty/points/cashback, gift-card abuse, test cards |
| `references/06-account-and-subscription.md` | Referral self-abuse, trial reset/stacking, subscription tier bypass, free-tier/quota abuse, invite/seat abuse, verification/approval bypass, role self-grant at signup, eligibility/age bypass |
| `references/07-exploitation-and-impact.md` | Financial-loss quantification, privilege/limit bypass impact, severity framing, and the reporting checklist (rule + break + impact) |
| `references/08-methodology-and-tools.md` | Two-account testing, state-machine mapping, Burp Repeater/Intruder/match-replace workflow, param-diffing, where logic bugs hide at scale |

## Fast triage decision tree

1. **Does this request change money, state, an account, or a count?** If no, it's
   rarely a logic target — move on. If yes, continue.
2. **What does the server assume about each field?** For every parameter — price,
   quantity, total, currency, coupon, id, role, flag, step token — ask whether the
   server *re-derives* it or *trusts what you sent*. Tamper the trusted ones (`04` §
   client-trusted values).
3. **Is it part of a multi-step flow?** Map the state machine (`01`). Then try to
   **skip** a step, **repeat** it, **reorder** it, **replay** it, or **drop a
   mandatory parameter/request** (`03` §D).
4. **Is it numeric?** Try **negative**, **zero**, **decimal/fraction**, **huge**
   (integer overflow), **wrong type**, and **empty** (`03` §A/§E, `04`).
5. **Is there a coupon/discount/credit/limit/quota?** Try **reuse**, **stack**,
   **negative**, **apply-after-total**, **threshold-then-remove**, and **concurrent**
   (`03` §B, → `../race-conditions`).
6. **Confirmed a broken rule?** Quantify the loss, demonstrate on your own
   accounts/test cards, and document rule + break + impact (`07`).

## Core principles that save requests

- **Challenge every assumption.** The vulnerability is always a trusted assumption
  the server never re-checked. List them per endpoint; attack them one at a time.
- **The client is the attacker.** Anything the browser sends — price, total,
  quantity, currency, hidden field, readonly field, step token, JWT claim — is
  attacker-controlled. If a value the server *needs to be correct* comes from the
  client, that is the bug ([PortSwigger](https://portswigger.net/web-security/logic-flaws/examples)).
- **Server-side re-derivation is the only real control.** Client-side validation is
  a UX hint; bypass it with a proxy and test the server directly.
- **Unconventional input is the probe.** Negative, zero, decimal, overlong, huge,
  empty, wrong-type, and *missing* values reach code paths the designer never
  considered — the whole class of "failing to handle unconventional input."
- **Order is a security control nobody enforces.** Multi-step flows assume sequence;
  forced browsing, replay, and omission break that assumption cheaply.
- **Two accounts beat one.** A legitimate "expected" run (what *should* happen) next
  to your tampered run (what *did*) turns a maybe into a provable, quantified bug.
- **Think like the business, not the parser.** Know the domain — margins, limits,
  tiers, eligibility — and the illegal end-states become obvious.

## Impact ladder (what to aim for in a report)

`change a value the server should own` → **buy below price / for free** (price,
quantity, discount, currency) → **extract value** (refund > paid, infinite
coupon/credit/points, gift-card balance, loyalty farm) → **bypass a paid tier /
limit / quota** (premium features free, quota reset, trial stacking) → **bypass a
security/eligibility control** (verification, approval, age, 2FA step, workflow
gate) → **privilege / account escalation** (mass-assign `role`/`isAdmin`, role
self-grant at signup, pre-account-takeover) → **direct financial theft / fraud at
scale** (transfer negative amounts, cross-account value movement). Always report the
**highest demonstrated** rung, with the business rule stated, the break shown, and
the loss quantified.

> Keep every demonstration on your own accounts and your own test payment
> instruments. Prove the broken rule up to — but not through — the irreversible
> real-world effect: show the 200 that would ship the free goods, or the balance
> that *would* be credited, rather than actually receiving money/goods or draining a
> real balance. Quantify the blast radius; don't exercise it.
