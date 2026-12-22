# E-commerce & Payment Playbook

The commerce flow is the densest logic-flaw surface on the web: a cart, a price, a
discount, a currency, a payment, and a fulfilment, each a separate request, each resting
on an assumption the next step rarely re-checks. This file walks the whole purchase
pipeline and the money sub-systems around it, mapping each to the catalog techniques.
Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha. Technique IDs point to `03`.

> **Safety.** Prove every bug on **your own account** with the provider's **test cards**
> and **test mode** where possible. Stop at the request that *would* ship free/underpriced
> goods or credit a balance — do not actually receive goods, drain a real balance, or
> issue a real refund. Quantify the loss; don't realize it (`07`).

---

## The purchase pipeline (and where each step breaks)

```
[add to cart] → [update cart] → [apply coupon] → [checkout] → [address]
   → [shipping] → [tax] → [payment intent] → [charge] → [confirm] → [fulfil/ship]
```

Capture a clean run of all of it, logged in, as your baseline. Then attack each joint.

### 1. Cart: price & quantity tampering ★

The add/update-cart and checkout bodies almost always carry money/count the server may
trust.

- **Price field** (`03` A1): `price=0.01` on an expensive item; `items[].price=0.01` in a
  JSON order (A12). Tells you the server re-reads price from the request.
- **Quantity** (A2/A3/A4): `qty=-5` to subtract from the total; `qty=0.1` fractional;
  `qty=2147483648` to overflow. Negative qty on a second line item cancels out an
  expensive first line.
- **Totals** (A8): some "create order" calls accept `subtotal`/`total` directly — send a
  small total with a large cart.
- **Shipping/tax** (A9/A10): `shipping_cost=0`/negative, `tax=0`/negative.

**Test loop:** add item → intercept checkout → lower one money/count field at a time →
confirm the order total reflects *your* value → stop before fulfilment. ⚑ Re-read the
order from the server after submitting; some apps accept the tampered value at submit but
re-price on fetch (no bug) — the bug is when the *charged/fulfilled* amount is yours.

### 2. Add-after-pay & cart mutation after lock ★

The price is captured at a step but the cart isn't frozen (`03` A11/C33).

- Pay for a cheap cart, then `POST /cart/add` an expensive item before `[ship]` runs.
- Change a line item's SKU to a pricier one after the quote (A13).
- Modify/cancel the order after it's "submitted"/"shipped" to change address or items (C33).

**Tell:** the cart and the order are separate objects and the order references a *cart id*
that stays mutable after payment.

### 3. Coupons, discounts & the apply/finalize split ★

See `03` §B in full. The structural bug is that **"apply coupon" and "place order" are
different requests** that can disagree:

- **Reuse** (B14): apply → remove → re-apply, or replay the apply request N times.
- **Stacking** (B15): apply several codes; they sum instead of being exclusive.
- **Over-total / negative** (B16): discount > subtotal → negative total → store credit.
- **Apply-after-total** (B17): finalize at full price, then apply the coupon → a refund/
  credit for the difference is issued.
- **Threshold-then-remove** (B18): earn "10% over $1000", then remove items; the discount
  persists ([PortSwigger domain-specific](https://portswigger.net/web-security/logic-flaws/examples)).
- **Concurrent** redemption of a one-use code → `../race-conditions`.

### 4. Currency manipulation ★

`03` C25: change `currency`/`currency_code` while keeping the numeric `amount`. A "100 USD"
item charged as "100 INR" costs ~$1.10
([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).
Also: currency mismatch between the order and the charge, and discount-vs-total currency
divergence (B19). ⚑ Check both the *displayed* currency and the currency the gateway
actually settles in — the bug is when they differ in your favor.

### 5. Payment-step bypass & confirmation replay ★

The payment→confirm→fulfil transitions are the highest-impact joints (`03` §C):

- **Skip payment** (C26): forced-browse `POST /order/confirm?id=‹order›` without paying.
- **Replay the success callback** (C27): re-send the gateway return/callback
  (`?status=success&order=‹new›`) to mark an unpaid order paid. The fix is server-to-server
  verification; the bug is trusting the client-returned status.
- **Partial payment as full** (C28) / **amount mismatch** (C32): order flips to "paid" on
  "a payment exists" rather than "the correct amount settled". Create a payment intent for
  `amount=1` against a `1400` order.
- **Signed-receipt replay** (E50): reuse a signed `payment=ok` token across orders.

**Test:** map which request actually flips the order to paid/fulfilled, then try to reach
that state without a real, correct, fresh charge.

### 6. Test cards & gateway test mode

`03` C31: fingerprint the payment provider from the embedded form / JS (Stripe, Adyen,
Braintree, 2Checkout, Razorpay) and try its **published test PANs** (e.g. Stripe
`4242 4242 4242 4242`) on the production checkout. If accepted, orders complete without a
real charge — usually a leaked test key or missing test-PAN gate
([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).
⚑ Also check for a `livemode:false` / test publishable key in the client.

### 7. Refund & chargeback abuse ★

`03` C29/C30:

- **Refund > paid**: `POST /refund amount=9999` on a `100` order, or refund the same order
  twice — if the refund amount is client-supplied or unclamped, net gain.
- **Refund race** (C30): fire refund + a reuse of the credit concurrently so both see the
  pre-refund state → `../race-conditions`.
- **Return-but-keep**: policies that credit on "return initiated" before the goods arrive
  back — initiate, get credited, cancel the return.

### 8. Partial payment / installment logic

Installment or deposit flows assume the remaining balance is collected before fulfilment.
Test: pay the deposit, forced-browse to fulfilment (C26/C28); or tamper the installment
`amount`/`count` so the schedule under-collects.

### 9. Loyalty, points & cashback farming ★

`03` B24, the "infinite money" shape: find a loop that mints value faster than it leaves.

- **Buy → earn points → refund → keep points** (points credited before settlement).
- **Earn cashback on a payment, then reverse the payment** while the cashback stays.
- **Self-dealing**: pay yourself (buyer/seller both you) to farm transaction-based rewards.
- **Points valuation mismatch**: redeem points for more value than they cost to earn.

**Quantify:** express the per-loop net gain and the loop rate (the report needs the
*rate* of value extraction).

### 10. Gift-card abuse ★

`03` B23:

- Tamper the applied `gift_card_amount` / balance (client-trusted, E43/E44).
- Reuse the same card code across orders (reuse, B14 analog).
- Brute short/sequential card numbers (B22) — gift cards are often low-entropy.
- Apply/refund asymmetry: redeem a card to an order, cancel the order, balance refunds to
  the account while the card stays valid (double-spend).

### 11. Order-ownership & recipient tampering

`03` E44 / → `../idor`: `owner`/`buyer`/`recipient`/`address_id`/`account` read from the
request — ship to yourself on someone else's order, or attribute your order's charge to
another account. Confirm the action lands on the tampered identity.

---

## E-commerce quick hit-list (run on every store)

```
□ price field in cart/checkout            → lower / zero / negative            [A1/A2]
□ quantity                                → negative / decimal / overflow      [A2–A5]
□ client total/subtotal/shipping/tax      → send your own                      [A8–A10]
□ add-after-pay / mutate cart post-pay    → freeze check missing?              [A11/C33]
□ coupon reuse / stack / over-total       → apply/finalize disagree?           [B14–B17]
□ threshold-then-remove discount          → survives cart change?              [B18]
□ currency swap                           → charged in weaker currency?        [C25]
□ skip payment / replay success callback  → order paid without charge?         [C26/C27]
□ partial/mismatch amount                 → fulfils on "a payment"?            [C28/C32]
□ provider test cards on prod             → test PAN accepted?                 [C31]
□ refund > paid / double refund / race    → net gain?                          [C29/C30]
□ loyalty/points/cashback loop            → mints value?                       [B24]
□ gift-card amount/reuse/brute/double     → balance not server-authoritative?  [B23]
□ concurrent coupon/credit/limit          → `../race-conditions`               [E52]
```

> Every "it worked" here must be proven on your own account/test cards and stopped before
> real goods ship or a real balance moves. Report the **rule** (how pricing/payment is
> meant to work), the **break** (the exact tampered request + the wrong end-state), and the
> **quantified impact** (`07`).
