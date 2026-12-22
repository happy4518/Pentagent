# Business Logic Technique Catalog (60+)

The core of this skill. Each entry (`▸`) is a distinct logic-abuse technique with a
concrete abuse and when to use it. Grouped §A–§F by domain (pricing/quantity · coupons/
credits · currency/payment flow · workflow/state machine · trust-boundary/parameter ·
account/subscription). Foundation is PortSwigger
([logic flaws](https://portswigger.net/web-security/logic-flaws),
[examples](https://portswigger.net/web-security/logic-flaws/examples)); advanced entries
draw on OWASP WSTG Business Logic Testing, HackTricks, and e-commerce/payment bounty
writeups ([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).
Demonstrate every entry on **your own accounts / test cards**; prove the broken rule
without actually transacting real money or goods. Legend: `‹…›` placeholder · `▸`
technique · `⚑` gotcha · `★` high-signal.

> **Count check:** §A 13 · §B 11 · §C 9 · §D 9 · §E 10 · §F 9 = **61** distinct
> techniques. Pick by surface (`02`); many combine (overflow × race × coupon). TOCTOU/
> concurrency variants cross-reference `../race-conditions`; privilege variants
> cross-reference `../access-control`.

---

## §A — Pricing, quantity & total tampering

The commerce-math surface. The root cause for all of §A is the server trusting a
money/count value that originates on the client (`04` §client-trusted).

**▸ A1. Direct price-field tampering ★.** The item/line price is sent by the client and
not re-checked against the catalog. Lower it.
```
POST /cart/add    price=0.01   (was 1400.00)        → buy at your price
```
*When:* a `price`/`unit_price`/`amount` field rides in the add-to-cart or checkout body.

**▸ A2. Negative quantity ★.** Quantity feeds the total formula unvalidated; a negative
value subtracts from the total (or produces a negative charge → credit).
```
items=[{sku:EXPENSIVE,qty:1},{sku:CHEAP,qty:-5}]    → total drops by 5×CHEAP
qty=-10 on a single item                             → total goes negative (refund)
```
*When:* any `quantity`/`qty`/`count` with no `>0` server check. Highest-signal in carts.

**▸ A3. Decimal / fractional quantity.** Fractional qty miscalculates totals or rounds
to a lower charge while still fulfilling a whole item.
```
qty=0.1    → pay 1/10th for one unit        qty=0.9999 → rounds the charge down
```
*When:* quantity accepts decimals; pairs with rounding abuse (A6).

**▸ A4. Integer overflow on quantity ★.** A value beyond the backend integer range wraps
to a negative or near-zero total.
```
qty=2147483648   (>INT32_MAX)   → total wraps negative/zero depending on stack
qty=99999999999999999999         → overflow / truncation
```
*When:* backend uses fixed-width ints and doesn't cap quantity
([example](https://marxchryz.medium.com/price-manipulation-bypass-using-integer-overflow-method-36ff23ebe91d)).

**▸ A5. Integer overflow / underflow on price or total.** Same wrap, applied to the money
field — a huge price overflows to a tiny/negative charge.
```
price=99999999999999999999   → stored value wraps small/negative
```
*When:* price/amount is numeric and uncapped.

**▸ A6. Rounding / truncation abuse.** Exploit how the app rounds sub-unit amounts: many
tiny line items or fractional prices each round down to the app's favor — or yours.
```
10× items at 0.004 each   → each rounds to 0.00   → total 0.00 for 10 items
price=1.005 banker's-rounding edge cases
```
*When:* currency math uses floats or inconsistent rounding across steps.

**▸ A7. Unit confusion (cents vs major units) ★.** One component treats the amount as
cents, another as dollars; send the number in the interpretation that charges 100× less.
```
amount=100  interpreted as cents (=$1.00) where the item is "$100"
```
*When:* a payment gateway uses minor units but the app passes major units (or vice-versa).

**▸ A8. Client-supplied total/subtotal ★.** The server reads the final `total`/`subtotal`
from the request instead of recomputing it.
```
POST /order/create   subtotal=1400  total=1.00  shipping=0  tax=0
```
*When:* a "create order"/"payment intent" body carries the total; classic free-shopping bug.

**▸ A9. Shipping cost → 0 or negative.** Shipping is a client value; zero it or make it
negative to offset the subtotal.
```
shipping_cost=0        shipping=-50   → reduces grand total
```
*When:* shipping is posted rather than derived from a rate service.

**▸ A10. Tax/VAT → 0 or negative.** Same as A9 for the tax line.
```
tax=0     vat=-1000
```
*When:* tax is in the request body.

**▸ A11. Add-after-pay / cart mutation after price lock ★.** Price is captured at a step,
then the cart can still be modified before fulfilment — add expensive items after paying
the cheap total.
```
pay for [cheap cart] → then POST /cart/add expensive item before [ship] runs
```
*When:* no guard freezes the cart once payment succeeds (`01` state-machine guard).

**▸ A12. Line-item price override inside an array/JSON order.** Per-line `price` in a
structured order body is trusted even when the top-level total isn't.
```
items:[{sku:X,qty:1,price:0.01}]   → server sums the client's line prices
```
*When:* the order payload is a JSON array of line items with embedded prices.

**▸ A13. SKU/product swap after price calculation.** Price is computed for a cheap SKU,
then the product id is swapped to an expensive one before the order commits (second-order
price tamper).
```
step1: price-quote for sku=CHEAP → step2: confirm with sku=EXPENSIVE, same quoted price
```
*When:* the quote and the commit are separate requests keyed by a client-supplied price.

---

## §B — Discounts, coupons, credits & gift cards

Anything meant to be limited, earned, or single-use. Concurrency variants → `../race-conditions`.

**▸ B14. Coupon reuse (single-use replay) ★.** A one-time code is re-applied because
redemption isn't marked server-side (or is checked only in the UI).
```
apply coupon SAVE50 → remove → re-apply   /   replay the apply request N times
```
*When:* "apply coupon" is idempotent-unsafe or redemption state isn't persisted.

**▸ B15. Coupon stacking ★.** Multiple codes (or the same code twice) combine though only
one should apply — compounding discounts to ~0 or below.
```
apply SAVE50, then apply SAVE50AGAIN, then apply FREESHIP   → discounts sum
```
*When:* the app appends discounts without an "one coupon per order" check
([free-jacket writeup](https://infosecwriteups.com/how-i-bought-a-1400-jacket-for-free-using-a-business-logic-flaw-3b60b31252d0)).

**▸ B16. Negative discount / discount > total.** A discount larger than the subtotal (or a
negative-value code) yields a negative total → store credit or refund.
```
discount=200 on a 100 cart   → total -100 → credited
coupon value tampered: value=-50 (adds to total? or inverts?)
```
*When:* discount isn't clamped to `[0, subtotal]`.

**▸ B17. Apply discount after total is computed ★.** The "apply coupon" call and the
"place order" call disagree; apply the discount *after* the order total is locked, or
re-apply post-payment, so the discount double-counts.
```
place order at full price → then apply coupon → refund/credit issued for the difference
```
*When:* coupon application is a separate endpoint from order finalization.

**▸ B18. Threshold-then-remove (domain-specific) ★.** A discount earned at a cart
threshold survives after you remove the items that met it.
```
add items to exceed $1000 → apply "10% over $1000" → remove items → order < $1000 still 10% off
```
*When:* the threshold is checked at apply-time, not re-checked at checkout
([PortSwigger domain-specific](https://portswigger.net/web-security/logic-flaws/examples)).

**▸ B19. Currency swap on the discount.** Earn/compute the discount in one currency, apply
it against a cheaper-currency total (or vice-versa) so the discount over-credits.
```
discount computed as "50 USD" applied to a total re-labelled INR
```
*When:* discount and total currencies can diverge (combines with C25).

**▸ B20. Personal/birthday coupon farm.** A recurring personal coupon (birthday,
anniversary, loyalty-tier) is re-issued whenever the profile field changes — reset the
field repeatedly to mint coupons.
```
change DOB → receive birthday coupon → change DOB again → repeat
```
*When:* coupon issuance is driven by an editable profile attribute
([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).

**▸ B21. Expired/seasonal coupon reuse.** Old or out-of-window codes still validate because
expiry is enforced client-side or not at all.
```
apply last year's BLACKFRIDAY code out of season
```
*When:* validity window isn't checked server-side (time-based logic, `02` §9).

**▸ B22. Coupon code brute / enumeration.** Short or patterned codes are guessable; brute a
valid high-value code.
```
Intruder over SAVE{00..99}, GIFT-{AAAA..ZZZZ}, sequential batch IDs
```
*When:* codes are low-entropy and lack rate limiting (→ `../auth` rate-limit notes).

**▸ B23. Gift-card balance abuse ★.** Tamper the applied gift-card amount, reuse a card,
brute card numbers, or exploit apply/refund asymmetry to inflate balance.
```
gift_card_amount=99999  /  re-apply the same card code  /  brute short card numbers
redeem card → cancel order → balance refunded to account AND card still valid
```
*When:* gift-card redemption isn't atomic or balance isn't server-authoritative.

**▸ B24. Loyalty / points / cashback farming.** A buy→earn→refund loop (or self-dealing)
mints points/cashback faster than value leaves — classic "infinite money" shape.
```
buy with points-earning → refund the purchase → keep the earned points → repeat
earn cashback on a payment then reverse the payment
```
*When:* points are credited before/independently of the purchase settling
(PortSwigger "infinite money" lab pattern).

---

## §C — Currency & payment-flow abuse

**▸ C25. Currency-code swap (pay in a weaker currency) ★.** Change the currency code but
keep the numeric amount; the gateway charges the same number in a cheaper currency.
```
currency=USD → currency=INR, amount unchanged   → "100" charged as ~$1.10
```
*When:* the amount isn't re-converted/re-validated when currency changes
([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).

**▸ C26. Payment-step skip / forced-browse to confirm ★.** Jump straight to the
order-confirmation / fulfilment endpoint without completing payment.
```
POST /order/confirm?id=‹order›   (skipping /payment)   → order marked paid/shipped
```
*When:* confirmation doesn't verify a successful payment transition (`01` state machine).

**▸ C27. Replay payment confirmation / success callback ★.** Re-send the gateway's
success callback / return-URL, or a client "payment ok" signal, to mark unpaid orders paid.
```
replay GET /payment/callback?status=success&order=‹new-unpaid-order›
```
*When:* the callback is trusted without server-to-server verification of the charge.

**▸ C28. Partial payment accepted as full.** Pay a fraction (or a decoupled amount) and the
order still completes because the paid amount isn't reconciled to the order total.
```
order total 1400 → create payment intent amount=1 → order fulfils
```
*When:* order status flips on "a payment exists", not "the correct amount settled".

**▸ C29. Refund greater than amount paid ★.** Request a refund exceeding the original
charge, or refund the same order twice.
```
POST /refund   order=‹x›  amount=9999   (paid 100)        → net gain
refund the same order id twice
```
*When:* refund amount is client-supplied or not clamped to the settled amount.

**▸ C30. Refund/chargeback race (TOCTOU).** Fire refund and a second action (re-use,
re-order, withdraw) concurrently so both see the pre-refund balance.
```
parallel: POST /refund  +  POST /checkout using the same credit  → `../race-conditions`
```
*When:* balance checks and mutations aren't atomic. **See `../race-conditions`.**

**▸ C31. Test-card acceptance in production.** The payment provider's published test card
numbers are accepted on the live endpoint, so orders complete without a real charge.
```
card=4242 4242 4242 4242 (Stripe test) / Adyen / 2Checkout test PANs on prod checkout
```
*When:* test mode keys leak into prod, or the integration doesn't gate test PANs
([Intigriti](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce)).

**▸ C32. Payment amount mismatch (client amount < server order).** The amount charged is
read from the client and is lower than the order's true total.
```
order=1400 but POST /charge amount=1   → charge succeeds, order fulfilled
```
*When:* charge amount and order total are not reconciled server-side (overlaps A8/C28).

**▸ C33. Order mutation after submit/ship.** Modify or cancel an order after it has
transitioned past the point where changes should be frozen (change address to yours,
cancel-but-keep-goods, change items post-payment).
```
PATCH /order/‹x› after status=shipped  → change shipping address / items
```
*When:* post-submit transitions lack a state guard (combines with A11/C33).

---

## §D — Workflow & state-machine abuse

Falsify the assumption that steps happen once, in order, by the right identity.

**▸ D34. Step skipping (forced browse to a later step) ★.** Request a downstream step's
endpoint directly, bypassing the gating step.
```
skip /verify-email → GET /dashboard ;  skip /2fa → POST /account/settings
skip /payment → POST /order/confirm
```
*When:* downstream steps don't re-check that prerequisites completed
([PortSwigger "insufficient workflow validation"](https://portswigger.net/web-security/logic-flaws/examples)).

**▸ D35. Out-of-order requests.** Replay the captured steps in a different order; the app
mis-tracks state and grants an end-state it shouldn't.
```
run [payment] before [address], or [confirm] before [payment]
```
*When:* state is implied by "last request seen" rather than a validated transition.

**▸ D36. Step repetition (repeat a one-time action) ★.** Re-send a step meant to run once
to double its effect — credit twice, apply twice, grant twice.
```
replay POST /apply-signup-bonus    /    re-POST /claim-reward
```
*When:* the action isn't idempotent and lacks a "already done" guard (overlaps B14/B24).

**▸ D37. Return to an earlier step after completion.** After finishing a flow, re-enter a
prior step to re-trigger a benefit or re-open a frozen state.
```
after [confirm], re-POST [cart] or [discount]   → re-price a completed order
```
*When:* completion doesn't lock earlier transitions.

**▸ D38. Omit a mandatory parameter to skip a check ★.** Removing a parameter (not just
blanking it) routes execution down a branch that skips validation.
```
drop `currentPassword` on change-password  →  server skips the verify branch
drop `otp`  →  server treats 2FA as not required
```
*When:* presence-vs-absence of a field selects the code path
([PortSwigger](https://portswigger.net/web-security/logic-flaws/examples)). Delete the whole
`name=value` pair, not just the value.

**▸ D39. Omit an entire step's request.** Skip a whole request in the sequence (e.g. the
"validate" call between "enter" and "commit").
```
never send POST /checkout/validate ; go straight enter → commit
```
*When:* the skipped request is the only place a rule is enforced.

**▸ D40. Weak isolation on a dual-use endpoint ★.** One endpoint serves two flows (e.g.
self-service vs admin, or change-mine vs change-any) and doesn't isolate them; drive it
in the privileged mode.
```
POST /account/role  used by both onboarding and admin → set your own role
change-email endpoint reused for "any user" when a second param is added
```
*When:* a shared handler relaxes checks for one caller type
([PortSwigger "weak isolation on dual-use endpoint"](https://portswigger.net/web-security/logic-flaws/examples); → `../access-control`).

**▸ D41. Flawed state machine (carry pre-auth state forward) ★.** A state granted before a
check (e.g. a role/selection made pre-authentication) persists into a post-check context.
```
choose role=admin at step1 (pre-verify) → verification doesn't reset it → stays admin
```
*When:* the server stores a client-chosen state early and trusts it later
([PortSwigger "authentication bypass via flawed state machine"](https://portswigger.net/web-security/logic-flaws/examples); → `../auth`).

**▸ D42. Approval / verification workflow bypass.** Reach the "approved"/"verified"/
"published" end-state without the approval transition (self-approve, skip reviewer,
forced-browse to publish).
```
POST /document/publish directly   /   set status=approved   /   approve your own request
```
*When:* the approving transition isn't bound to an authorized actor or prior state.

---

## §E — Trust-boundary & parameter tampering

The server trusts a value it should own. Overlaps `../access-control` (privilege) and
`../idor` (object).

**▸ E43. Hidden / readonly field tampering ★.** Change an `<input type=hidden>`,
`disabled`, or `readonly` value the UI never lets the user edit.
```
hidden price / seller_id / is_free / max_discount  → edit in the proxy and submit
```
*When:* the server trusts a field just because the UI made it uneditable.

**▸ E44. Server re-reads a client-trusted value ★.** A value that should come from the
session (price, role, `from`-account, `owner`, recipient, tenant) is instead read from the
request.
```
transfer: from=‹victim-acct›  /  order: owner=‹me›  /  price from request not catalog
```
*When:* the handler reads identity/money/ownership from the body instead of the session.

**▸ E45. Mass-assignment of logic flags ★.** Add privileged/state keys to a create/update
body that the server binds blindly.
```json
{ "isPaid":true, "isPremium":true, "verified":true, "approved":true,
  "status":"active", "role":"admin", "balance":999999, "plan":"enterprise" }
```
*When:* the ORM auto-binds request fields to the model. **See `../access-control` §mass-assignment.**

**▸ E46. Encryption / signing oracle ★.** User-controllable input is encrypted (or signed)
and returned; feed arbitrary plaintext through it, then submit the resulting ciphertext/
token where the app expects the same algorithm+key.
```
"remember me" encrypts your username → make it encrypt `admin` → paste into the auth cookie
error field decrypts/encrypts with the session key → forge a valid signed value
```
*When:* the same key/algorithm is reused across a readable oracle and a trusted input
([PortSwigger "authentication bypass via encryption oracle"](https://portswigger.net/web-security/logic-flaws/examples)).

**▸ E47. Flawed assumption about mandatory input (drop the field).** The app assumes a
required value is always present; omitting it yields `null`/default that bypasses a check
(distinct from D38's path-selection: here the *value* defaults dangerously).
```
drop `amount` → defaults to 0 → free ; drop `role` → defaults to a trusted value
```
*When:* a missing field defaults to a permissive value server-side.

**▸ E48. Unconventional-input injection into logic.** Feed negative, zero, overlong,
huge, wrong-type, or empty values to money/eligibility/limit logic.
```
amount=-1000 on a transfer → funds move the wrong way (victim → attacker)
overlong string, {} for a scalar, [] for a string, true for a number
```
*When:* input isn't range/type-checked before it drives a decision
([PortSwigger funds-transfer `amount=-1000`](https://portswigger.net/web-security/logic-flaws/examples)).

**▸ E49. Email-parser discrepancy ★.** One component validates the domain of an address,
another parses a different domain out of it — register on a restricted domain to reach
gated functionality.
```
attacker@evil.test(@target.com)  /  encoded/quoted local parts, Unicode, comments
"Splitting the Email Atom" style: validator sees evil.test, mailer sees target.com
```
*When:* email validation and email routing use different parsers
([PortSwigger](https://portswigger.net/web-security/logic-flaws/examples), Gareth Heyes whitepaper). → `../auth`.

**▸ E50. Replay of a signed/successful operation ★.** Reuse a signed receipt, success
token, JWT, HMAC'd value, or idempotency key across contexts or multiple times.
```
replay a signed `payment=ok` token for a new order  /  reuse a one-time signed link
```
*When:* a signed artifact lacks binding to a single operation/nonce/expiry (overlaps C27).

**▸ E51. TOCTOU on balance/limit.** Read-then-act gap lets a check pass against stale
state. Full treatment in `../race-conditions`.
```
check balance ≥ price (passes) → two concurrent spends both proceed
```
*When:* check and debit aren't atomic. **See `../race-conditions`.**

**▸ E52. Concurrent-request limit bypass.** Fire the capped action in a single burst so all
requests pass the "under limit" check before any increments the counter.
```
20 parallel POST /redeem of a 1-use reward   → all succeed
```
*When:* the limit counter isn't locked/atomic. **See `../race-conditions`.**

---

## §F — Account, subscription & eligibility abuse

**▸ F53. Referral self-abuse ★.** Refer yourself (second account / alias) to collect both
referrer and referee rewards; loop for free credit.
```
create account B via A's referral link (email alias/disposable) → both rewarded → repeat
```
*When:* referral rewards aren't deduped by device/payment/identity, or pay before a real
purchase ([ReferralCandy](https://referralcandy.com/blog/referral-fraud)).

**▸ F54. Trial reset / stacking via email alias ★.** Restart a free trial (or stack many)
using `+alias`, dot-tricks, or disposable addresses the app treats as distinct identities.
```
you+1@gmail, you+2@gmail, y.o.u@gmail → each a "new" trial on the same inbox
```
*When:* trial eligibility keys on email string, not a normalized identity/payment method.

**▸ F55. Subscription downgrade-but-keep-features ★.** Downgrade/cancel the paid plan while
retaining premium entitlements because feature flags aren't re-derived on plan change.
```
set plan=free but entitlements/features[] unchanged  /  cancel but `isPremium` stays true
```
*When:* features are stored as flags set at upgrade and not recomputed on downgrade.

**▸ F56. Free-tier / quota reset.** Reset a usage counter (API calls, messages, exports,
seats) via a client signal, re-provision, or state reset.
```
delete+recreate resource to reset quota  /  flip a client `usage` field  /  new workspace
```
*When:* the quota counter is resettable by an action the user controls.

**▸ F57. Invite / seat abuse.** Mint more invites/seats than allowed, or self-invite to
gain seats/credits.
```
replay POST /invite beyond the cap  /  invite your own alias for a seat bonus
```
*When:* invite/seat counts aren't server-enforced or are resettable (overlaps D36/F53).

**▸ F58. Verification / approval bypass at signup ★.** Set `verified`/`approved`/`active`
true during registration, or skip the verify step, to activate without the gate.
```
POST /register { ..., "verified":true }   /   forced-browse past /verify-email (D34)
```
*When:* the verification flag is client-settable or the step isn't enforced (overlaps E45/D34).

**▸ F59. Role self-grant at signup ★.** Include a privileged `role`/`group`/`account_type`
in the registration body.
```
POST /register { ..., "role":"admin", "account_type":"staff" }
```
*When:* registration mass-assigns the role. **See `../access-control`.**

**▸ F60. Age / eligibility bypass.** Falsify a client-supplied age, region, KYC, or
eligibility attribute to access gated goods/features/pricing.
```
dob=1900-01-01  /  region=‹eligible›  /  student=true for student pricing
```
*When:* eligibility is self-asserted and not verified against an authority.

**▸ F61. Pre-account-takeover (register before victim).** Register an account on the
victim's email (unverified) so that when they later sign up / SSO-link, you retain access.
```
register victim@corp (no verify required) → victim later joins via SSO → shared/hijacked acct
```
*When:* accounts activate before verification or merge an SSO identity into a pre-made one. → `../auth`.

---

## Choosing fast

- Money/count field the client sends? → §A (and §C for currency/flow).
- Coupon/credit/gift-card/points/limit? → §B (concurrency → `../race-conditions`).
- Multi-step flow? → §D (skip/repeat/reorder/omit), then `01` state machine.
- A value the server should own (price/role/owner/flag)? → §E (privilege → `../access-control`).
- Trial/subscription/referral/quota/eligibility? → §F.
- Confirmed? → quantify and report rule + break + impact (`07`).
