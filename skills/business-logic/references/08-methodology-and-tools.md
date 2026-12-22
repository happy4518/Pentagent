# Methodology & Tooling

A repeatable workflow for hunting business-logic flaws, plus the small toolset that
actually helps (logic testing is manual by nature — the tools move and compare bytes; the
reasoning is yours). The whole discipline reduces to one loop: **map the rule and its
state machine → write the assumption → baseline the legitimate run → falsify one
assumption → observe the illegal end-state → quantify.** Everything below makes that loop
cheap and reproducible. Includes a copy-paste tampering cheat-sheet. Legend: `‹…›`
placeholder · `★` high-signal · `⚑` gotcha. Technique IDs point to `03`.

---

## The accounts you need (set up first) ★

Logic bugs are *proven by contrast*, so provision up front:

- **Two normal users, A and B** (same tier) — for ownership/recipient/referral tests and a
  clean "expected" baseline.
- **One of each tier** (free + paid, user + admin/staff, buyer + seller) — diff their
  requests to find the logic levers (`plan`, `tier`, `isPremium`, `role`, `price`).
- **Email aliases for one inbox** (`you+1@`, dot-tricks, a catch-all domain) — for trial/
  referral/quota-reset tests (`06`).
- **Provider test cards / test mode** — Stripe `4242…`, Adyen/Braintree test PANs — so you
  can drive the payment flow without a real charge.

⚑ Everything stays on accounts and instruments **you** control; never involve a real user,
real goods, or a real balance (`07`).

---

## End-to-end workflow

### 1. Map the business & the state machine (`01`)
- Proxy the whole app through **Burp** (or Caido/ZAP). Walk every money/account/workflow
  feature logged in, as each account type; let proxy history build per identity.
- For each state-changing feature, write the **rule inventory** (inputs → rule → money/
  state effect) and note **where each trusted value originates** (catalog/session vs
  *client* — the client ones are targets).
- Draw the **state machine** for every multi-step flow from a captured clean run, and
  annotate the guard each transition *should* enforce (`01` §4).

### 2. Write the assumptions
- For each rule/transition, list the implicit assumptions (price unchanged, qty positive,
  steps in order, coupon once, currency fixed, field server-owned). Each is a test (`01` §3).

### 3. Baseline the legitimate run ★
- Capture the correct request **and response** for the clean path — this is your success
  oracle and your "expected" half of the two-run evidence (`07`).

### 4. Falsify one assumption at a time
- Use the cheat-sheet below + catalog (`03`). Change exactly one value / order / count /
  identity / presence per request so a success is unambiguous.
- Value tampers → Burp **Repeater** (+ **Match & Replace** to auto-rewrite a field across
  all traffic). Numeric sweeps → **Intruder** (negative, zero, decimal, overflow, boundary
  lists). Sequence tampers → replay captured steps in Repeater in a new order / with a step
  or field removed.

### 5. Observe the end-state
- Did the app reach an illegal state (wrong price/balance/role/access/count)? Re-read the
  object from the server to confirm the tampered value **stuck** (not just echoed), and that
  the *charged/fulfilled/granted* result is the wrong one.
- ⚑ A tampered value accepted at submit but re-derived on fetch is **not** a bug — the bug
  is when the final effect uses your value.

### 6. Quantify & document
- Highest rung on the ladder, loss quantified, demonstrated safely on your own accounts,
  two-run evidence, rule + break + impact (`07` checklist).

---

## Two-account / two-run testing ★

The signature method for this class:

- **Expected vs tampered:** run the feature legitimately (account A) and tamper it (account
  A again, or B) — the two responses side by side are the proof.
- **Role diff:** capture the same action as a low tier and a high tier; the field that
  differs is the one to forge on the low tier (`plan`, `isPremium`, `price`, `role`).
- **Owner/recipient:** act as A on B's object (ownership/recipient tamper, `03` E44 → `../idor`).
- **Automate the replay:** Burp **Autorize** / **Auth Analyzer** replay traffic under a
  second identity — primarily access-control tools (`../access-control`), but they surface
  "A could do B's action" logic breaks too.

---

## State-machine mapping ★

For multi-step bugs, the map *is* the method:

1. Capture the clean sequence (every request, in order) in Repeater, numbered.
2. For each transition, ask the four questions: can I **skip** to a later step (D34)?
   **repeat** this step (D36)? run steps **out of order** (D35)? **return** to an earlier
   step after completion (D37)? And can I **omit** a mandatory field (D38) or a whole
   request (D39)?
3. Re-fire the sequence with exactly one of those mutations and watch for an end-state the
   guards should have prevented.

---

## Tools

### Proxies / manual (the workhorses)
- **Burp Suite** — **Repeater** (the primary logic tool: resend, edit, reorder),
  **Intruder** / **Turbo Intruder** (numeric/boundary/coupon-brute sweeps and concurrency),
  **Match & Replace** (auto-rewrite a `price`/`currency`/flag on every request),
  **Sequencer**/**Comparer** (diff responses), **Logger** (full history per identity),
  **Repeater tab groups** (hold the ordered steps of a flow).
- **Caido** — fast modern proxy; good replay/automation and session-swap workflows.
- **ZAP** — free; manual request editor + fuzzer.

### Concurrency (for TOCTOU / limit / coupon races → `../race-conditions`)
- **Burp Turbo Intruder** (single-packet attack) and **Repeater "send group in parallel"**
  — fire a one-use action as a tight burst. **See `../race-conditions`** for the full rig.

### API & schema
- **Postman / Insomnia** — replay documented ops as each identity and tamper structured
  bodies (JSON line-item prices, flags).
- **InQL / graphql-cop** (Burp) — GraphQL mutations (price/flag/role args; batch abuse →
  `../access-control`).

### Recon / surface discovery
- `katana`/`hakrawler` (crawl), `subjs`/`getJS` + `js-beautify` (pull JS to find client-side
  price/total math and hidden flags), `arjun`/`x8`/Burp **Param Miner** (discover hidden
  params like `price`, `role`, `isPaid`, `total`).
- Payment-provider fingerprinting from the client (Stripe/Adyen/Braintree markers) → test
  cards (`05` §6).

### References
- [PortSwigger — Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
  and [examples](https://portswigger.net/web-security/logic-flaws/examples) (+ the labs).
- [OWASP WSTG — Business Logic Testing (4.10)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/)
  (data validation, forged requests, integrity, process timing, function limits, workflow
  circumvention, defenses against misuse).
- [Intigriti — price-manipulation vulnerabilities in e-commerce](https://www.intigriti.com/blog/news/top-6-price-manipulation-vulnerabilities-ecommerce).

---

## Copy-paste tampering cheat-sheet ★

Replace `‹…›`, keep it in scope, and demonstrate on your own accounts/test cards. Each
block maps to catalog entries.

**Numeric values to try in every money/count/limit field (`03` A/E48):**
```
-1      -1000      0       0.00001     0.1     0.9999      1e-3
2147483647   2147483648   2147483648000   9999999999999999999999
-0      "−1" (unicode minus)   "1"(string)   [1](array)   {}   null   (and omit the field)
```

**Price / total tampering (`03` A1/A8/A9/A10/A12):**
```
price=0.01   unit_price=0   amount=1   subtotal=1   total=1   grandTotal=0.01
shipping=0   shipping_cost=-50   tax=0   vat=-1000
items=[{"sku":"‹EXPENSIVE›","qty":1,"price":0.01}]
```

**Quantity (`03` A2/A3/A4):**
```
qty=-10   quantity=0.1   quantity=2147483648
items=[{"sku":"‹A›","qty":1},{"sku":"‹B›","qty":-5}]
```

**Currency (`03` C25):**
```
currency=INR   currency_code=IDR   ccy=VND        # keep the numeric amount unchanged
```

**Coupons / credits / gift cards (`03` B / `05`):**
```
# reuse: replay "apply coupon" N times, or apply→remove→re-apply
# stack: apply ‹CODE1›, then ‹CODE2›, then ‹CODE1› again
discount=99999   coupon_value=-50   gift_card_amount=99999
# brute short codes with Intruder: SAVE{00..99}, GIFT-{AAAA..ZZZZ}
```

**Logic flags / mass assignment (`03` E45, `06`):**
```json
{ "isPaid":true, "isPremium":true, "verified":true, "approved":true, "active":true,
  "status":"active", "role":"admin", "account_type":"staff", "plan":"enterprise",
  "tier":"premium", "balance":999999, "credits":99999, "trial_used":false,
  "features":{"pro":true}, "entitlements":["all"] }
```

**Workflow mutations (`03` D):**
```
# skip:    go straight to POST /order/confirm  (omit /payment)
# skip:    GET /dashboard  (omit /verify-email)
# repeat:  replay POST /apply-signup-bonus  ×N
# reorder: send [confirm] before [payment]
# omit:    delete the whole `currentPassword=` / `otp=` pair (not just the value)
# replay:  re-send the gateway success callback for a new, unpaid order id
```

**Account / subscription (`03` F / `06`):**
```
register: { "email":"you+‹n›@gmail.com", ..., "role":"admin", "verified":true }
trial:    you+1@, you+2@, y.o.u@gmail.com  (one inbox, many trials)
referral: sign up account B via A's link from a second identity
downgrade: PATCH plan=free  → then check isPremium/entitlements still true
```

**curl: send a tampered JSON order (then re-read to confirm it stuck):**
```bash
curl -s -X POST "https://‹t›/api/order" -H "Cookie: session=‹YOU›" \
  -H 'Content-Type: application/json' \
  --data-raw '{"items":[{"sku":"‹EXPENSIVE›","qty":1,"price":0.01}],"total":0.01,"currency":"INR"}'
curl -s "https://‹t›/api/order/‹id›" -H "Cookie: session=‹YOU›"   # charged/fulfilled amount == yours?
```

---

## Scaling across a wide scope (bug bounty)

```
inventory every money/account/workflow feature across the scope
   → diff requests across tiers/roles to find logic levers (price, flag, plan, role)
   → Match & Replace a low price/weak currency on all checkout traffic, watch for accepts
   → numeric-sweep every quantity/amount/limit field (Intruder: neg/zero/decimal/overflow)
   → coupon reuse/stack/brute + concurrency on every redeem endpoint (→ ../race-conditions)
   → mass-assign flags on every self-service create/update (→ ../access-control)
   → state-machine map + skip/repeat/reorder on every multi-step flow
   → manually confirm the END-STATE and quantify each promising hit
```

> ⚑ A `200` is not a bug. The finding is an **illegal end-state** (wrong price charged,
> balance credited, tier granted, limit exceeded, role gained) that you confirmed by
> re-reading server state, proved with a two-run baseline, quantified, and demonstrated on
> your own accounts/test cards — stopping before any irreversible real-world effect. Respect
> rate limits and out-of-scope lists; never transact real money or goods to "prove" it.
