# Resource Consumption (API4) & Sensitive Business Flows (API6)

Two "abuse" classes with no single-request "bug" — the gap is a **missing limit** (API4:
how much) or a **missing anti-automation control** (API6: how often, by whom). Both lean
on **`../business-logic`** (the logic gap) and **`../race-conditions`** (concurrent
overrun). Legend: `‹…›` · `▸` · `⚑` · `★`.

> ⚑ These are DoS / financial-abuse classes. Demonstrate the *absence of a control* with
> a small, bounded burst on your own accounts — never actually exhaust a service, spam
> real recipients, or drain real inventory. See `08` for safe-PoC rules.

---

## API4 — Unrestricted Resource Consumption

One request (or one client) is allowed to consume unbounded CPU, memory, bandwidth, DB
load, or third-party cost.

### Pagination & result-size

**▸ Unbounded `limit`/page size ★.** Return the whole table in one call — amplifies BOLA
and strains the DB.
```
GET /api/users?limit=100000000        ?page[size]=all        ?per_page=0        ?count=-1
```
Try `0`, `-1`, `all`, absurd integers, and omitting the param (does it default to "all"?).

**▸ Offset/cursor abuse.** Deep offsets (`?offset=99999999`) force expensive scans; craft
cursors to re-walk or skip.

### Structural amplification

**▸ Deep field expansion / recursion ★.** Nested `expand`/`include` forces expensive joins
or self-referential blow-up.
```
GET /api/users/1?expand=orders.items.product.reviews.author.orders.items
```

**▸ Batch / bulk arrays.** Array endpoints process N items per request — send a huge N.
```
POST /api/users/lookup {"ids":[1..100000]}        POST /api/batch [ {...} ×10000 ]
```
GraphQL batching/aliasing is the same move at the query layer → **`../graphql`**.

**▸ Large / nested payloads.** Giant JSON, deeply-nested objects (parser blow-up / "billion
laughs" for XML → `../xxe`), oversized uploads with no size cap.

### Compute & cost

**▸ Expensive filter / regex / sort ★.** ReDoS-prone user regex, sort on unindexed
fields, NoSQL `$where`/`$regex` (→ `../nosqli`).
```
GET /api/search?q=(a+)+$&regex=true       GET /api/items?sort=random&limit=100000
```

**▸ Cost-amplification endpoints ★.** Each call bills money or hits a third party —
SMS/email/push/verification/AI-inference endpoints with no per-user cap.
```
POST /api/sms/send (loop)      POST /api/invite {"emails":[...×1000]}      POST /api/ai/generate (loop)
```
This is *financial* DoS; the impact is the provider bill. Prove the missing cap with a
handful of calls to a sink you control (your own phone/email), then stop.

---

## API6 — Unrestricted Access to Sensitive Business Flows

The flow is correct for one human; the business is harmed when it's **automated**. Ask:
*which legitimate flow, if scripted at scale or run more often than intended, causes
real-world or financial harm — and what control is supposed to stop that?*

### Identify sensitive flows

Purchasing (esp. limited stock / scalping), signup/referral/loyalty bonuses, coupon/promo
redemption, voting/rating/reviews, invites/messaging (spam), reservations/bookings,
withdrawals/transfers, free-tier provisioning, waitlist/queue jumping.

### Abuse techniques

**▸ Coupon / referral / bonus farming ★.** Redeem past the per-user cap, or self-refer
across many accounts.
```
POST /api/coupons/redeem {"code":"WELCOME10"}      ×N (same account)  or  ×N accounts (Sybil)
POST /api/referral {"ref":"‹my-code›"}             (farm signup bonuses)
```

**▸ Multi-account / Sybil ★.** The API lets you mint accounts freely (API4 gap), each
claiming a one-per-user benefit → unlimited benefit in aggregate.
```
POST /api/register ×N   →   each: POST /api/claim-welcome-credit
```

**▸ Anti-automation bypass.** Defeat/skip CAPTCHA, device fingerprint, velocity checks:
drop the token header, reuse one solved CAPTCHA token, or submit directly to the API
behind the widget.
```
POST /api/signup {...}     (omit x-captcha-token; or replay one captured solved value)
```

**▸ Inventory / scalping automation.** Script reserve→buy faster than humans to corner
limited stock, or hold-without-paying to deny others.
```
POST /api/tickets/reserve {"eventId":9,"qty":max}   (loop; monitor + grab on release)
```

**▸ Concurrent flow abuse (race) ★.** Fire a "once only" action in parallel to overrun the
limit — single-use coupon redeemed N times, balance double-spent, one-per-user claimed
twice. The limit check and the write aren't atomic.
```
# 20–50 parallel POST /api/coupons/redeem of ONE single-use code
# (Turbo Intruder "race-single-packet", or HTTP/2 single-packet attack)
```
Full concurrency technique, tooling, and the single-packet attack → **`../race-conditions`**.

### The logic layer

Most API6 findings are business-logic flaws wearing an "automation" hat: missing
per-user caps, state machines that can be re-entered, limits enforced client-side, or
checks that trust a replayable token. The flaw-finding methodology (map the intended
flow, find the skippable/repeatable step, abuse the value gap) is in
**`../business-logic`** — read it alongside this file.

---

## Reporting these classes

- **API4:** show the endpoint accepts an abusive magnitude (`limit=∞`, batch of N,
  cost-call with no cap) and *quantify* the consequence (response time, rows returned,
  provider cost per call × unthrottled rate). "No rate limit on `POST /api/sms`" is weak;
  "one unauthenticated client can trigger unlimited billable SMS, ~$X per 1000, no cap"
  is a report.
- **API6:** describe the *business* harm (free money, cornered inventory, bonus farming),
  the missing control, and a *bounded* PoC (e.g. coupon redeemed twice, two accounts from
  one device) — never the full-scale abuse.

Next: **`07-ssrf-misconfig-and-consumption.md`**.
