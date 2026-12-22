# Fundamentals & the OWASP API Top 10 (2023), mapped

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## The REST/JSON API model (what you're attacking)

A request is **method + path + headers + body**, and every one of those is an input:

```
POST /api/v2/users/8231/invoices?expand=line_items HTTP/1.1
Host: api.‹target›.com
Authorization: Bearer ‹JWT›            ← identity (API2)
X-Api-Key: ‹key›                        ← alt identity, often leaks (API2)
Content-Type: application/json          ← tells handler how to parse (API8 confusion)
X-Tenant-Id: 42                         ← tenant scoping, often trusted (API1 multi-tenant)

{"amount": 100, "currency": "usd", "status": "paid"}   ← properties (API3 mass assignment)
         └─ path id 8231 = object       (API1 BOLA)
         └─ verb POST / resource invoices = function (API5 BFLA)
         └─ ?expand= / nested fields    (API3/API4 over-fetch)
```

Key properties that make APIs distinct from classic web pentesting:

- **No rendering layer.** The server returns data, the client decides what to show. So
  *excessive data exposure* (API3) is rampant: the UI hides a field, the JSON carries
  it anyway.
- **Stateless auth.** Each request carries a bearer token / API key / cookie. Lose or
  leak it and replay is trivial (API2). No server session to invalidate per-action.
- **Predictable, structured surface.** `/api/{resource}/{id}/{subresource}` — authz
  must be checked at *every* level. Miss one → BOLA/BFLA.
- **Multiple representations & verbs per route.** `GET`/`POST`/`PUT`/`PATCH`/`DELETE`
  on one path can hit different handlers with different (or no) auth (API5/API8).
- **Machine clients.** Mobile apps, SPAs, server-to-server. The "hidden" admin app and
  the public app often share one API — so admin functions are reachable (API5).
- **Versions & environments multiply.** `/v1`, `/v2`, `/internal`, `staging-api`,
  `/debug` — each a separate, often unequally-secured, surface (API9).

**RPC-style / non-REST note.** Much of this maps to gRPC-gateway, JSON-RPC, and
"action" endpoints (`POST /api/doAction`). GraphQL is its own surface → `../graphql`
(introspection, batching, aliasing, field-level authz); this skill references it, does
not duplicate it.

---

## API1:2023 — Broken Object Level Authorization (BOLA) ★

The #1 API risk. The endpoint identifies an object by an id in the path/query/body and
fails to verify the caller *owns* or may access that object.

```
GET /api/users/1337/profile      ← change 1337 → another user's profile
GET /api/orders/A1B2             ← swap id (even UUIDs if you can harvest them)
POST /api/cart {"itemId": 99}    ← id in the body
```

- Same class as classic IDOR — full detail in **`../idor`**. The API framing: ids are
  *everywhere* (path, query, JSON body, nested objects, `?expand=`, bulk endpoints),
  and often appear as UUIDs that *look* unguessable but leak via other endpoints.
- **Enumeration** turns a single-record PoC into a breach: a predictable or
  harvestable id space = full-table extraction.
- Detail + testing matrix: **`04-authz-bola-bfla-bopla.md` §BOLA**.
> OWASP: [API1:2023 BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

## API2:2023 — Broken Authentication

The mechanism that proves *who you are* is weak, missing, or bypassable.

- **No/weak rate limiting** on login, password reset, OTP/2FA, token endpoints →
  credential stuffing & OTP brute (API4 overlaps here for the *consumption* angle).
- **API keys in the URL / JS / mobile binary** — logged, cached, shared, leaked.
- **JWT flaws** (`alg:none`, weak secret, `kid` injection, no signature check) →
  **`../jwt`**. **OAuth/SSO flaws** → **`../oauth-saml`**.
- **Token leakage/replay**, no expiry/rotation, accepting tokens from the wrong
  audience/issuer, basic-auth over plaintext, unauthenticated "internal" endpoints.
- Login/reset/OTP logic itself → **`../auth`**.
- Detail: **`05-auth-and-tokens.md`**.

## API3:2023 — Broken Object Property Level Authorization (BOPLA)

The endpoint checks you can touch the *object* but not which *properties* you may read
or write. Two merged sub-risks:

- **Excessive Data Exposure (read side).** The response returns more fields than the
  caller should see (password hashes, internal flags, other users' PII, `isAdmin`,
  tokens). The UI hides them; the JSON does not. *Always diff the raw response against
  the rendered view.*
  ```
  GET /api/users/me  →  {"id":5,"email":"...","passwordHash":"$2b$...","role":"user","ssn":"..."}
  ```
- **Mass Assignment (write side).** The endpoint binds the whole JSON body to the
  object model, so you add restricted properties the form never sends.
  ```
  PATCH /api/users/me  {"email":"x@y.z","role":"admin","emailVerified":true,"balance":99999}
  ```
- Mass-assignment deep-dive and object-model binding gadgets live in
  **`04-authz-bola-bfla-bopla.md` §BOPLA** (the `../mass-assignment` material folds in
  here); privilege-escalation chaining → **`../access-control`**.

## API4:2023 — Unrestricted Resource Consumption

No limits on what one request (or one client) can consume — CPU, memory, bandwidth,
third-party cost (SMS/email), DB load.

- Unbounded **pagination/page size** (`?limit=1000000`, `?page[size]=all`), deep
  **field expansion** (`?expand=a.b.c`), **batch arrays** (`[{...}×10000]`), large
  uploads, expensive filters/sorts, regex/`$where`.
- **Cost amplification**: an endpoint that sends SMS/email/push per call with no cap.
- **Brute/scraping** of any enumerable resource — overlaps API2 (auth brute) and API1
  (object scrape).
- Detail: **`06-resource-consumption-and-business-flows.md`**.

## API5:2023 — Broken Function Level Authorization (BFLA)

The endpoint checks *authentication* but not whether your *role* may invoke this
*function/endpoint/method*. BOLA is about data ownership; **BFLA is about role**.

```
# low-priv user calls admin function:
GET  /api/admin/users          (as role=user → 200)
POST /api/users/42/promote     (as the user being... not promoted)
# method flip — UI only sends GET, handler also honors DELETE/PUT:
DELETE /api/posts/42           (no UI button, still deletes)
PUT    /api/users/42           (overwrite another record)
```

- Role enforcement failures, admin endpoints exposed to normal users, "hidden" verbs,
  guessable admin paths (`/admin`, `/internal`, `/manage`, `/v1/admin`).
- Shared roots with **`../access-control`** (horizontal/vertical privesc); the API
  angle = *method-level* and *undocumented-endpoint* testing.
- Detail: **`04-authz-bola-bfla-bopla.md` §BFLA**.

## API6:2023 — Unrestricted Access to Sensitive Business Flows

The flow works correctly for one legitimate user but the business is harmed when it's
**automated at scale**. No technical "bug" in a single request — the gap is the missing
anti-automation control on a sensitive flow.

- Buy all limited stock / scalp tickets, farm referral/signup bonuses, redeem coupons
  repeatedly, spam/abuse comments or invites, exhaust an inventory to deny others.
- Testing = can you script the flow faster/more often than a human, bypassing CAPTCHA,
  device fingerprint, or per-account caps (often via many accounts / API4 gaps)?
- Heavily overlaps **`../business-logic`** (the logic flaw) and **`../race-conditions`**
  (concurrent redemption / limit-overrun). Detail:
  **`06-resource-consumption-and-business-flows.md`**.

## API7:2023 — Server-Side Request Forgery

The API fetches a resource from a URL in the request without validating it, letting you
reach internal services, cloud metadata, or arbitrary hosts.

```
POST /api/import {"url":"http://169.254.169.254/latest/meta-data/iam/..."}
POST /api/webhooks {"callbackUrl":"http://localhost:8080/admin"}
POST /api/preview {"imageUrl":"http://internal-svc:6379/"}
```

- API-specific vectors: webhook/callback registration, "fetch from URL", PDF/image/HTML
  render, SSO metadata URLs, `?expand`/`include` that dereferences a URL, upstream API
  base-URL override.
- Full exploitation (metadata endpoints, protocol smuggling, DNS rebinding, filter
  bypass) → **`../ssrf`**. API delivery angle: **`07-ssrf-misconfig-and-consumption.md`**.

## API8:2023 — Security Misconfiguration

Everything from the gateway to the handler that's left insecure by default.

- **CORS** misconfig (`ACAO` reflects `Origin` + `ACAC: true`) → cross-origin read of
  authed API responses → **`../cors`**.
- **Verbose errors / stack traces / debug endpoints** leaking versions, paths, SQL,
  internal hosts → **`../recon-info-disclosure`**.
- **Missing security headers** (`nosniff`, HSTS, cache-control on sensitive JSON),
  **HTTP method tampering** (`X-HTTP-Method-Override`, unexpected verbs), **content-type
  confusion** (handler parses `text/xml` → XXE, or `x-www-form-urlencoded` differently
  than JSON), **host-header** trust → **`../host-header-attacks`**.
- Default creds on admin/management consoles, directory listing, open actuators
  (`/actuator`, `/metrics`, `/env`).
- Detail: **`07-ssrf-misconfig-and-consumption.md`**.

## API9:2023 — Improper Inventory Management

You can't secure what you forgot you deployed. **Shadow** (undocumented), **zombie**
(deprecated but still live), and **deprecated** API versions/hosts, plus stale/leaky
documentation.

- `/api/v1/*` still live and unpatched after `/api/v2/*` ships; `/internal`, `/test`,
  `/beta`, `/old`; `staging-api`, `dev-api`, `api-internal` hosts; retired partners.
- Old versions skip the auth/validation the new one added → BOLA/BFLA/mass-assignment
  that was "fixed" in v2 is wide open in v1.
- Discovery & version diffing: **`02-discovery-and-inventory.md`**; passive host
  recon → **`../recon-info-disclosure`**.

## API10:2023 — Unsafe Consumption of APIs

Your target trusts the APIs *it* consumes (third-party, partner, upstream microservice)
more than user input — no validation of their responses, redirects, or data.

- Target follows redirects from an upstream API into internal space (SSRF chain),
  injects an upstream response straight into a DB/sink, trusts an upstream's `Location`
  or signed data, or an attacker who controls the third-party (or MITM of a plaintext
  upstream call) feeds malicious data back.
- Vector: find where the target integrates an external API you can influence
  (webhooks it calls, OAuth userinfo, shipping/payment/geolocation lookups,
  URL-provided "import from ‹service›") and poison the response.
- Detail: **`07-ssrf-misconfig-and-consumption.md`**.

---

## How the classes chain (why APIs score high)

```
API9 shadow /v1  →  API5 BFLA admin endpoint it exposes  →  API1 BOLA over all tenants
API3 excessive exposure (leaks ids/tokens)  →  API1 BOLA (now you have the ids)
API2 weak token  →  everything (you're authenticated as anyone)
API3 mass assignment role=admin  →  API5 (now admin functions are "yours")
API7 SSRF  →  cloud metadata  →  upstream API keys  →  API10 lateral trust
API4 no rate limit  →  API2 OTP/credential brute  →  API6 flow automation
```

The highest-value API reports are usually **BOLA enumerated to a full breach**, **mass
assignment → privesc → admin**, or **SSRF → cloud creds**. Build toward those.

Next: **`02-discovery-and-inventory.md`** to find the surface, then
**`03-techniques-catalog.md`** for the enumerated attacks.
