---
name: api-security
description: >-
  Deep reference for finding and exploiting vulnerabilities in REST/JSON (and
  RPC-style) APIs during authorized testing, organized around the OWASP API
  Security Top 10 (2023): API1 BOLA (object-level authz), API2 Broken
  Authentication, API3 Broken Object Property Level Authz (excessive data
  exposure + mass assignment), API4 Unrestricted Resource Consumption, API5 BFLA
  (function-level authz), API6 Unrestricted Access to Sensitive Business Flows,
  API7 SSRF, API8 Security Misconfiguration, API9 Improper Inventory Management
  (shadow/zombie/deprecated versions), API10 Unsafe Consumption of upstream
  APIs. Covers API discovery/inventory (Swagger/OpenAPI/Postman, GraphQL
  introspection, JS & mobile endpoint extraction, Kiterunner/ffuf route brute),
  a catalog of 60+ techniques, auth/rate-limit/misconfig bypass, an authz
  (BOLA/BFLA/BOPLA) matrix workflow, impact escalation, and a copy-paste
  request/tooling library. This is the API umbrella — it frames the API-specific
  angle and cross-references the dedicated skills (idor, access-control, auth,
  jwt, oauth-saml, ssrf, business-logic, race-conditions, graphql, nosqli, sqli,
  recon-info-disclosure) rather than duplicating them. Use for API recon, authz
  testing, token/rate-limit abuse, and writeups on in-scope / lab / CTF targets.
---

# API Security (REST/JSON) — OWASP API Top 10 (2023)

An API bug is almost always the same shape as a web bug, minus the browser: **a
machine-to-machine endpoint trusts a request that it should have rejected** — the
wrong user, the wrong object, the wrong property, the wrong volume, or an upstream
response it never validated. APIs strip away the HTML/CSS/JS rendering layer and
expose the business logic directly, so the dominant API bugs are *authorization*
(who can touch which object/function) and *abuse* (how much, how fast, which flow),
not injection. Think in **objects, functions, properties, flows, and volume**.

> **Authorization first.** Test only systems you own or are explicitly authorized to
> test. API testing is noisy (brute, enumeration, rate-limit probing) — respect
> program rate limits, use your own test accounts/tenants, and keep object
> enumeration to the minimum that proves the bug.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- **discover** an API's real attack surface (specs, JS, mobile, shadow versions),
- test **object-level** authz (BOLA/IDOR — swap/enumerate IDs),
- test **function-level** authz (BFLA — method flips, admin endpoints as low-priv),
- test **property-level** authz (BOPLA — excessive data exposure + mass assignment),
- break **API authentication** (keys in URL/JS, missing rate limits, JWT/OAuth flaws),
- abuse **resource consumption** (no pagination caps, batch amplification) or
  **sensitive business flows** (coupon/referral/purchase automation),
- find **SSRF** via API params/webhooks, **misconfig** (CORS, verbose errors, method
  tampering), or **unsafe consumption** of a third-party/upstream API,
- turn any of the above into **report-grade impact** (breach, ATO, privesc, financial).

## The one mental model

```
CLIENT  →  [transport: method + path + headers (Auth/Content-Type) + query + JSON body]
        →  [gateway / WAF / rate-limiter]          (API8 misconfig, API4 limits)
        →  ROUTE HANDLER
             ├─ authN: is the token valid?          (API2)
             ├─ authZ-object: may THIS user touch THIS object id?   (API1 BOLA)
             ├─ authZ-function: may THIS user call THIS method/endpoint? (API5 BFLA)
             ├─ authZ-property: which fields may they read / write?  (API3 BOPLA)
             ├─ business flow: is automating this flow allowed?      (API6)
             └─ upstream calls → other services / 3rd-party APIs     (API7 SSRF, API10)
```

Your job at each gate: *is the check present, and is it enforced server-side per
request?* UI-side hiding, client-side role checks, and "undocumented" endpoints are
not enforcement. **A field the UI never shows, a method the UI never sends, and a
version the docs never mention are all still live.**

## The OWASP API Top 10 (2023) at a glance

| # | Class | One-line | Primary file / cross-ref |
|---|-------|----------|--------------------------|
| **API1** | BOLA — Broken Object Level Authorization | Access another user's object by its id | `04` · `../idor` |
| **API2** | Broken Authentication | Weak/missing authN, token leakage, no rate limit | `05` · `../auth` `../jwt` `../oauth-saml` |
| **API3** | BOPLA — Broken Object Property Level Authz | Read hidden props (excessive data exposure) + write restricted props (mass assignment) | `04` · `../mass-assignment`¹ |
| **API4** | Unrestricted Resource Consumption | No pagination/size/rate caps → DoS / cost | `06` |
| **API5** | BFLA — Broken Function Level Authorization | Call admin/privileged function or method as low-priv | `04` · `../access-control` |
| **API6** | Unrestricted Access to Sensitive Business Flows | Automate a legit flow (coupon/referral/buy) at scale | `06` · `../business-logic` `../race-conditions` |
| **API7** | Server Side Request Forgery | API fetches an attacker-supplied URL/webhook | `07` · `../ssrf` |
| **API8** | Security Misconfiguration | CORS, verbose errors, missing headers, method tampering, debug | `07` · `../cors` `../host-header-attacks` |
| **API9** | Improper Inventory Management | Shadow/zombie/deprecated versions & hosts, stale docs | `02` · `../recon-info-disclosure` |
| **API10** | Unsafe Consumption of APIs | Blindly trust upstream/3rd-party API responses & redirects | `07` |

¹ `../mass-assignment` is folded into this skill's `04` and `../access-control`; the
object-property write side (mass assignment) lives here — read `04` §BOPLA.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-api-top10.md` | REST/JSON model, every API Top-10 class mapped in depth with cross-refs |
| `references/02-discovery-and-inventory.md` | Spec/Postman/GraphQL discovery, JS & mobile extraction, route brute, versioning & shadow/zombie APIs (API9) |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** (§API1…§API10) — the core |
| `references/04-authz-bola-bfla-bopla.md` | Object (API1), function (API5), and property (API3) authorization — the API trinity + multi-tenant isolation |
| `references/05-auth-and-tokens.md` | Broken API auth (API2): keys, rate limits, JWT/OAuth, session, token leakage/replay |
| `references/06-resource-consumption-and-business-flows.md` | API4 (pagination/size/cost) + API6 (sensitive-flow automation) |
| `references/07-ssrf-misconfig-and-consumption.md` | API7 SSRF, API8 misconfig (CORS/errors/methods/debug), API10 unsafe upstream consumption, injection via bodies |
| `references/08-exploitation-and-impact.md` | Breach / ATO / privesc / financial impact + reporting checklist |
| `references/09-payloads-and-tooling.md` | Copy-paste request library + Burp/Postman/ffuf/Kiterunner/Arjun/Autorize/nuclei/jwt_tool |
| `references/10-methodology.md` | discover → map → authz-matrix → abuse workflow, wide-scope |

## Fast triage decision tree

1. **Do I have the real surface?** Pull every spec (`/swagger.json`, `/openapi.json`,
   `/api-docs`, `/v2/api-docs`, GraphQL introspection), parse JS bundles & the mobile
   app for endpoints, and enumerate versions (`/v1` vs `/v2` vs `/internal`). The bug
   is often in the endpoint the docs *don't* list (API9). → `02`.
2. **Is it an object id?** `/api/‹resource›/{id}` with a token → swap/enumerate the id
   with a second account → **BOLA/API1**. → `04` §BOLA, `../idor`.
3. **Is it a privileged function or a method the UI never sends?** Replay the admin
   request as a low-priv user; flip `GET`→`PUT`/`DELETE`/`PATCH`; hit `/api/admin/*` as
   a user → **BFLA/API5**. → `04` §BFLA.
4. **Does the response carry more than the UI shows, or does the body accept more than
   the form?** Extra fields in the JSON response = **excessive data exposure**; extra
   fields accepted in the body (`"role":"admin"`, `"isAdmin":true`) = **mass
   assignment** → **BOPLA/API3**. → `04` §BOPLA.
5. **Is there a limit?** Huge `?limit=`/`page[size]=`, deep nesting, batch arrays, no
   login/OTP throttle → **API4** / brute → `06`, `05`.
6. **Is there a URL/webhook param, a CORS `ACAO` reflection, a verbose error, or an
   upstream fetch?** → **API7/API8/API10** → `07`.

## Core principles that save requests

- **Always have two accounts (A and B) in two tenants** before you start — authz bugs
  are invisible with one. Capture A's traffic, replay as B (Autorize/match-replace).
- **Read the raw JSON response, not the UI.** Excessive data exposure hides in fields
  the front-end drops. `jq` every response.
- **The method matters as much as the path.** `OPTIONS` reveals the allowed verb set;
  `GET`/`PUT`/`PATCH`/`DELETE`/`HEAD` on the same path often route to different,
  less-guarded handlers (API5/API8).
- **Undocumented ≠ unreachable.** Shadow/zombie endpoints (`/v1` after `/v2` ships,
  `/internal`, `/debug`) skip the new auth layer (API9).
- **IDs don't have to be sequential to be BOLA.** UUIDs/GUIDs leak in other responses,
  search, exports, emails, or sibling objects — then they're enumerable too.
- **API injection is the same bug, delivered as JSON.** SQLi/NoSQLi/SSTI/command via a
  JSON field — point at `../sqli` `../nosqli` `../ssti` `../command-injection`; the
  API-specific part is the *delivery* (content-type, nesting, type juggling).

## Impact ladder (what to aim for in a report)

`200 OK as the wrong user` → read one other user's object (BOLA PoC) → **enumerate the
object space** (mass PII/financial breach) → **write** another user's object or a
restricted property (mass assignment → role=admin) → call an **admin function** (BFLA)
→ **account takeover** (reset another user, change their email/2FA) → **tenant-wide /
cross-tenant** compromise → SSRF to cloud metadata / internal services → **financial**
loss (unlimited coupons, free purchases). Always state the *highest demonstrated*
impact with a minimal, safe PoC on your own accounts.

> Keep enumeration scoped: prove BOLA with **your own two accounts** (object A vs
> object B you both own), show the *count* of reachable objects without exfiltrating
> real users' data, and throttle to respect program limits. See `08` for the
> responsible-PoC rules.
