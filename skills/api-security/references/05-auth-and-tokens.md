# Broken API Authentication & Tokens (API2)

Authentication is *who you are*; API2 is where that proof is missing, weak, or
replayable. This file frames the **API-specific** angles and hands the deep mechanics to
the dedicated skills: login/reset/OTP logic → **`../auth`**, JWTs → **`../jwt`**,
OAuth/SAML/SSO → **`../oauth-saml`**. Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## 1. Missing / weak rate limiting ★

APIs are built for machines, so throttling is often forgotten — the gateway to
credential stuffing, OTP brute, reset-token brute, and enumeration.

**▸ Login brute / credential stuffing.** No per-account or per-IP limit.
```
POST /api/login {"username":"‹victim›","password":"§wordlist§"}       (Turbo Intruder, high concurrency)
```

**▸ OTP / 2FA brute ★.** 4–6 digit codes = 10⁴–10⁶ space; no limit or a *resettable*
limit (requesting a new code resets the counter) = full brute.
```
POST /api/verify-otp {"token":"‹session›","otp":"§000000-999999§"}
```

**▸ Reset-token / magic-link brute.** Short/predictable reset tokens; brute the token or
the associated code.

**▸ Enumerate the limit's *scope*.** Test per-IP, per-account, per-token, and per-endpoint
*separately* — a per-IP limit falls to IP rotation; a per-account limit falls to
targeting many accounts; a per-token limit falls to re-auth.
```
X-Forwarded-For: ‹rotating›    X-Originating-IP / X-Client-IP / True-Client-IP   (only if in scope)
```
⚑ Many "rate limits" are client-side (button disabled) or only on the *happy path* —
hit the raw endpoint directly and in parallel. Concurrency may also expose a race
(`../race-conditions`). Full login/reset/OTP logic bugs → **`../auth`**.

---

## 2. API keys — the quietest leak

**▸ Keys in the URL ★.** `?api_key=`/`?token=` end up in browser history, proxy/CDN logs,
`Referer` headers of outbound links, and analytics. Treat any key in a query string as
compromised and test whether it's accepted in the header too (so you can keep using it).

**▸ Keys hardcoded in JS / mobile / repos.** Pull from JS bundles, decompiled APKs/IPAs,
GitHub (org + dork `‹target› api_key`), Postman collections, and error messages (`02`).

**▸ Over-privileged / non-expiring keys.** A single key with god-scope, no expiry, no
rotation, usable from any IP. Test the key's actual scope: can a "read" key write? reach
admin? other tenants?

**▸ Key vs user-token confusion.** An endpoint that accepts *either* a service API key or
a user token — present the service key to reach data a user token can't.

---

## 3. JWT flaws (→ `../jwt` for full workflow)

The API-level checklist; exploit with `jwt_tool` / `hashcat`:

**▸ `alg:none` / unsigned acceptance.** Strip the signature, set `"alg":"none"`, tamper
`sub`/`role`/`tenant`.
**▸ Weak HMAC secret.** Crack `HS256` offline (`hashcat -m 16500`), re-sign with any claims.
**▸ `alg` confusion RS256→HS256.** Sign with the public key as the HMAC secret when the
verifier is type-confused.
**▸ `kid` / `jku` / `x5u` abuse.** Path-traversal/SQLi in `kid`; point `jku`/`x5u` at your
JWKS to supply your own signing key.
**▸ Claim trust without re-check.** Server authorizes off `role`/`tenant`/`scope` in the
token instead of a DB lookup → tamper if forgeable, or find the endpoint that trusts a
client-sent override.
**▸ No expiry / no revocation.** `exp` missing or ignored; token valid after logout /
password change / key rotation → replay.

---

## 4. OAuth / SSO token abuse (→ `../oauth-saml`)

**▸ `redirect_uri` manipulation** to steal `code`/`token`; **implicit-flow token leak** in
URL/Referer; **audience/issuer confusion** (token for client X accepted by client Y);
**`state`/PKCE missing** → CSRF/code-injection; **ID-token `email_verified`/`sub` trust**
without validation (chains to API10). Full attack trees in **`../oauth-saml`**.

---

## 5. Token leakage, replay & session

**▸ Replay after invalidation ★.** Capture a Bearer, log out / change password, replay —
still `200`? Broken session invalidation.

**▸ Refresh-token abuse.** Long-lived refresh token not rotated/revoked; reuse to mint
access tokens indefinitely; refresh token usable from any client/IP.

**▸ One-time token reuse.** Password-reset / email-verify / invite / magic-link tokens
accepted more than once, or not bound to the user/session they were issued for.

**▸ Token in logs / referrer / cache.** Tokens echoed in responses, error messages,
server logs, or cacheable responses (`../web-cache`).

**▸ Session fixation / cross-use.** A session/token set before auth that survives login;
a token scoped to one tenant accepted for another (overlaps multi-tenant BOLA, `04`).

---

## 6. Unauthenticated & weakly-authenticated endpoints

**▸ "Internal" endpoint with no auth ★.** Service-to-service, health, debug, GraphQL, or
newly-shipped endpoints that assume network isolation and skip auth entirely.
```
GET /api/internal/users        (no Authorization)  → 200
```

**▸ Inconsistent auth across versions/verbs.** `/v2` requires auth, `/v1` doesn't (API9);
`GET` requires auth, `POST` doesn't (overlaps API5). Always test the *same* function
across versions, hosts, and methods.

**▸ Default / weak service credentials.** Management/admin APIs with `admin:admin`,
vendor defaults, or basic-auth over a guessable secret.
```
Authorization: Basic ‹base64(admin:admin)›
```

---

## Auth testing checklist

- [ ] Two accounts + a no-auth client ready; token placed via Autorize/match-replace.
- [ ] Login, OTP, reset, and token endpoints brute-tested (per-IP **and** per-account **and** per-token).
- [ ] Keys hunted in JS, mobile, URLs, repos, Postman; scope + expiry + IP-binding tested.
- [ ] JWT run through `../jwt` checklist; OAuth through `../oauth-saml`.
- [ ] Replay-after-logout, refresh reuse, one-time-token reuse tested.
- [ ] Every function tested across **versions, hosts, and methods** for inconsistent auth.
- [ ] Highest impact pinned: ATO (reset another user / forge token) → `08`.

Next: **`06-resource-consumption-and-business-flows.md`**.
