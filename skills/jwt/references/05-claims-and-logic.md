# Claims & Logic Attacks

Once you can forge (or the signature isn't verified), the payload is yours — but even a
*properly signed* token is exploitable when the server fails to **validate the claims it
trusts**. This file covers both: what to tamper for impact, and the validation gaps that
are findings on their own. Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

> Two independent bug sources live here: **(1) claim tampering** (needs a forging
> primitive from `02`/`04`, or an unverified signature) and **(2) claim-validation
> flaws** (the server verifies the signature fine but doesn't check `exp`/`aud`/`iss`/
> `jti` — exploitable with the *legitimate* token you already hold).

---

## Authorization-claim tampering → privesc / ATO / IDOR

The server reads an identity/authority claim and trusts it. Flip it.

### ▸ Role / admin flag → privilege escalation ★

Apps encode authority a dozen ways — tamper whichever is present:
```json
{"role":"admin"}        {"roles":["admin","user"]}     {"isAdmin":true}
{"admin":true}          {"admin":1}                     {"admin":"true"}
{"groups":["administrators"]}   {"authorities":["ROLE_ADMIN"]}   {"userType":"SUPERADMIN"}
```
⚑ Also try values the UI never shows: `superadmin`, `root`, `staff`, `internal`,
`system`. Enumerate from error messages, JS bundles, and API docs.

### ▸ `sub` swap → impersonation / account takeover ★

`sub` is the principal. Point it at another user — frequently the whole auth decision.
```json
{"sub":"victim@corp.test"}     {"sub":"1"}     {"sub":"00000000-0000-0000-0000-000000000001"}
```
⚑ ID `1` / the lowest ID is often the first-created admin. Also test `email`, `username`,
`preferred_username`, `uid`, `upn` — any claim the app maps to an account.

### ▸ `user_id` / tenant → IDOR / cross-tenant ★

When the token carries an object/tenant identity the app trusts for data access:
```json
{"user_id":1337}      {"account_id":"other-corp"}      {"tenant":"victim-tenant"}
{"org":"acme","org_id":42}
```
This is BOLA/IDOR via the token instead of a URL/body param — same impact, often less
guarded. See the IDOR/access-control skills for enumeration patterns.

### ▸ Scope / permissions escalation

OAuth-style scopes gate API actions. Widen them.
```json
{"scope":"openid profile email admin"}     {"scp":["read","write","admin","*"]}
{"permissions":["billing:read","billing:write","users:delete"]}
{"entitlements":["premium","enterprise"]}      # business-logic / paywall bypass
```

### ▸ Type / structure confusion

Loose parsing lets a value mean different things to verifier vs app:
- **int vs string:** `{"uid":1}` vs `{"uid":"1"}` — a lookup that string-compares may
  match differently than one that int-compares.
- **array vs scalar:** `{"role":["user","admin"]}` — app checks `includes("admin")`,
  logs show "user".
- **nested object:** `{"user":{"role":"admin"}}` where the app reads a flattened path.
- **duplicate JSON keys:** `{"role":"user","role":"admin"}` — the verifier and the
  business logic may pick different occurrences (parser-dependent).
- **unicode/whitespace:** `{"role":"admin "}` / full-width chars to dodge an exact-match
  denylist while matching a lax allowlist.

---

## Temporal-validation flaws (exploit with the real token)

[RFC 7519 §4.1.4–4.1.5](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.4) make
`exp`/`nbf` optional *and* leave enforcement to the app — so they're often not checked.

### ▸ `exp` not enforced ★

- **Replay an expired token:** capture a token, wait past `exp`, resend — if accepted, no
  expiry check. Valid finding with *no* forging needed.
- **Extend `exp`** (when you can forge): set it decades out for a permanent token.
  ```json
  {"exp":9999999999}
  ```
- **Missing `exp`** entirely: tokens never expire; capture-once-reuse-forever.

### ▸ `nbf` future-dated accepted

A token with `nbf` in the future must be rejected until then. If accepted early → broken
time validation (and a signal that `exp` likely isn't checked either).
```json
{"nbf":9999999999}
```

### ▸ `iat` trusted for logic

Some apps use `iat` for "password changed after token issued" or rate windows. Tamper it
to defeat session-invalidation-on-password-change or freshness checks.
```json
{"iat":9999999999}
```
⚑ Clock-skew tolerance: servers allow a few minutes' leeway. jwt_tool's `-T` flags skew
when you tamper timestamps.

---

## Audience / issuer flaws → cross-service reuse

### ▸ `aud` not validated ★

`aud` names the intended recipient. If service B doesn't check `aud` but shares the
signing key/JWKS with service A, a token minted for A is accepted by B.
```json
# token issued for: {"aud":"https://app.corp"}  → reuse against api.corp if aud unchecked
```
Test: take a legitimately-issued token for one audience and replay it against every other
service that might share the key (SSO ecosystems, microservices behind one IdP).

### ▸ `iss` not validated

If the server over-trusts issuers, a token from another IdP/tenant — or your own
jku/jwk-forged token with any `iss` — is accepted. Combine with §jku/jwk forging: you
pick both the key *and* the `iss`.

### ▸ Cross-service / cross-environment relay

- **Env confusion:** a *staging* token accepted in *production* (shared secret), or vice
  versa.
- **Downstream trust:** an edge service validates once and passes the raw token inward;
  an internal service re-trusts it without its own `aud`/`iss` check.
- **Scope downgrade reuse:** a low-privilege service's token accepted by a
  high-privilege one.

[RFC 8725 §3.8–3.9](https://datatracker.ietf.org/doc/html/rfc8725#section-3.8) (validate
issuer and subject; require/check audience) is the exact defense that's missing here.

---

## Replay (`jti` and session binding)

### ▸ `jti` replay ★

`jti` is a unique token ID meant to let the server reject reuse. If there's no
server-side store of spent `jti`s, **replay** one-time / step-up / password-reset /
magic-link tokens:
- resend the same token after "single-use" consumption,
- use a captured token after logout (no revocation),
- replay a reset token to re-trigger the privileged action.

### ▸ Session-invalidation gaps

JWTs are stateless — logout/password-change often *can't* revoke an outstanding token
unless the app tracks a denylist or token version. Test: change password, then reuse the
old token. Still valid → stolen/forged tokens survive the user's defensive actions
(raises severity in the report).

---

## Where tampering becomes impact

| Tampered claim | Typical impact | Escalate in |
|----------------|----------------|-------------|
| `role`/`isAdmin`/`scope` | privilege escalation | `07` §privesc |
| `sub`/`email`/`username` | account takeover / impersonation | `07` §ATO |
| `user_id`/`tenant`/`account_id` | IDOR / cross-tenant data | `07` §authz-bypass |
| `exp`/`nbf`/`jti` | replay / permanent session | `07` §replay |
| `aud`/`iss` | cross-service / cross-env reuse | `07` §authz-bypass |

Don't stop at "I can set `role:admin`" — prove the admin action it unlocks, on your own
test account (`07`).
