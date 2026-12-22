# Session & Token Flaws

Authentication issues a session or token; broken *issuance, binding, and retirement* let an
attacker obtain, forge, keep, or ride a session they shouldn't. This is where "I logged in
once" becomes "I stay logged in as the victim forever." Legend: `‹…›` placeholder · `▸`
technique · `⚑` gotcha · `★` high-signal. Foundation:
[PortSwigger — authentication (other mechanisms)](https://portswigger.net/web-security/authentication/other-mechanisms)
and [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

> JWT-specific attacks (`alg:none`, weak secret, `kid`/`jku`/`jwk` injection, claim
> tampering) have their own depth in the **`jwt` skill** — this file cross-references them
> and covers everything *around* the token.

---

## 1. Session fixation ★

The app accepts a session identifier that existed **before** login and keeps it after,
so an attacker who planted the ID into the victim's browser rides their authenticated
session.

```
1. attacker obtains a valid pre-auth session ID (visit the site) → SID=abc
2. force SID=abc into victim's browser (URL param ?sessionid=abc, Set-Cookie via a
   sibling-domain/XSS/meta-refresh, or a login-CSRF)
3. victim logs in; server reuses abc instead of issuing a fresh ID
4. attacker reuses abc → authenticated as victim
```
⚑ Test: note the SID before login, log in, compare. **If it doesn't change on
authentication, it's fixable.** Especially dangerous when the SID can be set via a URL
parameter or a non-`HttpOnly` cookie. See
[OWASP — Session Fixation](https://owasp.org/www-community/attacks/Session_fixation).

---

## 2. Weak / predictable session identifiers

**▸ Low entropy ★.** Short, sequential, timestamp-based, or structured IDs
(`user123-1699999999`). Collect a few hundred (Burp Sequencer) and assess entropy;
predict/enumerate neighbors.

**▸ Meaningful/forgeable structure.** `base64(user_id:role:ts)`, `md5(username)`, an
incrementing integer — decode and forge.

**▸ Token reuse across users / tenants.** The same token value or a guessable derivation
authenticates more than one account.

---

## 3. No invalidation (the session outlives the event that should kill it)

Check each event and whether the old session/token still works afterward:

- **▸ Logout ★.** Cookie/JWT still valid after "log out" (server only deleted it
  client-side). Classic for stateless JWTs with no server-side revocation.
- **▸ Password change / reset ★.** Old sessions survive a reset → an attacker who had a
  session keeps it *after the victim recovers the account*. This is the sting in the tail
  of many ATOs — the victim resets, thinks they're safe, the attacker is still in (`04` F4
  pre-ATO unexpired-session).
- **▸ Email / phone change.** Identifier change doesn't re-authenticate or revoke.
- **▸ MFA enable/disable.** Enrolling or removing a factor doesn't rotate sessions.
- **▸ Admin force-logout / "sign out everywhere".** Advertised but doesn't actually
  invalidate server-side.

⚑ Test with two browsers: establish session in both, trigger the event in one, replay the
other. A session that survives a password reset is almost always reportable.

---

## 4. Lifetime & concurrency

- **▸ Excessive lifetime.** No idle timeout, no absolute expiry; months-long cookies.
- **▸ Remember-me extends everything.** A persistent cookie turns a short session into an
  indefinite one (see §6).
- **▸ Unlimited concurrent sessions.** No cap, no device list, no revoke — a stolen token
  is never noticed or killed.
- **▸ Timezone/clock-skew on JWT `exp`.** Overlong or absent `exp`/`nbf`.

---

## 5. Cookie flags & scope

The session cookie's attributes decide how stealable/rideable it is:

| Flag missing | Consequence |
|---|---|
| `HttpOnly` | JS (XSS) can read `document.cookie` → token theft (`xss` skill) |
| `Secure` | sent over HTTP → network/MITM capture, SSL-strip |
| `SameSite` (`Lax`/`Strict`) | cross-site sends → CSRF on state-changing auth actions (`csrf` skill) |
| scoped too wide (`Domain=.corp.com`) | leaks to every subdomain, incl. attacker-controlled ones |
| no `__Host-`/`__Secure-` prefix | cookie overwritable by a subdomain/weaker path |

⚑ Report flag gaps *in combination with* a delivery bug (XSS for `HttpOnly`, a login/state
CSRF for `SameSite`) to show real impact, not just a scanner line item.

---

## 6. Remember-me / persistent-login tokens

- **▸ Predictable/forgeable value ★.** `base64(username:md5(password))`,
  `hash(username+static_secret)`, `userid.timestamp.signature` with a weak/known secret →
  forge for any user. PortSwigger's
  [offline password-cracking lab](https://portswigger.net/web-security/authentication/other-mechanisms/lab-offline-password-cracking)
  cracks a `stay-logged-in` cookie.
- **▸ No expiry / not revoked.** Remember-me survives logout and password change.
- **▸ Bypasses 2FA.** The persistent cookie re-authenticates without the second factor →
  a 2FA bypass (`05` E14).
- **▸ XSS-exfiltratable.** Non-`HttpOnly` remember-me cookie = durable ATO via one XSS fire.

---

## 7. Session puzzling / variable overloading

A session variable set by an **unauthenticated** flow is later **trusted** by an
authenticated one. Classic: the password-reset or registration flow stores
`session['username']` (or `session['verified']`) to track its own progress; a protected
page reads the same variable and treats you as that user. Exploit by partially walking the
public flow to seed the variable, then hitting the protected endpoint.
```
start /forgot for victim → server sets session['uid']=victim for its own use
→ GET /account (reads session['uid']) → served victim's account
```
See [OWASP — Session Puzzling / variable overloading](https://owasp.org/www-pdf-archive/Session_Puzzles_Indirect_Application_Attack_Vectors_May_2011_Whitepaper.pdf).

---

## 8. JWT & bearer tokens (cross-ref `jwt` skill)

When the "session" is a JWT/bearer token, the auth bypass is usually in the token itself:

- **▸ `alg:none` / algorithm confusion** — unsigned or RS256→HS256 confusion → forge claims.
- **▸ Weak HS256 secret** — crack offline (`hashcat -m 16500`, `jwt_tool -C`), then sign
  arbitrary `sub`/`role`/`mfa` claims.
- **▸ `kid` / `jku` / `jwk` / `x5c` injection** — point key resolution at an attacker key
  (path traversal, SQLi in `kid`, attacker-hosted JWKS).
- **▸ Unverified security claims** — app reads `role:"admin"`, `mfa:false`,
  `otp_verified:true` without re-checking server-side.
- **▸ Missing `exp`/no revocation** — stolen/forged token valid forever (§3 logout, §4).

Full technique depth, tooling, and PoCs live in the **`jwt` skill**; treat this as the
pointer from the auth flow.

---

## Session-flaw triage checklist

- [ ] Does the SID **rotate on login** (fixation) and **on privilege change**?
- [ ] Does the token **die on logout / password reset / MFA change** (two-browser test)?
- [ ] Is the SID **high-entropy and opaque** (Sequencer)?
- [ ] Cookie flags: `HttpOnly` + `Secure` + `SameSite` + correct scope/prefix?
- [ ] Remember-me: forgeable? expiring? revoked on password change? skips 2FA?
- [ ] Any **unauthenticated flow** that writes a session variable a protected flow trusts?
- [ ] If JWT → hand off to the `jwt` skill checklist.
- [ ] Impact: tie each flaw to a concrete ATO/persistence story (`09`); a session that
      survives reset, or a forgeable remember-me, is a strong standalone finding.

Sources: [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html),
[OWASP Session Fixation](https://owasp.org/www-community/attacks/Session_fixation),
[PortSwigger — other authentication mechanisms](https://portswigger.net/web-security/authentication/other-mechanisms),
[PortSwigger — offline password cracking lab](https://portswigger.net/web-security/authentication/other-mechanisms/lab-offline-password-cracking).
