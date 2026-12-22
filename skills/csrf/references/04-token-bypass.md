# CSRF Token Bypass

The anti-CSRF token is the **server gate**. A token only works if it is
**unpredictable**, **session-bound**, and **strictly validated on the exact
request**. Each failure below is a distinct, common bug. Test them in the order
listed — the cheap ones (remove/blank/method) catch a surprising share of real
apps. ([PortSwigger: bypassing CSRF token validation](https://portswigger.net/web-security/csrf/bypassing-token-validation))

For each test: capture a genuine request in Burp, modify **one** thing, replay,
and confirm the action occurred (check the actual state change, not just a 200).

---

## 1. Validation depends on request method

The server checks the token on `POST` but **skips it for `GET`** (different code
path, or a framework filter scoped to POST).

- **Test:** change the request to `GET /email/change?email=…` and **drop the token**.
- **Why it works:** the GET handler was never wired to the token filter.
- **PoC:** plain `<img>`/navigation (§A2/A3). Also flips the SameSite gate in your
  favor (`05`).
```
GET /email/change?email=‹attacker›@evil.test HTTP/1.1
Cookie: session=‹victim-session›
```

## 2. Validation depends on the token being present

The validator runs **only if the parameter exists**. Absent param → check skipped.

- **Test:** send the body **without** the `csrf` field at all (not `csrf=` empty).
- ⚑ Removing ≠ blanking: some apps reject empty but ignore missing, and vice-versa
  — try both.
```
POST /email/change HTTP/1.1
Content-Type: application/x-www-form-urlencoded

email=‹attacker›@evil.test
```

## 3. Blank / malformed token accepted

Validator compares against an empty or default server value, or fails open on a
malformed token.

- **Test:** `csrf=` (empty), `csrf=null`, `csrf=0`, token of the right length but
  all zeros, or a truncated token.

## 4. Token not tied to the user session

The server maintains a **global pool** of valid tokens and accepts any token in it
regardless of who it was issued to.

- **Test:** log in as **user-A**, grab A's token; log in as **user-B** (victim
  stand-in), and submit a request with **A's token** in B's session.
- **Accepted → not session-bound → forgeable:** mint tokens on your own account and
  bake them into the victim's PoC (they never expire per-session).
```
POST /email/change   (B's session cookie + A's csrf token)
Cookie: session=‹user-B-session›
csrf=‹user-A-token›&email=‹attacker›@evil.test
```

## 5. Token tied to a non-session cookie

The token is validated against a **separate cookie** (e.g. `csrfKey`) that is *not*
the session cookie. The anti-CSRF layer and the auth layer aren't integrated, so
the server never checks the token belongs to the logged-in user.

- **Test:** capture a valid `csrfKey` cookie + matching token from your own account.
- **Exploit:** use a **cookie-setting gadget** (a URL param reflected into
  `Set-Cookie`, a search/header-injection, or a **sibling-domain** feature) to plant
  *your* `csrfKey` in the victim's browser, then submit *your* token in the forged
  request. ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-token-validation))
- The cookie-setting gadget can live on a sibling app sharing the DNS domain, if the
  cookie scope (`Domain=.target.com`) allows (`05` cookie tossing).

## 6. Double-submit cookie — forged

The server stores **no** token server-side; it only checks that the **body token
equals the cookie token**. Any attacker who can set the cookie wins. ([OWASP CSRF Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html))

- **Test:** does `csrf=XYZ` (body) + `Cookie: csrf=XYZ` succeed with an **arbitrary**
  `XYZ` you invented?
- **Exploit:** invent a value, plant it as the cookie (cookie injection / sibling
  domain / tossing, `05` §C10), submit the same value in the body. **No valid token
  of your own is needed.**
- **Why double-submit fails:** it assumes the attacker can only control the token,
  not the cookie — false for same-site attackers who can *toss* cookies.
  ([Squarcina et al., Black Hat US-23](https://i.blackhat.com/BH-US-23/Presentations/US-23-Squarcina-Cookie-Crumbles.pdf); [Filippo Valsorda](https://words.filippo.io/csrf/))
- ⚑ **Hardened variants and their holes:**
  - **`__Host-` prefix** on the cookie blocks subdomain tossing — *unless* you use a
    **Cookie Chaos** parse-mismatch to inject a prefixed cookie (`05` §C11). ([PortSwigger: Cookie Chaos](https://portswigger.net/research/cookie-chaos-how-to-bypass-host-and-secure-cookie-prefixes))
  - **Signed double-submit** that signs the token *without* binding it to the
    session still falls to cookie injection; only **session-bound signed** tokens
    resist it. ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html))
  - Real case: **Gitpod CVE-2024-21583** — double-submit without `__Host-` →
    takeover; fixed by adopting the prefix. ([Snyk](https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing))

## 7. Predictable / static token

The token is constant across sessions, derived from the username, a timestamp, a
sequential counter, or a weak hash (`md5(username)`, base64 of a known value).

- **Test:** decode it (base64/hex), compare across two logins and two accounts, look
  for structure. If you can **compute** it for the victim, hardcode it in the PoC.
- Also check tokens embedded in **JS/HTML source** served to any origin, or echoed in
  a **GET URL** (then leak via Referer, `07`).

## 8. Token in body vs header mismatch

The app accepts the token in **either** a header or the body, and only one source is
validated — or the validation is OR-ed and the unchecked source lets you pass.

- **Test:** move the token from the `X-CSRF-Token` header to a body/query param (and
  vice-versa); send a bogus header + no body token, then no header + bogus body.
- Related: **method-override** (`_method`, `X-HTTP-Method-Override`) reroutes to a
  handler whose token filter never fires (`01`, `03` §B10).

## 9. Token leak → replay

You can't forge the token, so **steal the victim's**:

- **Dangling markup** injection swallows the token-bearing HTML up to the next quote
  and exfiltrates it to your host (great under strict CSP, no JS needed).
- **Token in the URL** → leaks via `Referer` to an attacker resource the page loads,
  or via browser history / logs.
- **CORS misconfig** → credentialed `fetch` reads the token from the response (`06`
  D9).
- **Open redirect / SSRF** that echoes the request → token in the reflected URL.
- Then submit the leaked token in a standard CSRF PoC.

## 10. CSRF-token fixation

Force the victim's token (and its key cookie) to a value you **know** in advance, so
your forged request matches.

- **Vectors:** cookie tossing from a sibling (set `csrfKey`), login CSRF (log the
  victim into a state where your token is active), or a Set-Cookie-injection gadget.
- Overlaps heavily with #5/#6 — fixation is the general primitive behind both.

---

## Decision flow

```
token on request?
  ├─ remove it entirely ........... works? → #2 (present-only validation)
  ├─ blank / null it .............. works? → #3
  ├─ POST→GET, drop token ......... works? → #1 (method-scoped)
  ├─ replay another user's token .. works? → #4 (not session-bound)
  ├─ arbitrary token==cookie ...... works? → #6 (double-submit) → plant cookie (05)
  ├─ token has structure .......... predict? → #7 (static/predictable)
  ├─ paired with csrfKey cookie ... → #5 (non-session cookie) → plant cookie (05)
  ├─ header-only or body-only ..... move it → #8
  └─ none of the above ............ leak it (#9) or fix it (#10), else token is solid
```

> A token that survives #1–#8 and is `__Host-`-prefixed + session-bound is a real
> defense — report "no CSRF" honestly and pivot (XSS/CORS/logic), noting what held.
