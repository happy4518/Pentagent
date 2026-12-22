# CSRF Types & Variants

Every CSRF is "attacker page → forged cross-site request → server acts as the
victim", but *which action*, *which HTTP shape*, and *which credential* change
detection, delivery, and impact. Know which variant you have — it dictates the
PoC and the severity.

---

## 1. Classic state-change CSRF

The canonical case: a sensitive POST (change email, change settings, add user,
transfer funds) authenticated by a session cookie, with no token or a bypassable
one. ([PortSwigger: CSRF](https://portswigger.net/web-security/csrf))

Three conditions must all hold ([PortSwigger](https://portswigger.net/web-security/csrf)):
1. **A relevant action** worth forging (privilege change, password/email change, money movement).
2. **Cookie-based session handling** — the app identifies the user *only* by an
   automatically-attached credential (session cookie, HTTP Basic, client cert).
3. **No unpredictable parameters** — the attacker can determine/guess every field.
   (If "change password" requires the *current* password, it's not forgeable.)

- **Detect:** find a state-changing request, strip the token (or note none), replay
  from an attacker context. If it still acts → CSRF.
- **Delivery:** same as reflected XSS — host HTML the victim opens (`09`).

## 2. CSRF via GET (and GET-with-side-effects)

The action is reachable with a **GET** request (`/email/change?email=…`), either
by design or because the framework accepts either method on the route.

- **Why it matters:** GET turns the PoC into a single self-contained URL/image and
  — crucially — **survives SameSite=Lax**, because a top-level GET navigation is
  the one cross-site request Lax cookies ride on (`05`).
  ```html
  <img src="https://‹target›/email/change?email=‹attacker›@evil.test">
  ```
- ⚑ "GET with side effects" (a GET that mutates state) is itself a finding even
  before CSRF; it violates HTTP semantics and is the easiest CSRF to deliver.

## 3. Method-based CSRF (method override)

The action is POST/PUT/DELETE, but the framework honours a **method-override**
hint — a `_method` body/query param, or an `X-HTTP-Method-Override` /
`X-Method-Override` header — so you send a GET (or a simple form POST) that the
server routes as the privileged verb. ([PortSwigger: SameSite Lax bypass via method override](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override))

- Common in Symfony (`_method`), Laravel/Rails (`_method`), many Java stacks
  (`X-HTTP-Method-Override`).
- **Double use:** dodges SameSite-Lax-blocks-POST (send as GET nav) *and*
  sometimes dodges verb-scoped token checks (`04`).

## 4. Login CSRF

The attacker forges the **login** request, logging the *victim* into the
**attacker's** account.

- **Impact:** the victim then operates in the attacker's account — anything they
  save (payment card, search history, uploaded docs, linked OAuth) lands where the
  attacker can read it; and it enables self-XSS→stored-XSS and OAuth-linking
  takeovers (`08`). Also a stepping stone to full ATO when the app later links the
  victim's real identity to the attacker-controlled account.
- **Why login is often unprotected:** pre-auth, there's no session yet, so devs
  skip the token — and SameSite doesn't help because the login endpoint usually
  must work cross-site from federation flows.
- **Detect:** does the login POST carry a token bound to a pre-session? Can you
  replay it with your own creds from an attacker page?

## 5. Logout CSRF

Force-log-out the victim.

- Usually **low severity** alone (annoyance / DoS), but it chains: a forced logout
  then a login CSRF plants the victim in the attacker's account; logout can also
  reset a defense (e.g. drop a step-up auth state) or be part of a larger flow.

## 6. JSON CSRF

The endpoint expects a JSON body (`Content-Type: application/json`). An HTML form
cannot natively send `application/json`, but you often don't need to (`06`):

- **`enctype="text/plain"`** builds a body the server may still parse as JSON.
- **Lax content-type checks** accept `text/plain` or a missing content-type.
- **No-cors fetch / 307 redirect** can preserve a POST body cross-site.
- If `application/json` is *strictly* required and preflighted, a classic CSRF is
  blocked — you need XSS or a CORS misconfig (note that as a defense).
- Flash-based JSON CSRF (307 + `navigateToURL`) is **historical** (Flash is dead).

## 7. CORS-enabled CSRF

A CORS misconfiguration (`Access-Control-Allow-Origin` reflects the attacker
origin **and** `Access-Control-Allow-Credentials: true`) lets attacker JS make
**credentialed** cross-origin requests *and read responses*. This both:
- performs the state change (even with a JSON content-type, because preflight is
  allowed), and
- **reads the CSRF token** out of the response, defeating token defenses entirely.

See the `cors` skill when built; this is the cleanest way to beat a
custom-header/JSON-only anti-CSRF design.

## 8. Cross-Site WebSocket Hijacking (CSWSH)

CSRF against the **WebSocket handshake**: the `ws(s)://` upgrade is a normal HTTP
request that carries cookies and is **not** protected by CORS. If the handshake
has no CSRF token and no Origin check, attacker JS opens a credentialed socket and
reads/sends messages as the victim. ([PortSwigger: CSWSH](https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking))

- **Detect:** does the `Sec-WebSocket-Key` handshake validate `Origin`? Is there a
  token in the URL/first frame? If not, it's CSWSH.

## 9. 307 cross-method CSRF

A `307`/`308` redirect **preserves the HTTP method and body**. A simple request
(form POST or `no-cors` fetch) to an attacker endpoint that answers `307
Location: https://target/…` is replayed by the browser against the target with
the same method+body **and the victim's cookies** (`06`). Lets you deliver a
preserved POST body to a cross-origin endpoint that only accepts POST.

## 10. CSRF leading to account takeover (CSRF→ATO)

Not a separate HTTP shape — the *outcome* that turns a CSRF into a critical. Any
of the above becomes ATO when the forged action is: change email → password reset;
add attacker email/phone; add/replace attacker 2FA; link attacker OAuth; or grant
attacker a role/API key. Full escalation playbook in `08`.

---

## Related / adjacent (know the boundary)

- **Cookie tossing / fixation:** a same-site (sibling-subdomain) attacker *sets*
  a cookie in the victim's browser — the engine behind double-submit bypass and
  OAuth-state fixation (`04`, `05`). Not CSRF itself, but its enabler.
- **Clickjacking (UI redress):** the victim *clicks* a disguised real button;
  CSRF fires the request *without* a click. Different mechanism, overlapping
  impact; clickjacking rescues CSRF when a one-time token or user-gesture is
  required (`08`). See the `clickjacking` skill when built.
- **SSRF:** server-side forgery (server makes the request). Unrelated mechanism
  despite the name; see the `ssrf` skill.
- **Open redirect:** on its own low-severity, but the key gadget for SameSite
  Strict bypass (`05`) and Referer laundering (`07`).

---

## Quick comparison

| Variant | HTTP shape | SameSite-sensitive? | Typical severity |
|---|---|---|---|
| Classic state-change | POST form | yes (Lax blocks POST) | med–high (→ATO) |
| GET-based | GET | **no** (Lax sends GET nav) | high (trivial delivery) |
| Method-override | GET→POST/PUT/DELETE | no (sent as GET) | high |
| Login CSRF | POST (pre-auth) | often no | med (chains to ATO) |
| Logout CSRF | GET/POST | varies | low (chains) |
| JSON CSRF | POST + JSON-ish body | yes | med–high |
| CORS-enabled | XHR/fetch credentialed | n/a (JS reads response) | high (token theft) |
| CSWSH | WS handshake | **CORS doesn't apply** | high |
| 307 cross-method | preserved POST | depends on cookie | med–high |
