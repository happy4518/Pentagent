# Identifying CSRF & Prerequisites

**Before writing any PoC, prove the action is forgeable.** A "valid CSRF" needs
*all* of the following to line up. Each row is a gate; if the app closes any gate
you can't open, there's no CSRF (note the blocker honestly). This file is the
checklist you run against every state-changing request.

Probe order: pick a sensitive request from proxy history, then walk the gates
below top-to-bottom, changing **one thing at a time** so you learn the actual
control instead of burning a full PoC and guessing why it failed.

---

## The five prerequisites of a valid CSRF

A request is CSRF-able when **all five** hold:

1. **It does something worth forging** — a state change (write), not a read.
2. **Auth is ambient** — credential attached by the browser automatically (cookie,
   HTTP Basic, NTLM/Kerberos, client cert), *not* a header the page must set.
3. **The browser will attach it cross-site** — SameSite + cookie scope permit it
   (or you have a same-site gadget).
4. **No unpredictable parameter** — you can determine/guess every field the server
   requires (no current-password, no server-issued nonce you can't obtain).
5. **The server doesn't prove intent** — no valid token, no enforced Origin/Referer,
   no custom-header requirement you can't satisfy.

Miss any one → not CSRF (or needs a chain). The rest of this file is how to test
each gate.

---

## Gate 1 — Is there a state change?

- Reads (GET of your own data) are not CSRF. You need a **write**: settings, money,
  roles, content, auth factors, session (login/logout).
- ⚑ A **GET that writes** ("GET with side effects") is both a bug and the easiest
  CSRF to deliver — flag it specifically.

## Gate 2 — How is the session authenticated?

Look at the request. What proves who you are?

| Auth carrier | CSRF-able? | Note |
|---|---|---|
| **Session cookie** | ✅ (subject to SameSite) | the classic case |
| **HTTP Basic / Digest** | ✅ | browser re-sends automatically cross-site |
| **NTLM / Kerberos (Windows auth)** | ✅ | intranet CSRF; auto-attached |
| **TLS client certificate** | ✅ | auto-presented |
| **`Authorization: Bearer` header** | ❌ | page must set it → not ambient → **not** CSRF |
| **Custom header `X-Auth-Token` set by JS** | ❌ | a cross-site page can't set it |

★ The single biggest CSRF-killer is an app that auths via a **header the JS adds**
(bearer token, custom header) instead of a cookie. If the sensitive request's auth
lives in a header, a classic CSRF is impossible — pivot to XSS or CORS.

## Gate 3 — Will the browser send the cookie cross-site? (SameSite)

Read the `Set-Cookie` for the session cookie (or current cookie in DevTools →
Application → Cookies). Full exploitation detail in `05`.

| `SameSite` value | Cross-site behavior | What you need |
|---|---|---|
| **absent** | Chrome treats as **Lax** by default ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions)) | top-level **GET** works; POST only in ≤2-min **Lax+POST** window |
| **`Lax`** | GET top-level nav only | make the action a GET / method-override, or redirect gadget |
| **`Strict`** | **no** cross-site send | same-site gadget: on-site client-side redirect, or sibling-domain XSS |
| **`None; Secure`** | sent on **all** cross-site | no browser gate — only the server gate remains |

⚑ `SameSite=None` *without* `Secure` is rejected by modern browsers (cookie not
set). ⚑ The Lax default and the 2-minute Lax+POST window are the two facts that
decide most modern CSRF outcomes (`05`).

## Gate 4 — Are all parameters known/guessable?

- Enumerate every field the server *requires* (not just what the UI sends). Strip
  optional fields to find the minimal set.
- ⚑ A **re-authentication field** (current password, current OTP) closes this gate —
  unless the app accepts a blank/absent one, or the reauth is itself CSRF-able.
- ⚑ A server-issued **nonce** you can't predict/obtain closes it — unless it's a
  CSRF token you can bypass (Gate 5) or leak (XSS/CORS/dangling-markup).

## Gate 5 — Does the server prove the request was intended?

Four server-side defenses; test each (details in `04`, `06`, `07`):

**(a) CSRF token.** Is there a token param/header on the request?
- Remove it → still works? → *validation depends on presence* (`04`).
- Blank it → still works?
- Swap method POST→GET → still checked? (`04`)
- Take **another user's** valid token → accepted? → *not session-bound* (`04`).
- Is it **static/predictable** (same every session, derived from username/time)?
- Is it only in a **cookie** (double-submit)? → cookie-injection bypass (`04`, `05`).

**(b) Origin / Referer check.** (`07`)
- Remove `Referer` (meta referrer policy) → does the check skip?
- Does a crafted `Referer`/`Origin` (suffix/substring/subdomain) pass an allowlist?
- Is `Origin` required, or only checked when present?

**(c) Content-Type enforcement.** (`06`)
- Does it demand `application/json`? Try `text/plain`, multipart, missing CT.
- Does changing CT to a simple value still get parsed?

**(d) Custom-header requirement.** (e.g. `X-Requested-With: XMLHttpRequest`)
- A cross-site **form/image/navigation cannot set arbitrary headers**, and a
  cross-origin **fetch/XHR can't set non-safelisted headers without triggering a
  preflight** the server can reject. So a required custom header is a real defense
  — unless you have XSS (same-origin) or a permissive CORS policy.

---

## Deciding "valid CSRF" fast

```
state change? ──no──▶ not CSRF (maybe info leak)
   │yes
auth ambient (cookie/basic/cert)? ──no (bearer/custom hdr)──▶ not CSRF → pivot XSS/CORS
   │yes
cookie sent cross-site (SameSite)? ──Strict, no gadget──▶ need sibling/redirect gadget (05)
   │yes/weak
all params known? ──no (current-pw/nonce)──▶ blocked unless leakable/bypassable
   │yes
server proves intent? ──valid token/Origin/CT/custom-hdr enforced──▶ bypass (04/06/07) or report blocked
   │no / bypassable
          ▼
      VALID CSRF → build PoC (09) → escalate impact (08)
```

## What to record for each candidate

- Exact request (method, path, body, content-type, the token/header present).
- Session cookie's `SameSite` + `Secure` + scope (Domain/Path) + name prefix.
- Which gate each defense sits at and how it failed (or held).
- Minimal parameter set that still triggers the action.
