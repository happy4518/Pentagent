# Methodology & Tooling

A repeatable workflow for finding CSRF across one app or a wide scope, plus the
tools that make each step fast and the verification discipline that stops false
positives. **The #1 CSRF false-positive source is testing in Burp** (which attaches
cookies it holds and ignores SameSite) instead of a real cross-site browser — so
the two-browser verification at the end is not optional.

---

## End-to-end workflow

### 1. Map state-changing actions
- Proxy everything through **Burp** (or Caido/ZAP). Browse the whole app
  authenticated; exercise every settings/profile/billing/admin/auth flow.
- From proxy history, list every **non-idempotent** request: `POST`/`PUT`/`PATCH`/
  `DELETE`, and any **GET that mutates** (logout, toggles, "confirm" links).
- For each, note: method, path, body + content-type, the **auth carrier** (cookie?
  bearer? basic?), and whether a token/custom-header is present (`02`).

### 2. Triage each action against the five prerequisites (`02`)
- State change? ambient auth? cookie sent cross-site? all params known? server
  proves intent? Drop anything that fails a gate you can't open, keep the rest.

### 3. Read the session cookie (`05`)
- DevTools → Application → Cookies (or the `Set-Cookie`): record `SameSite`,
  `Secure`, `Domain`, `Path`, and any `__Host-`/`__Secure-` prefix. This decides the
  whole browser-gate strategy before you touch a payload.

### 4. Attack the server gate (token / content-type / Origin)
- **Token:** remove → blank → method-swap → reuse-another-user's → double-submit →
  predictable (`04`), one change at a time in Repeater.
- **Content-type:** if JSON, try `text/plain`/form/multipart/no-cors (`06`).
- **Origin/Referer:** strip header, test allowlist flaws (`07`).

### 5. Attack the browser gate (SameSite)
- Lax/default → GET or method-override or Lax+POST window (`05`).
- Strict → client-side redirect gadget or sibling-domain foothold (`05`).
- `None` → no gate; proceed.

### 6. Build the minimal PoC and VERIFY cross-site (`09`, below)
- Smallest body that still triggers the action; host it off-origin; confirm the
  **actual state change** in a second browser logged in as the victim.

### 7. Escalate + document
- Push to the highest safe impact (`08`), capture raw request + working PoC +
  browsers verified + timing (for Lax+POST), and the remediation.

---

## Two-browser / two-profile verification (do this before reporting) ★

A CSRF is only real if the **victim's browser** sends the action cross-site with the
victim's cookie. Prove it:

1. **Browser A (victim):** log in to the target as your test-victim account. Do
   **not** have your attacker session here.
2. **Browser B / attacker infra:** host the PoC on a different origin
   (`https://‹attacker-host›/`), not on the target.
3. In **Browser A**, open the attacker URL. Watch the action fire.
4. **Confirm the state change** in the victim's account UI/API — a `200`/redirect is
   not proof (CSRF defenses often return 200 then ignore the request).
5. Repeat in **each** browser your victims use — Chrome, Firefox, Safari differ on
   SameSite defaults, the Lax+POST window, and cookie-prefix parsing (`05`).
6. For **Lax+POST**, time it: fire at ~T+10s (fresh cookie) and ~T+150s (expired
   window) to show the boundary.

⚑ Burp Repeater/Intruder attach whatever cookies Burp stores and **do not model
SameSite** — use them to probe the *server* gate (token/CT/Origin), never to
"confirm" the SameSite/browser gate.

---

## Tools

### Proxies / manual
- **Burp Suite (Pro)** — Repeater for gate testing; **Engagement tools → Generate
  CSRF PoC** (auto-submit form / fetch / XHR, omits cookies); match/replace to drop
  tokens or headers at scale; **Collaborator** for blind/OAST exfil of leaked
  tokens; Organizer to track candidate requests.
- **Burp Community / ZAP / Caido** — manual repeater + a CSRF scanner/alert; Caido's
  workflows are good for bulk token-presence checks.
- **Browser DevTools** — Application→Cookies (SameSite/prefix), Network→copy as
  fetch, and the console to run `fetch`/`sendBeacon` PoCs live.

### Detection / scanning
- **ZAP** — passive "Absence of Anti-CSRF Tokens" + active CSRF scan rules; good for
  flagging tokenless forms across a crawl.
- **Burp Scanner** — flags missing/weak CSRF tokens and some SameSite issues.
- **Nuclei** — templated checks for known CSRF/CORS/`SameSite=None` patterns and
  specific CVEs (e.g. prefix/double-submit bugs).
- **XSRFProbe** — dedicated CSRF audit toolkit: token entropy analysis, PoC
  generation, header/cookie checks.
- **retire.js / source review** — spot framework defaults (Django/Rails/Laravel CSRF
  middleware) and whether they're enabled on the route.

### Cookie / SameSite testing
- **DevTools + a second browser profile** (the real test, above).
- **`samesite.sh`-style curl probes** / manual `curl` to read `Set-Cookie` flags.
- **PortSwigger CSRF labs** to calibrate current browser behavior on Lax+POST,
  method override, redirect-gadget, sibling-domain, cookie-refresh. ([CSRF learning path](https://portswigger.net/web-security/learning-paths/csrf))

### Recon / scale (wide scope)
- `katana`/`hakrawler`/`gau` to collect endpoints; grep for state-changing routes
  (`/change`, `/update`, `/delete`, `/transfer`, `/link`, `/invite`, `/role`).
- `gf`/`qsreplace` to bucket requests; a script to flag **forms without a token** and
  **cookies with `SameSite=None`/absent** across the scope.

### References / payloads
- [PortSwigger CSRF](https://portswigger.net/web-security/csrf) + its bypass pages
  (token / SameSite / Referer).
- [PayloadsAllTheThings — CSRF](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CSRF%20Injection).
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) (know the defenses to know the bypasses).
- [HackTricks — CSRF](https://book.hacktricks.wiki/en/pentesting-web/csrf-cross-site-request-forgery.html).

---

## Scaling across a wide scope (bug bounty)

```
authenticated crawl → list non-idempotent requests + GET-with-side-effects
   → per request: token present? SameSite of session cookie? content-type? Origin check?
   → bucket: (no token) × (cookie Lax-GETable | None | Lax+POST | Strict+gadget)
   → auto-generate PoCs for the easy buckets (GET-based, tokenless POST on None)
   → manual gate-bypass on the rest (04/05/06/07)
   → two-browser verify every hit before reporting
```

**Fast wins to grep for first:** GET-based state changes; forms with **no** token;
session cookies with `SameSite=None` or **no** SameSite on a POST that works in the
Lax+POST window; double-submit tokens (body==cookie); OAuth linking callbacks with
**no** `state`.

> ⚑ A scanner "missing anti-CSRF token" alert is a **lead**, not a bug: the app may
> rely on SameSite, a custom header, or per-request Origin checks. Always walk the
> gates (`02`) and prove execution in a real cross-site browser. Keep all activity in
> scope and respect program rate limits / out-of-scope lists.
