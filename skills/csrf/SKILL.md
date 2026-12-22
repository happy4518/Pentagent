---
name: csrf
description: >-
  Deep reference for finding and exploiting Cross-Site Request Forgery (CSRF)
  in web apps during authorized testing. Covers every variant (classic
  state-change, login CSRF, logout CSRF, JSON CSRF, GET-based, method-based,
  CORS-enabled, 307 cross-method, CSWSH, CSRF→ATO), how to tell if an action is
  CSRF-able (token presence/validation, SameSite, cookie-vs-header auth, custom
  headers, content-type, Referer/Origin checks), a catalog of 60+ techniques,
  CSRF-token-validation bypasses, SameSite/cookie bypasses (Lax default,
  Lax+POST 2-minute window, cookie refresh, sibling domain, client-side redirect
  gadgets, __Host-/__Secure- prefix bypass), content-type/JSON tricks
  (text/plain enctype, multipart, sendBeacon, no-cors), Referer/Origin bypass,
  a copy-paste PoC template library, and impact escalation (email/password
  change ATO, 2FA/email add, fund transfer, privilege change, OAuth linking,
  self-XSS chaining). Use for CSRF hunting, PoC building, token/SameSite bypass,
  triage, and writeups on in-scope / lab / CTF targets.
---

# Cross-Site Request Forgery (CSRF)

> **Authorization:** for systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab,
> CTF). Keep every PoC scoped to your own test accounts and your own host.

CSRF makes a victim's browser send a **state-changing request they did not
intend**, authenticated as them. The bug is always the same shape: the server
performs a sensitive action based on **ambient credentials the browser attaches
automatically** (session cookie, HTTP Basic, client cert, Windows auth) and
**nothing in the request proves the user meant to send it**. If an attacker can
forge every parameter and the browser will attach the credential cross-site, the
action is forgeable. Mastering CSRF is 20% writing the PoC and 80% understanding
*what makes the request un-forgeable* — the token, the SameSite attribute, the
content-type, the Origin check — and how each of those defenses fails.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- decide whether a state-changing action is **CSRF-able** at all,
- defeat a **CSRF token** (missing/weak validation, not session-bound, double-submit),
- bypass **SameSite** cookie restrictions (Lax default, Lax+POST window, sibling domain, redirect gadget),
- force a **JSON / non-simple** request cross-site (text/plain, multipart, 307, sendBeacon),
- bypass a **Referer / Origin** check,
- turn a CSRF into real **impact** (account takeover, 2FA add, fund transfer, privilege change, OAuth linking),
- chain CSRF with self-XSS, clickjacking, or login CSRF.

## The one mental model

```
ATTACKER PAGE  →  browser issues cross-site request
               →  browser DECIDES whether to attach the credential  (SameSite / cookie scope)
               →  request reaches the server with the victim's cookie
               →  server DECIDES whether the request is legitimate    (token? Origin/Referer? content-type?)
               →  STATE CHANGE happens as the victim
```

Two gates stand between you and the forged action: the **browser gate** (will it
send the cookie cross-site?) and the **server gate** (will it accept a request it
can't prove the user initiated?). A CSRF exists when you can get through *both*.
Every technique in this skill opens one gate or the other.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Classic, login, logout, JSON, GET-based, method-based, CORS-enabled, 307 cross-method, CSWSH, CSRF→ATO — how each works, how to detect |
| `references/02-identifying-and-prerequisites.md` | Is this action CSRF-able? Token presence/validation, SameSite, cookie-vs-header auth, custom headers, content-type, Referer/Origin — the prerequisite checklist |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-token-bypass.md` | Every CSRF-token-validation failure and how to exploit it |
| `references/05-samesite-and-cookie-bypass.md` | SameSite Lax default, Lax+POST 2-min window, cookie refresh, sibling domain, redirect gadgets, prefix bypass, current Chrome behavior |
| `references/06-content-type-and-json-csrf.md` | Simple-request rules, text/plain JSON, multipart, enctype tricks, sendBeacon, no-cors, 307 method preservation, dodging preflight |
| `references/07-referer-origin-bypass.md` | Null/suppressed Referer, allowlist regex flaws, missing/spoofed Origin |
| `references/08-exploitation-and-impact.md` | Email/password change → ATO, add email/phone/2FA, fund transfer, privilege/role change, OAuth connect, self-XSS chaining, reporting checklist |
| `references/09-poc-templates-and-cheatsheet.md` | Copy-paste auto-submit form, fetch/XHR, multipart, JSON-via-text/plain, 307, image GET, Burp PoC generator |
| `references/10-methodology-and-tools.md` | Detection workflow, Burp CSRF PoC generator, SameSite testing, two-browser verification |

## Fast triage decision tree

Run these in order the moment you find a state-changing request:

1. **Is there a CSRF token (or custom header) on the request?**
   - **No token, no custom header** → likely CSRF-able; go straight to the browser gate (step 3).
   - **A token exists** → attack the token first (`04`): remove it, blank it, reuse yours, swap method. If any passes, the token is cosmetic.
   - **A non-cookie custom header exists** (`X-Requested-With`, `X-CSRF-Token` added by JS) → a plain cross-site form/image can't set it, but `text/plain`/`no-cors`/form can't either — you need XSS or a CORS misconfig; note it as a strong defense.
2. **Is the token tied to the session?** Log in as two users; take user-A's token and replay it in user-B's request (`04`). If accepted → not session-bound → forgeable.
3. **Will the browser attach the cookie cross-site? (SameSite gate, `05`)**
   - Cookie has **no `SameSite`** → Chrome defaults to **Lax**: top-level **GET** navigation sends it; cross-site **POST** does *not* (except the ≤2-min **Lax+POST** window on freshly-set cookies).
   - **`SameSite=Strict`** → needs a same-site gadget: on-site client-side **redirect**, or a **sibling-domain** XSS/injection.
   - **`SameSite=None; Secure`** → sent on all cross-site requests → no browser gate at all.
   - Can the action be done with **GET**, or via **method override** (`_method=POST`)? That flips a Lax block into a top-level navigation.
4. **Does the server check content-type / Origin / Referer? (`06`, `07`)**
   - JSON body required → try `text/plain` enctype, multipart, or `no-cors` fetch (`06`); if `application/json` is strictly enforced and preflighted → only XSS or a CORS bug gets through.
   - Origin/Referer validated → test header removal (meta referrer), allowlist regex flaws, missing-header skip (`07`).
5. **Pick the minimal PoC** (`09`), prove the state change on your own account, then **escalate impact** (`08`).

## Impact ladder (what to aim for in a report)

```
CSRF proof (benign field flips)
 → change victim's email / add attacker email → password reset → ACCOUNT TAKEOVER
 → add attacker phone / disable or add attacker 2FA → durable ATO
 → OAuth/social account linking → ATO without credentials
 → fund transfer / purchase / API-key or webhook creation
 → privilege/role change (grant attacker admin) → tenant-wide impact
 → login CSRF (victim into attacker's account) → harvest victim's actions
 → chain: CSRF plants a self-XSS value → stored XSS against the victim
```

Always report the **highest demonstrated** rung with a minimal reproducible PoC.

## Core principles that save requests

- **A token you can remove, blank, or reuse is not a token.** Test those three
  first (`04`) before assuming the endpoint is protected.
- **SameSite is the *browser* gate, the token is the *server* gate.** You must beat
  both. A tokenless action is still safe if `SameSite=Lax`+POST holds — and a
  token is still useless if the cookie is `SameSite=None`.
- **GET is the master key.** If the action works via GET (or a method-override
  param), SameSite Lax stops protecting it and the PoC becomes a one-line `<img>`.
- **"Requires JSON" is rarely fatal.** `text/plain` enctype, multipart, and
  `no-cors` fetch send bodies the server often still parses (`06`).
- **Self-CSRF / "needs login" is a lead, not a dead end** — login CSRF, OAuth
  linking, and cookie tossing all weaponize same-site/own-account quirks (`01`, `08`).
- **Always verify in a real second browser**, logged in as the victim, with your
  own session absent — Burp's Repeater lies about cookie behavior (`10`).

> Keep PoCs on your own test accounts and your own collaborator host. Don't flip
> real users' settings, move real funds, or self-propagate. Demonstrate the
> ceiling with a single safe request. See the handler's note on gated environments.
