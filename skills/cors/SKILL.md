---
name: cors
description: >-
  Deep reference for finding and exploiting CORS (Cross-Origin Resource Sharing)
  misconfigurations in web apps and APIs during authorized testing. Covers every
  misconfiguration variant (arbitrary origin reflection + Access-Control-Allow-
  Credentials:true, wildcard pitfalls, trusted null origin, trusted-subdomain-
  via-XSS, http/insecure-origin trust that breaks TLS, partner/third-party trust,
  over-broad Vary, wildcard+credentials false positives), every origin-validation
  flaw (missing regex anchors, unescaped dot, prefix target.com.evil.com, suffix
  eviltarget.com/nottarget.com, substring/includes, startsWith/endsWith, trailing
  dot, port & scheme confusion, userinfo/@, browser-tolerated special-char hosts
  _ - { } ` | ^ % @, subdomain wildcard, IP vs host, IDN/punycode), a catalog of
  50+ techniques, every null-origin production method (sandboxed iframe, data:,
  cross-origin redirect, blob, file://, meta-refresh), credentialed exfiltration
  and chaining (XSS-on-subdomain, subdomain takeover, DNS rebinding, internal/
  intranet pivot), ACAO cache poisoning, copy-paste fetch/XHR PoCs, detection
  workflow + tooling (Corsy, CORScanner, CorsMe, Burp), and impact escalation
  with a reporting checklist. Use for CORS hunting, origin fuzzing, PoC crafting,
  bypass, triage, and writeups on in-scope / lab / CTF targets.
---

# CORS Misconfiguration

CORS is a controlled relaxation of the Same-Origin Policy (SOP): response headers
that tell the browser *which other origins are allowed to read this response*. The
bug is always the same shape: **the server trusts an attacker-influenceable `Origin`
and tells the browser to hand the cross-origin response (often with the victim's
cookies attached) back to attacker JavaScript.** Mastering it is 20% payloads and 80%
understanding *which origins the server will accept, whether credentials flow, and
what the response actually contains worth stealing.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Demonstrate reads against **your own test account**, exfiltrate
> only to **your own collaborator host**, and never pivot to data or hosts outside scope.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find an endpoint that reflects/allows an attacker origin with credentials,
- figure out exactly **how the origin allowlist is checked** and the minimal bypass,
- produce a **`null` origin** the server trusts, or a **look-alike domain** that passes
  a broken regex/string check,
- turn an echoed `Access-Control-Allow-Origin` into **readable authenticated data**
  (API keys, PII, CSRF tokens) → account takeover,
- pivot a credential-less wildcard into **internal/intranet reads** via the victim's
  browser,
- chain **XSS on a trusted subdomain**, a **subdomain takeover**, or **DNS rebinding**
  into a CORS read.

## The one mental model

```
ATTACKER PAGE  →  fetch(victim-API, {credentials:'include'})
   → BROWSER sends the request WITH the victim's cookies (SOP never blocked SENDING)
   → SERVER decides, from the Origin header, what ACAO/ACAC to return
   → BROWSER gates the READ:  can attacker JS read the body?
        readable  ⇔  ACAO == Origin (or * for non-cred)  AND  (ACAC:true if credentialed)
```

Your job: *will the server emit an `Access-Control-Allow-Origin` my page is allowed to
read, and will `Access-Control-Allow-Credentials: true` ride along so the response is
the victim's authenticated one?* A reflected ACAO with no `ACAC` leaks only
*unauthenticated* content; add `ACAC:true` and it is the victim's session. **Origin
acceptance + credentials + sensitive body is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | SOP, every CORS header (ACAO/ACAC/ACAM/ACAH/ACMA/`Vary:Origin`), simple vs preflighted requests, the exact exploitability condition, and what CORS does **not** protect |
| `references/02-misconfiguration-types.md` | Every misconfig variant: origin reflection + `ACAC:true`, wildcard pitfalls, trusted `null`, trusted-subdomain-via-XSS, http-origin/TLS break, partner trust, over-broad `Vary`, `ACAC`+wildcard false positive |
| `references/03-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/04-origin-validation-bypass.md` | Every origin-parser/allowlist flaw with a concrete look-alike origin + all `null`-origin production methods |
| `references/05-exploitation-and-impact.md` | Exfiltrating data/keys/PII/CSRF tokens, chaining internal APIs, DNS rebinding, ACAO cache poisoning, reporting checklist |
| `references/06-poc-and-cheatsheet.md` | Copy-paste credentialed `fetch`/XHR exfil PoCs for each misconfig + the origin test list |
| `references/07-methodology-and-tools.md` | Detection workflow, origin fuzz lists, Corsy/CORScanner/CorsMe/Burp |

## Fast triage decision tree

1. **Does the endpoint speak CORS at all?** Resend any authenticated request with
   `Origin: https://evil.example` (always add an Origin — some servers emit CORS
   headers *only* when one is present). Look for `Access-Control-Allow-Origin` in the
   response.
2. **What did ACAO come back as?**
   - Echoes `https://evil.example` → **arbitrary origin reflection** (catalog §B1).
   - `null` → test the **`null` trust** path (§C).
   - `*` → check for credentials; `*`+creds is a browser-blocked **false positive**,
     but `*` with no creds on *sensitive/internal* data is still a finding (§F1).
   - A fixed trusted origin only → probe the **allowlist check** for a bypass (§D).
3. **Did `Access-Control-Allow-Credentials: true` ride along?** If yes → you can read
   the **victim's authenticated** response → aim for ATO. If no → you can only read
   *unauthenticated* responses (internal-network pivot, public-but-sensitive data).
4. **Pick the minimal origin that the server accepts** (`04`), build the credentialed
   `fetch` PoC (`06`), then escalate impact (`05`).

## Core principles that save requests

- **Always send an `Origin` header** when probing — the whole class is invisible
  otherwise. Probe one origin variant at a time to learn the check.
- **Reflection without `ACAC:true` is usually a low/info finding** for authenticated
  data (the browser won't attach cookies for a readable response), but is real for
  wildcard-on-internal (`§F1`). Don't over-claim.
- **`ACAO:*` + `ACAC:true` does not work** — browsers refuse to expose a credentialed
  response under a wildcard. It's the most common false positive; verify in a real
  browser, not just by eyeballing headers.
- **The allowlist is code** — most bypasses are a `startsWith`/`endsWith`/unanchored-
  regex/unescaped-dot flaw (`04` §D). Enumerate the permutations; one usually lands.
- **`null` is trivially forgeable** (sandboxed iframe), so a trusted `null` origin is
  always exploitable — treat it like reflection.
- **No bypass? Chain it.** XSS on *any* trusted subdomain, a dangling-DNS subdomain
  takeover, or DNS rebinding each turn a "correct" allowlist into a read (`§E`).

## Impact ladder (what to aim for in a report)

reflected ACAO PoC → read a cross-origin **unauthenticated** body → with `ACAC:true`,
read the **victim's authenticated** response → lift **API keys / PII / session data /
CSRF tokens** → use the token to perform state-changing actions → **account takeover**
(change email/password, add OAuth/API key) → if the victim is **admin/staff** or the
API is **internal/intranet**, pivot to tenant-wide reads / internal services via the
victim's browser. Always state the *highest demonstrated* rung.

> Keep every demonstration on your own test accounts, exfiltrate only to your own
> collaborator host, and prefer printing a single non-sensitive field
> (`document.domain`, a masked key) over dumping real user data to prove the read.
