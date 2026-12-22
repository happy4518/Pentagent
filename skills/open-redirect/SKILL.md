---
name: open-redirect
description: >-
  Deep reference for finding and exploiting Open Redirect (a.k.a. unvalidated
  redirects / forwards, URL redirection) in web apps during authorized testing.
  Covers every type (server-side 3xx Location, client-side/DOM via
  location/assign/replace/window.open, HTML meta-refresh, HTML link/anchor,
  header-based Refresh), every redirect sink and parameter (url, next, return,
  returnUrl, redirect, redirect_uri, dest, destination, continue, r, u, goto, to,
  out, target, link, callback, image_url, checkout_url), a catalog of 65+ bypass
  and sink techniques, allowlist/validation bypass permutations (//evil.com,
  https:evil.com, /\evil.com, backslash/slash confusion, trusted@evil.com,
  evil.com#trusted, subdomain/suffix/prefix tricks, path traversal, %2f/%5c
  encoding, double/triple encoding, unicode-dot evil。com, IDN homograph, null
  byte, CRLF, parameter pollution), javascript:/data: → XSS escalation, and the
  impact chains that raise severity (OAuth/SSO redirect_uri code/token theft
  →../oauth-saml, SSRF filter bypass →../ssrf, CSP/allowlist bypass, phishing,
  2FA/reset-link hijack, cookie/credential exfil). Includes copy-paste payload
  library, methodology, and tooling (Oralyzer, OpenRedireX, gf, qsreplace, ffuf,
  nuclei). Use for open-redirect hunting, allowlist-bypass crafting, chaining,
  triage, and writeups on in-scope / lab / CTF targets.
---

# Open Redirect

An open redirect is any place where the application sends the user's browser to a
URL the **attacker controls**, because a redirect target is taken from untrusted
input and used without validating that it points inside the application. The bug is
always the same shape: **attacker-controlled input reaches a navigation sink
(`Location` header, `location`/`location.href`, `meta refresh`, an `<a href>`, or a
JS navigation call) without a correct same-origin/allowlist check.** Mastering it is
10% "does it redirect off-site" and 90% *defeating the validation the developer
bolted on and knowing which chain turns a low/informational finding into a critical one.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, a lab, a CTF).
> Use your **own** collaborator host (‹YOUR-HOST›) as the redirect destination, never
> a real third party, and keep PoCs to the minimum that proves the flaw.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find a redirect driven by a `url`/`next`/`returnUrl`/`redirect_uri`/... parameter,
- classify it as **server-side** (3xx `Location`) vs **client-side/DOM** vs **meta/link**,
- defeat an **allowlist / host-validation** check with a parser-confusion permutation,
- turn a `javascript:`/`data:` redirect sink into **DOM XSS**,
- **chain** the redirect into real impact — OAuth/SSO token theft, SSRF filter bypass,
  reset/2FA-link hijack, phishing — so it scores more than "informational".

## The one mental model

```
INPUT  →  [transport: query / POST body / path segment / fragment #hash / header]
       →  [redirect handler: validates target? allowlist? scheme check?]
       →  SINK  (Location header | <meta refresh> | <a href> | location.* | window.open)
       →  BROWSER  (parses the URL, navigates cross-origin)
```

Your job at each stage: *what does the validator parse, and does the browser parse it
the same way?* Nearly every bypass is a **parser discrepancy** — the validator sees
`https://trusted.com...` and approves, while the browser's URL parser resolves the
authority to `evil.com`. The validator and the navigator disagree about where the URL
points. **The gap between the two parsers is the vulnerability.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Every redirect type (header/3xx, JS/DOM, meta-refresh, HTML-link, header-Refresh), server vs client, and *where* redirects live (login/logout return, SSO/OAuth `redirect_uri`, tracking/click links, language/region switch) |
| `references/02-detection-and-sinks.md` | Redirect parameter-name wordlist, every sink, GET/POST/path/fragment transports, how to find and confirm each |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-bypass-techniques.md` | Every allowlist/validation bypass permutation, grouped and explained (scheme, authority, userinfo, subdomain/suffix, encoding, unicode, CRLF, parameter pollution, path traversal) |
| `references/05-exploitation-and-impact.md` | Chains that raise severity: OAuth/SSO code/token theft (→`../oauth-saml`), SSRF filter bypass (→`../ssrf`), CSP/allowlist bypass, open-redirect→XSS (→`../xss`), reset/2FA hijack, phishing + reporting checklist with severity framing |
| `references/06-payloads-and-cheatsheet.md` | Copy-paste bypass payload library (the big list) |
| `references/07-methodology-and-tools.md` | End-to-end workflow + tooling (Oralyzer, OpenRedireX, gf, qsreplace, ffuf, nuclei, Burp, DOM Invader) |

> The **OAuth `redirect_uri` → code/token theft** mechanics (the single highest-impact
> use of an open redirect) live end-to-end in the adjacent **`../oauth-saml`** skill; the
> **SSRF allowlist-bypass-via-redirect** primitive lives in **`../ssrf`**; and the
> **`javascript:`/`data:` → script execution** payloads live in **`../xss`**. This skill
> references them where the redirect is the entry point and does not duplicate the
> downstream mechanics.

## Fast triage decision tree

1. **Does the target parameter cause an off-site redirect?** Send `‹param›=https://‹YOUR-HOST›`
   and watch for a 3xx with `Location: https://‹YOUR-HOST›` (server-side) or a client
   navigation (DOM). It lands somewhere you control → open-redirect candidate.
2. **Is it validated at all?** If a raw absolute URL already works, you have the bug —
   skip to impact (`05`). If it rejects/normalizes your host, it has a filter → `04`.
3. **Which parser do I need to confuse?** Read how it fails: does it require the string to
   *start with* the trusted host (→ userinfo `@`, backslash authority), *contain* it
   (→ subdomain/path/suffix tricks), or *match a regex* (→ encoding, unicode, CRLF)? Pick
   the matching §B/§C/§D family from the catalog (`03`).
4. **What sink is it?** `Location`/`meta`/`<a href>`/`location.*`. If it is a JS/DOM sink
   that doesn't restrict scheme → try `javascript:`/`data:` for **XSS** (`03` §F, `../xss`).
5. **Chain for severity.** Open redirect alone is often low/informational. Is there an
   OAuth `redirect_uri`, an SSRF fetcher that follows redirects, a password-reset/2FA link,
   or a cacheable response in reach? → `05`. Report the **highest demonstrated** chain.

## Core principles that save requests

- **Confirm the sink type first.** A 3xx `Location` redirect and a `location.href` DOM
  redirect need different payloads and allow different impact (`javascript:` only fires in
  a JS sink). Read the *raw* response / trace the JS before firing the whole payload list.
- **One permutation family at a time.** Learn the validator by sending `//‹YOUR-HOST›`,
  then `https://trusted@‹YOUR-HOST›`, then `https://trusted.‹YOUR-HOST›` — each tells you
  which check exists. Spraying the whole list burns requests and teaches you nothing.
- **The browser is the oracle, not the validator.** A payload that "passes" but the
  browser resolves back to the trusted host is a non-bug. Always verify the *final*
  navigated origin in a real browser, not just a 200/302.
- **`\` and `/` are the same to browsers, different to validators.** Backslash-authority
  (`/\`, `\/`, `\\`) is the single most productive family — try it early (`04` §Authority).
- **Fragments and path segments are inputs too.** DOM redirects frequently read
  `location.hash` — which never reaches the server, so server-side WAFs/logs miss it.
- **Alone it's often informational — so always reach for a chain.** Have the OAuth, SSRF,
  reset-link, and phishing escalations (`05`) ready before you report.

## Impact ladder (what to aim for in a report)

`off-site redirect (phishing / reputation)` → **DOM XSS** if the sink takes `javascript:`/
`data:` (→ cookie/session theft, ATO — `../xss`) → **OAuth/SSO authorization-code or
access-token theft** via `redirect_uri` (→ full account takeover — `../oauth-saml`) →
**SSRF filter bypass** reaching internal/cloud-metadata services (→ `../ssrf`) →
**password-reset / email-verification / 2FA link hijack** (token delivered to attacker) →
**credential phishing** on the real origin (no cert/URL warning). Always state the
*highest demonstrated* rung — and if only the bare redirect is demonstrable, say so and
frame the realistic chain, because that is what moves severity above informational.

> Keep the redirect destination on your own collaborator host and your own test accounts.
> Don't send real users anywhere, don't harvest a real victim's token to "prove" the OAuth
> chain, and respect program rate limits and out-of-scope lists.
