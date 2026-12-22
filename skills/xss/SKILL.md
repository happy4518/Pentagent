---
name: xss
description: >-
  Deep reference for finding and exploiting Cross-Site Scripting (XSS) in web
  apps during authorized testing. Covers every type (reflected, stored, DOM,
  blind, self, mutation/mXSS, universal/UXSS, client-side template injection),
  every injection context and breakout, a catalog of 70+ techniques, WAF/filter
  evasion, CSP bypass, DOM source/sink analysis, DOMPurify/sanitizer bypass,
  framework-specific vectors (Angular/AngularJS/React/Vue), polyglots, payload
  libraries, and impact escalation (account takeover, token theft, blind-XSS
  callbacks). Use for XSS hunting, payload crafting, filter bypass, triage, and
  writeups on in-scope / lab / CTF targets.
---

# Cross-Site Scripting (XSS)

XSS is the execution of attacker-controlled script in a victim's browser in the
security origin of a trusted site. The bug is always the same shape: **untrusted
input reaches an HTML/JS/DOM sink without correct context-aware output encoding or
sanitization.** Mastering it is 20% payloads and 80% understanding *where your input
lands and how the browser parses it*.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find reflected / stored / DOM / blind XSS,
- figure out the **context** your input lands in and the minimal breakout,
- craft a payload that survives a **filter or WAF**,
- bypass a **CSP**,
- bypass an HTML **sanitizer** (DOMPurify et al.) via mXSS,
- turn a proof-of-concept `alert()` into real **impact** for a report.

## The one mental model

```
INPUT  →  [transport: URL / body / header / cookie / WS / stored field]
       →  [server-side or client-side handling]
       →  SINK  (HTML body | attribute | JS | URL | CSS | sanitizer | DOM API)
       →  BROWSER PARSER  (HTML → DOM → JS)
```

Your job at each stage: *what encoding/filtering is applied, and does it match the
sink's context?* A value that is safe in an HTML text node can be lethal in a
`<script>` block, a URL attribute, or after a sanitizer re-parses it. **Context is
everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Reflected, stored, DOM, blind, self, mXSS, UXSS, CSTI — how each works, how to detect, how it differs |
| `references/02-contexts-and-breakouts.md` | Every context your input can land in and the exact breakout for each |
| `references/03-techniques-catalog.md` | **The enumerated 70+ technique catalog** — the core of this skill |
| `references/04-waf-and-filter-bypass.md` | Defeating blacklists, regex filters, and commercial WAFs |
| `references/05-csp-bypass.md` | Content-Security-Policy bypass playbook |
| `references/06-dom-xss.md` | Sources, sinks, and DOM-only exploitation |
| `references/07-mxss-and-sanitizer-bypass.md` | Mutation XSS and DOMPurify/sanitizer bypass |
| `references/08-framework-specific.md` | Angular/AngularJS sandbox escapes, React `dangerouslySetInnerHTML`, Vue, CSTI |
| `references/09-polyglots-and-payloads.md` | Polyglots, encodings, and a copy-paste payload library |
| `references/10-exploitation-and-impact.md` | Cookie/session theft, ATO, keylogging, CSRF-token theft, pivoting, blind-XSS infra |
| `references/11-methodology-and-tools.md` | End-to-end hunting workflow + tooling (Burp, Dalfox, XSStrike, DOM Invader, etc.) |

## Fast triage decision tree

1. **Does my canary reflect?** Send `zqx9j"'><svg/onload` as a benign-ish marker
   value (use a random canary). Grep response bodies, headers, and any
   stored/admin surface + out-of-band logs.
   - Reflects in the immediate response → *reflected* candidate.
   - Shows up later / elsewhere / in another user's view → *stored* candidate.
   - Never in HTTP but a client script consumes it → *DOM* candidate (open DOM
     Invader / review JS).
   - Never visible to you at all but lands in logs/support/admin → *blind*
     candidate (plant a callback payload, see `10-exploitation-and-impact.md`).
2. **What context did the canary land in?** (See `02-contexts-and-breakouts.md`.)
   Look at the *raw* HTML, not the rendered page.
3. **What got encoded?** Note exactly which of `< > " ' / & { } ( )` ` survived.
   That tells you which breakout from the catalog is viable.
4. **Pick the minimal breakout** → prove execution → then weaponize + escalate.

## Core principles that save requests

- **Reflect-test one metacharacter at a time** (`<`, then `"`, then `'`, then `` ` ``)
  to learn the filter instead of burning a full payload and getting blocked.
- **Read the raw response**, never the rendered DOM, when classifying context.
- **The parser is your ally** — HTML, SVG/MathML foreign-content, and template
  re-parsing all have quirks you can weaponize (`07-mxss-and-sanitizer-bypass.md`).
- **No-parentheses / no-alphanum / no-quotes** variants exist for almost every
  payload; don't give up because one character is filtered (`03` §C/§D).
- **Blind ≠ unexploitable.** Route it to a collaborator/callback host.
- **Self-XSS is a lead, not a dead end** — chain with CSRF, login-CSRF, clickjacking,
  or cache poisoning (`10`).

## Impact ladder (what to aim for in a report)

`alert(1)` PoC → read DOM / CSRF token → steal session cookie (if not `HttpOnly`) →
make authenticated requests as the victim via `fetch` → **account takeover** (change
email/password, add OAuth, exfiltrate API keys) → if it fires in an **admin/staff**
context, pivot to **RCE-adjacent** admin features or stored backdoors. Always state
the *highest demonstrated* impact.

> Keep payloads scoped to the engagement. Use your own collaborator host, don't
> pivot to systems outside scope, and prefer `print()`/`document.domain` or a
> same-origin beacon over noisy third-party calls when demonstrating to a client.
