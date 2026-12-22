---
name: client-side-misc
description: >-
  Deep reference for the client-side bugs that are NOT full XSS but still score:
  HTML injection & content spoofing, dangling-markup token exfiltration,
  injected-form/iframe phishing overlays, base-tag hijack, meta-refresh,
  reflected file download (RFD), relative-path overwrite (RPO), CSS injection &
  pure-CSS exfiltration (attribute-selector char-by-char leak, @import staging,
  font/scrollbar width oracles, :valid form oracles, CSS keylogging, reading CSP
  nonces/hidden tokens), reverse tabnabbing (target=_blank window.opener),
  window.opener.location abuse, client-side open redirect, link manipulation,
  noopener/noreferrer gaps, and DOM-based non-XSS sinks (client-side path
  traversal / CSPT, DOM cookie manipulation, localStorage/sessionStorage
  manipulation, window.name data channel, hashchange and postMessage data flows,
  client-side request forgery). Covers every sub-class, a 50+ technique catalog,
  per-family bypass/evasion, honest (often low/medium/phishing-grade) impact
  framing with a reporting checklist, a payload cheatsheet, and DOM-review
  methodology + tooling. Cross-references ../xss (DOM XSS), ../open-redirect,
  ../prototype-pollution, ../csrf, ../clickjacking, ../cors — covers the gaps
  between them. Use for triaging and exploiting client-side-only issues on
  in-scope / lab / CTF targets.
---

# Client-Side Misc (the non-XSS client-side bugs)

This skill is the **catch-all for client-side issues that are not full script
execution (XSS)** but still have demonstrable impact — data theft, phishing,
CSRF-defense defeat, secret exfiltration, redirect/takeover chains. The common
shape: **untrusted input reaches a client-side sink that is dangerous but does
*not* run attacker JS** — markup that renders without executing, CSS that leaks
by side-channel, navigation APIs an attacker steers, or DOM data sinks
(`fetch` paths, cookies, storage, `window.name`) that forge requests or poison
state.

> **Authorization first.** For systems you own or are explicitly authorized to
> test (signed engagement, in-scope bug bounty, deliberately vulnerable lab,
> CTF). Use `‹placeholders›`, your own collaborator/callback host, and your own
> test accounts for every PoC.

## When to use this skill

Reach for it on an authorized target when:
- your canary **reflects but gets HTML-encoded enough that `<script>`/handlers
  won't fire** — you still have HTML injection, dangling markup, or content
  spoofing,
- a **strict CSP** blocks JS but markup/CSS injection is still possible,
- you find a `target="_blank"` link, a `window.open`, or a JS-driven navigation
  (`location = …`) you can influence,
- a client script routes a URL param/`#hash` into a `fetch`/XHR **path**, a
  **cookie**, **`localStorage`**, or **`window.name`**,
- you need to turn a "low" reflected/DOM finding into a **phishing-grade or
  CSRF/secret-exfil** report.

**If the sink runs script, that's XSS — go to `../xss`.** This skill covers what
is left when it does *not*.

## The one mental model

```
INPUT → [transport: URL param / #hash / body / header / cookie / postMessage / window.name]
      → client handling (JS)
      → SINK that is NOT a script sink:
          · HTML-render sink (innerHTML of inert markup, document.write of a form/iframe/base/meta)
          · CSS sink (style text / injected <style> / attribute)
          · NAVIGATION sink (location/assign/replace/open, a.href, form.action, target)
          · DATA sink (fetch/XHR URL *path*, document.cookie, localStorage, window.name)
      → browser renders / navigates / requests — WITHOUT running your JS
```

Your job: identify which **non-script** sink the input reaches and what
side-effect it yields (leak / navigate / forge / spoof / stage), then frame the
honest impact. Many of these are low/medium or phishing-grade on their own; the
value is in **chaining** (→ ATO, → CSRF, → XSS).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-overview-and-scope.md` | The family map, the boundary vs full XSS, how to triage/severity-frame client-side-only bugs |
| `references/02-html-injection-and-content-spoofing.md` | Scriptless markup injection: dangling markup, injected `<form>`/`<iframe>` phishing, `<base>` hijack, meta-refresh, text/content spoofing, RFD, RPO |
| `references/03-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/04-css-injection.md` | CSS injection & pure-CSS exfiltration (attribute-selector leak, `@import` staging, font/scrollbar oracles, `:valid` oracle, nonce read, CSS keylogging) |
| `references/05-tabnabbing-and-navigation.md` | Reverse tabnabbing, `window.opener` abuse, client-side open redirect, link manipulation, noopener/noreferrer gaps |
| `references/06-dom-non-xss-sinks.md` | Client-side path traversal (CSPT), DOM cookie/storage manipulation, `window.name` channel, hashchange/postMessage data flows, client-side request forgery |
| `references/07-exploitation-and-impact.md` | Phishing, CSRF-token/secret exfil, data theft, tabnabbing credential phishing, chaining into XSS/ATO, reporting checklist with **honest** severity |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste payload library |
| `references/09-methodology-and-tools.md` | DOM review, DevTools, DOM Invader, CSS-exfil tooling, end-to-end workflow |

## Fast triage decision tree

1. **Canary reflects but encoded?** Send `zqx9j"'<>§`. If `<`/`>` render raw but
   handlers don't fire (CSP, sanitizer strips `on*`/`script`) → **HTML injection**
   (`02`): dangling markup, injected form/iframe/base/meta. If only text renders
   (all metachars encoded) → **content/text spoofing** (`02`).
2. **Input lands in a `style=`/`<style>`/CSS context?** → **CSS injection** (`04`).
3. **Input influences a navigation?** (`location`, `a.href`, `window.open`,
   `target`, a server redirect) → **tabnabbing / client-side open redirect**
   (`05`; full redirect taxonomy in `../open-redirect`).
4. **A JS reads your param/hash into a non-script sink?** fetch/XHR *path* →
   **CSPT** (`06`); `document.cookie` → **cookie manipulation** (`06`);
   `localStorage`/`sessionStorage` → **storage manipulation** (`06`);
   `window.name` → **data channel** (`06`).
5. **It reaches a script sink / template?** → not this skill: `../xss`.
6. **Frame the impact honestly** (`07`) and look for a chain.

## Core principles

- **Read the raw response and the JS, not the rendered page.** Context (which
  metachars survived, which sink) decides everything.
- **"No script" ≠ "no bug."** Scriptless injection leaks CSRF tokens and page
  secrets; CSS alone exfiltrates hidden input values; navigation sinks phish in
  the real origin. Modern strict-CSP apps are where these shine.
- **Severity honesty wins triage.** Most of these are low/medium or
  phishing-grade standalone. State that, then show the **chain** that raises it.
- **Chain relentlessly.** CSPT → CSRF (CSPT2CSRF), dangling markup → token theft
  → ATO, open redirect → OAuth token leak, prototype pollution → DOM XSS. The
  single bug is the lead; the chain is the bounty.

## Impact ladder (what to aim for)

```
content spoof / text injection (low, phishing aid)
 → scriptless HTML injection → dangling-markup CSRF-token/secret exfil
 → CSS exfil of hidden tokens / input values (char-by-char)
 → reverse tabnabbing / client-side open redirect → credential phishing in-origin
 → CSPT → CSRF on a state-changing endpoint (bypasses CSRF token) → ATO
 → cookie/storage manipulation → session fixation / auth bypass / stored DOM XSS
 → chain into XSS (../xss) or full ATO
```

Always report the **highest demonstrated** rung with a minimal, safe PoC on your
own infra and test accounts. See `07` for the honest-severity reporting checklist.
