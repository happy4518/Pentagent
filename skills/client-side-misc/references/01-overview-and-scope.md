# Overview & Scope — the client-side-misc family map

This skill owns the **client-side bugs that are not full XSS**. They share one
property: attacker input reaches a sink in the browser that produces an unwanted
effect **without executing attacker-controlled JavaScript**. That boundary is
what separates "this skill" from `../xss`, and it is also what makes these bugs
easy to under-triage — they look harmless until you chain them.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha/quirk · `★` high-signal.

---

## The family map

| Family | Sink type | What the attacker gets | Standalone severity | File |
|--------|-----------|------------------------|---------------------|------|
| **HTML injection (scriptless)** | inert markup renders | dangling-markup data exfil, injected phishing form/iframe, resource repoint via `<base>`, forced nav via meta-refresh | low→high (depends on what leaks) | `02` |
| **Content / text spoofing** | text node | fake messages, fake login prompts, misinformation | low (phishing aid) | `02` |
| **Reflected File Download (RFD)** | `Content-Disposition`/URL filename | victim downloads attacker-named executable from trusted domain | medium (Windows) | `02` |
| **Relative Path Overwrite (RPO)** | base URL / relative resource resolution | load attacker CSS/JS via path confusion → CSS injection or scriptless | low→medium (context) | `02`, `04` |
| **CSS injection / exfiltration** | `style`/`<style>`/CSS attr | char-by-char leak of hidden inputs, CSRF tokens, CSP nonce; keylog via CSS | medium (data theft, no JS) | `04` |
| **Reverse tabnabbing** | `target=_blank` / `window.open` opener | repoint opener tab to phishing clone | low→medium (phishing) | `05` |
| **Client-side open redirect** | `location`/`assign`/`replace` from source | redirect to attacker; OAuth/token leak chains | low→high (chain) | `05`, `../open-redirect` |
| **Link manipulation** | `a.href`/`form.action` from source | hijack a trusted link/submit target | low→medium | `05` |
| **Client-side path traversal (CSPT)** | `fetch`/XHR **path** | reroute an authenticated request → CSRF/secret-read | medium→high (chain) | `06` |
| **DOM cookie manipulation** | `document.cookie` | set/overwrite cookies → fixation, scope confusion, cache/parser bugs | low→medium | `06` |
| **DOM storage manipulation** | `localStorage`/`sessionStorage` | poison client state read later into a sink → stored DOM issues | low→medium (chain) | `06` |
| **`window.name` channel** | `window.name` | cross-navigation data smuggling (feeds other sinks) | low (primitive) | `06` |
| **hashchange / postMessage data flow** | non-script sinks | state change, nav, data write without JS exec | low→medium | `06` |
| **Client-side request forgery** | `fetch` to relative/derived path | forge in-session requests from the client | medium (chain) | `06` |

---

## The boundary vs full XSS (the single most important call)

Ask: **does attacker-controlled script run in the page's origin?**

- **Yes** → it is XSS. Even if the vector feels "client-side misc" (DOM
  clobbering, prototype pollution → `innerHTML`, postMessage → `eval`), if the
  payoff is script execution it belongs to `../xss` (and `../prototype-pollution`
  for the pollution primitive). This skill *references* those; it does not
  duplicate them.
- **No, but something bad still happens** → **this skill.** The markup renders
  inert, the CSS leaks by layout/resource side-channel, the navigation goes
  somewhere attacker-chosen, or a data sink forges a request / poisons state.

⚑ The same injection point often supports **both**: an `innerHTML` sink is XSS if
`<img onerror>` fires, but if a sanitizer strips handlers you may still have
*scriptless* HTML injection (dangling markup, injected form). Always test the
scriptless fallback when script is filtered — that is this skill's bread and
butter and the reason it exists alongside `../xss`.

### Decision table

| Observation | Class | Skill |
|-------------|-------|-------|
| `<img onerror>` / `<svg onload>` fires | XSS | `../xss` |
| `innerHTML` renders markup but handlers stripped/CSP-blocked | scriptless HTML injection | **this** `02` |
| Input lands inside `style=`/`<style>` | CSS injection | **this** `04` |
| `__proto__[...]` reaches a sink → script | prototype pollution → XSS | `../prototype-pollution`, `../xss` |
| `__proto__[...]` reaches a non-script client sink | pollution gadget (client) | `../prototype-pollution` (note it here) |
| Server-side redirect to attacker `Location` | open redirect | `../open-redirect` |
| Client JS sets `location` from a source | client-side open redirect | **this** `05` |
| `fetch(userControlledPath)` reroutes a request | CSPT | **this** `06` |
| CSRF on a form with no token | CSRF | `../csrf` |
| CSPT reroutes to a state-changing endpoint, auto-attaching the token | CSPT2CSRF | **this** `06` (+ `../csrf`) |
| Frameable sensitive action, clickjack | clickjacking | `../clickjacking` |
| `Access-Control-Allow-Origin` reflects attacker | CORS | `../cors` |

---

## Why these matter now (the strict-CSP era)

A well-configured app with a strict nonce-based CSP (`script-src 'nonce-…'
'strict-dynamic'; object-src 'none'; base-uri 'none'`) kills most XSS payloads.
But CSP does **not** stop:
- **dangling-markup** token exfiltration (markup, not script) — though
  `base-uri 'none'` + a leading legitimate `<base target>` and Chrome's raw-`<`
  URL blocking cut specific variants (see `02`, PortSwigger research);
- **CSS injection** leaking hidden values (CSP `style-src` rarely blocks the
  *selectors*, and `img-src`/`font-src`/`connect-src` are often permissive);
- **client-side open redirect / tabnabbing** (navigation, not script);
- **CSPT** (same-origin `fetch`, fully CSP-legal);
- **cookie / storage / window.name** manipulation.

So on hardened targets these are frequently the *only* client-side bugs left —
and they chain into the high-severity findings CSP was supposed to prevent.

---

## Triage & severity framing (be honest)

Triagers reject inflated client-side reports fast. Frame every finding as:

1. **What renders/happens** (raw evidence: the injected markup, the extra
   request, the navigation).
2. **What an attacker controls** and the **precondition** (user click? JS
   disabled? specific browser? attacker-set cookie?).
3. **Standalone impact, honestly stated** — most are:
   - *Low:* content/text spoofing, link manipulation needing interaction,
     `window.name` primitive alone, storage write with no downstream sink.
   - *Medium:* reverse tabnabbing → credible phishing, client-side open redirect,
     RFD (Windows), CSS exfil of a low-value value, cookie manipulation.
   - *High (usually via chain):* dangling-markup/CSS exfil of a **CSRF token or
     session secret**, CSPT2CSRF on a security-relevant endpoint, any of these
     chained to ATO or XSS.
4. **The chain** that raises it — this is where the bounty is. See `07`.

⚑ Program scope matters: many programs mark **self-only** content spoofing,
**interaction-heavy** tabnabbing, or **platform-level** open redirects (e.g. a
vendor's documented `?redirect=` behaviour) as informational/out-of-scope. Check
the program's exclusions before spending a day on a low. (Owner's memory note:
Shopify `/discount?redirect` open redirect is OOS platform behaviour, not
XSS-escalatable.)

---

## What this skill deliberately does NOT cover (go here instead)

- Script execution of any kind → `../xss` (incl. DOM XSS sources/sinks, DOM
  clobbering → script, mXSS, CSTI).
- The prototype-pollution primitive and its gadget taxonomy →
  `../prototype-pollution` (this skill only notes pollution → *non-script* client
  sinks).
- Server-side / full open-redirect taxonomy and parser tricks →
  `../open-redirect` (this skill covers the *client-side DOM* variant and its
  tabnabbing/phishing payoff).
- CSRF fundamentals, token design, SameSite → `../csrf` (this skill covers
  CSPT→CSRF and client-side request forgery that *bypasses* those tokens).
- Framing/UI-redress → `../clickjacking`. Cross-origin read via ACAO → `../cors`.
