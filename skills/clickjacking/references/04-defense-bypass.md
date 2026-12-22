# Defense Bypass

Every framing defense and how it fails. Two families: **header defenses** (`X-Frame-Options`,
CSP `frame-ancestors` — §E) and **JavaScript framebusters** (§F). Plus the universal
fallback — **double-clickjacking** — which ignores *all* framing defenses because it never
frames. Legend: `‹…›` placeholder · `▸` · `⚑` gotcha · `★`. Audit script in `06`.

---

## §E — Header-defense bypasses

Always **verify in a real browser** (`06`), not just by reading headers: a framebuster, a
`meta` tag, or a quirk can change the outcome either way.

### ▸ E1. Missing XFO *and* `frame-ancestors` ★
No header at all → directly frameable. The most common real-world case. Check the
**sensitive endpoint's** response specifically, not just the home page.

### ▸ E2. Legacy `ALLOW-FROM` fails open
`X-Frame-Options: ALLOW-FROM https://partner.example` is **unsupported** in modern Chrome,
Safari, and Firefox. When a browser does not understand the directive, it applies **no
framing restriction** → the page is frameable by **anyone**. A site relying on
`ALLOW-FROM` as its only defense is effectively undefended today. (The correct modern
equivalent is `frame-ancestors`.)

### ▸ E3. Multiple / joined XFO values
`X-Frame-Options: SAMEORIGIN, DENY` or `SAMEORIGIN DENY` (comma/space-joined, or the
header sent twice) is **invalid**. Some browsers, unable to resolve the conflict, **ignore
the header entirely** → frameable. Look for duplicate/joined values from layered proxies
or app+server both setting it.

### ▸ E4. Path / endpoint-specific gap ★
Headers applied inconsistently: set on the main app but **absent** on:
- the specific **sensitive route** (while present elsewhere),
- a legacy/secondary path performing the same action,
- an **API** endpoint that renders an actionable page,
- a `m.`/AMP/mobile/beta host, or a different subdomain.
Frame the **unprotected equivalent** that still performs the action.

### ▸ E5. `frame-ancestors` typo / invalid token
A malformed directive is dropped by the browser, leaving no framing protection:
```
Content-Security-Policy: frame-ancestor 'self';        # misspelled directive → ignored
Content-Security-Policy: frame-ancestors 'self ';       # bad token
Content-Security-Policy: frame-ancestors self;          # missing quotes → treated as host 'self' (none matches)
Content-Security-Policy: frame-ancestors https//evil;   # malformed source
```
⚑ `frame-ancestors self` (no quotes) is interpreted as a **hostname** `self`, not the
keyword — it won't match your origin but may also mean the intended same-origin framing
breaks, and some setups fall back to frameable. Audit the exact string.

### ▸ E6. Overly broad allowlist
```
frame-ancestors *;            # anyone can frame
frame-ancestors https: ;      # any https origin
frame-ancestors http: https:; # any origin
frame-ancestors 'self' https://*.partner.example;  # any partner subdomain
```
If `*`/scheme-wildcards are present, host your attack anywhere. If a **specific partner
origin you control** (or can compromise) is listed, frame from there (pairs with E7).

### ▸ E7. `SAMEORIGIN`/`'self'` + subdomain takeover or injection ★
`SAMEORIGIN`/`frame-ancestors 'self'` only allows framing from the **same origin** — so
get a foothold *inside* the allowed set:
- **Dangling-subdomain / subdomain takeover** on a same-origin-trusted host → host the
  framing page there.
- **HTML injection / self-XSS / open content** on any same-origin page → embed your
  overlay there.
- **Open redirect** on an allowed origin rarely helps (framing follows the final origin),
  but an **HTML-injection** on it does.
With `frame-ancestors 'self' https://*.target.example`, **any** target subdomain works —
one takeover anywhere in the wildcard unlocks the attack.

### ▸ E8. `frame-ancestors` only in `<meta>`
CSP `frame-ancestors` is **ignored** when delivered in a `<meta http-equiv="CSP">` tag —
it is a header-only directive. If that is the only place the site sets it, the page is
**frameable**. Check response headers, not the HTML.

### ▸ E9. `X-Frame-Options` only in `<meta>`
`<meta http-equiv="X-Frame-Options" content="DENY">` is **never honored** by browsers →
the page is frameable regardless of what the markup says.

### ▸ E10. Double-clickjacking defeats XFO *and* `frame-ancestors` ★★
The universal fallback when headers are correct. **It does not frame** — it swaps the
top-level tab during a double-click (`03` §C2), a **top-level same-site navigation**:
- `X-Frame-Options` and `frame-ancestors` govern **framing** → never consulted.
- `SameSite=Lax/Strict` cookies **are sent** on top-level same-site navigation → session
  intact.
- CSRF tokens irrelevant → the genuine target page supplies its own.
So a target that is *perfectly* configured against classic clickjacking can still fall to
double-clickjacking. The only effective mitigations are action-level: require a genuine
gesture/keypress on the real page before enabling the sensitive button, re-auth, or a
confirmation that re-states intent (`05`).

---

## §F — JavaScript framebuster bypasses

When there is **no header**, only a client-side script like:
```js
if (top != self) top.location = self.location;   // "NOT recommended" even by OWASP
```
These are almost always bypassable. Taxonomy from the Stanford *Busting Frame Busting*
paper (Rydstedt, Bursztein, Boneh, Jackson, 2010) and OWASP.

### ▸ F1. HTML5 `sandbox` neutralization ★
A sandboxed iframe **without** `allow-top-navigation` **cannot** navigate `top`, so any
`top.location=…` / `parent.location=…` buster silently fails — while you keep the
capabilities you need:
```html
<iframe sandbox="allow-forms" src="https://‹target›/..."></iframe>        <!-- forms submit; scripts (incl. buster) disabled -->
<iframe sandbox="allow-forms allow-scripts" src="https://‹target›/..."></iframe> <!-- scripts run but cannot touch top -->
```
⚑ `allow-forms` alone disables all frame scripts (buster included) yet still lets a
prefilled-form/click attack through. Add `allow-scripts` only if the page needs its own JS
to function — crucially, `allow-scripts` + `allow-forms` **without** `allow-top-navigation`
still blocks the bust. Never add `allow-top-navigation`.

### ▸ F2. 204 No Content flushing
The buster typically does `top.location = self.location`. Counter it by repeatedly
navigating the **attacker top page** to a URL that returns `204 No Content`, which
**cancels the pending navigation** without changing the page or prompting the user. Driven
from an `onbeforeunload` counter that re-points to the 204 endpoint each time the buster
tries to redirect.

### ▸ F3. `onbeforeunload` cancel prompt
Register an unload handler on the attacker page; when the buster tries to navigate `top`,
the browser shows a "Leave this page? / Stay" dialog. The victim clicks **Stay**, the bust
is cancelled.
```js
window.onbeforeunload = function(){ return "Do you want to leave?"; };
```
Weaker than F1/F2 (it shows a prompt), but broadly effective because users reflexively
choose "Stay".

### ▸ F4. Double framing ★
Nest the target **two** iframes deep. A buster that reads/writes `parent.location` (rather
than `top`) now operates across an extra origin boundary and throws a **SecurityException**
when it tries to read the cross-origin location, so the comparison/redirect never
completes. Even `top`-based busters can break if they compare locations they can no longer
read cross-origin.

### ▸ F5. Restyle / render-window bypass
For the "best-for-now" pattern (hide `<body>` with `display:none` by default, reveal only
if `self===top`): the hidden-body approach raises the bar but can be combined with F1
(sandbox kills the reveal script, but then the page stays hidden — so this pairs with
busters that *redirect* rather than *hide*). Where the buster only redirects, F1/F2/F6 win;
where it hides, exploit any brief pre-script render or an injectable style override.

### ▸ F6. Clobbering `top.location` / unnavigable location
In engines that allow it, redefine `location` so assignment is a no-op, or run the frame
such that `top.location = …` cannot take effect — the buster's redirect silently fails.
Historically effective in older IE; check engine behavior.

### ▸ F7. XSS-filter abuse (legacy IE/Chrome XSSAuditor)
Reflect the **buster script's own code** back through a vulnerable reflected parameter so
the browser's built-in XSS filter detects a "reflected script" and **removes** it —
deleting the frame-busting code and leaving the page frameable. Applies to legacy browsers
that shipped an XSS auditor.

### ▸ F8. Referrer-check weakness
Busters that only engage when a `Referer` is present can be disabled by **stripping the
referrer**:
```html
<meta name="referrer" content="no-referrer">
<a rel="noreferrer" ...>   <!-- or load via data: / HTTPS→HTTP downgrade -->
```
No referrer → the conditional buster never runs.

### ▸ F9. `designMode` / `contentEditable` abuse
Set the **parent** document `document.designMode = "on"`; in older engines this disables
JavaScript execution inside subframes, so the buster never runs.

### ▸ F10. Mobile-site framebuster gap
The desktop site busts framing in JS, but the `m.`/AMP/responsive variant ships a
different (or no) buster. Frame the mobile endpoint, which performs the same actions.

---

## Defender's reliable recipe (for your remediation section)
1. **`Content-Security-Policy: frame-ancestors 'none'`** (or an explicit allowlist) **as a
   response header on every response**, for both classic and nested framing.
2. **`X-Frame-Options: DENY`** (or `SAMEORIGIN`) alongside it, for legacy browsers — keep
   the two **consistent**.
3. **`SameSite=Lax`/`Strict`** on session cookies (defense-in-depth; not sufficient alone,
   and useless against double-clickjacking).
4. **Action-level intent checks** for high-risk actions — the *only* thing that stops
   double-clickjacking: disable the sensitive button until a genuine gesture/keypress is
   observed on the real page, require re-auth/OTP, or a confirmation that re-states intent;
   harden `window.opener`.
5. Do **not** rely on a JS framebuster — every pattern above bypasses it.

---

## References
- [Stanford — Busting Frame Busting (Rydstedt, Bursztein, Boneh, Jackson, 2010)](https://crypto.stanford.edu/~dabo/pubs/abstracts/framebust.html) · [paper PDF (W2SP 2010)](https://www.ieee-security.org/TC/W2SP/2010/papers/p27.pdf)
- [OWASP — Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)
- [The Hacker News — DoubleClickjacking bypasses X-Frame-Options and frame-ancestors](https://thehackernews.com/2025/01/new-doubleclickjacking-exploit-bypasses.html)
- [PortSwigger — Clickjacking (sandbox bypass of frame busters)](https://portswigger.net/web-security/clickjacking)
