# Fundamentals & Types

An open redirect exists wherever the app turns **untrusted input into a navigation
target**. The *type* is defined by the **sink** that performs the navigation, because the
sink dictates the payload shape, where the bug can be detected, and what it can escalate
into. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Server-side vs client-side — the first split

| | **Server-side** | **Client-side (DOM-based)** |
|---|---|---|
| Signal | HTTP **3xx** status + `Location:` header | **200** page that navigates after load |
| Where input lives | query / POST body / path (reaches server) | query / **fragment `#hash`** (hash never reaches server) |
| How to detect | read the raw response headers | trace JS / DOM Invader; grep for sinks |
| Fragment-only? | no | **yes** — `location.hash` is client-only |
| Logged/WAF-visible? | yes (server sees it) | often **no** for `#hash` input ★ |
| `javascript:` → XSS? | no (header redirect ignores JS scheme) | **yes** if sink is a JS navigation |

⚑ A fragment-driven DOM redirect is invisible to server logs, WAFs, and most scanners —
the `#...` is stripped before the request leaves the browser. Review client JS.

---

## The redirect sink types (§ by sink)

### §1 — HTTP `Location` header (3xx) — server-side
The classic. Server emits `301/302/303/307/308` with a `Location` built from input.
```http
HTTP/1.1 302 Found
Location: https://‹YOUR-HOST›/
```
Source pattern (PHP): `header("Location: " . $_GET['url']);`. Scheme-agnostic for the
browser, but `javascript:` in a `Location` header does **not** execute — only navigates.

### §2 — HTTP `Refresh` header — server-side, less-known
Some frameworks emit a non-standard `Refresh:` response header (same semantics as the
meta tag). Often skips the validation applied to `Location`.
```http
Refresh: 0; url=https://‹YOUR-HOST›/
```

### §3 — HTML `<meta http-equiv="refresh">` — server-rendered, client-executed
Target rendered into the page body, not a header. Bypasses filters that only guard the
`Location` header. Also accepts `url=javascript:` / `url=data:` in some engines.
```html
<meta http-equiv="refresh" content="0; url=https://‹YOUR-HOST›/">
<meta http-equiv="refresh" content="0;url=javascript:alert(document.domain)">
```

### §4 — HTML link / `<a href>` / `<form action>` — reflected into markup
Input reflected into an anchor's `href`, a `<form action>`, or a `<base href>`. Needs a
click (or auto-submit), but is a valid redirect primitive and a `javascript:`-scheme
XSS vector when `<`/`>` are encoded but the attribute value is attacker-controlled.
```html
<a href="https://‹YOUR-HOST›/">continue</a>
<a href="javascript:alert(document.domain)">continue</a>   <!-- → XSS, see ../xss -->
```

### §5 — JS `location` family — client-side / DOM
The DOM sinks. Each assigns a navigation target from a source (`location.search`,
`location.hash`, `document.referrer`, `name`, a postMessage, storage).
```js
location = url;                 // ▸ bare assignment
location.href = url;            // ▸ href assignment
location.assign(url);           // ▸ assign()
location.replace(url);          // ▸ replace()  (no history entry — stealthier)
window.location = url;          // ▸ window.location
top.location = url;             // ▸ top / parent / self .location
window.open(url);               // ▸ opens new tab/window
document.location = url;        // ▸ document.location
```
⚑ All of these execute `javascript:`/`data:` URLs → **DOM XSS**, unless the app blocks the
scheme. `window.open`/`location.replace` are common in "you are being redirected" pages.

### §6 — Framework / meta navigation sinks — client-side
SPA routers and helpers wrap the above: `window.location.assign`, React Router
`<Navigate to>` / `history.push(url)` with an absolute URL, Angular `$window.location`,
`Router.navigate` / Next.js `router.push(url)`, `<meta>` injected by script, and
service-worker `Response.redirect()`. Same bug, hidden behind an abstraction.

---

## Where redirects live (the hunting map)

Redirects cluster around flows that need to "send you back somewhere":

- **Login / post-auth return** — `?next=`, `?returnUrl=`, `?ReturnTo=`, `?service=`,
  `?continue=`. ★ The #1 location; the value survives the whole auth flow and is a prime
  **OAuth-adjacent** and **phishing** target.
- **Logout** — `?redirect=`, `?returnTo=`, `?post_logout_redirect_uri=` (OIDC).
- **SSO / OAuth / OIDC** — `redirect_uri`, `redirect_url`, `callback`,
  `post_logout_redirect_uri`, `RelayState` (SAML). The redirect *is* the token-delivery
  channel → see `05` and **`../oauth-saml`**. Highest impact by far.
- **Email links** — password reset, email verification, "confirm", unsubscribe,
  magic-login. A host override here delivers the **reset/verify token to the attacker**.
- **Tracking / click-out / interstitials** — `?url=`, `?u=`, `?redirect=`, `/r/`, `/out`,
  `/click?`, `/exit?`, link-shorteners, "leaving our site" interstitials. Built to
  redirect off-site → validation is often *intentionally* loose; focus on allowlist gaps.
- **Language / region / currency switchers** — `?lang=`, `?locale=`, `?country=` that
  redirect to a localized URL.
- **Deep-link / app-open / `continue=`** — mobile `intent://`, universal-link handlers.
- **Error / "page moved" / maintenance** pages that bounce via a `?from=`/`?ref=` value.
- **CDN / image / media proxies** — `image_url=`, `checkout_url=`, `avatar=` that fetch or
  redirect; overlaps with **SSRF** (`../ssrf`) when the server follows the redirect.

---

## Type-detection cheatsheet

1. Send `‹param›=https://‹YOUR-HOST›`. **3xx + `Location`** → server-side (§1). **`Refresh:`
   header** → §2. A **`<meta refresh>`** in the 200 body → §3. Reflected in an **`href`** →
   §4. No HTTP redirect but the browser navigates → **DOM** (§5) — open DOM Invader / grep JS.
2. Try the value in the **fragment** (`#url=...` or the raw `#https://‹YOUR-HOST›`). If it
   still redirects, it's a client-only DOM sink reading `location.hash` → server-blind (§5).
3. If a JS sink, test `javascript:alert(document.domain)` and `data:text/html,...` — a fire
   means you've escalated open redirect → **XSS** (`03` §F, `../xss`).
