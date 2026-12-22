# Client-Side HPP

Client-side HPP exploits the gap between **the server (which treats an encoded `&` as
data)** and **the browser (which treats the decoded `&` as a parameter separator)**. You
inject `%26`-encoded extra parameters into a value the server **reflects into a URL it
generates** — a link, form action, or redirect. When the victim follows that output, the
browser sends the attacker's parameter in their authenticated session. Balduzzi et al.
(NDSS 2011) found ~14% of vulnerable sites exploitable this way. Catalog: `03 §C`.
Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## 1. The core primitive

The server reflects a parameter into generated HTML **without re-encoding `&`**:
```
request:   /poll?id=4567%26action=delete
reflected: <a href="/poll?id=4567&action=delete">Delete this poll</a>
```
Server-side, `id` = the literal string `4567&action=delete` (one value, `%26` is data).
But the server copied that *decoded* string into an `href`, so the browser now parses
`id=4567` **and** `action=delete`. The victim's click issues an authenticated
`action=delete` they never intended. The bug is **missing output encoding of `&` in
generated URLs**, exactly analogous to XSS being missing output encoding of `<`.

⚑ It only works if the reflection lands in a **URL context** (`href`, `src`, `action`,
`formaction`, `data`, a `Location:` redirect, a JS-built URL) and the `&` survives
*decoded*. If the app HTML-encodes to `&amp;` or re-URL-encodes to `%26`, it's dead.
Check the **raw** generated markup, not the rendered link.

---

## 2. Where to find the reflection

Any feature that **builds a link/redirect/form embedding a request parameter**:

- **Self-referential links** — language switchers, "share this page", pagination,
  sort/filter links, "edit"/"delete" action links that carry the current `id`.
- **Redirects** — `?next=`, `?return_to=`, `?url=`, `?callback=`, post-login/logout
  redirects, OAuth `redirect_uri` echoes.
- **Forms** — a `<form action>` or hidden field rebuilt from query params (multi-step
  wizards, search refinement).
- **Tracking / campaign / invite links** — server generates a shareable URL embedding
  your `ref`/`campaign`/`coupon`.
- **Breadcrumbs & canonical tags** — `<link rel=canonical href>` built from the URL.

Probe each with `?‹param›=‹orig›%26hpptest=INJECTED` (`03 §A6`) and grep the raw response
for a decoded `&hpptest=INJECTED` inside a URL attribute.

---

## 3. Exploit patterns

### 3.1 Add a dangerous action to a self-link ★
```
/account?tab=profile%26action=delete
→ <a href="/account?tab=profile&action=delete">...</a>
```
Pairs with CSRF: if the generated link is auto-followed (prefetch, `<img>`, redirect) or
socially clicked, `action=delete` executes. See `../csrf` for forcing the follow.

### 3.2 Hijack a server-built redirect → open redirect
```
/setlang?lang=en%26next=https://evil.test
→ Location: /home?lang=en&next=https://evil.test   (if next is honored downstream)
```
Even when `next` is normally validated, the *injected* copy may slip in on a first/last
desync. Chain to `../open-redirect` (and token theft if `next` carries OAuth/reset codes).

### 3.3 Poison a form action / target
```
/transfer?step=confirm%26to=attacker
→ <form action="/transfer?step=confirm&to=attacker">
```
The victim's confirm submits with `to=attacker` already set.

### 3.4 DOM-based client-side HPP ★
Pure front-end: JS reads `location.search`/`location.hash` and **concatenates** it into a
new URL or `fetch` without encoding `&`:
```js
// vulnerable: builds API URL from a hash value
const f = new URLSearchParams(location.hash.slice(1)).get('filter');
fetch('/api/items?filter=' + f);            // no encodeURIComponent
```
```
#filter=active%26role=admin
→ fetch('/api/items?filter=active&role=admin')
```
The injected `role=admin` hits the API in the victim's session. Hunt these with DOM
source→sink review (sources: `location.*`, `document.referrer`; sinks: string-built URLs,
`fetch`/`XHR`/`.src`/`.href`/`location=`). Cross-reference `../xss §06-dom` for the
source/sink toolkit (DOM Invader flags URL-building sinks too).

### 3.5 Two-hop / follow-on pollution
The first endpoint redirects/links to a *second*; your extra param only bites there:
```
/go?dest=dashboard%26widget=admin  →  302 /dashboard?widget=admin
```

### 3.6 Break into fragment or path
Push the generated URL into a client-router fragment or an extra segment:
```
?q=hello%23/admin        →  ...?q=hello#/admin   (SPA router loads /admin view)
?q=x%26redirect=//evil    →  client redirect to //evil
```

---

## 4. Client-side vs server-side — which did you find?

| Signal | Client-side HPP | Server-side HPP |
|--------|-----------------|-----------------|
| Trigger | victim follows a **generated** link/redirect/form | your own direct request |
| Root cause | missing **`&` output-encoding** in a built URL | parser **disagreement** between layers |
| Needs a victim? | usually yes (click/auto-follow) | no |
| Detect with | `%26` + marker, read **generated** URLs | `?p=A&p=B` differential, read behavior |

A single param can be both: server-side override for *you*, and client-side injection for
a *victim* when the app also reflects it into a link.

---

## 5. Impact & delivery

- **Alone**, client-side HPP adds an unintended parameter to a victim's request — impact
  depends entirely on what that parameter *does* (delete, change role, set recipient,
  redirect). Report it chained to the action it unlocks.
- **Delivery**: a crafted link (phishing, a post, a referrer, an `<img>`/prefetch on a
  page you control). If the vulnerable link is emitted on a page the victim already
  visits (self-link rebuilt from the current URL), you may deliver via an open redirect
  or a referrer-controlled value with no click.
- **Chains**: → open redirect (`../open-redirect`) → OAuth token/code theft
  (`../oauth-saml`) → CSRF-style state change (`../csrf`) → stored if the poisoned link is
  persisted → cache poisoning if the generated page is cached (`../web-cache`).

> Demonstrate on your own test account and your own "victim" browser/profile. A safe PoC
> is the generated raw HTML showing the decoded extra parameter plus one controlled click
> that performs a reversible action — not an action against a real user.
