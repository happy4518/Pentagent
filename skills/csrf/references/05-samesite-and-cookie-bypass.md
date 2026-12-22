# SameSite & Cookie Bypass

`SameSite` is the **browser gate**: it decides whether the victim's cookie is
attached to a cross-site request at all. Beating it is half of modern CSRF (the
other half is the token/server gate, `04`). This file covers the current rules,
every bypass, and how to verify them. ([PortSwigger: bypassing SameSite restrictions](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions))

---

## The rules you must have memorized

**Site vs origin.** SameSite is scoped to **site = eTLD+1** (e.g. `target.com`), not
origin. `a.target.com` and `b.target.com` are the **same site**, different origins.
This is why sibling-domain attacks work (§Sibling). ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions))

**The three values + the default:**

| Value | Cross-site cookie sent on… |
|---|---|
| **`Strict`** | nothing cross-site |
| **`Lax`** | top-level **GET navigation** only (click/`location`/`window.open`/`<a>`/`meta refresh`) — **not** POST, **not** `<img>`/`<iframe>`/`fetch` subresources |
| **`None`** | everything cross-site (requires `Secure`) |
| **absent** | Chrome/Edge/most Chromium treat as **Lax by default** (since Chrome 80/85) ([Chromium FAQ](https://www.chromium.org/updates/same-site/faq)) |

**Current browser state (as of late 2025 / knowledge cutoff Jan 2026):**
- Chromium's **Lax-by-default** for attribute-less cookies is still in force. The
  2025 "Privacy Sandbox" reversal was about **third-party tracking cookies**, a
  *separate* topic — it did **not** revert SameSite defaults. ([iapp: Google ends 3rd-party cookie phaseout](https://iapp.org/news/a/google-ends-third-party-cookie-phaseout-plans))
- **Firefox** does **not** enable Lax-by-default globally and does **not** honor the
  Lax+POST window the same way → test per browser. ([pulsesecurity](https://pulsesecurity.co.nz/articles/samesite-lax-csrf))
- **Safari** historically sent cross-site cookies more liberally; behavior differs,
  so verify in the browsers your victims use.

⚑ **The two facts that decide most modern CSRF:** (1) Lax-by-default means a
tokenless **POST** is usually *not* forgeable cross-site, but a **GET** is; (2) the
**Lax+POST 2-minute window** (below) reopens POST for freshly-set cookies.

---

## §1 — Lax (explicit or default): make it a GET

Lax cookies ride **top-level GET navigations**. So any action reachable by GET is
forgeable under Lax. ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions))

- **Endpoint accepts GET** → one-line PoC:
  ```html
  <script>location="https://‹target›/account/email?email=‹attacker›@evil.test"</script>
  ```
- **Method override** → send a GET that the framework routes as POST/PUT/DELETE
  (Symfony `_method`, Rails/Laravel `_method`, `X-HTTP-Method-Override`):
  ([PortSwigger: method override lab](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-lax-bypass-via-method-override))
  ```html
  <form action="https://‹target›/account/email?_method=POST" method="GET">
    <input type="hidden" name="email" value="‹attacker›@evil.test"></form>
  <script>document.forms[0].submit()</script>
  ```
  ⚑ A GET form puts fields in the **query string**, so the server must read the param
  from the query (or the override must re-route to a handler that does).
- ⚑ Must be a **top-level** navigation. A Lax cookie is **not** sent on an `<img>`,
  background `fetch`, or subframe load — use `location`/`window.open`/a clicked link.

## §2 — Lax+POST: the ~2-minute window

Chromium grants attribute-less (default-Lax) cookies a **compatibility exception**:
for roughly **120 seconds after the cookie is set**, it is still sent on a
**top-level cross-site POST**. ([Chromium FAQ](https://www.chromium.org/updates/same-site/faq); [pulsesecurity](https://pulsesecurity.co.nz/articles/samesite-lax-csrf))

- **Applies only to cookies that got Lax by *default*** (no explicit `SameSite`).
  A cookie **explicitly** `SameSite=Lax` does **not** get the window.
- **Exploit:** get a **fresh** session cookie into the victim, then auto-submit the
  POST within 2 minutes. Chain it: open the target's login/SSO/landing in one frame
  to (re)issue the cookie, then fire the POST form.
- **Status:** Chromium calls it a *temporary* allowance "to be removed in the
  future"; independent 2026 retesting reports it **still working** across recent
  Chrome versions, with no release note removing it. Treat as live-but-fragile and
  **verify in the current browser**. ([hackernoon retest](https://hackernoon.com/portswigger-said-chrome-updates-broke-its-csrf-lab-my-tests-tell-a-different-story))
```html
<!-- Step 1 (iframe): hit an endpoint that (re)issues the session cookie -->
<iframe src="https://‹target›/" onload="this.onload=null;document.forms[0].submit()"></iframe>
<!-- Step 2: a top-level POST fired inside the window -->
<form action="https://‹target›/account/email" method="POST">
  <input type="hidden" name="email" value="‹attacker›@evil.test"></form>
```

## §3 — Cookie refresh (reopen/convert the window)

If the app has an endpoint that **re-issues** the session cookie (silent token
refresh, keep-alive ping, an OAuth bounce), navigate the victim through it first:
each refresh resets the cookie's age → reopens the Lax+POST window, and can convert
a stale-cookie situation into a fresh-cookie one. ([PortSwigger: cookie refresh lab](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-cookie-refresh))

- Pattern: `window.open('https://‹target›/refresh')` (or a visible nav), wait for the
  Set-Cookie, then submit the forged POST.

## §4 — Strict: on-site client-side redirect gadget ★

`Strict` sends cookies on **no** cross-site request. But a **client-side (JS)
redirect on the target** issues a fresh **same-site** request that *does* carry
Strict cookies. Steer that redirect to the sensitive endpoint. ([PortSwigger: client-side redirect lab](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-client-side-redirect))

- **Find** a target page that reads a URL param and does
  `location = userControlledPath` client-side.
- **Abuse:** navigate the victim (top-level) to that page with a param pointing at
  the action; the second, same-site request fires with Strict cookies.
  ```
  https://‹target›/post/comment/confirm?postId=../../account/email%3femail=‹attacker›@evil.test
  ```
- ⚑ **Server-side** (302) redirects do **not** work — the browser treats the whole
  thing as one cross-site chain. Must be a **client-side** redirect.

## §5 — Strict/Lax: vulnerable sibling / subdomain ★

Because SameSite is per-**site**, any injection on a sibling subdomain is same-site
with the target:

- **XSS on `foo.target.com`** → run the CSRF (or CSWSH) from there; cookies ride
  same-site regardless of Strict/Lax. ([PortSwigger: sibling domain lab](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions/lab-samesite-strict-bypass-via-sibling-domain))
- **Cookie-set gadget on a sibling** → toss a `Domain=.target.com` cookie (§7)
  enabling double-submit/non-session-cookie token bypass (`04`).
- **Dangling/old subdomain takeover** → same-site foothold.

## §6 — On-site request gadget

Any feature on the target that fires a **secondary request from attacker-influenced
input** (an SSRF-lite, a "preview this URL", a webhook tester, a client-side router
that issues an authenticated XHR from a hash param) can be driven to perform the
action **same-site**, bypassing SameSite completely. ([PortSwigger](https://portswigger.net/web-security/csrf/bypassing-samesite-restrictions))

## §7 — Cookie tossing (set cookies cross-subdomain)

A cookie set with `Domain=.target.com` from any sibling subdomain (or an injection
on one) is attached to requests to the apex and all subdomains. ([Snyk: cookie tossing](https://snyk.io/articles/hijacking-oauth-flows-via-cookie-tossing))

- **Enables:** double-submit forgery (`04` §6), non-session-cookie token bypass
  (`04` §5), `state`/CSRF-token **fixation** (`04` §10), and OAuth-flow hijack.
- **Precedence quirks:** when two cookies of the same name exist (host vs domain,
  different paths), server behavior on *which* wins varies — longer `Path` and
  host-scoped often take precedence; test it. Use a more specific `Path` to shadow.

## §8 — `SameSite=None` → no browser gate

If the session cookie is `None; Secure`, every cross-site request carries it. There
is **no SameSite bypass to perform** — go straight at the server gate (token /
Origin / content-type). Flag `None` on a session cookie as a hardening gap.

⚑ `SameSite=None` **without** `Secure` is **rejected** by modern browsers (the
cookie isn't stored) — don't expect such a cookie to be present.

## §9 — `__Host-` / `__Secure-` prefix bypass (Cookie Chaos)

Prefixes exist to stop subdomain cookie tossing (`__Host-` forbids `Domain=` and
requires `Secure`+`Path=/`; `__Secure-` requires `Secure`). A **browser–server
cookie-parsing mismatch** defeats them: ([PortSwigger: Cookie Chaos](https://portswigger.net/research/cookie-chaos-how-to-bypass-host-and-secure-cookie-prefixes))

- **Unicode-whitespace prefix** (Django, ASP.NET): name the cookie with a leading
  multibyte whitespace char; the browser sees a *non-prefixed* name (so no
  restriction, and it's sent to subdomains), the server `.strip()`s it back to the
  protected name.
  ```js
  document.cookie = String.fromCodePoint(0x2000)+'__Host-csrf=attacker; domain=.target.com; path=/'
  ```
  ⚑ Safari rejects U+2000 in names; U+0085 / U+00A0 still work there.
- **`$Version=1` legacy parse** (Tomcat, Jetty): a Cookie header starting with
  `$Version=1` switches those servers to RFC 2965 parsing, letting one string be read
  as several cookies, including a forged `__Host-` one.
  ```
  $Version=1,__Host-csrf=attacker; Path=/x; Domain=.target.com
  ```
- **Net effect:** re-enables cookie tossing against `__Host-`-hardened double-submit
  (`04` §6) and session fixation.

## §10 — Fetch-Metadata (`Sec-Fetch-*`) awareness

`Sec-Fetch-Site: cross-site` is a **browser-set, unforgeable** header. If the server
enforces it (reject cross-site on state-changing routes), it's a strong defense you
**cannot** beat from a cross-site page — pivot to same-site gadgets (§4/§5, which
yield `same-origin`/`same-site`). Confirm its **absence** to justify a CSRF finding,
or its **partial** adoption to route around it.

---

## Verifying SameSite behavior (don't trust Repeater)

1. Read the real `Set-Cookie`: note `SameSite`, `Secure`, `Domain`, `Path`, prefix.
2. **Two-browser / two-profile test:** victim logged in, your session absent.
3. Fire the PoC as a genuine cross-site navigation/subresource — **not** from the
   target's own origin, and **not** from Burp (Burp attaches cookies it holds and
   ignores SameSite). (`10`)
4. Test in **each** target-relevant browser; Chrome/Firefox/Safari differ on
   defaults, the Lax+POST window, and prefix parsing.
5. For the Lax+POST window, measure: force a fresh cookie, then fire at T+10s and
   again at T+150s to confirm the window edge.
