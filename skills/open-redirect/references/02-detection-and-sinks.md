# Detection & Sinks

Finding open redirects is two problems: **which parameter/input carries the target**, and
**which sink consumes it**. This file enumerates both and the transports they ride on.
Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Redirect parameter names (the wordlist)

Spray this list across every endpoint; these are the names developers reach for. Mark the
`redirect_uri`/OAuth and email-token ones as high-value (they chain to ATO).

```
url  Url  URL  uri  redirect  redirect_url  redirectUrl  redirect_uri  redirectUri
redir  redirect_to  redirectTo  redirecturl  rurl  return  returnUrl  ReturnUrl
returnTo  return_to  return_url  returnurl  RelayState  next  nextUrl  nextpage
continue  continueUrl  dest  destination  dest_url  forward  forward_url  go  goto
out  target  to  view  image  image_url  imageurl  file  path  link  location
checkout_url  callback  callback_url  cb  back  backurl  success_url  cancel_url
done  from  ref  referer  origin  page  u  r  q  n  l  service  host  domain  site
post_logout_redirect_uri  returnurl  redirect_back  open  window  load  val  data
```

★ Highest-value for chaining: `redirect_uri`, `redirect_url`, `callback`,
`post_logout_redirect_uri`, `RelayState`, `next`/`returnUrl` on auth endpoints, and any
token-bearing email-link parameter (reset/verify).

⚑ The parameter is not always named like a URL. "Tracking" endpoints use opaque names
(`?u=`, `?r=`, `?l=`), path segments (`/r/<url>`, `/out/<b64url>`), or **Base64 / URL-
encoded** blobs. Decode suspicious opaque values before dismissing them.

---

## Transports — where the target rides

**▸ Query string (GET)** — the default. `GET /login?next=https://‹YOUR-HOST›`.

**▸ POST body** — form or JSON. Some apps validate GET but not POST (or vice-versa) → try
both (`03` §E method-swap). `redirect_uri=https://‹YOUR-HOST›` in the body.

**▸ Path segment** — `/redirect/https://‹YOUR-HOST›`, `/r/<base64>`, `/out/‹host›`. Test
path-encoding tricks (`%2f`, `%2e%2e`) here.

**▸ Fragment `#hash`** ★ — `https://site/page#https://‹YOUR-HOST›` or `#url=...`. **Never
reaches the server**, so only DOM sinks read it, and server WAFs/logs are blind to it.

**▸ HTTP headers** — `Referer` and `X-Forwarded-*` sometimes feed "redirect back" logic;
`Host`/`X-Forwarded-Host` can poison an absolute redirect the server builds from the Host
header (host-header redirect). Also the CRLF→`Location` injection surface (`04` §CRLF).

**▸ Cookie / storage** — a redirect target persisted to a cookie or `localStorage` by one
request and consumed on a later navigation (second-order open redirect).

---

## Finding server-side redirects

1. Proxy everything (Burp/ZAP/Caido). Walk login, logout, SSO, reset, click-out, lang
   switch logged-in and out.
2. Inject `https://‹YOUR-HOST›` (a unique host you control / Collaborator) into every
   candidate param and grep responses for a **3xx + `Location: https://‹YOUR-HOST›`** (or a
   `Refresh:` header, or a `<meta refresh>`/`<a href>` carrying it).
3. ⚑ A redirect to your host is the bug *only if the browser actually navigates there*.
   Confirm the **final origin** in a real browser — a reflected-but-not-navigated value, or
   one the browser re-resolves to the trusted host, is a non-bug.

## Finding client-side / DOM redirects

1. **Grep the JS** for the sinks: `location`, `location.href`, `location.assign`,
   `location.replace`, `window.location`, `document.location`, `top`/`parent`/`self.location`,
   `window.open`, `history.pushState`/`replaceState`, router `push`/`navigate`,
   `$window.location`.
2. **Trace the source → sink** with **Burp DOM Invader** (auto source→sink) or browser
   breakpoints. Sources: `location.search`, `location.hash`, `document.referrer`,
   `window.name`, `postMessage` data, `localStorage`/`sessionStorage`.
3. Put the payload in both the **query and the fragment** — DOM sinks often prefer
   `location.hash`, which is server-blind.
4. If the sink is a JS navigation and the scheme isn't filtered → test `javascript:` and
   `data:` for **DOM XSS** (`03` §F).

---

## Sink inventory (quick map)

| Sink | Type | `javascript:` → XSS? | Needs interaction? |
|------|------|----------------------|--------------------|
| `Location:` header (3xx) | server | no | no |
| `Refresh:` header | server | engine-dependent | no |
| `<meta http-equiv=refresh>` | server-rendered | engine-dependent | no |
| `<a href>` / `<form action>` / `<base href>` | markup | yes | click/submit |
| `location` / `location.href` / `.assign` | DOM | **yes** | no |
| `location.replace` | DOM | **yes** | no (no history entry) |
| `window.location` / `document.location` | DOM | **yes** | no |
| `top`/`parent`/`self.location` | DOM | **yes** | no (frame nav) |
| `window.open(url)` | DOM | **yes** | may need user gesture |
| router `push`/`navigate(url)` | SPA | sometimes | no |

---

## Confirmation checklist

- ✅ Browser's **address bar / final origin** is `‹YOUR-HOST›` (not merely reflected).
- ✅ You know the **sink** (header vs meta vs DOM) and the **transport** (query vs fragment).
- ✅ You recorded exactly **what validation** (if any) rejected a raw absolute URL — that
  dictates the bypass family in `04`.
- ✅ For DOM sinks, you have the **source → sink** trace, and you tested `javascript:`/`data:`.
