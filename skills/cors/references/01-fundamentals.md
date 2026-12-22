# Fundamentals: SOP, CORS Headers, and When CORS Is Actually Exploitable

CORS is not a defense you attack directly — it is a **relaxation** of the Same-Origin
Policy. The vulnerability is always "the server relaxed it too far." You cannot
understand the bug without the SOP it loosens. Legend: `‹…›` placeholder · `▸`
technique · `⚑` gotcha · `★` high-signal.

---

## Same-Origin Policy (SOP) — the baseline

An **origin** is the triple **`scheme://host:port`**. Two URLs are same-origin only if
all three match exactly. `https://app.target.com` differs from
`http://app.target.com` (scheme), `https://target.com` (host), and
`https://app.target.com:8443` (port).

SOP lets a page *send* many cross-origin requests but blocks JavaScript from **reading
the response** of a cross-origin request, and blocks reading another origin's DOM.
Crucially:

- ⚑ **SOP never stopped the request from being sent.** A `<form>` POST or an `<img>`
  GET crosses origins freely; the browser just hides the *response* from script. This
  is why CORS bugs are about *reading*, and why CORS is **not** CSRF protection.
- Cookies are attached to cross-origin requests per the cookie's own `SameSite`
  attribute, independent of CORS. CORS then decides whether script may *read* the
  resulting (authenticated) response.

CORS is the mechanism a server uses to say "actually, this *other* origin **is** allowed
to read my response." Misconfigure that statement and attacker script reads the
victim's authenticated data.

---

## The CORS response headers

| Header | Short | Meaning / abuse relevance |
|--------|-------|---------------------------|
| `Access-Control-Allow-Origin` | **ACAO** | The one origin (or `*`) allowed to read the response. The crux of every bug — if it names the attacker's origin, the read is allowed. |
| `Access-Control-Allow-Credentials` | **ACAC** | `true` ⇒ the browser will expose a response that was sent **with cookies/HTTP-auth/client-certs**. The multiplier that turns a reflected ACAO into *authenticated* theft. |
| `Access-Control-Allow-Methods` | **ACAM** | Methods permitted on the real request (preflight answer). Over-broad = more reachable verbs. |
| `Access-Control-Allow-Headers` | **ACAH** | Request headers permitted (preflight answer). |
| `Access-Control-Max-Age` | **ACMA** | How long the browser caches the preflight result (seconds). |
| `Access-Control-Expose-Headers` | — | Which *response* headers script may read beyond the safelist. Over-broad can leak tokens parked in headers. |
| `Vary: Origin` | — | Tells caches the response depends on `Origin`. **Its absence** on a reflected ACAO is a cache-poisoning primitive (`05`). |

### Request side
- `Origin:` — set by the browser on cross-origin requests (and all non-GET). **Cannot be
  set by `fetch`/XHR from script** (forbidden header), but you *do* control it by
  choosing the origin of the page that fires the request (your domain, a `null` context,
  a look-alike host). This is the whole game.
- `Access-Control-Request-Method` / `Access-Control-Request-Headers` — sent by the
  browser on a **preflight** to ask permission.

---

## Simple vs preflighted requests

**Simple request** (no preflight — the request is sent immediately, response read is
then gated by ACAO):
- Method ∈ `GET`, `HEAD`, `POST`.
- Only CORS-safelisted headers (plus `Content-Type` limited to
  `application/x-www-form-urlencoded`, `multipart/form-data`, or `text/plain`).
- No `ReadableStream` upload, no custom headers.

**Preflighted request** (browser first sends `OPTIONS` with
`Access-Control-Request-Method`/`-Headers`; the real request is sent only if the server
approves):
- Any method other than the three above (`PUT`, `DELETE`, `PATCH`, …).
- Any custom header (`X-Requested-With`, `Authorization` set by script, etc.).
- `Content-Type: application/json`.

⚑ **Why this matters for attacks:**
- Reading a **GET** JSON API (the common case) is a *simple* request — **no preflight**,
  the request + cookies go out immediately, and the only thing between you and the body
  is the ACAO/ACAC check. Most CORS data-theft bugs are exactly this.
- If the sensitive endpoint needs JSON `POST`/`PUT`, a preflight fires; you then also
  need the server to approve the method/headers in its OPTIONS answer. A server that
  reflects ACAO but has a sane preflight can still be read via any *simple* GET endpoint
  that returns the secret.
- ⚑ A **simple request** is *sent and processed by the server even if the read is
  blocked* — so a CORS-misconfig GET that has a side effect is also a CSRF-style vector
  regardless of ACAO (you just can't read the reply).

---

## The exact exploitability condition

To **read a cross-origin response**, the browser requires:

```
(ACAO == the page's Origin)            ... exact string, OR  ACAO == '*'
AND  (if the request carried credentials:  ACAC == 'true'  AND  ACAO != '*')
```

So the two exploitable states are:

1. **Credentialed theft (the prize).** Request sent with `credentials:'include'`; server
   returns `ACAO: ‹attacker-origin›` **and** `ACAC: true`. → attacker reads the victim's
   authenticated response. Requires ACAO to *name the origin* (never `*`).
2. **Unauthenticated read.** No credentials needed; server returns `ACAO: ‹attacker›`
   or `ACAO: *`. → attacker reads whatever that endpoint serves without a session
   (public-but-sensitive data, or **internal/intranet** content reachable from the
   victim's network — `05` §4).

⚑ **The classic false positive:** `ACAO: *` **together with** `ACAC: true`. Browsers
**refuse** to expose a credentialed response under a wildcard, so this reads *nothing
authenticated*. Report it only as the lower-impact wildcard case; verify in a real
browser before claiming ATO.

⚑ **`ACAC` is only meaningful with a specific `ACAO`.** `Access-Control-Allow-Headers: *`
and `Access-Control-Allow-Origin: *` are also *ignored* when the request is
credentialed — wildcards and credentials never mix.

---

## What CORS does NOT protect / common misunderstandings

- **CORS is not CSRF protection.** It governs *reading* responses, not *sending*
  requests. A permissive CORS policy can *enable extra* attacks (reading the CSRF
  token), but a strict CORS policy does **not** stop a classic form-based CSRF. Keep
  anti-CSRF tokens + `SameSite` regardless.
- **CORS is not server-side access control.** It is advice to the *browser*. `curl`,
  Burp, and any non-browser client ignore ACAO entirely — so a "CORS-protected" API with
  no server-side authz is wide open to direct requests. Never rely on CORS for authz.
- **CORS does not stop the request reaching the server.** Side effects still happen; only
  the *response read* is gated (except preflighted requests, which are held pending
  OPTIONS approval).
- **A missing/blocked read is not "secure by CORS."** If the data is non-sensitive and
  unauthenticated, a loose ACAO may be *intended* (public API/CDN). Judge impact by what
  the body contains and whether `ACAC:true` makes it the *victim's* data.
- ⚑ **WebSockets and `<script>`/`<img>`/`<link>` loads are not subject to CORS read
  rules the same way.** Cross-origin `<script src>` executes (JSONP/XSSI leaks), and
  WebSocket handshakes check `Origin` only if the *server* chooses to — see CSWSH in the
  `websocket`/`csrf` material; related but distinct from CORS.

---

## Minimal detection request/response

```http
GET /api/account HTTP/2
Host: api.target.com
Origin: https://evil.example
Cookie: session=‹victim-session›
```
Vulnerable response (credentialed theft is possible):
```http
HTTP/2 200
Access-Control-Allow-Origin: https://evil.example      ← reflected attacker origin
Access-Control-Allow-Credentials: true                 ← cookies in play → readable
Content-Type: application/json
{"email":"victim@corp.example","apiKey":"sk_live_…"}
```

From here, go to `02-misconfiguration-types.md` to classify the flaw and
`03-techniques-catalog.md` to pick the technique.

---

### Sources
- [PortSwigger — Cross-origin resource sharing (CORS)](https://portswigger.net/web-security/cors)
- [MDN — Cross-Origin Resource Sharing](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [OWASP — CORS Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html)
- [PortSwigger research — Exploiting CORS misconfigurations for Bitcoins and bounties (James Kettle)](https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)
