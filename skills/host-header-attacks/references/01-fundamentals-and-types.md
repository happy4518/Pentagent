# Fundamentals & Types

How the Host header works, why servers trust it, and the two families of attack that
flow from that trust. Read this first — it tells you *who* consumes the value and
therefore which later file to open. Foundation: PortSwigger [HTTP Host header
attacks](https://portswigger.net/web-security/host-header); James Kettle, [*Cracking the
Lens*](https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface)
(Black Hat USA 2017).

---

## 1. What the Host header is for

HTTP/1.1 made `Host` **mandatory** (RFC 7230 §5.4) to solve **virtual hosting**: one IP
address, one listening socket, many sites. The request line carries only a path
(`GET /login HTTP/1.1`), so the server needs the `Host` header to know which of its
configured sites ("virtual hosts") you want:

```
GET /login HTTP/1.1
Host: shop.example.com
```

In HTTP/2 and HTTP/3 the same information rides in the `:authority` pseudo-header; most
servers normalize `:authority` back into a classic `Host` for the application, so the
same bugs apply (and the HTTP/2 variants unlock extra smuggling — see
`../request-smuggling/04-http2-and-downgrade.md`).

⚑ The TLS **SNI** (chosen at handshake) and the HTTP `Host`/`:authority` are *different*
values and are frequently **not** cross-checked. A front-end may route TLS by SNI but the
back-end trusts `Host` — the seam where routing-based attacks live.

## 2. How servers *use* the value (the sinks)

A server/stack can touch the Host value in several independent places. Each is a
candidate sink:

- **Routing / vhost selection** — front-end proxy, CDN, or app server picks a back-end or
  config block based on `Host`. (→ routing-based SSRF, `05`.)
- **Absolute-URL generation** — the framework builds fully-qualified URLs from the
  current request host: `url_for(_external=True)` (Flask), `request.build_absolute_uri()`
  (Django), `request.getRequestURL()` (Java), `$_SERVER['HTTP_HOST']` (PHP),
  `request.url`/`request.host` (Rails/Express). Used for **redirects**, **emailed
  links** (password reset!), `<base href>`, `<link rel=canonical>`, `og:url`, sitemaps,
  RSS, pagination `Link:` headers, CSP `report-uri`, etc. (→ `02`, `04`.)
- **Cache keying** — a CDN/reverse cache decides what makes two requests "the same".
  Host is usually keyed; forwarding headers usually are **not** → poisoning. (→ `07`,
  `../web-cache`.)
- **Security decisions** — "is this request internal?" (`Host == localhost`), CSRF
  origin checks, SSO issuer/audience, allow-lists. (→ `05`.)
- **Logging / analytics / downstream services** — the value is stored and later rendered
  in an internal dashboard → stored/blind XSS or SSRF when that system fetches it.

## 3. The two families (decide which you're in)

### A. Application-logic–based
The **application** reads the host and reflects it into output it generates: a reset
link, a redirect `Location`, a `<base href>`, an email, an OAuth `redirect_uri`. You
poison the *content the app produces*. Detection = reflection (in body, headers, or an
email/OOB sink). Payoff = reset poisoning → ATO, open redirect, cache-poisoned XSS,
OAuth takeover. See `04`, `02`, `07`.

### B. Routing-based
**Infrastructure** (reverse proxy, load balancer, CDN, service mesh) forwards your
request to a back-end chosen or addressed by the host value. If you can make it forward
to a host *you* name, you have SSRF from the edge into the internal network — often
reaching admin panels, cloud metadata, or other tenants. Detection = an out-of-band
callback or a differing internal response, usually with **no reflection**. See `05`.

⚑ Many real bugs are hybrids: a value that both routes *and* gets reflected, or a reset
link that is also cacheable. Test for both from the same canary.

## 4. The forwarding / override headers (the full vector set)

When the visible `Host` is validated, the stack frequently still honors a *forwarding*
header that an upstream proxy would normally set. Treat all of these as Host-equivalent
injection points and enumerate which one wins (`06`, `09`):

| Header | Origin / who honors it | Notes |
|--------|------------------------|-------|
| `Host` | the canonical one | may be validated/allow-listed on mature stacks |
| `X-Forwarded-Host` ★ | de-facto standard set by proxies; honored by Symfony, many Node/Express apps, Spring, nginx-fronted stacks | **the #1 bypass** for a validated Host |
| `Forwarded: host=…` | RFC 7239 standard (`Forwarded: for=…;host=…;proto=…`) | newer; honored by some frameworks and proxies |
| `X-Forwarded-Server` | legacy proxy header | sometimes used in vhost selection |
| `X-Host` | non-standard | honored by some middleware/CDNs |
| `X-Forwarded-For` | client IP, not host | but drives IP-based trust → pairs with `localhost` auth bypass |
| `X-HTTP-Host-Override` | non-standard override | seen in some gateways |
| `X-Original-Host` / `X-Original-URL` / `X-Rewrite-URL` | rewrite middleware | can override routing *and* host (also ACL-bypass primitives) |
| `X-Forwarded-Proto` / `X-Forwarded-Scheme` | scheme, not host | flips `http`↔`https` in generated links → protocol downgrade / loop |
| `:authority` (HTTP/2) | the HTTP/2 host | desync when it disagrees with `Host` on downgrade |
| **Request-line absolute URI** | `GET https://evil/ HTTP/1.1` | request target overrides `Host` on some servers (`06`) |
| **Duplicate `Host`** | two `Host:` lines | front-end and back-end may pick different ones (`06`) |

★ In practice, if an app validates `Host` but not `X-Forwarded-Host`, you have the bug.
Always test the override even when raw `Host` looks locked down.

## 5. When is it actually exploitable? (don't over-report)

A reflected or overridable Host is a *finding* only when it reaches a **meaningful
sink**. Qualify it:

- **Exploitable:** reset/verify/invite link built from Host (→ ATO); routing forwards to
  an attacker-named internal host (→ SSRF); a reflected Host is *cached* (→ mass
  XSS/redirect/DoS); auth/ACL gated on `Host==localhost`; OAuth/SAML callback derived
  from Host.
- **Usually not, by itself:** Host echoed into a 400/error page that is non-cacheable and
  reaches only you; a redirect to the Host that the browser would make anyway; a
  self-only reflection with no cache and no email. Note it, but don't inflate it — look
  for a cache or an email to turn it into real impact (`07`).
- ⚑ **"It reflects in a `Location`"** is only interesting if (a) it's a *different*
  response than normal, (b) it can be cached, or (c) a security decision follows. A
  302 that already pointed at the Host is not an open redirect.

## 6. Why frameworks keep shipping this

- `$_SERVER['HTTP_HOST']` / `SERVER_NAME` in PHP (WordPress's reset link famously builds
  the URL from the server-reported host) are attacker-influenced in many deployments.
- Flask/Werkzeug generate external URLs from the request host unless `SERVER_NAME`/
  trusted-host config is set; Django's `ALLOWED_HOSTS` is the control that, when
  misconfigured (or bypassed via `X-Forwarded-Host` with `USE_X_FORWARDED_HOST=True`),
  reopens it (see e.g. Django CVE-2018-14574 CommonMiddleware open redirect class).
- Rails `config.hosts` / `ActionDispatch::HostAuthorization` and Express `trust proxy`
  are opt-in; many apps run without them behind a proxy that happily forwards
  `X-Forwarded-Host`.

The upshot: **behind a reverse proxy, the "Host" the app sees is attacker-controlled far
more often than developers assume.** That assumption gap is the vulnerability.

---

**Next:** `02-injection-points.md` for the concrete sinks, then `03` for the catalog.
