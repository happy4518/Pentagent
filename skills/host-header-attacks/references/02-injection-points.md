# Injection Points

Every place a Host (or forwarding-header) value can reach and do damage. For each: what
to look for, how to probe it, and which technique/file weaponizes it. The vectors
*themselves* (how to get your value accepted — override headers, duplicate Host, absolute
URI, etc.) are in `06-bypass-techniques.md`; this file is about the **sinks**.

> Probe all of them with **one** canary pass. Set `Host`/`X-Forwarded-Host` to
> `‹CANARY›.oast.site` (or `evil.‹TARGET›` for allow-list-friendly tests) and watch:
> response body, `Location`, `Set-Cookie` domain, `Link`, generated emails, cache
> behavior, and your OOB logs — simultaneously.

---

## 1. Password-reset & account links in email ★

The highest-value app-logic sink. The reset endpoint builds `https://<host>/reset?token=…`
from the request host and emails it. Poison the host → the victim's click (or the
mailed link rendering) sends the **token** to you.

- **Look for:** `POST /forgot-password`, `/reset`, `/account/recover`, `/password/email`
  (Laravel), `/wp-login.php?action=lostpassword` (WordPress), invite/verify/magic-link
  endpoints — anything that emails a link.
- **Probe:** trigger reset for *your own* test account with a poisoned Host; read the
  received email's link host. Full variants (dangling markup, dual Host, middleware) in
  `04`.
- **Impact:** token theft → **account takeover** (`07`).

## 2. Other absolute URLs the app emails or renders

Same root cause as reset links, different document:
- **Email verification / activation**, **invites**, **magic-login links**, **unsubscribe**,
  **"confirm this device"**, **share** links.
- **In-page absolute URLs** built from Host: `<base href>`, `<link rel="canonical">`,
  `<meta property="og:url">`, `<link rel="alternate" hreflang>`, pagination/`Link:`
  headers, sitemap.xml, RSS/Atom `<link>`, JSON-LD `url`, Swagger/OpenAPI `servers[].url`,
  CSP `report-uri`/`report-to`.
- **Why it matters:** a poisoned `<base href>` repoints every *relative* `<script>`/
  `<link>`/form on the page to your host (→ script/stylesheet/credential hijack) — only
  needs the value reflected unencoded, no `<`/`>` required. A poisoned `og:url` or
  canonical can SEO-hijack. (`03` §F, `../web-cache`, `../open-redirect`.)

## 3. HTTP redirects / `Location`

Frameworks that redirect to "the current site" (post-login, HTTPS upgrade, trailing-slash
normalization, logout) often build the `Location` from Host.
- **Look for:** `Location:` echoing your Host; 301/302 on `/`, `/login`, `/logout`,
  scheme-upgrade redirects.
- **Probe:** `Host: ‹YOUR-HOST›` → `Location: https://‹YOUR-HOST›/…`?
- **Impact:** **open redirect** (phishing, OAuth token leak); if **cached**, a persistent
  redirect for all users (`07`, `../open-redirect`).

## 4. Cache keys (poisoning & deception)

A reverse cache (CDN, Varnish, nginx, Cloudflare, Akamai) stores a response under a
**cache key**. If a Host-ish header that influences the *response* is **not** part of the
key, you poison the entry that other users receive.
- **Look for:** `X-Cache: hit/miss`, `Age:`, `CF-Cache-Status`, `X-Served-By`; a reflected
  `X-Forwarded-Host` in a *cacheable* response (static-ish path, 200, cache headers).
- **Probe:** send `X-Forwarded-Host: ‹YOUR-HOST›`, confirm it reflects, then confirm the
  poisoned response is served to a request *without* that header (cache hit). Mechanics
  and keying tricks → `../web-cache/02-cache-poisoning.md`, `05-advanced-and-key-manipulation.md`.
- **Impact:** stored XSS / persistent open redirect / resource hijack / cache DoS for
  every visitor. **Cache deception** (serving a victim's authenticated page from cache)
  pairs with Host/path confusion → `../web-cache/04-cache-deception.md`.

## 5. Routing layer (routing-based SSRF)

Not reflected — *forwarded*. A front-end proxy relays your request to a back-end chosen
by Host.
- **Look for:** a reverse proxy / LB / CDN in front (Server header, timing, `Via`,
  behavior differences); a Host you don't control still reaching *some* back-end.
- **Probe:** `Host: ‹CANARY›.oast.site` → DNS/HTTP hit in your collaborator = the proxy
  resolved and fetched your host. Then swap to `Host: 169.254.169.254`, `localhost`,
  internal IPs/vhosts. Full method in `05`.
- **Impact:** SSRF into internal admin panels, cloud metadata, other vhosts/tenants (`07`).

## 6. Authentication / access-control decisions

Apps that trust "localhost == internal == privileged":
- **Look for:** admin/debug/metrics endpoints that behave differently with
  `Host: localhost`, `Host: 127.0.0.1`, `Host: <internal-name>`; `X-Forwarded-For`/
  `X-Forwarded-Host` trust for "internal" gating.
- **Probe:** `GET /admin` with `Host: localhost` (and the override-header variants).
- **Impact:** auth/ACL bypass to admin (`05`, `03` §D).

## 7. OAuth / SAML / SSO callbacks

The authorization flow derives a callback/issuer from Host:
- **Look for:** `redirect_uri`, SAML `AssertionConsumerServiceURL`/`ACS`, OIDC `issuer`,
  `wreply`/`wtrealm` (WS-Fed) that mirror the request host; metadata endpoints
  (`/.well-known/openid-configuration`) whose `issuer` is Host-derived.
- **Probe:** poison Host and see if the authorization code / SAML assertion is delivered
  to your host.
- **Impact:** **account takeover** via code/assertion theft → `../oauth-saml` (`02-oauth-attacks.md`, `05-saml.md`, `06-account-takeover-chains.md`).

## 8. CSRF / origin / referer-style checks

Some anti-CSRF or "same-site" logic compares against the Host instead of a real Origin:
- Poisoning Host to match the *expected* value can satisfy a weak check, or a reflected
  Host in an allow-list response can be chained. Usually a *supporting* flaw.

## 9. Host-reflected XSS / HTML injection

The Host lands in HTML/JS unencoded (debug pages, error pages, `<base>`, inline config,
`"host":"…"` JSON).
- **Probe:** `Host: ‹TARGET›"><svg onload=print()>` (needs the sink to render it; many
  stacks reject bad Host chars — try `X-Forwarded-Host`, which is less validated).
- **Impact:** reflected XSS; combined with a **cache**, stored XSS for all (`07`, `../web-cache`).
  ⚑ Pure self-reflected header XSS is low-impact *until* it is cacheable or
  smuggling-deliverable (`../request-smuggling/06-exploitation.md`).

## 10. Internal tooling / logs / webhooks (blind)

The value is stored and rendered elsewhere:
- Host lands in logs, SIEM, analytics, support/CRM dashboards, or a webhook payload that
  an internal service later **fetches** → blind SSRF or blind XSS in an internal console.
- Plant a uniquely-tagged OOB payload and wait (`09`, `07`).

## 11. Business-logic sinks

- **Price/region/tenant selection**, feature flags, or **multi-tenant** data scoping keyed
  on Host → serve yourself another tenant's context, or flip a host-based entitlement.
- **Email/notification spoofing**: Host in the "from this site" branding of transactional
  mail → phishing-grade content from the real sender.

---

## Quick sink → file map

| Sink | Primary file | Cross-ref |
|------|-------------|-----------|
| Reset / emailed links | `04` | `../auth/04-password-reset-flaws.md` |
| Redirect `Location` | `03` §F, `07` | `../open-redirect` |
| Cache key | `07` | `../web-cache` |
| Routing / internal | `05`, `07` | `../ssrf`, `../request-smuggling` |
| Auth / ACL | `05`, `03` §D | `../access-control` |
| OAuth/SAML callback | `02`§7, `07` | `../oauth-saml` |
| Host-reflected XSS | `03` §G, `07` | `../xss`, `../web-cache` |
