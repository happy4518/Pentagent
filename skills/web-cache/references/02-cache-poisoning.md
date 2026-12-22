# Web Cache Poisoning: Vectors and Chains

Poisoning = **unkeyed input → origin reflects it → response is cacheable → stored under a
clean key → every victim of that key is served your payload**. This file enumerates the
inputs and the chains; the raw-request forms are in the catalog (`03`) and payload library
(`07`).

The workflow is always: **(1) find a cacheable page, (2) find an unkeyed input it
reflects, (3) check the reflection is dangerous, (4) store it under the victim-facing key
— with a cache-buster while testing.**

---

## 1. Unkeyed header vectors

These headers are routinely trusted by origins to build absolute URLs, pick routing, or
decide scheme — and routinely *left out of the cache key*. (Observed effects from Kettle's
*Practical Web Cache Poisoning* and the Academy.)

| Header | What the origin does with it | Poisoning use |
|--------|------------------------------|---------------|
| `X-Forwarded-Host` ★ | builds absolute URLs: `<script src>`, `<link>`, `<img>`, redirects, `og:url`, canonical, JSON load paths | **the #1 vector** — import hijack, XSS in a meta/attr, open redirect, social hijack |
| `X-Host` | alternate host override; drove a `<script src>` (unity3d) | script-import hijack |
| `X-Forwarded-Scheme` / `X-Forwarded-Proto` | decides http vs https; wrong value → `301/302` redirect | cacheable redirect; chain with host for open redirect |
| `X-Forwarded-Port` | port in generated absolute URLs | malformed/XSS URL, redirect to odd port |
| `X-Forwarded-Server` | internal routing/vhost override (HubSpot goodhire.com) | route victims to attacker-controlled tenant/site |
| `X-Original-URL` / `X-Rewrite-URL` | overrides the request path (Symfony/Zend/Drupal) | swap one cached path's content for another; WAF bypass |
| `Forwarded` (RFC 7239) | `host=`, `proto=` directives — a standardized X-Forwarded-* | same as X-Forwarded-Host/-Proto where the app parses it |
| `X-Forwarded-For` | client IP; sometimes reflected/logged/ACL | reflected XSS, ACL confusion |
| `X-Forwarded-SSL` / `X-Forwarded-Protocol` / `Front-End-Https` | scheme hints | redirect/scheme poisoning variants |
| `X-HTTP-Method-Override` | changes effective verb | fat-GET helper (`03` C5); CPDoS HMO (`06`) |
| odd app headers: `translate`, `bucket`, `path_info` | app-specific reflection | discovered by Param Miner wordlists |

**The two headliner chains:**

- **`X-Forwarded-Host` → resource-import / XSS.** Origin emits
  `<script src="https://‹X-Forwarded-Host›/app.js">` or `<meta property="og:image"
  content="https://‹X-Forwarded-Host›/…">`. Point it at your host (import hijack) or break
  out of the attribute with a quote (reflected XSS, cached). Red Hat: `X-Forwarded-Host`
  into `og:image` → quote-break XSS cached by Akamai.
- **`X-Forwarded-Host` + `X-Forwarded-Scheme` → open redirect.** `X-Forwarded-Scheme:
  nothttps` forces a redirect; `X-Forwarded-Host: ‹YOUR-HOST›` sets its target → cached
  `302` sends every visitor to you (redacted.net CSRF-token theft; Mozilla SHIELD recipe
  hijack).

## 2. Unkeyed query-string / parameter poisoning

- **Whole query string unkeyed.** Cache keys only on the path. `GET /?x=‹payload›`
  reflects, and `GET /` (no query) serves the poisoned copy. Bust your own tests with a
  keyed header (`Cookie: cb=‹rand›`).
- **Specific params unkeyed** — analytics params (`utm_source`, `utm_content`,
  `fbclid`, …) are commonly excluded from the key by CDN config but still reflected. Try
  `GET /?utm_content=‹payload›`.
- **Cache parameter cloaking** — the cache keys on a param it *thinks* is excluded, but
  the origin's delimiter parsing merges it back (`03` D2/D3, `05`). Classic: `?x=1?
  excluded=‹payload›` or Rails `?keyed=abc&excluded=1;keyed=‹payload›`.
- **Parameter pollution** — duplicate params; cache keys on the first value, app uses the
  last (Rails) — override a JSONP `callback` or any reflected param (`03` C6, `05`).

## 3. Unkeyed cookie poisoning

Cookies are *usually* keyed or make responses uncacheable, but some apps read a cookie
(`language`, a feature flag, an A/B bucket) into the response while the cache ignores it.
If you can also *set* that cookie in a victim's browser (sibling-domain bug, another XSS,
`document.cookie`) the poison becomes stored-like. Caution: a cookie that triggers
`Set-Cookie` usually kills cacheability.

## 4. Fat GET (request body on a GET)

Some frameworks read parameters from a **GET request's body**. The cache keys on the
request *line* only, so the body is unkeyed:
```
GET /?param=innocent HTTP/1.1
Host: ‹TARGET›
Content-Type: application/x-www-form-urlencoded
Content-Length: 21

param=‹payload-here›
```
The cache stores against `?param=innocent`; the origin honoured the body `param`. If a
plain fat-GET is rejected, add `X-HTTP-Method-Override: POST` (also unkeyed) to coax the
origin into reading the body (`03` C5).

## 5. Resource-import poisoning

When the reflected input builds a **resource URL** the page then loads
(`<script src>`, `<link rel=stylesheet>`, `<img>`, a web-font, a JSON i18n/config fetch),
pointing it at your host makes **your** JS/CSS/data load in the victim's origin for every
cache hit — code execution without any HTML breakout. Examples: unity3d `X-Host`
`<script src>`; catalog.data.gov `X-Forwarded-Host` → `data-site-root` → attacker JSON
i18n → stored XSS; Pinterest `destination`+`X-Original-URL` JS-import hijack.

## 6. Chaining poison to impact

| Reflection lands in… | Chain to |
|----------------------|----------|
| HTML text/attribute, `og:*`, `<title>` | **persistent reflected XSS** (served to all) — breakout per `../xss` §A |
| `<script src>`/`<link>`/`<img>`/font/JSON | **resource-import hijack** → in-origin JS exec |
| `Location`/scheme/redirect target | **open redirect** → phishing, CSRF-token theft, malware link (see `../open-redirect` when built) |
| client-read JSON/config/`data-*` | **DOM cache poisoning** → DOM XSS (`05` §J) |
| error status (via oversize/meta/method) | **CPDoS** DoS (`06`) |
| `og:url` / share metadata | social-share hijack |

## 7. Finding unkeyed inputs with Param Miner

**Param Miner** (Burp extension by PortSwigger) automates the tedious step:

- **Guess headers/params/cookies** — right-click a request → *Guess headers* / *Guess
  cookies* / *Guess GET parameters*. It injects names from a wordlist (expanded by
  scanning popular PHP projects) with a canary value and reports which ones **change the
  response**.
- **Built-in cache-buster** — it adds a unique cache-buster to every outbound request so
  you test *without* poisoning the shared entry (and without seeing stale hits). Essential
  for live-site safety.
- **Unkeyed-param detection** — *Guess GET parameters* + the cloaking checks find query
  params the cache excludes.
- ⚑ Param Miner's own cache-buster can cause "works in Burp, not in browser": if a poison
  only reproduces in Burp, check whether a leftover buster param or a keyed
  `Accept-Encoding`/`Vary` is scoping it.

See `07` for Param Miner config and the full header wordlist; `08` for the end-to-end
workflow.

---

## Sources

- [PortSwigger — Practical Web Cache Poisoning (Kettle)](https://portswigger.net/research/practical-web-cache-poisoning)
- [PortSwigger Academy — Exploiting cache design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws)
- [PortSwigger Academy — Exploiting cache implementation flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws)
- [Param Miner (GitHub)](https://github.com/PortSwigger/param-miner)
- [PayloadsAllTheThings — Web Cache Deception/Poisoning](https://github.com/swisskyrepo/PayloadsAllTheThings)
