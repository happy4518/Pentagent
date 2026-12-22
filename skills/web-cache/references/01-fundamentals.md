# Fundamentals: Cache Keys, Cacheability, CDNs, and Safe-Testing Discipline

Everything in this skill rests on two ideas: **what the cache keys on** (and what it
ignores) and **whether the cache and origin agree on what a URL means**. Get these
straight and both poisoning and deception become mechanical.

---

## 1. The cache key

A cache is a key→response store sitting between clients and the origin. On each request
it builds a **cache key** from a subset of the request, looks it up, and either serves a
stored response (**hit**) or forwards to the origin and stores the result (**miss**).

**Default key (most caches):** `method + host + path + query string`. Often *not* in the
key: most headers, cookies, the request body, the port, and sometimes specific query
params or the whole query string (by config).

- **Keyed** components decide *which* entry you hit. A payload in a keyed component only
  ever poisons an entry that has that exact payload — i.e. it acts as a **cache-buster**
  and poisons nobody but you (unless you manipulate the key — see `05`).
- **Unkeyed** components are ignored by the key but may still be **reflected into the
  response** by the origin. This is the poisoning lever: send an unkeyed header once, the
  cache stores the reflected result under the *clean* key, and every later visitor of
  that clean key gets your payload.

> ⚑ Request components that aren't in the cache key are "unkeyed"; the request line is
> almost always keyed, which is why header/cookie inputs are the classic poisoning
> vectors. (Kettle, *Practical Web Cache Poisoning*; *Web Cache Entanglement*.)

## 2. Cacheability — the response actually has to be stored

A reflection is worthless if the response isn't cached. A response is typically cacheable
when **all** hold:

- **Cacheable method** — `GET`/`HEAD` (sometimes `OPTIONS`). (Deception/fat-GET tricks
  bend this.)
- **Cacheable status** — `200`, often `301/302/404/301` depending on CDN config. (CPDoS
  abuses cached error statuses — `06`.)
- **`Cache-Control`/`Expires` permit it** — e.g. `public, max-age=3600`; not
  `no-store`/`private`/`max-age=0` (unless the CDN overrides origin headers, which many
  do for "static" extensions and paths — the root of deception).
- **No `Set-Cookie`** on the response (usually makes it uncacheable) and **no blocking
  `Vary`** (e.g. `Vary: Cookie`).

**Signals a response was served from cache:**

| Header | Meaning |
|--------|---------|
| `X-Cache: hit` / `miss` / `dynamic` / `refresh` | generic (Akamai, others) |
| `CF-Cache-Status: HIT/MISS/DYNAMIC/EXPIRED/BYPASS` | Cloudflare |
| `X-Cache: HIT, …` + `X-Served-By`, `X-Cache-Hits` | Fastly |
| `X-Cache: Hit from cloudfront` + `X-Amz-Cf-Pop/-Id` | CloudFront |
| `Age: N` (seconds in cache) | shared cache stored it N s ago |
| `Via:` / `X-Varnish:` / `X-Proxy-Cache:` | Varnish / Nginx proxy_cache |
| response-time drop on an identical resend | hit (even with no header) |

> ⚑ `Age: 0` on the *second* identical request with no cache-status header often still
> means a hit — compare latency. Use the explicit headers when present.

## 3. TTL and the poisoning window

`max-age` (or `s-maxage`) sets how long an entry lives; `Age` tells you how old the live
entry is. To poison a live cache cleanly you (a) wait for the entry to expire or (b) send
your poison the instant after expiry so it becomes the fresh entry. `Age` approaching
`max-age` ⇒ expiry imminent. **During authorized testing use a cache-buster instead of
poisoning the real entry** (next section).

## 4. CDN / cache-stack behaviour matrix

Discrepancies between these engines *are* the attack surface. Key defaults (from
PortSwigger *Gotta cache 'em all* research by Martin Doyhenard, and vendor docs):

| Behaviour | Engines |
|-----------|---------|
| **Normalize path before evaluating cache rules** (default) | Amazon CloudFront, Microsoft Azure, Imperva |
| **Do *not* normalize before cache rules** | Cloudflare, Google Cloud, Fastly |
| **Origin normalizes before endpoint mapping** | Nginx, Microsoft IIS, OpenLiteSpeed |
| **Cache key normalized by default** | Azure, Imperva (others configurable) |
| **Decode certain delimiters (inconsistently)** | Nginx, Node, Cloudflare, CloudFront, Google Cloud |
| **Cache static *extensions* by default** | Cloudflare, Akamai |
| **Cache `robots.txt` / `favicon.ico` by default** | Cloudflare |
| **Treat `#` as a delimiter in the key** | Microsoft Azure |
| **Backslash `%5c` not converted to `/`** (vuln w/ IIS origin) | tested CDNs |

Origin frameworks that create path-confusion delimiters: **Spring** (`;` matrix
variables → `/x;a=b` = `/x`), **Ruby on Rails** (`.` format → `/x.css` = `/x`; `;` param
delimiter), **OpenLiteSpeed** (`%00` truncation), **Nginx** (rewrite + `%0a`), **PHP**
(`/index.php/xyz` path-info), **.NET** (`/(A(xyz)/` cookieless-session segments), **IIS**
(`%5c` as `/`). Full mapping in `04`.

> Fingerprint the stack first (`Server`, `Via`, `X-Powered-By`, error pages, favicon
> hash, cache-status header style). The delimiter/normalization pair you exploit depends
> entirely on *which cache in front of which origin*.

## 5. Poisoning vs deception — the clean distinction

|  | **Cache poisoning** | **Cache deception** |
|--|---------------------|----------------------|
| Who is harmed | every user of the poisoned key | the specific victim whose page you cache |
| Lever | **unkeyed input** reflected into a cacheable response | **path confusion**: cache keys as static, origin serves dynamic |
| Direction | attacker writes → victims read | victim writes (their auth'd page) → attacker reads |
| Prereq | reflection + cacheable + unkeyed | sensitive dynamic page + origin ignores suffix + cache stores by ext/path |
| Typical impact | mass XSS / redirect / import hijack / DoS | session/PII/CSRF-token theft → ATO |

They chain: a cacheable redirect from an unkeyed header ("cache-what-where") is poisoning
that *behaves* like deception reach, and request smuggling can drive either (`05`).

## 6. Cache-buster discipline — safe testing (read before you probe)

**A shared cache serves your payload to real users.** The entire safe-testing model is:
**keep your probe in its own cache entry.**

- **Add a unique keyed cache-buster to every probe.** A random query param is simplest:
  `GET /path?cb=‹rand›` — each value is a distinct key, so your reflected payload is
  stored only against *your* key and served only to *you*.
- **If the query string is unkeyed** (you're testing exactly that), bust with a **keyed
  header/cookie** instead: `Cookie: cb=‹rand›`, or an `Accept-Encoding`/`Origin` value if
  those are keyed. Param Miner injects a per-request cache-buster automatically.
- **Prove "stored" against your own buster, then stop.** Send the clean request *with the
  same buster* and confirm the hit. You never need to request the production key to prove
  the bug.
- **Never poison the real, bare key on a live target.** If you must demonstrate the
  shared-key impact to a program, do it in a lab, on a self-keyed path, or in a
  coordinated scoped window — then document the capability.
- **For deception,** fetch *your own* crafted URL as both "victim" and "attacker" (two of
  your own sessions / a PoC account). Never cache a real user's page.
- **Clean up / disclose.** Note any entry you created and its TTL so the program can purge
  it; prefer short/expiring entries.

> ⚑ The recurring rule of this whole skill: **cache poisoning affects all users of a
> shared cache — use a cache-buster param, target your own request, and don't persist a
> payload in a production CDN.**

---

## Sources

- [PortSwigger — Practical Web Cache Poisoning (Kettle, 2018)](https://portswigger.net/research/practical-web-cache-poisoning)
- [PortSwigger — Web Cache Entanglement: Novel Pathways to Poisoning (Kettle, 2020)](https://portswigger.net/research/web-cache-entanglement)
- [PortSwigger — Gotta cache 'em all (Doyhenard, 2024)](https://portswigger.net/research/gotta-cache-em-all)
- [PortSwigger Web Security Academy — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [PortSwigger Web Security Academy — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [Cloudflare — Understanding our cache and the web cache deception attack](https://blog.cloudflare.com/understanding-our-cache-and-the-web-cache-deception-attack/)
