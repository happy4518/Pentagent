# Web Cache Deception: Path Confusion in Depth

Deception stores a **victim's private, dynamic response** under a URL **you** can fetch.
You never inject a payload into the response — you trick the cache into caching something
it should treat as private. First shown by Omer Gil (2017, PayPal); systematized by
*Cached and Confused* (USENIX 2020) and PortSwigger's *Gotta cache 'em all* (Doyhenard,
2024).

```
VICTIM  →  GET /account/foo.css      ──▶  CACHE: "it's a .css, cache it"
                                      ──▶  ORIGIN: ignores /foo.css, returns /account (PII)
ATTACKER → GET /account/foo.css      ──▶  CACHE: HIT → serves the victim's account page
```

## The three prerequisites (all required)

1. **A sensitive dynamic page reachable by GET/HEAD/OPTIONS** — account/profile/settings/
   API endpoint, API keys, CSRF tokens, PII. (POST-only pages can't be cached this way;
   but see fat-GET / smuggling to coerce the method.)
2. **Origin path-mapping ignores the decorated suffix** — the origin returns the sensitive
   page even though the URL has an extra `/foo.css`, a `;param`, an encoded delimiter, or a
   traversal. This is the **origin-side** half.
3. **The cache stores the URL as static** — because of its extension, directory prefix, or
   exact filename, overriding the origin's `Cache-Control: private/no-store`. This is the
   **cache-side** half.

The bug *is* the **discrepancy** between (2) and (3): the cache and origin disagree on
what the URL is.

---

## 1. Static-extension confusion

The simplest class. The cache caches anything ending in a "static" extension; the origin
route-maps and drops the suffix.

**Path mapping (REST drops the extra segment):**
```
GET /user/123/profile/wcd.css      origin → /user/123/profile ; cache → *.css file
```
**Extensions to try:** `.css`, `.js`, `.ico`, `.png`, `.gif`, `.jpg`, `.svg`, `.woff`,
`.woff2`, `.txt`, `.exe`, `.pdf`, `.json`, `.map`. Cloudflare/Akamai cache many by default.

## 2. Delimiter discrepancies (origin truncates, cache keeps)

The origin treats a character as a **delimiter** and truncates there; the cache treats it
as part of the path and still sees a static-looking suffix. Pick the delimiter by origin
framework:

| Delimiter | Form | Origin that truncates |
|-----------|------|------------------------|
| `;` (matrix var) | `/account;wcd.css` | **Java / Spring** |
| `.` (format) | `/account.css`, `/account.ico` | **Ruby on Rails** |
| `%00` | `/account%00wcd.js` | **OpenLiteSpeed** |
| `%0a` (newline) | `/users/account%0awcd.css` | **Nginx** (prefix rewrite only) |
| `%23` (`#`) | `/account%23wcd.css` | decode-discrepancy (browser can't send raw `#`) |
| `%3f` (`?`) | `/myaccount%3fwcd.css` | rule-ordering decode gap |
| `%09`,`%0c`,`%0d`,`,`,`$`,`&`,`=` | `/account‹d›wcd.css` | sweep to discover |

**Encoded vs raw.** Browsers never *send* a raw `#` or `?` to the server (they cut the
URL), so deception that relies on them uses the **encoded** form (`%23`, `%3f`) which
survives to the origin. Encoded delimiters also let you target one specific proxy in a
chain that decodes at a different hop.

## 3. Decoding discrepancies (the deep variant)

Cache and origin **decode percent-encoding at different stages**:

- **Origin decodes, cache doesn't:** `%23`→`#` at the origin truncates the path to
  `/account`; the cache keeps the literal `/account%23wcd.css` and files it as `.css`.
- **Cache decodes after applying rules:** `/myaccount%3fwcd.css` — the cache evaluates its
  static-rule against the *encoded* string (ends in `.css` → cache), *then* decodes
  `%3f`→`?`; the origin truncates at `?` → `/myaccount`.

This ordering gap is the engine of *Gotta cache 'em all*: whoever decodes/normalizes
first "wins" and the other side is confused.

## 4. Static-directory cache rules

Caches often mark whole directories as always-static (`/static`, `/assets`,
`/wp-content`, `/media`, `/templates`, `/public`, `/shared`, `/cdn-cgi`). Combine the
prefix with a traversal that the *other* side resolves:

- **Origin normalizes the traversal, cache doesn't:**
  ```
  GET /assets/..%2faccount        cache sees /assets/… (static) ; origin resolves → /account
  ```
- **Cache normalizes the traversal, origin doesn't** (delimiter stops the origin):
  ```
  GET /account;%2f%2e%2e%2fstatic  cache resolves → /static (static) ; origin stops at ;
  ```
  ⚑ Encode **every** character of the dot-segment for the cache-normalization case; encode
  only the *second* slash when probing the origin.

Normalization defaults: **CloudFront/Azure/Imperva normalize before cache rules**;
**Cloudflare/Google Cloud/Fastly do not** (`01` §4). That split decides which direction
above you use.

## 5. File-name cache rules

Exact filenames cached by default (`robots.txt`, `favicon.ico`, `index.html`,
`sitemap.xml`). Reach them from a dynamic page via a traversal the cache resolves and the
origin doesn't:
```
GET /account%2f%2e%2e%2findex.html     (Cloudflare caches robots.txt / favicon.ico by default)
```

## 6. Backslash & other normalization quirks

- **`%5c` (backslash):** IIS (and some origins) treat it as `/`; no tested CDN converts it
  → `/account%5cwcd.css` can confuse an IIS origin behind a CDN.
- **Double-encoding:** `%252e%252e` where one hop decodes once — target the hop that
  double-decodes.
- **Trailing-slash / case / dot-segment folding** differences between cache and origin all
  produce keying-vs-routing gaps (`05`).

---

## Detection methodology (PortSwigger Academy)

1. **Find a target.** A dynamic endpoint with sensitive data, GET/HEAD/OPTIONS. Read the
   **raw** response, not the rendered page.
2. **Avoid cache collisions.** Unique query per request (Param Miner's dynamic
   cache-buster) so you never collide with — or create — a shared entry.
3. **Identify cache hits.** `X-Cache`/`CF-Cache-Status`/`Age`/response-time; resend and
   watch a `miss` become a `hit`.
4. **Test origin path-mapping.** Append `/foo` (or `;foo`, `%23foo`) and check the
   sensitive data *still returns* → origin ignores the suffix.
5. **Test cache mapping.** Append a static extension (`/foo.js`) and check the response is
   now **cached**.
6. **Find delimiters.** Compare `/listaaa` (reference) with `/list;aaa`: if `/list;aaa`
   matches the base page, `;` is an origin delimiter. Then add a static extension; sweep
   with Burp Intruder, **payload-encoding disabled**.
7. **Test normalization.** Send `/aaa/..%2fprofile` to a *non-cacheable* method to probe
   the origin; for the cache use a known-cached static path
   `/aaa/..%2fassets/js/stockCheck.js` and confirm the rule is prefix-based with
   `/assets/aaa`.
8. **Verify & exploit.** Request the crafted URL as the victim would (your PoC account),
   then fetch the *same* URL yourself in Burp to retrieve the cached private response. Do
   **not** verify only in a browser — redirects/local invalidation can hide the flaw.

> ⚑ Real-world: the 2023 ChatGPT WCD (Gal Nagli) crafted a `.css` path to
> `/api/auth/session` to leak session data; a bypass (Ayoub Fathi) reached all APIs via
> the same trick, and a later "wildcard" variant abused a `/share/` caching rule plus a
> Cloudflare-vs-origin encoded-traversal parsing gap. Deception on an **API/session**
> endpoint is the jackpot (ATO).

---

## Safe-testing reminder

**Cache poisoning/deception affects all users of a shared cache.** For deception, cache
**only your own PoC account's page** (unique cache-buster), fetch it yourself to prove the
leak, and never cache a real user's private response. Note the TTL so the program can
purge it.

---

## Sources

- [Omer Gil — Web Cache Deception Attack (BlackHat USA 2017 whitepaper)](https://www.blackhat.com/docs/us-17/wednesday/us-17-Gil-Web-Cache-Deception-Attack-wp.pdf)
- [Mirheidari et al. — Cached and Confused: Web Cache Deception in the Wild (USENIX Security 2020)](https://arxiv.org/pdf/1912.10190)
- [Mirheidari et al. — Web Cache Deception Escalates! (USENIX Security 2022)](https://iris.unitn.it/retrieve/c74748e6-be84-42a5-8abc-cd8f28568ca1/sec22-mirheidari.pdf)
- [PortSwigger — Gotta cache 'em all (Doyhenard, 2024)](https://portswigger.net/research/gotta-cache-em-all)
- [PortSwigger Academy — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [Cloudflare — Web cache deception attack explained](https://blog.cloudflare.com/understanding-our-cache-and-the-web-cache-deception-attack/)
