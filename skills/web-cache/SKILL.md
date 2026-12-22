---
name: web-cache
description: >-
  Deep reference for finding and exploiting web cache vulnerabilities in web
  apps during authorized testing. Covers BOTH web cache poisoning (unkeyed
  headers X-Forwarded-Host/-Scheme/-Proto/-Port/-For, X-Host, X-Original-URL,
  X-Forwarded-Server, Forwarded; unkeyed query/cookie/body; fat GET; resource-
  import, open-redirect, stored-XSS and DoS chains) AND web cache deception
  (path confusion via static extensions, path parameters, encoded delimiters
  %00/%0a/%23/%3f, path traversal, static-directory and file-name cache rules,
  CDN-vs-origin normalization discrepancies), plus cache-key manipulation
  (normalization, parameter cloaking, parameter pollution, key injection,
  unkeyed port, internal/nested caches), CPDoS (HHO/HMO/HMC), a catalog of 55+
  techniques with raw requests, request-smuggling-to-cache and DOM-cache chains,
  a copy-paste payload library, tooling (Param Miner, Burp), and impact
  escalation. Use for cache poisoning/deception hunting, detection, PoC
  crafting, triage, and writeups on in-scope / lab / CTF targets. Cache attacks
  hit every user of a shared cache: use a cache-buster, target your own request,
  and never persist a payload in a production CDN.
---

# Web Cache Poisoning & Deception

> **Authorization note.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab, CTF).
> A cache is **shared infrastructure** — a poisoned entry is served to *every* user
> whose request matches the cache key, and it persists until the TTL expires or ops
> manually purges it. **Always test with a cache-buster, target your own request, and
> never persist a real payload in a production CDN.** See the handler's gated-env notes.

Web cache attacks weaponize the gap between **two systems that parse the same request
differently**: the cache and the origin. There are two sibling bugs with one root cause.

- **Cache poisoning** — you get a harmful response **stored** under a key that
  *victims* request. The lever is an **unkeyed input** (a header, cookie, or param the
  cache ignores when building the key but the origin reflects into the response). You
  send it once; everyone after you is served your payload.
- **Cache deception** — you trick the cache into **storing a victim's private, dynamic
  response** under a URL *you* can request. The lever is a **path-confusion
  discrepancy**: the cache thinks the URL is a static asset (so it caches it) while the
  origin ignores the decorated suffix and returns the sensitive page.

```
POISONING:   attacker input → unkeyed → origin reflects → CACHE stores → VICTIM served payload
DECEPTION:   victim's auth'd dynamic page → CACHE mis-keys as static → ATTACKER reads it
```

Master both by always asking: **what is in the cache key, what is not, and do the cache
and origin agree on what this URL/request *means*?**

## When to use this skill

Reach for it on an authorized target when you need to:
- find **poisoning** via unkeyed headers/query/cookies/body, and chain it to XSS, open
  redirect, resource-import hijack, or DoS,
- find **deception** that caches another user's authenticated page (session/PII theft),
- manipulate the **cache key** (normalization, parameter cloaking/pollution, key
  injection, unkeyed port) to make an otherwise-keyed payload land,
- mount **CPDoS** (HHO/HMO/HMC) to cache an error page over real content,
- chain **request smuggling → cache** or **poison → DOM XSS**,
- confirm and report a cache bug **safely** (cache-buster, self-keyed, scoped).

## The one mental model

```
        request components
        ┌─────────────────────────────┐
        │ KEYED  (method,host,path,    │  ← cache uses THESE to pick an entry
        │         some params)         │
        │ UNKEYED (X-Forwarded-*, some │  ← cache IGNORES these, origin USES them
        │          params, cookies,    │     → the poisoning lever
        │          body on GET)        │
        └─────────────────────────────┘
   CACHE's view of "same URL"  ≠  ORIGIN's view of "same URL"   → the deception lever
```

Poisoning abuses **unkeyed → reflected → cacheable**. Deception abuses **cache-keyed-as-
static ≠ origin-routed-as-dynamic**. Both need the response to actually be **stored**
(cacheable: right status, right `Cache-Control`/TTL, cacheable method, no `Set-Cookie`
or `Vary` that blocks it).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | Cache keys & unkeyed inputs, cacheability/TTL, CDN behaviour matrix (Cloudflare/Akamai/Fastly/Varnish/CloudFront/Nginx/Azure), poisoning-vs-deception, **cache-buster discipline for safe testing** |
| `references/02-cache-poisoning.md` | Every unkeyed header + query/cookie/fat-GET vector, finding unkeyed inputs with Param Miner, chaining to stored XSS / open redirect / import / DoS |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-cache-deception.md` | Path confusion: static extensions, path params, encoded delimiters, traversal, static-dir/file-name rules, origin-vs-CDN normalization (Gil / "Gotta cache 'em all") |
| `references/05-advanced-and-key-manipulation.md` | Cache-key normalization (case/port/encoding), parameter cloaking, parameter pollution, key injection, internal/nested caches, DOM cache poisoning, **request-smuggling → cache**, header obfuscation |
| `references/06-exploitation-and-impact.md` | Persistent XSS, redirect-to-attacker, credential/PII theft via deception, **CPDoS (HHO/HMO/HMC)**, reporting checklist + safe-PoC guidance |
| `references/07-payloads-and-tooling.md` | Param Miner config, unkeyed-header list, deception path lists, CDN cache-status headers, copy-paste payload library |
| `references/08-methodology.md` | Detection workflow, cache-buster technique, confirming key-vs-response, wide-scope hunting |

## Fast triage decision tree

1. **Is there a cache in front?** Look for `X-Cache`, `CF-Cache-Status`, `Age`,
   `X-Cache-Hits`, `X-Served-By`, `Via`, `Cache-Control`, or a response-time drop on the
   second identical request (`01`). No shared cache → no poisoning/deception (but an
   internal fragment cache may still exist — `05` §I).
2. **Poisoning or deception?**
   - A response **reflects** an input (header/param/cookie) *and* is cacheable → **poisoning**
     candidate (`02`). Find the **unkeyed** input (Param Miner).
   - A **sensitive dynamic page** (account/profile/API) is reachable and the cache keys
     on extension/path → **deception** candidate (`04`). Find the **path-confusion**
     delimiter.
3. **Always add a cache-buster first.** A unique query value per request (`?cb=‹rand›`)
   so you never see — or create — a shared poisoned entry while probing (`01`, `08`).
4. **Confirm the entry is stored, not just reflected.** Resend the *clean* keyed request
   and prove you get the poisoned/deceived response back as a cache **hit**.
5. **Pick the vector** from the catalog (`03`), weaponize, and escalate (`06`) — all on a
   self-keyed path.

## Core principles that keep you safe and save requests

- **Cache-buster, always.** Put a unique marker in a **keyed** component (a random query
  param, or `Cookie: cb=‹rand›` if the query is unkeyed) so your probe lands in *its own*
  entry. This is the single most important safety control — it is how you test without
  serving payloads to real users.
- **Reflection ≠ poisoning.** A reflected header is only a bug if (a) it is **unkeyed**
  and (b) the response is **cacheable**. Prove both.
- **Keyed ≠ unexploitable.** If your payload is in the key it acts as a cache-buster —
  *unless* you manipulate the key (normalization, cloaking, pollution, injection, unkeyed
  port — `05`) so victims collide with it.
- **Read the raw response**, and read the **cache-status headers** — they tell you hit vs
  miss and the TTL window to aim at.
- **Deception needs a GET/HEAD/OPTIONS dynamic page with secrets**, origin path-mapping
  that ignores the suffix, and a cache that stores by extension/path. All three or no bug.
- **The blast radius is every user of the key.** Demonstrate on a self-keyed path, a lab,
  or a scoped window; document the capability instead of spraying it.

## Impact ladder (what to aim for in a report)

`reflected/cacheable input` → **persistent reflected XSS** served to all users of the key
→ **resource-import / script hijack** (JS runs in-origin for every visitor) → **open
redirect / defacement** for everyone → **web cache deception** reads victims' PII /
session / CSRF tokens → **account takeover** → **CPDoS** takes the site/asset offline for
all users. Always report the *highest demonstrated* impact with a safe, cache-busted PoC.

## Legend of symbols

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹TARGET›`, `‹CANARY›`, `‹rand›`).
- `▸` — a distinct technique entry in the catalog.
- `⚑` — "gotcha" / parser-quirk / safety note.
- `★` — high-signal / frequently-works-in-the-wild.
- In raw requests, a blank line is the header/body separator; `%0a`/`%0d`/`%00` etc. are
  literal percent-encodings sent on the wire.
