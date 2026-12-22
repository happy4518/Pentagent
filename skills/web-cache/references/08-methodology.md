# Methodology & Workflow

A repeatable end-to-end process for hunting cache poisoning **and** deception, plus how to
confirm a bug safely and scale across a wide scope. The spine is: **is there a cache →
what's keyed → poisoning or deception → store it under your own buster → escalate.**

---

## 0. Cache-buster first (safety gate)

Before any probe, decide your buster so you never touch a shared key:
- **Query keyed (usual):** add `?cb=‹rand›` (new value per request).
- **Query unkeyed (what you're testing):** bust with a keyed header/cookie
  (`Cookie: cb=‹rand›`, a keyed `Accept-Encoding`/`Origin`).
- Let **Param Miner** inject its dynamic cache-buster for scanning.
This is not optional — it is how you avoid serving payloads to real users (`01` §6).

## 1. Detect the cache & fingerprint the stack

- Send a request; look for `X-Cache`/`CF-Cache-Status`/`Age`/`X-Served-By`/`Via`/
  `X-Varnish`/`X-Proxy-Cache`. Resend identical and watch **miss → hit** (or a latency
  drop).
- Identify **which CDN** (headers, `Server`, favicon, error pages) and **which origin**
  framework (`Server`, `X-Powered-By`, extension behaviour) — the delimiter/normalization
  pair you'll exploit depends on the exact pair (`01` §4).
- On Akamai, dump the key: `Pragma: akamai-x-get-cache-key`.

## 2. Map inputs & find a cacheable surface

- Proxy everything through **Burp**; crawl logged-in and logged-out.
- Enumerate **inputs**: query params, POST/GET bodies, cookies, and every header
  (`X-Forwarded-*`, `Forwarded`, `X-Host`, `X-Original-URL`, …).
- Enumerate **targets**: cacheable pages (home, static-ish, marketing) for poisoning;
  **sensitive dynamic pages** (account/profile/settings/API) for deception.
- Read **raw** responses, not rendered pages.

## 3a. Poisoning path

1. **Find unkeyed inputs.** Param Miner *Guess headers/cookies/params* with its
   cache-buster on; note every input that **changes the response** but is **not in the
   key**.
2. **Check the reflection is dangerous.** Where does it land? Resource URL → import
   hijack; HTML/attr/`og:*` → XSS; `Location`/scheme → redirect; client JSON → DOM XSS;
   error status → CPDoS (`02` §6).
3. **Confirm it's cacheable & stored.** Poison against your buster, resend the clean (but
   same-buster) request, confirm the **hit** returns your payload. Note `Cache-Control`,
   `Age`, `Vary`.
4. **Payload acts as a buster?** It's keyed — pivot to **key manipulation** (normalization
   collision, cloaking, pollution, injection, unkeyed port — `03` §D, `05`) so a victim's
   natural request collides with your key.
5. **Weaponize & escalate** (`06`), still on your buster.

## 3b. Deception path

1. **Pick a sensitive dynamic page** (GET/HEAD/OPTIONS) with secrets.
2. **Confirm a cache hit** on a normal static asset to learn the cache's static rules
   (extensions/dirs/filenames).
3. **Test origin path-mapping:** append `/foo` (then `;foo`, `%23foo`, …) — does the
   sensitive data **still return**? That's the origin half.
4. **Test cache mapping:** append a static extension (`/foo.js`) — is it **now cached**?
   That's the cache half.
5. **Find the delimiter:** compare `/listaaa` vs `/list;aaa`; a match to the base means
   `;` is an origin delimiter. Sweep delimiters + extensions in Intruder with
   **payload-encoding OFF**.
6. **Test normalization:** `/aaa/..%2fprofile` to a non-cacheable method (origin side);
   `/aaa/..%2fassets/js/app.js` to confirm a cache dir rule, then `/assets/aaa` to confirm
   it's prefix-based.
7. **Verify & exploit:** request the crafted URL as the victim (your PoC account), then
   fetch the **same** URL yourself and retrieve the cached private response. Never verify
   only in a browser.

## 4. Confirm key-vs-response (the decisive test)

The one question that separates a real bug from noise: **does the dangerous content get
served for a request that does *not* carry your input?**
- Poisoning: clean keyed request (your buster) returns the payload = unkeyed + stored.
- Deception: *you* fetch the victim's crafted URL and get *their* data = mis-keyed private
  response.
If the content only appears when *you* send the input, it's just reflection — keep
digging toward a key collision or a different vector.

## 5. Escalate & report

Follow the impact ladder and reporting checklist in `06`. Lead with the **cache-status
evidence** (miss→hit on your buster) and the **highest demonstrated impact** on your own
accounts/infra.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → detect caches (X-Cache/CF-Cache-Status/Age) → fingerprint CDN+origin
  → Param Miner guess-headers (+ dynamic cachebuster) across cacheable endpoints
  → bucket reflections by sink (import / HTML / redirect / JSON / error)
  → for each sensitive dynamic page: static-ext + delimiter + traversal sweep (deception)
  → manual key-vs-response confirmation on anything promising
  → wcvs / nuclei pass for known patterns
```

Example glue (safe, read-only probe):
```bash
# Poisoning reflection sweep (always cache-busted; grep match ≠ stored/exploitable)
while read u; do
  curl -s -D- "$u?cb=$RANDOM" -H "X-Forwarded-Host: canary.‹YOUR-HOST›" \
    | grep -i -E 'canary\.|x-cache|cf-cache-status|age:' && echo "REFLECT: $u"
done < hosts.txt
# then manually confirm miss→hit on the clean (same-buster) request before reporting.
```

```bash
# Deception probe: does a static-ext suffix still return the private page AND get cached?
curl -s -D- "https://‹TARGET›/account/wcd$RANDOM.css" -b "session=‹YOUR-POC-COOKIE›" \
  | grep -i -E 'x-cache|cf-cache-status|age:|‹secret-marker-only-on-account-page›'
```

> ⚑ Automated "reflected"/"cached" ≠ exploitable. A grep or scanner hit still needs manual
> key-vs-response confirmation and a safe impact proof. **Cache attacks hit every user of
> a shared cache** — keep a cache-buster on everything, confirm against your own key, never
> poison a production CDN, and respect program scope and rate limits.

---

## Sources

- [PortSwigger Academy — Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [PortSwigger Academy — Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [PortSwigger — Practical Web Cache Poisoning / Web Cache Entanglement (Kettle)](https://portswigger.net/research/web-cache-entanglement)
- [PortSwigger — Gotta cache 'em all (Doyhenard, 2024)](https://portswigger.net/research/gotta-cache-em-all)
- [Hackmanit — Web Cache Vulnerability Scanner](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)
