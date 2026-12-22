# ID Discovery & Enumeration

An IDOR test needs a **second, valid object reference** that belongs to someone else
(ideally your own account B). This file is how you *get* one: source it, predict it, or
decode it. Without a real other-user reference you can't prove the boundary break — and
you must never mine real users' ids to "prove scale." Use your two accounts; describe the
enumerable range rather than walking it.

```
need a valid "other" id  →  SOURCE it (it's leaked somewhere)
                         →  PREDICT it (sequential / time-based / weak RNG)
                         →  DECODE it (base64/hex/hashid/global-id) then edit
```

---

## 1. Source valid IDs (they leak — find where)

Even "unguessable" UUIDs routinely appear somewhere a user can read
([PortSwigger](https://portswigger.net/web-security/access-control); [Intigriti](https://www.intigriti.com/blog/news/idor-a-complete-guide-to-exploiting-advanced-idor-vulnerabilities)):

- **Another endpoint returns references.** List/search/feed/autocomplete endpoints
  hand back ids for objects you don't own: `GET /api/search?q=a` → `{"id":1025,…}`,
  `/api/users?role=member`, `/api/org/members`, suggestion/mention APIs. ★ The single
  most reliable source.
- **Search & autocomplete.** Type a letter into a people/doc picker; the response is a
  list of foreign ids/uuids.
- **Public profile / vanity pages.** `/u/jane` or a profile JSON exposes the numeric id
  or GUID.
- **Share / invite / collaboration links.** "Share this doc" generates a URL embedding
  the object id or a predictable token.
- **Email links & unsubscribe forms.** Password-reset, notification, unsubscribe, and
  "view in browser" URLs embed user ids/tokens/GUIDs.
- **Exports & reports.** CSV/PDF/XLSX exports list ids, order numbers, invoice numbers,
  member ids — then feed them to the vulnerable endpoint.
- **Error messages & verbose responses.** "User 1025 not found", stack traces, debug
  JSON, `Location:` redirects leaking the created id.
- **HTML comments / data attributes / JS bundles.** `data-user-id`, `window.__INITIAL__`,
  config blobs, and API ids hard-coded in `main.js` (grep the bundle).
- **Response headers.** `Location`, `Content-Location`, `ETag`, `Set-Cookie`, custom
  `X-*-Id` headers echo ids.
- **GraphQL responses & introspection.** Over-fetching returns ids for related objects;
  introspection reveals id-returning fields and `node` interfaces (`§5`).
- **Wayback / search engines / public caches.** `site:` dorks, `web.archive.org`,
  Google/Bing cache surface old URLs with ids and even leaked share tokens.
- **Your own account B.** The cleanest source: every id B owns is a legitimate,
  safe-to-use "victim" reference.

⚑ A GUID you can't predict but *can* read is just as swappable as an int. Hunt the leak
before you try to brute.

## 2. Predict IDs

- **Sequential ints.** The default. Baseline two of your own (A and B) to confirm the
  stride, then target the range. Order/invoice/ticket numbers are often globally
  sequential across all users.
- **Timestamp-based.** Epoch ids and time-derived ids are fully predictable around a
  known creation moment (signup time, "created 2 min ago").
- **UUIDv1 (time + node).** Reconstruct from embedded timestamp + clock-seq + node;
  **sandwich** a victim's UUID between two you trigger yourself
  ([Intruder](https://www.intruder.io/research/in-guid-we-trust); [HackTricks UUID](https://book.hacktricks.wiki/en/pentesting-web/uuid-insecurities.html)).
  Decoder in `07`.
- **MongoDB ObjectId.** Hold machine/PID bytes constant; fuzz timestamp + counter
  (`02` §ObjectId).
- **Weak v4 / PRNG.** `Math.random`, seeded or vulnerable libs (CVE-2015-8851) → collect
  many samples and test for predictable structure.
- **Hashids / Sqids.** Decode with the library + default/leaked salt, increment the int,
  re-encode (`07`).
- **Predictable composite keys / slugs.** `<userid>-<seq>`, `firstname.lastname`,
  `acme-q3-report` — generate from names/dates.

## 3. Decode & modify encoded IDs

Always try to read the id before brute-forcing it:
```
base64 / base64url  →  often "Type:int" or a JSON blob   → edit int, re-encode
hex / url-encoding  →  the raw digits                     → edit, re-encode
hashid / sqid       →  the underlying integer(s)          → increment, re-encode
GraphQL global id   →  base64("User:1024")                → change int or Type, re-encode
JWT                 →  claims (sub/uid/tenant/role)        → edit, re-sign (jwt skill)
```
See `07-payloads-and-cheatsheet.md` for one-liner decoders for each.

## 4. Build wordlists & sequences for enumeration

For *authorized* scale testing on your own accounts' range only:
```bash
# numeric range for Intruder / ffuf
seq 1000 2000 > ids.txt

# zero-padded
seq -w 00001000 00002000 > ids_padded.txt

# hex equivalents
for i in $(seq 1024 1124); do printf '0x%x\n' "$i"; done > ids_hex.txt

# ObjectId counter sweep around a known id (hold first 18 hex, vary last 6)
base=5ae9b90a2c144b9def01   ; for c in $(seq 0 255); do printf '%s%06x\n' "$base" "$c"; done
```
```bash
# ffuf against a path id (keep YOUR session cookie)
ffuf -u 'https://‹target›/api/orders/FUZZ' -w ids.txt \
     -H 'Cookie: session=‹A-session›' -mc 200 -ac
```
> Rate-limit and scope: respect program limits; prove the bug on A↔B, then *report the
> range size*, don't scrape it.

## 5. GraphQL introspection for IDs

- **Introspect the schema** to find id-returning fields and the `Node` interface:
  ```graphql
  {__schema{types{name fields{name type{name kind ofType{name}}}}}}
  ```
- **List queries hand you foreign ids** (`users`, `organizations`, `documents`) — then
  feed them to `node(id:)` or object queries.
- **Global ids encode `Type:int`** (`02` §GraphQL): decode, change the int or even the
  Type, re-encode, and resolve via `node(id:)` with aliases/batching (catalog §D10)
  ([Escape GraphQL IDOR](https://escape.tech/blog/idor-in-graphql)).
- If introspection is disabled, **field-stuff** from captured queries and brute common
  field names; responses still leak related-object ids.

## 6. Confirm an id is "foreign" before you report

Baseline A's own object so you know its exact shape; then the swapped response must show
**B's** distinguishing data (B's name/email/balance/content), not A's echoed back and not
a generic decoy. If you can't tell, read the same object from B's session and diff. This
two-sided check is what separates a real IDOR from a self-reference false positive.
