# Identifying Object References

**Before any swap, find what names the object — and in how many places.** An IDOR test
is only as good as your ability to (a) recognize the reference and (b) produce a *second
valid* one. This file catalogs every form an object reference takes, where it hides, and
how to abuse each. Pair it with `04-id-discovery-and-enumeration.md` (sourcing/predicting
values).

Probe order: capture a request to **your own** object, then mark *every* token that
could identify a record — path segments, query params, each JSON/form field, headers,
cookies, JWT claims, GraphQL `id`s, filenames. Any of them might be the reference the
server trusts.

---

## Where references appear (check all of these)

| Location | Example | Note |
|---|---|---|
| Path segment | `GET /api/users/1024/profile` | most common REST spot |
| Query param | `GET /invoice?id=5531` | easy to swap/pollute |
| Body field (JSON/form) | `{"accountId":"1024"}` | write IDORs live here |
| Nested body object | `{"user":{"id":1024,"role":"user"}}` | mass-assignment surface |
| HTTP header | `X-User-Id: 1024`, `X-Account: 1024` | often *un*checked |
| Cookie | `uid=1024; acct=1024` | sometimes the only authz input |
| JWT claim | `sub`, `uid`, `account_id`, `tenant` | swap/forge (`§JWT`) |
| GraphQL variable | `{"id":"VXNlcjoxMDI0"}` | global ID encodes type+id |
| Filename / path | `/files/report_1024.pdf` | static-file IDOR |
| Signed-URL path | `/dl?file=…&sig=…` | change file, keep sig |
| `Referer` / `Origin` | step-gating uses it | spoofable |
| WebSocket / SSE frame | `{"sub":"order","id":1024}` | easy to miss |

⚑ The same object may be referenced **twice** in one request (e.g. path `…/1024/` *and*
a body `ownerId`). Servers sometimes check one and trust the other — change only the
*unchecked* copy (`05` §2).

---

## Reference formats & how to abuse each

### §Numeric — sequential / auto-increment IDs
`id=5531`, `/orders/5531`, `invoice_no=100245`.
- **Abuse:** ±1 and nearby; `0`, `-1`, very large (`2147483648`, overflow), zero-padded
  (`00005531`), float (`5531.0`), hex (`0x159b`), scientific (`5.531e3`).
- Incrementing **order/invoice/ticket numbers** are gold: often sequential, business-
  sensitive, and leaked on receipts/PDFs.

### §UUID / GUID
`95f6e264-bb00-11ec-8833-00155d01ef00`.
- **Version is in the first nibble of field 3** (`…-Vxxx-…`). Check it:
  - **v1** (time-based): the timestamp + node (often a MAC) are embedded → *predictable*.
    Request two IDs you can see, brute the range to a victim ID between them (**sandwich
    attack**) ([Intruder "in GUID we trust"](https://www.intruder.io/research/in-guid-we-trust);
    [HackTricks UUID](https://book.hacktricks.wiki/en/pentesting-web/uuid-insecurities.html)).
  - **v4** (random): *should* be unguessable — but weak RNG (`Math.random`, seeded,
    `node-uuid<1.4.4` / CVE-2015-8851) can be predicted; mostly you **leak** them (`04`).
- **Abuse:** even a v4 is irrelevant if the server doesn't check ownership — find one
  leaked elsewhere and swap it. Decode v1 with the decoder in `07`.

### §Hash-derived references
`md5(email)`, `sha1(username)`, `sha256(id)` used as a "token." Recognizable by length
(32/40/64 hex). ([PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/Insecure%20Direct%20Object%20References/))
- **Abuse:** if the pre-image is guessable (the victim's email/username/sequential id),
  **compute the hash yourself** → `md5("victim@mail.com")` → use it. Try common schemes
  (raw, with/without salt you can see, upper/lowercase). Decoders in `07`.

### §Base64 / hex / URL-encoded IDs
`dXNlcjoxMDI0`, `%37%35%33%31`, `MTAyNA==`.
- **Abuse:** decode → read the plaintext (often `user:1024` or a JSON blob) → edit →
  re-encode → send. Watch for base64url (`-_` vs `+/`), missing `=` padding, and
  double-encoding. Example: `am9obi5kb2VAbWFpbC5jb20=` → `john.doe@mail.com`.

### §Hashids / Sqids (obfuscated sequential IDs)
Short reversible strings like `jR` / `gY6` / `86Rf07` that map 1:1 to integers.
- **Abuse:** these are **obfuscation, not encryption** — not keyed, just alphabet-
  shuffled by a salt ([discussion](https://medium.com/@patrickfav/a-better-way-to-protect-your-database-ids-a33fa9867552)).
  If the salt is default/leaked/guessable, decode with the matching library and
  increment the underlying int, then re-encode. Even without the salt, consecutive
  records sometimes produce *lexically adjacent* outputs you can fuzz. Encoding never
  substitutes for an authz check.

### §MongoDB ObjectId
`5ae9b90a2c144b9def01ec37` (24 hex).
- **Structure:** 4-byte timestamp · 3-byte machine · 2-byte PID · 3-byte counter
  ([PayloadsAllTheThings](https://swisskyrepo.github.io/PayloadsAllTheThings/Insecure%20Direct%20Object%20References/)).
- **Abuse:** the machine/PID bytes are stable across a server's objects, and
  timestamp+counter are *near-monotonic* — grab a couple of your own ObjectIds, hold the
  middle bytes, and fuzz timestamp/counter to land on records created near a target time.

### §Composite / concatenated keys
`1024-55`, `org42:user1024`, `tenantA/doc-7`.
- **Abuse:** split the parts and vary each independently — especially the **tenant/org**
  half (cross-tenant, `01` §9). Servers often validate one component and trust the rest.

### §Filenames & paths
`/static/12144.txt`, `/exports/report_2024_1024.pdf`, `avatar/1024.png`.
- **Abuse:** increment the numeric part; swap the user portion; try predictable naming
  (`<userid>.pdf`, `<date>_<seq>`). Overlaps path traversal when `../` sneaks in.

### §Signed / pre-signed URLs
`/download?file=report_1024.pdf&expires=…&signature=…` (S3/GCS style).
- **Abuse:** if the signature covers only *part* of the request, **change the file/key
  and keep the signature/expiry**. Also look for the signing to cover a bucket+prefix
  but not the exact object, letting you list/fetch siblings.

### §GraphQL node / global IDs
`node(id:"VXNlcjoxMDI0")` where `VXNlcjoxMDI0` = base64(`User:1024`).
- **Abuse:** decode the global ID (base64 → `Type:int`), change the int (or even the
  **Type** to pivot object classes), re-encode, resend. Weak resolvers decode-and-trust
  without re-checking access ([Escape GraphQL IDOR](https://escape.tech/blog/idor-in-graphql)).
  Use aliases/batching to hit the resolver many times in one request (catalog §D10).

### §JWT subject / claims
`{"sub":"1024","role":"user","tenant":"A"}`.
- **Abuse:** if the token is unverified, `alg:none`, or signed with a weak/leaked key,
  change `sub`/`uid`/`account_id`/`tenant`/`role` and re-sign (see `jwt` skill). Even a
  *properly signed* token is an IDOR vector if the server reads the **object id from the
  body/path** and uses the JWT only for authentication — then the JWT is irrelevant and
  you swap the body id normally.

### §Slugs & human-readable handles
`/u/john.doe`, `/p/acme-q3-report`.
- **Abuse:** slugs are enumerable (names, email locals, predictable titles); map a slug
  → numeric id via a second endpoint and swap. Try the *static keyword* trick:
  `me`/`self`/`current` → your real id, then → a target id.

### §Timestamps & time-derived IDs
`?ts=1695574808`, IDs that *are* epoch values.
- **Abuse:** epoch is fully predictable — fuzz around a known creation time. Also used
  inside UUIDv1/ObjectId above.

---

## Fast "which reference?" checklist

```
length 32/40/64 hex?        → hash (try computing from guessable pre-image)
24 hex?                     → MongoDB ObjectId (fuzz timestamp/counter)
8-4-4-4-12?                 → UUID — read version nibble; v1 predictable, v4 leak it
ends == / has +/_ / b64?    → base64(url) — decode, likely Type:int or JSON
short a-zA-Z0-9 token?      → hashid/sqid — decode with lib + salt
pure digits?                → sequential — ±1, 0, -1, pad, hex, float
dotted/kebab text?          → slug — enumerate / map via second endpoint
three dot-separated b64?    → JWT — inspect sub/role/tenant
```
