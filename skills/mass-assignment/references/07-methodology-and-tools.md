# Methodology & Tooling

A repeatable end-to-end workflow for hunting mass assignment at scale, plus the tools
that make each step fast. Works for a single app or a wide bug-bounty scope.

---

## End-to-end workflow

### 1. Map the write surface
- Proxy everything through **Burp** (or Caido/ZAP). Exercise every create/update flow
  logged-in: signup, profile, settings, orders/cart, tickets, comments, webhooks,
  admin import.
- Catalog each `POST/PUT/PATCH` that binds an object. Note `Content-Type`, method, and
  the framework fingerprint (`04` table).
- Pull historical endpoints (`gau`, `waybackurls`, `katana`) — old/unversioned write
  routes (`/v1/`) are often less guarded than current ones.

### 2. Enumerate the object's real fields (the key step)
- **GET the resource and diff** its response keys against the form's submitted keys
  (`02` §1) — the remainder are candidate write keys.
- Pull **Swagger/OpenAPI** (`/openapi.json`, `/v2/api-docs`), **GraphQL** introspection,
  JSON Schema. Note `readOnly` fields (still try them).
- Grep **JS bundles / TS interfaces / mobile DTOs** for model shape.
- Provoke **type/unknown-field errors** to leak column names.
- Build a per-object candidate list; fall back to the wordlist (`06`) in the API's
  naming style.

### 3. Confirm the binder
- Add ONE **benign unknown** key (`03` A2). Accepted silently ⇒ permissive binder.
  Rejected as unpermitted ⇒ allow-list present ⇒ plan a bypass (`04`).

### 4. Inject + prove
- Add one **sensitive** candidate; try each **wire shape** (flat/nested/dotted/array)
  and both JSON & form bodies (`06`).
- **Read back** (`GET`) and confirm the property changed, or confirm via behavioral /
  second-order signal (`02` §5).

### 5. Weaponize + escalate
- Map the bound field to the highest impact (`05`) — privesc / ATO / object takeover /
  financial / Spring4Shell RCE.

### 6. Document
- Endpoint, body, hidden field, discovery method, proof-of-bind read-back, bypass used,
  impact, remediation (`05` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater for hand-crafting bodies; **Intruder** to spray the
  field-name wordlist; **Param Miner** (extension) to brute-force hidden **JSON/body
  params and headers** — the best fit for discovering bindable fields; **Autorize** /
  **AuthMatrix** to verify the bound field actually crosses a privilege boundary;
  **Content Type Converter** to fork JSON↔form↔XML bodies (`04` F8); **compare**
  (response diffing) for GET→POST key diffs.
- **Caido** — fast modern alternative; good request templating/automation.

### Parameter / field discovery
- **Arjun** — HTTP parameter discovery (`arjun -u ‹url› -m JSON`); finds body params
  the UI never sends.
- **Param Miner** (Burp) — hidden param & JSON-key brute from a wordlist; headers too.
- **x8** — fast hidden-parameter discovery (query + body), good for wide scope.
- **ffuf** — fuzz a key-name list into a JSON/form body
  (`-d '{"name":"x","FUZZ":"admin"}'`) and diff responses.
- **kiterunner** — route discovery (find the less-guarded `/v1/`/admin endpoints).

### Schema sources
- `/openapi.json`, `/swagger.json`, `/v2/api-docs`, `/api-docs`, GraphQL
  introspection, `*.proto`, WSDL — the authoritative bindable-field list.
- `js-beautify` + grep over JS bundles for model interfaces.

### Automation / known-CVE
- **Nuclei** — templates for Spring4Shell (CVE-2022-22965) and other
  autobinding/property CVEs; good first sweep on a Spring target.
- **sqlmap/ghauri** — not for this class, but note Mongoose `findOneAndUpdate(req.body)`
  can shade into **NoSQLi** (`$set`/`$where`) — pivot to `../nosqli`.

### Payload sources
- OWASP **API Security Top 10 (API3:2023)** + **Mass Assignment Cheat Sheet**.
- **PayloadsAllTheThings** → *Mass Assignment*. **HackTricks** → web / API mass
  assignment. Framework security docs (Rails strong params, Spring `@InitBinder`,
  Laravel `$fillable`, DRF serializers).

---

## Response-diff workflow (the core loop)

```
1. GET  /api/users/me            → save response keys  (K_read)
2. observe form submit           → save request keys   (K_write)
3. candidates = K_read − K_write  (+ wordlist in the API's naming style)
4. for each candidate c:
     PATCH /api/users/me  {known_field, c: <privileged value>}   # try shapes: flat, nested, array
5. GET  /api/users/me            → did c (or a behavior/second-order read) change?
6. if yes → escalate (05); record shape + bypass
```

★ Automate steps 1–3 with Burp's compare or a small script; keep the candidate list
per object. The bug is found in step 5's **read-back**, not step 4's 200.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → find write endpoints (POST/PUT/PATCH)
   → pull OpenAPI/GraphQL schemas where present
   → Arjun/x8/Param Miner for hidden body fields on each write endpoint
   → GET→POST key diff per object
   → spray sensitive-field wordlist (Intruder/ffuf), bucket by framework
   → confirm with read-back + Autorize (did it cross a privilege boundary?)
   → Nuclei Spring4Shell sweep on Spring hosts
```

**Prioritize:** signup & profile endpoints (privesc), ownership-bearing objects
(`owner_id`/`user_id` → takeover), money objects (orders/wallet), and any endpoint
whose GET response is clearly richer than its form.

> ⚑ A 200 (or a scanner "param accepted") is **not** a finding. Mass assignment is
> confirmed only by proving the privileged property actually changed (read-back) or an
> unlocked behavior. Keep every write on your own test objects, reversible, and within
> the authorized scope; respect rate limits and out-of-scope lists.
