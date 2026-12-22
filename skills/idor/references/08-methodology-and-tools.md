# Methodology & Tooling

A repeatable end-to-end workflow for hunting IDOR/BOLA/BFLA at scale, plus the tools that
make each step fast. The spine is the **two-account comparison**: capture traffic as a
high-/equal-privilege user, replay it as a low-/other-privilege user, and flag anything
that still succeeds. Works for a single app or a wide bug-bounty scope.

---

## The two-account (low-vs-high / A-vs-B) workflow

**Set up the accounts first — the method depends on it:**
- **Account A & B, equal privilege, same tenant** — for horizontal IDOR (A reads/writes
  B's objects).
- **Low-priv & high-priv (or admin)** — for vertical / BFLA (low-priv reaches high-priv
  functions).
- **Two accounts in separate orgs/tenants** — for cross-tenant isolation breaks (the
  code path devs forget; `01` §9).
- Keep each account in its **own browser profile / container**, each proxied through
  Burp, so sessions never bleed ([YesWeHack PwnFox+Autorize](https://www.yeswehack.com/learn-bug-bounty/pimpmyburp-pwnfox-autorize-find-idor);
  [Black Hills](https://www.blackhillsinfosec.com/finding-access-control-vulnerabilities-with-autorize)).
  PwnFox colors each container and tags its traffic for Burp.

**The core idea:** record what account B *can* do, then re-issue every one of those
requests with **A's** (lower/other) session token and see which still return B's data or
mutate B's objects.

---

## End-to-end workflow

### 1. Map the object-bearing attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse the whole app as A and as B,
  logged in; exercise every feature (view, edit, delete, export, share, admin).
- **Inventory every object reference** (`02`): path ids, query params, body fields,
  headers, cookies, JWT claims, GraphQL ids, filenames, signed URLs. Tag the request that
  names each object type.
- **Crawl & collect endpoints/params:** `katana`, `hakrawler`, `gau`, `waybackurls`,
  `paramspider`, `arjun`; extract ids/params with `unfurl`, `qsreplace`. Pull and
  beautify JS (`subjs`/`getJS`) to find hidden endpoints and leaked ids.
- For GraphQL, introspect the schema and list id-returning fields and `node` (`04` §5).

### 2. Source valid "other" references
- Harvest ids from list/search/autocomplete/export/share endpoints, profiles, emails,
  errors, JS, headers, Wayback (`04` §1); or just use **account B's** own ids (cleanest).
- Decode/predict where needed: base64/hex/hashid/global-id/UUIDv1/ObjectId (`04` §2–3,
  `07` decoders).

### 3. Baseline, then swap (manual)
- In **Repeater**, send A's request to A's own object; record the exact 200 shape.
- Swap to B's reference, keep A's session; compare. B's distinguishing data = IDOR.
- For writes/deletes/blind, confirm the side effect from B's session or a second read
  endpoint (`01`, `06`).

### 4. Automate the replay (the force multiplier)
- Run **Autorize** / **Auth Analyzer** so *every* request in proxy history is auto-
  replayed with A's low-priv token and flagged `Bypassed!` / enforced (details below).
- Prioritize hits, then manually confirm each with the two-account baseline (tooling
  flags candidates; it does not prove the bug).

### 5. Break out when blocked
- Climb the bypass ladder (`05`): verb tamper → id placement/HPP → wrap/type juggle →
  content-type → API downgrade → normalization → `X-Original-URL` → identity/tenant
  headers → Referer → forced browse/multi-step. Automate verb/shape sweeps with
  **AutoRepeater** or Intruder.

### 6. Escalate + document
- Pick the highest impact (`06`), confirm safely on your own accounts, write the report
  with two-account evidence and the bypass used (`06` checklist).

---

## Tools

### Proxies / manual core
- **Burp Suite** — Repeater (baseline/swap), Intruder (id sweep on your own range),
  Comparer (diff A vs B responses), Logger, match/replace (auto-swap a session cookie or
  id across all traffic), Organizer. The workbench for every step.
- **Caido** — fast modern proxy; has its own **Autorize-style** workflow
  ([Caido Autorize](https://docs.caido.io/app/tutorials/autorize)).
- **ZAP** — free; Access Control Testing add-on (define users/roles, run a comparison
  matrix).

### Access-control / authz extensions (the two-account automators)
- **Autorize** (Burp BApp) — paste account A's (low-priv) cookies/headers; it replays
  every request from your B session with A's creds and labels each **Bypassed! /
  Enforced! / Is enforced???**. Filters: *Show User 1 / User 2*, *Hide Unauthenticated*
  (authz-only). Works in Community too
  ([GitHub](https://github.com/PortSwigger/autorize); [Black Hills](https://www.blackhillsinfosec.com/finding-access-control-vulnerabilities-with-autorize)).
- **Auth Analyzer** (Burp BApp) — multi-session, auto-extracts CSRF tokens/ids per
  session, highlights SAME/SIMILAR/DIFFERENT responses across roles; strong for horizontal
  tests and dynamic tokens.
- **AuthMatrix** (Burp BApp) — build a **roles × requests** matrix and assert expected
  allow/deny for each cell; great for systematic coverage and regression.
- **Authz / Autz** (Burp BApp) — older/simpler: resend selected requests without
  privileges to spot missing checks.
- **AutoRepeater** (Burp BApp) — rule-based auto-resend with substitutions (swap token X→
  Y, id A→B) across all traffic; good for verb/shape sweeps and token swapping.
- **PwnFox** — Firefox multi-account containers + per-container Burp header tagging; pairs
  with Autorize for low/high sessions ([YesWeHack](https://www.yeswehack.com/learn-bug-bounty/pimpmyburp-pwnfox-autorize-find-idor)).

### API / GraphQL
- **Postman / Insomnia / Hoppscotch** — drive REST APIs; two environments (A/B tokens),
  swap and compare.
- **Swagger/OpenAPI + `kiterunner`** — discover documented and undocumented endpoints
  (incl. old `/v1` routes) to feed BFLA/version-downgrade tests.
- **GraphQL:** **InQL**, **graphql-cop**, **clairvoyance** (infer schema when
  introspection is off), Burp **GraphQL** tooling; alias/batch a weak `node(id:)`
  (catalog §D10).

### Recon / param & id discovery
- `katana`, `hakrawler`, `gospider` (crawl); `gau`, `waybackurls`, `urlfinder`
  (historical URLs that leak ids/share tokens); `paramspider`, `arjun`, `x8` (param
  discovery); `unfurl`, `qsreplace`, `uro` (manipulate/dedupe); `subjs`/`getJS` (JS
  endpoints & leaked ids).

### Fuzzing / enumeration
- **ffuf** / Burp **Intruder** / **Turbo Intruder** — id sweeps with A's session
  (`-mc 200 -ac`), on **your own range** only; respect rate limits.

### Decoders / id math
- CyberChef (base64/hex/hashid/JWT), the `07` one-liners (UUIDv1, ObjectId, hashids/
  sqids, hash-from-preimage), **sandwich** tool for UUIDv1 ranges, jwt_tool for claim
  edits.

---

## Scaling across a wide scope (bug bounty)

```
two accounts per app (A/B equal; low/high; two tenants)
  → proxy all of B's traffic through Burp (own container)
  → Autorize/Auth Analyzer replay everything with A's token
  → triage Bypassed! hits → manual two-account confirm (baseline + swap)
  → on blocks, run the §05 bypass ladder (AutoRepeater/Intruder verb+shape sweep)
  → source/decode foreign ids (§04) for the object-bearing endpoints
  → GraphQL: introspect → node(id:) swaps + alias batching
  → escalate highest impact; cross-tenant & write/ATO first
```

Example glue (keep A's session; your own range):
```bash
# replay a list of B-owned object URLs with A's cookie, flag 200s
while read u; do
  code=$(curl -s -o /tmp/r -w '%{http_code}' -H "$A" "$u")
  grep -q 'B@test' /tmp/r && echo "IDOR($code): $u"      # B's marker in A's response
done < b_object_urls.txt
```

> ⚑ A scanner/Autorize **Bypassed!** flag is a *candidate*, not a confirmed bug — it can
> misread a decoy 200, a public resource, or your own object echoed back. Always confirm
> with the two-account baseline (A's session returning **B's** distinguishing data, or
> B's object actually changed), demonstrate on accounts you own, and stay within the
> authorized scope and rate limits.
