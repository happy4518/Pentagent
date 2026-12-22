# Methodology & Tooling

A repeatable end-to-end workflow for hunting NoSQLi at scale, plus the tools that make each
step fast. Works for a single app or a wide bug-bounty scope. Legend: `‹…›` placeholder ·
`⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or ZAP/Caido); browse logged-in and -out so history
  fills.
- **Crawl & collect params:** `katana`, `gau`, `waybackurls`, `hakrawler`, `paramspider`;
  normalize with `uro`, extract with `unfurl`/`qsreplace`. Discover hidden params with
  `arjun`/`x8`.
- **Enumerate every input** (`02`): query/path params, JSON/form/multipart bodies, headers,
  cookies, GraphQL/REST `filter`/`query` args, WebSocket frames.
- **Fingerprint the stack:** Node/Express + Mongo, PHP + Mongo, Mongoose, or a non-Mongo
  engine (CouchDB HTTP API, Elasticsearch `/_search`, Neo4j, Redis) — it dictates technique
  (`01`).

### 2. Detect (the coercion sweep) ★
- For **every** parameter, send the two highest-signal probes: `param[$ne]=x` (bracket
  coercion) and a JSON `{"$ne":null}` body — watch for a behaviour differential (auth state,
  result count, error).
- Add the **syntax** fuzz (`'  "  `` ` ``  \  ;  {}  $where`) for string-context sinks.
- For **stored/second-order**, plant operator/`$where` markers on write, then exercise every
  downstream read/view/export/admin surface.
- ⚑ A changed response is a *lead* — confirm the logic flip, don't report the probe.

### 3. Classify class, engine & channel
- Operator (object coerces in) vs syntax (quote/brace breaks the query) — `01`.
- Engine (Mongo vs CouchDB/Redis/Cassandra/ES/Neo4j) from errors, headers, endpoints — `01`.
- Channel: in-band (data/auth) → `$regex` boolean → `$where` boolean → timing — pick the
  fastest that works (`01` selector).

### 4. Confirm the minimal breakout
- Prove auth bypass with the smallest operator (`{"$ne":null}`), or prove a boolean/timing
  oracle with one TRUE/FALSE pair.
- If blocked, climb the WAF/sanitizer ladder one dimension at a time (`06`).

### 5. Weaponize + escalate impact
- Auth bypass → enumerate fields (`Object.keys`) → `$regex`/timing-extract the minimum
  sensitive data → push toward JS exec / DoS / engine-RCE only where explicitly in scope (`07`).
- Automate the grind once the oracle template is proven manually.

### 6. Document
- Minimal reproducible PoC, raw request/response (or timing/collaborator evidence), class +
  engine + context + channel, any bypass used, highest demonstrated impact, remediation
  (`07` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** ★ — Repeater (iterate operator/JSON payloads), **Intruder/Turbo Intruder**
  (cluster-bomb `$regex`/`$where` char extraction, binary search), match/replace to inject
  operators into headers/cookies, Collaborator for OOB. The **content-type switch** is a
  two-click Repeater move — keep it in mind for every form/JSON endpoint (`06`).
- **Caido** — fast modern alternative; good automation workflows.
- **ZAP** — free; fuzzer + some injection rules.

### Automated NoSQLi tools
- **NoSQLMap** ★ — the sqlmap analogue for Mongo/Couch: auth-bypass, `$where`/`$regex`
  extraction, enumeration, and some DB-level attacks. ⚑ Older/less-maintained — verify its
  hits manually ([repo](https://github.com/codingo/NoSQLMap)).
- **nosqli (digininja)** — focused CLI NoSQLi scanner/exploiter; clean for login-bypass and
  boolean/regex extraction ([repo](https://github.com/digininja/nosqli)).
- **Burp extensions** — *NoSQLi Scanner*/*HQL*-style plugins and the built-in scanner flag
  operator-injection candidates.
- **nuclei** — templated checks for known NoSQLi patterns and engine CVEs (ES/Redis/CouchDB).
- **Custom scripts** — a short Python/`requests` loop is often fastest for a bespoke oracle
  (the `$regex` prefix-walk sketch in `05` §7).

### Recon / param discovery
- `katana`, `hakrawler`, `gospider` (crawl); `gau`, `waybackurls` (historical URLs).
- `arjun`, `x8`, `paramspider` (param discovery); `qsreplace`, `uro` (rewrite/dedupe).

### Payload sources
- PortSwigger NoSQL injection labs & notes (foundation).
- PayloadsAllTheThings — *NoSQL Injection*; SecLists fuzzing lists; OWASP WSTG NoSQL test.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → extract params
   → coercion sweep: inject param[$ne]=x and {"$ne":null} into every param/body
   → bucket by response differential (auth flip / result count / error / timing)
   → confirm class + engine; run NoSQLMap/nosqli on promising buckets
   → manual breakout + extraction on anything interesting
   → content-type switch + GraphQL-variable carriage on filtered endpoints
```

Example glue (detection only, verify by hand):
```bash
# fire the two coercion probes at a list of endpoints; flag behaviour changes
while read u; do
  base=$(curl -s "$u?username=x" -o /dev/null -w '%{size_download}')
  op=$(curl -s "$u?username%5B%24ne%5D=x" -o /dev/null -w '%{size_download}')
  [ "$base" != "$op" ] && echo "DIFF ($base→$op): $u"
done < endpoints.txt
# then re-test each DIFF with {"$ne":null} JSON and confirm the logic flip manually.
```

**Blind everywhere:** seed `$where` timing / `$regex` probes into stored/free-text fields
and JSON bodies across the scope; for script-RCE engines, route OOB (Neo4j `apoc.load`, ES
scripts, Redis) to your collaborator and let it marinate.

> ⚑ Automated "vulnerable" ≠ exploitable. A scanner/diff hit still needs manual class +
> engine classification and a clean logic-flip confirmation before you report it. Keep all
> activity within authorized scope, respect rate limits and out-of-scope lists, never run
> destructive writes, DoS, or mass-dump real user data to "prove" a finding.
