# Methodology & Tooling

A repeatable end-to-end workflow for hunting GraphQL abuse, plus the tools that make each
step fast. Works for a single app or a wide bug-bounty scope. Legend: `‹…›` placeholder ·
`⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Find the endpoint
- Proxy everything through **Burp** (or Caido/ZAP). Browse the app; watch HTTP history for
  POSTs to `/graphql`-ish paths and for an embedded IDE.
- Sweep candidate paths with the `{__typename}` body (`08` §0); retry 404s with `/v1`/`/v2`.
- Test **all three methods** (POST JSON, GET, form-urlencoded) — the method matrix decides
  CSRF and introspection-bypass surface.

### 2. Fingerprint the engine ★
- `graphw00f -d -f -t https://‹host›/graphql`. The engine (`01`) sets your expectations for
  introspection defaults, suggestion leakage, batching support, filter operators, and CVEs.

### 3. Recover the schema
- Introspection on → full `IntrospectionQuery` (`08` §1) → load into **InQL** / **GraphQL
  Voyager** for a type map.
- Introspection off → **field suggestions** + **clairvoyance** (`08` §2); try GET-method and
  regex-whitespace bypasses (often re-enable full introspection).
- Keep the schema JSON — every later tool and template consumes it.

### 4. Inventory the attack surface
From the schema, list and tag:
- **by-id queries** (`user(id:)`, `node(id:)`) → BOLA (`04`),
- **mutations** (esp. `update*`/`delete*`/`create*`/`*role*`/`admin*`/deprecated) → BFLA (`04`),
- **scalar arguments** (`filter`/`id`/`where`/`sort`/`q`) → injection sinks (`06`),
- **url-ish arguments** (`url`/`host`/`webhook`/`callback`/`import`) → SSRF (`06`),
- **auth/rate-limited operations** (`login`/`verify2FA`/`reset`/`discount`) → batching (`05`),
- **auto-generated filter operators** (Hasura `_like`/`_regex`, aggregates) → oracles (`03` §H).

### 5. Attack by class
- **Authz** → two-account replay with Burp **Autorize**/**Auth Analyzer** over every by-id
  query, edge, and mutation (`04`).
- **Batching** → build aliased/array brute templates for the rate-limited ops (`05`, `08` §5).
- **DoS** → bounded depth/alias/field/`first:` probes; measure vs baseline, then stop (`05`).
- **Injection** → canary each scalar arg (via variables), then escalate per `../sqli`/
  `../nosqli`/`../command-injection`/`../ssrf` (`06`).
- **Transport** → CSRF PoC if GET/form accepted; APQ/operationName/WAF-bypass tests (`06`).

### 6. Escalate + document
- State the highest demonstrated impact with a minimal reproducible operation (`07`
  checklist).

---

## Tools

### Discovery / fingerprinting
- **graphw00f** ★ — engine fingerprinting (benign+malformed query matching) + endpoint
  detection. Maps engine → likely CVEs.
- **Burp** browser + HTTP history — spot the endpoint and the queries the app sends.
- `ffuf`/`gobuster` — path sweep with the `{__typename}` body.

### Schema recovery / visualization
- **InQL** (Doyensec) ★ — Burp extension + CLI: introspection, schema parsing, point-and-click
  query generation, batching/alias helpers, scanning. The hub tool.
- **clairvoyance** ★ — blind schema recovery via field suggestions when introspection is off.
- **GraphQL Voyager** — interactive type-graph from an introspection result; read it for
  by-id queries and sensitive fields.
- **GraphQL-Visualizer** (nathanrandal) — quick relationship map.

### Auditing / attack
- **graphql-cop** ★ — fast audit: introspection enabled, alias/batching DoS exposure, field
  suggestions, CSRF, GET-based queries, and more. Great first pass.
- **GraphQLmap** — interactive exploitation: dump schema, run queries, SQLi/NoSQLi helpers.
- **BatchQL / graphql-path-enum** — batching tests and path enumeration to a target type.
- **Burp Repeater/Intruder/Turbo Intruder** — alias/batch brute, two-account authz replay
  (**Autorize**/**Auth Analyzer**), method/content-type matrix.
- **Nuclei** — templated checks for exposed GraphQL, introspection, known-CVE patterns.

### Payload / reference sources
- [PortSwigger — GraphQL API vulnerabilities](https://portswigger.net/web-security/graphql) (foundation + labs).
- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html).
- [HackTricks — GraphQL](https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-web/graphql.html),
  PayloadsAllTheThings (GraphQL), [Escape](https://escape.tech/blog/),
  [Assetnote](https://www.assetnote.io/resources), [Doyensec/InQL](https://blog.doyensec.com/).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → probe each for /graphql-ish (+{__typename}, all 3 methods)
   → graphw00f fingerprint every hit
   → introspect (or clairvoyance) → schema.json per host
   → graphql-cop pass (introspection/DoS/CSRF flags) to triage
   → InQL to inventory by-id queries + mutations + url/filter args
   → two-account authz replay (Autorize) + batching brute on auth ops
   → canary injection on scalar args → escalate the hits
```

Example glue:
```bash
# which live hosts expose GraphQL
cat hosts.txt | while read h; do
  curl -s -m8 "https://$h/graphql" -H 'Content-Type: application/json' \
    -d '{"query":"{__typename}"}' | grep -q '__typename' && echo "GQL: $h"
done | tee gql-hosts.txt
# fingerprint + audit each
cat gql-hosts.txt | awk '{print $2}' | while read h; do
  graphw00f -d -f -t "https://$h/graphql"; graphql-cop -t "https://$h/graphql" -o json
done
```

> ⚑ A scanner "introspection enabled" flag or a grep hit is a *lead*, not a report. Confirm
> the concrete abuse (object crossed, action performed, counter bypassed, measured DoS) and
> prove impact on your own test accounts before filing. Keep all activity within the
> authorized scope, bound DoS PoCs, and respect program rate limits / out-of-scope lists.
