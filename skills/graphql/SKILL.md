---
name: graphql
description: >-
  Deep reference for finding and exploiting GraphQL API abuse in web apps and
  APIs during authorized testing. Covers every abuse class (introspection &
  schema disclosure, object-level BOLA & function-level BFLA authz bypass,
  denial of service via nested/circular/duplicated/aliased/directive-overloaded
  queries, batching & alias attacks for rate-limit/OTP/2FA/login brute force,
  injection reached through resolver arguments and variables — SQLi, NoSQLi, OS
  command, SSRF, path traversal — GraphQL CSRF, and transport/persisted-query
  abuse), every entry point (/graphql, /v1/graphql, /api, graphiql, playground,
  POST JSON, GET, x-www-form-urlencoded, WebSocket subscriptions), common
  engines (Apollo, graphql-ruby, Hasura, graphene, graphql-java, Yoga, Ariadne,
  HotChocolate), a catalog of 50+ distinct techniques, introspection-disabled
  schema recovery (field suggestions, clairvoyance, GET/method switch, regex
  bypass), auto-generated-API filter abuse (Hasura _like/_regex boolean
  oracles), fingerprinting (graphw00f), exploitation & impact with a reporting
  checklist, a copy-paste query library, and methodology & tooling (InQL,
  graphql-cop, clairvoyance, GraphQL Voyager, Burp). Use for GraphQL recon,
  schema recovery, authz bypass, DoS, injection via resolvers, batching brute
  force, triage, and writeups on in-scope / lab / CTF targets.
---

# GraphQL Abuse

GraphQL is not a vulnerability class; it is a *query language and transport* that
re-shapes every classic bug and adds a few of its own. One endpoint, one HTTP method,
but a client-defined query tree that the server walks field-by-field through
**resolvers**. The recurring shape is: **the schema exposes more than the UI uses, the
server authorizes the operation but not each object/field the resolver touches, and the
transport counts HTTP requests while the query executes thousands of operations.**
Master it by understanding *what the schema really exposes* and *where each field's
resolver sends your input*.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find a GraphQL endpoint and **fingerprint the engine**,
- **recover the schema** — with introspection, or past a disabled-introspection defense,
- find **BOLA/IDOR** (`node(id:)`, by-id queries, relay global IDs) and **BFLA**
  (privileged mutations) — cross-reference `../idor` and `../access-control`,
- weaponize **batching/aliases** to defeat rate limits and brute OTP/2FA/login,
- craft a **DoS** query (nesting, circularity, duplication, aliases, directives),
- reach **SQLi / NoSQLi / OS-command / SSRF** through a resolver argument —
  cross-reference `../sqli`, `../command-injection`, `../ssrf`,
- land a **GraphQL CSRF** or slip past a WAF via batching / persisted queries,
- turn a PoC into **impact** for a report.

## The one mental model

```
CLIENT QUERY  →  [transport: POST JSON | GET | form-urlencoded | WS subscription]
              →  [server: parse → validate (depth/cost/authz?) → EXECUTE]
              →  RESOLVER per field  (DB query | HTTP call | shell | file | auth check)
              →  response tree (+ error messages / suggestions)
```

Your job at each stage: *what did the server authorize, what does each resolver do with
my argument, and what does the transport count?* A query the server "allows" can still
have a resolver that fetches another tenant's object by ID, runs an unparameterized SQL
string, or makes one HTTP request per alias. **The resolver is the sink; the schema is
the map.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | Schema/types/queries/mutations/subscriptions/resolvers, endpoints, transports, engines |
| `references/02-discovery-and-introspection.md` | Finding endpoints, full introspection, disabled-introspection bypass, fingerprinting, schema reconstruction |
| `references/03-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/04-authz-and-data-access.md` | BOLA via `node(id:)`/by-id, BFLA mutations, nested/field-level/alias authz bypass (→`../idor`, `../access-control`) |
| `references/05-dos-and-batching.md` | Nested/circular/duplicated/aliased/directive DoS, array + alias batching, rate-limit/OTP/2FA/login brute |
| `references/06-injection-and-transport.md` | SQLi/NoSQLi/OS/SSRF/traversal via resolver args & variables, GraphQL CSRF, persisted-query & operationName abuse (→`../sqli`, `../command-injection`, `../ssrf`) |
| `references/07-exploitation-and-impact.md` | Data exfiltration, authz bypass, DoS, auth-control bypass via batching, reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste introspection, batching/alias brute templates, DoS templates, CSRF PoC |
| `references/09-methodology-and-tools.md` | InQL, graphql-cop, clairvoyance, graphw00f, GraphQL Voyager, Burp, end-to-end workflow |

## Fast triage decision tree

1. **Is there an endpoint?** POST `{"query":"{__typename}"}` to `/graphql`, `/v1/graphql`,
   `/api`, `/api/graphql`, `/graphql/console`, `graphiql`, `playground`. A
   `{"data":{"__typename":"Query"}}` (or `query`) confirms GraphQL. (`02`.)
2. **Which engine?** Fingerprint with `graphw00f` / error strings — the engine decides
   which CVEs, which introspection/suggestion defaults, and which DoS limits apply. (`02`, `01`.)
3. **Can I read the schema?** Try introspection (`__schema`). Blocked? → field
   suggestions + `clairvoyance`, GET-method switch, regex-whitespace bypass. (`02` §B.)
4. **What's reachable?** Map queries (reads → BOLA), mutations (writes → BFLA), subscriptions,
   and every scalar argument (→ injection sink) and `url`-ish argument (→ SSRF). (`03`, `04`, `06`.)
5. **Pick the abuse that fits** → prove it with the minimal query → escalate + document.

## Core principles that save requests

- **Fingerprint before firing.** The engine (`01`) tells you default introspection state,
  whether suggestions leak field names, batching support, and the DoS limits in play.
- **Introspection-off ≠ blind.** Field-suggestion errors and `clairvoyance` reconstruct the
  schema; a method switch (GET) often re-enables introspection. (`02`.)
- **The server authorizes the *operation*, rarely every *object/field*.** Test each
  by-id query and relationship edge with a second account (→`../idor` two-account method).
- **One HTTP request can be thousands of operations.** Aliases/batching make rate limits,
  WAFs, and OTP/2FA counters lie. (`05`.)
- **Every scalar argument is an injection sink** into whatever the resolver does with it —
  SQL, Mongo, shell, HTTP, filesystem. Treat variables as first-class injection carriers. (`06`.)
- **Auto-generated APIs (Hasura/PostGraphile/Postgraphile) expose filter operators** that
  become boolean oracles even when row-level authz "works." (`03` §H.)

## Impact ladder (what to aim for in a report)

`{__typename}` endpoint confirmation → full schema disclosed → read another object by ID
(**BOLA/PII**) → invoke a privileged **mutation** (**BFLA**: role change, delete, create
admin) → **rate-limit/OTP/2FA/login bypass via batching → account takeover** → **SQLi /
SSRF / RCE** through a resolver → **DoS** (prove with a bounded query, don't sustain it).
Always state the *highest demonstrated* impact.

> Authorization note: for authorized testing only — your own systems, an in-scope bug
> bounty program, a signed engagement, or a deliberately vulnerable lab/CTF. Keep DoS
> PoCs bounded (small N, measure, stop), brute force on your own test accounts, and route
> SSRF/OOB to your own collaborator host. Symbols: `‹…›` placeholder · `▸` technique ·
> `⚑` gotcha/parser-quirk · `★` high-signal.
