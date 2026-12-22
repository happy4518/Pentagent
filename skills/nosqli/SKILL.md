---
name: nosqli
description: >-
  Deep reference for finding and exploiting NoSQL Injection (NoSQLi) in web apps
  and APIs during authorized testing. Covers both classes (operator injection
  via query operators like $ne/$gt/$regex, and syntax injection into server-side
  JavaScript), every injection context (JSON body, query-string bracket
  notation, login/search forms, REST and GraphQL passthrough, urlencoded
  array/type coercion), in-band vs boolean-blind vs time-blind channels, a
  catalog of 60+ techniques, multiple engines (MongoDB primary; CouchDB/Mango,
  Redis, Cassandra CQL, Elasticsearch/Lucene/Painless, Neo4j Cypher),
  authentication bypass, $regex and $where char-by-char data extraction,
  collection/field/type enumeration, server-side JavaScript RCE
  ($where/$function/$accumulator/mapReduce/legacy eval), WAF/filter and
  $-stripping bypass, payload libraries (JSON + query-string forms), and
  NoSQLMap/nosqli/Burp tooling with impact escalation and a reporting checklist.
  Use for NoSQLi hunting, operator/payload crafting, filter bypass, blind data
  extraction, triage, and writeups on in-scope / lab / CTF targets.
---

# NoSQL Injection (NoSQLi)

NoSQL injection is the manipulation of a NoSQL query by untrusted input that the
application trusted. The bug has two shapes: **operator injection** — your input is
promoted from a *value* to a *query operator* (a JSON object `{"$ne":null}` where the
app expected a string), changing the query's logic without any broken syntax; and
**syntax injection** — your input breaks out of a string the engine parses as code
(classically MongoDB's `$where` JavaScript), the direct analogue of SQLi. Mastering it
is 20% payloads and 80% understanding *where your input lands, which engine parses it,
whether it is coerced into an object, and what channel returns the answer.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). NoSQLi reaches auth bypass, full-DB exfiltration, and
> server-side-JS RCE — scope it tightly, never mass-dump real user data or run
> code/DoS on live data to "prove" it, and route all OOB/timing to your own host.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find operator-injection or syntax-injection NoSQLi (login bypass, data access),
- decide whether your input is **coerced into an object/array** and which operator applies,
- extract data through a **boolean / timing / `$regex`** channel when nothing reflects,
- enumerate **collections, fields, and lengths** blind,
- craft a payload that survives a **WAF, key filter, or `$`-stripping** sanitizer,
- escalate a PoC to **auth bypass, full exfiltration, server-side-JS RCE, or DoS** for a report,
- pivot NoSQLi reached through **GraphQL / REST passthrough** (→ `../graphql`, `../sqli`).

## The one mental model

```
INPUT → [transport: URL query / JSON body / form / header / cookie / GraphQL var / stored field]
      → [parse & bind: string? OR object/array coerced from param[$op]=x / JSON? → driver query]
      → QUERY SHAPE  (value-match | OPERATOR {$ne,$gt,$regex,$in,$exists...} | $where/$function JS |
                      aggregation pipeline | engine-native: Mango / CQL / Lucene / Cypher)
      → ENGINE PARSER (MongoDB | CouchDB | Redis | Cassandra | Elasticsearch | Neo4j — each differs)
      → RESULT CHANNEL (reflected docs | auth allow/deny | boolean diff | time delay | OOB callout)
```

Your job at each stage: *can I turn my value into an operator or break into code, and which
channel hands me the answer?* The pivotal question is **coercion** — does `param[$ne]=x`
or a JSON object reach the driver as an object? If yes, you own the query logic without a
single quote. **Context + coercion + engine + channel is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Operator vs syntax injection; engines (MongoDB/CouchDB/Redis/Cassandra/Elasticsearch/Neo4j); in-band vs boolean vs time blind; JSON vs string contexts |
| `references/02-injection-points.md` | JSON-body operator injection, query-string `param[$ne]=x`, login/search forms, REST/GraphQL passthrough, array/type coercion from urlencoded |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-operators-and-syntax.md` | Every operator ($ne/$gt/$in/$regex/$exists/$or/$where/$expr/$function/$accumulator), aggregation/mapReduce, string-context breakout, type juggling |
| `references/05-auth-bypass-and-extraction.md` | Login bypass, `$regex` password brute, blind field/length/value extraction, collection/field enumeration, `$where` timing oracle |
| `references/06-waf-and-filter-bypass.md` | JSON↔urlencoded switch, content-type coercion, operator obfuscation/encoding, `$`-stripping bypass, nested operators, unicode, duplicate keys |
| `references/07-exploitation-and-impact.md` | Auth bypass, full exfiltration, server-side-JS RCE, DoS, reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste library by engine & goal (JSON + query-string forms) |
| `references/09-methodology-and-tools.md` | End-to-end workflow + NoSQLMap, nosqli (digininja), Burp, manual confirmation |

## Fast triage decision tree

1. **Is my input coerced into an operator?** For each parameter try, in order:
   - **URL/form:** `param[$ne]=x` (bracket notation → PHP/Express build a nested object).
     A changed result = operator injection.
   - **JSON body:** replace the string value with `{"$ne":null}` / `{"$gt":""}`. Auth
     endpoints that now log you in = operator injection.
   - **Syntax probe:** append `'"` `` ` `` `{};$Foo` — an error or changed page suggests the
     value reaches a parser/`$where` string (syntax injection candidate).
2. **Which channel pays out?** (See `01`.)
   - Docs/login state change in the response → **in-band** (direct read / auth bypass).
   - Only a TRUE/FALSE-shaped difference → **boolean blind** (`$regex`/`$where` cond).
   - Nothing visible but response can hang → **time blind** (`$where:"sleep(5000)"`).
3. **Which engine?** (See `01`/`04`.) MongoDB is the default assumption; operator syntax,
   `$where` JS, and errors differ for CouchDB/Redis/Cassandra/Elasticsearch/Neo4j.
4. **Minimal confirm → then weaponize + escalate** (`07`): auth bypass → enumerate
   fields → `$regex`/timing-extract the minimum sensitive data → push for server-side-JS
   RCE or DoS only where explicitly in scope.

## Core principles that save requests

- **Coercion is the whole game.** The single highest-signal test is `param[$ne]=x` /
  `{"$ne":null}`. If the stack builds a nested object from it, you have operator injection
  with no quotes and no syntax error (`02`).
- **Switch content-types to switch attack class.** A form endpoint that also accepts JSON
  (or vice-versa) lets you send typed objects where only strings were expected (`06`).
- **`$regex` is a char-by-char oracle** on any field you can constrain — the NoSQL
  equivalent of `SUBSTRING` blind SQLi (`05`).
- **`$where`/`$function` run JavaScript** — boolean, timing (`sleep`), field-name
  enumeration (`Object.keys(this)`), and (where JS is enabled) a path to RCE/DoS (`04`/`07`).
- **Blind ≠ unexploitable.** `$regex`/`$where` boolean + timing extract the whole DB with
  patience; automate once confirmed (`09`).
- **Know your engine.** MongoDB operator tricks don't apply to Cassandra CQL (no `SLEEP`,
  no stacked queries) or Elasticsearch (script injection instead); match the technique to
  the engine (`01`).

## Impact ladder (what to aim for in a report)

`{"$ne":null}` → **authentication bypass** (log in as the first/known user) → read
unauthorized documents → **blind-extract credentials/PII/tokens** (`$regex`/`$where`) →
**enumerate all collections & fields** → **full data exfiltration** → **server-side-JS
execution** (`$where`/`$function`/`$accumulator`/`mapReduce`/legacy `eval`) → **DoS**
(busy-loop pegs the engine) → in script-RCE engines (Elasticsearch MVEL/Groovy/Painless,
Redis Lua, Cassandra/Neo4j UDF/APOC) → **RCE / host compromise**. Always state the
*highest demonstrated* rung.

> Keep payloads scoped and non-destructive. Demonstrate auth bypass and extraction on your
> own test accounts, prove RCE/DoS on your own instance or with a harmless marker, and
> route all timing/OOB to your own collaborator host.
