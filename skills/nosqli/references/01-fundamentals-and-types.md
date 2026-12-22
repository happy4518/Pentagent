# Fundamentals & Types

NoSQLi is classified on three axes: **how your input subverts the query** (operator vs
syntax injection), **which engine parses it** (MongoDB and friends each differ), and
**how the answer gets back** (in-band vs boolean vs time blind). The same point often
supports several; pick the fastest that works. Legend: `‹…›` placeholder · `▸` technique ·
`⚑` gotcha · `★` high-signal.

---

## Axis 1 — the two injection classes

### 1a. Operator injection ★
Your input is promoted from a **value** to a **query operator object**. The query was
meant to be `{username: "‹input›"}`; you make `‹input›` an object `{"$ne":null}` so the
query becomes `{username:{"$ne":null}}` — logically "username is not null", i.e. *any*
user. **No broken syntax, no quotes** — the query is still perfectly valid; only its
*meaning* changed. This is the NoSQL-native class and by far the most common in the wild.

```json
{"username":{"$ne":null},"password":{"$ne":null}}     // log in as the first user
```
```
username[$ne]=invalid&password[$ne]=invalid           // same, urlencoded (bracket notation)
```
⚑ Enabled by frameworks that auto-build nested objects from `param[$op]=x` (Express
`qs`/`body-parser`, PHP `$_GET`/`$_POST` array syntax) or that pass a JSON body straight
into a Mongo query. The driver never sees an "attack" — it sees a legitimate operator.

### 1b. Syntax injection
Your input breaks out of a **string the engine evaluates as code or as a query fragment** —
the direct analogue of SQLi. In MongoDB this is the `$where`/`$function` JavaScript sink,
or a server-side `$where` clause built by string concatenation:
```js
// app: db.users.find({$where:"this.user=='" + input + "'"})
admin' && this.password[0]=='a' || 'a'=='b        // break the JS string, add logic
admin'%00                                         // null-byte truncate the rest
```
It also covers engine-native query languages built by concatenation: Cassandra **CQL**,
Neo4j **Cypher**, Elasticsearch **Lucene**/scripting, Redis command strings.
⚑ Detect syntax injection by fuzzing metacharacters and watching for errors or changed
behaviour: `'  "  `` ` ``  \  ;  {  }  $Foo  $where`.

> **Quick disambiguation:** object/array coerces in → *operator*. A quote/brace/`$where`
> string breaks the query or throws → *syntax*. Many targets allow both; operator is
> usually faster and quieter.

---

## Axis 2 — engines (how syntax & sinks differ)

**MongoDB** (primary target). Document store, BSON/JSON queries. Operators prefixed `$`
(`$ne`,`$gt`,`$regex`,`$in`,`$where`…). Server-side JavaScript via `$where`, `$function`,
`$accumulator`, `mapReduce`, and legacy `db.eval()`/`group()`. ⚑ Server-side JS has been
**deprecated since MongoDB 8.0** but the enabling setting (`security.javascriptEnabled`)
still ships **on by default**, so `$where` remains a live sink on many deployments.
Mongoose/Express/PHP are the usual vulnerable wrappers.

**CouchDB** — HTTP/JSON database. **Mango** `_find` takes a JSON **selector** with the
same operator family (`$gt`,`$lt`,`$regex`,`$or`,`$and`); operator injection applies when
user input reaches the selector as an object. `_all_docs` / view endpoints and the HTTP API
(reachable by SSRF/auth gaps) are extra surface. See [CouchDB Mango queries](https://docs.couchdb.org/en/stable/ddocs/mango.html).

**Redis** — key/value, command protocol (RESP). Injection is **command injection via
CRLF** into a command string, or **Lua** via `EVAL`/`SCRIPT LOAD`. Lua engine RCE CVEs are
recurrent (e.g. CVE-2025-49844 "RediShell", use-after-free in the Lua parser via `EVAL`).
See [Redis Lua scripting flaws](https://www.offsec.com/blog/recent-vulnerabilities-in-redis-servers-lua-scripting-engine/).

**Cassandra (CQL)** — wide-column, SQL-like. ⚑ Much harder: drivers forbid **stacked
queries**, there's **no `UNION`/`JOIN`**, and **no `SLEEP()`** (time-blind largely
unavailable). Realistic vectors: comment-based auth bypass (`--`), `ALLOW FILTERING` to
widen a `WHERE`, and **UDF RCE** (user-defined functions ran arbitrary code; CVE-2021-44521).
See [Invicti: CQL injection](https://invicti.com/blog/web-security/investigating-cql-injection-apache-cassandra).

**Elasticsearch (Lucene / scripting)** — search engine. `query_string` / Lucene syntax
injection widens queries; the high-impact sink is **script injection**: MVEL
(CVE-2014-3120, RCE), Groovy sandbox escape (CVE-2015-1427), and modern **Painless** script
params reached through e.g. a `sort`/`script` field. See [Rapid7: ES MVEL RCE](https://www.rapid7.com/db/modules/exploit/multi/elasticsearch/script_mvel_rce/).

**Neo4j (Cypher)** — graph DB. String-concatenated Cypher is injectable; the dangerous
escalation is **APOC** procedures that execute query strings (`apoc.cypher.runMany`,
`apoc.cypher.doIt`, `apoc.periodic.iterate`) and `LOAD CSV FROM`/`CALL ... apoc.load` for
exfil/SSRF. Unicode `\uXXXX` is a known WAF bypass (Neo4j ≥4.2). See [Varonis: Neo4jection](https://www.varonis.com/blog/neo4jection-secrets-data-and-cloud-exploits).

---

## Axis 3 — channel (how the answer returns)

### 3a. In-band ★
The result is visible: documents render in the response, or an **auth/authorization
decision flips** (you get logged in / a record appears). Fastest; most operator-injection
auth bypasses are in-band.
```json
{"username":{"$ne":null},"password":{"$ne":null}}   // response = logged in → in-band
```

### 3b. Boolean blind ★
No data shown, but a TRUE vs FALSE condition changes the response (length, a word, status,
redirect). Extract one bit/char at a time with `$regex` or a `$where` condition.
```json
{"username":"admin","password":{"$regex":"^a"}}     // TRUE if password starts with 'a'
```
```
admin' && this.password[0]=='a' || 'a'=='b          // $where boolean (syntax)
```

### 3c. Time blind ★
Nothing differs in the body — make the engine **sleep** when a condition holds and measure.
The universal fallback (MongoDB JS only; ⚑ *not* available on Cassandra CQL).
```json
{"$where":"sleep(5000)"}                            // baseline delay
```
```
admin'+function(x){if(x.password[0]==='a'){sleep(5000)};}(this)+'   // conditional delay
```

### 3d. Out-of-band (rare)
MongoDB has no built-in network egress operator, but server-side JS in some deployments can
reach `require()`/network, and script-RCE engines (ES/Redis/Neo4j APOC `LOAD CSV`/HTTP) can
call out to your collaborator — useful when the response channel is dead (`07`).

---

## Quick selector

| You can see… | Use |
|---|---|
| Docs / auth state change in the response | **Operator injection, in-band** (`03` §B, `05`) |
| Only a TRUE/FALSE-shaped difference | **Boolean blind** `$regex`/`$where` (`03` §D) |
| Nothing — but response can hang | **Time blind** `$where sleep` (`03` §D) |
| A quote/brace/`$where` string errors or changes the page | **Syntax injection** (`03` §C) |
| Engine is CouchDB/Redis/Cassandra/ES/Neo4j | **Engine-specific** (`03` §H, `04`, `08`) |

> Try channels by bandwidth: in-band auth/data ≫ `$regex` boolean ≫ `$where` boolean ≫
> timing. Keep timing in your pocket — it works when everything else is silent, except on
> engines with no sleep primitive.
