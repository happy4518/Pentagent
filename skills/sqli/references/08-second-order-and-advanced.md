# Second-Order & Advanced SQLi

The injection points modern apps *still* miss: values that are safe on the way in but
unsafe on the way out, raw fragments inside "safe" ORMs, API/GraphQL resolver args, JSON
path functions, and the adjacency between SQLi and NoSQL/mass-assignment bugs. Legend:
`‹…›` placeholder · `▸` technique · `⚑` gotcha · `★`.

---

## 1. Second-order SQLi ★

Your input is **stored safely** (parameterized/escaped) during one request, then **read
back and concatenated** into a query during a *later* request. The sink is elsewhere in
space and time from the source — automated scanners that only look at the immediate
response miss it entirely.

### Classic pattern
```
1. Register / set profile:   username = admin'-- -        (stored verbatim, escaping on INSERT)
2. Later feature reads it:   "UPDATE users SET pass=? WHERE username='" + storedName + "'"
   → becomes: ... WHERE username='admin'-- -'  → updates admin's password
```

### Where to hunt
- **Account fields** reused in later queries: username, display name, email, address,
  company, bio, "referred by".
- **Values shown to another user / admin**: support tickets, comments, audit logs, reports,
  exports, invoice lines.
- **Config/stored settings** read by a cron/batch/report job (fires with no live request).
- **Rename / merge / import** flows that re-select by a stored key.

### Methodology
1. Plant a **quote-bearing marker** in every writable field: `zqx'1` / `zqx"1` /
   `zqx'-- -` (benign on insert).
2. **Exercise every downstream feature** — view profile, trigger reports/exports, admin
   views, scheduled jobs, search, rename — and watch for errors/timing/OOB *there*.
3. If a stored value reaches a `SLEEP`/OOB payload on read, you've found a blind
   second-order sink even though the write looked clean.
4. ⚑ Escaping on write does **not** help if the read path concatenates — the stored `'` is
   already a literal character by the time the second query is built.

---

## 2. Routed / double injection

The injectable query's **result feeds a second query** whose output you can see. Inject so
stage-1 returns a value that becomes a stage-2 payload.
```
search=' UNION SELECT "' UNION SELECT username,password FROM users-- -"-- -
         └── stage-1 returns a string that is itself the stage-2 injection ──┘
```
Useful where the first query is blind but drives a visible second lookup (lookup tables,
caches, "did you mean", recommendation joins).

---

## 3. ORM / query-builder raw-fragment injection ★

ORMs are safe *until* a raw fragment or an interpolated identifier sneaks user input into
SQL text. Grep the codebase (or infer from behaviour) for these:

| Framework | Dangerous construct |
|---|---|
| **Prisma** | `$queryRawUnsafe(\`... ${userInput} ...\`)`, `$executeRawUnsafe` |
| **Sequelize** | `sequelize.query('... '+x)`, `where: literal(x)`, `order: literal(x)` |
| **TypeORM** | `.where("name = '"+x+"'")`, `createQueryBuilder().orderBy(x)` |
| **Hibernate/JPA** | string-built HQL/JPQL, `createNativeQuery('...'+x)` |
| **Django** | `.extra(where=[x])`, `.raw('...'+x)`, `RawSQL(x)` |
| **SQLAlchemy** | `text('...'+x)`, `.order_by(text(x))` |
| **Rails/ActiveRecord** | `where("name='#{x}'")`, `order(x)`, `pluck(x)` |
| **Knex** | `.whereRaw('...'+x)`, `.orderByRaw(x)` |
| **GORM (Go)** | `db.Where("name = "+x)`, `db.Order(x)` |

⚑ The most common live instance is the **sort/order parameter** (`?sort=`, `?orderBy=`):
developers whitelist the *where* clause but pass the sort column raw → identifier/ORDER BY
injection (`02` Context C/F, `03` §G3/§G8). Also `?limit=`/`?offset=` and `?groupBy=`.

---

## 4. GraphQL / REST / RPC argument injection

Resolver args and REST path/body params flow into the same unsafe query builders.
- **GraphQL:** inject into query/mutation arguments; `filter`, `orderBy`, `search`, and
  pagination args are prime. Introspect the schema, then fuzz each arg with `'`/time/OOB.
  ```graphql
  query { users(orderBy: "id); SELECT pg_sleep(5)--") { id } }
  ```
- **REST:** path segments (`/api/orders/‹id›`), filter query params, and JSON body fields.
- ⚑ A single backend resolver often serves many GraphQL fields — one vulnerable arg can be
  reachable from several queries; test each entry.

---

## 5. JSON SQLi (inside the DB and as a bypass) ★

Two distinct uses of JSON:

**(a) Injection into a JSON path the DB evaluates** (`02` Context K). Break the path string:
```sql
-- app: SELECT ... WHERE JSON_EXTRACT(doc,'$.‹HERE›')=1
$.a') = 1 OR 1=1-- -
-- PostgreSQL jsonb path:
doc #>> '{a}' = 'x' OR 1=1--
```

**(b) JSON syntax as a WAF bypass** — valid SQL expressed with JSON operators the WAF's SQL
parser doesn't model (Claroty Team82). See `05` §7.
```sql
'{"a":1}'::jsonb @> '{"a":1}'::jsonb        -- PostgreSQL
JSON_EXTRACT('{"id":1}','$.id')=1            -- MySQL
```
[Claroty Team82: JS-ON Security-OFF](https://claroty.com/team82/research/js-on-security-off-abusing-json-based-sql-to-bypass-waf).

⚑ MySQL `->`/`->>` and PostgreSQL `->`/`->>`/`#>>`/`@>`/`<@`/`jsonb_path_query` are all
query-evaluated — any one fed from user input is an injection surface.

---

## 6. Stored-procedure / server-side dynamic SQL

The app layer can be fully parameterized while a **stored procedure builds dynamic SQL**
from the passed value and `EXEC`s it — reintroducing injection *inside* the DB.
```sql
-- MSSQL:    EXEC('SELECT * FROM t WHERE name='''+@name+'''')   → inject via @name
-- Oracle:   EXECUTE IMMEDIATE 'SELECT ... '||p_in;
-- MySQL:    SET @s=CONCAT('SELECT ... ',arg); PREPARE st FROM @s; EXECUTE st;
```
Probe: pass `'`/`'-- -`/time payloads into every proc parameter even when the outer call is
a bound parameter — the concatenation happens one layer deeper.

---

## 7. Adjacent classes to cross-check

- **NoSQL injection** — if the backend turns out to be Mongo/Elasticsearch/Couch, the
  operator-injection equivalents (`$ne`, `$gt`, `$where`, `||'1'=='1`) apply; see a future
  `nosqli` skill. Payloads that error as SQL but behave oddly may indicate NoSQL.
- **Mass assignment** — the same endpoints that over-trust input for queries often
  over-trust it for object binding (`role=admin`); test both while you're there.
- **ORM injection → SSRF/file** — `COPY`/`UTL_HTTP`/`lo_import` reachable from an ORM raw
  fragment chains straight into `07`'s file/RCE/SSRF primitives.
- **XXE-in-DB** — Oracle `extractvalue(xmltype(...))` is both an OOB SQLi channel (`06`)
  and an XXE primitive; cross-reference a future `xxe` skill.

---

## Hunting checklist for the "hard" cases

- Plant quote markers in **every stored field**, then exercise **every downstream view /
  export / admin / job** (second-order).
- Always test `sort`/`order`/`groupBy`/`limit`/`column` params — the ORM-safe-but-raw
  identifier case.
- Re-encode body params as JSON and test JSON operators (injection *and* WAF bypass).
- Fuzz every GraphQL arg and REST path segment, not just obvious search fields.
- Suspect dynamic SQL inside stored procs when the app is parameterized yet still
  behaves oddly on `'`.
- Prefer time/OOB confirmation for all of these — most are blind by nature.
