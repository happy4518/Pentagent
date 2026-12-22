---
name: sqli
description: >-
  Deep reference for finding and exploiting SQL Injection (SQLi) in web apps
  and APIs during authorized testing. Covers every type (in-band error-based &
  UNION, inferential boolean-blind & time-blind, out-of-band/OOB, stacked
  queries, second-order, routed), every injection context and entry point
  (string vs numeric, WHERE/ORDER BY/GROUP BY/LIMIT, column & table identifiers,
  INSERT/UPDATE/DELETE, JSON path functions, stored procedures, headers,
  cookies, JSON, XML, multipart), a catalog of 65+ techniques, a DBMS syntax
  matrix + fingerprinting (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite,
  DB2), WAF/filter/defense bypass (comments, versioned comments, case/encoding,
  CHAR/HEX, logical equivalents, JSON-based, HPP), blind & OOB extraction,
  file read/write, RCE primitives per DBMS, auth bypass, privilege escalation,
  payload libraries, sqlmap/ghauri/Burp tooling, and impact escalation with a
  reporting checklist. Use for SQLi hunting, payload crafting, filter bypass,
  blind data extraction, triage, and writeups on in-scope / lab / CTF targets.
---

# SQL Injection (SQLi)

SQL injection is the execution of attacker-controlled SQL in a database query the
application trusted. The bug is always the same shape: **untrusted input is
concatenated into a SQL statement instead of being passed as a bound parameter**, so
your input changes the *structure* of the query rather than being treated as data.
Mastering it is 20% payloads and 80% understanding *where in the query your input lands,
which DBMS parses it, and what channel returns the answer.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). SQLi is high-impact and often destructive — scope it tightly,
> never run `DROP`/`DELETE`/`UPDATE`/`xp_cmdshell` on live data to "prove" it, and use
> your own OOB/callback host.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find in-band / blind / out-of-band / stored (second-order) SQLi,
- figure out the **injection context** (string vs numeric, WHERE vs ORDER BY vs LIMIT vs
  identifier vs INSERT/UPDATE) and the minimal breakout,
- **fingerprint the DBMS** and translate a payload to its exact syntax,
- extract data through a **boolean / time / OOB** channel when nothing reflects,
- craft a payload that survives a **WAF or filter**,
- escalate a PoC to **file read/write, RCE, auth bypass, or full DB dump** for a report.

## The one mental model

```
INPUT → [transport: URL / body / header / cookie / JSON / XML / multipart / stored field]
      → [app builds SQL: string-concat vs parameterized]
      → QUERY CLAUSE  (WHERE | ORDER BY | GROUP BY | LIMIT | INSERT/UPDATE/DELETE |
                       identifier | JSON path | stored proc | nested subquery)
      → DBMS PARSER   (MySQL | PostgreSQL | MSSQL | Oracle | SQLite | DB2 — each differs)
      → RESULT CHANNEL (reflected rows | DB error | boolean diff | time delay | OOB callout)
```

Your job at each stage: *does my input break out of its clause, and which channel will
hand me the answer?* A payload that dumps rows via `UNION` is useless where the output
is never reflected — there you need boolean/time/OOB. **Context + DBMS + channel is
everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | In-band (error/UNION), inferential (boolean/time), OOB, stacked, second-order, routed — how each works and how to detect it |
| `references/02-contexts-and-injection-points.md` | Every clause and entry point your input can land in (string/numeric, WHERE/ORDER BY/GROUP BY/LIMIT, identifiers, INSERT/UPDATE/DELETE, JSON, stored procs; headers/cookies/JSON/XML/multipart) and how to exploit each |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-dbms-specific.md` | Syntax matrix + fingerprinting for MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, DB2 |
| `references/05-waf-and-filter-bypass.md` | Comments, versioned comments, case/whitespace/encoding, keyword-splitting, CHAR/HEX, logical equivalents, JSON-based, HPP, chunked |
| `references/06-blind-and-oob.md` | Boolean & time-based extraction (binary search) and OOB exfil (DNS/HTTP) per DBMS |
| `references/07-exploitation-and-impact.md` | Data exfil, auth bypass, file read/write, RCE per DBMS, privesc, reporting checklist |
| `references/08-second-order-and-advanced.md` | Second-order, ORM/raw-fragment SQLi, GraphQL/REST params, JSON SQLi, NoSQL cross-ref, mass-assignment adjacency |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste payloads by DBMS and by goal |
| `references/10-methodology-and-tools.md` | End-to-end workflow + sqlmap (flags/tampers), ghauri, Burp, manual confirmation |

## Fast triage decision tree

1. **Does my canary perturb the query?** For each parameter, send a benign probe and
   watch for a *differential*:
   - append `'` then `''` / `\` → a DB error or 500 that a benign value doesn't cause → **error channel open**.
   - numeric context: compare `id=3` vs `id=4-1` vs `id=3-0` → same page for the arithmetic pair = **numeric injection**.
   - `' OR '1'='1` vs `' OR '1'='2` (or `AND 1=1`/`AND 1=2`) → two different responses = **boolean oracle**.
   - a DBMS `SLEEP`/`pg_sleep`/`WAITFOR`/`DBMS_PIPE` conditional makes the response hang → **time oracle** (works even with no reflection, no error).
   - a payload with a UNC/`LOAD_FILE`/`UTL_HTTP`/`xp_dirtree` lookup hits your collaborator → **OOB channel** (works blind and silent).
2. **Which clause am I in?** (See `02`.) WHERE-string, WHERE-numeric, ORDER BY, LIMIT,
   GROUP BY, an identifier, or INSERT/UPDATE — each needs a different breakout.
3. **Which DBMS?** (See `04`.) Fingerprint via version funcs, string concat, comment
   styles, and error signatures *before* firing complex payloads — guessing burns requests.
4. **Which channel pays out?** Prefer in-band (fast dump) → error-based → boolean → time →
   OOB, in that order of speed. Pick the extraction from `06`.
5. **Minimal confirm → then weaponize + escalate** (`07`): enumerate schema, then data,
   then push for file/RCE/auth-bypass/ATO where in scope.

## Core principles that save requests

- **Confirm the context before the payload.** A string-context `'...'--` breakout is
  wrong in a numeric context; `UNION` is wrong in `ORDER BY`. Probe structure first.
- **Fingerprint the DBMS early** — one `||` vs `+` vs `CONCAT()` concat test and the
  comment style narrow it fast (`04`).
- **Comment out the tail** so leftover SQL doesn't break your statement: `-- -` (note the
  space), `#` (MySQL), `/* */`, or balance the quotes.
- **Blind ≠ unexploitable.** Boolean, time, and OOB extract the whole DB with patience;
  automate with sqlmap/ghauri once you've confirmed manually (`10`).
- **Stacked queries aren't always available** — many drivers (classic MySQL/PHP `mysql_query`)
  run one statement per call; MSSQL and PostgreSQL commonly allow `;` batching.
- **Numeric injection needs no quotes** and often slips filters that only watch for `'`.

## Impact ladder (what to aim for in a report)

`'` → DB error PoC → read one cell (version/current_user) → **dump schema**
(`INFORMATION_SCHEMA`) → **dump sensitive data** (creds, PII, tokens) →
**auth bypass** (login as admin) → **file read** (`LOAD_FILE`/`lo_import`/`OPENROWSET`) →
**file write / webshell** (`INTO OUTFILE`/`lo_export`) → **RCE**
(`xp_cmdshell`, `COPY … TO PROGRAM`, UDF `sys_exec`, Oracle `DBMS_SCHEDULER`/Java) →
**lateral movement / DB-server compromise**. Always state the *highest demonstrated* rung.

> Keep payloads scoped and non-destructive. Read, don't write, on live systems; demonstrate
> RCE/file-write on your own test instance or with a harmless marker (`id 2>&1`, a unique
> file name), and route all OOB to your own collaborator host.
