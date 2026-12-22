---
name: ldap-injection
description: >-
  Deep reference for finding and exploiting LDAP Injection in web apps and
  directory-backed auth during authorized testing. Covers every variant
  (search-filter injection vs DN injection, bind/authentication bypass, in-band
  vs blind/boolean/time, Active Directory vs OpenLDAP/389-DS), every injection
  context (login/bind, user & address search, group-membership checks, attribute
  selection), a catalog of 55+ techniques, prefix-notation filter manipulation
  (&/|/! operator injection, `*` wildcard, always-true `*)(uid=*))(|(uid=*`,
  parenthesis balancing, NUL truncation), blind char-by-char value extraction via
  wildcard narrowing, attribute/objectClass enumeration, AD extensible-match
  abuse (matching-rule-in-chain, bitwise userAccountControl), WAF/filter evasion,
  and impact escalation (auth bypass, account takeover, mass info disclosure).
  Use for LDAP-injection hunting, payload crafting, blind extraction, triage, and
  writeups on in-scope / lab / CTF targets.
---

# LDAP Injection

> **Authorization note.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope program, lab, CTF). Keep extraction scoped to your own
> test accounts and demonstrate the ceiling with the least-invasive PoC.

LDAP injection is the directory-service cousin of SQLi: **untrusted input is
concatenated into an LDAP search filter or a Distinguished Name without escaping the
LDAP metacharacters**, so the attacker rewrites the filter's *logic*. Because LDAP
filters are written in **prefix (Polish) notation** with explicit parentheses and
boolean operators, the whole game is: *close the value you're sitting in, inject new
`(attr=val)` clauses and `&`/`|`/`!` operators, and keep the parentheses balanced so
the filter still parses.* See the grammar in [RFC 4515](https://www.rfc-editor.org/rfc/rfc4515)
(filters) and [RFC 4514](https://www.rfc-editor.org/rfc/rfc4514) (DNs).

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- bypass a **login / bind** that validates credentials against a directory,
- turn a **user/address/group search** into a dump of every directory entry,
- extract a secret attribute (`userPassword`, `mail`, tokens) **blind**, char by char,
- enumerate which **attributes / objectClasses** exist when nothing is reflected,
- inject into a **Distinguished Name** (not just a filter),
- defeat a **blacklist/WAF** that only strips `*` or `(`,
- abuse **Active Directory** extensible-match quirks (nested groups, disabled-account bits).

## The one mental model

```
INPUT → [transport: login form / search box / group check / API param / header]
      → concatenated into:  SEARCH FILTER   (&(uid=‹INPUT›)(…))     ← RFC 4515
                       or:  DISTINGUISHED NAME  cn=‹INPUT›,ou=users,dc=x  ← RFC 4514
      → LDAP server (OpenLDAP / 389-DS / Active Directory / OpenDJ / eDirectory)
      → RESULT SET  →  app decision (login ok? show rows? grant role?)
```

Your job: *which context (filter vs DN), which operator surrounds my value, and which
metacharacters survive?* A value that is inert in a DN (`*` is literal there) is lethal
in a filter, and vice-versa. **Filters escape `* ( ) \ NUL`; DNs escape `, + " \ < > ; #`
and lead/trail spaces** — a mismatch between the two is itself the bug.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Filter & DN grammar (RFC 4515/4514), prefix notation, bind vs search, where LDAP appears, in-band vs blind, AD vs OpenLDAP |
| `references/02-injection-points.md` | Login/bind forms, search filters, DN injection, attribute selection, group checks — how user input reaches the filter string |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-filter-manipulation.md` | `*`, `)(`, operator injection (`& \| !`), always-true payloads, NUL byte, parenthesis balancing, attribute injection, WAF bypass |
| `references/05-blind-extraction.md` | Boolean/response oracle, char-by-char via `(attr=a*)`, attribute & user enumeration, length discovery, timing, automation |
| `references/06-auth-bypass-and-impact.md` | Login-bypass payloads, filter/privilege bypass, info disclosure, AD-specific abuse, reporting checklist |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library by goal |
| `references/08-methodology-and-tools.md` | Detection, tooling, manual confirmation, wide-scope hunting |

## Fast triage decision tree

1. **Does a metacharacter change behaviour?** Send `*` in a search field.
   - Returns *more/all* rows than a literal value → **search-filter injection** (`04`).
   - Nothing changes but `(` or `)` throws an error / 500 → still injectable, parens
     reach the filter unescaped (`03` §A).
2. **Is it a login/bind?** Try `*)(uid=*))(|(uid=*` as username, any password.
   - Logged in (as the first directory entry) → **auth bypass** (`06`).
   - Try `admin)(&)` / `admin)(!(&(1=0...` variants (`03` §C).
3. **Filter or DN?** If `*` is literal but `,`/`)` break things, you may be in a **DN**
   context (`02`, `03` §F). Different escaping, different payloads.
4. **Anything reflected?** Rows/attributes shown → **in-band** (`04` enumeration). Only
   a yes/no, row-count, or latency difference → **blind** (`05`).
5. **Which directory?** Fingerprint AD vs OpenLDAP (error strings, attributes,
   `objectClass`) — it decides which secret attributes are readable and which
   extensible-match tricks exist (`01`, `03` §G).

## Core principles that save requests

- **Probe one metacharacter at a time** (`*`, then `(`, then `)`, then `\`, then `%00`)
  to learn the filter instead of firing a full breakout and getting a parse error.
- **Count your parentheses.** An unbalanced payload just errors — that's a false
  negative, not a non-finding. Most real payloads end by *re-opening* a clause
  (`...))(|(uid=*`) so the trailing `)` the app appends still closes something.
- **`*` is the universal oracle.** Presence (`attr=*`) and substring (`attr=a*`) matching
  is the entire basis of blind extraction.
- **Blind ≠ unexploitable.** A login that merely succeeds/fails is a one-bit oracle; that
  is enough to read `userPassword`/`mail` character by character (`05`).
- **Know your directory.** AD won't return `unicodePwd`; OpenLDAP may return a hashed
  `userPassword`. AD adds extensible-match OIDs you can abuse (`03` §G).

## Impact ladder (what to aim for in a report)

```
metachar changes response (PoC)
 → list all directory entries (user/email/phone enumeration, GDPR-grade disclosure)
 → read a restricted attribute blind (userPassword hash, tokens, internal mail)
 → AUTHENTICATION BYPASS (log in as first/arbitrary user without a password)
 → log in as a privileged/admin DN → account takeover
 → pivot: dumped creds reused against VPN/mail/SSO backed by the same directory
```

Always report the **highest demonstrated** rung with a minimal reproducible PoC.

## Safety note

Replace full dumps with a single proof entry; prove blind extraction on **one**
character or your own test account's attribute, not the whole directory. Never bind as
or alter another user's entry to "prove" it. Keep payloads scoped and respect program
rate limits — blind char-walking is request-heavy, so throttle it.

Legend: `‹…›` placeholder you replace · `▸` a distinct catalog technique · `⚑`
gotcha/parser-quirk · `★` high-signal / frequently-works-in-the-wild.
