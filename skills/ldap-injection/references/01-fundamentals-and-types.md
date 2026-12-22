# Fundamentals & Types

Everything downstream (contexts, catalog, blind extraction) assumes you can read an LDAP
filter and know which **context** your input lands in. This file gives you the grammar,
the bind-vs-search distinction, where LDAP shows up in apps, and the variant taxonomy.

---

## 1. LDAP in one paragraph

LDAP (Lightweight Directory Access Protocol) is a query protocol for a hierarchical
**directory** — a tree of **entries**, each identified by a **Distinguished Name (DN)**
and carrying **attributes** (`uid`, `cn`, `sn`, `mail`, `userPassword`, `memberOf`,
`objectClass`, …). Apps use it for two things that matter to us: **authentication**
(bind as a user to verify a password) and **lookup** (search for users/groups/resources).
Common servers: **OpenLDAP**, **389 Directory Server / Red Hat DS**, **Microsoft Active
Directory (AD)**, **OpenDJ/OpenDS**, **Novell/NetIQ eDirectory**, **Oracle Internet
Directory**, **Samba AD**.

## 2. Search-filter grammar (RFC 4515) — prefix / Polish notation

An LDAP **search filter** is written with the operator *before* its operands, every
clause wrapped in parentheses. The human condition `cn=John AND userPassword=mypass`
becomes:

```
(&(cn=John)(userPassword=mypass))
```

Per the [OWASP WSTG](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/06-Testing_for_LDAP_Injection/)
and [RFC 4515](https://www.rfc-editor.org/rfc/rfc4515):

| Token | Meaning | Example |
|-------|---------|---------|
| `&` | boolean **AND** (prefix, ≥1 clause) | `(&(a=1)(b=2))` |
| `\|` | boolean **OR** (prefix, ≥1 clause) | `(\|(a=1)(b=2))` |
| `!` | boolean **NOT** (exactly 1 clause) | `(!(a=1))` |
| `=` | equality match | `(uid=john)` |
| `~=` | approximate ("sounds like") match | `(sn~=jonson)` |
| `>=` `<=` | greater/less-or-equal (no `<`/`>`) | `(age>=18)` |
| `=*` | **presence** (attribute exists) | `(mail=*)` |
| `*` | substring **wildcard** (any chars) | `(cn=jo*n)` `(cn=*)` |
| `( )` | grouping | — |
| `:=` | **extensible match** (matching-rule OID) | `(attr:1.2.840...:=val)` |

⚑ There is **no precedence or infix syntax** — logic is purely the tree of parenthesised
clauses. That is exactly what you rewrite when you inject.

**Characters that MUST be escaped inside a filter value** (RFC 4515 §3, as a
backslash + two hex digits): `\` → `\5c`, `*` → `\2a`, `(` → `\28`, `)` → `\29`,
NUL → `\00`. If the app does **not** escape these, your `*`/`(`/`)` reach the parser as
syntax → injection. (Secrets handling: [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html).)

## 3. Distinguished-Name grammar (RFC 4514) — the *other* context

A DN is a comma-separated path up the tree, most-specific first:

```
cn=John Doe,ou=People,dc=example,dc=com
```

DNs appear when an app builds a bind DN or a search base from input
(`uid=‹INPUT›,ou=users,dc=x`). **DN escaping is different from filter escaping**
([RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)): special chars are
`, + " \ < > ;` plus a leading `#` or space and a trailing space, escaped with a
backslash. Note `*` is **literal** in a DN (not a wildcard) and `(`/`)` are harmless —
so a field that ignores `*` but breaks on `,` or `)` is likely a **DN context**, needing
`03` §F payloads, not filter payloads. Using the wrong escaper for the context is a
classic vuln source (filter-escaping a DN field, or vice-versa).

## 4. Bind vs. search — two ways LDAP authenticates

Understanding which one you're hitting changes the payload:

- **Search-then-bind (most common & most injectable).** App does an anonymous/service
  search `(&(uid=‹user›)(userPassword=‹hash›))` or `(uid=‹user›)` then binds / compares.
  The *filter* is built from input → classic filter injection. Example vulnerable login
  filter (WSTG):
  ```
  (&(uid=‹user›)(userPassword={MD5}‹base64(md5(pass))›))
  ```
- **Direct bind.** App binds as `uid=‹user›,ou=people,dc=x` with the supplied password.
  Here input flows into a **DN** (bind DN). Less "filter-injectable", but DN injection
  and `*`-in-DN quirks still apply, and some stacks fall back to a search.
- **Compare operation.** App does an LDAP `compare` of `userPassword`. Rare; behaves like
  a boolean oracle.

## 5. Where LDAP input appears in apps (injection surfaces)

- **Login / SSO / intranet portals** — `uid`/`sAMAccountName`/`mail` + password into a
  bind filter. The highest-value target (auth bypass).
- **"Find a user / colleague / address book"** — name/email/phone search box → filter.
- **Group-membership / authorization checks** — `(&(uid=me)(memberOf=cn=admins,...))`;
  injecting can flip an authz decision.
- **Resource/printer/room directories, GAL (Global Address List), VoIP directories.**
- **Admin provisioning / self-service** — create/modify user, which may build a DN.
- **APIs & headers** — JSON params, `X-Forwarded-User`, SSO assertions mapped to a
  directory lookup.
- **Password-reset "find my account by email"** flows → filter on `mail`.

## 6. Variant taxonomy

**By context:**
- **Search-filter injection** — input inside `(attr=‹HERE›)`; you inject operators and
  clauses. 90% of real cases.
- **DN injection** — input inside a DN; rewrite the path/RDN (`03` §F).

**By objective:**
- **Authentication / bind bypass** — make the login filter always-true, or match a
  privileged entry without its password (`06`).
- **Information disclosure / enumeration** — widen the filter to dump entries or
  attributes (`04`, `05`).

**By feedback channel (in-band vs blind):**
- **In-band** — the app renders matched entries/attributes, or errors leak structure.
  You read data directly.
- **Blind / inferential** — no data shown; you infer from a binary signal:
  - **Boolean / response-based** — login succeeds vs fails, result present vs absent,
    page length / element count differs.
  - **Error-based** — a malformed filter produces a distinguishable error.
  - **Time-based** — a wide/expensive filter (huge wildcard scan, `memberOf` chain)
    measurably slows the response. Weaker and noisier than in SQLi, but usable.

**By directory (decides what's readable & which tricks exist):**
- **OpenLDAP / 389-DS / OpenDJ** — standard RFC 4515; `userPassword` may be returned
  (often a hashed `{SSHA}`/`{MD5}` value) depending on ACLs; supports `~=` approx match.
- **Active Directory** — `unicodePwd`/password hashes are **never** returned by search;
  key attrs are `sAMAccountName`, `userPrincipalName`, `userAccountControl`, `memberOf`,
  `objectCategory`. AD adds **extensible-match OIDs** you can abuse: `LDAP_MATCHING_RULE_IN_CHAIN`
  `1.2.840.113556.1.4.1941` (nested group resolution, see [Cloudera docs](https://docs.cloudera.com/cdp-private-cloud-base/latest/security-how-to-guides/topics/cm-security-nested-ldapgroup-resolution.html)),
  bitwise AND `1.2.840.113556.1.4.803` / OR `1.2.840.113556.1.4.804` (test flag bits in
  `userAccountControl`). Full abuse in `03` §G.

See the exploitation and defensive background at
[ldap.com: Understanding and Defending Against LDAP Injection](https://ldap.com/2018/05/04/understanding-and-defending-against-ldap-injection-attacks/)
and payload references in [PayloadsAllTheThings – LDAP Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/LDAP%20Injection).
