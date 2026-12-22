---
name: xpath-injection
description: >-
  Deep reference for finding and exploiting XPath / XQuery injection in web apps
  and APIs during authorized testing. Covers every variant (in-band, boolean-blind,
  time-blind, out-of-band/OOB, error-based), every XPath dialect (1.0 vs 2.0/3.0/3.1
  and XQuery), every injection point (login against an XML user store, search over
  an XML document/feed, config/authorization lookups, XSLT dynamic XPath, native
  XML databases eXist-db/BaseX/MarkLogic/Sedna), a catalog of 60+ techniques,
  authentication bypass, predicate/union breakout, full XML-tree exfiltration,
  char-by-char blind extraction (substring/string-length/substring-before index
  walk/string-to-codepoints), node discovery (name/local-name/namespace-uri/count/
  position/last), XPath-2.0 doc()/doc-available()/collection() SSRF and
  unparsed-text() file read, out-of-band exfil, XQuery FLWOR and RCE primitives,
  WAF/filter bypass (quote/keyword/comment tricks, concat/translate, codepoints),
  payload libraries, xcat/xxxpwn/Burp tooling, and impact escalation with a
  reporting checklist. Use for XPath/XQuery injection hunting, payload crafting,
  blind data extraction, filter bypass, triage, and writeups on in-scope / lab /
  CTF targets.
---

# XPath / XQuery Injection

XPath injection is the execution of attacker-controlled XPath in a query the
application built over an XML document. The bug is always the same shape:
**untrusted input is concatenated into an XPath (or XQuery) expression instead of
being passed as a bound variable**, so your input changes the *structure* of the
query — the node set it selects, the predicate it tests — rather than being treated
as data. Mastering it is 20% payloads and 80% understanding *where in the
expression your input lands, which XPath/XQuery engine parses it, and what channel
returns the answer* (a node set in the page, a boolean behaviour, an error, or only
an out-of-band callout).

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). XPath injection reads whatever XML the query can reach —
> often a full credential store. Scope it tightly, extract only what proves impact,
> and use your own OOB/callback host for exfiltration.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find in-band / boolean-blind / time-blind / out-of-band / error-based XPath or
  XQuery injection,
- figure out the **injection context** (inside a string literal in a predicate, a
  numeric predicate, a node name, a standalone step) and the minimal breakout,
- **bypass authentication** against an XML-backed login,
- exfiltrate a whole XML document **char-by-char** when nothing is reflected,
- escalate XPath 2.0+/XQuery to **SSRF, file read, or RCE** via `doc()` /
  `unparsed-text()` / engine extension functions,
- craft a payload that survives a **filter or WAF** (quotes, keywords, comments),
- turn a boolean oracle into a report-grade **impact** statement.

## The one mental model

```
INPUT  →  [transport: URL / body / header / cookie / JSON / XML field]
       →  string-concatenated into an XPath/XQuery expression
       →  ENGINE  (XPath 1.0 | XPath 2.0/3.0/3.1 | XQuery 1.0/3.x)
       →  evaluated over an XML DOCUMENT  (users.xml, a feed, a native XML DB)
       →  RESULT CHANNEL  (node set in page | boolean behaviour | error | OOB)
```

Your job at each stage: *what context does my input land in, which engine parses
it, and which channel tells me the answer?* A value safe inside one string literal
is lethal when you close the quote and append a predicate, a union, or — on a 2.0+
engine — a `doc()` call. **Context + engine + channel is everything.**

## XPath is not SQL — the differences that bite

- **No comment that eats the rest of the line.** XPath 1.0 has *no* comment syntax;
  XPath 2.0/XQuery has `(: ... :)` but it must be balanced. You almost always have
  to **re-balance quotes** (`... or 'a'='a`) rather than truncate like SQL `-- -`.
- **`<` / `>` on strings don't compare lexically.** They coerce both operands to
  numbers → `NaN` → `false`. Char-by-char binary search needs the
  `substring-before` index trick (1.0) or `string-to-codepoints` (2.0), not `>`.
- **No database — an XML document.** There are no tables/columns; there are nodes,
  attributes, axes and predicates. Enumeration is `name()`/`count()`/`position()`,
  not `information_schema`.
- **Case-sensitive.** Function names (`substring`, lowercase) and node names are
  case-sensitive — unlike SQL keywords. Case-randomization WAF tricks do **not**
  apply to function names.
- **Dialect is decisive.** `doc()`, `unparsed-text()`, `matches()`,
  `string-to-codepoints()`, `lower-case()` exist **only in 2.0+/XQuery**. Fingerprint
  the engine before reaching for them (`05`).

XPath lives in XML contexts, so this skill is adjacent to **`../xxe`** (same parsers,
same documents — an app that builds XPath from input often also parses attacker XML)
and its blind-extraction methodology is the direct analogue of **`../sqli`**
inferential blind.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | XPath syntax (nodes/axes/predicates/functions), where XPath is used, 1.0 vs 2.0/3.0 vs XQuery, in-band vs blind vs OOB — how each works and differs |
| `references/02-injection-points.md` | Every surface: XML-backed login, search/feed, config & authz lookups, XSLT, native XML DBs; how to find and classify the context |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-injection-and-boolean-blind.md` | Breakout + the full boolean/char-by-char blind extraction methodology (SQLi-blind analogue) |
| `references/05-xquery-and-xpath2-advanced.md` | XQuery injection, XPath 2.0/3.0 functions, `doc()`/`collection()` SSRF & file read, OOB exfil, error-based, engine RCE |
| `references/06-auth-bypass-and-impact.md` | Login bypass, full-tree exfiltration, SSRF/file-read, info disclosure, impact ladder + reporting checklist |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library + function matrix |
| `references/08-methodology-and-tools.md` | Detection workflow, `xcat`/`xxxpwn`/Burp automation, manual extraction |

## Fast triage decision tree

1. **Does a quote break it?** Send `'` (then `"`). A 500 / XPath parse error / changed
   result set that a benign value doesn't cause ⇒ your input reaches an XPath string
   literal. (`02`, `03` §A.)
2. **Is there a node set in the response?** Rows/items rendered from the XML ⇒ in-band:
   widen the set (`' or '1'='1`), then **union** other nodes in (`']|//*|a['`) and read
   them directly (`03` §B/§C, `06`).
3. **No data, but behaviour differs for true vs false?** Boolean-blind: build a TRUE/FALSE
   oracle and walk the document char-by-char (`04`).
4. **Totally silent?** Try **time-blind** (heavy expression / `doc()` to a dead host) or
   **OOB** (`doc('http://‹YOUR-HOST›/')` on a 2.0+ engine) (`03` §G, `05`).
5. **Which engine?** Probe `doc-available('x')`, `lower-case('A')`, `string-to-codepoints('A')`
   — if they don't error you have XPath 2.0+/XQuery and the whole SSRF/file-read/RCE
   surface opens (`05`).

## Core principles that save requests

- **Re-balance, don't truncate.** You rarely get to comment out the tail; append
  `or 'a'='a` (string) / `or 1=1` (numeric) so the *whole* expression stays valid.
- **Prove the context with one metachar** (`'`, then `"`, then `]`, then `)`) before
  firing a full payload — the surviving set tells you which breakout works.
- **Read the node set, not the rendered page.** Know whether the sink shows the first
  node, all nodes, or just a boolean (login ok/not).
- **String compares are equality/`contains`/`starts-with`**, never `<`/`>`. Plan your
  extraction accordingly (`04`).
- **Fingerprint the engine early** — a 2.0+/XQuery target is a completely different
  (and far higher-impact) game than XPath 1.0 (`05`).

## Impact ladder (what to aim for in a report)

`'` parse error (injection proven) → widen result set / auth bypass → **union the whole
document in** and read every node (credentials, PII, keys) → boolean/OOB exfil of the
full tree when nothing reflects → on XPath 2.0+/XQuery: **SSRF** via `doc()` → **local
file read** via `unparsed-text()`/`doc()` → **RCE** via native-XML-DB extension
functions (BaseX `proc:system`, eXist-db `util:eval`, MarkLogic `xdmp:*`). Always state
the *highest demonstrated* impact with a minimal PoC.

> Keep payloads scoped to the engagement. Extract only enough to prove the finding
> (one credential pair, one file), use your own collaborator host for OOB, and never
> run destructive XQuery (`update`/`xmldb:remove`/`proc:system`) against live data.
