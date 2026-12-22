---
name: http-parameter-pollution
description: >-
  Deep reference for finding and exploiting HTTP Parameter Pollution (HPP) in
  web apps during authorized testing. Covers both variants (server-side and
  client-side HPP) across every transport (query string, form/urlencoded body,
  multipart, JSON duplicate keys, path/matrix params), the full parser-behavior
  matrix (PHP, ASP/ASP.NET, JSP/Servlet/Tomcat, Flask/Django/Tornado, Node/Express,
  Rails, Go net/http, Perl, Spring — first/last/all/array/concat), a catalog of
  50+ techniques, WAF/filter bypass by splitting payloads across duplicate
  params, validation-vs-business-layer desync (auth/ACL/price/role/qty override),
  injection smuggling (SQLi/XSS/SSRF/open-redirect via the "other" occurrence),
  client-side link/form/redirect pollution and DOM-based HPP, proxy-vs-backend
  and cache-key confusion, a copy-paste payload library, and methodology/tooling
  (Burp Param Miner, Logger). Use for HPP hunting, parser fingerprinting, filter
  bypass, business-logic abuse, triage, and writeups on in-scope / lab / CTF targets.
---

# HTTP Parameter Pollution (HPP)

HPP is the art of supplying **the same parameter more than once** (or in more than
one place) and exploiting the fact that *every layer between the attacker and the
business logic may disagree about which occurrence counts*. The bug is always the same
shape: **a request carries duplicate/overlapping parameters, and two components that
touch it — a WAF and the app, a validation routine and the business routine, a proxy
and the backend, the server and its own link generator — resolve the duplicate
differently.** Master it and you turn one benign-looking extra `&key=value` into a WAF
bypass, an access-control bypass, a price/role override, or a delivery vector for
another injection class.

> **Authorization:** for systems you own or are explicitly authorized to test (signed
> engagement, in-scope bug-bounty program, deliberately vulnerable lab, CTF). HPP is
> low-noise but *is* active probing — keep it in scope.

## When to use this skill

Reach for it on an authorized target when you need to:
- bypass a **WAF / input filter** by splitting a blocked payload across duplicate params,
- **override a server-fixed parameter** (price, quantity, role, account, recipient),
- find an **auth/ACL bypass** where validation checks one occurrence and business logic
  uses another,
- **smuggle** a SQLi / XSS / SSRF / open-redirect payload into the occurrence the
  backend actually parses,
- pollute an **app-generated link, form, or redirect** so a victim's follow-on request
  carries attacker parameters (client-side HPP),
- explain a weird differential (`a=1&a=2` behaves oddly) and turn it into impact.

## The one mental model

```
INPUT  a=1&a=2   →  [edge: WAF / proxy / CDN / LB]   ─┐ which occurrence does
                 →  [framework query/body parser]     ├─ EACH layer keep?
                 →  [validation / auth check]          │  first? last? all?
                 →  [business logic / sink / link-gen] ─┘  array? concat?
```

Your job: **map what each layer keeps and prove two of them disagree.** When the WAF
reads one occurrence and the app reads the other → filter bypass. When validation reads
one and business logic the other → logic/ACL bypass. When the server writes your value
into a link/redirect it later emits → client-side HPP. **The disagreement IS the bug.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Duplicate-param handling, server-side vs client-side HPP, query/body/multipart/JSON/path-matrix transports, where it bites |
| `references/02-parser-behavior-matrix.md` | **THE table** — how every stack resolves `a=1&a=2`, `name[]`, encoding/nesting, and where a proxy/WAF disagrees with the backend |
| `references/03-techniques-catalog.md` | **The enumerated 56-technique catalog** — the core of this skill |
| `references/04-server-side-hpp.md` | Override server params, validation-vs-business desync, injection smuggling, cache/routing confusion |
| `references/05-client-side-hpp.md` | Polluting generated links/forms/redirects, DOM-based HPP, follow-on request pollution |
| `references/06-exploitation-and-impact.md` | WAF/ACL/logic bypass, chaining to SQLi/XSS/SSRF/redirect, reporting checklist with honest severity |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library |
| `references/08-methodology-and-tools.md` | Detection workflow, Burp (Param Miner, Logger), wordlists, wide-scope hunting |

## Fast triage decision tree

1. **Send the differential probe.** Duplicate one parameter with two distinct marker
   values: `?p=AAAA&p=BBBB`. Read the *raw* response and any generated links.
   - Response reflects/uses `AAAA` → **first-wins** stack (JSP/Tomcat, Flask, Go
     `Get`, Perl, mod_wsgi, IBM HTTP Server).
   - Reflects/uses `BBBB` → **last-wins** (PHP/Apache, Django, Tornado, Rails,
     Lotus Domino).
   - Reflects `AAAA,BBBB` → **concat** (ASP.NET/IIS, classic ASP, Node/Express).
   - Reflects `['AAAA','BBBB']` / both independently → **array/list** (Go `Query()[]`,
     Python/Zope, PHP `p[]`).
   - See `02-parser-behavior-matrix.md`; fingerprint the stack first (server header,
     Wappalyzer) then confirm by behavior.
2. **Is there a filter/WAF?** If a payload is blocked single, try splitting it across
   duplicates (`03` §D) — the WAF and app may resolve the duplicate differently.
3. **Is a parameter server-controlled?** Try appending/prepending your own copy to
   override price/role/qty/recipient (`03` §B, `04`).
4. **Does the app emit your value into a link/redirect/form?** Inject an encoded `&`
   (`%26`) and look for a *decoded* extra parameter in the output → client-side HPP
   (`03` §C, `05`).
5. **Two parsers in the path (CDN/proxy + app)?** Test parser disagreement for cache/
   routing/ACL confusion (`03` §G).

## Core principles that save requests

- **Fingerprint the parser before firing.** `a=1&a=2` tells you first/last/all/array in
  one request; everything downstream depends on it. Guessing wastes requests.
- **Read the RAW response and the generated HTML links**, not the rendered page — client-
  side HPP hides in `href`/`src`/`action`/`data` attributes.
- **Two layers, one disagreement.** Always ask *which component reads which occurrence*.
  The exploit lives in the gap (WAF vs app, validation vs business, proxy vs backend).
- **The "other" occurrence is a free injection slot.** Keep occurrence #1 benign to pass
  validation; weaponize the occurrence the sink actually reads (`04`).
- **Cross-transport counts too.** A query copy and a body copy of the same name can be
  resolved differently from two query copies (`02`, `03` §F).
- **Encoded `&` (`%26`) is the client-side HPP engine** — it survives as data until the
  browser follows a link the server built from it, then becomes a real separator.

## Impact ladder (what to aim for in a report)

`a=1&a=2` differential (informational on its own) →
**WAF/filter bypass** (deliver an otherwise-blocked SQLi/XSS/cmd payload) →
**input-validation bypass** (business logic uses the unchecked occurrence) →
**access-control bypass** (validation authorizes occurrence A, action uses B) →
**business-logic override** (price / quantity / role / recipient / `isAdmin`) →
**injection chain** (SQLi/XSS/SSRF/open-redirect landed via the parsed occurrence) →
**client-side HPP → victim action** (poisoned link/redirect/form carries attacker params
into the victim's authenticated request). Always report the *highest demonstrated* rung;
a bare parser differential with no security consequence is usually informational — be
honest (`06`).

> HPP is rarely a bug alone — it is a *delivery and override primitive*. Its value is
> what it unlocks. Keep copies benign where they must pass validation, demonstrate on
> your own test accounts, and cross-reference the chained class's own skill
> (`../sqli`, `../xss`, `../ssrf`, `../open-redirect`, `../access-control`,
> `../request-smuggling`) for the weaponization.
