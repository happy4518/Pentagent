# Parser Behavior Matrix

This is the lookup table HPP lives or dies on: **for `?a=1&a=2`, which occurrence does
each stack keep?** Fingerprint the stack first (Server header, `X-Powered-By`,
Wappalyzer, error pages), form a hypothesis from the table, then **confirm by probing**
(`?p=AAAA&p=BBBB` and read the raw output). Behavior = `stack × read-method × version`;
treat every cell as a hypothesis, not gospel. Legend: `‹…›` placeholder · `⚑` gotcha ·
`★` high-signal.

---

## A. The canonical table — `?color=red&color=blue`

### A.1 OWASP WSTG classic (Carettoni & di Paola, AppSec EU 2009)

| Backend | Result | Keeps |
|---------|--------|-------|
| ASP.NET / IIS | `color=red,blue` | **All, comma-joined** |
| ASP / IIS | `color=red,blue` | **All, comma-joined** |
| PHP / Apache | `color=blue` | **Last** |
| PHP / Zeus | `color=blue` | **Last** |
| JSP, Servlet / Apache Tomcat | `color=red` | **First** |
| JSP, Servlet / Oracle App Server 10g | `color=red` | **First** |
| JSP, Servlet / Jetty | `color=red` | **First** |
| IBM Lotus Domino | `color=blue` | **Last** |
| IBM HTTP Server | `color=red` | **First** |
| mod_perl, libapreq2 / Apache | `color=red` | **First** |
| Perl CGI / Apache | `color=red` | **First** |
| mod_wsgi (Python) / Apache | `color=red` | **First** |
| Python / Zope | `color=['red','blue']` | **All, as list** |

### A.2 Modern tested-version table (HackTricks, 2024) — `a=1&a=2`

| Stack (tested version) | Keeps | `name[]` handling | Note |
|------------------------|-------|-------------------|------|
| PHP 8.3 + Apache 2.4 | **Last** (`2`) | treated as array | ignores param-name bytes after `%00`; `$_GET` populated regardless of method |
| Python 3.12 + Werkzeug 3 + **Flask 3** | **First** (`1`) | not recognized | — |
| Python 3.12 + **Django 4.2** | **Last** (`2`) | not recognized | — |
| Python 3.12 + **Tornado 6.4** | **Last** (`2`) | not recognized | — |
| **Node 20 + Express 4.21** | **Concatenates** (`1,2`) | recognized (`qs`) | array shape via `a[]`/repeated keys depends on `qs` |
| **Go 1.22** (`net/http`) | **First** (`1`) via `.Get` | not recognized | `Query()["a"]` returns `["1","2"]` |
| **Ruby 3.3 + WEBrick** | **First** (`1`) | not recognized | splits params on both `&` **and** `;` |
| **Spring MVC 6 + Tomcat 10.1** | **First** (prefers plain `name` over `name[]`) | recognized for POST | `getParameter` → first; `getParameterValues` → all; binds query params on POST too |

⚑ The two tables disagree on a few cells (Django/Tornado report *last* in modern tests;
classic lists mod_wsgi/Flask-era Python as *first*). Versions and read-methods drifted —
**always confirm against the live target.**

---

## B. Read-method matters as much as the stack

The single biggest trap: the *same request* yields different values depending on which
API the application code calls.

| Stack | "first/last" API | "all/array" API |
|-------|------------------|-----------------|
| Go `net/http` | `r.URL.Query().Get("a")` → **first** | `r.URL.Query()["a"]` → `["1","2"]` |
| Java Servlet | `request.getParameter("a")` → **first** | `request.getParameterValues("a")` → `["1","2"]` |
| PHP | `$_GET['a']` → **last** | `$_GET['a']` with `a[]` → `["1","2"]` |
| Express/Node | `req.query.a` → string or array (qs) | repeated or `a[]` → array |
| Flask/Werkzeug | `request.args.get("a")` → **first** | `request.args.getlist("a")` → `["1","2"]` |
| Django | `request.GET["a"]` / `.get` → **last** | `request.GET.getlist("a")` → `["1","2"]` |
| ASP.NET | `Request.QueryString["a"]` → `"1,2"` (concat) | `Request.QueryString.GetValues("a")` → `["1","2"]` |
| Spring | `@RequestParam String a` → **first** | `@RequestParam List<String> a` / `String[]` → all |

⚑ This is why a validator (`getParameter`, "first") and business logic (`getParameterValues[1]`,
"last") in the *same Java app* can read **different values from one request** — the
classic server-side HPP desync (`04 §B`). It needs no two frameworks, just two APIs.

---

## C. Array / bracket / nesting behavior

| Input | PHP | Express/`qs` | Spring | Flask/Django | Go |
|-------|-----|--------------|--------|--------------|-----|
| `a=1&a=2` | `a="2"` | `a="1,2"` | first/all by binding | first/last | first/all by API |
| `a[]=1&a[]=2` | `a=["1","2"]` | `a=["1","2"]` | `a=["1","2"]` (POST) | not special → literal key `a[]` | literal key `a[]` |
| `a[x]=1&a[y]=2` | `a=["x"=>1,"y"=>2]` | `a={x:1,y:2}` | nested bind | literal keys | literal keys |
| `a[]=1&a=2` | depends on order; mixed types can error/coerce | mixed | — | — | — |
| `a[x][y]=1` | nested map | deep object (`qs` depth-limited) | nested | literal | literal |

⚑ **Bracket notation is itself an attack surface.** Sending `a[]` to a first-wins scalar
reader can force a *type change* (string → array) that crashes validation, triggers a
different code path, or (in `qs`/Express and Rails `params`) yields a **prototype-pollution**
or type-juggling bug. Cross-reference `../prototype-pollution`. Rails `params` turns
`a[b]=1` into a nested hash and `a[]=1` into an array — useful for mass-assignment via
nested keys.

⚑ `qs` (Express default) has a `parameterLimit` (default 1000) and `depth` (default 5);
Spring/Tomcat cap parameter count (`maxParameterCount`, default often 10000, lowered post
CVE-2023-24998 "parameter flood"/DoS). Flooding duplicates can also be a DoS vector.

---

## D. Encoding & separator quirks

- **`%26` (encoded `&`)** stays a literal ampersand *inside a value* server-side, but if
  the server reflects it **decoded** into a generated URL, the browser reads a new
  separator → client-side HPP (`05`). `%3D` (`=`) behaves analogously for the key/value
  split.
- **`;` as a separator.** Historically `;` was a legal query separator (old CGI / W3C
  guidance). Ruby WEBrick and some stacks still split on `;`; most modern stacks do
  **not** (PHP dropped `arg_separator` `;` default; Node/PHP/Java treat `;` as literal).
  A proxy that splits on `;` while the app doesn't (or vice-versa) is an HPP desync.
- **`%00` in the parameter *name*.** PHP ignores everything after a null byte in the
  name (`a%00evil=x` → `a=x`), and strips/edge-cases leading spaces and `.`/`[`→`_`
  conversions (`a.b`, `a b`, `a[` all map to `a_b`/`a_`). Lets you dodge exact-name WAF
  rules or hit a param under a slightly different name.
- **Case.** HTTP parameter names are **case-sensitive** per spec, but some frameworks /
  binders normalize case (ASP/ASP.NET historically case-insensitive). `?ID=1&id=2` may be
  one param or two depending on the stack — a fingerprinting and bypass lever.
- **Whitespace / leading chars.** PHP converts leading spaces and certain chars in names
  to `_` and trims; ` a` and `a` may collide or stay distinct per stack.

---

## E. Where a proxy/WAF and the backend disagree (the exploitable gap)

HPP is most powerful when **two parsers in the request path resolve the duplicate
differently.** Map both.

| Edge component behavior | Backend behavior | Result |
|-------------------------|------------------|--------|
| Inspects **first** occurrence only | Uses **last** | Put benign in #1, payload in #2 → WAF misses it (`03 §D1`) |
| Inspects **last**, or concatenates and sees broken syntax | Uses **first** | Payload in #1, decoy in #2 |
| Inspects **query only** | Reads **body** copy (or merges) | Body copy evades a query-only WAF (`03 §D4`) |
| Parses **JSON last-key** | App uses a lib that keeps **first** (or vice-versa) | JSON dup-key bypass (`03 §D6`) |
| Doesn't parse **multipart** deeply | App reads a duplicate part | Multipart split (`03 §D5`) |
| **Caches** with param `a` unkeyed | Reflects the **duplicate** `a` | Cache poisoning (`03 §G2`, `../web-cache`) |
| Routes on **first** path/matrix seg | App authorizes on **last** | Path/ACL confusion (`03 §G3`) |

**How to map the edge:** send `?p=AAAA&p=BBBB` with a payload-shaped marker and watch
(a) whether the WAF blocks, and (b) which value the app echoes/acts on. If the WAF blocks
only when the payload is in the occurrence the app *doesn't* use, you've found the gap —
move the payload to the occurrence the app *does* use and keep a benign decoy where the
WAF looks. Full procedure in `08-methodology-and-tools.md`.

---

## F. Quick fingerprint cheatsheet

```
?p=AAAA&p=BBBB   →  AAAA        : first-wins   (Tomcat/JSP, Flask, Go .Get, Perl, mod_wsgi)
                 →  BBBB        : last-wins    (PHP/Apache, Django, Tornado, Rails, Domino)
                 →  AAAA,BBBB   : concat       (ASP.NET/IIS, ASP, Node/Express)
                 →  AAAA & BBBB both usable / ['AAAA','BBBB'] : array  (Go []Query, Zope, PHP p[])
?p[]=A&p[]=B     →  array works : PHP / Express-qs / Spring(POST) / Rails
?p%00x=A         →  name truncates : PHP
?p=A;p=B         →  split on ';'   : Ruby WEBrick (and old CGI)
?ID=1&id=2       →  merged/one val : case-insensitive binder (ASP/ASP.NET)
```
