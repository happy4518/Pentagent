# HPP Fundamentals & Types

HPP exploits an under-specified corner of HTTP: **what should a server do when a
parameter appears more than once?** The HTTP RFCs and the `application/x-www-form-
urlencoded` spec never mandated a single answer, so every language, framework, and
server picked its own. The attack surface is the *disagreement* between layers.
Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. How a duplicate parameter is resolved

Given `?color=red&color=blue`, a backend can do one of five things:

| Behavior | Result | Typical stacks |
|----------|--------|----------------|
| **First occurrence** | `red` | JSP/Servlet/Tomcat, Flask/Werkzeug, Go `Query().Get`, Perl CGI, mod_wsgi, IBM HTTP Server |
| **Last occurrence** | `blue` | PHP/Apache, Django, Tornado, Ruby on Rails, Lotus Domino |
| **All, comma-joined** | `red,blue` | ASP.NET/IIS, classic ASP/IIS, Node.js/Express (`req.query` concat) |
| **All, as array/list** | `['red','blue']` | Go `Query()["color"]`, Python/Zope, PHP with `color[]` |
| **Error / reject** | 400 / empty | strict parsers, some JSON strict modes |

⚑ The *same stack* can behave differently depending on **how the code reads the value**.
Go's `r.URL.Query().Get("x")` returns the **first**; `r.URL.Query()["x"]` returns **all**
as a slice. Express's `req.query.x` may be a string or an array depending on the `qs`
parser and how many times `x` appears. Node's raw `req.url` concatenation differs from
`req.query`. **Behavior is a function of (stack × read-method × version)** — the matrix
in `02` is a starting hypothesis you confirm by probing.

The full authoritative list is in `02-parser-behavior-matrix.md` (OWASP WSTG classic
Carettoni/di Paola table + modern tested-version table).

---

## 2. The two variants

### Server-side HPP
The duplicate changes **how the server processes the request**: it lets you reach
protected data, override a server-fixed value, or perform an action you shouldn't.
The desync is *inside the server stack* — between a WAF and the app, between a
validation routine and the business routine, or between two frameworks in one request
path. Detail + techniques in `04-server-side-hpp.md`.

Canonical example (OWASP) — a funds transfer:
```
original:   /send?from=accountA&to=accountB&amount=10000
polluted:   /send?from=accountA&to=accountB&amount=10000&from=accountC
```
On a last-wins stack the charge is booked to `accountC` (which the attacker does not
own, but which the *recipient* does — or vice-versa, depending on the logic).

### Client-side HPP
The attacker injects an **encoded** extra parameter that the server decodes and writes
into a **link, form action, or redirect it generates**. When the victim follows that
output, the *browser* now sends the attacker's parameter. The desync is between the
server (which treats `%26` as data) and the browser (which treats the decoded `&` as a
separator). Detail + techniques in `05-client-side-hpp.md`.

Canonical example (Balduzzi PAPAS study) — a polluted "share" link:
```
request:    /vote?poll_id=4567%26action=delete
server emits: <a href="/vote?poll_id=4567&action=delete">...   (if it reflects poll_id
              unencoded into a generated URL, the extra action=delete rides along)
```
Balduzzi et al. (NDSS 2011) scanned >5,000 popular sites and found ~30% had a
parameter-pollution flaw, ~14% exploitable via **client-side** HPP — it is far more
common than its obscurity suggests.

---

## 3. Transports — where duplicates can live

HPP is not only a query-string game. The same name can be duplicated or overlapped in:

- **Query string** — `?a=1&a=2`. The classic surface.
- **URL-encoded body** — `a=1&a=2` in `application/x-www-form-urlencoded`. Same parser
  usually, but a WAF may inspect query only, not body (`03` §D4).
- **Query + body simultaneously** — `?a=1` in the URL *and* `a=2` in the body. Which
  wins is framework-specific and often *different* from two query copies (`03` §F7).
  (PHP merges into `$_REQUEST` with a configurable precedence `GPC`; Express merges
  `req.query`/`req.body`; Spring binds from both.)
- **Multipart form-data** — duplicate parts with the same `name=`. Parsers and WAFs
  frequently diverge on multipart (`03` §D5).
- **JSON duplicate keys** — `{"role":"user","role":"admin"}`. RFC 8259 leaves this
  undefined; most parsers keep **last** (Jackson, `JSON.parse`, Python `json`), a few
  keep first, some reject. A WAF parsing JSON differently from the app = bypass
  (`03` §D6).
- **Path / matrix parameters** — `;` segment params (`/page;jsessionid=x;a=1;a=2`,
  JSP/Servlet matrix params) and path segments a router joins. Rarely checked (`03` §F5,
  §G3).
- **Headers** — duplicate headers (e.g. two `Host`, two `X-Forwarded-For`) are a
  sibling problem; see `../host-header-attacks` and `../request-smuggling`. HPP proper is
  about *parameters*, but the mindset transfers.

---

## 4. Where HPP bites (the four payoffs)

1. **Validation-vs-business desync.** A validator inspects occurrence A (and approves);
   the business layer reads occurrence B. Enables auth/ACL/limit bypass (`04 §B`).
2. **WAF/filter desync.** The edge filter reads one occurrence (or concatenates and sees
   garbage); the app reassembles the malicious payload. Enables filter bypass and
   injection delivery (`04 §A`, `03 §D/§E`).
3. **Server-fixed-param override.** A value the app hard-codes or hides (price, role,
   `userId`, `redirect_uri`) is overridable because the app re-reads the param and a
   duplicate wins (`04 §A`).
4. **Link/redirect generation (client-side).** Reflected param written into a generated
   URL without re-encoding `&` → a follow-on request gains attacker params (`05`).

---

## 5. HPP vs neighbouring classes (don't duplicate — cross-reference)

- **Mass assignment / parameter tampering** — adding a *new* parameter the app shouldn't
  honor (e.g. `&isAdmin=true`) is parameter *tampering*; HPP is specifically about
  *duplicate/overlapping* occurrences and parser disagreement. They chain: see
  `../access-control` and `../business-logic`.
- **Request smuggling / desync** — same "two parsers disagree" philosophy at the
  HTTP-framing level. HPP is the parameter-level cousin. See `../request-smuggling`.
- **Open redirect / SSRF / SQLi / XSS** — HPP is a *delivery/override* primitive for
  these; the payloads and impact live in `../open-redirect`, `../ssrf`, `../sqli`,
  `../xss`. This skill shows how to *land* them via a duplicate occurrence (`03 §E`).
- **Cache poisoning/deception** — a polluted param that is unkeyed but reflected poisons
  a shared cache; see `../web-cache`.
