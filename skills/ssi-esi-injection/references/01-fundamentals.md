# Fundamentals: SSI directives, the ESI model, and engine capability sets

Two processors, two tiers. Know both before you inject. Legend: `‹…›` placeholder · `▸`
technique · `⚑` gotcha · `★` high-signal.

---

## Part 1 — Server-Side Includes (SSI)

SSI is a tiny directive language the **web server** evaluates while serving a page. A
directive is an HTML comment with a `#`:

```
<!--#element attribute="value" attribute="value" ... -->
```

If attacker input is reflected into a response the SSI handler parses, the attacker's
`<!--#...-->` is executed with the web server's privileges.

### The directive set (Apache `mod_include`)

| Element | Attributes | What it does | Offensive value |
|---|---|---|---|
| `exec` | `cmd`, `cgi` | Runs a shell command (`cmd`, via `/bin/sh`) or a CGI script (`cgi`) and inserts output | **RCE** |
| `include` | `file`, `virtual`, `onerror` | Inserts another file (`file`, relative; no `/` or `../`) or the output of a URL (`virtual`, may run CGI) | **File read / LFI / SSRF / RCE-via-CGI** |
| `echo` | `var`, `encoding`, `decoding` | Prints a variable; `encoding` = `none`/`url`/`entity`/`base64` (default `entity`) | **Info leak / XSS** (when `encoding="none"`) |
| `printenv` | — | Dumps *all* variables (special chars entity-encoded) | **Mass env/info leak** |
| `set` | `var`, `value`, `encoding`, `decoding` | Defines a variable | Stage a value, reflect it, build chains |
| `config` | `errmsg`, `sizefmt`, `timefmt`, `echomsg` | Sets error text / size & time formats | Error-message control, recon |
| `fsize` | `file`, `virtual` | File size (per `sizefmt`: `bytes`/`abbrev`) | File-existence oracle / recon |
| `flastmod` | `file`, `virtual` | Last-modified date (per `timefmt`) | File-existence oracle / recon |
| `if`/`elif`/`else`/`endif` | `expr` | Conditional output; `expr` uses `ap_expr` (2.4) or legacy parser | Boolean oracle, `-f`/`-d` file tests, `req()`/`env()` reads |

**Standard include variables** (echo targets / leak surface):
`DATE_GMT`, `DATE_LOCAL`, `LAST_MODIFIED`, `DOCUMENT_NAME`, `DOCUMENT_URI`,
`DOCUMENT_PATH_INFO`, `DOCUMENT_ARGS` (2.4.19+), `QUERY_STRING_UNESCAPED` (shell-escaped),
`USER_NAME` (file owner), plus every CGI env var (`HTTP_*`, `REMOTE_ADDR`, `SERVER_*`,
`PATH`, `SCRIPT_FILENAME`…).

⚑ `echo` default `encoding="entity"` HTML-encodes output — safe. `encoding="none"` does
**not**, so `<!--#echo var="HTTP_USER_AGENT" encoding="none"-->` reflecting attacker data is
XSS. `encoding`/`decoding` must appear **before** `var` to take effect.

⚑ The classic recon pair `DATE_LOCAL`/`LAST_MODIFIED` is the safest *detection* probe —
it proves the parser ran without touching the filesystem or shell.

### Where SSI is enabled

- **Apache `mod_include`** — `Options +Includes` (full) or `Options +IncludesNOEXEC`
  (everything **except** `exec`/`include virtual`-to-CGI). Wired to files by:
  - extension: `AddType text/html .shtml` + `AddOutputFilter INCLUDES .shtml` (also `.shtm`, `.stm`),
  - `AddHandler server-parsed .shtml`,
  - `XBitHack on` — any file whose **execute bit** is set is parsed (so a `.html` with `chmod +x` is SSI-live; not on Windows).
- **nginx `ngx_http_ssi_module`** — `ssi on;` with `ssi_types text/html;`. nginx supports a
  *subset*: `include`, `echo`, `config`, `set`, `if`, `block` — **no `exec`** (so nginx SSI
  is file-read/SSRF/leak, not RCE). `include virtual=` can proxy to internal locations.
- **IIS** — `.stm`/`.shtm`/`.shtml` via `SSINC`; historically `#exec cmd` (often disabled).
- **LiteSpeed / OpenLiteSpeed** — Apache-compatible SSI.
- **Legacy/CGI** — SHTML templating in app frameworks, mailing tools, CMS "include" features.

⚑ `exec` is frequently disabled (`IncludesNOEXEC`, suexec, hardened configs) while
`include`/`echo`/`set`/`config` stay live. Never conclude "no SSI" from a dead `exec`.

---

## Part 2 — Edge-Side Includes (ESI)

ESI is an XML-based markup (W3C ESI 1.0 spec, authored by Akamai + Oracle, 2001) that a
**caching surrogate** between the client and origin assembles. The origin emits a template
with ESI tags; the surrogate fetches fragments and substitutes them *before the client gets
the page*. Injection = your reflected `<esi:...>` is assembled by the surrogate.

### How a surrogate decides to process ESI

- **`Surrogate-Capability`** — the surrogate announces support on the *request* to origin:
  `Surrogate-Capability: ‹token›="ESI/1.0"`.
- **`Surrogate-Control`** — the origin opts a *response* into ESI processing:
  `Surrogate-Control: content="ESI/1.0"`. Some engines process ESI on any text/html by
  config regardless of this header; others require it.
- ⚑ If you can **inject a response header** (CRLF / header-injection bug), adding
  `Surrogate-Control: content="ESI/1.0"` can *force* a surrogate to start parsing ESI in a
  response that otherwise wouldn't — turning a reflected-body bug into ESI injection (`05`).

### The ESI tag set (full W3C + common vendor extensions)

| Tag | Purpose | Abuse |
|---|---|---|
| `<esi:include src="..." alt="..." onerror="continue"/>` | Fetch & insert a fragment URL | **SSRF**, content injection, exfil (data in `src`) |
| `<esi:remove>...</esi:remove>` | Content shown only if ESI *not* processed | Detection, content smuggling |
| `<!--esi ...-->` | Content *inside* the comment is processed when ESI is on (and hidden when off) | **Detection probe**, filter bypass |
| `<esi:comment text="..."/>` | ESI-level comment (stripped) | Detection |
| `<esi:vars>...$(VAR)...</esi:vars>` | Substitute ESI variables (request headers, query) | **XSS**, **cookie/header exfil** |
| `<esi:choose><esi:when test="...">...<esi:otherwise>...` | Conditional assembly | Logic, boolean oracle, env probing |
| `<esi:try><esi:attempt>...<esi:except>...` | Failover around an include | Robust SSRF/exfil |
| `<esi:assign name="x" value="..."/>` + `<esi:vars>$(x)</esi:vars>` | Define/read a variable (Akamai/ESI 1.0 extensions) | Build payloads, store header values |
| `<esi:eval src="..."/>` | Include **and process** a fragment's own ESI | Chain stored ESI, amplify |
| `<esi:inline name="..." fetchable="...">...</esi:inline>` | Define an inline, separately-cacheable fragment | **Cache overwrite** → mass hijack |
| `<esi:include ... dca="xslt" stylesheet="..."/>` | Transform the fetched fragment with XSLT (Akamai/Oracle/some ATS) | **XXE / file read / RCE** |
| `request_header` / `add_header` (Oracle/vendor) | Add headers to the `include` sub-request | **SSRF host spoof** (CVE-2019-2438) |

**ESI variables** (inside `<esi:vars>` / `src`): `$(HTTP_COOKIE)`, `$(HTTP_USER_AGENT)`,
`$(HTTP_HOST)`, `$(HTTP_REFERER)`, `$(HTTP_ACCEPT_LANGUAGE)`, `$(HTTP_HEADER{‹Name›})`
(arbitrary header), `$(QUERY_STRING)`, `$(QUERY_STRING{‹param›})`, `$(GEO)`, `$(REQUEST_PATH)`,
`$(REQUEST_METHOD)`, `$(PROVIDER{...})`. Dictionary form `$(VAR{key})` pulls one sub-value.

### Engine capability matrix ★

The capability set gates every attack. Classic GoSecure (Louis Dion-Marcil, 2018) table,
with vendor additions. **Fingerprint, then pick from `03`/`04` accordingly.**

| Engine | Includes | Vars | Cookies accessible | Upstream `Surrogate-Control` required | Host allowlist | XSLT |
|---|---|---|---|---|---|---|
| **Squid 3** | Yes | Yes | Yes | No | No | No |
| **Varnish Cache** | Yes | **No** | No | No | *n/a* (only include/remove/comment) | No |
| **Fastly** (VCL) | Yes | **No** | No | **Yes** | Yes | No |
| **Akamai ESI / ETS** (Test Server) | Yes | Yes | Yes | No | No | **Yes** (`dca=xslt`) |
| **Oracle Web Cache** | Yes | Yes | Yes | No | No | **Yes** (+ `request_header`) |
| **Apache Traffic Server** (esi plugin) | Yes | Yes | **No** (`Cookie` not retrievable; no `HTTP_COOKIE`; no `inline`) | No | config | No |
| **nuster** / nginx-esi forks | Yes | varies | varies | varies | varies | No |
| **NodeJS `esi`** | Yes | Yes | Yes | No | No | No |
| **NodeJS `nodesi`** | Yes | No | No | No | Optional | No |
| **LiteSpeed** | Yes | partial | partial | No | config | No |

⚑ Reading rows:
- **Varnish** honors only `<esi:include>`, `<esi:remove>`, `<!--esi-->` — no `vars`, so **no
  cookie/XSS-via-vars**; its value is **SSRF** (subject to any configured host match) and
  content injection.
- **Fastly** requires the origin to send `Surrogate-Control: content="ESI/1.0"` (or VCL
  `esi;`) and uses host allowlisting — SSRF is often constrained to allowed backends.
- **Akamai ESI Test Server (ETS)** and **Oracle Web Cache** are the richest: vars, cookies,
  **and XSLT** → the XXE/RCE paths (`04` §G) live here. Oracle adds `request_header`
  (CVE-2019-2438 SSRF host injection).
- **Apache Traffic Server** supports vars and `HTTP_HEADER{...}` for most headers but
  **cannot return `Cookie`** and lacks `inline` — so no cookie-theft and no cache-overwrite
  there, but XSS/SSRF/other-header exfil still work.

---

## Part 3 — Detection model (summary; full in `05`)

1. **Spot the tier.** Response/infra headers: `Surrogate-Control`, `Surrogate-Capability`,
   `X-Cache`, `X-Served-By`, `Age`, `Via: ... (varnish|squid|ApacheTrafficServer)`, CDN
   banners (`X-Akamai-*`, `Fastly-*`) → ESI candidate. `.shtml` + `Server: Apache` → SSI.
2. **Probe non-destructively.** SSI: `<!--#echo var="DATE_LOCAL"-->` (prints a date if parsed).
   ESI: `<!--esi-->` wrapped content or `<esi:vars>x</esi:vars>` (content transforms/vanishes).
3. **Confirm interpretation vs reflection.** The directive must be *consumed* (replaced by
   output / stripped), not echoed literally. A plain `<!-- -->` comment stays in source; an
   interpreted `<!--esi-->` does not — diff the two.
4. **Fingerprint the engine** (`05`) to choose viable techniques.
5. Only then fire impactful payloads, scoped to your own callback host.

Primary sources: W3C ESI 1.0 Language Spec; GoSecure "Beyond XSS: Edge Side Include
Injection" (Louis Dion-Marcil, 2018); Apache `mod_include` docs; vendor docs
(Varnish/Squid/Akamai/Fastly/Oracle/ATS). See `08` for links.
