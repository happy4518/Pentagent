# Fundamentals & Types

CRLF injection is one primitive — injecting line-delimiter bytes — expressed in
several vulnerability classes depending on *which* line-delimited sink the bytes
reach. Understand the bytes and the sinks first; the payloads follow.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha/quirk · `★` high-signal.

---

## 1. The bytes

| Name | Char | URL-enc | Hex | Role in HTTP/1.x |
|------|------|---------|-----|------------------|
| Carriage Return (CR) | `\r` | `%0d` | `0x0D` | half of a header-line terminator |
| Line Feed (LF) | `\n` | `%0a` | `0x0A` | half of a header-line terminator |
| CRLF | `\r\n` | `%0d%0a` | `0D 0A` | **terminates one header line** |
| CRLFCRLF | `\r\n\r\n` | `%0d%0a%0d%0a` | `0D 0A 0D 0A` | **ends header block, starts body** |

`CR` = CWE-93 "Improper Neutralization of CRLF Sequences"; in the HTTP-header
context specifically it is CWE-113 "HTTP Request/Response Splitting".

⚑ **The spec vs reality split.** RFC 7230/9112 define the line terminator as
`CRLF`, but say recipients *may* accept a bare `LF` as a line terminator and
*should* treat a bare `CR` as whitespace. In practice many servers/clients
accept **lone `LF`** — which is why `%0a` alone frequently works when `%0d%0a`
is filtered (see `05`). RFC 7230 §3.2.4 also says header field values are
US-ASCII; non-ASCII bytes may be stripped or transformed by clients, which is
the basis of the unicode-bypass trick (`05`).

⚑ **Obsolete line folding.** HTTP/1.1 historically allowed a header value to
continue on the next line if that line began with a space/tab (`obs-fold`). A
value like `foo\r\n\tbar` was one logical header. Modern servers reject it, but
intermediaries that still honor it enable folding-based smuggling/evasion (`05`).

---

## 2. The three (plus) vulnerability classes

### ▸ HTTP header injection
Your CR/LF ends the current header line early and you append **one or more new
header lines** to the response (or to a request the server builds). You control
the *header block* but not necessarily the body. This alone yields cookie
injection, open redirect, CORS/CSP manipulation, cache-control injection — most
real CRLF bounties stop here and are plenty impactful.

```
GET /redirect?url=/home%0d%0aSet-Cookie:%20sessionid=attacker HTTP/1.1
→ response contains:  Location: /home
                      Set-Cookie: sessionid=attacker      ← forged
```

### ▸ HTTP response splitting
Your `CRLFCRLF` closes the header block, then you supply a **complete second
response** (status line + headers + body) or just an attacker-controlled body.
A downstream cache or the victim's browser can be made to treat your injected
bytes as a separate, attacker-authored response → reflected XSS, defacement,
cache poisoning. This is the "full" and loudest variant.

```
?lang=en%0d%0aContent-Length:%200%0d%0a%0d%0aHTTP/1.1%20200%20OK%0d%0a
Content-Type:%20text/html%0d%0aContent-Length:%2025%0d%0a%0d%0a<script>alert(1)</script>
```

⚑ Classic full response splitting (two complete responses sharing one TCP
stream, de-synced into a cache) is largely a historical/HTTP/1.1-proxy
technique. On a modern single-server HTTP/1.1 stack you more often get
**single-response** header injection + a body you append after `CRLFCRLF`, which
is still enough for reflected XSS when the server doesn't send its own body.

### ▸ Log injection / log forging
CR/LF into a value that is written to a log file (access log, app log, audit
log) lets you inject **fake log lines** — forge entries, spoof other users'
actions, hide your own activity, or plant payloads that fire when a log viewer
or SIEM renders them (stored XSS in a web log dashboard; command injection if a
log-processing script is sloppy). See `06` for chains.

```
username = admin%0d%0a[INFO] 2026-01-01 login success user=victim   ← forged entry
```

### ▸ Adjacent / downstream sinks (same primitive, other protocols)
- **Email header injection** — CR/LF in a name/subject/`From` that is placed
  into SMTP headers → inject `Bcc:`, extra `To:`, spoof headers, or add a body
  (spam relay, phishing). Cross-ref a dedicated `email-header-injection` skill.
- **Memcache / Redis injection** — CR/LF in a value serialized into a text
  protocol command (memcached `set`, RESP) → inject extra commands (cache
  poisoning, auth bypass). This is how the Python urllib CRLF→Redis chain works.
- **Request header injection / SSRF** — CR/LF in a value the server copies into
  an **outbound** request it makes on your behalf (webhook URL, proxy target,
  URL fetcher) → inject request headers or smuggle a second request to an
  internal service (`06`, cross-ref `ssrf` / `request-smuggling`).

---

## 3. Request context vs response context

| | Where CR/LF lands | Who parses the split | Result |
|--|-------------------|----------------------|--------|
| **Response context** | A header of the response *to you/the victim* | the victim's browser / a shared cache | cookie/redirect/CORS/CSP forge, split→XSS, cache poison |
| **Request context** | A header of a request the *server builds outbound* | an internal/backend service | SSRF, request smuggling, internal header injection |
| **Non-HTTP sink** | A log/mail/cache record | the log viewer / MTA / cache daemon | log forging, email injection, backend command injection |

The *detection* is the same (reflect a line break + marker), but **where you
look** for the effect differs: response context → raw response headers; request
context → the backend's behavior / an OOB callback; log/mail → the stored record
or the downstream consumer.

---

## 4. HTTP/1.1 vs HTTP/2 — why H2 largely kills classic CRLF ★

- **HTTP/1.x is text-based.** Header lines are delimited by `CRLF` *characters*.
  Inject those characters into a value and you create new lines — the entire
  basis of CRLF injection.
- **HTTP/2 (and HTTP/3) is binary/framed.** Each header is a length-prefixed
  field in a `HEADERS` frame (HPACK/QPACK); boundaries are explicit offsets, not
  delimiter bytes. A `\r\n` inside an HTTP/2 header **value is just data** — it
  carries no structural meaning, so classic end-to-end-H2 response splitting
  does not occur. RFC 9113 even forbids CR/LF/NUL in field values.
- **The downgrade re-opens it ★.** Most front ends speak H2 to the client but
  **downgrade to HTTP/1.1** toward the back end. When the front end re-serializes
  your H2 header value into an H1 text line, a `\r\n` you smuggled in the H2
  value becomes a **real line break** in the H1 request → *HTTP/2 request
  splitting / smuggling* (PortSwigger's "H2.CRLF" class). You inject the CR/LF in
  the binary H2 header value (Burp Inspector: `Shift+Return` to insert a newline
  into an H2 header), and the H1 back end splits on it.
- **Practical takeaway:** test classic CRLF on any plaintext HTTP/1.1 surface
  (legacy endpoints, internal services, redirect handlers). On an H2 edge, pivot
  to the H2→H1 downgrade vectors in the `request-smuggling` skill.

[PortSwigger — HTTP/2 request splitting via CRLF injection](https://portswigger.net/web-security/request-smuggling/advanced) ·
[Kettle — HTTP/2 whitepaper](https://portswigger.net/kb/papers/rfekn2Uv/HTTP2whitepaper.pdf)

---

## 5. Where CRLF occurs (quick inventory)

- Redirect handlers that reflect a URL/param into `Location` (`?url=`, `?next=`,
  `?returnUrl=`, `?redirect=`).
- Language/locale/currency features that set a cookie or custom header from a
  param (`?lang=`, `Set-Cookie: lang=…`).
- Custom/debug headers echoing input (`X-Original-URL`, `X-Forwarded-*`
  reflected back, request-id echoes).
- `Content-Disposition` filename reflections (downloads).
- OAuth/SSO redirect/callback params.
- Outbound-request builders: webhooks, URL fetchers, image proxies, PDF/HTML
  renderers, SSRF-prone integrations.
- Logs (access/app/audit), emails (contact/invite/reset), and backend text
  protocols (memcache/redis) fed from user input.

Full detection recipes per sink in `02-injection-points.md`.

> Cross-refs: split→XSS mechanics → `../xss`; cache poisoning via injected
> headers → `../web-cache`; `Location` injection ↔ `../open-redirect`;
> request-context CR/LF and H2 downgrade ↔ `../request-smuggling`; CORS ACAO
> forging ↔ `../cors`.
