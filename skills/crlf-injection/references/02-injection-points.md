# Injection Points & Sinks

Where to look, per sink, and how to confirm a CR/LF reaches it. For each: the
pattern that produces it, how to probe, and what a positive looks like in the
**raw** response. Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

> Universal probe: inject a line break plus a unique benign marker header and
> read raw response headers (`curl -is`, Burp Repeater → Headers view). A
> positive is the **marker header appearing as a real header line**.
> ```
> ?param=‹orig›%0d%0aX-Canary-zqxj9:%20pwn
> ```

---

## 1. Redirect `Location` (the #1 CRLF sink) ★

Redirect endpoints copy a user-supplied URL/path straight into the `Location`
response header. These overlap heavily with open-redirect sinks.

**Param names:** `url, next,返回, redirect, redirect_uri, return, returnUrl,
returnTo, continue, dest, destination, goto, out, to, r, u, link, target,
checkout_url, forward, rurl, callback, image_url`.

**Probe:**
```
GET /login?next=/dashboard%0d%0aX-Canary-zqxj9:1 HTTP/1.1
```
**Positive (raw):**
```
HTTP/1.1 302 Found
Location: /dashboard
X-Canary-zqxj9: 1          ← injected
```
⚑ Some stacks URL-encode the value *into* `Location` (killing the break) — check
whether `%0d%0a` is reflected literally (encoded, safe) or as a real break.
⚑ The `%23` (`#`) trick: appending `%23` can truncate/confuse the value so the
CR/LF lands before the fragment cut-off on picky parsers (`05`).

Cross-ref: `../open-redirect` (when the break is filtered but the host is still
attacker-controlled, you still have open redirect).

---

## 2. `Set-Cookie` / cookie-reflecting params ★

Language, theme, currency, AB-test, tracking, and "remember" features often set
a cookie from a param value.

**Probe:**
```
GET /setlang?lang=en%0d%0aSet-Cookie:%20sessionid=attackerforced HTTP/1.1
```
**Positive:** a second `Set-Cookie:` line with your value appears. Impact:
cookie injection → **session fixation**, overwrite security cookies, scope a
cookie to a parent domain (`04`).

---

## 3. Reflected-into-header parameters (generic)

Any value echoed into a response header: request-id echoes, `X-*-By`, pagination
links, `Content-Language`, `Content-Disposition` filename, `Refresh`, custom
API headers.

**Find them:** diff a param's value against every response header (not the
body). Burp → "Response → Headers" + grep; or:
```bash
for v in foo bar; do curl -is "https://‹t›/api?x=$v" | sed -n '1,/^\r$/p'; done
# look for the value appearing in ANY header line
```
Then inject `%0d%0aX-Canary-zqxj9:1` and confirm a new header line.

**Common reflecting headers:** `Content-Disposition` (download filename),
`Content-Language`, `Link`, `Refresh`, `X-Request-Id`, `X-Correlation-Id`,
vendor `X-*` headers, `Content-Type` charset segment.

---

## 4. Custom / debug / framework headers

- Framework debug headers reflecting route/locale.
- Reverse-proxy "pass-through" headers that echo `X-Forwarded-Host`,
  `X-Original-URL`, `X-Rewrite-URL` back into the response.
- CDN/WAF request-echo headers.
- GraphQL/REST gateways copying a client header into the response.

Probe each by setting the header *and* a query param variant, since the sink may
be either.

---

## 5. Server logs (blind sink)

CR/LF in anything logged verbatim: `User-Agent`, `Referer`, `X-Forwarded-For`,
username, search term, path, request body fields.

**Confirm (when you can read logs — lab/own box):** inject
`%0d%0a[INFO] forged line` and view the log. **In the field (blind):** you
usually can't read the log; instead plant a payload that fires in the log
*viewer* (stored XSS: `foo\r\n<script>…` rendered by a web log dashboard) or a
marker that a downstream parser mishandles. See `06` for chains.

⚑ JSON-structured logs are harder — a lone `\n` may be escaped on write. Test
raw `\n`, `\r`, and the `\u000a` JSON-escaped form.

---

## 6. Email / notification headers (blind sink)

Contact forms, invites, password resets, "share this", feedback — any field
placed into an SMTP header (`From`, `To`, `Subject`, `Reply-To`).

**Probe:** put `%0d%0aBcc:%20you@‹your-host›` (or `\r\nBcc:` in the raw field)
into name/subject and watch your own mailbox. Positive = you receive the mail /
a header you injected appears in full source. Cross-ref a dedicated
`email-header-injection` skill if present.

---

## 7. Outbound request headers (request-context, SSRF-adjacent)

Server-side URL fetchers, webhooks, image/PDF proxies, SSO metadata fetchers,
and "import from URL" features build an HTTP request from your input. CR/LF in a
URL or a forwarded value can inject request headers or a smuggled second request
toward an internal service.

**Probe:** supply a URL/host with `%0d%0a` (or `\r\n`) and an injected header;
confirm via an OOB callback that reflects received headers, or via differential
internal behavior. Classic enabler: a vulnerable HTTP client library (Python
urllib CVE-2019-9740/-9947, Go net/http host-header CVE-2023-29406) — see `05`.

Cross-ref: `../ssrf`, `../request-smuggling`.

---

## 8. Proxies, caches & load balancers

- A reverse proxy that forwards your CR/LF unmodified to an origin that splits.
- A shared cache that stores a split/forged response under a normal key →
  **cache poisoning** for all users (`04`, `../web-cache`).
- Mismatched CR/LF tolerance between front end and back end → the core of
  request smuggling (`../request-smuggling`).

---

## Transport positions to test (not just query params)

CR/LF can enter via any of these — test each where the app accepts it:

- **Query string** values (most common) and **path segments** (`/view/‹here›`).
- **POST body** form fields, JSON string values, multipart filenames.
- **Request headers** the app reflects/forwards (`Referer`, `User-Agent`,
  `X-Forwarded-*`, `Origin`, custom).
- **Cookies** the app echoes into a response header or log.
- **Path/filename** in uploads reflected into `Content-Disposition`.

> Map every candidate, then run the universal marker-header probe against each.
> A single reflected marker header is the whole ballgame — everything in `03`/
> `04` builds from it.
