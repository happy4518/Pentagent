# Fundamentals: The Desync Model

Everything in this skill rests on one fact: **HTTP/1.1 streams requests back-to-back on a
single connection with no delimiter between them.** Where one request ends and the next
begins is decided purely by length metadata. When two servers on the path compute that
length differently, you get a desync. Foundation reading: PortSwigger's
[HTTP Desync Attacks: Request Smuggling Reborn](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)
(Kettle, 2019) and the
[Web Security Academy request-smuggling topic](https://portswigger.net/web-security/request-smuggling).

---

## 1. Why connection reuse is the precondition

Front-ends (CDN, load balancer, reverse proxy, WAF) terminate the client connection and
forward requests to a back-end (origin / app server). For performance they **reuse** one
back-end TCP/TLS connection for many client requests — often from *different* users.

```
client A ─┐
client B ─┼─▶  FRONT-END  ──one pooled connection──▶  BACK-END
client C ─┘        (multiplexes everyone onto shared upstream sockets)
```

If the front-end miscounts where request A ends, the leftover bytes sit at the front of
the back-end's receive buffer and become the **prefix** of whatever request the front-end
forwards next — which may be client B's. That is the entire attack. No reuse (connection
closed after each request, `Connection: close` enforced upstream) → no classic
front-end/back-end desync, though **client-side desync** and **request tunnelling** (`05`)
can still apply.

---

## 2. The four length signals

An HTTP/1.1 message body length can be asserted four ways. A desync is any case where the
FE and BE pick different ones:

| Signal | Meaning | Set by |
|--------|---------|--------|
| **CL** | `Content-Length: N` — body is exactly N bytes | header |
| **TE** | `Transfer-Encoding: chunked` — body is a series of hex-sized chunks ending in `0\r\n\r\n` | header |
| **0** | implicit zero — no body (GET-style, or CL stripped) | absence |
| **H2** | HTTP/2's intrinsic frame length — authoritative, no CL/TE needed | protocol |

Per [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112), if **both** CL and TE are present,
TE wins and CL must be ignored; a server that does otherwise is desyncable. The 2025
[HTTP/1.1 Must Die](https://portswigger.net/research/http1-must-die) paper frames every
modern class as a disagreement among these four signals (CL, TE, 0, H2).

---

## 3. Chunked transfer-encoding (you must read chunks fluently)

Chunked bodies are the raw material of TE-based smuggling:

```
Transfer-Encoding: chunked\r\n
\r\n
7\r\n          <- next chunk is 0x7 = 7 bytes
Mozilla\r\n    <- the 7 bytes, then CRLF
0\r\n          <- zero-size chunk = end of body
\r\n           <- trailing CRLF terminates the message
```

⚑ Each chunk is `<hex-size>[CRLF]<data>[CRLF]`. The message ends at the **`0`-size
chunk** followed by `CRLF`. Anything you place *after* `0\r\n\r\n` is, to a TE parser, the
start of the next request. A CL parser that ignores TE instead counts `Content-Length`
bytes from the start of the body and ends somewhere else entirely. That gap is the smuggle.

⚑ Chunk size is **hexadecimal**: `b` means 11 bytes, not "b". Off-by-one on chunk size or
a missing CRLF is the #1 reason a hand-built payload "doesn't work".

---

## 4. The classic classes

Name = `‹what the front-end honors›.‹what the back-end honors›`.

### CL.TE — front-end uses Content-Length, back-end uses Transfer-Encoding
```
POST / HTTP/1.1\r\n
Host: ‹TARGET›\r\n
Content-Length: 6\r\n
Transfer-Encoding: chunked\r\n
\r\n
0\r\n
\r\n
G
```
FE sees `Content-Length: 6` → forwards 6 bytes of body (`0\r\n\r\nG`). BE honors TE →
reads the `0`-chunk, considers the request **finished at `0\r\n\r\n`**, and treats the
leftover `G` as the first byte of the next request. The next request on that connection
gets prefixed with `G`, e.g. `GPOST / HTTP/1.1...` → 404/400, confirming the desync.

### TE.CL — front-end uses Transfer-Encoding, back-end uses Content-Length
```
POST / HTTP/1.1\r\n
Host: ‹TARGET›\r\n
Content-Length: 4\r\n
Transfer-Encoding: chunked\r\n
\r\n
5c\r\n
GPOST / HTTP/1.1\r\n
Host: ‹TARGET›\r\n
Content-Type: application/x-www-form-urlencoded\r\n
Content-Length: 15\r\n
\r\n
x=1\r\n
0\r\n
\r\n
```
FE honors TE → reads chunk `5c` (0x5c = 92 bytes) then the `0`-chunk, request ends. BE
honors `Content-Length: 4` → consumes only `5c\r\n` (4 bytes) and treats the rest
(`GPOST...`) as a new request. ⚑ Build the `5c` size to exactly cover the smuggled
request up to `0\r\n\r\n`; recount on every edit.

### TE.TE — both honor Transfer-Encoding, but one can be *tricked* into not
Both servers support TE, so you must **obfuscate** the `Transfer-Encoding` header so that
exactly one of them fails to recognize it and falls back to CL (or zero). The obfuscation
*is* the technique — see the full matrix in `07-waf-and-obfuscation.md` and §B of the
catalog. Example (space before colon so only the lenient parser accepts it):
```
Transfer-Encoding: chunked\r\n
Transfer-Encoding : chunked\r\n     <- one server ignores this "invalid" header
```

---

## 5. The modern classes (full detail in `05`)

- **CL.0** — FE uses CL, BE ignores the body entirely (treats it as zero-length), so the
  body you send becomes the next request. Needs an endpoint where the BE doesn't read the
  body (static files, redirects, error paths). No TE needed → dodges TE-focused WAFs.
- **0.CL** — FE treats the request as zero-length (no body), BE reads a `Content-Length`
  body. Causes a deadlock unless you have an **early-response gadget** (`05`); converted to
  CL.0 via **double-desync**.
- **TE.0** — FE honors TE, BE treats body as zero (2024, Bugcrowd; Google Cloud LB over
  HTTP/1.1). Like CL.0 but driven by chunked.
- **CL.CL / duplicate CL** — two `Content-Length` headers with different values; FE and BE
  pick different ones.
- **H2.CL / H2.TE / H2.0** — HTTP/2 front-end downgrades to HTTP/1.1 upstream; the
  injected CL/TE desyncs the downgraded request (`04`).

---

## 6. Front-end vs back-end: who's who

Attribute every response to a server so you can name the class:
- **Banner / `Server` header / error-page style** differs between FE and BE.
- **Behavioral tells:** the FE often adds headers (`X-Forwarded-For`, `Via`, `X-Request-ID`,
  CDN headers); the BE's app routes and 404s differ.
- A smuggled prefix that only changes the *second* request's response (not the first)
  tells you the BE mis-parsed. A change to the *first* response tells you the FE did.

---

## 7. What makes a target smuggleable (quick checklist)

- A front-end that forwards over **reused** upstream connections (keep-alive).
- A parsing discrepancy you can force on CL / TE / 0 / H2.
- The ability to send **byte-exact** requests (raw socket / Burp with CL auto-update off /
  Turbo Intruder). Browsers can't normally do this for *server-side* desync — which is
  exactly why **client-side desync** (`05`) matters: it uses the victim's own browser.

> Next: `02-detection.md` to confirm a discrepancy **safely** before you smuggle anything
> that could touch another user.
