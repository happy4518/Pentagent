---
name: crlf-injection
description: >-
  Deep reference for finding and exploiting CRLF injection in web apps during
  authorized testing. Covers the carriage-return/line-feed primitive and every
  variant it unlocks: HTTP response splitting, HTTP header injection (arbitrary
  headers, Set-Cookie/cookie injection + session fixation, Location/open
  redirect, CORS ACAO injection, CSP strip/weaken), response-splitting→reflected
  XSS, web-cache poisoning via injected cache headers, CRLF in outbound request
  headers (SSRF/smuggling adjacency), and log injection/forging. Includes every
  injection context (reflected header params, redirects, custom/debug headers,
  logs, mail, memcache/redis), a catalog of 55+ techniques, encoding/WAF bypass
  (%0d%0a, lone %0a/%0d, double-encode %250d%250a, unicode %E5%98%8A%E5%98%8D,
  %23 fragment, header folding), framework/CVE notes (Node, Python, Go, Twisted,
  nginx, Jetty/Netty), why HTTP/2 binary framing largely kills classic CRLF,
  payload libraries, tooling (crlfuzz, nuclei, gf, Burp), and impact escalation
  with a reporting checklist. Use for CRLF/response-splitting/header-injection
  hunting, payload crafting, filter bypass, triage, and writeups on in-scope /
  lab / CTF targets.
---

# CRLF Injection

> **Authorization.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab,
> CTF). Use your own callback host; keep PoCs scoped and non-destructive.

CRLF injection is the injection of a carriage return (`\r`, `%0d`, CR) and/or
line feed (`\n`, `%0a`, LF) into a context where those bytes are **structural
delimiters**. In HTTP/1.x a bare `CRLF` ends one header line and `CRLFCRLF`
ends the header block and starts the body. So when untrusted input is written
into a response header value (or a log line, an email header, a backend
protocol frame) **without stripping CR/LF**, you can forge new headers, split
the response in two, or forge entire log/protocol records. The bug is always
the same shape: **untrusted input reaches a line-delimited sink without CR/LF
neutralization.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find reflected CR/LF in a **response header** (redirect `Location`,
  `Set-Cookie`, language/debug/custom headers),
- forge arbitrary headers → **cookie injection / session fixation**, **open
  redirect**, **CORS (ACAO) injection**, **CSP strip**,
- escalate a full **HTTP response split** into **reflected XSS** or
  **cache poisoning**,
- inject CR/LF into **outbound** request headers the server builds (SSRF /
  smuggling adjacency),
- forge or poison **log** lines, **email** headers, or **memcache/redis** frames,
- bypass a filter that strips one newline form but not another,
- turn a reflected `%0d%0a` into report-grade **impact**.

## The one mental model

```
INPUT  →  [transport: URL path/param · body · header · cookie]
       →  [server writes it into a LINE-DELIMITED sink]
       →  SINK  (HTTP response header | HTTP request header built by server
                 | log file | email (SMTP) header | memcache/redis command)
       →  PARSER splits on CR / LF / CRLF  →  forged header / split message / forged record
```

Your job: *does the sink preserve `\r` and/or `\n`, and does the downstream
parser treat them as a delimiter?* A value that is inert in an HTML text node
is lethal the moment it lands un-neutralized in a `Location:` header. **The
delimiter is everything** — and different parsers accept different delimiters
(full `CRLF`, lone `LF`, lone `CR`, folded continuation), which is the whole
bypass game.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | CR vs LF semantics, response splitting vs header injection vs log injection, request vs response context, HTTP/1.1 vs HTTP/2 (why H2 largely kills classic CRLF), where it occurs |
| `references/02-injection-points.md` | Every sink: redirect `Location`, `Set-Cookie`, custom/debug headers, reflected params, logs, mail, proxies — how to find each |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-response-splitting-and-header-injection.md` | Arbitrary headers, Set-Cookie (fixation), Location, CORS ACAO, CSP strip, cache-control injection, full split→XSS, Content-Length games, duplicate headers |
| `references/05-encoding-and-waf-bypass.md` | `%0d%0a`, lone `%0a`/`%0d`, double-encode, unicode/overlong, `%23` fragment, folding, charset; framework/CVE notes (Node, Python, Go, Twisted, nginx, Jetty/Netty) |
| `references/06-exploitation-and-impact.md` | Split-XSS, cache poisoning, cookie/session fixation, open redirect, CORS/CSP, SSRF via smuggled headers, log forging→chains, reporting checklist + severity |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library |
| `references/08-methodology-and-tools.md` | Detection workflow + tooling (crlfuzz, nuclei, gf, Burp, qsreplace) |

## Fast triage decision tree

1. **Is the protocol HTTP/1.x end-to-end, or HTTP/2?** Classic CRLF needs a
   text-based HTTP/1 hop that re-serializes your bytes. Over a pure H2 path the
   binary framing makes CR/LF non-structural — but an **H2→H1 downgrade** front
   end re-opens it (`01`, `request-smuggling`).
2. **Does my CR/LF reach a header?** Pick a param/path segment that is echoed
   into a response header (language cookie, redirect target, debug header). Send
   a canary line break + a benign marker header:
   `?x=val%0d%0aX-Canary-zqxj9:1`. Read the **raw** response headers (Burp, `curl
   -is`), not the rendered page.
   - Marker header appears → **header injection** confirmed → go to `04`.
   - Two full responses appear (status line in the body) → **response splitting**
     → go to `04`/`06` (split→XSS, cache).
   - Nothing in HTTP but it lands in a log/mail/cache key → **log/second-order**
     (`02`, `06`).
3. **Which delimiter form survives?** The filter may strip full `CRLF` but pass
   lone `%0a`, or decode once but not twice. Probe `%0d%0a`, then `%0a`, then
   `%0d`, then `%250d%250a`, then unicode `%E5%98%8A%E5%98%8D` one at a time
   (`05`).
4. **Minimal forged header → then weaponize.** Prove one injected header, then
   build the real exploit (cookie/redirect/CORS/CSP/cache/XSS) and escalate.

## Core principles that save requests

- **Read raw headers, never the rendered page.** A forged `Set-Cookie` or
  `Location` is invisible in the DOM; it lives in the response head.
- **Probe one delimiter form at a time** (`%0d%0a` → `%0a` → `%0d` → double →
  unicode). Firing a full payload teaches you nothing when it's blocked.
- **A lone `%0a` often works where `%0d%0a` is filtered** — many stacks and the
  HTTP spec's lenient parsers accept bare LF as a line terminator.
- **Header injection ≠ response split.** Injecting one header (CORS/cookie/
  redirect) is already high-impact; you don't always need the full `CRLFCRLF`
  body split. Reach for the split only when you want body control (XSS/phish).
- **CRLF nullifies output filters downstream.** A forged `Content-Length`/chunk
  lets you place an attacker body even where HTML is normally encoded.
- **Blind ≠ dead.** CR/LF into logs, mail, or an outbound request header is
  exploitable without any visible reflection (`06`).

## Impact ladder (what to aim for in a report)

reflected `%0d%0a` (info) → **inject one header** (cookie/redirect/CORS/CSP) →
**session fixation / open redirect / CORS data theft / CSP strip** → **full
response split → reflected XSS** → **web-cache poisoning** (persist the split to
every user) → if CR/LF is in an **outbound** request the server makes: **SSRF /
request smuggling** → in logs/mail: **log forging / spoofed records / phishing /
downstream log-parser RCE chains**. Always state the *highest demonstrated* rung.

> Keep payloads scoped: your own collaborator host for redirects/CORS, a benign
> marker header to prove injection, `print()`/`document.domain` (not noisy
> exfil) for split-XSS, and your own test accounts for session fixation. Don't
> poison a shared production cache beyond a single, self-targeted, quickly-
> expiring PoC key.
