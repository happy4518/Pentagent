# Methodology & Tooling

A repeatable end-to-end workflow for hunting CRLF at scale, plus the tools per
step. Works for one app or a wide bug-bounty scope. Legend: `‹…›` · `▸` · `⚑`.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and
  logged-out; build history.
- **Collect URLs/params:** `katana`, `gau`, `waybackurls`, `hakrawler`,
  `paramspider`, `arjun`. Dedup with `uro`.
- **Prioritize the high-yield sinks** (`02`): redirect handlers (`url,next,
  redirect,returnUrl,dest,goto,r,u,callback`), cookie-setting features
  (`lang,theme,currency`), and anything echoed into a response header.
- **Note the protocol:** is the surface HTTP/1.x (testable for classic CRLF) or
  H2 edge (pivot to H2→H1 downgrade, `../request-smuggling`)?

### 2. Find reflections into headers
- Inject the **marker-header probe** into every param/path/relevant header and
  grep the **raw response headers** (not the body) for the marker:
  ```bash
  cat urls.txt | qsreplace '%0d%0aX-Canary-zqxj9:1' \
    | while read u; do curl -is "$u" | grep -qi 'x-canary-zqxj9' && echo "HIT: $u"; done
  ```
- Also test path segments and POST/JSON/header positions a query sweep misses.

### 3. Confirm & classify
- For each hit, confirm the break is **raw**, not echoed as literal `%0d%0a`
  (`03` A3). Read raw bytes (`curl -is`, Burp Repeater headers view).
- Decide: single forged header (→ `04` cookie/redirect/CORS/CSP) vs full split
  (status line appears in body → `04` §7 / `06`).

### 4. Beat the filter
- If `%0d%0a` is blocked, climb the delimiter ladder (`05`): `%0a` → `%0d` →
  `%250d%250a` → unicode → `%u000d%u000a`, one at a time.
- Evade keyword signatures and try obs-fold / HPP / position changes (`05`).

### 5. Weaponize + escalate
- Build the highest safe impact (`06`): fixation / open redirect / CORS theft /
  split-XSS / cache poison / SSRF. Use your own host and test accounts.

### 6. Document
- Raw request + raw response showing the forged header/second status line;
  delimiter form + bypass used; impact; remediation (`06` checklist).

---

## Tools

### Dedicated CRLF scanners
- **crlfuzz** (Go) ★ — purpose-built CRLF scanner; single URL or list, injects
  CRLF into query/path/headers and checks whether the break appears in response
  headers; supports blind/OOB via collaborator. Typical focused pass over
  crawled URLs:
  ```bash
  crlfuzz -l urls.txt -o crlf-hits.txt
  echo https://‹t›/redir?url=x | crlfuzz -s
  ```
- **crlfmap** — parameterized-URL CRLF scanner with per-request delay and
  alerting.

### General scanners with CRLF checks
- **nuclei** — run the CRLF / header-injection templates
  (`-tags crlf,injection`); good for breadth, and easy to add a custom template
  that asserts a marker header in the response head.
  ```bash
  nuclei -l urls.txt -tags crlf -o nuclei-crlf.txt
  ```
- **Burp Suite** — Repeater (read raw headers), Intruder (payload ladder over
  one param), **Collaborator** (blind request-context/log/mail), match/replace,
  and the **HTTP Request Smuggler** / Inspector (`Shift+Return` to inject a
  newline into an **HTTP/2** header value for downgrade CRLF).
- **ZAP / Caido** — alternative proxies with fuzzing.

### Recon / param discovery / glue
- `katana`, `hakrawler`, `gospider` (crawl); `gau`, `waybackurls` (historical).
- `paramspider`, `arjun`, `x8` (param discovery).
- `qsreplace` (swap every param value with a payload), `uro` (dedup),
  `unfurl` (pull params/paths), `httpx` (probe live + grab headers).
- **gf** — pattern grep to pre-filter likely sinks. There's no canonical
  upstream `gf` CRLF pattern, so use `gf redirect`/`gf ssrf` to surface
  `url/next/dest/callback`-style params (the prime CRLF sinks), or drop a small
  custom `crlf.json` matching those param names.

### Payload sources
- PayloadsAllTheThings **CRLF Injection** folder (+ cujanovic CRLF-payloads list).
- HackTricks "CRLF (%0D%0A) Injection".
- OWASP CRLF Injection / CWE-93 / CWE-113.

---

## Scaling across a wide scope

```
subdomains → live hosts (httpx) → crawl + historical URLs → dedup (uro)
   → keep redirect/cookie/header-reflecting params (gf redirect/ssrf)
   → qsreplace marker-header payload → curl -is + grep raw headers
   → crlfuzz the survivors (+ blind/OOB everywhere)
   → climb the delimiter ladder on anything that reflects but is filtered
   → manual confirm (raw bytes) → weaponize the highest safe impact
```

Example glue:
```bash
gau ‹domain› | uro | gf redirect | qsreplace '%0d%0aX-Canary-zqxj9:1' \
  | while read u; do
      curl -sk -i "$u" | grep -qi '^x-canary-zqxj9:' && echo "CRLF-CONFIRMED: $u"
    done
# then verify each hit by hand — read the RAW response, confirm the break is not
# echoed as literal %0d%0a, and only then escalate.
```

**Blind everywhere:** append the marker/OOB payload to `User-Agent`, `Referer`,
`X-Forwarded-For`, and free-text fields across the scope for log/mail/request-
context sinks; watch your collaborator.

---

## Detection gotchas

- ⚑ A scanner "hit" where the value is reflected **URL-encoded** (`%0d%0a`
  literal) is a **false positive** — the server neutralized it. Confirm raw.
- ⚑ Grep the **response head only** (`sed -n '1,/^\r$/p'`); a marker string in
  the body is not header injection.
- ⚑ Current mainstream stacks reject CR/LF by default — spend time on custom
  header-building code, legacy/embedded servers, outbound client libs, and H2
  downgrades rather than hammering a hardened edge.
- ⚑ Respect program rate limits and out-of-scope lists; keep callbacks and
  redirect destinations on your own infrastructure.

> Automated "reflected" ≠ exploitable. Every hit needs manual raw-byte
> confirmation and an impact proof before you report it. Keep all activity
> within the authorized scope.
