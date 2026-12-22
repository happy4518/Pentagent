# Methodology & Tooling

A repeatable end-to-end workflow for hunting open redirects — single app or wide scope —
plus the tools that make each step fast. Legend: `‹…›` placeholder · `⚑` gotcha · `★`.

---

## End-to-end workflow

### 1. Map the redirect surface
- Proxy everything through **Burp** (or ZAP/Caido). Walk login, logout, SSO/OAuth, password
  reset, email-verify, click-out/interstitial, and language/region switch — **logged-in and
  logged-out**.
- Collect URLs & params: `katana`, `gau`, `waybackurls`, `hakrawler`, `paramspider`, Burp
  crawl. Extract params with `unfurl`, dedupe with `uro`.
- Pull the param-name wordlist from `02` and also brute params with `arjun`/`x8` on
  redirect-shaped endpoints (`/login`, `/logout`, `/sso`, `/out`, `/r`, `/redirect`).
- **Inventory DOM sinks:** beautify JS (`subjs`/`getJS` + `js-beautify`), grep for
  `location`, `location.href`, `location.assign`, `location.replace`, `window.location`,
  `document.location`, `window.open`, router `push`/`navigate`.

### 2. Find candidate redirects
- Pattern-filter historical URLs for redirect params: `gf redirect` (or `gf redirects`),
  then `uro | sort -u`.
- Canary-inject `https://‹HOST›` into every candidate param (`qsreplace`), fire, and grep
  for a **3xx + `Location: ‹HOST›`**, a `Refresh:` header, or a reflected `<meta>`/`<a href>`.
- For DOM, trace source→sink with **Burp DOM Invader**; test the payload in the **fragment**
  (`#`) too — server-blind sinks only read `location.hash`.

### 3. Classify & learn the validator
- Confirm the **sink type** (server 3xx / meta / href / DOM) and **transport** (query/POST/
  path/fragment) — dictates payload and impact.
- If a raw absolute URL is rejected, probe one bypass *family* at a time (`04`): `//‹HOST›`,
  then `trusted.com@‹HOST›`, then `trusted.com.‹HOST›`, then `‹HOST›/trusted.com`, then
  `‹HOST›#trusted.com`, then `/%2f‹HOST›`. The first that lands reveals the check's shape.

### 4. Bypass + confirm in a real browser
- Pick the matching permutation (`03`/`04`/`06`), fire, and verify the **final navigated
  origin** is ‹HOST› — not just a 200/302 or a reflection.
- JS/markup sink? Test `javascript:`/`data:` (`03` §F) for **XSS** escalation.

### 5. Chain for severity
- Reach for OAuth `redirect_uri`, SSRF-fetcher-follows-redirect, reset/verify/2FA link,
  CSP/allowlist pivot, or cache poisoning (`05`). Demonstrate a **closed loop** where you
  can (token replayed as victim, metadata reached) — that's what moves severity.

### 6. Document
- Minimal URL/request, browser final-origin proof, bypass family used, highest demonstrated
  chain, affected flow, severity framing, remediation (`05` checklist).

---

## Tools

### Dedicated open-redirect scanners
- **Oralyzer** (`r0075h3ll`/`0xNanda`) — Python scanner for open redirection; also probes
  **CRLF** injection (`-crlf`) and can harvest params. `python3 oralyzer.py -u 'https://t/?url=FUZZ'`.
- **OpenRedireX** (`devanshbatham`) — async fuzzer focused on open redirects; feed a URL
  list on stdin with a custom payload file. `cat urls | openredirex -p payloads.txt -k FUZZ`.
- **Nuclei** — `-t http/vulnerabilities/.../open-redirect` and custom templates matching
  `Location`. Good for templated/known patterns at scale.
- **ffuf** — confirm hits by matching the `Location` header:
  `ffuf -w payloads.txt -u 'https://t/redirect?url=FUZZ' -mr 'Location: https://‹HOST›'`.

### Proxies / manual / DOM
- **Burp Suite** — Repeater/Intruder for the payload grid, **DOM Invader** (auto source→
  sink in the embedded browser), Collaborator as the ‹HOST› redirect destination, match/
  replace for `Host`/`X-Forwarded-Host` tests.
- **Caido** — fast modern alternative; good automation.
- **PortSwigger URL-validation-bypass cheat sheet** — interactive generator for parser-
  discrepancy payloads (the IP-format, slash, and normalization permutations).

### Recon / param discovery / glue
- `katana`, `hakrawler`, `gospider` (crawl) · `gau`, `waybackurls` (historical URLs).
- `gf` (`gf redirect`), `qsreplace`, `unfurl`, `uro` (filter/replace/dedupe).
- `arjun`, `x8` (param discovery) · `subjs`/`getJS` + `js-beautify` (DOM sink review).

### Payload sources
- PayloadsAllTheThings → *Open Redirect* · the Diverto filter-bypass catalog · PortSwigger
  Web Security Academy (DOM open-redirection labs) · the `06` cheatsheet in this skill.

---

## Wide-scope glue

```bash
# 1. collect → filter redirect params → dedupe
gau ‹domain› | gf redirect | uro | sort -u > candidates.txt

# 2. canary-inject your host and grep for a reflected Location
cat candidates.txt | qsreplace 'https://‹HOST›/' \
  | while read u; do
      loc=$(curl -sk -o /dev/null -D - "$u" | grep -i '^location:')
      echo "$loc" | grep -qi '‹HOST›' && echo "REDIRECT: $u -> $loc"
    done

# 3. feed survivors to the dedicated scanners
cat candidates.txt | qsreplace FUZZ | openredirex -p payloads.txt -k FUZZ
python3 oralyzer.py -u 'https://‹TARGET›/?url=FUZZ'
```

**Blind/DOM note:** the grep pipeline catches only **server-side** `Location` redirects. For
**DOM** sinks (incl. fragment-sourced), you need a headless browser (DOM Invader / Puppeteer
/ `nuclei -headless`) because the redirect happens in JS and never shows in a raw response.

> ⚑ A scanner "hit" or a reflected `Location` is **not** proof. Always re-confirm the
> browser's *final origin* is your host, and that the browser doesn't re-resolve the URL
> back to the trusted host. Keep the redirect destination on your own collaborator host,
> stay in scope, and respect program rate limits.
