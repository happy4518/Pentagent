# Methodology & Tooling

A repeatable end-to-end workflow for hunting XSS at scale, plus the tools that make
each step fast. Works for a single app or a wide bug-bounty scope.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or ZAP/Caido). Browse the whole app logged-in and
  logged-out; let proxy history build.
- **Crawl & collect params:** `katana`, `gau`, `waybackurls`, `hakrawler`,
  `paramspider`, Burp crawl. Extract params with `unfurl`, `qsreplace`.
- **Enumerate every input:** query params, POST bodies (form/JSON/XML/multipart),
  headers (`Referer`, `User-Agent`, `X-Forwarded-*`, `Origin`, custom), cookies, path
  segments, file uploads, WebSocket/SSE frames, and any `postMessage` channels.
- **Inventory sinks:** pull and beautify JS (`subjs`, `getJS`, source maps); grep for
  the DOM sink list (`06-dom-xss.md`).

### 2. Find reflections (reflected + stored + blind)
- Inject a **unique canary** (`zqxj<marker>`) into every parameter; grep all responses.
  Tools: `gf xss`, `qsreplace`, `kxss`/`Gxss` (reports reflected chars), `freq`.
- For **stored**, plant the canary then browse every surface that could render it
  (other users, moderation, admin, exports, emails). Keep a map of field → render
  locations.
- For **blind**, plant callback payloads in fields that reach internal tools
  (`10-exploitation-and-impact.md`) and watch your collaborator/hunter.

### 3. Classify context + learn the filter
- For each reflection, read the **raw** response and identify the context
  (`02-contexts-and-breakouts.md`).
- Probe metachars one at a time (`< > " ' \` / ( ) { } ;`) and record encoding. Tools:
  `kxss` tells you which of `"'<>()` reflect unencoded.

### 4. Break out + prove execution
- Pick the minimal breakout for the context (`02`), choose a vector (`03` §A/§B).
- If blocked, climb the bypass ladder (`04`), handle CSP (`05`), handle sanitizers
  (`07`).
- For DOM, use **DOM Invader** / breakpoints (`06`).

### 5. Weaponize + escalate impact
- Build the real exploit and state the highest demonstrated impact
  (`10-exploitation-and-impact.md`).

### 6. Document
- Minimal reproducible PoC, raw request/response, impact, remediation (`10` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater, Intruder, **DOM Invader** (embedded browser: auto source→
  sink + postMessage + prototype-pollution detection), Collaborator (blind/OAST),
  Turbo Intruder, match/replace for header injection.
- **Caido** — fast modern alternative; good automation workflows.
- **ZAP** — free; DOM XSS scanner, fuzzer.

### Automated XSS scanners
- **Dalfox** — fast CLI scanner; parameter analysis, blind mode (`-b`), custom
  payloads, DOM verification. `dalfox url 'https://t/?q=FUZZ' -b ‹your-host›`.
- **XSStrike** — context-aware payloads, WAF detection, fuzzing, DOM scan.
- **kxss / Gxss** — quickly flag parameters that reflect dangerous chars unencoded.
- **BXSS / XSS Hunter (xsshunter-express)** — blind-XSS callback management.
- **Nuclei** — templated checks for known reflected/DOM patterns and specific CVEs.
- **DOMDig / domxssscanner** — DOM-focused crawling.

### Recon / param discovery
- `katana`, `hakrawler`, `gospider` (crawl)
- `gau`, `waybackurls`, `urlfinder` (historical URLs)
- `paramspider`, `arjun`, `x8` (parameter brute/discovery)
- `gf` (pattern grep: `gf xss`), `qsreplace`, `unfurl`, `uro` (dedupe)
- `subjs`/`getJS` + `js-beautify` (JS extraction/review)

### Payload sources
- PortSwigger XSS cheat sheet (browser-specific tag/handler matrix).
- PayloadsAllTheThings, SecLists (`Fuzzing/XSS`, polyglots).
- jsfuck.com (no-alphanumeric), cspbypass.com (CSP gadgets).

### CSP / sanitizer helpers
- Google **CSP Evaluator** (policy weakness analysis).
- `DOMPurify` version fingerprint in console; known-CVE PoCs (`07`).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → extract params
   → canary-inject all params (qsreplace + kxss/Gxss)
   → bucket reflections by context
   → Dalfox/XSStrike the promising buckets (+ blind mode everywhere)
   → manual breakout on anything interesting
   → DOM Invader pass on JS-heavy apps
```

Example glue:
```bash
gau ‹domain› | uro | grep '=' | qsreplace '"><svg onload=print()>' \
  | while read u; do curl -sk "$u" | grep -q 'svg onload=print()' && echo "REFLECTED: $u"; done
# then verify/triage each hit manually — grep match ≠ execution.
```

**Blind everywhere:** append a blind-XSS beacon to headers (`User-Agent`, `Referer`,
`X-Forwarded-For`) and to free-text fields across the whole scope; let it marinate.

> ⚑ Automated "reflected" ≠ exploitable. A grep match or scanner hit still needs manual
> context classification and an execution proof before you report it. Keep all activity
> within the authorized scope and respect program rate limits / out-of-scope lists.
