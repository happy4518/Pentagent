# Methodology & Tooling

A repeatable workflow for finding CORS misconfigurations across one app or a wide
bug-bounty scope, plus the tools that make each step fast. Legend: `‹…›` placeholder ·
`⚑` gotcha · `★` high-signal.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse the app logged-in; let proxy
  history fill. CORS lives on **data APIs**, not HTML pages — focus on `/api/*`, `.json`
  endpoints, GraphQL, XHR/`fetch` calls the SPA makes.
- Harvest endpoints: `katana`, `gau`, `waybackurls`, `hakrawler`, and the app's own JS
  (`subjs`/`getJS` + `js-beautify`) — the front-end source lists the exact API URLs and
  which ones it calls with `credentials:'include'`.
- Note every endpoint that returns **secrets** (account details, API keys, tokens, PII,
  CSRF tokens) — those are the ones worth a CORS read.

### 2. Probe each endpoint with an `Origin`
- ★ **Always add an `Origin` header** — many servers emit CORS headers only when one is
  present, so baseline traffic hides the bug.
- First pass: `Origin: https://evil.example`. Grep responses for
  `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.
- Classify the hit with `02-misconfiguration-types.md`:
  reflection / null / wildcard / fixed-trusted.

### 3. If not reflected, attack the allowlist
- Walk the **origin test list** (`06`) one variant at a time (prefix, suffix, substring,
  unescaped-dot, trailing-dot, `@`, special-char, scheme, port). First to come back in
  ACAO is your origin.
- Grey-box? Read the CORS code / middleware config and jump straight to the matching
  `04` §S/§R flaw.

### 4. Confirm credentials + build the PoC
- Confirm `ACAC:true` **in a real browser** (rule out the `*`+creds false positive).
- Build the `fetch`/iframe PoC (`06`), serve it from the accepted origin (your domain,
  a `null` context, or a wildcard-DNS look-alike host with TLS), open as the victim.

### 5. Escalate impact
- Read secrets/keys/PII → CSRF token → state change → ATO; or pivot internal
  (`05-exploitation-and-impact.md`). State the highest demonstrated rung.

### 6. Document
- Raw request/response with headers, the accepted origin + why it passes, browser if
  browser-specific, runnable PoC, masked data read, remediation (`05` checklist).

---

## Tools

### Dedicated CORS scanners
- **Corsy** (python) — tests an endpoint/list for the common misconfigs (reflection,
  `null`, prefix/suffix, unescaped-dot, `http` trust, wildcard, `ACAC` with reflection).
  `python3 corsy.py -u https://api.target.com/me -headers "Cookie: session=‹s›"` or
  `-i urls.txt`. Good first-pass triage.
- **CORScanner** (python) — fast multi-process scanner; `cors_scan.py -u ‹url›` / `-i
  list.txt`; flags reflected origin, null, wildcard, `*.` subdomain reflection.
- **CorsMe** (Go) — origin-reflection scanner built for bug-bounty scale; feed it a list
  of live hosts/URLs (`cat urls.txt | corsme`).
- ⚑ Scanners report what the *server says*; a flagged "vulnerable" still needs a
  real-browser read proof before you claim authenticated theft.

### Proxies / manual
- **Burp Suite** — Repeater (set `Origin`, watch ACAO), **Intruder** (fuzz `Origin` with
  the `06` test list), match/replace to inject `Origin` on all traffic, and the
  **CORS**/misc-headers checks in the active scanner. Collaborator for the exfil host.
- **Caido** — fast modern proxy; good for scripted origin replay.
- **Nuclei** — `-t http/misconfiguration/cors-misconfig.yaml` for templated reflection/
  null/wildcard checks across a scope.

### Delivery / infra
- **Wildcard DNS** (`*.evil.com` → your IP) via any registrar (GoDaddy/Cloudflare) so all
  look-alike origins resolve to you.
- **TLS for https origins** — `caddy` (automatic HTTPS) or **ngrok**/cloudflared for a
  quick public `https://` origin; required because the PoC origin must match the target's
  scheme for credentialed reads.
- **Collaborator / OAST** — Burp Collaborator, `interactsh`, or your own logging endpoint
  for exfil and for OOB confirmation.
- **Singularity of Origin** (NCCGroup) / `rebind` — automate DNS rebinding for
  internal-service reads (`05` §3).
- **Safari / Safari Technology Preview** — keep one available; several special-character
  origin bypasses (`04` §C) only fire in Safari.

### Origin fuzz lists
- The `06` origin test list (prefix/suffix/substring/unescaped-dot/trailing-dot/`@`/
  special-char/scheme/port/IDN/null).
- PayloadsAllTheThings → *CORS Misconfiguration* and SecLists for origin wordlists.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs + JS endpoints
   → keep endpoints that return secrets / are called with credentials
   → inject Origin: https://evil.example on all (match/replace or corsme/Corsy)
   → bucket: reflected | null | wildcard | fixed-trusted
   → on fixed-trusted: replay the origin test list (prefix/suffix/dot/@/special)
   → confirm ACAC:true in a browser → PoC from the accepted origin → escalate
```

Example glue (triage only — verify each hit manually):
```bash
cat live-urls.txt | while read u; do
  r=$(curl -s -D- -o/dev/null -H 'Origin: https://evil.example' "$u")
  echo "$r" | grep -qi 'access-control-allow-origin: https://evil.example' && \
    echo "REFLECTS: $u  creds=$(echo "$r" | grep -ci 'allow-credentials: true')"
done
```

**Don't forget the allowlist chain:** when the allowlist is airtight, pivot — look for
**XSS on any trusted subdomain**, a **dangling-DNS subdomain takeover**, a trusted
**partner/dev** origin, or **DNS rebinding** for internal hosts (`03` §E/§F). A perfect
CORS policy still falls to a trusted origin you can occupy.

> ⚑ An automated "CORS vulnerable" flag is a lead, not a report. Confirm the credentialed
> read in a real browser, demonstrate on your own test account, exfiltrate only to your
> own host, and respect program scope / rate limits / out-of-scope lists. Internal-network
> and DNS-rebinding tests can hit things you didn't intend — keep them scoped.

---

### Sources
- [Corsy (s0md3v)](https://github.com/s0md3v/Corsy) · [CORScanner (chenjj)](https://github.com/chenjj/CORScanner) · [CorsMe (Shivangx01b)](https://github.com/Shivangx01b/CorsMe)
- [PortSwigger — CORS (testing workflow)](https://portswigger.net/web-security/cors)
- [PayloadsAllTheThings — CORS Misconfiguration](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CORS%20Misconfiguration)
- [NCCGroup — Singularity of Origin](https://github.com/nccgroup/singularity) · [OWASP — CORS Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html)
