# Methodology & Tooling

A repeatable workflow for finding SSI/ESI injection at scale, plus the tools and references
that make each step fast. Works for one app or a wide bug-bounty scope. Legend: `‹…›`
placeholder · `⚑` gotcha.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and logged-out; let
  proxy history build.
- **Flag the tiers.** Note every response that is (a) `.shtml`/`.shtm`/`.stm` or
  `Server: Apache`/`LiteSpeed` → SSI candidate; (b) carries `Surrogate-Control`,
  `X-Cache`/`Age`, `Via: ...(varnish|squid|ApacheTrafficServer)`, `Fastly-*`, `X-Akamai-*`
  → ESI/surrogate candidate.
- **Enumerate inputs** that reflect into a page body: query params, POST bodies, path
  segments, and especially **headers** (`User-Agent`, `Referer`, `X-Forwarded-*`, `Origin`)
  and **stored fields** (name, company, comments, tickets) that render on other pages.
- Crawl + historical URLs: `katana`, `gau`, `waybackurls`, `hakrawler`; params with
  `paramspider`, `arjun`, `x8`.

### 2. Confirm reflection, then interpretation
- Inject a unique **canary** into every input; grep the **raw** response for it.
- For each reflection, send the **non-destructive** confirm for the tier:
  - SSI: `<!--#echo var="DATE_LOCAL"-->` → date appears.
  - ESI: `<esi:remove>‹CANARY›</esi:remove>` (marker vanishes) / `x<!--esi-->y` → `xy`.
- ⚑ Interpretation (tag consumed / collaborator hit), **not** reflection (literal echoed), is
  the finding. Read raw bodies.

### 3. Fingerprint the engine
- Headers (`Via`/CDN) + capability probes (`vars`? cookie-readable? XSLT?) → name the engine
  and pull its row from the `04` matrix.
- For ESI, a **collaborator include** both confirms and gives you SSRF in one shot. Use a
  unique sub-label per injection point so a hit identifies the exact parameter.

### 4. Minimal breakout → weaponize
- SSI: `echo`/`include` for read/leak; `exec cmd` only if authorized (lab) for RCE.
- ESI: `include` → SSRF; `vars` → XSS/exfil; `inline` → cache overwrite; `dca=xslt` → XXE/RCE.
- Blocked? climb the bypass ladder (`05` §5): casing, splitting across reflections, comment
  smuggling, encoding, CRLF-forced `Surrogate-Control`, open-redirect for host allowlists.

### 5. Escalate impact + document
- Highest demonstrated rung with a minimal, scoped PoC (`06` ladders + checklist).

---

## Tools

### Proxies / manual (primary)
- **Burp Suite** — Repeater (hand-craft directives), Intruder (spray canary + probes),
  **Collaborator** (ESI include SSRF/blind confirm — the key tool here), match/replace to
  inject payloads into headers across the scope, Comparer (raw-response diff for
  interpreted-vs-reflected).
  - A Burp MCP is available in this environment — drive Repeater/Collaborator through it for
    scoped, authorized probing.
- **Caido / ZAP** — equivalent manual workflow; ZAP has a fuzzer for canary spraying.

### OAST / callback
- **Burp Collaborator**, **interactsh** (`interactsh-client`), self-hosted DNS/HTTP logger.
  The include callback *is* the proof for blind ESI — always have one listening.

### Automated / templated
- **nuclei** — community templates exist for ESI detection (`<!--esi-->`/`esi:include`
  reflection) and SSI (`<!--#echo-->`); run across the scope, then verify each hit manually.
- **tplmap** — primarily SSTI, but its include/engine probing is adaptable; still verify.
- **Dalfox / XSS tooling** — useful once ESI yields an XSS sink to weaponize.
- Custom `curl`/`ffuf` sweeps injecting the canary confirm into params **and headers**.

### Detection rules / defense reference
- **OWASP ModSecurity Core Rule Set (CRS)** — ships ESI-injection detection (ESI is XML-based);
  read its rules to understand what you must evade and to recommend in remediation.
- **Akamai `detect_injection`** — vendor guard to cite and to test evasion against.

### Payload / research sources (cite inline in writeups)
- **W3C ESI 1.0 Language Specification** — the authoritative tag/variable list.
- **GoSecure — "Beyond XSS: Edge Side Include Injection"** (Louis Dion-Marcil, 2018; DEF CON
  26 / the capability matrix): gosecure.ai research + slides.
- **Apache `mod_include`** docs (SSI directives, `echo` encoding, `ap_expr`) and the Apache
  SSI howto.
- **HackTricks** — "Server Side Inclusion/Edge Side Inclusion Injection" (mirror if 402).
- **PayloadsAllTheThings** — Server Side Include Injection / ESI sections.
- **Tempest SideChannel** — "Understanding the Edge-Side Include injection vulnerability"
  (engine behaviors, CVEs, HackerOne ATO case).
- **Vendor docs** — Varnish `vmod_esi`/`esi` level, Squid ESI, Akamai ESI developer guide,
  Fastly ESI/VCL, Oracle Web Cache ESI, Apache Traffic Server `esi` plugin.
- **CVEs** — CVE-2019-2438 (Oracle Web Cache SSRF), CVE-2018-1000024 / CVE-2018-1000027
  (Squid ESI DoS).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → inputs (params AND headers)
   → tag responses by tier (.shtml/Server → SSI ; Surrogate/Via/CDN → ESI)
   → spray NON-destructive confirms:
        SSI:  <!--#echo var="DATE_LOCAL"-->
        ESI:  <esi:remove>CANARY</esi:remove> + <esi:include src=http://UNIQ.COLLAB/>
   → watch collaborator for include hits (names the exact vuln input)
   → fingerprint engine on each hit → pull capabilities from 04 matrix
   → manually weaponize the best (SSRF/XSS/cookie/RCE) + check cacheability for persistence
```

**Header channel ★:** set the SSI/ESI confirm in `User-Agent`/`Referer`/`X-Forwarded-Host`
across the whole scope via Burp match/replace — header-sourced reflections into server-parsed
or cached pages are common and frequently dodge request-body WAF rules.

> ⚑ A scanner/grep "reflected" hit is **not** a finding. Confirm the processor *executed* the
> directive (output substitution / comment vanish / collaborator callback), identify tier +
> engine, and demonstrate scoped impact before reporting. Stay within authorized scope, use
> your own callback host, respect rate limits and out-of-scope lists, and keep `exec cmd` /
> XSLT-RCE lab-only unless command execution is explicitly in scope.
