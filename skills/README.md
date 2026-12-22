# Web Vulnerability Skills Library

A deep, hands-on knowledge base for authorized web application security testing
(bug bounty, pentest engagements, CTF, security research). One **loadable skill per
vulnerability class**. PortSwigger Web Security Academy is the foundation; each skill
goes *beyond* it with advanced techniques pulled from research blogs, CVEs,
conference talks, and real-world bug bounty writeups.

> **Authorization first.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug bounty program, deliberately
> vulnerable lab, CTF). Active probing of a target you are not authorized to test is
> out of bounds. See the handler's own notes on gated environments.

---

## How each skill is organized

```
skills/
  README.md                 <- you are here (index + shared methodology)
  xss/
    SKILL.md                <- overview, when-to-use, technique index, methodology
    references/
      01-types-and-variants.md
      02-contexts-and-breakouts.md
      03-techniques-catalog.md       <- the enumerated technique catalog (50+)
      04-waf-and-filter-bypass.md
      05-csp-bypass.md
      06-dom-xss.md
      07-mxss-and-sanitizer-bypass.md
      08-framework-specific.md
      09-polyglots-and-payloads.md
      10-exploitation-and-impact.md
      11-methodology-and-tools.md
  ssrf/
    SKILL.md ...
  ...
```

Every skill's `SKILL.md` carries YAML frontmatter (`name`, `description`) so it loads
as a Claude Code skill. Drop/symlink the folder into `~/.claude/skills/` (or a
project's `.claude/skills/`) to have it trigger by name, or just read the markdown
directly.

Each vulnerability skill guarantees:
- **All variants/types** (e.g. reflected / stored / DOM / blind / mutation for XSS).
- **Every injection context** and how to break out of it.
- **A numbered technique catalog of 50+ distinct techniques** (more where the class
  supports it).
- **WAF / filter / defense bypasses.**
- **Exploitation & impact escalation** (how to turn a PoC into something that scores).
- **Methodology + tooling** for hunting it at scale.

---

## Roadmap (build order)

Status: ✅ done · 🚧 in progress · ⬜ planned

| # | Skill | Class | Status |
|---|-------|-------|--------|
| 1 | `xss` | Cross-Site Scripting | ✅ 80 |
| 2 | `sqli` | SQL Injection | ✅ 70 |
| 3 | `ssrf` | Server-Side Request Forgery | ✅ 72 |
| 4 | `idor` | IDOR / BOLA (object-level authz) | ✅ 74 |
| 5 | `ssti` | Server-Side Template Injection | ✅ 71 |
| 6 | `xxe` | XML External Entity | ✅ 72 |
| 7 | `csrf` | Cross-Site Request Forgery | ✅ 72 |
| 8 | `lfi-path-traversal` | File Inclusion / Path Traversal | ✅ 66 |
| 9 | `command-injection` | OS Command Injection | ✅ 76 |
| 10 | `auth` | Authentication (login, reset, OTP/2FA) | ✅ 92 |
| 11 | `access-control` | Broken Access Control / privesc | ✅ 98 |
| 12 | `file-upload` | Malicious File Upload | ✅ 84 |
| 13 | `deserialization` | Insecure Deserialization | ✅ 66 |
| 14 | `request-smuggling` | HTTP Request Smuggling / desync | ✅ 56 |
| 15 | `cors` | CORS Misconfiguration | ✅ 52 |
| 16 | `oauth-saml` | OAuth / SAML / SSO | ✅ 78 |
| 17 | `jwt` | JWT Attacks | ✅ 54 |
| 18 | `graphql` | GraphQL Abuse | ✅ 62 |
| 19 | `prototype-pollution` | Prototype Pollution (client + server) | ✅ 68 |
| 20 | `open-redirect` | Open Redirect | ✅ 65 |
| 21 | `race-conditions` | Race Conditions | ✅ 57 |
| 22 | `web-cache` | Cache Deception + Poisoning | ✅ 57 |
| 23 | `nosqli` | NoSQL Injection | ✅ 64 |
| 24 | `clickjacking` | Clickjacking / UI Redress | ✅ 58 |
| 25 | `business-logic` | Business Logic Flaws | ✅ 61 |
| 26 | `recon-info-disclosure` | Recon & Information Disclosure | ✅ 65 |

### Phase 2 — extended vuln classes (second tier)

| # | Skill | Class | Status |
|---|-------|-------|--------|
| 27 | `ldap-injection` | LDAP Injection | ✅ 61 |
| 28 | `xpath-injection` | XPath / XQuery Injection | ✅ 65 |
| 29 | `el-ognl-injection` | Expression Language / OGNL (Struts, SpEL, JSP-EL) | ✅ 64 |
| 30 | `ssi-esi-injection` | Server-Side / Edge-Side Includes | ✅ 56 |
| 31 | `xslt-injection` | XSLT Injection | ✅ 63 |
| 32 | `crlf-injection` | CRLF / HTTP Response Splitting / header & log injection | ✅ 61 |
| 33 | `host-header-attacks` | Host Header Injection | ✅ 60 |
| 34 | `email-header-injection` | Email / SMTP / IMAP Header Injection | ✅ 70 |
| 35 | `csv-formula-injection` | CSV / Spreadsheet Formula Injection | ✅ 70 |
| 36 | `websocket-security` | WebSocket Security / CSWSH | ✅ 66 |
| 37 | `client-side-misc` | HTML/CSS injection, content spoofing, tabnabbing, CSPT | ✅ 55 |
| 38 | `subdomain-takeover` | Subdomain / Dangling-DNS / cloud takeover | ✅ 57 |
| 39 | `crypto-attacks` | Applied crypto (padding oracle, ECB, length-ext, nonce reuse, weak PRNG) | ✅ 65 |
| 40 | `redos` | ReDoS & algorithmic-complexity (detection/defense) | ✅ 64 |
| 41 | `mass-assignment` | Mass Assignment / Autobinding | ✅ 65 |
| 42 | `http-parameter-pollution` | HTTP Parameter Pollution | ✅ 56 |
| 43 | `api-security` | REST API Security (OWASP API Top 10) | ✅ 62 |
| 44 | `prompt-injection-llm` | LLM / GenAI App Security (prompt injection) | ✅ 68 |

### Phase 3 — recon system (5 mode skills + hub; no port scanning in any mode)

| # | Skill | What | Status |
|---|-------|------|--------|
| 45 | `recon` | Hub: mode router, 8 refs, scripts (`recon.sh`, `scope.py`, `triage.py`, `dorks.py`, `jackpot_filter.py`) | ✅ 72 methodologies · 91 researcher techniques |
| 45b | `recon-rapid` | Very fast pure-passive recon, ≈2–3 min (129 s measured), zero target traffic | ✅ |
| 46 | `recon-quick` | Quick recon, ≈10–15 min (passive + 80/443 probe, or `--no-probe`) | ✅ |
| 47 | `recon-full-passive` | Full passive, L0/L1 — zero HTTP/ports to target | ✅ |
| 48 | `recon-fast-active` | Fast active, ≈60 min, time-boxed | ✅ |
| 49 | `recon-full-active` | Full active, exhaustive + monitoring baseline | ✅ |

Recon references total **388 numbered techniques/practices** (catalog 91 · passive 79 · active 84 ·
JS 43 · modern surface 45 · triage 46) distilled from **72 surveyed methodologies/frameworks**.
`recon-info-disclosure` (#26) stays the info-disclosure *bug-class* skill; `recon*` is the pipeline.

**All 44 skills complete — 2,918 enumerated techniques, 430 files** (26 Phase-1 +
18 Phase-2; every catalog ≥ 50, range 52–98). The Status column shows ✅ and the
skill's technique-catalog count. `redos` is detection/defense-framed; there are no
offensive DoS or supply-chain *attack* skills. (Add/remove rows to re-scope. Each is
built to the same depth standard as `xss`.)

---

## Shared hunting methodology (applies to every skill)

1. **Map first.** Enumerate parameters, headers, cookies, JSON/XML fields, path
   segments, file uploads, WebSocket/SSE channels, and every *sink* the input can
   reach. Proxy history + a crawler + JS source review.
2. **Classify the context** before firing payloads. The right payload depends
   entirely on *where* your input lands (HTML body vs attribute vs JS string vs SQL
   string vs OS arg vs template). Guessing wastes requests and trips WAFs.
3. **Probe with a canary**, not a payload. Send a unique, benign marker
   (`zqxj9123`) and grep every response (and out-of-band logs) for reflections —
   reflected, stored, and blind. Note the exact encoding applied to it.
4. **Minimal breakout, then weaponize.** Prove you can escape the context with the
   smallest possible payload; only then build the full exploit.
5. **Assume a filter/WAF** and have the bypass ladder ready (encoding, case,
   parsing quirks, out-of-band, protocol-level).
6. **Escalate impact.** A reflected `alert(1)` is a finding; an account takeover is a
   bounty. Every skill's `10-exploitation-and-impact.md` shows the escalation path.
7. **Document reproducibly.** Exact request, exact response, minimal PoC, impact,
   and remediation. Keep it runnable.

---

## Legend of symbols used in payload listings

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹CANARY›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
