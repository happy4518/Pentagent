# Fundamentals & Methodology

Recon is map-making; information disclosure is finding the places on that map where the
target hands you data for free. This file sets the mental model, the passive/active
split, scope discipline, the recon→triage loop, and what actually qualifies as a
reportable disclosure. Foundation: [PortSwigger — Information disclosure](https://portswigger.net/web-security/information-disclosure)
and [OWASP WSTG — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/).

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Passive vs active recon

The single most important distinction — it governs both your scope safety and your
stealth.

**Passive** — no attributable packets to the target's own infrastructure. You query
third parties that already hold data about the target:
- Certificate Transparency logs (`crt.sh`, Censys certs).
- Passive DNS / OSINT aggregators (SecurityTrails, VirusTotal, AlienVault OTX, Chaos).
- Search-engine & code-search indexes (Google, Bing, GitHub, grep.app, publicwww).
- Internet-wide scanners' databases (Shodan, Censys, FOFA, ZoomEye, BinaryEdge).
- Web archives (Wayback Machine, Common Crawl, URLScan).
- Leaked-secret and paste indexes, bucket indexes (GrayHatWarfare).

⚑ "Passive" means *passive toward the target*. You are still making requests to the
third-party service; respect *their* terms and API limits.

**Active** — you send traffic to the target: DNS resolution against its records, HTTP
probing, directory/parameter brute-forcing, port scanning, crawling. Active recon is
where scope discipline bites: **only in-scope assets, only within program rules.**

★ Start every engagement passive-first. You can build most of the attack-surface map
without the target seeing a single request, then switch to active only on confirmed
in-scope hosts.

---

## The attack-surface model

Everything you discover slots into one of these layers. Recon is complete when each is
populated; disclosure bugs can live in any of them.

```
ORG         acquisitions, ASNs, netblocks (CIDR), brands, GitHub/GitLab orgs
 └ DNS      apex domains, subdomains, wildcard behaviour, MX/TXT/NS, CNAMEs
    └ HOST  live IPs, ports/services, TLS certs, CDN/WAF/origin, virtual hosts
       └ APP   web roots, frameworks, versions, auth surfaces, APIs
          └ CONTENT  routes, endpoints, files, directories, JS bundles, docs
             └ PARAMS    query/body/header/path params, hidden fields
                └ DATA      what flows through — and what leaks out
```

Each arrow is a pivot. An ASN gives CIDRs; a CIDR gives hosts; a host's cert SAN gives
more subdomains; a JS bundle gives endpoints and a cloud bucket; a bucket gives files.

---

## Scope discipline (non-negotiable)

Before any active action, resolve the program scope into four explicit lists:

1. **Wildcard roots** in scope (`*.‹TARGET›.com`) — brute/resolve these.
2. **Explicit in-scope hosts/apps** — test these.
3. **Out-of-scope assets** — e.g. a marketing SaaS, a third-party status page, a
   specific subdomain. **Never actively test these.**
4. **Rules of engagement** — rate limits, allowed testing types, whether automated
   scanning is permitted, required headers/UA, and prohibited actions (no DoS, no social
   engineering, no data exfiltration beyond PoC).

⚑ Third-party platforms are the classic trap. A `*.‹TARGET›.com` wildcard does **not**
authorize you to attack the Zendesk/Shopify/Cloudflare instance it points to — those are
usually out of scope and governed by *their* programs. Resolve the CNAME before you poke.

⚑ A leaked secret for an **out-of-scope** asset is still worth reporting (it's the
*target's* leak), but you validate it with the gentlest possible check (an identity/`whoami`
call, never touching data) and note it as disclosure, not active exploitation.

**Rate & noise control:** throttle brute-force and fuzzing to program limits; prefer
passive sources; set a recognizable but non-PII User-Agent if the program asks; avoid
hammering a single host with concurrent tools.

---

## The recon → triage loop

Recon is not linear; it's a loop that terminates when new inputs stop producing new
assets.

```
          ┌─────────────────────────────────────────────┐
          ▼                                             │
  SEED (domains, org names, ASNs)                       │
     → PASSIVE enum (CT, OSINT, archives, code search)  │
        → candidate hosts/URLs/keys                      │
           → ACTIVE resolve + probe (in-scope only)      │
              → live surface (hosts, apps, endpoints)    │
                 → TRIAGE each artifact ────────────────┤
                    ├─ TARGET → hand to vuln skill        │
                    └─ LEAK   → classify (05) → confirm → escalate (07)
                       → new seeds (hosts, keys, paths) ──┘  (loop)
```

Stop conditions: no new subdomains after permutation+resolve; no new endpoints after
crawl+archive+JS; no new seeds from triage. Then move to deep per-target testing.

---

## What qualifies as a reportable information disclosure

Not every leak is a bug. Triage against *impact to an attacker*. Rough tiers (full
severity framing in `07`):

**Usually reportable (has real security value):**
- Source code disclosure (`.git`, source maps, backup files, `.svn`/`.hg`).
- Live secrets/credentials (API keys, cloud creds, DB connection strings, private keys).
- PII / customer data exposed to unauthorized users.
- Internal-only endpoints/admin panels exposed (debug consoles, actuator, Swagger to
  internal APIs) — see `../access-control`.
- Stack traces / errors leaking queries, file paths, framework internals, or secrets.
- GraphQL introspection enabled on a sensitive API (see `../graphql`).
- Directory listing exposing sensitive files.

**Context-dependent (often informational unless chained):**
- Software/version banners (`Server`, `X-Powered-By`, framework headers) — valuable only
  when tied to a known CVE or they reveal unexpected internal tech.
- Internal IPs / hostnames / absolute file paths — low alone, useful as a chain lead or
  SSRF target.
- `robots.txt`/`sitemap.xml` entries — these are *intended* disclosures; they're leads,
  not bugs, unless they point at something genuinely sensitive.
- Username/email enumeration (login, reset, registration) — reportable when it enables
  targeted attacks; see `../auth`.
- Verbose but non-sensitive errors, framework default pages, source comments.

**Generally not a standalone bug:** a `Server` header on a patched version, a public
`security.txt`, autocomplete-on, missing security headers with no demonstrable impact.
Programs vary — check the policy's explicit exclusions.

⚑ The test is always: *what can an attacker do with this that they couldn't before?*
If the answer is "nothing concrete," it's informational — bundle it as supporting detail
in a chain rather than firing it as a lone report.

See also [PortSwigger — How to find and exploit information disclosure](https://portswigger.net/web-security/information-disclosure/exploiting).

---

## Sources of information disclosure (where to look)

PortSwigger groups the common origins; expand them with real-world surfaces:

- **Files for web crawlers** — `robots.txt`, `sitemap.xml`, `security.txt`,
  `humans.txt`, `ads.txt`.
- **Directory listings** — mis-configured autoindex exposing file trees.
- **Developer comments** — HTML/JS comments leaking paths, creds, TODOs, internal URLs.
- **Error messages** — verbose stack traces, debug output, SQL errors, type/path leaks.
- **Debug data** — debug pages/endpoints, `?debug=true`, trace/verbose modes, phpinfo.
- **Backup / temp / editor files** — `.bak`, `~`, `.swp`, `.old`, `.orig`, `.save`.
- **VCS metadata** — `.git/`, `.svn/`, `.hg/`, `.bzr/` served from web root.
- **Config & dotfiles** — `.env`, `.DS_Store`, `.htaccess`, `web.config`,
  `appsettings.json`, `wp-config.php.bak`.
- **Client-side code** — JS bundles, source maps (`.js.map`), hardcoded keys/endpoints.
- **Overly verbose APIs** — responses with more fields than the UI shows (PII, internal
  IDs, roles), GraphQL introspection, Swagger/OpenAPI to internal routes.
- **Management/monitoring surfaces** — Spring Actuator, heapdumps, `/metrics`, phpinfo,
  server-status, framework profilers (see `../access-control`, `../deserialization`).
- **Infrastructure echo** — internal IPs/hostnames in headers, redirects, errors, and
  cloud metadata reachable via SSRF.

Each of these maps to a catalog entry in `03` and a detailed write-up in `05`.
