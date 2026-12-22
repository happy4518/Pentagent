---
name: recon-full-passive
description: >-
  Full passive recon for authorized bug bounty / pentest targets — maximal
  attack-surface mapping with zero HTTP/port traffic to the target (contact level
  L0/L1). Covers org & root-domain expansion (acquisitions, reverse WHOIS, reverse
  NS/DMARC/SPF, CSP-from-archives, analytics/GTM ID, favicon-hash, cert
  Organization and copyright pivots, ASN→CIDR), every passive subdomain source
  (CT via crt.sh/certspotter/Shodan CT, ip.thc.org, chaos, subfinder -all
  -recursive, amass, BBOT passive, findomain, github-subdomains, archive
  hostnames, kaeferjaeger cloud SNI datasets), archive URL intelligence
  (waymore/gau/Common Crawl/urlscan/OTX, raw Wayback snapshots, historical
  robots.txt), archived-JS endpoint/secret mining, code & SaaS leak hunting
  (GitHub/GitLab, Postman, SwaggerHub, Docker Hub, npm/PyPI, Trello/Jira/Notion,
  mobile apps), search-engine dorking (Google/Shodan/Censys/FOFA/ZoomEye/Netlas),
  passive takeover signals, and diffing. Use when a program forbids scanning,
  before any active work, for stealthy/OSINT-first engagements, or to build the
  root & asset inventory. Triggers — passive recon, full passive, OSINT recon,
  no-scan recon, stealth recon, asset inventory, root domain discovery, org recon.
---

# Full passive recon — the whole map, zero packets to the target

> Authorized targets only. Passive does **not** mean unrestricted: org-expansion finds
> assets that are usually **out of scope** until the program confirms them. Record how
> each new root was found and ask before touching it.

## Contact levels — what "passive" means here

The surveyed tools disagree: theHarvester `-b all` is strict passive, while reconFTW `-p`
and BBOT `-rf passive` still resolve DNS (and reconFTW even makes TLS connections). This
skill is explicit:

| Level | Allowed | `recon.sh -m passive` |
|---|---|---|
| **L0 strict** | Only 3rd-party data (CT, archives, search engines, datasets, code hosts). No DNS. | add `--strict` |
| **L1 DNS-only** | L0 + resolution through **public** resolvers (reaches the target's authoritative NS indirectly) | default |
| L2 | HTTP / TLS / ports to target infra | ✗ never in this mode |

JS files are fetched from the **Wayback Machine** (`web/2id_/‹url›` raw snapshots), never
from the live host.

## 0 · Preflight

- [ ] Root list (`-d` / `-l roots.txt`), org legal name (`-O "Example Inc"`).
- [ ] API keys loaded (passive depth is mostly key-bound): subfinder providers,
      `PDCP_API_KEY` (chaos/asnmap), `GITHUB_TOKEN`, Shodan, Censys (Platform PAT + Org ID),
      SecurityTrails, VirusTotal, urlscan, FOFA/Netlas/ZoomEye. See
      [`../recon/references/07-tooling-and-config-2026.md`](../recon/references/07-tooling-and-config-2026.md).
- [ ] Optional: `--sni` (downloads ~GBs of kaeferjaeger cloud SNI dumps once, then reuses).

## 1 · Run the automated part

```bash
/home/ram/skills/recon/scripts/recon.sh -m passive -d example.com -O "Example Inc" [--sni] [--strict] \
    [-s scope.txt] [--prev ./recon-example.com-passive-‹old›]
```

| Stage | What happens | Output |
|---|---|---|
| `org` | `asnmap -org` → CIDRs (reference only, never scanned unless in scope) | `osint/org-cidrs.txt` |
| `subs_passive` | subfinder `-all` + `-all -recursive`, assetfinder, findomain, crt.sh, certspotter, ip.thc.org, chaos, github-subdomains, **amass** (v4/v5 auto-detected), **BBOT `-p subdomain-enum -rf passive`** | `subs/all.txt` |
| `archive` | gau + **waymore** (Wayback, Common Crawl, OTX, urlscan) → uro; archive hostnames → subs | `urls/archive.txt`, `subs/from-archive.txt` |
| `sni` | grep kaeferjaeger AWS/GCP/Azure/DO/Oracle SNI dumps for your roots → hosts **and the cloud IPs serving them** (origins behind CDNs) | `osint/sni-hits.txt`, `subs/from-sni.txt` |
| `resolve` | public→trusted puredns, 30 wildcard tests; records; dangling CNAMEs (skipped with `--strict`) | `subs/resolved.txt`, `dns/*` |
| `takeover_passive` | CNAMEs pointing into takeover-prone SaaS + NXDOMAIN CNAMEs | `vulns/takeover.txt`, `vulns/cname-3rdparty.txt` |
| `urls` | merge + JS list | `urls/all.txt`, `js/js-urls.txt` |
| `js` | archived JS via Wayback `id_` → jsluice endpoints/secrets, trufflehog, regex sweep (AKIA, AIza, `sb_secret_`, Slack, GitHub PATs, private keys, bucket URLs) | `js/endpoints.txt`, `js/secrets.txt` |
| `dorks` | Google/GitHub/Shodan/Censys/FOFA/ZoomEye/Netlas/Hunter/urlscan pack | `osint/dorks.md` |
| triage | URL buckets + report (no live data in passive) | `report.md` |

## 2 · The manual half (where passive recon is actually won)

Work these while the script runs. Full detail and commands:
[`../recon/references/03-passive-recon-playbook.md`](../recon/references/03-passive-recon-playbook.md).

**A. Root / org expansion ("reverse everything" — Haddix 2024)**
1. ▸ Acquisitions: Crunchbase / Wikipedia / SEC 10-K subsidiaries → still-owned brands → roots.
2. ▸ Reverse WHOIS on registrant org/email (whoxy, ViewDNS, WhoisXML) — Orange Tsai's
   `tfbnw.net` → Facebook find started here.
3. ▸ Reverse NS (only if the org runs **custom** nameservers), reverse MX/SPF `include:`,
   DMARC `rua` addresses, TXT verification tokens → SaaS vendors & sibling domains.
4. ▸ Analytics / GTM / AdSense / pixel IDs (BuiltWith relationships, `http.html:"UA-…"`).
5. ▸ Favicon mmh3 hash and copyright/ToS strings on Shodan/FOFA/Censys.
6. ▸ Certificate **Organization** field (`crt.sh ?O=Example+Inc`) → unrelated-looking domains.
7. ▸ CSP headers from **archived** responses (csprecon logic on Wayback copies).
8. ▸ ASN/RADB → CIDRs → `dnsx -ptr` only if ranges are in scope (else just record them).

**B. Code, SaaS & people leaks**
9. ▸ GitHub/GitLab: org repos + employee repos → `trufflehog github --org=‹org› --results=verified,unknown`;
   code-search dorks from `osint/dorks.md`; commit history, gists, Actions logs.
10. ▸ Postman public network & SwaggerHub (live tokens, internal hosts, full API specs).
11. ▸ Docker Hub images (layer configs), npm/PyPI packages (internal names, baked URLs).
12. ▸ Trello / Jira / Confluence / Notion / Google Docs public links; paste sites.
13. ▸ Mobile apps: download APK → apkleaks / jadx grep; BeVigil for hardcoded endpoints.

**C. Search & scan-engine intelligence (still L0 — the engine did the scanning)**
14. ▸ Shodan/Censys/FOFA/ZoomEye/Netlas: `ssl.cert.subject.cn`, `org:`, `http.favicon.hash`,
    non-standard ports on target certs; Shodan InternetDB for port *intel* (data only — no scanning).
15. ▸ urlscan.io: `page.domain:` and **third-party pages referencing the target**; leaked
    tokens in scanned URLs.
16. ▸ Wayback CDX with filters (`filter=statuscode:200&filter=mimetype:application/json`),
    historical `robots.txt` (waybackrobots), `waymore -mode B` to pull archived **responses**.

## 3 · Deliverables

- `roots.txt` with discovery path + confidence for every new root (in-scope / ask / OOS).
- `subs/all.txt` + `subs/resolved.txt` (+ `wildcards.txt`), `osint/sni-hits.txt` origins.
- `urls/all.txt` + `targets/*.txt` buckets, `js/endpoints.txt`, `js/secrets.txt`.
- Leak notes (repos, Postman, buckets) with **evidence links**, and `vulns/takeover.txt`.
- A baseline for diffing: next run `--prev ‹this dir›` → `new/subs.txt`.

## 4 · Next

- Only need a 2-minute subset (subs + archives) → [`recon-rapid`](../recon-rapid/SKILL.md).

- Program allows scanning → [`recon-fast-active`](../recon-fast-active/SKILL.md) with the
  same output as `--prev`, or [`recon-full-active`](../recon-full-active/SKILL.md).
- No scanning allowed → manual browsing through Burp of the top archive endpoints and
  API specs; hand buckets to class skills (see [`../recon/SKILL.md`](../recon/SKILL.md#handoff)).

## ⚑ Gotchas

- ⚑ Passive sources lag: CT has *every* cert-bearing name but archives may be years old —
  resolution (L1) tells you what still exists; `--strict` output needs care.
- ⚑ Expanded roots/CIDRs are **leads, not scope**. Many programs explicitly exclude
  acquisitions or 3rd-party hosted assets.
- ⚑ Wayback `id_` JS is the archived version — great for removed endpoints, but confirm
  an endpoint still exists before reporting (that confirmation is L2).
- ⚑ Found credentials: validate liveness only in ways the program allows; never pivot.
- ⚑ Censys legacy API sunset (2026): use Platform PAT + Org ID; free accounts lose API.
