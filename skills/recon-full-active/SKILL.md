---
name: recon-full-active
description: >-
  Full active recon (hours; exhaustive) for authorized bug bounty / pentest
  targets you will work long-term. Runs the complete passive harvest (org/ASN,
  every subdomain source incl. amass, BBOT, CT, ip.thc.org, cloud SNI datasets,
  archives) then exhaustive active expansion — Assetnote best-dns brute force,
  size-guarded alterx + gotator second-order permutations, subwiz AI subdomain
  prediction, top-10 parent-zone recursion, TLS SAN/CN pivoting, httpx
  fingerprinting on default web ports (no port scanning) with every response stored for offline grep, jackpot path sweep,
  takeover checks, katana JS-aware crawl, JS endpoint/secret/source-map mining,
  re-feeding late hostnames, Arjun parameter discovery, ffuf content discovery,
  non-intrusive nuclei (low→critical), gowitness screenshots, and diffing against
  previous runs — plus the manual deep-dive steps automation can't do (vhost
  fuzzing, headless SPA crawling, API spec import, NOERROR/AXFR/NSEC DNS
  tricks, origin discovery, CORS-origin oracle). Use for deep dives, long-lived
  programs, pentest engagements, and building a monitoring baseline. Triggers —
  full recon, full active recon, deep recon, comprehensive recon, exhaustive
  recon, complete attack surface mapping, recon baseline.
---

# Full active recon — exhaustive map + monitoring baseline

> Authorized targets only. This is the heaviest mode: large DNS brute force,
> crawling, content and parameter discovery. **No port scanning** (probing is 80/443 only). Set `-r` to the program's limit and send its
> required header. **L3 stays off**: no default-login, credential brute force, DAST/fuzz
> or DoS templates unless the engagement explicitly authorizes them (then use the
> class skills, not recon).

Full active = full passive **+** every expansion and content technique from the consensus
core, plus the highest-signal unique ideas (cloud TLS/SNI pivots, archived responses,
stored-response hunting, re-feeding, change-driven hunting). Sources and rationale:
[`../recon/references/01-methodology-compendium.md`](../recon/references/01-methodology-compendium.md)
Part 7; commands: [`../recon/references/04-active-recon-playbook.md`](../recon/references/04-active-recon-playbook.md).

## 0 · Preflight + calibration (10 min)

- [ ] `scope.txt` / `oos.txt`; CIDRs only if the program lists them.
- [ ] Program rules: rate limit, header, banned techniques, testing windows, "no scanning
      of X". Distributed scanning (Axiom/Ax fleets) **only** if allowed.
- [ ] Calibrate on 3–5 hosts by hand: latency, WAF/CDN (`httpx -cdn`), 429 behaviour →
      choose `-r` (default 20 rps; drop to 5–10 for WAF-heavy targets).
- [ ] Keys + resolvers + Assetnote `best-dns-wordlist.txt` (auto-downloaded to `~/.config/recon/`).
- [ ] `pdtm -ua && nuclei -update -ut` — stale templates miss the newest exposures.

## 1 · Run

```bash
/home/ram/skills/recon/scripts/recon.sh -m active -d example.com -O "Example Inc" \
    -s scope.txt -x oos.txt -r 15 -H 'X-HackerOne-Research: ‹you›' \
    [-n 100] [--deep] [--sni] [--prev ./recon-example.com-active-‹old›] [--notify]
# --deep : permutations beyond 1500 names + gotator 2nd-order perms
```

| # | Stage | Highlights | Output |
|---|---|---|---|
| 1 | `org` | asnmap org → CIDRs (scan only if in scope) | `osint/org-cidrs.txt` |
| 2 | `subs_passive` | all sources incl. subfinder `-recursive`, amass, BBOT passive | `subs/all.txt` |
| 3 | `archive` | waymore (Wayback/CC/OTX/urlscan) + gau → uro; archive hostnames | `urls/archive.txt` |
| 4 | `sni` | (with `--sni`) cloud SNI dataset hits → hosts + origin IPs | `osint/sni-hits.txt` |
| 5 | `resolve` | public→trusted, 30 wildcard tests, records, dangling CNAMEs | `subs/resolved.txt` |
| 6 | `brute` | puredns + Assetnote best-dns-wordlist (~9M) | `subs/brute.txt` |
| 7 | `perms` | alterx `-enrich` (size-guarded) + **subwiz** AI prediction (if installed) + gotator (`--deep`) | `subs/perms*.txt` |
| 7b | `recursive` | puredns 5k-word brute under the 10 busiest non-wildcard parent zones (`*.dev.`, `*.corp.`…) | `subs/recursive.txt` |
| 8 | `tls_pivot` | tlsx SAN/CN on in-scope IPs/hosts | `subs/from-tls.txt` |
| 10 | `probe` | httpx full fingerprint on 80/443 **+ `-sr` stored responses** | `live/httpx.json`, `live/responses/` |
| 11 | `jackpot` | 79 paths × all live hosts (200/401/403), catch-all filtered | `vulns/jackpot.txt` |
| 12 | `takeover` | subzy + nuclei takeover + NXDOMAIN CNAMEs | `vulns/takeover.txt` |
| 13 | `crawl` | katana `-d 3 -jc -kf all` on top-N ranked hosts | `urls/katana.txt` |
| 13b | `crawl_headless` | katana `-hl -xhr -d 3` on the top-15 hosts (SPA/XHR endpoints; needs Chrome) | `urls/katana-headless.txt` |
| 14 | `urls` / `js` | ≤400 JS → jsluice/trufflehog/regex, `.map` sourcesContent probe | `js/*` |
| 15 | `refeed` | crawl/JS hostnames → scope → resolve → probe | `subs/refeed*.txt` |
| 16 | `params` | Arjun on top-N dynamic endpoints (`--stable`) | `params/arjun.txt` |
| 17 | `content` | ffuf `-ac` raft-medium-directories on top min(N, 30) hosts, 600 s cap each | `content/hits.txt` |
| 18 | `nuclei` | `-s low,medium,high,critical`, intrusive tags excluded, `-mhe 10` | `vulns/nuclei.jsonl` |
| 19 | `shots` | gowitness v3 on top-500 → `gowitness report server` | `shots/` |
| 20 | `dorks`, `diff`, triage | query pack, `new/` vs `--prev`, ranked report | `report.md` |

## 2 · Manual deep-dive layer (automation can't judge these)

Full commands in [`04-active-recon-playbook.md`](../recon/references/04-active-recon-playbook.md):

1. ▸ **DNS tricks:** AXFR against each NS; NSEC/NSEC3 walking on DNSSEC zones; NOERROR /
   empty-non-terminal discovery; environment-recursive brute (`*.dev.`, `*.corp.`,
   `*.internal.`) on the busiest parents only.
2. ▸ **VHost fuzzing** on shared IPs / load balancers: `ffuf -u https://‹ip› -H "Host: FUZZ.example.com" -ac`
   with names from `subs/all.txt` that did **not** resolve publicly.
3. ▸ **Origin discovery** behind CDN: SNI-dataset IPs, historical DNS, cert matches, favicon
   hash → request the origin with the right Host header (scope permitting).
4. ▸ **Headless SPA crawl** of top apps: `katana -hl -xhr -d 3`, then log in and browse with
   Burp; import every **API spec** (swagger/openapi/graphql introspection) into Burp/Postman.
5. ▸ **Tech-matched wordlists:** Assetnote `httparchive_*` lists per framework; Corben Leo's
   placement — fuzz under the post-redirect app root and inside `/js/`, `/static/`, `/api/`;
   recurse 2 levels; method fuzzing (`-X PUT/DELETE/PATCH`); IIS short-names (shortscan).
6. ▸ **Offline hunting on stored responses** (`live/responses/`): grep for `Index of`,
   `stack trace`, `sourceMappingURL`, internal IPs, `api_key`, version banners, `dana-na`
   style 1-day fingerprints — unlimited greps for zero extra traffic.
7. ▸ **CORS-origin oracle** for hidden subdomains: `Origin: https://FUZZ.example.com` → ACAO reflection.
8. ▸ **Mobile UA crawl** of key apps (different routes/APIs served to mobile).
9. ▸ **Modern surface sweep:** MCP/LLM endpoints, Supabase/Firebase, preview deployments,
   Next.js middleware/RSC — [`06-modern-attack-surface-2026.md`](../recon/references/06-modern-attack-surface-2026.md).

## 3 · Triage → hunt

Use [`08-triage-prioritization-and-handoff.md`](../recon/references/08-triage-prioritization-and-handoff.md):
🔥 takeover/jackpot/nuclei-crit verified first → top-scored hosts (screenshots help: cluster
by look, skip parked/default pages) → URL buckets to class skills → JS secrets validated
(scope + liveness, minimal PoC only).

## 4 · Monitoring baseline (where long-term wins come from)

```bash
# cron, daily: fast diff against this baseline; weekly: full active
0 6 * * *  /home/ram/skills/recon/scripts/recon.sh -m fast -d example.com -s scope.txt --yes \
           -o ~/recon/example.com/$(date +\%F) --prev ~/recon/example.com/baseline --notify
```

Cadence from the framework survey: discovery daily, takeover checks every 8 h, TLS daily,
web checks every few days; run `nuclei -nt` (new templates only) on old assets and the
full set on **new** assets. Watch JS bundle hashes for change-driven hunting.

## ⚑ Gotchas

- ⚑ The full best-dns brute on a large org can be hours — run on a VPS, not home egress.
- ⚑ `-sr` stored responses can reach GBs; prune `live/responses/` after grepping.
- ⚑ ffuf `-ac` auto-calibration can hide real hits on hosts with dynamic 404 sizes; spot-check
  `content/*.json` raw results for the top hosts.
- ⚑ Arjun on production endpoints sends many requests per URL — keep `-n` small, `-t 5`.
- ⚑ CIDRs from `org` are scanned **only** when they appear in your scope file.
- ⚑ Nuclei `low`/`info` volume is high — the report only surfaces medium+; grep the JSONL
  for `tech-detect`/version info to feed CVE research.
