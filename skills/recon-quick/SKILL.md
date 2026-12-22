---
name: recon-quick
description: >-
  Quick recon (≈10–15 minutes) for an authorized bug bounty / pentest target:
  multi-source passive subdomains (subfinder -all, crt.sh, certspotter,
  ip.thc.org, findomain, assetfinder, chaos), puredns/dnsx resolution with
  wildcard filtering, httpx fingerprint on the default web ports (80/443, no port
  scanning), a catch-all-aware
  jackpot sweep of 79 high-value paths (.git, .env, swagger, actuator,
  graphql, MCP/LLM endpoints…), safe nuclei exposure/takeover/misconfig/panel
  templates, archive URLs (gau/waybackurls) bucketed by bug class, a dork pack,
  and an attack-score ranked report. Optional --no-probe keeps it 100% passive.
  Use at the start of a program, for a newly added wildcard, or whenever you
  need a ranked first target list fast. Triggers — quick recon, fast look, first
  pass recon, initial recon, new program, 15 minute recon, light recon.
---

# Quick recon — ranked first targets in ≈15 minutes

> Authorized targets only. Quick mode **does** send light traffic (httpx probes, ~79
> paths/host, safe nuclei templates) unless you pass `--no-probe`. Check the program's
> rate limit and required header first.

Goal: in one coffee, go from "here's a wildcard" to **a ranked list of the 10–20 hosts
and URLs worth opening in Burp**, plus any instant wins (exposed `.git`/`.env`/swagger,
takeover candidates). Every stage is time-boxed (`QUICK_BOX`). Quick mode deliberately skips brute force,
permutations, crawling and fuzzing (and no mode port-scans) — those belong to [`recon-fast-active`](../recon-fast-active/SKILL.md).

Derived from the "quick" consensus of the surveyed methodologies (Haddix TBHM, pry0cc's
one-shot recon, ProjectDiscovery Recon 101, zseano's "browse first" approach, Ars0n ROI
scoring) — see [`../recon/references/01-methodology-compendium.md`](../recon/references/01-methodology-compendium.md) Part 7.

## 0 · Preflight (2 min)

- [ ] Write `scope.txt` from the program page: `.example.com` (apex+subs), `*.example.com`
      (subs only), exact hosts, CIDRs, and `!excluded.example.com` lines. Put out-of-scope
      assets in `-x oos.txt` too.
- [ ] Note the **rate limit** (`-r`, default 20 rps) and **required header** (`-H`).
- [ ] API keys make or break passive coverage: `~/.config/subfinder/provider-config.yaml`
      (at minimum: securitytrails, virustotal, chaos/PDCP, github, shodan, censys, certspotter).

## 1 · Run it

```bash
/home/ram/skills/recon/scripts/recon.sh -m quick -d example.com -s scope.txt \
    -H 'X-HackerOne-Research: ‹you›' -r 20
# stealth/no-scan programs:  add --no-probe   (passive subs + archives + CNAME takeover signal only)
# preview without sending:   add --dry-run
```

Stages (each skipped on re-run once done):

| # | Stage | What happens | Output |
|---|---|---|---|
| 1 | `subs_passive` | subfinder `-all`, assetfinder, findomain, crt.sh, certspotter, ip.thc.org, chaos (if `PDCP_API_KEY`), github-subdomains (if `GITHUB_TOKEN`) → scope filter | `subs/all.txt` |
| 2 | `archive` | gau + waybackurls → uro dedupe; archive-only hostnames added to subs | `urls/archive.txt` |
| 3 | `resolve` | puredns (public → trusted, 30 wildcard tests) or dnsx; A/AAAA/CNAME records; NXDOMAIN-with-CNAME list | `subs/resolved.txt`, `dns/*` |
| 4 | `probe` | httpx on default web ports 80/443 (no port scan) with status/title/tech/server/IP/CNAME/CDN/favicon/body-hash | `live/httpx.json`, `live/summary.tsv` |
| 5 | `jackpot` | 79 high-value paths × every live host, then `jackpot_filter.py` drops SPA catch-alls / root clones / HTML-served data files | `vulns/jackpot.txt` |
| 6 | `nuclei` | `-tags exposure,takeover,misconfig,panel -severity medium,high,critical`, excluding dos/fuzz/intrusive/bruteforce/default-login | `vulns/nuclei.jsonl` |
| 7 | `urls` + `dorks` | merge URLs, list JS; write Google/GitHub/Shodan/Censys/FOFA/urlscan query pack | `urls/all.txt`, `osint/dorks.md` |
| 8 | triage | attack-score ranking + URL buckets per bug class | **`report.md`**, `targets/*.txt` |

With `--no-probe`, stages 4–6 are replaced by `takeover_passive` (CNAMEs into
takeover-prone services + dangling NXDOMAIN CNAMEs → `vulns/takeover.txt`).

### No script? Same thing by hand (≈ 10 one-liners)

```bash
T=example.com
subfinder -d $T -all -silent > s.txt
curl -s "https://crt.sh/?q=%25.$T&output=json" | jq -r '.[].name_value' | sed 's/\*\.//' >> s.txt
curl -s "https://ip.thc.org/api/v1/subdomains/download?domain=$T&limit=50000&hide_header=true" >> s.txt
sort -u s.txt | grep -E "(^|\.)${T//./\\.}$" > subs.txt                     # then filter with scope.py!
puredns resolve subs.txt -r resolvers.txt --resolvers-trusted trusted.txt --wildcard-tests 30 --write res.txt
httpx -l res.txt -sc -title -td -cdn -favicon -hash mmh3 -rl 20 -j -o live.json
jq -r .url live.json > live.txt
httpx -l live.txt -path /home/ram/skills/recon/scripts/data/jackpot-paths.txt -mc 200 -hash mmh3 -j -rl 20 -o jp.json
nuclei -l live.txt -tags exposure,takeover,misconfig,panel -s medium,high,critical -etags dos,fuzz,intrusive -rl 20
gau --subs $T | uro > urls.txt
```

## 2 · While it runs (5 min of manual passive — highest ROI per minute)

1. **Google:** `site:*.example.com -site:www.example.com` then keep adding `-site:` for
   each host you've seen (Haddix's iterative exclusion). Then the functional dorks in
   `osint/dorks.md` (login, upload, api, swagger, `ext:env|log|sql`).
2. **GitHub code search:** `"example.com" password|api_key|secret|token`,
   `"api.example.com"`, `"example.com" filename:.env`.
3. **Read the program page twice:** "new scope", "recently added", acquisitions,
   mobile apps and the stated *crown jewels* — those reorder your target list.

## 3 · Read the report — what to open first

`report.md` is ordered for action:

1. **🔥 Takeover candidates / nuclei crit-high / jackpot hits** — verify each by hand
   (curl it, look at the real body). Real `.git/config`, `.env`, actuator `heapdump`,
   open swagger with live endpoints → report fast; dupes race. Verify takeovers with
   [`../subdomain-takeover/SKILL.md`](../subdomain-takeover/SKILL.md).
2. **🎯 Top-scored hosts** — high score = non-prod names (dev/stage/uat), admin/CI/
   observability tech (Jenkins, Grafana, Kibana, Argo…), 401/403,
   no CDN, unique body. Open the top 10 in Burp and **use the app like a user** first.
3. **🪣 URL buckets** — each `targets/*.txt` maps to a sibling skill (redirect → open-redirect,
   ssrf-params → ssrf, idor-params → idor, api-specs → api-security…).
4. **🔑 Secret candidates** — mostly false positives; confirm scope + liveness; never
   use a key beyond a minimal program-allowed PoC.

## 4 · Exit criteria → next mode

- Need an answer in 2 minutes with zero target traffic → [`recon-rapid`](../recon-rapid/SKILL.md).

- You have ≥ 10 ranked targets and you've opened the top 3 in Burp → **start hunting**.
- Few live hosts / small surface → run [`recon-fast-active`](../recon-fast-active/SKILL.md)
  (brute, perms, TLS pivot, crawl, JS).
- Program forbids scanning, or you want the org-wide picture → [`recon-full-passive`](../recon-full-passive/SKILL.md).
- Long-term target → schedule [`recon-full-active`](../recon-full-active/SKILL.md) and
  re-run quick daily with `--prev` to catch **new** assets first.

## ⚑ Gotchas

- ⚑ crt.sh 502s often — certspotter and ip.thc.org cover for it; re-run the stage if
  `subs/crtsh.txt` is empty (`rm .done/subs_passive`).
- ⚑ `httpx` on PATH may be the Python library CLI — use ProjectDiscovery's
  (`httpx -version` shows the PD banner).
- ⚑ A 200 on `/.env` that returns the SPA shell is **not** a finding — that's exactly what
  `jackpot_filter.py` removes; always eyeball the body.
- ⚑ Wildcard DNS zones inflate everything; check `subs/wildcards.txt` and don't brute them.
