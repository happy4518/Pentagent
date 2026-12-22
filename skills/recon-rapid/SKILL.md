---
name: recon-rapid
description: >-
  Very fast, pure-passive recon (≈2–3 minutes) for an authorized bug bounty /
  pentest target — zero packets to the target, no probing, no port scanning.
  Runs every third-party subdomain source in parallel (subfinder, crt.sh,
  certspotter, ip.thc.org, findomain, assetfinder, chaos, github-subdomains),
  pulls archive URLs (gau wayback/otx/urlscan + waybackurls), buckets URLs by
  bug class, writes a Google/GitHub/Shodan/Censys/FOFA/urlscan dork pack, and
  produces a triage report. Optional --resolve adds DNS-only validation and a
  dangling-CNAME takeover signal. Use for a first look in minutes, programs that
  forbid scanning, quick scope sanity checks, or a cheap daily new-asset diff.
  Triggers — very fast recon, rapid recon, instant recon, 2 minute recon,
  passive quick look, fast passive recon, first look.
---

# Rapid recon — very fast, pure passive (≈2–3 min)

> Authorized targets only. Rapid mode sends **nothing** to the target: every request
> goes to third-party data sources (CT logs, passive DNS datasets, web archives). No
> HTTP probing, no port scanning. `--resolve` adds DNS lookups through public resolvers
> (contact level L1) and nothing more.

Rapid is the cheapest useful answer to "what does this target look like?": the subdomain
inventory and the archived URL set, ranked and bucketed, in about two minutes. Measured
on a live run: subdomain sources 40 s (in parallel) + archives 89 s = **129 s total**.

## Run

```bash
/home/ram/skills/recon/scripts/recon.sh -m rapid -d example.com
# several roots:              -d example.com -d example.net   (or -l roots.txt)
# restrict to program scope:  -s scope.txt -x oos.txt          (auto-scope = root + all subs)
# + DNS validation (L1):      --resolve                         (+ ~2–3 min on big lists)
# new-asset diff:             --prev ./recon-example.com-rapid-‹old›
```

| Stage | Box | What happens | Output |
|---|---|---|---|
| `subs_passive` | 100 s | **all in parallel**: subfinder (default sources, `-max-time 1`), crt.sh, certspotter, ip.thc.org, findomain, assetfinder, chaos (`PDCP_API_KEY`), github-subdomains (`GITHUB_TOKEN`) → scope filter | `subs/all.txt` |
| `archive` | 90 s | gau (`wayback,otx,urlscan`, 30 s timeout) ∥ waybackurls → uro; archive-only hostnames added to subs | `urls/archive.txt`, `subs/from-archive.txt` |
| `resolve` *(--resolve)* | 200 s | puredns public→trusted, 30 wildcard tests; massdns CNAME sweep of all names → NXDOMAIN check on CNAME targets | `subs/resolved.txt`, `dns/nxdomain-cname.txt` |
| `takeover_passive` *(--resolve)* | 30 s | CNAMEs into takeover-prone SaaS + dangling CNAMEs | `vulns/takeover.txt` |
| `urls`, `dorks`, triage | — | merge + JS list; dork pack; URL buckets per bug class | `report.md`, `targets/*.txt`, `osint/dorks.md` |

## Read the output (1 minute)

1. `subs/all.txt` — the inventory. Sort by interesting labels:
   `grep -E '(^|[.-])(dev|stag|stage|uat|qa|test|admin|internal|corp|api|vpn|sso|jenkins|git|grafana|kibana)' subs/all.txt`
2. `targets/*.txt` — archived URLs already bucketed for each class skill
   (`redirect-params` → open-redirect, `ssrf-params` → ssrf, `api-specs` → api-security, …).
3. `osint/dorks.md` — click through the Google/GitHub ones while you decide the next mode.
4. With `--resolve`: `vulns/takeover.txt` (dangling CNAMEs) → verify with
   [`../subdomain-takeover/SKILL.md`](../subdomain-takeover/SKILL.md).

## When to escalate

| Situation | Next |
|---|---|
| Need live hosts, titles, tech, exposures | [`recon-quick`](../recon-quick/SKILL.md) (light probe, ≈10–15 min) |
| Want the whole org/asset picture, still no target traffic | [`recon-full-passive`](../recon-full-passive/SKILL.md) |
| Racing a new program / scope expansion | [`recon-fast-active`](../recon-fast-active/SKILL.md) |
| Long-term target | [`recon-full-active`](../recon-full-active/SKILL.md) |

## ⚑ Gotchas

- ⚑ Passive datasets contain junk and dead names (ip.thc.org returned ~20k mostly-dead
  `example.com` names) — without `--resolve` treat `subs/all.txt` as *candidates*.
- ⚑ crt.sh frequently returns 502; certspotter + ip.thc.org cover for it. Re-run just that
  stage with `rm OUT/.done/subs_passive`.
- ⚑ Rapid uses subfinder's default sources only (no `-all`) for speed — full-passive mode
  runs `-all` and `-recursive`.
- ⚑ Archived URLs may be years old: confirm an endpoint still exists before reporting.
