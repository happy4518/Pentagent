---
name: recon
description: >-
  Master web reconnaissance system for authorized bug bounty / pentest targets,
  distilled from 70+ published recon methodologies (Haddix TBHM, NahamSec,
  zseano, tomnomnom, hakluke, 0xpatrik, Assetnote, reconFTW, BBOT, Osmedeus,
  ProjectDiscovery, Ars0n, OWASP WSTG, PTES, MITRE TA0043 …) and 85+
  researcher-attributed techniques. Routes to five modes (no port scanning in
  any) — RAPID (≈2–3 min, very fast pure passive), QUICK recon (≈10–15
  min, passive + light probe), FULL PASSIVE (zero target HTTP/ports: CT logs,
  archives, org/ASN expansion, code/SaaS leaks, cloud SNI datasets, archived
  JS), FAST ACTIVE (≈60 min time-boxed: small brute/perms, TLS SAN
  pivot, jackpot path sweep, shallow crawl, high-signal nuclei, takeover) and
  FULL ACTIVE (hours: exhaustive DNS brute/permutations/AI prediction,
  recursion, stored responses, crawl, JS/secrets/source maps, content & parameter
  discovery, nuclei, screenshots, diffing). Ships a scope-gated orchestrator
  (recon.sh), hard scope filter, attack-score triage engine, dork generator,
  and catch-all-aware jackpot sweep. Use when starting recon on a program,
  mapping attack surface, choosing a recon depth, or building a recon pipeline.
  Triggers — recon, reconnaissance, attack surface, subdomain enumeration,
  asset discovery, quick recon, passive recon, active recon, fast recon, full
  recon, recon methodology, recon automation, very fast recon, rapid recon.
---

# Recon — five-mode attack-surface mapping (no port scanning)

> **Authorization first.** Only for assets you are explicitly authorized to test
> (in-scope bug bounty program, signed engagement, your own lab/CTF). Every stage
> that touches a target pipes its list through `scripts/scope.py`. Read the program
> rules for **rate limits, required headers and banned techniques** before you start.

Recon is the map-making phase that feeds every other skill in this library. The winning
pattern across all 70+ surveyed methodologies is the same: **wide passive harvest →
validate (resolve, wildcard-filter) → expand (brute, permute, pivot) → fingerprint →
dig into content (archives, crawl, JS) → rank → hand off to bug-class skills → diff
over time.** The modes differ in *how far* each step goes and *how much traffic* it
is allowed to send.

## Pick a mode

| Mode | Skill | Time | Contact level | Use when |
|---|---|---|---|---|
| **Rapid** | [`recon-rapid`](../recon-rapid/SKILL.md) | **≈2–3 min** | **L0** — pure passive, parallel 3rd-party sources + archives (`--resolve` → L1) | First look in minutes; no-scan programs; cheap daily new-asset diff |
| **Quick** | [`recon-quick`](../recon-quick/SKILL.md) | 10–15 min | L1 + light L2 (httpx on 80/443, jackpot paths, safe nuclei) — or pure L1 with `--no-probe` | New program drop, a single wildcard, "where do I start in the next 15 minutes?" |
| **Full passive** | [`recon-full-passive`](../recon-full-passive/SKILL.md) | 1–3 h (API-quota bound) | **L0/L1** — no HTTP/ports to target; DNS via public resolvers (or none with `--strict`) | Before any active work; programs that forbid scanning; stealth; building the root/asset inventory |
| **Fast active** | [`recon-fast-active`](../recon-fast-active/SKILL.md) | ≈60 min, every stage time-boxed | **L2** at modest rates | Race new programs/new assets for first-to-report; wide + shallow coverage |
| **Full active** | [`recon-full-active`](../recon-full-active/SKILL.md) | 3–12 h+ | **L2**, exhaustive | Long-term targets, deep dives, building a monitoring baseline |

Contact levels: **L0** strict passive (3rd-party data only) · **L1** DNS-only via public
resolvers · **L2** active recon (HTTP/TLS on default web ports) · **L3** intrusive (DAST, default-login,
credential brute force, DoS-ish fuzzing) — **L3 is never part of any recon mode.**
**Port scanning is excluded from every mode** (owner policy): HTTP probing touches only
the default web ports 80/443 of resolved hosts; port data comes only from passive
sources (Shodan/Censys/InternetDB) as intel.

Decision rule: **new program → `rapid` (2 min) → `quick` now, `passive` in parallel, then `fast`; keep
`active` for targets you will live on for weeks.** If the program forbids automated
scanning, stop at `passive` + manual browsing.

## One command

```bash
R=/home/ram/skills/recon/scripts
# scope.txt: one rule per line: .example.com | *.example.com | api.example.com | 10.0.0.0/24 | !oos.example.com
$R/recon.sh -m rapid   -d example.com                             # ≈2 min, pure passive
$R/recon.sh -m quick   -d example.com -s scope.txt -H 'X-Bugcrowd-Ninja: ‹you›'
$R/recon.sh -m passive -d example.com -O "Example Inc"            # auto-scope = .example.com
$R/recon.sh -m fast    -d example.com -s scope.txt -r 20 -H '‹required header›'
$R/recon.sh -m active  -d example.com -s scope.txt -x oos.txt -r 15 --prev ./recon-example.com-active-‹old›
# add --dry-run to print every command without sending anything
```

Output → `./recon-‹domain›-‹mode›-‹date›/report.md` (ranked hosts, URL buckets mapped to
skills, nuclei/takeover/jackpot/secret findings) + `targets/priority.txt`. Stages are
resumable (`.done/` markers). Full flag/stage reference:
[`references/07-tooling-and-config-2026.md`](references/07-tooling-and-config-2026.md).

## The ten golden rules (consensus of the surveyed methodologies)

1. **Scope is a hard gate, not a vibe.** Wildcard ≠ apex; acquisitions are *not* in scope
   until the program says so. `scope.py` filters every active list; rejected lines are
   logged to `scope-rejected.txt` for audit.
2. **One global request budget.** Five tools at 5 rps = 25 rps. Set `-r` from the program
   rules; if unstated, stay ≤ 10–20 rps and use the program's identifying header.
3. **Validate DNS properly.** Mass-resolve on public resolvers, re-validate on trusted
   resolvers, 30 wildcard tests, never brute/permute wildcard zones.
4. **Permute only what resolves**, and only when the set is small enough (≤ 500 full,
   ≤ 1500 limited, skip above unless `--deep`).
5. **Re-feed everything.** A hostname first seen in JS, a TLS SAN, a CSP header or a crawl
   goes back through scope → resolve → probe (`refeed` stage).
6. **Archives and JS beat brute force** for endpoints: decommissioned paths, old API
   versions, secrets and source maps live there.
7. **Breadth before depth:** a few high-value paths across every host (jackpot sweep)
   before deep fuzzing of a few hosts.
8. **Rank, don't drown.** Score hosts (non-prod names, admin/CI/observability tech,
   401/403, unique bodies, no CDN) and hunt top-down.
9. **Verify by hand before reporting.** Every nuclei/takeover/secret hit is a lead, not a
   finding. Never use a discovered credential beyond a minimal, program-allowed PoC.
10. **Diff over time.** New assets are the highest-yield targets (`--prev`, `anew`,
    `notify`). Continuous recon wins more than one giant scan.

## Universal pipeline (what each mode runs)

```
seed roots ─► org expansion (acq., rev-WHOIS, ASN, favicon/GA/cert pivots)        [passive, active]
   │
   ├─► passive subs: subfinder -all, CT (crt.sh/certspotter), ip.thc.org, chaos,
   │   findomain, assetfinder, amass, bbot passive, archive hostnames, SNI datasets   [all modes; parallel]
   ├─► resolve: puredns (public→trusted, 30 wildcard tests) + massdns CNAME sweep     [all but rapid (opt-in)]
   ├─► expand: brute (20k→best-dns) · alterx/gotator/subwiz perms · top-10 parent recursion · TLS SAN pivot  [fast, active]
   ├─► probe: httpx on 80/443 only (no port scan) -sc -title -td -cdn -favicon -hash (+ -sr in active)  [quick, fast, active]
   ├─► jackpot sweep (79 high-value paths, catch-all filtered) · takeover checks    [quick, fast, active]
   ├─► URLs: gau / waymore / waybackurls + katana -jc crawl → uro                    [all; crawl = fast, active]
   ├─► JS: fetch (live, or Wayback id_ in passive) → jsluice / trufflehog / regex / source maps
   ├─► refeed new hostnames → params (arjun) → content (ffuf -ac) → nuclei safe      [fast, active]
   └─► triage.py → report.md + targets/*.txt buckets → hand off to class skills; diff vs --prev
```

## References

| File | What's inside |
|---|---|
| [01-methodology-compendium.md](references/01-methodology-compendium.md) | 70+ methodologies & frameworks surveyed (M1–M39 hunters, F1–F33 frameworks/standards), consensus core, unique high-signal ideas, dead techniques, how each mode was derived, WSTG/PTES/ATT&CK mapping |
| [02-researcher-techniques-catalog.md](references/02-researcher-techniques-catalog.md) | 85+ researcher-attributed techniques with exact commands, yield and gotchas, tagged by contact level and mode |
| [03-passive-recon-playbook.md](references/03-passive-recon-playbook.md) | Full L0/L1 playbook: org expansion, every passive source, archives, code/SaaS leaks, dorking |
| [04-active-recon-playbook.md](references/04-active-recon-playbook.md) | Full L1/L2 playbook: DNS brute/perms, TLS, probing, vhosts, crawl, content, params, nuclei, takeover (port scanning excluded) |
| [05-js-and-client-side-mining.md](references/05-js-and-client-side-mining.md) | JS pipeline: endpoints, secrets, source maps, webpack chunks, Next.js/Nuxt/Angular routes, monitoring |
| [06-modern-attack-surface-2026.md](references/06-modern-attack-surface-2026.md) | MCP/LLM endpoints, Supabase/Firebase, preview deployments, Next.js/RSC, SaaS tenants, observability |
| [07-tooling-and-config-2026.md](references/07-tooling-and-config-2026.md) | Install/update, version matrix, API keys, resolvers/wordlists, safe defaults, deprecated syntax, `recon.sh` reference |
| [08-triage-prioritization-and-handoff.md](references/08-triage-prioritization-and-handoff.md) | Scoring model, clustering, what to hunt first, URL bucket → skill handoff, continuous recon, verification |

Scripts (`scripts/`): `recon.sh` orchestrator · `scope.py` scope gate · `triage.py`
attack-score report · `dorks.py` Google/GitHub/Shodan/Censys/FOFA/urlscan query pack ·
`jackpot_filter.py` + `data/jackpot-paths.txt` breadth-first sweep.

## Handoff

Recon output is input for the bug-class skills: `targets/redirect-params.txt` →
[`open-redirect`](../open-redirect/SKILL.md), `ssrf-params` → [`ssrf`](../ssrf/SKILL.md),
`file-params` → [`lfi-path-traversal`](../lfi-path-traversal/SKILL.md), `idor-params` →
[`idor`](../idor/SKILL.md), `api` / `api-specs` → [`api-security`](../api-security/SKILL.md) /
[`graphql`](../graphql/SKILL.md), `auth-flows` → [`auth`](../auth/SKILL.md) /
[`oauth-saml`](../oauth-saml/SKILL.md), `sensitive-files` / jackpot hits →
[`recon-info-disclosure`](../recon-info-disclosure/SKILL.md), takeover candidates →
[`subdomain-takeover`](../subdomain-takeover/SKILL.md).
