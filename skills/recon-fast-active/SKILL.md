---
name: recon-fast-active
description: >-
  Fast active recon (≈60 minutes, every stage time-boxed) for authorized bug
  bounty / pentest targets — wide and shallow coverage built to win the race on
  new programs and newly added assets. Passive harvest, puredns resolve with
  trusted re-validation and 30 wildcard tests, 20k-word DNS brute force, one
  size-guarded alterx permutation round, tlsx SAN/CN pivot, httpx fingerprinting
  on default web ports (no port scanning), catch-all-aware jackpot sweep, takeover
  checks (subzy + nuclei + dangling CNAME), archive URLs, katana depth-2 JS-aware
  crawl of the top-ranked hosts, JS endpoint/secret/source-map mining,
  re-feeding late-discovered hostnames, and high-signal non-intrusive nuclei —
  ending in a ranked attack plan. Use for new programs, scope expansions,
  time-limited engagements, or a daily fast sweep. Triggers — fast recon, fast
  active recon, quick active scan, race new program, scope expansion recon,
  time-boxed recon, one hour recon.
---

# Fast active recon — one hour, wide and shallow, ranked

> Authorized targets only, at the program's rate limit (`-r`), with its required header
> (`-H`). This mode sends real traffic: DNS brute force, HTTP probing on 80/443 (**no port scanning**),
> a 79-path sweep, a depth-2 crawl and safe nuclei templates. **No L3**: no default-login,
> credential brute force, DAST/fuzz or DoS templates.

Fast active is the best-of of reconFTW's default mode, Osmedeus `fast`, pry0cc's one-shot
script, BBOT `subdomain-enum + web` and the "fast" synthesis in
[`../recon/references/01-methodology-compendium.md`](../recon/references/01-methodology-compendium.md):
**cover everything shallowly, cut any stage that overruns, push the top-N to the front.**

## 0 · Preflight (3 min)

- [ ] `scope.txt` (+ `oos.txt`) from the program page; confirm wildcard vs apex.
- [ ] Rate budget: `-r` = program limit (default 30 rps per tool; tools run sequentially).
- [ ] Required header (`X-Bugcrowd-Ninja`, `X-HackerOne-Research`, `X-Intigriti-Username`…).
- [ ] Resolvers auto-download to `~/.config/recon/` (trickest public + trusted).
- [ ] Optional: last run dir for `--prev` → new-asset diff.

## 1 · Run

```bash
/home/ram/skills/recon/scripts/recon.sh -m fast -d example.com -s scope.txt -x oos.txt \
    -r 25 -H 'X-Bugcrowd-Ninja: ‹you›' [-n 25] [--prev ./recon-example.com-fast-‹old›]
```

## 2 · The pipeline and its time-boxes

Each command in a stage is killed at its box (`FAST_BOX` in `recon.sh`, boxes sum to 60 min) — partial
results are kept, the stage is left un-done (a resume with the same `-o` retries it), and the pipeline moves on.

| # | Stage | Box | What happens |
|---|---|---|---|
| 1 | `subs_passive` | 5 min | subfinder `-all`, crt.sh, certspotter, ip.thc.org, assetfinder, findomain, chaos |
| 2 | `resolve` | 3 min | puredns public→trusted, 30 wildcard tests; records; dangling CNAMEs |
| 3 | `brute` | 5 min | puredns bruteforce, SecLists top-20k (`-w` to override) |
| 4 | `perms` | 3 min | alterx `-enrich -limit 200000` → puredns; **skipped if > 1500 names** |
| 5 | `tls_pivot` | 2 min | tlsx SAN/CN on 443 → new in-scope names |
| 6 | `probe` | 5 min | httpx on 80/443 (no port scan): status/title/tech/server/IP/CNAME/CDN/favicon/body-hash |
| 8 | `jackpot` | 3 min | 79 high-value paths × live hosts (200/401/403) → catch-all filtering; 401/403 tagged as leads |
| 9 | `takeover` | 2 min | subzy + nuclei `-tags takeover` + NXDOMAIN-CNAME |
| 10 | `archive` | 3 min | gau + waybackurls → uro |
| 11 | `crawl` | 7 min | katana `-d 2 -jc -kf all` on the **top-N ranked** hosts (`-n`, default 25) |
| 12 | `urls` / `js` | 5 min | merge; fetch ≤150 JS → jsluice, trufflehog, regex sweep; `.map` probe with `sourcesContent` |
| 13 | `refeed` | 3 min | hostnames first seen in crawl/JS → scope → dnsx → httpx |
| 14 | `nuclei` | 12 min | `-tags exposure,takeover,misconfig,panel,cve,token,config -s medium,high,critical`, `-mhe 10`, intrusive tags excluded |
| 15 | `dorks`, triage | — | query pack + `report.md`, `targets/*.txt` |

What fast mode deliberately **skips** (do it targeted afterwards, or use full active):
big-wordlist brute, second-order permutations, recursion, headless crawl,
content fuzzing, parameter brute force, screenshots.

## 3 · Hunt order after the run (the race)

1. `vulns/takeover.txt` → verify with [`../subdomain-takeover/SKILL.md`](../subdomain-takeover/SKILL.md).
2. `vulns/jackpot.txt` + nuclei crit/high → curl each, confirm real content, report.
3. `new/` (with `--prev`) — **new hosts are where the un-duped bugs are.**
4. `report.md` top-20 hosts → Burp, browse as a user, then targeted follow-ups:
   ```bash
   # content discovery on ONE promising host (Corben Leo placement: post-redirect root + asset dirs)
   ffuf -u https://dev.example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
        -ac -mc all -fc 404 -rate 10 -H 'X-Bugcrowd-Ninja: ‹you›'
   # headless crawl of an SPA (XHR endpoints)
   katana -u https://app.example.com -hl -xhr -d 3 -rl 5 -H '‹hdr›' -jsonl -o app-hl.jsonl
   # params on a juicy endpoint
   arjun -u https://api.example.com/v1/export -t 5 --stable
   ```
5. `targets/*.txt` buckets → the matching class skills.

## 4 · Exit criteria

- Top-20 hosts triaged by hand; all 🔥 items verified or discarded.
- Promising-but-deep targets queued for [`recon-full-active`](../recon-full-active/SKILL.md)
  (or targeted stages: `rm OUT/.done/content` and re-run with `-m active` on a narrowed scope).
- Daily: re-run fast with `--prev` (+ `--notify`) — monitoring beats one big scan.

## ⚑ Gotchas

- ⚑ Time-boxes trade completeness for speed — check `errors.log` for "timed out" stages and
  re-run just those (`rm OUT/.done/‹stage›`) if the target is worth it.
- ⚑ No port scanning: services on non-standard ports are only seen if passive intel
  (Shodan/Censys/InternetDB) or archived URLs mention them — check those by hand.
- ⚑ Wildcard zones: if `subs/wildcards.txt` is non-empty, brute/perm results under those
  roots were filtered — don't brute them by hand either.
- ⚑ Program says "no automated scanning" → you're in the wrong mode; use passive.
- ⚑ nuclei hits are leads; template matchers misfire on SPAs/WAF pages — reproduce manually.
