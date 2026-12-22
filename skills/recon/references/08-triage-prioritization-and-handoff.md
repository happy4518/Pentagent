# Triage, Prioritization & Hand-off

> **Authorized targets only.** Triage reads data you already collected. The steps that re-probe, screenshot, verify or monitor send traffic again, so they need the same scope check, rate cap and identification header as the original run.

A finished `recon.sh` run is a pile: thousands of hostnames, tens of thousands of URLs, hundreds of "findings", most of them noise. This file turns the pile into a plan: what to open first, how `triage.py` ranks hosts and how to tune it, how to cluster away the clones, and which sibling skill gets each class of target. It also covers offline hunting over stored responses, recon over time, and the verification and reporting bar a recon-derived finding must clear before it goes to a program.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

> **Count check:** §A 6 · §B 5 · §C 2 · §D 3 · §E 3 · §F 3 · §G 4 · §H 7 · §I 7 · §J 2 · §K 4 = **46** numbered practices.

---

## Open in this order

| # | File in the run dir | What it is | Next |
|---|---|---|---|
| 1 | `report.md` | `triage.py` summary: counts, takeover list, nuclei crit/high/medium, jackpot hits, source maps, secrets, top-40 hosts, tech inventory, URL buckets, common params, content/Arjun hits, nuclei low/info count. There is no ports section: no mode scans ports (owner policy) | skim, then work the 🔥 sections |
| 2 | `vulns/takeover.txt` | subzy + nuclei takeover hits + dangling NXDOMAIN CNAMEs | §I5 → [subdomain-takeover](../../subdomain-takeover/SKILL.md) |
| 3 | `vulns/nuclei.jsonl` | full nuclei output; the report shows only medium and above | §I3 |
| 4 | **`vulns/jackpot.txt`** | 79-path sweep after the catch-all filter | §A5, §J1. ⚑ `report.md` lists only the first 80, so open the file directly |
| 5 | `js/secrets.txt`, `js/sourcemaps.txt` | jsluice, trufflehog (unverified) and regex hits; source maps served with `sourcesContent` | §I4 |
| 6 | `new/subs.txt`, `new/live.txt` | delta vs `--prev` | §E2, the first hunting targets |
| 7 | `targets/priority.txt` | every live URL, best score first | §B |
| 8 | `targets/‹bucket›.txt`, `targets/params-wordlist.txt` | URL buckets, target parameter vocabulary | §F |
| 9 | `content/hits.txt`, `params/arjun.txt`, `live/summary.tsv`, `osint/dorks.md` | active-mode extras and the query pack | — |

⚑ `report.md` surfaces jackpot hits, source maps, ffuf hits, Arjun params and a nuclei low/info summary, but each list is truncated (top 40–80). The report is an index; the files are the whole picture.

⚑ A `rapid` run is pure passive, so it has no `live/`, `vulns/nuclei.jsonl`, `vulns/jackpot.txt` or `js/` files, and `targets/priority.txt` is empty. Work `subs/all.txt`, `targets/‹bucket›.txt` (archive URLs) and `osint/dorks.md`; with `--resolve` it also writes `vulns/takeover.txt` and `vulns/cname-3rdparty.txt`. Run `quick` or `fast` when you need live data.

---

## §A — From pile to plan: dedupe and cluster

Most hosts in a large org are clones: parked pages, the same SSO redirect, the same CDN error, the same marketing template. Collapse them before you rank.

**▸ A1. Body-hash clustering ★.** `recon.sh` probes with `httpx -hash mmh3`, so every record carries `hash.body_mmh3`. `triage.py` already uses it: a hash seen once scores **+3**, and a hash shared by more than 10 hosts scores **−4**. To see the clusters yourself:
```bash
jq -r 'select(.hash.body_mmh3) | [.hash.body_mmh3, .url, (.status_code|tostring), (.title//"")] | @tsv' live/httpx.json \
  | sort | awk -F'\t' '{n[$1]++; r[$1]=$2"\t"$3"\t"$4} END{for(h in n) printf "%5d\t%s\n", n[h], r[h]}' | sort -n | head -60
```
The output gives the cluster size plus one representative per cluster, smallest clusters first. ⚑ Exact hashes break on CSRF tokens, nonces and timestamps. On a re-probe, use `-hash simhash` or httpx `-fd` (§A4) to group near-duplicates ([Bishop Fox, *Pose a Threat*](https://tldrsec.com/blog/pose-a-threat-how-perceptual-analysis-helps-bug-hunters/)).

**▸ A2. Favicon clustering.** `-favicon` stores the mmh3 favicon hash. Identical favicons mean the same product (Jenkins, GitLab, Fortinet, an in-house framework), and the odd one out is interesting.
```bash
jq -r 'select(.favicon) | [.favicon, .url] | @tsv' live/httpx.json | sort \
  | awk -F'\t' '{c[$1]++; u[$1]=u[$1]" "$2} END{for(f in c) print c[f]"\t"f"\t"u[f]}' | sort -n
```
Pivot on a hash with `dorks.py --favicon ‹hash›` (Shodan `http.favicon.hash:`, FOFA `icon_hash=`) to find origin servers and siblings. The query is passive, but any host it returns needs its own scope check before you touch it.

**▸ A3. Title clustering.** The commonest titles tell you what to ignore. Singleton titles are usually custom apps.
```bash
jq -r '.title // "<none>"' live/httpx.json | sort | uniq -c | sort -rn | head -30          # the noise floor
jq -r '[(.title//"<none>"), .url] | @tsv' live/httpx.json | sort \
  | awk -F'\t' '{c[$1]++; r[$1]=$2} END{for(t in c) if(c[t]==1) print t"\t"r[t]}'          # singletons
```

**▸ A4. Near-duplicate and page-type filtering (httpx v1.11+; the local v1.12 has these flags).** On a re-probe:
- `-fd` keeps only the first of each set of near-duplicate pages.
- `-kb -fpt parked,captcha` drops parked domains and captcha walls using the built-in classifier. Keep `login` pages: they are targets, not noise.

```bash
httpx -l live/urls.txt -fd -kb -fpt parked,captcha -sc -title -td -rl 20 -H "$H" -j -o live/httpx.dedup.json
```

**▸ A5. Catch-all and soft-404 elimination ★.** SPAs and custom 404 handlers answer `200` for everything, which floods `/.env` and `/.git/config` hits. `jackpot_filter.py` keeps a hit only if all three hold:
1. Its body hash differs from that host's root page.
2. The same body hash does not come back for 3 or more different paths on that host.
3. A "data" path (`.git/`, `.env`, `.json`, `.yml`, `.sql`, `heapdump`, `/v1/models` …) is not served as `text/html`.

Apply the same test by hand before believing any scanner hit:
```bash
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' -H "$H" "https://‹host›/$(openssl rand -hex 6)"   # random path
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' -H "$H" "https://‹host›/.env"                    # the "hit"
```
If both come back with the same status and size, the hit is a catch-all. ffuf's `-ac` auto-calibration applies the same idea during content discovery.

**▸ A6. Scale by clustering, review by human (Bishop Fox).** Rob Ragan and Oscar Salazar sent a small high-value path list to every Elastic Beanstalk host: **88,022 targets × 10 paths = 880,220 requests**. Fuzzy-hash clustering flagged **4,007**, and **30 minutes of human review confirmed 321 exposures**, including more than 9 GB of source via `/.git/config` ([talk summary](https://tldrsec.com/blog/pose-a-threat-how-perceptual-analysis-helps-bug-hunters/)). The `jackpot` stage is the same pattern: a short path list across many hosts, machine clustering, then human eyes on the outliers only.

---

## §B — Scoring: who gets your hours

**▸ B1. The `triage.py` attack score ★.** Each live record in `live/httpx.json` gets an additive score. `targets/priority.txt` is sorted by it. **The top `-n` of that list decides where `recon.sh` spends active traffic:** `crawl`, `content` and `shots` read it, and `crawl` refreshes it first. Scoring is therefore not cosmetic.

| Signal | Rule | Weights |
|---|---|---|
| Host words (`HOST_WORDS`) | regex on the hostname with `-` `.` `_` turned into spaces; each regex group counts once | CI/DevOps (`jenkins`, `gitlab`, `vault`, `k8s`, `argo`, `registry` …) **10** · `admin`/`console`/`mgmt` **9** · `internal`/`corp`/`staff` **9** · `dev`, `staging` **8** · monitoring (`grafana`, `kibana`, `es`, `logs`, `sentry` …) **8** · `uat`/`qa`/`test`/`sandbox`/`beta`/`preview` **7** · SSO/auth **7** · partner/billing/payments **7** · `old`/`legacy`/`bak`/`v1` **6** · API/GraphQL/gRPC/ws **6** · AI (`llm`, `mcp`, `agent`, `vector` …) **6** · VPN/mail **5** · upload/storage/origin **5** · support/CRM/ERP **5** |
| Title words (`TITLE_WORDS`) | regex on the lower-cased title | `index of /` **10** · Jenkins/Grafana/phpMyAdmin/Jupyter… **10** · setup/install wizard **9** · Swagger/OpenAPI **8** · GraphQL/GraphiQL **8** · dashboard/admin/console **8** · error/traceback/Werkzeug **7** · test/staging **6** · login **4** · default pages **3** · forbidden **3** |
| Tech (`TECH_WEIGHTS`) | first substring match per httpx `tech` entry | jenkins, phpmyadmin, adminer, jupyter **10** · struts, weblogic, coldfusion, confluence, elasticsearch, ivanti, argocd, portainer, airflow **9** · gitlab, grafana, kibana, citrix, fortinet, rabbitmq, minio, sonarqube, solr … **8** · … php **2** |
| Status (`STATUS_WEIGHTS`) | | 401 **6** · 403 **5** · 500 **5** · 405 **3** · 502/503 **3** · 200 **2** · 404 **0** |
| Port | anything except 80/443 | **+5** (rare: recon.sh probes the default web ports 80/443 only and never scans ports, so this fires only when a URL already carries a port) |
| CDN | httpx says not behind a CDN | **+2** |
| Body hash | unique / shared by >10 hosts | **+3** / **−4** |

Worked example. `https://jenkins-dev.example.com`, titled "Dashboard [Jenkins]", Jenkins tech, status 200, no CDN, unique body, scores:
- host words: `dev` 8 + `jenkins` 10
- title words: `dashboard` 8 + `jenkins` 10
- tech: 10
- status 200: +2
- no CDN: +2
- unique body: +3

Total **53**. A CDN-fronted `www` page that shares its template with 40 other hosts lands near **0**. The `Why` column in `report.md` lists the first six reasons per host.

**▸ B2. Tune the weights per program.** The weight tables are plain dicts at the top of `scripts/triage.py`. Re-running it costs no traffic: `python3 scripts/triage.py ‹out› --top 80`.
- **Add the program's own vocabulary.** Product codenames, acquired brands and internal team names, e.g. `r"\b(acmepay|legacyco|atlas)\b": 7`.
- **Remove false matches:**
  - `v1`, `ws`, `ai` and `ci` match short labels on unrelated hosts.
  - Title words are word-bounded (`\btest\b`, `\bdev\b`), so "latest"/"contest" no longer score; extend the same way when you add words.
- **Use negative weights.** The sum is additive, so a negative entry pushes noise down: `r"\b(www|blog|news|press|careers|jobs|marketing|static|img|images)\b": -6`.
- **Reward deep-path hosts if the program pays for them.** Root 404 scores 0 today. Add `404: 4` to `STATUS_WEIGHTS`, since a 403 or 404 on `/` doesn't mean the host is dead ([Wiz masterclass](https://www.wiz.io/bug-bounty-masterclass/reconnaissance/overview)).

⚑ Tune **before** the `crawl`, `content` and `shots` stages. To re-target them on an existing run, edit the weights, then delete `.done/crawl`, `.done/content` and `.done/shots` and resume with the same `-o`.

**▸ B3. Compare with Ars0n's ROI model and borrow its hygiene signals.** [Ars0n Framework v2](https://github.com/R-s0n/ars0n-framework-v2) scores **neglect**:
- root 404: **+50**
- expired, self-signed or mismatched TLS: **+25 each**
- missing CSP: **+10**
- caching headers on dynamic content: **+10**
- each known-vulnerable tech: **+3**
- each endpoint found: **+1 to +3**
- above 100: manual focus

`triage.py` scores **function and environment** instead: what the host is (admin, CI, staging) and what runs on it. Neither weight set has been validated. Hosts that rank high on both are the best bets. To add the hygiene axis cheaply (one TLS handshake per host):
```bash
jq -r '.host' live/httpx.json | sort -u | python3 scripts/scope.py -s scope.txt \
  | tlsx -silent -ex -ss -mm -c 10 -j -o dns/tls-hygiene.jsonl
jq -r 'select(.expired or .self_signed or .mismatched) | .host' dns/tls-hygiene.jsonl | sort -u   # field names [U]: check one record
grep -rLi '^content-security-policy:' live/responses 2>/dev/null | head                         # active mode: responses lacking CSP
```

**▸ B4. Haddix's visual rule as a filter.** Skip hosts that redirect to the main site, and help or OWA portals. Prioritize custom apps that sit apart from the main site ([TBHM v3 notes](https://pentester.land/blog/levelup-2018-the-bug-hunters-methodology-v3/)). The probe records `location`, so the rule can be applied mechanically:
```bash
jq -r 'select((.location//"") | test("^https?://(www\\.)?example\\.com/?$")) | .url' live/httpx.json > targets/redirects-to-main.txt
grep -vxFf targets/redirects-to-main.txt targets/priority.txt > targets/priority.custom.txt
```

**▸ B5. Endpoint→bug-class tagging (InsiderPhD) = URL buckets.** Katie Paxton-Fear's habit is to tag each endpoint by bug shape while recon runs: IDs suggest IDOR, reflected input suggests XSS, multi-step flows suggest logic flaws, and big JSON suggests data exposure ([talk notes](https://gist.github.com/ayadim/ef6aec09b7ab2b6712331d7f6dd6dae8)). `triage.py` automates the cheap part with 13 regex buckets over `urls/all.txt`, which become the `targets/‹bucket›.txt` files (§F1). One URL can land in several buckets: `url=` is both a redirect and an SSRF candidate. A bucket is a hypothesis, not a finding.

⚑ Buckets come mostly from archives, so many URLs are stale. Re-probe a bucket before you invest in it:
```bash
httpx -l targets/ssrf-params.txt -mc 200,301,302,401,403 -sc -title -rl 10 -H "$H" -o targets/ssrf-params.live.txt
```

---

## §C — Screenshot triage

**▸ C1. gowitness report server.** In active mode `recon.sh` screenshots the top 500 scored URLs into `shots/png/` and records them in `shots/gowitness.sqlite3`.
```bash
gowitness report server --db-uri sqlite://‹out›/shots/gowitness.sqlite3 --screenshot-path ‹out›/shots/png
# → http://127.0.0.1:7171  (default bind is localhost; keep it that way, it's target data)
```
⚑ `recon.sh` writes images to `shots/png` (`-s ./png`), but `report server` defaults to `./screenshots` — always pass `--screenshot-path` (the hint `recon.sh` prints includes it).

Scan the gallery for:
- old-looking UIs
- default install or "it works" pages
- login portals that are not behind the corporate SSO
- admin consoles
- framework error pages
- directory listings
- "STAGING" banners

Haddix's advice is to defer screenshots to a second pass. Metadata (title, tech, favicon) triages faster.

**▸ C2. ML pre-sort with eyeballer.** Bishop Fox's [eyeballer](https://github.com/BishopFox/eyeballer) labels screenshots as `old-looking`, `login`, `webapp`, `custom404` or `parked`. **old-looking + login** is the classic high-yield combination.
```bash
python3 eyeballer.py --weights bishop-fox-pretrained-v3.h5 predict ‹out›/shots/png/
```
⚑ The model expects roughly a 1.6:1 aspect ratio. gowitness defaults to 1280×720 (1.78:1), so re-shoot the candidates with `--chrome-window-x 1440 --chrome-window-y 900` for better accuracy.

---

## §D — Technology → CVE mapping

**▸ D1. `nuclei -as`.** This mode detects tech with wappalyzer and then runs only the templates tagged for what it found. That is an order of magnitude fewer requests than a full run ([PD nuclei guide](https://projectdiscovery.io/blog/ultimate-nuclei-guide)).
```bash
nuclei -l live/urls.txt -as -rl 20 -c 10 -bs 10 -mhe 10 \
  -etags dos,intrusive,fuzz,bruteforce,default-login -H "$H" -jsonl -o vulns/nuclei-as.jsonl
```

**▸ D2. Known-exploited first.** Templates v10.5+ carry `kev` (the CISA KEV catalog) and the new `vkev` tag:
```bash
nuclei -l live/urls.txt -tags kev,vkev -rl 20 -c 10 -H "$H" -jsonl -o vulns/nuclei-kev.jsonl
nuclei -l live/urls.txt -tags ‹tech› -severity critical,high -rl 20 -H "$H"     # per detected stack
```
⚑ These tags need nuclei v3 plus current templates. The local box's v2.9.15 needs upgrading first (`07` §1.6).
⚑ Some high-profile CVEs, such as React2Shell (CVE-2025-55182), circulate with fake PoCs. Use vetted templates only, and prove vulnerable *behavior*, never just a version banner (§I3).

**▸ D3. Rare-tech histogram and versioned stacks.** Every hunter runs the same templates, so template hits are a duplicate race. The custom bugs live in the rare stacks.
```bash
jq -r '.tech[]?' live/httpx.json | sort | uniq -c | sort -n | head -30                          # rarest first
jq -r '.url as $u | .tech[]? | select(test(":")) | [., $u] | @tsv' live/httpx.json | sort      # "Product:version" pairs
```
Map each version to vendor advisories, GitHub Security Advisories and NVD, then hand the matches to manual testing. The "Technology inventory" section of `report.md` is the same histogram with counts.

---

## §E — What to hunt first

**▸ E1. Decision tree ★.**

```text
finished run dir
│
├─ vulns/takeover.txt non-empty? ───────── yes → confirm dangling + provider "unclaimed" (I5) → subdomain-takeover → report fast
├─ nuclei crit/high/medium in report.md? ─ yes → re-run that template with -debug, reproduce by hand (I1, I3) → report
├─ vulns/jackpot.txt hits? ─────────────── yes → open each body: real data, not an SPA shell?
│                                                 ├─ .git / .env / heapdump / backups ─→ recon-info-disclosure (+ I4 for any secret)
│                                                 ├─ swagger / openapi / graphql ──────→ F3 → api-security / graphql
│                                                 └─ /mcp, /sse, /api/tags, /v1/models → unauthenticated AI/MCP surface → access-control
├─ js/secrets.txt candidates? ──────────── yes → drop test / publishable-by-design keys, validate minimally (I4)
├─ new/ subs or live (from --prev)? ─────── yes → new assets FIRST (E2)
├─ top of targets/priority.txt
│     ├─ CI/CD, admin, monitoring, setup wizard ─→ unauthenticated functions? → access-control / auth
│     ├─ SSO / login / OAuth / identity hosts ───→ auth, oauth-saml, jwt
│     ├─ api / graphql / gateway hosts ──────────→ api-security, graphql, idor
│     ├─ 401 / 403 hosts ────────────────────────→ access-control (403 bypass), content discovery from the app root
│     └─ non-standard ports (report.md) ────────→ same as above, usually less duplicated
├─ targets/‹bucket›.txt ────────────────── re-probe (B5), then hand to the class skill (F1)
└─ nothing hot → walk the main app by hand: features, roles, flows (zseano) → business-logic / idor
```

**▸ E2. New-asset-first ★.** New assets have the highest bug density and the lowest duplicate rate. Being first is the whole advantage of recon over time ([anew](https://github.com/tomnomnom/anew) + [notify](https://github.com/projectdiscovery/notify) diffing; Gunnar Andrews, Detectify Labs). Every `--prev` run writes `new/subs.txt` and `new/live.txt`. Run the jackpot sweep, `nuclei -as` and a manual walkthrough on those hosts before anything else. Also treat status *transitions* as new (§H6).

**▸ E3. Focus on one host at a time, and set a time limit per host.** Corben Leo's pattern ([CTBB Ep.21](https://www.criticalthinkingpodcast.io/episode-21-chill-chat-with-legendary-dod-hacker-corben-leo/)) is broad recon until a host looks interesting, then deep work on that one host:
- Fuzz from where the app lives, not from `/`. If `/` redirects to `/dashboard`, fuzz `/dashboard/FUZZ`.
- Recurse into every folder you discover.
- Fuzz inside `/js/` and `/static/` too.
- Move on as soon as the wordlists come up empty.

Write the time limit into your notes (§K3) so a dead host doesn't eat the day.

---

## §F — Hand-off to the class skills

**▸ F1. Bucket → skill map.** `triage.py` writes each bucket to `targets/‹bucket›.txt`:

| Bucket file | Typical signal | Hand to | First move |
|---|---|---|---|
| `redirect-params.txt` | `next=` `url=` `return_to=` `continue=` `redirect_uri=` | [open-redirect](../../open-redirect/SKILL.md), [oauth-saml](../../oauth-saml/SKILL.md) | prove the real browser landing origin, then chain into OAuth `redirect_uri` |
| `ssrf-params.txt` | `url=` `webhook=` `image=` `feed=` `proxy=` `pdf=` | [ssrf](../../ssrf/SKILL.md) | out-of-band callback first, internal targets later |
| `file-params.txt` | `file=` `path=` `template=` `lang=` `download=` | [lfi-path-traversal](../../lfi-path-traversal/SKILL.md) | traversal and encoding ladder on one parameter |
| `idor-params.txt` | `id=` `user_id=` `order=` `tenant=` `org_id=` | [idor](../../idor/SKILL.md), [access-control](../../access-control/SKILL.md) | two accounts, swap identifiers |
| `sqli-ish.txt` | `q=` `sort=` `order_by=` `filter=` `column=` | [sqli](../../sqli/SKILL.md), [nosqli](../../nosqli/SKILL.md) | sort/order parameters: boolean and time differentials |
| `xss-ish.txt` | `q=` `msg=` `error=` `name=` `callback=` | [xss](../../xss/SKILL.md) | map the reflection context first |
| `auth-flows.txt` | `/oauth` `/saml` `/reset` `/2fa` `/token` `jwks` `.well-known` | [auth](../../auth/SKILL.md), [oauth-saml](../../oauth-saml/SKILL.md), [jwt](../../jwt/SKILL.md) | map the flow end to end in Burp |
| `api.txt` | `/api` `/v1` `/graphql` `/rpc` `/odata` | [api-security](../../api-security/SKILL.md), [graphql](../../graphql/SKILL.md) | find the spec (F3); check old versions next to new ones |
| `api-specs.txt` | swagger, openapi, redoc, graphiql, Postman collection | [api-security](../../api-security/SKILL.md) | import it (F3) |
| `sensitive-files.txt` | `.env` `.git` `.bak` `.sql` `.pem` `.zip` `.yml` | [recon-info-disclosure](../../recon-info-disclosure/SKILL.md) | catch-all test (A5) before anything else |
| `admin-debug.txt` | `/admin` `/actuator` `/debug` `/phpinfo` `/server-status` `/_profiler` | [access-control](../../access-control/SKILL.md), [recon-info-disclosure](../../recon-info-disclosure/SKILL.md) | is it reachable unauthenticated? Which roles? |
| `upload.txt` | `/upload` `/import` `/attachment` `/avatar` | [file-upload](../../file-upload/SKILL.md) | extension/content-type matrix, where files are served |
| `js.txt` | `.js` `.mjs` `.map` | this skill's JS-mining reference (`04`) | endpoints, secrets, source maps |

Hand-offs from outside the buckets:

| Output | Hand to |
|---|---|
| `vulns/takeover.txt`, `vulns/cname-3rdparty.txt`, `dns/nxdomain-cname.txt` | [subdomain-takeover](../../subdomain-takeover/SKILL.md) |
| `js/secrets.txt`, `js/sourcemaps.txt`, `content/hits.txt`, `vulns/jackpot.txt` | [recon-info-disclosure](../../recon-info-disclosure/SKILL.md) |
| cache headers (`X-Cache`, `CF-Cache-Status`, `Age`) on dynamic pages (G3) | [web-cache](../../web-cache/SKILL.md) |
| ACAO reflection or `null` origin with credentials (G3) | [cors](../../cors/SKILL.md) |
| shared IPs and load balancers, "backend not found" defaults, TLS names with no DNS | [host-header-attacks](../../host-header-attacks/SKILL.md) (vhost/Host-header routing) |

**▸ F2. Feed the target's own vocabulary back.** `targets/params-wordlist.txt` lists every parameter name seen in the target's URLs, most frequent first. Generic lists never contain names like `acmeLedgerId`.
```bash
arjun -u https://‹host›/api/v2/orders -w ‹out›/targets/params-wordlist.txt -t 2 --rate-limit 5 --stable --headers "$H"
x8 -u "https://‹host›/api/v2/orders" -w ‹out›/targets/params-wordlist.txt -c 1 -d 200 -H "$H"
```

**▸ F3. Import every API spec you find.** Sources:
- `targets/api-specs.txt`
- jackpot hits on `/swagger.json`, `/v2/api-docs`, `/v3/api-docs`, `/openapi.json` and `/graphql`
- the Next.js `_buildManifest.js` route list

Load specs into Burp or Postman so every operation is in the site map, then test authorization per operation ([api-security](../../api-security/SKILL.md), [idor](../../idor/SKILL.md)). For GraphQL, try introspection first, then schema recovery when introspection is off ([graphql](../../graphql/SKILL.md)).

---

## §G — Offline hunting over stored responses

**▸ G1. Store once, grep forever ★.** Active mode probes with `httpx -sr -srd live/responses`: every response (headers + body) lands on disk. In other modes, or for a fresh corpus:
```bash
httpx -l live/urls.txt -sr -srd live/responses -rl 20 -t 25 -H "$H" -silent      # live corpus (one request per URL)
waymore -i example.com -mode B -oU urls/waymore.txt -oR archive-responses/       # archived bodies: zero target traffic
```
Together with `js/files/` this gives you a corpus you can query a hundred ways without sending another packet. ([pry0cc, one-shot recon](https://projectdiscovery.io/blog/building-one-shot-recon)). ⚑ The httpx on-disk layout varies between versions, so always `grep -r` the whole directory.

**▸ G2. gf patterns.** [gf](https://github.com/tomnomnom/gf) wraps grep in named patterns. Install the JSON files first (`07` §1.2); `gf -list` shows what is installed.
```bash
cd ‹out›
for p in aws-keys s3-buckets firebase cors debug-pages php-errors upload-fields takeovers http-auth json-sec; do
  printf '== %s: ' "$p"; gf "$p" live/responses js/files 2>/dev/null | wc -l; done
# URL-class patterns (1ndianl33t/Gf-Patterns): xss ssrf sqli lfi rce redirect idor ssti interestingparams
for p in ssrf redirect lfi idor sqli; do gf "$p" < urls/all.txt | sort -u > "targets/gf-$p.txt"; done
```

**▸ G3. Raw grep list for headers and bodies.** Count the files per class, then open the class that matches your next skill:
```bash
R=‹out›/live/responses
declare -A P=(
  [cors]='^access-control-allow-origin: *(null|https?://)'                         # → cors (check allow-credentials)
  [cookie-scope]='^set-cookie:.*domain=\.'                                          # parent-domain cookies → takeover impact, auth
  [versions]='^(server|x-powered-by|x-aspnet-version|x-generator): *[^ ]*[0-9]'     # → D3
  [stacktrace]='(traceback \(most recent call last\)|whitelabel error page|werkzeug|exception in thread|\.java:[0-9]+\))'
  [internal-ip]='\b(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b'   # → ssrf targets
  [sourcemap]='sourceMappingURL='                                                   # → source-map recovery
  [nextjs]='(__NEXT_DATA__|_buildManifest\.js)'                                     # → route lists incl. auth-gated pages
  [upload]='<input[^>]+type=.?file'                                                 # → file-upload
  [debug]='(x-debug-token|phpinfo\(\)|_profiler|debug *= *true)'                    # → recon-info-disclosure
  [cache]='^(x-cache|cf-cache-status|x-varnish|age):'                               # → web-cache
  [jsonp]='[?&](callback|jsonp)='                                                   # → xss
  [secret-ish]='(api[_-]?key|client[_-]?secret|access[_-]?token|passw(or)?d)[^a-z0-9]{1,5}[:=]'
  [fingerprint]='(x-jenkins|dana-na|x-amz-bucket-region|x-goog-|x-ms-request-id)'   # product / cloud tells
)
for k in "${!P[@]}"; do printf '%-13s %s\n' "$k" "$(grep -rliE "${P[$k]}" "$R" 2>/dev/null | wc -l)"; done | sort
grep -rliE "${P[cors]}" "$R"          # list the files for one class
```

**▸ G4. One-day sweeps and wordlists from the corpus ★.** When a new CVE or product fingerprint drops, grep the stored corpus for its tell instead of re-scanning. You get the candidate hosts in seconds with zero traffic, ahead of everyone still running scanners. streaak used meg plus gf for exactly this, e.g. `dana-na` for Pulse Secure ([Detectify](https://blog.detectify.com/industry-insights/streaak-my-recon-techniques-from-2019/)). The same corpus feeds `tok` and `unfurl` wordlists (`07` §5).

---

## §H — Continuous recon and monitoring

**▸ H1. `recon.sh --prev` on a schedule ★.** Each run diffs `subs/all.txt` and `live/urls.txt` against a previous run dir into `new/`. `--notify` pushes the delta through `notify -bulk`, which needs `~/.config/notify/provider-config.yaml`.
```cron
PATH=/home/‹user›/.pdtm/go/bin:/home/‹user›/go/bin:/home/‹user›/.local/bin:/usr/local/bin:/usr/bin:/bin
# daily 06:17 — passive delta (zero target HTTP); weekly Sunday 07:05 — quick delta (light probe)
17 6 * * *  cd ~/bb/example && set -a && . ~/.config/recon/keys.env && set +a && P=$(ls -d recon-example.com-passive-* 2>/dev/null | tail -1); ~/skills/recon/scripts/recon.sh -m passive -d example.com -s scope.txt ${P:+--prev "$P"} --notify --yes >> cron.log 2>&1
5 7 * * 0   cd ~/bb/example && set -a && . ~/.config/recon/keys.env && set +a && P=$(ls -d recon-example.com-quick-* 2>/dev/null | tail -1); ~/skills/recon/scripts/recon.sh -m quick -d example.com -s scope.txt -r 10 -H 'X-HackerOne-Research: ‹user›' ${P:+--prev "$P"} --notify --yes >> cron.log 2>&1
```
- `P` is computed before the new run creates its directory, so it points at the previous run.
- The `YYYYmmdd-HHMM` suffix sorts correctly with `ls`.
- `--yes` is required, because cron cannot answer the authorization prompt.

⚑ Recurring *active* automation is still automated traffic. Confirm the program tolerates it, and keep scheduled runs rapid, passive or quick.

For the cheapest daily delta (about 2–3 minutes, zero target traffic, no scope file or `--yes` needed), use `recon.sh -m rapid -d example.com ${P:+--prev "$P"} --notify` with `P` pointing at the last `recon-example.com-rapid-*` dir. It diffs `subs/all.txt` only, because rapid probes nothing.

**▸ H2. "Seen-ever" master lists with `anew`.** `--prev` compares against *one* run, so hosts that flap (CDN timeouts, 429s) keep showing up as new. A cumulative list fixes that ([anew](https://github.com/tomnomnom/anew)):
```bash
O=recon-example.com-quick-20261205-0617
anew ~/bb/example/seen-subs.txt < $O/subs/all.txt  > $O/new/subs.ever.txt
anew ~/bb/example/seen-live.txt < $O/live/urls.txt > $O/new/live.ever.txt
cat $O/new/*.ever.txt | notify -bulk -id recon -rl 1
# classic always-on pipe, scope-gated:
subfinder -d example.com -all -silent | python3 scripts/scope.py -s scope.txt | puredns resolve -r ~/.config/recon/resolvers.txt -q \
  | anew subs.txt | httpx -silent -sc -title -td -rl 10 -H "$H" | anew web.txt | notify -bulk -id recon
```

**▸ H3. Git as the change log (sw33tLie).** Commit normalized outputs every run to a private repo. `git log -p` then shows what changed and when, with no extra infrastructure ([Implementing Recon Over Time](https://www.bugcrowd.com/resources/levelup/implementing-recon-over-time/)). Filter rate-limit noise before you commit:
```bash
cd ~/bb/example/state && cp ../$O/subs/all.txt subs.txt \
  && jq -r '[.url, (.status_code|tostring), (.title//"")] | @tsv' ../$O/live/httpx.json | grep -vP '\t(429|5\d\d)\t' | sort > live.tsv \
  && git add -A && git commit -qm "run $O" && git diff HEAD~1 --stat
```
hakluke's variant is to timestamp every record in a database, so "what appeared in the last hour" becomes a single query ([Detectify Labs](https://labs.detectify.com/2021/11/30/hakluke-creating-the-perfect-bug-bounty-automation/)).

**▸ H4. JS change monitoring.** New endpoints show up in bundles before they show up anywhere else. Track bundles by **logical name**, because hashed filenames change on every deploy ([jsmon](https://github.com/robre/jsmon); Sam Erb's webpack-diff alerts, [CTBB Ep.48](https://www.criticalthinkingpodcast.io/episode-48-mvh-defcon-black-badge-googler-sam-erb/)):
```bash
mkdir -p jsmon; while read -r u; do
  n=$(basename "${u%%\?*}" | sed -E 's/[.-][0-9a-f]{8,}\././')          # main.3f9a1c2b.js → main.js
  curl -s -H "$H" "$u" -o "jsmon/$n.new" && jsluice urls "jsmon/$n.new" | jq -r .url | sort -u > "jsmon/$n.urls.new"
  [ -f "jsmon/$n.urls" ] && comm -13 "jsmon/$n.urls" "jsmon/$n.urls.new" | sed "s|^|[$n] |"
  mv "jsmon/$n.urls.new" "jsmon/$n.urls"
done < js-entry-urls.txt | notify -bulk -id js
```
Diff published API specs and changelogs the same way. A new endpoint is a lead with a deadline ([CTBB Ep.109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/)).

**▸ H5. Certificate Transparency stream monitoring.** A new certificate usually means a new deployment, hours before it is linked anywhere:
```bash
certstream --json | jq -r '.data.leaf_cert.all_domains[]' | grep -E '(^|\.)example\.com$' | sed 's/^\*\.//' \
  | python3 scripts/scope.py -s scope.txt | anew ct-seen.txt | notify -id ct
# polling alternative (cron every 30 min) when the stream is down:
curl -s "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' | sed 's/^\*\.//' | python3 scripts/scope.py -s scope.txt | anew ct-seen.txt | notify -id ct
```
⚑ The public CertStream endpoint has had uptime problems, and the Python server is archived. Self-host `certstream-server-go`, or poll Cert Spotter ([CaliDog CertStream](https://github.com/CaliDog)).

**▸ H6. Track transitions, not just additions, and keep alerts quiet.**
- Transitions worth alerting on: NXDOMAIN → live, 403 → 200, a new open port in InternetDB/Shodan data (passive; recon.sh never scans ports), a new tech, a new certificate issuer.
- Alert only on deltas. Suppress zones listed in `subs/wildcards.txt`, and rate-limit notify (`-rl 1`).
- Status transitions between two runs:
```bash
join -t$'\t' <(jq -r '[.url,(.status_code|tostring)]|@tsv' $PREV/live/httpx.json | sort) \
             <(jq -r '[.url,(.status_code|tostring)]|@tsv' $O/live/httpx.json    | sort) | awk -F'\t' '$2!=$3{print $1, $2"→"$3}'
```

**▸ H7. Keep scope in sync.** Programs add and drop assets. A newly added wildcard is worth as much as a new subdomain, and a dropped one must stop being scanned on the next cron run. Pull scope automatically from bbscope or bounty-targets-data, diff it against `scope.txt` before each scheduled run ([sw33tLie](https://www.bugcrowd.com/resources/levelup/implementing-recon-over-time/)), and check Chaos's per-program index (`07` §3).

---

## §I — Verification standards before reporting

Nothing leaves your machine as a report until it passes every applicable step below. Scanner output is a lead, never evidence.

**▸ I1. Reproduce by hand from a clean state.**
- Use Burp or `curl` with your identification header, from a fresh session.
- Capture the full request and response with UTC timestamps.
- Reproduce twice to rule out caches and transient errors.
- If you can't reproduce it without the tool, you don't understand it well enough to report it.

**▸ I2. Re-check scope at report time.**
- `python3 scripts/scope.py -s scope.txt --check ‹url›` must print `IN`.
- The program page must list the asset, or a wildcard covering it, and must not list it under exclusions.
- Check who owns the bug. A hostname pointing at a third-party SaaS can be in scope while the SaaS *platform's* own behavior is not: a vendor's built-in redirect or default page is the vendor's issue, not the program's. Prove the bug is in the target's configuration or code.

**▸ I3. Kill false positives deliberately.**
- **Catch-alls:** compare against a random path (A5).
- **SPA shells answering 200**, WAF block pages and honeypots.
- **Nuclei hits:** re-run the single template with `-debug` to see exactly which matcher fired:
  ```bash
  nuclei -u ‹url› -id ‹template-id› -H "$H" -debug
  ```
- **Version-only CVE matches:** demonstrate the vulnerable behavior with the minimum safe PoC. A banner proves nothing.

**▸ I4. Secrets: prove liveness minimally, never use them.**
- Many programs forbid using discovered credentials at all. If so, report with context and leave the key unverified.
- Where verification is allowed, make **one read-only identity call** to the *provider*, not the target, and stop.
- Never list, read or write data with the key, and never pivot.
- Record only the key prefix, redact the rest everywhere, and ask the program to rotate it.
```bash
AWS_ACCESS_KEY_ID=AKIA… AWS_SECRET_ACCESS_KEY=‹…› aws sts get-caller-identity     # identity only — no list/get calls
curl -s -H "Authorization: Bearer xoxb-‹…›" https://slack.com/api/auth.test | jq '{ok, team, user}'
curl -s -H "Authorization: Bearer ghp_‹…›" https://api.github.com/user | jq '{login, type}'
trufflehog analyze                                                                   # interactive permission analysis
```
Some keys are public by design: Supabase `sb_publishable_` or anon keys, Firebase web config, restricted Maps keys. The bug there is what the key *unlocks* (missing RLS, open rules), not the key itself.

**▸ I5. Takeovers: confirm, don't claim.**
- Confirm the record is dangling: `dnsx -cname -resp`, plus a direct lookup of the CNAME target.
- Confirm the provider's "unclaimed" fingerprint against [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz).
- Claim the resource only if the program explicitly allows PoC claims. If it does, serve one benign marker at an unguessable path, collect nothing, and release the resource after triage ([subdomain-takeover](../../subdomain-takeover/SKILL.md)).

**▸ I6. Check for duplicates and exclusions before writing.**
- Read the program's exclusion list. Common exclusions:
  - missing security headers
  - SPF/DMARC
  - version disclosure
  - clickjacking on non-sensitive pages
  - self-XSS
  - open redirect without impact
  - rate limits on unauthenticated endpoints
  - unrestricted Maps keys
- Read the program's disclosed reports.
- Ask whether the asset is so old that everyone has hit it. If it is new, report quickly; speed decides duplicates.

**▸ I7. Establish impact before you write.** A recon finding is only worth its consequence. Show what the exposure enables:
- what the secret can reach
- which unauthenticated operation the exposed spec leads to
- which cookies or OAuth `redirect_uri` allowlists trust the taken-over subdomain

See [recon-info-disclosure → exploitation and impact](../../recon-info-disclosure/references/07-exploitation-and-impact.md). If the impact is speculative, it's not ready.

---

## §J — Reporting recon findings

**▸ J1. Severity calibration for info-disclosure-type findings.** These are typical outcomes. The program's rating policy (CVSS for HackerOne, VRT for Bugcrowd, its own table elsewhere) always wins.

| Finding | Usually | Goes up when | Goes down / excluded when |
|---|---|---|---|
| Live cloud/SaaS secret (AWS, GCP service account, Stripe `sk_live_`, Supabase `sb_secret_`, GitHub PAT) | High–Critical | write/admin permissions, production data reachable | test-mode key, already revoked, publishable by design |
| Supabase / Firebase backend readable without auth (missing RLS, open rules) | High–Critical | PII, or writes allowed | only public data exposed |
| `.git/` exposed and the repo reconstructable | High | secrets in history, production source | only `.git/HEAD`, or an empty repo → Low/Info |
| `.env` / config file with live credentials | High–Critical | credentials verified live (I4) | placeholder or example values → Info |
| Spring `/actuator/heapdump`, unmasked `/actuator/env` | High | heapdump downloadable (secrets in memory) | only `/health` or `/info` → Info |
| Subdomain takeover, proven claimable | Medium–High | parent-domain cookies, OAuth/CSP/CORS trust in that subdomain | fingerprint only, not claimable → not reportable |
| Unauthenticated MCP / LLM endpoint (`/mcp`, `/sse`, `:11434/api/tags`) | Medium–High | `tools/list` exposes actions, private models or data | intentionally public demo |
| Directory listing | Info–Medium | sensitive files listed | static assets only |
| Source maps with `sourcesContent` | Info–Low | they reveal secrets or hidden routes that lead to a real bug (report that bug) | plain front-end code; often excluded |
| Swagger / GraphQL introspection exposed | Info | it leads to an unauthenticated or IDOR operation (report that) | public API docs by design |
| `phpinfo`, debug pages, framework profilers | Low | env vars with secrets, an interactive console | — |
| Stack traces, version banners, internal IPs and hostnames | Info | only as part of a chain | usually excluded |
| Web API key in JS (`AIza…`) | Info | unrestricted *and* a billable abuse the program accepts | most programs exclude it |
| Admin login page reachable | Info | unauthenticated functions behind it (test default creds only if allowed) | a login page alone is not a bug |

**▸ J2. Report checklist.**
- [ ] **Title** in the form ‹class› in ‹exact asset› allows ‹impact›.
- [ ] **Asset** exactly as the program lists it; `scope.py --check` says IN (I2).
- [ ] **Steps to reproduce** from a clean state, with copy-pasteable `curl` that includes your identification header.
- [ ] **Evidence:** raw request and response, UTC timestamps, screenshots, **secrets redacted** (first 4 and last 4 characters at most).
- [ ] **Impact:** what an attacker gets, the data classes, who is affected, the chain (I7).
- [ ] **Restraint statement:** what you did *not* do. No data downloaded beyond the PoC, no credential use beyond one identity call, takeover released.
- [ ] **How you found it:** one line (e.g. "CT log + jackpot sweep"). It helps triage and shows the report isn't a raw scanner dump.
- [ ] **Remediation:** rotate the key, remove the file, delete the DNS record, enable RLS, restrict the actuator.
- [ ] **Severity justification:** CVSS vector or VRT category, calibrated against J1.
- [ ] **One root cause per report.** The same leaked key across ten hosts is one report unless the program says otherwise.
- [ ] **No raw scanner output** as the body. Put it in an appendix if it is needed at all.

---

## §K — Note-taking and data hygiene

**▸ K1. One workspace per program, provenance intact.**
```text
~/bb/‹program›/
├── scope.txt  oos.txt            # copied from the program page, dated
├── recon-‹domain›-‹mode›-‹ts›/   # untouched run dirs: run.meta + commands.log + scope-rejected.txt = provenance
├── state/                        # private git repo for diffs (H3)
├── seen-subs.txt  seen-live.txt  # anew master lists (H2)
├── leads.tsv                     # K3
├── notes.md                      # hypotheses, app model, roles, flows
└── evidence/‹report-id›/         # requests, responses, screenshots (redacted copies only)
```
Keep run dirs intact. `run.meta` and `commands.log` answer "what did you send to X, when, and with which header?" if traffic is ever disputed.

**▸ K2. Treat target data as confidential.**
- Keep it on an encrypted disk.
- Never paste it into third-party services, pastebins or hosted LLMs unless the program allows it (`07` §7.3).
- Keep found secrets in a separate `chmod 600` file. Use redacted forms in notes and reports.
- Delete PII beyond what the PoC requires.
- Purge program data when the program closes, or as its data-handling policy requires.
- Never commit API keys or target secrets to the `state/` repo. Add `*.env`, `keys*` and `evidence/` to `.gitignore`.

**▸ K3. Keep a lead ledger and a coverage record.** One line per lead, with a status, so nothing is tested twice or forgotten:
```text
# leads.tsv
date        host                       class          status     notes / report
2026-12-05  api.example.com            idor           testing    /v2/orders/{id} — 2 accounts ready; box 90 min
2026-12-05  jenkins-dev.example.com    access-control dead       SSO-gated, no anon read
2026-12-06  cdn-old.example.com        takeover       reported   H1 #‹id› — claimed + released per policy
```
Per host, also note which classes you have already tested and with which roles. Coverage gaps are where the next bug is.

**▸ K4. Make automation-derived findings reproducible.**
- Record the tool and template version (`nuclei -version`, the templates release) next to any finding that came from automation.
- Paste the exact command from `commands.log` into the report appendix.

Template behavior changes between releases, and triage will ask how to re-run your detection.
