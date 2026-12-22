# Content & Endpoint Discovery

Once you have live hosts (`02`), enumerate everything the app exposes: directories,
files, endpoints, parameters, JS, source maps, API schemas, and historical URLs. This is
both target-generation (feeding other skills) and a disclosure source in its own right
(backup files, source maps, debug routes). In-scope hosts only; throttle brute-force to
program limits.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Directory & file brute-force

The workhorse. Pick wordlists by context; filter responses sanely; recurse where it
pays.

```bash
# fast, link-extracting, recursive (Rust)
feroxbuster -u https://‹TARGET› -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  --extract-links --depth 2 --scan-limit 4 --rate-limit 50

# flexible fuzzing with match/filter controls
ffuf -w raft-medium-words.txt -u https://‹TARGET›/FUZZ -mc all -fc 404 -ac -of json -o ffuf.json
```

**Wordlists** (from [SecLists](https://github.com/danielmiessler/SecLists)):
`Discovery/Web-Content/raft-*`, `directory-list-2.3-*`, `common.txt`, plus
tech-specific lists (`CMS/`, `API/`, `Programming-Language-Specific/`). Match the list to
the detected stack (`05` fingerprint) — fuzzing a `.aspx` app with PHP lists wastes
requests.

⚑ **Calibrate against false positives.** Use `-ac` (ffuf auto-calibrate) or a manual
baseline: apps that return 200 for everything need size/word/line filters (`-fs`,`-fw`,
`-fl`). A soft-404 page is the #1 cause of garbage results.

⚑ **Rate-limit.** `--rate-limit`/`-rate` + low concurrency keeps you within program
rules and avoids tripping WAFs/bans.

---

## 2. Recursive & extension sweeps

```bash
# recurse into every discovered dir
feroxbuster -u https://‹TARGET› -w words.txt --depth 3 --extract-links

# one wordlist × many extensions (finds code/backup/data variants)
ffuf -w words.txt -u https://‹TARGET›/FUZZ -e .php,.asp,.aspx,.jsp,.json,.xml,.txt,.bak,.old,.zip,.tar.gz,.config,.sql
```
★ The extension sweep over *known* paths is the highest-yield disclosure move — see §3.

---

## 3. Backup, temp & editor-swap files

Deployed-by-accident copies of real files. Append backup markers to filenames you
*already know* (from crawl/JS/source), not just to a dir wordlist.

```bash
# clusterbomb: known files × backup suffixes
ffuf -w knownfiles.txt:FILE -w suffixes.txt:SUF -u https://‹TARGET›/FILESUF -mc 200
```
Common suffix/variant set:
```
~  .bak  .bak2  .old  .orig  .save  .swp  .swo  .tmp  .copy  .1  .2  .inc
.php~  .php.bak  .php.old  .php.save  index.php.txt  app.js.map
.zip  .tar  .tar.gz  .tgz  .rar  .7z  .sql  .sql.gz  .dump      (whole-app archives)
config.php.bak  web.config.bak  .env.bak  wp-config.php.swp  database.yml.save
```
⚑ Editor swaps (`.filename.swp`, `.filename.swo`) are **dot-prefixed** — hit
`/.index.php.swp`, not `/index.php.swp`.

---

## 4. Web metafiles & well-known paths

Intended disclosures that double as route maps.
```bash
for f in robots.txt sitemap.xml sitemap_index.xml .well-known/security.txt humans.txt ads.txt \
         crossdomain.xml clientaccesspolicy.xml .well-known/change-password; do
  echo "== $f =="; curl -s "https://‹TARGET›/$f"; done
```
`robots.txt` `Disallow` entries point straight at paths devs wanted hidden. `sitemap.xml`
enumerates canonical URLs (and sometimes unlinked ones). `security.txt` gives the
disclosure contact. [WSTG metafiles](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage).

---

## 5. Crawling (active) + historical URLs (passive)

Combine a live crawl with archived URLs for maximum coverage.
```bash
# active headless crawl: parse JS, capture forms + known files
katana -u https://‹TARGET› -jc -kf all -d 3 -aff -o crawl.txt

# passive archives
gau ‹TARGET›.com | uro | anew urls.txt          # gau: Wayback + CommonCrawl + OTX + URLScan
waybackurls ‹TARGET›.com | anew urls.txt
```
[katana](https://github.com/projectdiscovery/katana) · [gau](https://github.com/lc/gau) ·
[waybackurls](https://github.com/tomnomnom/waybackurls). `uro` dedups near-identical URLs;
`anew` appends only new lines so re-runs stay incremental.

★ Archived URLs frequently expose endpoints/params the live crawl can't reach (removed
features whose handlers still exist) — a prime disclosure/forgotten-endpoint source.

---

## 6. JavaScript analysis (endpoints + secrets + source)

Modern apps hide the real API map and sometimes secrets in JS bundles.

```bash
# collect every script
subjs -i urls.txt | anew js.txt
getJS --url https://‹TARGET› --complete | anew js.txt
cat js.txt | httpx -silent -mc 200 -o js_live.txt

# extract endpoints
python3 linkfinder.py -i https://‹TARGET›/main.js -o cli
cat js_live.txt | while read u; do curl -s "$u"; done | grep -oE '"(/|https?://)[a-zA-Z0-9_./?=&-]+"' | sort -u

# extract secrets
trufflehog filesystem ./js_downloaded/ --results=verified,unknown
```
[subjs](https://github.com/lc/subjs) · [getJS](https://github.com/003random/getJS) ·
[LinkFinder](https://github.com/GerbenJavado/LinkFinder). Beautify minified bundles
(`js-beautify`) before manual review. (Full secret patterns in `06`.)

---

## 7. Source-map recovery (`.js.map`)

If source maps ship to production, you recover the **original, commented source**
(often TypeScript/JSX) — a major disclosure and a goldmine of endpoints/logic/secrets.

```bash
# probe: append .map to each JS URL
cat js.txt | sed 's/$/.map/' | httpx -silent -mc 200 -o maps.txt
# also check the sourceMappingURL comment at the end of each bundle
curl -s https://‹TARGET›/main.js | tail -c 200 | grep -o 'sourceMappingURL=.*'

# reconstruct
unwebpack-sourcemap --make-directory --local main.js.map recovered/
unwebpack-sourcemap --detect https://‹TARGET›/main.js recovered/   # auto-find + pull
```
[unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap). Recovered code is
only as complete as the map's `sourcesContent` — sometimes partial, but even partial
source reveals routes, feature flags, and hardcoded values. Hand recovered source to
`../lfi-path-traversal`, `sqli`, and `../access-control` for logic bugs.

---

## 8. API documentation & schema discovery

Finding the API contract turns blind guessing into a checklist.
```bash
ffuf -w api-docs-paths.txt -u https://‹TARGET›/FUZZ -mc 200
# common: /swagger.json /swagger-ui.html /openapi.json /v2/api-docs /v3/api-docs
#         /api-docs /api/swagger /graphql /graphiql /.well-known/openapi
```
- **Swagger/OpenAPI** → import into Burp/Postman; every documented route + its params and
  auth model is now a target. An internal/admin API doc exposed publicly is itself a
  finding (`../access-control`).
- **GraphQL** → run introspection; → `../graphql/references/02-discovery-and-introspection.md`.

---

## 9. Parameter discovery

Endpoints read params that aren't in the UI or docs. Find them, then value-fuzz.
```bash
arjun -u 'https://‹TARGET›/api/item' -m GET,POST                 # heuristic param mining
x8 -u 'https://‹TARGET›/api/item' -w params-words.txt -X GET POST # value-aware brute
paramspider -d ‹TARGET›.com                                       # params from archives
```
[arjun](https://github.com/s0md3v/Arjun) · [x8](https://github.com/Sh1Yo/x8) ·
[paramspider](https://github.com/devanshbatham/ParamSpider). Harvest candidate param
names from recovered JS/source (§6/§7) — app-specific names beat generic wordlists.

⚑ A newly discovered param is a lead for *every* injection skill (XSS, SQLi, SSRF, IDOR,
LFI) — tag it and route it, don't just note it.

---

## Output you should have after this phase

- `urls.txt` — merged live-crawl + archived URLs (deduped).
- `js.txt` / `recovered/` — scripts and any recovered source.
- Discovered directories/files (incl. backups, dotfiles, archives).
- API schema(s) and a parameter inventory per endpoint.
- A triage split: which artifacts are **targets** (→ vuln skills) and which are **leaks**
  (→ `05` to classify, `07` to escalate).
