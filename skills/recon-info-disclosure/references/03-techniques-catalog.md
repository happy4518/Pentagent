# Recon & Information-Disclosure Technique Catalog (55+)

The core of this skill. Each entry (`▸`) is a distinct technique with a concrete
command/method and when to use it. Grouped §A–§H. Foundation is PortSwigger
(Information disclosure) and OWASP WSTG (Information Gathering); advanced entries draw on
HackTricks, the TomNomNom/ProjectDiscovery tool ecosystem, Jhaddix's methodology, and
real bounty writeups. Run active entries against **in-scope assets only**, throttled to
program limits. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

> **Count check:** §A 8 · §B 10 · §C 10 · §D 7 · §E 12 · §F 8 · §G 5 · §H 5 =
> **65** distinct techniques. Pick by phase (`01` loop) and surface.

---

## §A — Passive intelligence & OSINT (no packets to target)

**▸ A1. Certificate Transparency enumeration ★.** Pull every hostname from logged TLS
certs — richest passive subdomain source.
```bash
curl -s 'https://crt.sh/?q=%25.‹TARGET›.com&output=json' | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u
```

**▸ A2. Passive aggregator sweep ★.** Query 30+ OSINT sources at once (SecurityTrails,
VT, Shodan, Censys, Chaos) via one tool.
```bash
subfinder -d ‹TARGET›.com -all -silent      # add API keys for depth
```

**▸ A3. Recursive OSINT with bbot.** Modular, recursive — discovered assets feed the next
round; passive flag keeps it off the target.
```bash
bbot -t ‹TARGET›.com -f subdomain-enum -rf passive
```

**▸ A4. Web-archive URL harvesting ★.** Historical URLs reveal dead endpoints, old
params, and removed files that still exist.
```bash
gau ‹TARGET›.com ; echo ‹TARGET›.com | waybackurls ; katana -u ‹TARGET›.com -passive
```
Use when you want endpoints/params without crawling the live site.

**▸ A5. Internet-scanner database query.** Find the target's exposed services/banners
from Shodan/Censys/FOFA without scanning it yourself.
```bash
shodan search 'ssl.cert.subject.cn:"‹TARGET›.com"' --fields ip_str,port
```

**▸ A6. Reverse-WHOIS / registrant pivot.** Discover sibling domains and acquisitions by
the org's registrant identity. Use at scope-building time.

**▸ A7. Passive DNS history.** SecurityTrails/VT historical A/CNAME records surface
retired hosts and origin IPs behind a CDN. Use to find pre-CDN origins.

**▸ A8. Code-search intelligence.** Query `grep.app`, `publicwww`, GitHub code search for
the org's unique strings (internal URLs, API hostnames, tracking IDs) — feeds §F.

---

## §B — Subdomain & asset discovery (active)

**▸ B1. DNS brute-force via massdns wrapper ★.** Resolve a large wordlist through trusted
resolvers with automatic wildcard filtering.
```bash
puredns bruteforce best-dns-wordlist.txt ‹TARGET›.com -r resolvers.txt -w brute.txt
```

**▸ B2. Resolve/validate candidate list.** Keep only names that actually resolve before
probing.
```bash
dnsx -l subs_all.txt -silent -a -resp -o resolved.txt
```

**▸ B3. Permutation generation ★.** Mutate known names (`dev`,`stg`,`-2`,`internal`) and
resolve — finds env-tier siblings.
```bash
dnsgen resolved.txt | puredns resolve -r resolvers.txt -w perms.txt
gotator -sub resolved.txt -perm words.txt -depth 1 | dnsx -silent
```

**▸ B4. Virtual-host brute-force.** Reveal apps sharing an IP that aren't in DNS, via the
`Host` header.
```bash
ffuf -w vhosts.txt -u https://‹IP›/ -H "Host: FUZZ.‹TARGET›.com" -fs ‹baseline›
```

**▸ B5. ASN → CIDR expansion.** Map owned netblocks to find host-only (no DNS) assets.
```bash
asnmap -d ‹TARGET›.com -silent        # then httpx the CIDRs (in-scope only)
```

**▸ B6. Favicon-hash pivot ★.** Find related infra / CDN-origin IPs serving the same
icon.
```bash
# Shodan: http.favicon.hash:‹HASH›   (compute mmh3 of base64 favicon, newlines/76)
```

**▸ B7. TLS SAN / cert-org pivot.** Certs name extra hosts and link sibling brands via
the same subject org.
```bash
shodan search 'ssl.cert.subject.O:"‹Org Name›"'
```

**▸ B8. Cloud-bucket enumeration ★.** Guess S3/GCS/Azure names from brand permutations;
check public exposure.
```bash
cloud_enum -k ‹TARGET› -k ‹brand›
```

**▸ B9. GitHub-org asset enum.** Enumerate public repos and subdomains referenced in
code.
```bash
gh repo list ‹ORG› --limit 1000 ; github-subdomains -d ‹TARGET›.com -t ‹token›
```

**▸ B10. Live-host probing & tech bucketing ★.** Normalize the merged host list into a
live, annotated surface.
```bash
httpx -l all_subs.txt -silent -sc -title -tech-detect -cdn -ip
```

---

## §C — Content & endpoint discovery

**▸ C1. Directory/file brute-force ★.** Discover unlinked routes/files with a good
wordlist.
```bash
ffuf -w raft-medium-directories.txt -u https://‹TARGET›/FUZZ -mc 200,204,301,302,401,403
feroxbuster -u https://‹TARGET› -w raft-medium.txt --extract-links
```

**▸ C2. Recursive content discovery.** Auto-descend into discovered directories.
```bash
feroxbuster -u https://‹TARGET› -w words.txt --depth 3 --extract-links
```

**▸ C3. Extension sweep ★.** Same wordlist, many extensions — finds `.php/.bak/.json/.zip`
variants of known paths.
```bash
ffuf -w words.txt -u https://‹TARGET›/FUZZ -e .php,.bak,.old,.zip,.json,.txt,.config
```

**▸ C4. Backup / temp / editor-swap files ★.** Append backup suffixes to *known* files
(the highest-yield disclosure trick).
```bash
ffuf -w KNOWNFILES.txt:FILE -w sufx.txt:SUF -u https://‹TARGET›/FILESUF   # ~ .bak .old .swp .save .orig .1
# e.g. index.php~, config.php.bak, app.js.map, backup.zip, .env.bak
```

**▸ C5. Metafile review.** `robots.txt`, `sitemap.xml`, `security.txt`, `humans.txt`,
`ads.txt` list paths devs wanted crawlers to know (or avoid).
```bash
for f in robots.txt sitemap.xml .well-known/security.txt humans.txt; do curl -s https://‹TARGET›/$f; done
```
[WSTG metafiles review](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage).

**▸ C6. Crawl for routes & assets ★.** Headless crawl to enumerate links, forms, JS, and
API calls.
```bash
katana -u https://‹TARGET› -jc -kf all -d 3 -o crawl.txt     # -jc parse JS, -kf known files
```

**▸ C7. Historical-URL mining ★.** Pull old URLs/params from archives; many still work.
```bash
gau ‹TARGET›.com | uro | tee urls.txt ; waybackurls ‹TARGET›.com | anew urls.txt
```

**▸ C8. API documentation discovery.** Find Swagger/OpenAPI/GraphQL schemas exposing the
full API.
```bash
ffuf -w api-docs.txt -u https://‹TARGET›/FUZZ   # swagger.json openapi.json /api-docs /graphql /v2/api-docs
```
GraphQL introspection → `../graphql/references/02-discovery-and-introspection.md`.

**▸ C9. Parameter discovery ★.** Find hidden/undocumented params the app still reads.
```bash
arjun -u 'https://‹TARGET›/endpoint' ; x8 -u 'https://‹TARGET›/endpoint' -w params.txt
paramspider -d ‹TARGET›.com        # params from archives
```

**▸ C10. Well-known & framework paths.** Probe `/.well-known/`, `/actuator`,
`/server-status`, `/phpinfo.php`, `/.env`, `/wp-json/` — framework-specific surfaces.
```bash
nuclei -l live.txt -t http/exposures/ -t http/misconfiguration/
```

---

## §D — JavaScript, source & parameter mining

**▸ D1. JS file collection ★.** Gather every script URL across the host — the map of the
client app.
```bash
subjs -i urls.txt | anew js.txt ; getJS --url https://‹TARGET› --complete | anew js.txt
```

**▸ D2. Endpoint extraction from JS ★.** Regex out API paths, routes, and hostnames from
bundles.
```bash
cat js.txt | while read u; do curl -s "$u" | grep -oE '"/[a-zA-Z0-9_/.?=-]+"'; done | sort -u
python3 linkfinder.py -i https://‹TARGET›/app.js -o cli
```
[LinkFinder](https://github.com/GerbenJavado/LinkFinder).

**▸ D3. Secret extraction from JS ★.** Scan bundles for hardcoded keys/tokens.
```bash
trufflehog filesystem ./js_downloaded/ --results=verified,unknown
# or regex: grep -rEo '(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24})' js/
```

**▸ D4. Source-map recovery ★.** If `.js.map` is exposed, rebuild original (TypeScript)
source from the minified bundle.
```bash
unwebpack-sourcemap --make-directory --local app.js.map out/
# detect+pull remote maps: unwebpack-sourcemap --detect https://‹TARGET›/app.js out/
```
[unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap) ·
[background](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d).

**▸ D5. `sourceMappingURL` probe.** Even when no `.map` is linked, try appending `.map`
to each JS URL — they're often deployed by accident.
```bash
cat js.txt | sed 's/$/.map/' | httpx -silent -mc 200 -o maps.txt
```

**▸ D6. HTML/JS comment mining.** Grep served pages/scripts for comments leaking paths,
creds, TODOs, internal URLs.
```bash
curl -s https://‹TARGET› | grep -oE '<!--.*-->' ; grep -REo '//.*(TODO|FIXME|password|key|internal)' js/
```

**▸ D7. Deep param discovery from source.** Mine JS/source for parameter names the app
reads but never links, then fuzz them (feeds §C9 / value-fuzzing).
```bash
cat js.txt | unfurl keys | sort -u   # also hunt key names in extracted source
```

---

## §E — Information-disclosure probes

**▸ E1. VCS directory exposure ★.** Check for `.git/`/`.svn/`/`.hg/` served from web
root, then dump the whole repo.
```bash
curl -s https://‹TARGET›/.git/HEAD        # "ref: refs/heads/..." = exposed
git-dumper https://‹TARGET›/.git/ dump/   # reconstruct source + history
```
⚑ A 200/301 on `/.git/config` is the reliable confirmation; 403 on the dir with 200 on
files still works. [git-dumper](https://github.com/arthaud/git-dumper) ·
[GitTools](https://github.com/internetwache/GitTools).

**▸ E2. `.env` / config / dotfile exposure ★.** Request env and config files directly.
```bash
for f in .env .env.bak .env.local config.json appsettings.json wp-config.php.bak web.config .htaccess; do curl -s -o /dev/null -w "%{http_code} $f\n" https://‹TARGET›/$f; done
```

**▸ E3. `.DS_Store` directory harvest.** macOS `.DS_Store` leaks a directory's filenames;
walk it to enumerate hidden files.
```bash
curl -s https://‹TARGET›/.DS_Store -o DS_Store ; python3 ds_store_parser.py DS_Store
```

**▸ E4. Verbose error / stack-trace induction ★.** Force an error to leak stack, query,
path, or version. Send malformed types, oversized values, bad JSON, wrong methods.
```bash
curl -s 'https://‹TARGET›/item?id=x[]'           # array where scalar expected
curl -s -X PUT https://‹TARGET›/api/v1/users      # unexpected method
```
Read the response for DB errors, file paths, framework signatures.

**▸ E5. Debug / trace endpoint probe ★.** Flip debug flags and hit debug routes.
```bash
curl -s 'https://‹TARGET›/?debug=true' ; curl -s -X TRACE https://‹TARGET›/
# paths: /debug /trace /_profiler /__debug__ /actuator /phpinfo.php /server-status
```

**▸ E6. Directory listing (autoindex).** Request directories directly; a file-tree HTML =
listing enabled.
```bash
ffuf -w dirs.txt -u https://‹TARGET›/FUZZ/ -mr 'Index of /'
```

**▸ E7. Spring Boot Actuator / heapdump ★.** Exposed actuator endpoints leak env,
mappings, and a full heap dump (which contains secrets/sessions).
```bash
curl -s https://‹TARGET›/actuator/ ; curl -s https://‹TARGET›/actuator/env
curl -s https://‹TARGET›/actuator/heapdump -o heap.hprof   # then grep secrets
```
→ `../access-control` (exposed mgmt surfaces) and `../deserialization` (heap analysis).

**▸ E8. GraphQL introspection ★.** Dump the full schema (types, fields, mutations) if
introspection is on.
```bash
curl -s https://‹TARGET›/graphql -H 'Content-Type: application/json' -d '{"query":"{__schema{types{name fields{name}}}}"}'
```
Full handling → `../graphql/references/02-discovery-and-introspection.md`.

**▸ E9. Over-verbose API response (PII / internal fields).** Compare the API JSON to what
the UI renders — extra fields (email, role, internal IDs, tokens) are disclosure.
```bash
curl -s https://‹TARGET›/api/v1/users/‹id› | jq 'keys'   # fields beyond the UI?
```

**▸ E10. Internal IP / hostname / path leak.** Grep responses, headers, and redirects for
RFC1918 IPs, internal hostnames, and absolute filesystem paths.
```bash
curl -si https://‹TARGET› | grep -iE '10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|/home/|/var/www/|\.internal'
```
Low alone; strong as an SSRF target or chain lead.

**▸ E11. Software/version fingerprinting ★.** Identify server/framework/CMS + version to
map to CVEs.
```bash
httpx -l live.txt -tech-detect -server -title ; whatweb https://‹TARGET›
```
[WSTG fingerprint web server](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server).

**▸ E12. Username / email enumeration.** Differential responses on login/reset/register
confirm which accounts exist (timing or message diffs).
```bash
# "no such user" vs "wrong password", or reset-form message/timing deltas
```
Reportable when it enables targeted attacks → `../auth`.

---

## §F — Secrets & dorking

**▸ F1. GitHub secret dorking ★.** Search org + code for leaked keys/configs.
```bash
# github.com search: org:‹ORG› "api_key"  |  "‹TARGET›.com" password  |  filename:.env DB_PASSWORD
```

**▸ F2. Repo history secret scan ★.** Clone org repos and scan full git history (secrets
hide in old commits).
```bash
trufflehog github --org=‹ORG› --results=verified,unknown
gitleaks detect --source ./repo -v
```
[trufflehog](https://github.com/trufflesecurity/trufflehog) ·
[gitleaks](https://github.com/gitleaks/gitleaks). ~4,500 of the top 1M sites have leaked
`.git`/source secrets ([Truffle Security](https://trufflesecurity.com/blog/4500-of-the-top-1-million-websites-leaked-source-code-secrets)).

**▸ F3. Google/Bing dorking ★.** Operator-driven search for indexed sensitive files.
```
site:‹TARGET›.com ext:sql | ext:log | ext:bak | ext:env
site:‹TARGET›.com inurl:admin | intitle:"index of" | "api_key"
```

**▸ F4. Shodan/Censys/FOFA host dorking.** Find exposed services/panels/dev instances.
```bash
shodan search 'hostname:‹TARGET›.com http.title:"Dashboard"'
# FOFA: domain="‹TARGET›.com" && body="swagger"   Censys: services.http.response.html_title:"phpMyAdmin"
```

**▸ F5. Paste-site & leak search.** Pastebin/Gist/dumps for the org's creds/configs
(`psbdmp`, intelx, HIBP for breached emails). Passive; use for scope-building.

**▸ F6. Public cloud-bucket content harvest ★.** List and pull readable objects from
discovered buckets.
```bash
aws s3 ls s3://‹TARGET›-backups --no-sign-request ; aws s3 cp s3://‹TARGET›-backups/‹file› . --no-sign-request
```
Also search indexed objects at GrayHatWarfare.

**▸ F7. Document & image metadata ★.** Extract authors, software, internal paths,
usernames, GPS from published PDFs/DOCX/images.
```bash
exiftool ‹file›.pdf ‹file›.docx ‹img›.jpg | grep -iE 'Author|Creator|Producer|Software|Comment|GPS'
```

**▸ F8. Code-search-engine secret hunt.** `publicwww`/`grep.app` for unique API hostnames
or key prefixes across the internet, surfacing leaks on third-party sites.

---

## §G — Fingerprinting & metadata

**▸ G1. Tech-stack fingerprint ★.** Server, language, framework, CMS, CDN/WAF, JS libs.
```bash
whatweb -a 3 https://‹TARGET› ; wappalyzer / httpx -tech-detect
```

**▸ G2. Header analysis.** `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via`,
`X-Generator` reveal stack/version; odd headers hint internal proxies.
```bash
curl -sI https://‹TARGET› | grep -iE 'server|x-powered|x-aspnet|x-generator|via'
```

**▸ G3. Default-page / error-page fingerprint.** Unmodified framework/server error pages
and favicons identify the stack even when headers are stripped.

**▸ G4. TLS certificate metadata.** Subject/issuer/SAN/validity reveal hostnames, org,
and internal CA naming.
```bash
echo | openssl s_client -connect ‹TARGET›:443 2>/dev/null | openssl x509 -noout -text | grep -A1 'Subject Alternative'
```

**▸ G5. CVE mapping from fingerprint.** Turn a confirmed product+version into known
vulns, then pivot into the relevant skill.
```bash
nuclei -l live.txt -t http/cves/ -tags ‹product›
```

---

## §H — Pivoting & chaining (leak → access → surface)

**▸ H1. Leaked key → authenticated access ★.** Validate a found credential with the
gentlest identity call, then (if authorized) enumerate what it unlocks.
```bash
aws sts get-caller-identity   # cloud key: identity only, touch no data
curl -s https://api.‹svc›/me -H "Authorization: Bearer ‹TOKEN›"
```

**▸ H2. `.git`/source → new bugs.** Read recovered source for routes, secrets, SQL, and
logic flaws → feed `../lfi-path-traversal`, `sqli`, `../access-control`.
→ `../lfi-path-traversal/references/07-interesting-files.md`.

**▸ H3. Heapdump → session/secret extraction.** `grep`/`jhat`/memory tooling over an
actuator heapdump yields live tokens, DB creds, session cookies → ATO.

**▸ H4. Introspection → authz testing.** Use the dumped GraphQL schema to find and test
mutations/sensitive queries → `../graphql`.

**▸ H5. Origin-IP discovery → WAF/CDN bypass.** Favicon/cert/passive-DNS origin IP lets
you hit the app directly, bypassing the CDN/WAF for cleaner testing of other bugs.
```bash
curl -s -H "Host: ‹TARGET›.com" https://‹ORIGIN-IP›/   # confirm origin serves the app
```

---

## Choosing fast

- New scope / no targets yet → §A (passive) then §B (active discovery).
- Have live hosts, need endpoints → §C and §D.
- Want to *find a bug in the recon data* → §E (disclosure probes).
- Hunting credentials → §F (dorking/secrets) and §D3.
- Need to identify tech / map to CVEs → §G.
- Found a leak, now escalate → §H and `07-exploitation-and-impact.md`.
