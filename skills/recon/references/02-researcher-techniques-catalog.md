# Researcher Recon Techniques Catalog

Battle-tested web bug-bounty / pentest recon, each technique attributed to the researcher
who published or popularized it, with a live source link. Compiled from public blogs,
conference talks, write-ups and tool READMEs only — nothing here was run against any
target. Commands use **2026-current syntax** (amass v5, bbot 3.x, gowitness v3, nuclei
`-tags exposure`, puredns `--write`, trufflehog `--results=…`, etc.); still run `-h` before
automating, because flags drift between releases.

**Run active (`[A]`) entries against in-scope assets only, throttled to the program's
stated limits. The program brief always wins. No DoS, no credential brute-forcing, no
destructive verbs unless the program explicitly allows them.**

### Legend
- `▸` technique · `★` high-signal (start here) · `⚑` gotcha / false-positive / scope trap
- `‹…›` placeholder you substitute (`‹target.com›`, `‹Target Inc›`, `203.0.113.0/24` is TEST-NET-3, `$KEY` is an API key)
- **Mode tag** — how much it touches the target:
  - `[P]` **passive** — zero packets to target-owned infrastructure; third-party data only
  - `[D]` **DNS-only** — queries via public resolvers or the target's NS, no HTTP
  - `[A]` **active** — HTTP requests / ports to target-owned hosts
- **recon modes** — which `recon.sh` phase uses it: `quick` · `passive` · `fast` · `active`

Cross-references: [`../../subdomain-takeover/SKILL.md`](../../subdomain-takeover/SKILL.md),
[`../../api-security/SKILL.md`](../../api-security/SKILL.md),
[`../../graphql/SKILL.md`](../../graphql/SKILL.md),
[`../../cors/SKILL.md`](../../cors/SKILL.md),
[`../../ssrf/SKILL.md`](../../ssrf/SKILL.md),
[`../../recon-info-disclosure/SKILL.md`](../../recon-info-disclosure/SKILL.md).

---

## A. Organization and root-domain expansion

### ▸ 1. Acquisition mapping (Crunchbase, Wikipedia, SEC) `[P]` · modes: passive/active
**Who:** Jason Haddix, [*The Bug Hunter's Methodology v4: Recon*](https://github.com/jhaddix/tbhm) ([notes](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)); repeated by Gunnar Andrews and [Detectify Labs](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/) · **Finds:** new root domains/brands the parent owns through acquisitions · **How:**
```bash
# crunchbase.com/organization/<org> -> Acquisitions tab
# Wikipedia "List of mergers and acquisitions by X"
# Google: "acquired by Target Inc"
# SEC 10-K subsidiary list (Exhibit 21): efts.sec.gov full-text search
# For each acquired company -> whois + crt.sh O= + website footer -> new roots
```
**Yield:** acquired companies keep legacy stack, SSO, VPN and patch cadence for years; less tested, fewer duplicate reports. · ⚑ **Gotcha:** acquisitions "split back out or get sold" (Haddix) — check current owner. Many programs exclude acquisitions until integrated; read the "assets owned by…" wording first.

### ▸ 2. Reverse WHOIS (registrant org / email pivot) `[P]` · modes: passive/active
**Who:** Orange Tsai, [*How I Hacked Facebook, and Found Someone's Backdoor Script*](https://devco.re/blog/2016/04/21/how-I-hacked-facebook-and-found-someones-backdoor-script-eng-ver/) (2016); tooling [DomLink](https://github.com/vysecurity/DomLink) by Vincent Yiu; also in Haddix TBHM v4 · **Finds:** other domains registered with the same org name or registrant email · **How:**
```bash
# Search whoxy.com / viewdns.info / WhoisXML reverse-WHOIS by company + registrant email
python domLink.py -D target.com -o out.txt      # needs a Whoxy API key
echo target.com | haktrails historicalwhois     # GDPR-redacted modern records -> use historical
```
**Yield:** led Orange Tsai to `tfbnw.net` → `vpn.tfbnw.net` → `files.fb.com` (Accellion) → RCE + a backdoor logging ~300 employee creds; $10k. · ⚑ **Gotcha:** Haddix calls it "the least high fidelity" seed — results include parked brand-protection domains. GDPR redaction (2018+) hides newer registrations, so historical WHOIS wins.

### ▸ 3. ASN → CIDR enumeration `[P]` · modes: passive/active
**Who:** Jason Haddix TBHM v4 (bgp.he.net, metabigor); ProjectDiscovery [asnmap](https://github.com/projectdiscovery/asnmap) · **Finds:** IP ranges the org owns; seeds for reverse DNS and TLS SAN extraction (not for port scanning, which is excluded by policy) · **How:**
```bash
# bgp.he.net search by org name, then:
asnmap -org "Target Inc" -silent            # PDCP_API_KEY required
asnmap -d target.com -silent
whois -h whois.radb.net -- '-i origin AS12345' | grep -E '^route6?:'
# NOTE: `amass intel -org/-asn` was REMOVED in Amass v5 — use asnmap or bbot instead
```
**Yield:** gives the org's own address space (on-prem VPNs, mail, legacy apps) that subdomain enum never shows. · ⚑ **Gotcha:** similar names cause false matches — review by hand. Cloud-native orgs often have no ASN; assigned ranges can be sub-leased. An IP range is in scope only if the program says so.

### ▸ 4. Org-wide IP-space web sweep (the "Hacking Apple" approach) `[A]` · modes: none (excluded: port scan) ★
**Who:** Sam Curry, Brett Buerhaus, Ben Sadeghipour, Samuel Erb, Tanner Barnes, [*We Hacked Apple for 3 Months*](https://samcurry.net/hacking-apple) (2020) · **Finds:** every web server across an owned range, including hosts with no DNS name · **How:**
```bash
naabu -l cidrs.txt -p 80,443,8080,8443 -ec -rate 200 -silent \
  | httpx -sc -title -td -ss -j -o web.jsonl -rl 20 -H "$ID_HDR"
# index status/headers/body/screenshot in a dashboard; dir-brute only the interesting hosts
```
**Yield:** team counted ~25,000 web servers in Apple's 17.0.0.0/8; first pass found 22 VPNs vulnerable to a Cisco file-read CVE and a leaked Spotify token in an error page; 55 reports total. · ⚑ **Gotcha:** only when the program **explicitly lists the range**. Rate-limit, exclude CDN, and do the human triage — the screenshot dashboard is the point.
⚑ Excluded from recon.sh modes (no port scanning by policy): the naabu range sweep is a port scan. Use InternetDB/Shodan/Censys data for the range instead (`03 §3.2–3.4`).

### ▸ 5. Analytics and tag-ID pivot (GA, GTM, AdSense, FB pixel) `[P]` · modes: passive/active
**Who:** Josué Encinar, [AnalyticsRelationships](https://github.com/Josue87/AnalyticsRelationships); Haddix TBHM v4 "linked discovery" via [BuiltWith relationships](https://builtwith.com/relationships/) · **Finds:** sibling domains/subdomains sharing an analytics, tag-manager or ad property · **How:**
```bash
curl -s https://www.target.com | grep -Eo 'UA-[0-9]+-[0-9]+|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{4,9}|ca-pub-[0-9]{10,}|fbq\("init", ?"[0-9]+'
analyticsrelationships -u https://www.target.com
# or search the ID in Shodan/Censys bodies: http.html:"GTM-ABC123"
```
**Yield:** finds marketing microsites, regional brands, staging copies and old campaign domains sharing the parent's property ID. · ⚑ **Gotcha:** agencies reuse one ID across clients. Universal Analytics (`UA-`) retired 2023 (historical only); GA4 `G-` IDs are less indexed. Resolve/probe before claiming ownership.

### ▸ 6. Copyright, legal-text and unique-string pivot `[P]` · modes: passive/active
**Who:** Jason Haddix TBHM v4; Gunnar Andrews on [Detectify](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/); [blackbird-eu / Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip) · **Finds:** unbranded hosts, forgotten mirrors and origin servers that serve the org's templates · **How:**
```bash
# Google:  "© 2026 Target Inc. All rights reserved" -site:target.com
# Shodan:  http.html:"© copyright Target Inc"
# Censys:  services.http.response.body:"© copyright Target Inc"
# also pivot on support emails, unique ToS sentences, custom headers (X-Target-Trace)
```
**Yield:** Shodan/Censys body matches surface IP-only hosts and origins that DNS-based methods miss. · ⚑ **Gotcha:** generic phrases match resellers, franchisees and scrapers — verify with certs or WHOIS first.

### ▸ 7. TLS certificate Organization pivot (crt.sh `O=` / Censys) `[P]` · modes: passive/active ★
**Who:** Gunnar Andrews (G0lden), [Detectify Labs](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/) (2023) · **Finds:** every cert issued to the legal entity — new root domains and internal-looking namespaces · **How:**
```bash
# 1. read the main site's cert Subject O= (OV/EV only), e.g. "Tesla, Inc."
# 2. query crt.sh for that organization:
curl -s 'https://crt.sh/?O=Target%2C+Inc.&output=json' | jq -r '.[].common_name' | sort -u
# 3. re-query each new CN (incl. wildcards like *.dev.ap.tesla.services)
# Censys Platform: services.tls.certificate.parsed.subject.organization:"Target Inc"
```
**Yield:** author reports "pages of subdomains" other methods missed, plus new apex domains (e.g. `.services`). · ⚑ **Gotcha:** DV certs (Let's Encrypt, most ACM) carry no `O=`, so this only works for orgs buying OV/EV certs.

### ▸ 8. CSP header domain extraction `[A]` · modes: fast/active
**Who:** Corben Leo, [cspparse](https://github.com/lc/cspparse); Edoardo Ottavianelli, [csprecon](https://github.com/edoardottt/csprecon) · **Finds:** domains the app trusts in its CSP — API hosts, asset CDNs, storage buckets, internal services in `connect-src`/`script-src` · **How:**
```bash
csprecon -l live.txt -d target.com -c 10 -rl 5 -s -j        # -d filters to owned roots
# DIY one-liner:
curl -sI https://www.target.com | grep -i '^content-security-policy' \
  | tr ' ;' '\n\n' | grep -Eo '([a-z0-9*-]+\.)+[a-z]{2,}' | sort -u
```
**Yield:** CSP lists hosts the front-end really talks to (`*.target-internal-cdn.net`, `target-prod-uploads.s3.amazonaws.com`) — cheap new apexes and bucket names. · ⚑ **Gotcha:** most entries are third-party vendors — keep only owned domains. A `*.foo.net` entry is a lead to enumerate, not proof the org owns `foo.net`.

### ▸ 9. SPF, DMARC and MX mail-infrastructure pivot `[D]` · modes: passive/active
**Who:** Jason Trost, [*All your SPF belong to us*](https://medium.com/swlh/all-your-spf-are-belong-to-us-exploring-trust-relationships-through-global-scale-spf-mining-a666c7a7d368) (2020); Bencteux, Christensen & Andersen (itm8, 2025), [*All Your SPF Includes Are Belong To Us*](https://itm8.com/articles/all-your-spf-includes-are-belong-to-us) · **Finds:** owned mail netblocks (`ip4:`/`ip6:`), SaaS vendor inventory (`include:`), DMARC report domains, MX hosts · **How:**
```bash
spf(){ dig +short TXT "$1" | tr -d '"' | grep -oE '(include:|redirect=)[^ ]+' \
       | sed -E 's/(include:|redirect=)//' | while read d; do echo "$1 -> $d"; spf "$d"; done; }
spf target.com
dig +short TXT target.com | grep -oE 'ip[46]:[^ ]+'
dig +short TXT _dmarc.target.com ; dig +short MX target.com
```
**Yield:** self-hosted mail IPs often sit next to the web origin; the vendor list sharpens SaaS-takeover/phishing work. itm8 passed SPF for 4 of 259 Danish public-sector domains by renting a VPS in an authorized range. · ⚑ **Gotcha:** `ip4:` inside third-party includes belongs to the provider — out of scope. Most programs exclude SPF/DMARC "spoofing" reports; use for recon, not as a finding.

### ▸ 10. Reverse IP: co-hosted vhosts via Bing `ip:` `[P]` · modes: passive/active
**Who:** Andrew Horton (urbanadventurer), [bing-ip2hosts](https://github.com/urbanadventurer/bing-ip2hosts); [HackerTarget reverse-IP](https://hackertarget.com/reverse-ip-lookup/) · **Finds:** other hostnames indexed on the same IP — dev, admin, legacy apps on the same box · **How:**
```bash
# Bing: ip:203.0.113.10
bing-ip2hosts 203.0.113.10
curl "https://api.hackertarget.com/reverseiplookup/?q=203.0.113.10"
```
**Yield:** sibling apps on owned, dedicated IPs that never appear under the main domain. · ⚑ **Gotcha:** shared-hosting and CDN IPs return thousands of unrelated sites — classify first (`cdncheck -i ips.txt`) and only reverse dedicated ones.

### ▸ 11. IP → hostname via PTR + TLS SAN/CN harvesting `[A]` · modes: active
**Who:** Luke Stephens (hakluke), [hakip2host](https://github.com/hakluke/hakip2host) / [hakrevdns](https://github.com/hakluke/hakrevdns); ProjectDiscovery [tlsx](https://github.com/projectdiscovery/tlsx) · **Finds:** names for unnamed IPs in owned ranges, internal naming conventions, new apexes · **How:**
```bash
prips 203.0.113.0/24 | hakip2host                               # PTR + [SSL-SAN] + [SSL-CN]
echo 203.0.113.0/24 | tlsx -san -cn -silent -resp-only | sort -u
prips 203.0.113.0/24 | hakrevdns -d                             # PTR (passive)
```
**Yield:** certs on bare IPs often name internal hosts (`jenkins.corp.target.com`) you can then vhost-route (entry 27). · ⚑ **Gotcha:** default certs (`localhost`, `*.cloudapp.net`, appliance self-signed) add noise; a cert on a recycled cloud IP may belong to the previous tenant.

### ▸ 12. Favicon mmh3 hash pivot (Shodan, Censys, FOFA) `[P]` · modes: passive/fast/active ★
**Who:** Devansh Batham, [*Weaponizing favicon.ico*](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139) (2020), [FavFreak](https://github.com/devanshbatham/FavFreak); [Shodan deep-dive](https://blog.shodan.io/deep-dive-http-favicon/) · **Finds:** hosts serving the same favicon — IP-only deployments, origin servers, other instances of the product · **How:**
```bash
httpx -u target.com -favicon                                    # prints the mmh3 hash
# or: python3 -c "import mmh3,requests,codecs;r=requests.get('https://target.com/favicon.ico');print(mmh3.hash(codecs.encode(r.content,'base64')))"
# Shodan: http.favicon.hash:<hash>  · Censys: services.http.response.favicons.hashes:<hash>  · FOFA: icon_hash="<hash>"
cat urls.txt | python3 favfreak.py -o out/
```
**Yield:** Batham: Spring Boot default favicon (`116323821`) finds apps with exposed `/actuator/heapdump` and `/env` — credited a $4,300 bounty. Unique corporate favicons map a whole footprint, origins included. · ⚑ **Gotcha:** Shodan hashes the **base64-with-newlines** encoding (`codecs.encode`), not raw `b64encode` — wrong encoding matches nothing. Default framework icons match the whole internet.

---

## B. Subdomain discovery

### ▸ 13. Google `site:` minus-operator recursion `[P]` · modes: passive
**Who:** Jason Haddix TBHM v4 ([notes](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)) · **Finds:** indexed subdomains, one exclusion at a time · **How:**
```bash
# site:target.com  ->  site:target.com -www  ->  site:target.com -www -dev -shop ...
# add each newly seen host to the exclusions until nothing new appears; repeat on Bing/DuckDuckGo
```
**Yield:** surfaces hosts with public content but no CT footprint (older HTTP-only sites) and pages that leak parameters. · ⚑ **Gotcha:** Google caps results and rate-limits automation — a complement, not a primary source.

### ▸ 14. Certificate Transparency via the crt.sh Postgres backend `[P]` · modes: quick/passive/fast/active ★
**Who:** crt.sh (Sectigo) public `guest` SQL ([operator thread](https://groups.google.com/g/crtsh/c/sUmV0mBz8bQ)); [quickcert](https://github.com/c3l3si4n/quickcert) by c3l3si4n; [Patrik Hudak's guide](https://0xpatrik.com/subdomain-enumeration-2019/) · **Finds:** every hostname ever placed in a logged cert, incl. internal/staging names and wildcard namespaces · **How:**
```bash
psql -h crt.sh -p 5432 -U guest certwatch -Atc \
 "SELECT DISTINCT lower(ci.NAME_VALUE) FROM certificate_identity ci
  WHERE ci.NAME_TYPE='dNSName' AND reverse(lower(ci.NAME_VALUE)) LIKE reverse(lower('%.target.com')) LIMIT 100000;"
# lighter JSON endpoint (frequent 502s in 2025-26 — keep alternatives, see entry 79):
curl -s 'https://crt.sh/?q=%25.target.com&output=json' | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u
```
**Yield:** usually the highest-coverage single source — names `jira`, `vpn`, `uat`, `stg` before they are linked anywhere. · ⚑ **Gotcha:** JSON endpoint times out on big orgs (use SQL with a `LIMIT`); long SQL queries get killed by replication. Many names are expired/dead — always resolve and probe.

### ▸ 15. Passive aggregators with API keys (subfinder, amass, assetfinder) `[P]` · modes: quick/passive/fast/active ★
**Who:** ProjectDiscovery [subfinder](https://github.com/projectdiscovery/subfinder); OWASP [Amass](https://github.com/owasp-amass/amass) (Jeff Foley); TomNomNom [assetfinder](https://github.com/tomnomnom/assetfinder) · **Finds:** the aggregate of dozens of passive sources (CT, passive DNS, search engines, VT, SecurityTrails) · **How:**
```bash
subfinder -d target.com -all -recursive -silent -o subs.txt     # keys in provider-config.yaml
amass enum -d target.com                                         # v5: passive is DEFAULT (-passive deprecated)
amass subs -d target.com -names                                 # v5: READ results from the asset-db
assetfinder --subs-only target.com
# merge everything, then resolve with puredns/dnsx
```
**Yield:** the baseline. Keys for SecurityTrails, Censys, Chaos, GitHub and VirusTotal usually multiply results several-fold. · ⚑ **Gotcha:** results are dirty (stale names, other tenants' wildcard hits, look-alikes) — resolve with trusted resolvers and keep only in-scope roots. Amass v5 has no `-o` on `enum`; use `-oA prefix` or read via `amass subs`.

### ▸ 16. ProjectDiscovery Chaos dataset `[P]` · modes: quick/passive/fast/active
**Who:** ProjectDiscovery [Chaos](https://chaos.projectdiscovery.io) ([client](https://github.com/projectdiscovery/chaos-client)) · **Finds:** pre-enumerated subdomain data for public bug-bounty programs · **How:**
```bash
export PDCP_API_KEY=xxxx            # CHAOS_KEY is no longer documented
chaos -d target.com -silent
curl -s https://chaos-data.projectdiscovery.io/index.json | jq -r '.[] | select(.name|test("target";"i")) | .URL'
```
**Yield:** fast, broad seed list; diffing against it over time is a cheap new-asset signal. · ⚑ **Gotcha:** only covers listed programs and everyone has the same data — not differentiated. Add brute force and permutations on top.

### ▸ 17. Historical and passive DNS datasets (Rapid7 FDNS → SecurityTrails / haktrails) `[P]` · modes: passive/active
**Who:** [Patrik Hudak's guide](https://0xpatrik.com/subdomain-enumeration-2019/); Luke Stephens (hakluke), [haktrails](https://github.com/hakluke/haktrails) · **Finds:** subdomains seen in historical resolutions, associated domains and IPs · **How:**
```bash
echo target.com | haktrails subdomains
echo target.com | haktrails associateddomains        # strong root-domain expander
echo target.com | haktrails associatedips
echo target.com | haktrails historicaldns -type a
```
**Yield:** covers names never in a certificate (internal A records once exposed, old products). · ⚑ **Gotcha:** Rapid7 Open Data is now gated; SecurityTrails credits run out quickly on big input lists.

### ▸ 18. DNS brute force: puredns + trusted resolvers + wildcard filtering `[D]` · modes: fast/active ★
**Who:** d3mondev, [puredns](https://github.com/d3mondev/puredns) (on blechschmidt's massdns); [trickest/resolvers](https://github.com/trickest/resolvers); [Assetnote `best-dns-wordlist`](https://wordlists.assetnote.io) · **Finds:** hostnames that exist in DNS but in no passive source · **How:**
```bash
puredns bruteforce best-dns-wordlist.txt target.com -r resolvers.txt \
  --resolvers-trusted trusted.txt --wildcard-batch 1000000 --write brute.txt
puredns resolve candidates.txt -r resolvers.txt --write resolved.txt      # 2026: --write, not -w
```
**Yield:** finds DNS-only names (`vpn2`, `citrix-old`); wildcard detection + re-validation through trusted resolvers removes the poisoned answers that make raw massdns useless. · ⚑ **Gotcha:** run from a VPS with good bandwidth; big wordlists on wildcard-heavy zones OOM — use `--wildcard-batch`. Refresh resolver lists daily.

### ▸ 19. Permutation / alteration scanning (alterx, dnsgen, gotator, ripgen) `[D]` · modes: fast/active ★
**Who:** Shubham Shah, [altdns](https://github.com/infosec-au/altdns); Patrik Hudak, [dnsgen](https://github.com/ProjectAnte/dnsgen); Josué Encinar, [gotator](https://github.com/Josue87/gotator); resyncgg, [ripgen](https://github.com/resyncgg/ripgen); ProjectDiscovery [alterx](https://github.com/projectdiscovery/alterx) · **Finds:** siblings of known hosts (`dev`→`dev2`, `api`→`api-staging`, `api.eu-west-1`) · **How:**
```bash
alterx -l subs.txt -enrich -silent | puredns resolve -r resolvers.txt --write perm.txt
cat subs.txt | dnsgen - | puredns resolve -r resolvers.txt --write perm2.txt
gotator -sub subs.txt -perm perms.txt -depth 1 -numbers 10 -mindup -adv -md | puredns resolve -r resolvers.txt --write perm3.txt
```
**Yield:** staging/pre-prod siblings are disproportionately vulnerable; permutations can also surface origins behind a CDN. · ⚑ **Gotcha:** candidate counts explode combinatorially — cap depth, dedupe, always resolve with wildcard filtering.

### ▸ 20. Learned-regex permutations (regulator) `[D]` · modes: active
**Who:** cramppet, [*Regulator: a unique method of subdomain enumeration*](https://cramppet.github.io/regulator/index.html) ([code](https://github.com/cramppet/regulator)) · **Finds:** hostnames that follow the target's own naming grammar (induces regexes from known names) · **How:**
```bash
python3 main.py -t target.com -f known_subs.txt -o target.brute
puredns resolve target.brute -r resolvers.txt --write target.valid
```
**Yield:** author's benchmark: far more effective than altdns while generating far fewer candidates. · ⚑ **Gotcha:** needs a decent seed set with real structure — fails on flat or random naming.

### ▸ 21. AI/LM subdomain prediction (subwiz) `[D]` · modes: active ★
**Who:** Hadrian Security, [subwiz](https://github.com/hadriansecurity/subwiz) ([Q&A](https://hadrian.io/blog/how-ai-is-transforming-subdomain-enumeration-a-q-a-with-the-creators-of-subwiz)) · **Finds:** likely subdomains predicted by a 17.3M-param GPT-style model trained on subdomain data — returns only the ones that resolve · **How:**
```bash
pipx install subwiz
subfinder -d target.com -silent > subs.txt
subwiz -i subs.txt -n 1000 -t 0.2 --wildcard filter --multi-apex -q -o subwiz.txt
# model downloads from HuggingFace (HadrianSecurity/subwiz) on first run; -d cpu|cuda|mps
```
**Yield:** Hadrian reports up to ~10% more subdomains than prior methods (vendor claim, unverified). · ⚑ **Gotcha:** quality depends on the seed list — an add-on to permutations, not a replacement. See entry 91 for enumeraite and AI wordlist generation.

### ▸ 22. Recursive enumeration of dense sub-zones `[D]` · modes: active
**Who:** six2dez, [reconftw](https://github.com/six2dez/reconftw); subfinder `-recursive` · **Finds:** 3rd-/4th-level names under busy sub-zones (`*.dev.target.com`, `*.corp.target.com`) · **How:**
```bash
cut -d. -f2- subs.txt | sort | uniq -c | sort -rn | head -20 | awk '{print $2}' > zones.txt
while read z; do subfinder -d "$z" -silent
  puredns bruteforce small.txt "$z" -r resolvers.txt --write -; done < zones.txt | sort -u
```
**Yield:** deep zones hold internal tooling (CI, artifact stores, admin consoles). · ⚑ **Gotcha:** costly — prioritize zones by child count and keywords (`dev`, `corp`, `int`, `stg`).

### ▸ 23. Wildcard-certificate namespace mining `[D]` · modes: active
**Who:** Gunnar Andrews ([Detectify](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)) · **Finds:** zones the org issues wildcard certs for — names that never appear individually in CT · **How:**
```bash
grep '^\*\.' ct_names.txt | sed 's/^\*\.//' | sort -u > wild_zones.txt
while read z; do puredns bruteforce best-dns-wordlist.txt "$z" -r resolvers.txt --write -; done < wild_zones.txt
```
**Yield:** wildcard certs exist to hide many hosts — each wildcard zone is a confirmed, populated namespace. · ⚑ **Gotcha:** these zones often have wildcard DNS too — rely on puredns' wildcard filtering.

### ▸ 24. Empty non-terminal (NOERROR/NODATA) recursion `[D]` · modes: active
**Who:** Bastian Kanbach (SSE), [*Enhancing subdomain enumeration: ENTs and NOERROR*](https://blog.apnic.net/2023/01/09/enhancing-subdomain-enumeration-ents-and-noerror/) (APNIC, 2023) · **Finds:** names with no records of their own but with children below (`corp.target.com` exists only because `vpn.corp.target.com` does) · **How:**
```bash
dnsx -silent -w words.txt -d target.com -rcode noerror
# queue every NOERROR name with no records and brute-force below it; repeat until the queue empties
```
**Yield:** standard brute force keeps only A/AAAA/CNAME and drops ENTs, missing everything beneath them. · ⚑ **Gotcha:** Cloudflare/Route 53/NS1 "black lies" answer NOERROR for everything (useless there; clearing the DNSSEC DO bit helps). Some non-compliant servers return NOERROR for non-existent names.

### ▸ 25. DNSSEC NSEC/NSEC3 zone walking `[D]` · modes: active
**Who:** Bastian Kanbach (SSE), [*Subdomain enumeration with DNSSEC*](https://blog.apnic.net/2023/01/17/subdomain-enumeration-with-dnssec) (APNIC, 2023) · **Finds:** the whole zone for NSEC-signed zones; crackable label hashes for NSEC3 · **How:**
```bash
dig +dnssec doesnotexist.target.com @ns1.target.com     # read the NSEC "next owner"
ldns-walk target.com                                    # or: dnsrecon -d target.com -t zonewalk
# NSEC3: collect hashes with nsec3map / nsec3walker, crack offline (hashcat -m 8300) with DNS wordlists
```
**Yield:** for NSEC zones you get the complete name list, deterministically, with no wordlist. · ⚑ **Gotcha:** NSEC3 "white lies" (PowerDNS narrow) and NSEC "black lies" (Cloudflare) defeat walking; NSEC3 cracking only recovers guessable labels.

### ▸ 26. AXFR zone transfer (all NS, incl. delegated sub-zones) `[D]` · modes: active
**Who:** Ryan Dewhurst (ethicalhack3r), [*Zone transfers on the Alexa Top 1 Million*](https://github.com/ethicalhack3r/ethicalhack3r.github.io/blob/master/_posts/2013-08-08-zone-transfers-on-the-alexa-top-1-million-part-2.markdown) (2013); practice zone `zonetransfer.me` (digininja) · **Finds:** the full zone contents · **How:**
```bash
for ns in $(dig +short NS target.com); do dig AXFR target.com @"$ns"; done
# repeat for delegated sub-zones discovered via NS records (e.g. corp.target.com), and IPv6 NS
```
**Yield:** Dewhurst found 60,472 successful transfers (~6%) across the Alexa Top 1M; rare on primary NS today but secondary/delegated NS still sometimes open. · ⚑ **Gotcha:** try every NS, including IPv6 and delegated sub-zone NS — not just the apex.

### ▸ 27. Virtual-host brute forcing on owned IPs `[A]` · modes: active
**Who:** [blackbird-eu / Intigriti, *7 overlooked recon techniques*](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities); [VHostScan](https://github.com/codingo/VHostScan) (codingo) · **Finds:** Host-routed apps not in public DNS (internal/staging/admin vhosts on internet-facing IPs) · **How:**
```bash
ffuf -u https://203.0.113.10/ -H "Host: FUZZ.target.com" -w vhost_words.txt -ac -mc all -rate 20
# feed CT + GitHub names that DON'T publicly resolve (entries 14, 30) — the best candidates
curl -sk --resolve admin.target.com:443:203.0.113.10 https://admin.target.com/      # confirm a hit (correct SNI)
```
**Yield:** internal hostnames often resolve only privately while the public LB still routes them. · ⚑ **Gotcha:** calibrate against the default vhost (`-ac`/`-fs`). On HTTPS, SNI mismatch masks hits — confirm with `curl --resolve`.

### ▸ 28. TLS cert scanning of cloud IP space (CloudRecon, kaeferjaeger SNI) `[P]` · modes: passive/active ★
**Who:** Gunnar Andrews & Jason Haddix, [CloudRecon](https://github.com/g0ldencybersec/CloudRecon) (DEF CON 31); [kaeferjaeger SNI dumps](https://kaeferjaeger.gay/?dir=sni-ip-ranges); [Trickest write-up](https://trickest.com/blog/cloud-provider-infrastructure-mapping) · **Finds:** cloud hosts whose cert names the target but which have no DNS record / stale name — forgotten EC2/GCE boxes and origins · **How:**
```bash
# dataset route (no scanning). Amazon file refreshed 2026-03-16 (~885 MB) — download once, grep offline:
for p in amazon digitalocean google microsoft oracle; do
  curl -s "https://kaeferjaeger.gay/sni-ip-ranges/$p/ipv4_merged_sni.txt" | grep -iF '.target.com'; done
# scan route:
CloudRecon store -i ipv4_merged.txt -db certs.db
CloudRecon retr -db certs.db -org "Target" ; CloudRecon retr -db certs.db -san "target.com"
```
**Yield:** the only practical way to find IP-only cloud assets — many servers return a real cert even without SNI. · ⚑ **Gotcha:** cloud IPs churn — a matching cert may now sit on someone else's instance; verify ownership (fresh handshake, content, Host routing). Confirm the dataset directory layout before scripting.

### ▸ 29. Real-time CT monitoring (CertStream) `[P]` · modes: passive/active
**Who:** CaliDog Security, [CertStream](https://github.com/CaliDog); Devansh Batham, [*Weaponizing Live CT logs*](https://medium.com/@Asm0d3us/weaponizing-live-ct-logs-for-automated-monitoring-of-assets-39c6973177c7); ready-made [bounty-monitor](https://github.com/nashcontrol/bounty-monitor) · **Finds:** new hostnames at the moment their cert is issued · **How:**
```bash
certstream --json | jq -r '.data.leaf_cert.all_domains[]' \
  | grep -E '(^|\.)target\.com$' | anew seen.txt | notify -id ct
# self-host certstream-server-go, or poll SSLMate certspotter (entry 79) for reliability
```
**Yield:** fresh deployments are the least-tested assets; getting there in the first hours sharply cuts duplicates. · ⚑ **Gotcha:** the public CertStream endpoint has had uptime problems and the Python server is archived — run your own feed.

### ▸ 30. Code-hosting subdomain scraping (GitHub, GitLab) `[P]` · modes: passive/fast/active ★
**Who:** Gwendal Le Coguic (gwen001), [github-subdomains](https://github.com/gwen001/github-subdomains) / [gitlab-subdomains](https://github.com/gwen001/gitlab-subdomains); Haddix TBHM v4 · **Finds:** hostnames appearing only in code, configs, CI files and docs (internal APIs, staging) · **How:**
```bash
github-subdomains -d target.com -t "$GH_TOKEN1,$GH_TOKEN2" -o gh_subs.txt     # -e for extended search
gitlab-subdomains -d target.com -t $GL_TOKEN
# feed names that DON'T resolve into vhost brute forcing (entry 27)
```
**Yield:** frequently finds names not in CT or passive DNS. · ⚑ **Gotcha:** GitHub code-search rate limits are tight — rotate several tokens. Expect references to third-party domains.

### ▸ 31. Linked discovery: crawling HTML/JS for hosts, buckets, secrets `[A]` · modes: fast/active ★
**Who:** Jason Haddix TBHM v4 ("linked discovery"); Neeraj Sonaniya, [SubDomainizer](https://github.com/nsonaniya2010/SubDomainizer); ProjectDiscovery [katana](https://github.com/projectdiscovery/katana); hakluke hakrawler · **Finds:** subdomains, cloud buckets and high-entropy strings referenced by pages and JS · **How:**
```bash
katana -u https://www.target.com -jc -d 3 -silent -fs rdn -cos 'logout|signout' -rl 10 -H "$ID_HDR" \
  | unfurl -u domains | grep -F target | sort -u
python3 SubDomainizer.py -u https://www.target.com -o out.txt
```
**Yield:** JS bundles reference API/asset hosts and S3 buckets directly. · ⚑ **Gotcha:** stay in scope — crawlers follow off-scope links unless you filter (katana `-fs`/`-cs`).

---

## C. Origin / CDN / WAF bypass

### ▸ 32. CloudFlair: Censys certificate → IPv4 host matching `[A]` · modes: active ★
**Who:** Christophe Tafani-Dereeper, [*Bypassing Cloudflare using internet-wide scan data*](https://blog.christophetd.fr/bypassing-cloudflare-using-internet-wide-scan-data/) ([CloudFlair](https://github.com/christophetd/CloudFlair)) · **Finds:** origin IPs behind Cloudflare/CloudFront that present the target's cert and accept direct traffic · **How:**
```bash
export CENSYS_API_ID=... CENSYS_API_SECRET=...        # NOTE: legacy Censys API sunset Sept 2026 — see Platform migration
python3 cloudflair.py target.com
# manual: services.tls.certificate.names: target.com and not autonomous_system.name: CLOUDFLARENET
curl -sk --resolve target.com:443:<IP> https://target.com/ | md5sum       # verify
```
**Yield:** finds every origin that doesn't restrict inbound to Cloudflare's ranges (common). · ⚑ **Gotcha:** tool targets an older Censys API — may need porting to the Platform API (PAT + Org ID). Report WAF bypass only with demonstrated impact; many programs rate a bare origin IP as informational.

### ▸ 33. Historical DNS for pre-CDN origins `[P]` · modes: passive/active
**Who:** [blackbird-eu / Intigriti, *Identifying the server's origin IP*](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip) (2025); hakluke haktrails · **Finds:** A records from before the site moved behind the CDN, and unproxied siblings · **How:**
```bash
echo target.com | haktrails historicaldns -type a
# SecurityTrails / ViewDNS IP history / Censys / Shodan host history; historical cert SANs on crt.sh
curl -sk --resolve www.target.com:443:<oldIP> https://www.target.com/ | md5sum     # verify
```
**Yield:** many orgs never re-IP their origin after enabling the CDN. · ⚑ **Gotcha:** old IPs get reassigned — confirm with content, cert or Host-routing match before testing.

### ▸ 34. ASN-range similarity sweep (hakoriginfinder) `[A]` · modes: active
**Who:** Luke Stephens (hakluke), [*Discovering the origin host to bypass WAF*](https://labs.detectify.com/2022/05/09/discovering-the-origin-host-to-bypass-waf/) (Detectify, 2022); [hakoriginfinder](https://github.com/hakluke/hakoriginfinder) · **Finds:** the origin among the org's own IPs by comparing each IP's response for the target Host header against the public site · **How:**
```bash
prips 203.0.113.0/24 | hakoriginfinder -h www.target.com     # feed ranges from asnmap/mapcidr
```
**Yield:** works even with no cert or DNS trail — common for self-hosted orgs with their own ASN. · ⚑ **Gotcha:** only on in-scope ranges. Generic pages give false similarity matches.

### ▸ 35. Origin leak via outbound email headers `[P]` · modes: passive/active
**Who:** [Detectify, *Bypassing Cloudflare WAF with the origin server IP*](https://blog.detectify.com/2019/07/31/bypassing-cloudflare-waf-with-the-origin-server-ip-address/) (2019); blackbird-eu / Intigriti (2025) · **Finds:** origin/app-server IPs and internal hostnames in `Received:`, `X-Originating-IP`, `Message-ID` · **How:**
```bash
# trigger app-sent mail (signup, password reset, invite, export-ready), open raw source:
grep -iE '^(Received|X-Originating-IP|Message-ID|X-Mailer)'
# test any non-ESP IPs with curl --resolve
```
**Yield:** legacy components often send mail straight from the app server, not via SES/SendGrid. · ⚑ **Gotcha:** mail through an ESP shows only ESP IPs; mail relays may differ from web origins — verify.

### ▸ 36. Unproxied siblings & CDN classification (cdncheck) `[D]` · modes: fast/active
**Who:** Smit Gharat, [*Cloudflare-Bypass: Origin server deserves some love too*](https://medium.com/@smitgharat0001/cloudflare-bypass-origin-server-deserves-some-love-too-e8bd2182cfea); ProjectDiscovery [cdncheck](https://github.com/projectdiscovery/cdncheck) · **Finds:** subdomains (often apex, `direct.`, `origin.`, `cpanel.`, `mail.`, `ftp.`) that resolve straight to the origin while `www` is proxied · **How:**
```bash
dnsx -l subs.txt -a -resp-only -silent | sort -u | cdncheck -resp        # which IPs are CDN vs not
curl -sk --resolve www.target.com:443:<non-CDN-IP> https://www.target.com/      # test each non-CDN IP
```
**Yield:** orgs often proxy only `www`; apex and mail hosts share the same box. · ⚑ **Gotcha:** shared hosting can match on IP while serving different apps — compare content.

### ▸ 37. Favicon and body-hash origin matching (fav-up) `[P]` · modes: active
**Who:** pielco11, [fav-up](https://github.com/pielco11/fav-up), building on Batham's favicon technique (entry 12) · **Finds:** IPs serving the same favicon or page as the CDN-fronted site · **How:**
```bash
python3 favUp.py -w www.target.com -sc                   # Shodan key needed
# or: httpx -favicon / httpx -hash mmh3, then search Shodan/Censys by hash
```
**Yield:** catches origins that serve a different cert (or none) but identical content. · ⚑ **Gotcha:** staging/dev copies also match — a win, but tell them apart in the report.

---

## D. Historical and archived content

### ▸ 38. Archive URL harvesting (waymore, gau, Common Crawl) `[P]` · modes: quick/passive/fast/active ★
**Who:** TomNomNom [waybackurls](https://github.com/tomnomnom/waybackurls); Corben Leo [gau](https://github.com/lc/gau); xnl-h4ck3r [waymore](https://github.com/xnl-h4ck3r/waymore); [YesWeHack Recon #6](https://www.yeswehack.com/learn-bug-bounty/recon-wayback-machine-web-archive) · **Finds:** historical endpoints, parameters, files (`.bak`, `.sql`, `.zip`, `.json`), old API versions, removed features · **How:**
```bash
gau --subs --threads 5 --blacklist png,jpg,gif,svg,css,woff,woff2 target.com | uro > gau.txt
waymore -i target.com -mode U -oU urls.txt               # add urlscan/VT/IntelX keys in config.yml
cat urls.txt | httpx -mc 200,401,403 -silent -rl 20      # probe
```
**Yield:** old endpoints still deployed are a top source of IDOR, info-disclosure and auth-bypass; param names feed fuzzing. · ⚑ **Gotcha:** huge noise — dedupe with `uro`, filter by extension. An archived URL proves it was public at capture time, not that it is live. Wayback CDX throttles harder since the Oct 2024 IA incident (waymore `-wrlr`).

### ▸ 39. Surgical Wayback CDX queries & raw (`id_`) snapshot retrieval `[P]` · modes: passive/active ★
**Who:** Mohammed Diaa (mhmdiaa), [chronos](https://github.com/mhmdiaa/chronos); Internet Archive CDX API · **Finds:** archived bodies of files now 403/404 (configs, swagger.json, JS, robots), filtered by MIME/status · **How:**
```bash
curl -s "https://web.archive.org/cdx/search/cdx?url=*.target.com/*&fl=original,timestamp,statuscode,mimetype&collapse=urlkey&filter=mimetype:application/json"
curl -s "https://web.archive.org/cdx/search/cdx?url=target.com/*&filter=statuscode:200&filter=original:.*\.(env|sql|bak|zip|config|yml)$&fl=original,timestamp"
curl -s "https://web.archive.org/web/<timestamp>id_/https://target.com/api/swagger.json"   # raw bytes, no toolbar
```
**Yield:** recovers API specs, keys and internal endpoints from files the live site now blocks; old access-controlled paths are worth re-testing live for authz drift. · ⚑ **Gotcha:** CDX rate-limits (add sleeps); captured content may be rotated — validate keys before reporting (`trufflehog --results=verified`).

### ▸ 40. Archived and legacy JavaScript download & diff `[P]` · modes: passive/active
**Who:** xnl-h4ck3r, waymore `-mode R` and [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder); blackbird-eu / Intigriti · **Finds:** endpoints, params and secrets present in old JS bundles but removed from current ones (backends often still serve them) · **How:**
```bash
waymore -i target.com -mode R -ko "\.js(\?|$)" -oR jsdump/
xnLinkFinder -i jsdump/ -sf target.com -o old_eps.txt
katana -u https://www.target.com -jc -silent | xnLinkFinder -sf target.com -o live_eps.txt
comm -13 <(sort -u live_eps.txt) <(sort -u old_eps.txt) > removed_but_maybe_alive.txt
trufflehog filesystem jsdump/ --results=verified,unknown
```
**Yield:** deprecated API routes often lost their auth middleware or were never cleaned up. · ⚑ **Gotcha:** large downloads — window with `-from`/`-to` on huge targets.

### ▸ 41. robots.txt history (waybackrobots) `[P]` · modes: passive/active
**Who:** Mohammed Diaa (mhmdiaa), [waybackrobots](https://github.com/mhmdiaa/waybackrobots) · **Finds:** every path ever listed in robots.txt, incl. admin/internal paths later removed · **How:**
```bash
go install github.com/mhmdiaa/waybackrobots@latest
echo target.com | waybackrobots -recent | httpx -silent -sc -title -rl 20
```
**Yield:** README's google.com example produced 422 historical entries; removed `Disallow:` paths point at what developers wanted hidden. · ⚑ **Gotcha:** many paths are dead — probe live before spending time.

### ▸ 42. urlscan.io search for leaked URLs, tokens, internal links `[P]` · modes: passive/active ★
**Who:** Fabian Bräunlein (Positive Security), [*urlscan.io's SOAR spill*](https://positive.security/blog/urlscan-data-leaks) (2022) · **Finds:** URLs that security tools submitted as public scans — password-reset links, invites, query-string tokens, internal hostnames, shared docs · **How:**
```bash
# UI: page.domain:target.com · domain:target.com AND page.url:token · page.url:reset · page.url:apikey
curl -s "https://urlscan.io/api/v1/search/?q=domain:target.com&size=1000" -H "API-Key: $KEY" \
  | jq -r '.results[].page.url' | sort -u
```
**Yield:** Bräunlein found reset links, API keys, DocuSign contracts, and Apple/PayPal flows; one leaked doc earned a bounty traced to a misconfigured SOAR playbook. Also feeds gau/waymore. · ⚑ **Gotcha:** never use other users' live tokens — report the exposure. Some programs treat third-party leaks as out of scope.

---

## E. JavaScript and client-side analysis

### ▸ 43. LinkFinder regex endpoint extraction `[A]` · modes: fast/active
**Who:** Gerben Javado, [LinkFinder](https://github.com/GerbenJavado/LinkFinder) · **Finds:** relative/absolute endpoints and paths in JS files · **How:**
```bash
python3 linkfinder.py -i https://www.target.com -d -o cli      # -d crawls the page's JS
python3 linkfinder.py -i 'jsdump/*' -o cli                     # offline (passive)
```
**Yield:** the classic quick win — API routes not linked from the UI. · ⚑ **Gotcha:** regex-only, misses concatenated/template-built paths — use jsluice or xnLinkFinder for coverage.

### ▸ 44. xnLinkFinder & GAP (Burp): endpoints, params, wordlist in one pass `[A]` · modes: fast/active
**Who:** xnl-h4ck3r, [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder) and [GAP Burp extension](https://github.com/xnl-h4ck3r/GAP-Burp-Extension) · **Finds:** links, candidate parameters (JS vars, JSON keys, form fields), target-specific words · **How:**
```bash
xnLinkFinder -i target.com -sp https://www.target.com -sf target.com -d 3 -o links.txt -op params.txt -owl words.txt
# over Burp/Caido/ZAP exports, HAR, or a waymore results dir: -i burp.xml
```
**Yield:** the `-op` param list and `-owl` wordlist are tuned to the target and feed Arjun/x8/ffuf (entries 54–55). · ⚑ **Gotcha:** the scope filter `-sf` is mandatory for domain input — without it the crawl wanders off scope.

### ▸ 45. jsluice: AST-based URL & secret extraction `[P]` · modes: fast/active ★
**Who:** Tom Hudson (TomNomNom) at Bishop Fox, [jsluice](https://github.com/BishopFox/jsluice) ([deep-dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)) · **Finds:** URLs with their HTTP method, headers, query/body params from `fetch()`/`XHR`/`$.ajax`/`location`, plus secrets with surrounding object · **How:**
```bash
find jsdump -name '*.js' | jsluice urls -R https://www.target.com/ -I | jq -c '{url,method,queryParams,bodyParams}'
find jsdump -name '*.js' | jsluice secrets -c 5 --patterns=apikeys.json
```
**Yield:** tree-sitter parsing recovers request shape with far fewer false positives than regex — ready-to-replay API calls. · ⚑ **Gotcha:** JSON output — post-process with jq; a generic secret matcher still has some false positives — validate.

### ▸ 46. JS secret scanning (SecretFinder, TruffleHog, nuclei exposures) `[A]` · modes: fast/active ★
**Who:** m4ll0k, [SecretFinder](https://github.com/m4ll0k/SecretFinder); Truffle Security, [TruffleHog](https://github.com/trufflesecurity/trufflehog); ProjectDiscovery nuclei-templates `http/exposures/` · **Finds:** API keys, tokens, cloud creds, webhook URLs in JS and archived responses · **How:**
```bash
python3 SecretFinder.py -i https://www.target.com/ -e -o cli
trufflehog filesystem jsdump/ --results=verified,unknown      # 2026: --only-verified is deprecated
nuclei -l js_urls.txt -t http/exposures/ -tags exposure -silent -rl 20
```
**Yield:** verified privileged keys (AWS, Stripe secret, Slack bot, internal JWT signing material) are critical-severity. · ⚑ **Gotcha:** publishable keys (Google Maps, Stripe `pk_`, Firebase web config) are usually informational — prove what a key can access without causing damage. See [`../../recon-info-disclosure/SKILL.md`](../../recon-info-disclosure/SKILL.md).

### ▸ 47. Source-map recovery (`.js.map`) `[A]` · modes: active ★
**Who:** rarecoil, [*SPA source code recovery by un-Webpacking source maps*](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d) ([unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap)); denandz, [sourcemapper](https://github.com/denandz/sourcemapper) · **Finds:** the original pre-minification source tree — comments, internal API clients, feature flags, admin components, package names · **How:**
```bash
cat js_urls.txt | sed 's/$/.map/' | httpx -mc 200 -silent     # also check //# sourceMappingURL and SourceMap: header
katana -u https://www.target.com -em js,map -silent           # collect JS + sourcemaps
sourcemapper -url https://www.target.com/static/js/main.abc123.js.map -output src/
rg -n "api/|admin|internal|TODO|password|secret" src/
```
**Yield:** readable code makes auth/IDOR review fast; also exposes private npm package names for dependency confusion (entry 64). · ⚑ **Gotcha:** the map must embed `sourcesContent` to rebuild; programs often rate an exposed map alone as informational — chain it to a real bug.

### ▸ 48. Webpack & Vite lazy-chunk enumeration `[A]` · modes: active
**Who:** ElSicarius, [chunkloader](https://github.com/ElSicarius/chunkloader); [Intigriti, *Testing JavaScript files*](https://www.intigriti.com/researchers/blog/hacking-tools/testing-javascript-files-for-bug-bounty-hunters) · **Finds:** code-split chunks for routes the current user never loads (admin, internal tools, unreleased features) · **How:**
```bash
# Webpack: read the runtime for the chunk-ID -> hash map, then fetch every chunk:
curl -s https://www.target.com/static/js/runtime-main.js | grep -oE '[0-9]+:"[a-f0-9]{8,20}"' \
  | tr -d '"' | awk -F: '{print "https://www.target.com/static/js/"$1"."$2".chunk.js"}' | httpx -mc 200 -silent
# Vite/Rollup: grep -oE 'import\("\./[^"]+\.js"\)' and __vite__mapDeps([...]) in the entry bundle
```
**Yield:** admin chunks reveal privileged API routes and request formats that low-priv users never see → feeds BFLA/IDOR. · ⚑ **Gotcha:** chunk URL formats differ by bundler/version/`publicPath` — read the runtime, don't guess.

### ▸ 49. Next.js / Nuxt route-manifest extraction `[A]` · modes: active ★
**Who:** c3l3si4n, [thankunext](https://github.com/c3l3si4n/thankunext); cosad3s, [njsdump](https://github.com/cosad3s/njsdump) · **Finds:** every page route (incl. `/admin/*`, `/internal/*`), API routes, server-side props leaked in page data · **How:**
```bash
B=$(curl -s https://www.target.com | grep -oP '"buildId":"\K[^"]+')
curl -s "https://www.target.com/_next/static/$B/_buildManifest.js"    # route -> chunk map
curl -s "https://www.target.com/_next/data/$B/index.json"            # getServerSideProps/StaticProps data
# browser: __BUILD_MANIFEST.sortedPages ; page source <script id="__NEXT_DATA__"> ; Nuxt: window.__NUXT__
```
**Yield:** a full route list with no brute forcing — authenticated-only pages and dynamic segments (`/org/[id]/billing`) make IDOR candidates. · ⚑ **Gotcha:** the App Router (Next 13+) doesn't list all routes in `_buildManifest` — parse `app/*` chunk paths (and see entry 85 for RSC). A listed route isn't proof of a bug — test server-side authz on the API calls it makes.

### ▸ 50. SPA router-table extraction (Angular, React Router, Vue) `[P]` · modes: active ★
**Who:** standard JS-review methodology, e.g. [Intigriti, *Testing JavaScript files*](https://www.intigriti.com/researchers/blog/hacking-tools/testing-javascript-files-for-bug-bounty-hunters) (no single originator) · **Finds:** client-side route definitions, incl. guarded admin views and lazy modules · **How:**
```bash
grep -oE 'path:"[^"]*"' main.*.js | sort -u                # Angular; follow loadChildren:()=>import(...)
grep -oE 'path:"/[^"]*"' *.js                              # React Router
grep -oE 'canActivate:\[[^]]+\]' *.js                      # which routes a guard "protects"
```
**Yield:** client-side guards are cosmetic — the routes reveal the APIs to test for broken function-level authz. · ⚑ **Gotcha:** routes built by string concatenation are missed by grep — use jsluice (entry 45) or a beautifier first.

### ▸ 51. JS change monitoring (jsmon and DIY diffing) `[A]` · modes: active
**Who:** robre, [jsmon](https://github.com/robre/jsmon); recommended by blackbird-eu / Intigriti · **Finds:** new endpoints, params and feature flags as soon as they ship · **How:**
```bash
while read u; do curl -s "$u" | js-beautify - > "js/$(echo $u | md5sum | cut -c1-8).new"; done < js_urls.txt
for f in js/*.new; do diff -u "${f%.new}.old" "$f" | grep '^+' | jsluice urls; mv "$f" "${f%.new}.old"; done
```
**Yield:** test features before/at launch when they are least hardened and least duplicated. · ⚑ **Gotcha:** hashed filenames change every deploy — track by logical name (main/vendor/runtime) or entry-page discovery, not by URL.

### ▸ 52. Mobile user-agent crawling `[A]` · modes: active
**Who:** [blackbird-eu / Intigriti, *7 overlooked recon techniques*](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities) · **Finds:** mobile-only routes, `m.`/`api-mobile.` hosts, mobile-specific JS/APIs · **How:**
```bash
katana -u https://www.target.com -jc -H "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)..." -rl 10
# or a Burp Match&Replace rule on User-Agent, then browse
```
**Yield:** mobile flows are often a separate, older codebase with weaker controls. · ⚑ **Gotcha:** some APIs also require app-specific headers (`X-App-Version`, signing) — take those from the APK (entry 53).

### ▸ 53. APK/IPA endpoint & secret extraction `[P]` · modes: passive/active
**Who:** Dwi Siswanto (dwisiswant0), [apkleaks](https://github.com/dwisiswant0/apkleaks) · **Finds:** API base URLs, staging hosts, hardcoded keys, Firebase DBs, deep links · **How:**
```bash
apkleaks -f app.apk -o leaks.txt                           # download via apkeep/apkpure first
apktool d app.apk -o app/ && rg -o 'https?://[a-zA-Z0-9./?=_%:-]+' app/ | sort -u
# check res/values/strings.xml for firebase_database_url and google_api_key
```
**Yield:** mobile API hosts are often in scope even when the app isn't, and often less protected than the web API. · ⚑ **Gotcha:** R8/ProGuard and native code hide strings — fall back to dynamic interception if needed.

---

## F. Parameters, wordlists, APIs and content discovery

### ▸ 54. Hidden parameter discovery (Arjun, x8, Param Miner) `[A]` · modes: active ★
**Who:** Somdev Sangwan (s0md3v), [Arjun](https://github.com/s0md3v/Arjun); Sh1Yo, [x8](https://github.com/Sh1Yo/x8); James Kettle, [Param Miner](https://github.com/PortSwigger/param-miner) / [*Practical Web Cache Poisoning*](https://portswigger.net/research/practical-web-cache-poisoning) (2018) · **Finds:** undocumented query/body/JSON/header params (`debug`, `admin`, `redirect`, `X-Forwarded-Host`) · **How:**
```bash
arjun -u https://www.target.com/api/v1/user -m GET -t 2 --rate-limit 5 --stable    # current source: --rate-limit (some docs say --ratelimit)
x8 -u "https://www.target.com/search" -w params.txt -c 1 -d 200 -H "$ID_HDR"       # --param-template "user[%k]=%v" for nested
# Burp: right-click -> Param Miner -> Guess params/headers/cookies (use cache-busters)
```
**Yield:** x8 compares pages line-by-line and tries non-random values (`admin=true`), catching toggles random probes miss; Kettle's unkeyed-header discovery found cache-poisoning at scale. · ⚑ **Gotcha:** caches/WAFs skew results — use a target-specific wordlist (entry 55) first. See [`../../web-cache/SKILL.md`](../../web-cache/SKILL.md).

### ▸ 55. Target-derived wordlists (unfurl, tok, CeWL) `[P]` · modes: active
**Who:** TomNomNom, [unfurl](https://github.com/tomnomnom/unfurl) and [tok](https://github.com/tomnomnom/hacks/tree/master/tok); Robin Wood (digininja), [CeWL](https://github.com/digininja/CeWL); blackbird-eu / Intigriti · **Finds:** the target's own vocabulary — internal product names, param keys, path segments · **How:**
```bash
cat all_urls.txt | unfurl -u keys > params.txt
cat all_urls.txt | unfurl -u paths | tr '/' '\n' | grep -v '^$' | sort -u > pathwords.txt
cat jsdump/*.js | tok | sort | uniq -c | sort -rn | awk '$1>2{print $2}' > jswords.txt
cewl -d 2 -m 4 -w docwords.txt https://docs.target.com
```
**Yield:** custom lists find routes/params generic lists never contain (`/api/v2/acmeLedger/export`). · ⚑ **Gotcha:** filter common English and framework tokens or brute-force time explodes.

### ▸ 56. Commonspeak2 & Assetnote technology-specific wordlists `[A]` · modes: active
**Who:** Assetnote (Shubham Shah et al.), [commonspeak2](https://github.com/assetnote/commonspeak2) and [wordlists.assetnote.io](https://wordlists.assetnote.io) · **Finds:** paths/params/subdomains common in real-world deployments, organized by technology · **How:**
```bash
httpx -l live.txt -td -silent                              # fingerprint first
# then pick the matching list: httparchive_apiroutes_*, httparchive_aspx_asp_cfm_*, httparchive_parameters_top_1m_*
ffuf -u https://www.target.com/FUZZ -w httparchive_apiroutes_2024.txt -ac -mc all -fc 404 -rate 20
```
**Yield:** data-driven lists beat old static lists; per-technology lists cut requests by an order of magnitude. · ⚑ **Gotcha:** the lists are huge — slice (`head -n 20000`) and match to the stack.

### ▸ 57. Kiterunner contextual API route discovery `[A]` · modes: active ★
**Who:** Assetnote (Shubham Shah), [*Contextual Content Discovery*](https://www.assetnote.io/resources/research/contextual-content-discovery-youve-forgotten-about-the-api-endpoints) (BSides Canberra 2021); [kiterunner](https://github.com/assetnote/kiterunner) · **Finds:** API endpoints that only answer with the right method, path structure and param types, from a corpus of real Swagger/OpenAPI specs · **How:**
```bash
kr scan hosts.txt -A=apiroutes-210328:20000 -x 5 -j 100 --fail-status-codes 400,401,404,403,501,502,426,411 -H "$ID_HDR"
kr kb replay -w routes-large.kite "<line from output>"     # reproduce a hit
# NOTE: unmaintained since 2021 — modern alt: ffuf + Assetnote httparchive_apiroutes_*, katana -xhr, openapi discovery
```
**Yield:** finds endpoints dirbusters can't (they send only GET to bare paths) — strong on Express/Flask/Spring. · ⚑ **Gotcha:** noisy — tune `--fail-status-codes` and per-host concurrency; results need manual replay. See [`../../api-security/SKILL.md`](../../api-security/SKILL.md).

### ▸ 58. Swagger/OpenAPI discovery & audit (sj) `[A]` · modes: active ★
**Who:** Bishop Fox, [Swagger Jacker / sj](https://github.com/BishopFox/sj) ([blog](https://bishopfox.com/blog/swagger-jacker-auditing-openapi-definition-files)) · **Finds:** exposed definition files (`/swagger.json`, `/v2/api-docs`, `/v3/api-docs`, `/openapi.json`, `/api-docs`), every operation, and which answer without auth · **How:**
```bash
sj brute -u https://api.target.com                         # find the definition file
sj endpoints -u https://api.target.com/v3/api-docs
sj automate -u https://api.target.com/v3/api-docs          # 200 = accessible; 401/403 = auth required
sj prepare -u ...                                          # generate curl stubs for manual work
```
**Yield:** one spec equals a full API inventory, often incl. internal/admin operations missing from the UI. · ⚑ **Gotcha:** `automate` really sends requests — avoid state-changing verbs on prod; `prepare` and review first. See [`../../api-security/SKILL.md`](../../api-security/SKILL.md).

### ▸ 59. GraphQL endpoint fingerprinting & schema recovery `[A]` · modes: active ★
**Who:** Dolev Farhi, [graphw00f](https://github.com/dolevf/graphw00f); Nikita Stupin, [clairvoyance](https://github.com/nikitastupin/clairvoyance) · **Finds:** GraphQL endpoints, the server engine (Apollo, Hasura, graphql-java…), and the schema even when introspection is disabled · **How:**
```bash
# probe /graphql /api/graphql /v1/graphql /graphiql /playground /altair /query
python3 main.py -d -f -t https://www.target.com/graphql    # graphw00f: detect + fingerprint
clairvoyance https://www.target.com/graphql -o schema.json # rebuild from "Did you mean..." suggestions
```
**Yield:** a recovered schema exposes hidden mutations and admin fields — the usual GraphQL BOLA/BFLA source. · ⚑ **Gotcha:** clairvoyance needs field suggestions enabled (Apollo can disable them in prod). See [`../../graphql/SKILL.md`](../../graphql/SKILL.md).

### ▸ 60. IIS short-name (tilde `~`) enumeration `[A]` · modes: active
**Who:** Soroush Dalili & Ali Abbasnejad ([exploit-db 19525](https://www.exploit-db.com/exploits/19525)); bitquark, [shortscan](https://github.com/bitquark/shortscan) · **Finds:** 8.3 short names of files/dirs in IIS webroots (`BACKUP~1.ZIP` → `backup_2019_full.zip`) · **How:**
```bash
shortscan https://www.target.com/            # --isvuln to only check vulnerability
# expand prefixes with targeted wordlists or shortscan's checksum matching
```
**Yield:** reveals files brute force would never guess (dated backups, admin dirs). · ⚑ **Gotcha:** IIS/ASP.NET only; some programs rate the disclosure alone as low — report the full files you recover.

### ▸ 61. Multi-method forced browsing `[A]` · modes: active
**Who:** [blackbird-eu / Intigriti, *7 overlooked recon techniques*](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities) · **Finds:** endpoints that only respond to POST/PUT/PATCH (look like 404/405 to GET-only scans) · **How:**
```bash
ffuf -u https://api.target.com/PATH -X METHOD -w words.txt:PATH -w methods.txt:METHOD -mc all -fc 404 -ac -rate 20
# methods.txt: GET POST PUT PATCH OPTIONS
```
**Yield:** write endpoints are where the high-impact authz bugs are. · ⚑ **Gotcha:** never include DELETE (or send bodies) against prod without explicit permission.

### ▸ 62. meg: few paths across many hosts `[A]` · modes: active
**Who:** TomNomNom, [meg](https://github.com/tomnomnom/meg) and [gf](https://github.com/tomnomnom/gf) with [Gf-Patterns](https://github.com/1ndianl33t/Gf-Patterns) · **Finds:** one sensitive path (`/.git/config`, `/server-status`, `/actuator/env`, `/.env`) across thousands of hosts, politely · **How:**
```bash
meg -c 50 -d 1000 paths.txt hosts.txt out/                 # concurrency across hosts, delay per host
grep -rl "\[core\]" out/ ; grep -rl "APP_KEY=" out/
cat urls.txt | gf ssrf ; gf redirect ; gf sqli            # triage by vuln class
```
**Yield:** a broad, low-noise sweep; combine with clustering (entry 76) for triage. · ⚑ **Gotcha:** keep the path list short and high-value — this is not a brute forcer.

---

## G. Code, supply-chain and SaaS leaks

### ▸ 63. GitHub/GitLab org & employee code dorking `[P]` · modes: passive/fast/active ★
**Who:** Jason Haddix TBHM v4 (GitHub Recon); techgaun, [github-dorks](https://github.com/techgaun/github-dorks); Truffle Security org scanning · **Finds:** credentials, internal hostnames, API specs and CI configs in org repos, forks and employees' personal repos · **How:**
```bash
# GitHub search: org:target filename:.env · "target.com" password · "api.target.com" Authorization: Bearer
#                "target" filename:.npmrc _auth · "target.com" AWS_SECRET_ACCESS_KEY   (also grep.app, gitlab explore)
trufflehog github --org=target --include-members --results=verified,unknown      # 2026 syntax
gitleaks git -v --log-opts="--all" cloned_repo/           # 2026: `gitleaks git`, not `detect`
```
**Yield:** verified in-scope creds are among the highest-paying recon-only findings; internal hostnames feed vhost brute (entry 27). · ⚑ **Gotcha:** many programs pay only for live, in-scope creds. Employee personal repos are sensitive — report, don't use. Watch for honeytokens.

### ▸ 64. Dependency-confusion package-name harvesting `[P]` · modes: passive/active
**Who:** Alex Birsan, [*Dependency Confusion*](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610) (2021), with large-scale JS name extraction by streaak · **Finds:** internal package names (npm, PyPI, RubyGems) unclaimed on public registries · **How:**
```bash
# pull names from JS bundles/source maps (webpack:///./node_modules/@target-int/...), leaked package.json/requirements.txt
for p in $(cat pkgs.txt); do npm view "$p" name >/dev/null 2>&1 || echo "UNCLAIMED $p"; done
# check scope ownership: npm view @scope/pkg ; tool: confused (visma-prodsec)
```
**Yield:** Birsan hit 35+ orgs with $30k+ bounties; JS bundles were "by far the best place" to find private package names. · ⚑ **Gotcha:** publishing a claim package is code execution on someone's build — never do it without explicit program permission; report the unclaimed name.

### ▸ 65. Docker Hub image-layer secrets `[P]` · modes: passive/active
**Who:** Alfred Berg (Detectify), [*Look for TLS private keys on Docker Hub*](https://labs.detectify.com/how-to/look-for-tls-private-keys-on-docker-hub/); Truffle Security, [*How secrets leak out of Docker images*](https://trufflesecurity.com/blog/how-secrets-leak-out-of-docker-images); [James Stanley](https://incoherency.co.uk/blog/stories/secrets-on-dockerhub.html) · **Finds:** credentials, private keys, `.env` files left in image layers · **How:**
```bash
curl -s "https://hub.docker.com/v2/repositories/<org>/?page_size=100" | jq -r '.results[].name'
trufflehog docker --image <org>/<image>:latest --results=verified
docker save img | tar -x -C layers/                        # then scan every layer
```
**Yield:** a file deleted in a later Dockerfile step still exists in earlier layers; an RWTH Aachen study found secrets in ~8.5% of 337k images. · ⚑ **Gotcha:** attribute the image to the org carefully (names get squatted). Attackers harvest keys within minutes — report fast.

### ▸ 66. Postman public workspaces & collections `[P]` · modes: passive/active ★
**Who:** Truffle Security, [*Postman carries lots of secrets*](https://trufflesecurity.com/blog/postman-carries-lots-of-secrets); [CloudSEK TRIAD](https://www.cloudsek.com/blog/postman-data-leaks-the-hidden-risks-lurking-in-your-workspaces); [porch-pirate](https://github.com/MandConsultingGroup/porch-pirate) · **Finds:** live API keys/tokens in environment "initial values", internal API base URLs, full request collections · **How:**
```bash
# search postman.com/explore for target.com, company name, internal hostnames
porch-pirate -s "target.com" --dump --globals
trufflehog postman --token=$POSTMAN_TOKEN --workspace-id=<id> --results=verified,unknown
```
**Yield:** initial values sync to Postman's servers and are public in public workspaces; TruffleHog found 1,689 live creds across ~40k workspaces. · ⚑ **Gotcha:** confirm the workspace belongs to the org/employees, not a vendor. Only a minimal, program-permitted validity check on any token. See entry 87 (Kingfisher).

### ▸ 67. Trello public boards `[P]` · modes: passive
**Who:** Kushagra Pathak, [*Discovering the hidden mine of credentials*](https://www.freecodecamp.org/news/discovering-the-hidden-mine-of-credentials-and-sensitive-information-8e5ccfef2724/) (2018) · **Finds:** credentials, unfixed bug lists and internal roadmaps on boards set public · **How:**
```bash
# Google: site:trello.com "target.com" · site:trello.com "Target Inc" password · inurl:trello.com/b "target"  (GHDB 4605)
```
**Yield:** Pathak found many bounty-program companies leaking creds; Krebs followed up with gov/healthcare examples. · ⚑ **Gotcha:** Pathak got no bounties — programs treated it as third-party/user issue; check policy (some pay under "information disclosure of credentials").

### ▸ 68. Jira & Confluence misconfiguration `[A]` · modes: active
**Who:** Avinash Jain (@logicbomb_1), [*One misconfig JIRA to leak them all*](https://databreaches.net/2019/08/05/one-misconfig-jira-to-leak-them-all-including-nasa-and-hundreds-of-fortune-500-companies) (2019); [NetSPI, *Jira Information Gathering*](https://www.netspi.com/blog/technical-blog/web-application-penetration-testing/jira-information-gathering/) · **Finds:** employee names/emails, internal project names, issue contents, public saved filters · **How:**
```bash
# find instances: site:target.atlassian.net · site:jira.target.com · CT names jira./confluence.
# read-only checks: /secure/popups/UserPickerBrowser.jspa · /secure/ManageFilters.jspa?filterView=popular
#   /rest/api/2/dashboard?maxResults=100 · /secure/QueryComponent!Default.jspa (CVE-2020-14179)
nuclei -u https://jira.target.com -tags jira -rl 20
```
**Yield:** Jain found it via plain Google across NASA, Google, Yahoo and others — default "Everyone" visibility on filters/dashboards. · ⚑ **Gotcha:** `*.atlassian.net` is Atlassian-hosted but org-configured — check whether the program covers its Atlassian tenants.

### ▸ 69. Cloud storage bucket enumeration (S3, GCS, Azure Blob) `[A]` · modes: fast/active ★
**Who:** Frans Rosén (Detectify), [*A deep dive into AWS S3 access controls*](https://labs.detectify.com/writeups/a-deep-dive-into-aws-s3-access-controls-taking-full-control-over-your-assets/) (2017); Chris Moberly (initstring), [cloud_enum](https://github.com/initstring/cloud_enum) · **Finds:** public-list/public-read/(worst case) writable buckets owned by the org across AWS/GCP/Azure · **How:**
```bash
cloud_enum -k target -k targetinc -k target-prod -k target.com
# harvest real bucket names from JS/CSP/source maps/mobile:
rg -o '[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net'
aws s3 ls s3://<bucket> --no-sign-request
curl "https://<acct>.blob.core.windows.net/<container>?restype=container&comp=list"
```
**Yield:** Rosén overwrote files / downloaded IP on high-profile sites; a writable bucket serving JS is supply-chain-grade. · ⚑ **Gotcha:** bucket names are global — prove the target owns it (referenced by its site/app) before reporting; never write beyond a harmless, program-permitted proof.

### ▸ 70. Subdomain-takeover candidate fingerprinting `[A]` · modes: quick/passive/fast/active ★
**Who:** Frans Rosén (Detectify), [*Hostile subdomain takeover*](https://labs.detectify.com/2014/10/21/hostile-subdomain-takeover-using-herokugithubdesk-more/) (2014); EdOverflow, [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz); [Patrik Hudak](https://0xpatrik.com) · **Finds:** dangling CNAMEs to deprovisioned SaaS/cloud resources, and NS delegations to unregistered zones · **How:**
```bash
dnsx -l subs.txt -cname -resp -silent                      # flag can-i-take-over-xyz "Vulnerable" services
nuclei -l subs.txt -t http/takeovers/ -t dns/ -silent -rl 20
subzy run --targets subs.txt --concurrency 10 --hide_fails --https
```
**Yield:** a cheap, steady source of valid findings — rated higher with cookie/OAuth impact; re-check during monitoring (entry 77). · ⚑ **Gotcha:** many fingerprints are "Not vulnerable"/edge cases — follow can-i-take-over-xyz status; only claim with a benign PoC where the program allows. See [`../../subdomain-takeover/SKILL.md`](../../subdomain-takeover/SKILL.md).

---

## H. Search-engine dorking and internet-scan engines

### ▸ 71. Shodan, Censys, FOFA, ZoomEye, Netlas dorks (+ uncover) `[P]` · modes: passive/active ★
**Who:** [blackbird-eu / Intigriti, *Complete guide to Shodan and Censys*](https://www.intigriti.com/researchers/blog/hacking-tools/complete-guide-to-finding-more-vulnerabilities-with-shodan-and-censys); ProjectDiscovery [uncover](https://github.com/projectdiscovery/uncover) · **Finds:** hosts by cert name, org, favicon, title or product — incl. forgotten hosts with expired certs and services on odd ports · **How:**
```bash
# cert: ssl.cert.subject.CN:"target.com"  (Censys Platform: services.tls.certificate.names:"target.com")
# forgotten: org:"Target Inc" ssl.cert.expired:true  · panels: org:"Target Inc" http.title:"Sign in"
# odd ports: org:"Target Inc" http.status:200 -port:80 -port:443 -port:8080 -port:8443
uncover -q 'ssl:"target.com"' -e shodan,censys,fofa,zoomeye,netlas -silent | httpx -silent -rl 20
```
**Yield:** returns IP-only services (Jenkins, Kibana, Grafana, admin panels) DNS recon can't see. · ⚑ **Gotcha:** `org:` reflects the netblock owner, not the app owner — cloud-hosted assets don't show under it. Verify every host's ownership and scope. Censys legacy API sunsets Sept 2026 (Platform = PAT + Org ID; free accounts have no API).

### ▸ 72. Google dork libraries for leaks & exposed files `[P]` · modes: passive/active
**Who:** TakSec, [*Google Dorks for Bug Bounty*](https://github.com/TakSec/google-dorks-bug-bounty); [YesWeHack Recon #5](https://www.yeswehack.com/learn-bug-bounty/recon-hackers-guide-google-dorking) · **Finds:** indexed sensitive files, error pages, open-redirect/SSRF-shaped parameters, third-party pages (Atlassian, Trello, Firebase, S3) · **How:**
```bash
# site:target.com ext:log | ext:env | ext:sql | ext:bak
# site:target.com inurl:redirect= | inurl:url= | inurl:return=
# site:target.com intitle:"index of" · site:s3.amazonaws.com "target" · site:*.target.com -www
```
**Yield:** fast low-hanging fruit; surfaces leaked docs and parameterized endpoints for later testing. · ⚑ **Gotcha:** Google throttles heavy dorking and results lag reality — confirm content is still live.

---

## I. Triage at scale: ports, fingerprints, screenshots, clustering

### ▸ 73. Port-scanning strategy (naabu → nmap -sV) `[A]` · modes: none (excluded)
**Who:** Jason Haddix TBHM v4 (masscan → nmap); ProjectDiscovery [naabu](https://github.com/projectdiscovery/naabu) · **Finds:** non-web and alternate-port web services (8000–9999, 7001 WebLogic, 9200 Elasticsearch, 5601 Kibana, 2375 Docker API, 10250 kubelet) · **How:**
```bash
naabu -list hosts.txt -top-ports 1000 -ec -rate 200 -c 25 -silent -o ports.txt      # -ec excludes CDN IPs
httpx -l ports.txt -sc -title -td -server -silent -rl 20
naabu -list ips.txt -passive                               # Shodan InternetDB, no packets to target
```
**Yield:** alternate-port admin services carry critical bugs and are rarely duplicated. · ⚑ **Gotcha:** `-ec` matters (CDN edges only expose 80/443). Many programs forbid port scanning and all credential brute-forcing — check first; `-Pn` is deprecated (host discovery opt-in via `-wn`).
⚑ Excluded from recon.sh modes (no port scanning by policy). Only the `naabu -passive` InternetDB lookup (no packets to the target) is still usable, as L0 intel.

### ▸ 74. Technology fingerprint → CVE template mapping (nuclei `-as`) `[A]` · modes: fast/active ★
**Who:** [ProjectDiscovery, *Ultimate Guide to Finding Bugs With Nuclei*](https://projectdiscovery.io/blog/ultimate-nuclei-guide) · **Finds:** known CVEs/misconfigs matched to the detected stack · **How:**
```bash
nuclei -l live.txt -as -rl 20 -c 10 -etags dos,intrusive,fuzz,bruteforce,default-login      # wappalyzer -> tech-tagged templates
httpx -l live.txt -td -server -cdn -j -o fp.json ; jq -r '.tech[]' fp.json | sort | uniq -c | sort -rn
nuclei -l live.txt -tags exposure,panel,takeover,misconfig -s medium,high,critical -rl 20    # 2026 tag: exposure
```
**Yield:** running only relevant templates cuts noise/volume by an order of magnitude; rare tech in the histogram is where custom bugs live. · ⚑ **Gotcha:** everyone runs the same templates — speed (monitoring, entry 77) decides who gets the dup. Many programs restrict automated scanners — check policy and rate-limit.

### ▸ 75. Screenshot triage & ML classification (aquatone, gowitness, eyeballer) `[A]` · modes: fast/active ★
**Who:** Michael Henriksen, [aquatone](https://github.com/michenriksen/aquatone); SensePost (Leon Jacobs), [gowitness](https://github.com/sensepost/gowitness); Bishop Fox (Dan Petro, Gavin Stroy), [eyeballer](https://github.com/BishopFox/eyeballer) · **Finds:** which of thousands of hosts are custom apps, login portals or old stacks vs parked/custom-404 · **How:**
```bash
gowitness scan file -f urls.txt --write-db -t 4 --delay 3 --chrome-header "$ID_HDR"      # v3 syntax
gowitness report server                                    # web UI over the DB
python3 eyeballer.py --weights bishop-fox-pretrained-v3.h5 predict screens/      # old-looking/login/webapp/custom404/parked
# or: httpx -kb -fpt parked,captcha (v1.13 ML page-type classifier)
```
**Yield:** gets you to the interesting 1% quickly — "old-looking" + "login" is a classic high-yield combo. · ⚑ **Gotcha:** gowitness v2 syntax (`gowitness file -f`, `--destination`) is gone — use `scan file`/`--write-db`. eyeballer expects ~1.6:1 aspect (1440×900).

### ▸ 76. Response-hash & perceptual clustering to find unique apps `[A]` · modes: active ★
**Who:** Rob Ragan & Oscar Salazar (Bishop Fox), [*Pose a Threat*](https://tldrsec.com/blog/pose-a-threat-how-perceptual-analysis-helps-bug-hunters/) (AppSec Cali 2019); httpx `-hash`/`-fd` · **Finds:** outlier responses among large host/path sets — the one server that differs from 500 identical default pages · **How:**
```bash
httpx -l hosts.txt -hash simhash -title -sc -cl -j -o h.json -rl 20
jq -r '[.hash.body_simhash, .title, .url] | @tsv' h.json | sort \
  | awk -F'\t' '{c[$1]++; l[$1]=$0} END{for(k in c) if(c[k]<=2) print l[k]}'
httpx -l hosts.txt -fd                                     # keep one representative per near-duplicate cluster
```
**Yield:** Bishop Fox: 880,220 requests → 4,007 flagged → 321 confirmed exposures in 30 min of review, incl. 9 GB of source via `/.git/config`. · ⚑ **Gotcha:** dynamic tokens break exact hashes — use simhash/ssdeep. Clustering finds candidates; a human judges them.

---

## J. Continuous monitoring

### ▸ 77. Diff-based continuous recon (anew + notify, scheduled) `[P]`/`[A]` · modes: passive/active ★
**Who:** TomNomNom, [anew](https://github.com/tomnomnom/anew); ProjectDiscovery, [notify](https://github.com/projectdiscovery/notify); Gunnar Andrews (Detectify) · **Finds:** deltas — new subdomains, newly live hosts, new ports, new JS endpoints, new certs · **How:**
```bash
# cron: daily
subfinder -d target.com -all -silent | puredns resolve -r resolvers.txt --write - | anew subs.txt | tee new_subs.txt \
  | httpx -silent -sc -title -td -rl 20 | anew web.txt | notify -id recon -bulk
cat new_subs.txt | nuclei -t http/takeovers/ -silent -rl 20 | notify -id takeover
# combine with CertStream (entry 29) and jsmon (entry 51)
```
**Yield:** new assets have the highest bug density and lowest duplicate rate — being first is the main advantage. · ⚑ **Gotcha:** alert fatigue — alert only on deltas, suppress noisy wildcard zones, track transitions (NXDOMAIN→live, 403→200).

---

## K. New 2024–2026 surface and techniques

### ▸ 78. ip.thc.org rDNS / subdomain / reverse-CNAME dataset `[P]` · modes: quick/passive/fast/active ★
**Who:** The Hacker's Choice, [ip.thc.org](https://ip.thc.org/llms.txt) (free 5.6B+-record dataset; bulk CSV/Parquet) · **Finds:** subdomains, reverse-DNS names, and reverse-CNAME ("who CNAMEs to X") at internet scale, with a bulk API · **How:**
```bash
curl 'https://ip.thc.org/api/v1/subdomains/download?domain=target.com&limit=50000&hide_header=true'
curl 'https://ip.thc.org/sb/target.com?nocolor=1'          # pretty subdomain view
curl 'https://ip.thc.org/cn/origin.target.com?nocolor=1'   # who CNAMEs to this host (shadow infra)
curl https://ip.thc.org/203.0.113.10                       # rDNS for an IP
```
**Yield:** a fresh, free alternative/complement to crt.sh and passive DNS; the reverse-CNAME view finds shadow infrastructure and takeover candidates nothing else surfaces. · ⚑ **Gotcha:** rate limit is a 250-token burst, 0.5 tokens/s refill, bulk costs 3 tokens — batch requests. Still resolve/probe; dataset snapshots lag reality.

### ▸ 79. crt.sh alternatives: Shodan CT, Cert Spotter, multi-source CT `[P]` · modes: quick/passive/fast/active
**Who:** [Shodan CT](https://book.shodan.io/developer-apis/certificate-transparency/) (`ctl.shodan.io`); SSLMate [Cert Spotter](https://sslmate.com/ct_search_api/); [LE community CT tool list](https://community.letsencrypt.org/t/certificate-transparency-search-resources/203368) · **Finds:** the same CT hostnames as crt.sh (entry 14) but from sources that stay up when crt.sh 502s · **How:**
```bash
curl -s "https://api.certspotter.com/v1/issuances?domain=target.com&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]' | sort -u
curl -s "https://ctl.shodan.io/api/v1/domain/target.com/hostnames"      # Shodan CT
subfinder -d target.com -s crtsh,certspotter,shodanct,crtname,subdomaincenter -silent
```
**Yield:** CT is the #1 passive source — never bottleneck on one unreliable endpoint. subfinder v2.17 added `shodanct`, `crtname`, `subdomaincenter`; the `facebook` source was removed (Meta API discontinued). · ⚑ **Gotcha:** Cert Spotter works unauthenticated only with low limits (a key raises them); Shodan CT auth requirements are unclear — verify with your plan.

### ▸ 80. Exposed MCP server discovery `[P]`→`[A]` · modes: active ★
**Who:** [Censys, *MCP servers on the internet*](https://censys.com/blog/mcp-servers-on-the-internet/) (12,520 services, Apr 2026); [Trend Micro](https://www.trendmicro.com/vinfo/us/security/news/cybercrime-and-digital-threats/mcp-security-network-exposed-servers-are-backdoors-to-your-private-data); [Wiz](https://www.wiz.io/blog/the-risk-hiding-behind-exposed-mcp-servers) · **Finds:** internet-exposed Model Context Protocol servers, mostly legacy SSE transport and often unauthenticated, that expose tools performing actions · **How:**
```bash
# passive: uncover/Shodan/Censys for the handshake; then probe ONLY in-scope hosts:
for p in /mcp /sse /messages /.well-known/oauth-protected-resource; do
  curl -s "https://app.target.com$p" -H 'Accept: text/event-stream' ; done
# look for JSON-RPC: {"jsonrpc":"2.0",... "method":"initialize"} responses; try tools/list
nuclei -l live.txt -tags mcp,llm,ai -rl 20                  # verify tag names with: nuclei -tgl
```
**Yield:** Wiz found unauthenticated Fortune-500 servers, nearly all on protocol `2024-11-05` (predates the Mar 2025 auth spec); an exposed `tools/list` that performs actions is the impact. · ⚑ **Gotcha:** only probe in-scope hosts; many programs exclude LLM/agent targets — check scope. Don't invoke tools that change state. See [`../../ssrf/SKILL.md`](../../ssrf/SKILL.md) for pivoting.

### ▸ 81. Self-hosted LLM & AI-infra endpoint enumeration `[P]`→`[A]` · modes: active
**Who:** [Cisco Talos, *Detecting exposed LLM servers (Ollama)*](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama); [Rapid7, *Self-hosted AI: exposed servers*](https://rapid7.com/blog/post/tr-self-hosted-ai-renting-compute-exposed-servers) · **Finds:** unauthenticated Ollama, vLLM/llama.cpp, LiteLLM, Langflow, Flowise, Gradio, MLflow, Jupyter, Ray, and vector DBs · **How:**
```bash
curl -s https://ai.target.com:11434/api/tags               # Ollama model list
curl -s https://ai.target.com/v1/models                    # OpenAI-compatible (vLLM/LiteLLM)
# vector DBs: /api/v1/heartbeat (Chroma) · :6333/collections (Qdrant) · /v1/schema (Weaviate)
nuclei -l live.txt -tags ai,llm -s high,critical -rl 20    # LiteLLM/Langflow CVEs in templates v10.5+
```
**Yield:** Rapid7 found 7,627 unauthenticated AI/notebook APIs; Langflow has unauth RCE CVEs and LiteLLM an MCP auth-bypass. · ⚑ **Gotcha:** only in-scope; an exposed inference endpoint may be third-party/shared. Reading models is passive-ish, but don't submit prompts that incur cost or change state without permission.

### ▸ 82. Supabase exposure & RLS checks (`sb_publishable_`/`sb_secret_`) `[A]` · modes: active ★
**Who:** [Supabase API-keys docs](https://supabase.com/docs/guides/api/api-keys); [new-key migration](https://supabase.com/docs/guides/getting-started/migrating-to-new-api-keys); [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) (Lovable, CVSS 9.3) · **Finds:** Supabase projects referenced in JS plus missing Row-Level-Security on tables, and leaked backend keys · **How:**
```bash
# find https://<ref>.supabase.co + key in JS bundles. Keys:
#   legacy anon JWT = eyJ... "role":"anon"  ·  NEW: sb_publishable_... (anon-equiv)  ·  sb_secret_... (backend; leaked = critical)
rg -oE 'sb_publishable_[A-Za-z0-9_-]+|sb_secret_[A-Za-z0-9_-]+|[a-z0-9]{20}\.supabase\.co' jsdump/
curl -s 'https://<ref>.supabase.co/rest/v1/' -H "apikey: <publishable-key>"            # OpenAPI spec lists tables
curl -s 'https://<ref>.supabase.co/rest/v1/<table>?select=*&limit=1' -H "apikey: <key>"  # RLS test (read 1 row)
```
**Yield:** "vibe-coded" apps (Lovable, Bolt, v0) frequently ship missing RLS — reading real rows with the public key is a direct data exposure; a leaked `sb_secret_` is critical. · ⚑ **Gotcha:** read a single row as proof, never bulk-exfiltrate. A publishable key reading data is only a finding if RLS is actually missing — a locked-down table returns `[]`. Legacy `eyJ...` keys deprecate end-2026/early-2027.

### ▸ 83. Firebase exposure (RTDB / Firestore / Storage / open signup) `[A]` · modes: active
**Who:** community methodology around Firebase misconfig; tool patterns in apkleaks (entry 53) and nuclei `firebase` templates · **Finds:** world-readable Realtime DB, Firestore collections, Storage buckets, and open self-signup · **How:**
```bash
curl -s "https://<project>.firebaseio.com/.json"           # RTDB read (null/permission-denied vs data)
curl -s "https://firestore.googleapis.com/v1/projects/<id>/databases/(default)/documents/<col>"
curl -s "https://firebasestorage.googleapis.com/v0/b/<bucket>/o"
curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=<apiKey>" -d '{}'   # open signup?
```
**Yield:** RTDB/`/.json` reads and open signup are classic high-impact Firebase findings; project IDs and web API keys come straight from JS/APK. · ⚑ **Gotcha:** the web `apiKey` is not a secret — open signup matters only if it grants privileged access. Read a minimal proof; don't dump the database.

### ▸ 84. Vercel / Netlify / Cloudflare preview-deployment hunting `[P]`→`[A]` · modes: passive/fast/active ★
**Who:** [Vercel generated-URLs docs](https://vercel.com/docs/deployments/generated-urls) and [deployment-protection bypass](https://vercel.com/docs/deployment-protection/methods-to-bypass-deployment-protection) · **Finds:** per-branch preview deployments that often hold production secrets and lack auth/WAF/rate limits · **How:**
```bash
# patterns: <project>-git-<branch>-<scope>.vercel.app  ·  deploy-preview-<n>--<site>.netlify.app
#           <branch>--<site>.netlify.app  ·  <hash>.<project>.pages.dev
# sources: CT logs, urlscan (page.domain:vercel.app AND page.url:target), Wayback, and GitHub PR comments (deploy bots)
curl -s "https://urlscan.io/api/v1/search/?q=page.domain:vercel.app+AND+task.tags:target" -H "API-Key: $KEY"
gh search prs --repo target/repo 'vercel.app preview' --json url,body
```
**Yield:** previews frequently expose unreleased features and prod secrets; Standard Deployment Protection covers only **new** projects — older projects and "Protection Exceptions" may still be public. · ⚑ **Gotcha:** check whether previews count as in scope (many programs list only prod hostnames). Vercel branch URLs over 63 chars are truncated.

### ▸ 85. Next.js buildId + RSC App-Router route mining `[A]` · modes: active ★
**Who:** [Rapid7, *React2Shell CVE-2025-55182*](https://rapid7.com/blog/post/etr-react2shell-cve-2025-55182-critical-unauthenticated-rce-affecting-react-server-components); [PortSwigger Top 10 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025) (Next.js cache-poisoning); CVE-2025-29927 middleware bypass · **Finds:** full App-Router route list, RSC payloads, and fingerprints for known Next/React CVEs · **How:**
```bash
B=$(curl -s https://www.target.com | grep -oP '"buildId":"\K[^"]+')
curl -s "https://www.target.com/_next/static/$B/_buildManifest.js"      # route list incl. auth-gated pages
katana -u https://www.target.com -em js,map -silent | grep '_next'      # app/* chunks + sourcemaps
curl -s https://www.target.com/some/page -H 'RSC: 1' -H 'Next-Router-Prefetch: 1' -i | grep -i 'text/x-component'
curl -s https://www.target.com/admin -H 'x-middleware-subrequest: middleware' -i      # CVE-2025-29927 probe
```
**Yield:** extends entry 49 for the modern App Router — RSC (`text/x-component`) responses and `_buildManifest` map authenticated pages; CVE-2025-55182 (RSC unauth RCE, React 19.0–19.2.0) is on CISA KEV. · ⚑ **Gotcha:** many React2Shell PoCs are fake — use vetted nuclei templates and confirm the exact React version before claiming. A listed route is not a bug; test server-side authz.

### ▸ 86. WAF-aware recon & padding (nowafpls) `[A]` · modes: active
**Who:** Assetnote, [nowafpls](https://github.com/assetnote/nowafpls) (2024; also a BBOT 3.1 module); BBOT `waf_bypass` · **Finds:** request shapes that slip past WAF inspection-size limits, and origin IPs via neighbor CIDRs · **How:**
```bash
# nowafpls: pad the body past the WAF's inspection cap (Cloud Armor 8 KB, Barracuda 64 KB) — Burp extension or:
python nowafpls.py -i request.txt -l 8192 -p body
bbot -t target.com -m waf_bypass -S                       # waf_bypass checks neighbor /28 origins (BBOT ≥ 3.0.1)
bbot -t target.com -m nowafpls waf_bypass -S              # nowafpls module needs BBOT ≥ 3.1 — check `bbot -l | grep nowafpls`
# origin discovery combo: favicon mmh3 (entry 12) + SAN search (entries 28/79) + historical DNS (entry 33)
```
**Yield:** a WAF that only inspects the first N KB can be bypassed by padding; neighbor-CIDR scanning finds the origin behind the WAF. · ⚑ **Gotcha:** padding to bypass a WAF is only useful to prove an *underlying* bug — report that bug, not "WAF bypass" alone. Keep body sizes sane; don't DoS.

### ▸ 87. Kingfisher live-validating secret scanning `[P]` · modes: passive/active ★
**Who:** MongoDB, [Kingfisher](https://github.com/mongodb/kingfisher) (Rust; validates secrets live); successor-class to gitleaks/[betterleaks](https://github.com/betterleaks/betterleaks) · **Finds:** secrets across local dumps, GitHub orgs, Postman, S3 and Docker — and tells you which are *still live* · **How:**
```bash
kingfisher scan ./jsdump --format json
KF_GITHUB_TOKEN=... kingfisher scan github --organization target --only-valid --format json
KF_POSTMAN_TOKEN=... kingfisher scan postman --workspace <id> --format json
```
**Yield:** live validation cuts the triage noise that sinks secret-scanning; covers the same high-value surfaces as entries 63/65/66 in one tool. · ⚑ **Gotcha:** validation calls the provider's API (not the target) — only validate secrets found legitimately in scope, and respect the program's rules on using found creds. TruffleHog's 2026 equivalent is `--results=verified,unknown` (not `--only-verified`).

### ▸ 88. CORS origin-reflection subdomain oracle `[A]` · modes: active
**Who:** community recon methodology building on James Kettle / PortSwigger CORS research · **Finds:** whether a backend reflects arbitrary `Origin` values — which doubles as a probe for which sibling hostnames the server trusts · **How:**
```bash
for o in https://evil.com https://target.com.evil.com https://dev.target.com null; do
  echo "== $o"; curl -s -o /dev/null -D- https://api.target.com/ -H "Origin: $o" \
    | grep -i '^access-control-allow-'; done
# flag reflections of attacker origins, and ACAO: with ACAC: true
```
**Yield:** a reflected arbitrary origin with credentials is a direct finding, and the trusted-origin list leaks internal/sibling hostnames to add to your scope. · ⚑ **Gotcha:** `Access-Control-Allow-Origin: *` without credentials is usually low/informational; the bug needs `Allow-Credentials: true` + reflected origin, and real impact. See [`../../cors/SKILL.md`](../../cors/SKILL.md).

### ▸ 89. httpx `-sr` offline response store for repeatable hunting `[A]`→`[P]` · modes: active
**Who:** ProjectDiscovery [httpx](https://github.com/projectdiscovery/httpx) `-sr`/`-srd` · **Finds:** a local corpus of every live response so later grepping/secret-scanning/clustering is repeatable and sends zero new packets · **How:**
```bash
httpx -l live.txt -sr -srd responses/ -sc -title -td -rl 20 -H "$ID_HDR"
# now hunt OFFLINE against the stored bodies — no more traffic to the target:
trufflehog filesystem responses/ --results=verified,unknown
rg -n 'api[_-]?key|secret|Authorization:|s3\.amazonaws' responses/
jsluice urls responses/**/*.js 2>/dev/null | jq -r '.url' | sort -u
```
**Yield:** one polite active pass feeds unlimited offline analysis — minimizes target traffic and lets you re-run new greps/tools without re-requesting. · ⚑ **Gotcha:** the stored corpus can contain secrets/PII — treat it as sensitive, keep it local, and don't upload to third-party dashboards.

### ▸ 90. Related Website Sets + urlscan third-party reference pivot `[P]` · modes: passive/active
**Who:** [GoogleChrome/related-website-sets registry](https://github.com/GoogleChrome/related-website-sets); urlscan.io search (entry 42) · **Finds:** sibling domains a company itself declared same-org (RWS), plus third-party pages that reference the target's hosts/resources · **How:**
```bash
# RWS registry: the org declares its own related domains (great root-domain expander):
curl -s https://raw.githubusercontent.com/GoogleChrome/related-website-sets/main/related_website_sets.JSON \
  | jq -r '.sets[] | select(.primary|test("target")) | [.primary]+(.associatedSites//[]) | .[]'
# also check a live site's own copy: https://target.com/.well-known/related-website-sets.json
# urlscan: find third-party pages that loaded a target resource (by response hash or domain):
curl -s "https://urlscan.io/api/v1/search/?q=domain:target.com+AND+NOT+page.domain:target.com" -H "API-Key: $KEY"
```
**Yield:** RWS is a company's own authoritative list of related domains; urlscan's cross-origin references surface integrators, partners and shadow infra that pull from the target. · ⚑ **Gotcha:** Google is *retiring* RWS as a browser feature (deprecation announced Oct–Nov 2025), but the registry and `.well-known` files remain useful OSINT. A declared related site may be a partner you can't test — confirm ownership and scope.

### ▸ 91. enumeraite & bounded AI wordlist generation `[D]`/`[A]` · modes: active ★
**Who:** Özgün Kültekin, [enumeraite](https://enumeraite.com) (DEF CON 33 Recon Village); AI-recon patterns from research on subwiz (entry 21) and local-LLM pipelines · **Finds:** subdomains and API paths that follow the target's naming grammar, generated by a fine-tuned model and then validated deterministically · **How:**
```bash
# enumeraite: a Qwen-7B fine-tune (22M subdomains / 28M paths). Agentic: one agent infers the pattern, a second fills slots.
#   semantic endpoint expansion: /api/v1/usr -> consistent variants
# DIY bounded-LLM wordlist (local Ollama; never paste confidential data to 3rd-party APIs):
#   seed the model with known subs/paths + org context (business units, products, locations)
#   ask for naming-pattern-consistent candidates, NOT generic words, then ALWAYS validate:
puredns resolve ai_candidates.txt -r resolvers.txt --write ai_valid.txt
ffuf -u https://api.target.com/FUZZ -w ai_paths.txt -ac -mc all -fc 404 -rate 20
```
**Yield:** AI expansion on top of `alterx -enrich` and `unfurl keys` finds structure-consistent names permutation tools miss; the endpoint expansion feeds API discovery (entries 57–58). · ⚑ **Gotcha:** LLM output is a *hypothesis list* — worthless until resolved/validated. Guardrail: prefer local models for target data; never paste program-confidential data into third-party LLM APIs unless the program allows it.

---

## Researcher → technique-number index

| Researcher / group | Techniques |
|---|---|
| Jason Haddix (TBHM) | 1, 2, 3, 5, 6, 13, 19, 31, 63, 73; CloudRecon co-author (28) |
| Gunnar Andrews (G0lden) | 1, 6, 7, 19, 23, 28, 77 |
| Orange Tsai | 2 |
| Vincent Yiu (DomLink) | 2 |
| Sam Curry, Ben Sadeghipour, Tanner Barnes, Samuel Erb, Brett Buerhaus | 4 |
| Josué Encinar | 5 (AnalyticsRelationships), 19 (gotator) |
| blackbird-eu (Intigriti) | 6, 27, 33, 35, 40, 51, 52, 55, 61, 71 |
| Corben Leo (lc) | 8 (cspparse), 38 (gau) |
| Edoardo Ottavianelli | 8 (csprecon) |
| Jason Trost; itm8 (Bencteux, Christensen, Andersen) | 9 |
| Andrew Horton (urbanadventurer) | 10 |
| Luke Stephens (hakluke) | 11, 17, 31, 33, 34 |
| Devansh Batham | 12, 29 |
| Patrik Hudak | 14, 17, 19 (dnsgen), 70 |
| c3l3si4n | 14 (quickcert), 49 (thankunext) |
| ProjectDiscovery | 3, 11, 15, 16, 19 (alterx), 24 (dnsx), 36, 71, 73, 74, 76, 77, 79, 89 |
| OWASP Amass (Jeff Foley) | 15 |
| TomNomNom (Tom Hudson) | 15, 38, 45 (jsluice @ Bishop Fox), 55, 62, 77 |
| d3mondev | 18 |
| Shubham Shah / Assetnote | 19 (altdns), 56, 57 (kiterunner), 86 (nowafpls) |
| cramppet | 20 |
| Hadrian Security | 21 (subwiz) |
| six2dez | 22 |
| Bastian Kanbach (SSE) | 24, 25 |
| Ryan Dewhurst; Robin Wood (digininja) | 26; 26, 55 (CeWL) |
| codingo | 27 |
| CaliDog | 29 |
| Gwendal Le Coguic (gwen001) | 30 |
| Neeraj Sonaniya | 31 |
| Christophe Tafani-Dereeper | 32 |
| Smit Gharat | 36 |
| pielco11 | 37 |
| xnl-h4ck3r | 38, 40, 44 |
| Mohammed Diaa (mhmdiaa) | 39, 41 |
| Fabian Bräunlein (Positive Security) | 42, 90 (urlscan) |
| Gerben Javado | 43 |
| m4ll0k; Truffle Security | 46; 46, 63, 65, 66 |
| rarecoil; denandz | 47 |
| ElSicarius | 48 |
| cosad3s | 49 (njsdump) |
| robre | 51 |
| Dwi Siswanto | 53 |
| Somdev Sangwan; Sh1Yo; James Kettle | 54; 88 (CORS, Kettle research) |
| Bishop Fox (sj; eyeballer: Dan Petro, Gavin Stroy; Rob Ragan, Oscar Salazar) | 58, 75, 76 |
| Dolev Farhi; Nikita Stupin | 59 |
| Soroush Dalili & Ali Abbasnejad; bitquark | 60 |
| techgaun | 63 |
| Alex Birsan (+ streaak) | 64 |
| Alfred Berg (Detectify); James Stanley | 65 |
| CloudSEK; MandConsultingGroup | 66 |
| Kushagra Pathak | 67 |
| Avinash Jain | 68 |
| Frans Rosén (Detectify) | 69, 70 |
| Chris Moberly (initstring) | 69 |
| EdOverflow | 70 |
| TakSec | 72 |
| Michael Henriksen; SensePost (Leon Jacobs) | 75 |
| The Hacker's Choice (THC) | 78 (ip.thc.org) |
| Shodan; SSLMate | 79 |
| Censys; Trend Micro; Wiz; Bitsight | 80 (MCP) |
| Cisco Talos; Rapid7 | 81 (LLM infra), 85 (React2Shell) |
| Supabase; Lovable CVE research | 82 |
| Vercel | 84 (preview deployments) |
| MongoDB (Kingfisher); betterleaks | 87 |
| GoogleChrome RWS registry | 90 |
| Özgün Kültekin (enumeraite) | 91 |

---

## Top 20 highest-yield techniques (start here)

1. **14 — CT via crt.sh** (+ **79** alternatives when it 502s): richest single passive subdomain source.
2. **15 — Passive aggregators** (subfinder/amass with API keys): the baseline, multiplied by keys.
3. **78 — ip.thc.org dataset**: fresh free subdomain/rCNAME data crt.sh and passive DNS miss.
4. **18 — puredns DNS brute** + **19 — permutations**: find the DNS-only staging/pre-prod siblings.
5. **7 — TLS cert `O=` pivot** + **28 — CloudRecon/kaeferjaeger SNI**: new roots and IP-only cloud origins.
6. **30 — github-subdomains** + **63 — GitHub dorking**: internal hostnames and live credentials.
7. **38 — archive URL harvesting** (gau/waymore) + **39 — raw CDX snapshots**: dead-but-deployed endpoints.
8. **45 — jsluice** + **47 — source maps** + **49/85 — Next.js route mining**: API routes and admin surface from JS.
9. **54 — hidden parameter discovery** (Arjun/x8/Param Miner): toggles like `admin=true`, `debug`.
10. **58 — Swagger/OpenAPI (sj)** + **59 — GraphQL schema recovery**: whole API inventories at once.
11. **42 — urlscan.io** + **90 — RWS/third-party refs**: leaked tokens/links and declared sibling domains.
12. **66 — Postman** + **87 — Kingfisher**: live-validated secrets across SaaS/code/registries.
13. **70 — subdomain-takeover fingerprinting**: cheap, steady valid findings.
14. **69 — cloud bucket enumeration**: public-list/writable buckets owned by the org.
15. **12 — favicon mmh3 pivot** + **32 — CloudFlair origin**: CDN/WAF bypass to the real origin.
16. **71 — Shodan/Censys/uncover dorks**: IP-only panels and odd-port admin services.
17. **74 — nuclei `-as`** + **76 — response clustering**: triage thousands of hosts to the interesting 1%.
18. **75 — screenshot triage** (gowitness v3 / eyeballer): old-looking + login = high yield.
19. **82 — Supabase RLS / `sb_secret_`** + **80 — exposed MCP**: the richest 2025–2026 misconfig classes.
20. **77 — diff-based continuous recon**: be first to new assets — highest bug density, lowest dup rate.

---

<!-- count-check: 91 techniques -->
**Total: 91 techniques**
