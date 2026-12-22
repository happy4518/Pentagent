# Methodology & Tooling

A repeatable, modern recon pipeline for a single app or a wide bug-bounty scope, the tool
catalog behind each step, automation/orchestration, and the copy-paste command library.
Built on the ProjectDiscovery + TomNomNom ecosystems and bbot — the stack the owner
already runs (bbot, findomain, subfinder-style enumerators, nuclei-templates). Everything
active is **in-scope only**, throttled to program limits.

Legend: `‹…›` placeholder · `▸` step · `⚑` gotcha · `★` high-signal.

---

## End-to-end pipeline

```
SEED (domains / org / ASN)
  → PASSIVE enum        crt.sh · subfinder -all · amass passive · bbot (passive) · findomain · chaos
     → RESOLVE          dnsx / puredns (+ trusted resolvers, wildcard filtering)
        → BRUTE+PERMUTE puredns bruteforce · dnsgen/gotator → resolve
           → PROBE      httpx (status/title/tech/cdn/ip)  → live web surface
              → CRAWL+ARCHIVE   katana · gau/waybackurls · uro/anew
                 → JS + SOURCE  subjs/getJS · LinkFinder · source-map recovery · trufflehog
                    → CONTENT   ffuf/feroxbuster (+ SecLists) · param discovery (arjun/x8)
                       → SCAN   nuclei (exposures/misconfig/cves/tech) · custom checks
                          → TRIAGE  TARGET → vuln skills · LEAK → classify(05)/escalate(07)
                             → MONITOR  re-run deltas (anew + notify)  ──loop──┐
                                                                                └─ back to PASSIVE
```

---

## Step-by-step

### 1. Seed & scope
Resolve the program scope into wildcard roots, explicit hosts, out-of-scope exclusions,
and RoE (rate limits, allowed active testing). Store seeds in `scope.txt`. Nothing active
runs against anything not on the in-scope list.

### 2. Passive subdomain enumeration
```bash
subfinder -d ‹TARGET›.com -all -silent | anew subs.txt
amass enum -passive -d ‹TARGET›.com | anew subs.txt
findomain -t ‹TARGET›.com -q | anew subs.txt
chaos -d ‹TARGET›.com -silent | anew subs.txt
bbot -t ‹TARGET›.com -f subdomain-enum -rf passive -o . -n bbot_passive   # recursive OSINT
curl -s "https://crt.sh/?q=%25.‹TARGET›.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | anew subs.txt
```

### 3. Resolve, brute-force, permute (active)
```bash
puredns resolve subs.txt -r resolvers.txt --write resolved.txt
puredns bruteforce best-dns-wordlist.txt ‹TARGET›.com -r resolvers.txt | anew resolved.txt
dnsgen resolved.txt | puredns resolve -r resolvers.txt | anew resolved.txt
```

### 4. Probe & fingerprint
```bash
httpx -l resolved.txt -silent -sc -title -tech-detect -server -cdn -ip -o live.txt
```
Bucket hosts by tech/title/status; flag CDN-fronted hosts for origin-IP pivots (`02` §9).

### 5. Crawl + archives + JS/source
```bash
katana -l live.txt -jc -kf all -d 3 -o crawl.txt
cat live.txt | gau | uro | anew urls.txt
subjs -i urls.txt | anew js.txt
cat js.txt | sed 's/$/.map/' | httpx -silent -mc 200 | anew maps.txt     # source-map hunt
trufflehog filesystem ./downloaded_js/ --results=verified,unknown
```

### 6. Content & parameter discovery
```bash
feroxbuster -u https://‹TARGET› -w raft-medium.txt --extract-links --depth 2 --rate-limit 50
ffuf -w knownfiles.txt:FILE -w backup-sufx.txt:SUF -u https://‹TARGET›/FILESUF -mc 200   # backups
arjun -u 'https://‹TARGET›/api/endpoint' ; paramspider -d ‹TARGET›.com
```

### 7. Templated scanning for known exposures
```bash
nuclei -l live.txt -t http/exposures/ -t http/misconfiguration/ -t http/cves/ -t http/technologies/ \
  -rl 50 -o nuclei.txt
```
[nuclei + nuclei-templates](https://github.com/projectdiscovery/nuclei) ships ready checks
for `.git`/`.env`/actuator/swagger/debug/dir-listing/source-map and thousands of CVEs.
⚑ Nuclei confirms *exposure*, not *impact* — every hit still needs manual triage (`05`)
and escalation (`07`) before reporting.

### 8. Triage & escalate
For each artifact decide TARGET (→ matching vuln skill) or LEAK (→ classify in `05`,
confirm, escalate in `07`). Feed new hosts/keys/paths back to step 2.

---

## Tool catalog

### Subdomain / asset discovery
- **subfinder** — 30+ passive sources, fast. `-all` for depth.
- **amass** — passive + active + intel (ASN/reverse-WHOIS); deep but slower.
- **bbot** — modular recursive OSINT; `-f subdomain-enum`, `-rf passive`. [repo](https://github.com/blacklanternsecurity/bbot).
- **findomain** — fast Rust enumerator. **chaos** — ProjectDiscovery BBP subdomain DB.
- **puredns / shuffledns** (wrap **massdns**) — resolution + brute with wildcard filtering.
- **dnsx** — resolve/validate, record types. **dnsgen / gotator / altdns** — permutations.
- **asnmap** — domain/ASN → CIDR. **cloud_enum / S3Scanner** — bucket enum.
- **github-subdomains** — subdomains from code.

### Probing / crawling
- **httpx** — live-host probing, status/title/tech/cdn/ip/vhost; the normalizer.
- **katana** — fast crawler (JS parsing, known-files, forms).
- **gau / waybackurls / urlfinder / waymore** — historical URLs from archives.
- **naabu** — fast port discovery (when ports are in scope). **dnsx** — DNS layer.

### Content / JS / params
- **ffuf / feroxbuster** + **SecLists** — dir/file brute (feroxbuster recurses + extracts
  links). [SecLists](https://github.com/danielmiessler/SecLists).
- **subjs / getJS** — JS collection. **LinkFinder** — endpoints from JS.
- **unwebpack-sourcemap** — source-map recovery. [repo](https://github.com/rarecoil/unwebpack-sourcemap).
- **arjun / x8 / paramspider** — parameter discovery.

### Secrets / disclosure
- **trufflehog** (verifies live secrets), **gitleaks** (repo/dir history), **git-dumper**/
  **GitTools** (dump exposed `.git`), **exiftool** (document/image metadata).
  [trufflehog](https://github.com/trufflesecurity/trufflehog) · [gitleaks](https://github.com/gitleaks/gitleaks) · [git-dumper](https://github.com/arthaud/git-dumper).
- **nuclei** (+ templates) — templated exposure/misconfig/CVE checks.
- Scanner consoles: **Shodan / Censys / FOFA / ZoomEye**; bucket index **GrayHatWarfare**.

### Glue (TomNomNom et al.)
- **anew** (append-only-new, enables incremental monitoring), **uro** (dedup URLs),
  **qsreplace** (swap param values), **unfurl** (decompose URLs), **gf** (grep patterns),
  **notify** (push results to Slack/Discord/Telegram). [primer](https://danielmiessler.com/blog/a-tomnomnom-tools-primer).

### Orchestration frameworks
- **reconftw** — opinionated all-in-one pipeline wiring the above. [repo](https://github.com/six2dez/reconftw).
- **bbot** — can itself run passive→active→web flows end-to-end with output modules.
- Roll your own with `anew`+`notify` for a lightweight continuous monitor (below).

Methodology references: [OWASP WSTG — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/),
Jhaddix's "The Bug Hunter's Methodology", and [PortSwigger — Information disclosure](https://portswigger.net/web-security/information-disclosure).

---

## Wide-scope workflow (many roots)

```bash
# roots.txt = all in-scope apex domains
subfinder -dL roots.txt -all -silent | anew all_subs.txt
puredns resolve all_subs.txt -r resolvers.txt | anew resolved.txt
httpx -l resolved.txt -silent -sc -title -tech-detect -cdn -ip | anew live.txt
cat live.txt | awk '{print $1}' | katana -jc -silent | anew urls.txt
cat urls.txt | gau | uro | anew urls.txt
nuclei -l live.txt -t http/exposures/ -t http/misconfiguration/ -rl 50 | notify
```
★ Bucket by interest: `httpx` tech/title lets you prioritize unusual apps, admin/dev
titles, and non-CDN origins over parked/redirect hosts.

---

## Continuous monitoring

Scope grows; new subdomains/buckets/leaks appear. Diff on a schedule and alert only on
new results (`anew` prints only new lines; `notify` pushes them).
```bash
# cron: hourly/daily
subfinder -d ‹TARGET›.com -all -silent | anew -q subs.txt | \
  dnsx -silent | httpx -silent -sc -title | anew -q live.txt | notify -silent
# watch for new exposures
nuclei -l live.txt -t http/exposures/ -silent | anew -q exposures.txt | notify -silent
```
⚑ Keep the monitor's rate low and scope-bound; continuous scanning still has to respect
program limits and the out-of-scope list.

---

## Copy-paste command library

```bash
# --- passive subdomains ---
curl -s "https://crt.sh/?q=%25.‹TARGET›.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u
subfinder -d ‹TARGET›.com -all -silent
amass enum -passive -d ‹TARGET›.com
findomain -t ‹TARGET›.com -q
bbot -t ‹TARGET›.com -f subdomain-enum -rf passive

# --- resolve / brute / permute ---
puredns resolve subs.txt -r resolvers.txt --write resolved.txt
puredns bruteforce best-dns-wordlist.txt ‹TARGET›.com -r resolvers.txt
dnsgen resolved.txt | puredns resolve -r resolvers.txt

# --- probe / fingerprint ---
httpx -l resolved.txt -silent -sc -title -tech-detect -server -cdn -ip
whatweb -a 3 https://‹TARGET›
asnmap -d ‹TARGET›.com -silent

# --- crawl / archives / js / source maps ---
katana -u https://‹TARGET› -jc -kf all -d 3
gau ‹TARGET›.com | uro | anew urls.txt
echo ‹TARGET›.com | waybackurls | anew urls.txt
subjs -i urls.txt | anew js.txt
cat js.txt | sed 's/$/.map/' | httpx -silent -mc 200
unwebpack-sourcemap --detect https://‹TARGET›/main.js out/

# --- content / backups / params ---
feroxbuster -u https://‹TARGET› -w raft-medium.txt --extract-links --depth 2 --rate-limit 50
ffuf -w words.txt -u https://‹TARGET›/FUZZ -e .php,.bak,.old,.zip,.json,.sql,.config -mc 200,301,403 -ac
arjun -u 'https://‹TARGET›/endpoint' ; paramspider -d ‹TARGET›.com

# --- disclosure probes ---
curl -s https://‹TARGET›/.git/config ; git-dumper https://‹TARGET›/.git/ dump/
for f in .env .env.bak config.json appsettings.json web.config .DS_Store; do curl -s -o /dev/null -w "%{http_code} $f\n" https://‹TARGET›/$f; done
curl -s https://‹TARGET›/actuator/ ; curl -s https://‹TARGET›/actuator/heapdump -o heap.hprof
curl -s https://‹TARGET›/graphql -H 'Content-Type: application/json' -d '{"query":"{__schema{types{name}}}"}'

# --- secrets / dorking / buckets / metadata ---
trufflehog github --org=‹ORG› --results=verified,unknown
gitleaks detect --source ./repo -v
cloud_enum -k ‹TARGET› -k ‹brand› ; aws s3 ls s3://‹TARGET›-backups --no-sign-request
exiftool ‹file›.pdf | grep -iE 'Author|Creator|Software|GPS'

# --- templated exposure scan + notify ---
nuclei -l live.txt -t http/exposures/ -t http/misconfiguration/ -t http/cves/ -rl 50 | notify -silent
```

⚑ Every "hit" from automation (nuclei, kxss-style greps, bucket listers) is a *lead*, not
a confirmed bug. Manually classify (`05`), confirm, and escalate (`07`) before reporting,
and keep all activity inside the authorized scope and rate limits.
