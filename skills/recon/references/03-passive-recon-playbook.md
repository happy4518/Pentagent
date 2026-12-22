# Passive Recon Playbook (L0 / L1)

> **Authorized programs only.** Passive does not mean unlimited. Stay inside the program's assets and terms. L1 DNS lookups still reach the target's authoritative nameservers. Downloading data about a target is not permission to test it.

This playbook goes as deep as you can without sending a single HTTP, TLS or port probe to target-owned hosts. It covers the basics (CT, aggregators, wildcards, the ASN overview) only where needed; for those, see [`recon-info-disclosure/02`](../../recon-info-disclosure/references/02-subdomain-and-asset-discovery.md). Everything that touches the target lives in [`04-active-recon-playbook.md`](04-active-recon-playbook.md). Deeper JS work is in [`05`](05-js-and-client-side-mining.md), and ranking and hand-off are in [`08`](08-triage-prioritization-and-handoff.md).

**Legend:**
- Markers: `▸` technique · `★` high-signal · `⚑` gotcha · `‹…›` placeholder.
- Contact levels:
  - `L0` strict passive. Only third-party data, and the provider sees the target string.
  - `L1` DNS-only. Queries go through public or trusted resolvers.
  - `L2` active. HTTP, TLS, ports or brute force.
  - `L3` intrusive. **Excluded from recon.**
- Examples use `target.com`, `Target Inc` and `203.0.113.0/24` (TEST-NET). `RS=‹skills›/recon/scripts` and `OUT=‹recon run dir›`.

> **Count:** §0 4 · §1 14 · §2 12 · §3 7 · §4 10 · §5 8 · §6 11 · §7 4 · §8 4 · §9 5 = **79** numbered `▸` techniques. §10 maps them onto `recon.sh -m passive`.

---

## 0. Preflight

**▸ 0.1 Write the scope file before any collection ★** · `offline`
Every stage pipes its output through `scope.py`, so the scope file is the hard gate. Put exclusions in it too, so third-party-hosted names never reach an active mode later.
```bash
cat > scope.txt <<'EOF'
.target.com             # apex + every subdomain
*.target-cdn.net        # subdomains only (not the apex)
203.0.113.0/24          # ONLY if the program lists the range
re:^api[0-9]*\.target\.io$
!status.target.com      # third-party hosted (Statuspage) -> excluded
!*.helpdesk.target.com
EOF
python3 $RS/scope.py -s scope.txt --check vpn.target.com    # prints IN/OUT, exit 0 = in scope
```
⚑ Without `-s`, `recon.sh -m passive` auto-scopes to `.root` for each `-d`. That is fine for collection, but it is **not** the program scope. Write the real file before you switch to an active mode.

**▸ 0.2 Turn the program rules into a contact ceiling** · `offline`
Read the policy for these terms: "automated", "scanning", "rate", "header", "third-party", "acquisitions", "DNS brute". Record the result in `run.meta` or your notes:
- **ceiling:** L0 / L1 / L2
- **RPS cap**
- **required header**
- **excluded asset classes**

"No automated scanning" means stay at L0/L1 and run this playbook only. "No DNS brute force" means L1 *resolution* only.

**▸ 0.3 API keys: depth is bought with keys** · `L0`
Passive yield scales with keys. Check each provider before a long run:
```bash
subfinder -ls                                   # sources; key-requiring ones are flagged
$EDITOR ~/.config/subfinder/provider-config.yaml  # securitytrails, virustotal, github:[t1,t2], chaos, certspotter, bevigil, shodan…
export PDCP_API_KEY=‹key›                       # chaos + asnmap (CHAOS_KEY no longer documented)
$EDITOR ~/.config/uncover/provider-config.yaml  # censys: TOKEN:ORG_ID (Platform PAT; legacy ID:SECRET sunset Sept 2026)
$EDITOR ~/.config/waymore/config.yml            # URLSCAN_API_KEY, VIRUSTOTAL key, INTELX_API_KEY
$EDITOR ~/.config/bbot/secrets.yml              # modules.<name>.api_key (list = rotation)
gh api rate_limit --jq '.resources.code_search' # GitHub code search has its own ~10/min bucket
```

**▸ 0.4 Budget the third-party quotas, not just the target** · `L0`
Passive runs fail when a quota runs out, not because the target blocks you. Pace them:

| Source | Practical limit (2026) | Pacing |
|---|---|---|
| crt.sh JSON | Frequent 502s and lag | `--retry 3`, one domain at a time; fall back to Postgres or certspotter |
| ip.thc.org | 250-token burst, refills 0.5/s; bulk download costs 3 | `sleep 2` between roots (recon.sh does this) |
| Wayback CDX | Throttled since the Oct 2024 IA incident | Use waymore (it backs off); add `sleep` to manual CDX loops |
| VirusTotal (free) | About 4 req/min, 500/day | Leave it to subfinder/waymore |
| GitHub code search | About 10 req/min per token | Rotate tokens (`-t t1,t2`) |
| Chaos | 60 req/min per IP | — |
| Netlas (community) | 50 req/day | Save it for pivots, not bulk |

⚑ L1 budget: in passive mode, resolve through public resolvers only. Brute force is an *active-DNS* load on the target's NS and belongs in `04 §1`.

---

## 1. Organization and root-domain expansion

Every new apex domain you find needs three things recorded: a **discovery path**, **evidence** and a **confidence** level. A human then confirms it is in scope (see 1.14). Never auto-append a new root to `scope.txt`.

**▸ 1.1 Acquisitions and subsidiaries** · `L0`
Sources: the Crunchbase *Acquisitions* tab, Wikipedia "List of mergers and acquisitions by…", SEC 10-K **Exhibit 21** (subsidiary list), OpenCorporates and GLEIF. For each subsidiary, find its roots with whois, crt.sh `O=` (1.9) and its site footer. This is acquisition-first wide recon, from [Haddix TBHM v4](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition).
⚑ Acquired companies get sold again or split back out. Check the current owner and the scope wording ("assets owned by…"). Many programs exclude acquisitions until they are integrated.

**▸ 1.2 Reverse WHOIS loop** ★ · `L0`
Pivot on the registrant org and the registrant email, then **loop**: every new root's registrant data seeds the next query.
- Services: Whoxy, ViewDNS, WhoisXML.
- `python3 domLink.py -D target.com -o domlink.txt` ([DomLink](https://github.com/vysecurity/DomLink), Whoxy API) automates the loop.
- `echo target.com | haktrails associateddomains` ([hakluke](https://github.com/hakluke/haktrails)) uses SecurityTrails' company graph.

Reverse WHOIS took [Orange Tsai](https://devco.re/blog/2016/04/21/how-I-hacked-facebook-and-found-someones-backdoor-script-eng-ver/) from facebook.com to `tfbnw.net`, then `vpn.tfbnw.net`, then RCE.
⚑ GDPR redaction hides most registrations made after 2018, so query *historical* WHOIS. Brand-protection registrars return hundreds of parked typo-domains; mark them Low confidence.

**▸ 1.3 Reverse nameserver** · `L0`
Applies when the target runs **custom** NS (`ns1.target-dns.net`, not `awsdns`/Cloudflare). List every zone served by those NS (WhoisXML reverse-NS, passive-DNS NS history), then grep for the brand. This pivot surfaced about 12 untouched apex domains for [Haddix (CTBB Ep.63)](https://www.criticalthinkingpodcast.io/episode-63-jhaddix-returns/).
⚑ Shared DNS providers return millions of unrelated zones. Skip them.

**▸ 1.4 SPF / DMARC / MX expansion (+ reverse DMARC)** · `L1`
SPF `include:` chains list the SaaS vendors. `ip4:` entries are the org's own mail netblocks. The DMARC `rua=` domain is often a sibling root. Method after [Jason Trost](https://medium.com/swlh/all-your-spf-are-belong-to-us-exploring-trust-relationships-through-global-scale-spf-mining-a666c7a7d368):
```bash
spf(){ dig +short TXT "$1" | tr -d '"' | grep -i 'v=spf1' | sed "s/^/$1 /"
       dig +short TXT "$1" | tr -d '"' | grep -oE '(include:|redirect=)[^ ]+' | sed -E 's/(include:|redirect=)//' \
         | while read -r d; do spf "$d"; done; }
spf target.com | grep -oE 'ip[46]:[^ ]+'            # own blocks only if NOT inside a vendor include
dig +short TXT _dmarc.target.com; dig +short MX target.com
```
Reverse DMARC: search dmarc.live for domains that share the same `rua` mailbox ([HackTricks](https://hacktricks.wiki/generic-methodologies-and-resources/external-recon-methodology/)).
⚑ `ip4:` ranges inside a vendor's include belong to the vendor. Programs also exclude SPF/DMARC "spoofing" reports, so treat this as recon input, not a finding.

**▸ 1.5 CSP-from-archives** ★ · `L0`
CSP `connect-src`/`script-src` lists the hosts the front-end really talks to: API hosts, upload buckets, internal CDNs. To read it without touching the live site, use the Wayback replay headers. Wayback exposes captured headers as `x-archive-orig-*`. urlscan result JSON stores response headers too.
```bash
curl -sIL "https://web.archive.org/web/2026id_/https://www.target.com/" \
 | grep -i '^x-archive-orig-content-security-policy' | tr ' ;' '\n\n' \
 | grep -Eo '([a-z0-9*-]+\.)+[a-z]{2,}' | sed 's/^\*\.//' | sort -u
```
This is the passive version of [csprecon](https://github.com/edoardottt/csprecon) / [cspparse (Corben Leo)](https://github.com/lc/cspparse). The live version is in `04 §2.4`.
⚑ Most entries are vendors. A `*.foo.net` entry is a lead to enumerate, not proof that the org owns `foo.net`.

**▸ 1.6 Analytics / tag-ID pivot** · `L0`
Take the IDs from an **archived** homepage, then find sibling sites that share them ([Josué Encinar's AnalyticsRelationships](https://github.com/Josue87/AnalyticsRelationships), BuiltWith relationships):
```bash
curl -sL "https://web.archive.org/web/2026id_/https://www.target.com/" \
 | grep -Eo 'UA-[0-9]+-[0-9]+|G-[A-Z0-9]{6,12}|GTM-[A-Z0-9]{4,9}|ca-pub-[0-9]{10,}' | sort -u
python3 $RS/dorks.py -d target.com --ga GTM-‹ID› --out osint/dorks-ga.md   # adds http.html:"GTM-…" pivots
# web: builtwith.com/relationships/target.com · publicwww "GTM-‹ID›" · HackerTarget reverse analytics
```
⚑ Agencies reuse one ID across clients. UA- was retired in 2023, so its data is historical only.

**▸ 1.7 Favicon mmh3 hash (archived icon)** · `L0`
Hash the archived favicon, then search Shodan, FOFA and Censys for IP-only hosts and origins that serve it ([Devansh Batham](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)):
```bash
python3 - <<'EOF'
import mmh3, codecs, urllib.request
b = urllib.request.urlopen("https://web.archive.org/web/2026id_/https://www.target.com/favicon.ico").read()
print(mmh3.hash(codecs.encode(b, "base64")))      # codecs (76-col newlines), NOT b64encode
EOF
python3 $RS/dorks.py -d target.com --favicon ‹hash›   # Shodan http.favicon.hash / FOFA icon_hash lines
```
⚑ Framework default icons (Spring Boot `116323821`) match the whole internet. That is useful for exposure hunting but useless for ownership.

**▸ 1.8 Copyright, legal-text and unique-string pivot** · `L0`
Search Google, Shodan and Censys body indexes for the footer and legal boilerplate, unique headers or error strings ([Haddix](https://github.com/jhaddix/tbhm), [Gunnar Andrews](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)):
`"© 2026 Target Inc. All rights reserved" -site:target.com` · Shodan `http.html:"Target Inc"` · `http.html:"X-Target-Trace"`
⚑ Resellers, franchisees and scrapers copy the text. Confirm ownership with a cert or WHOIS before Medium confidence.

**▸ 1.9 Certificate Organization (`O=`) pivot** ★ · `L0`
OV/EV certs carry the legal entity. Pull every cert issued to it, then query each new CN again, including wildcards ([Gunnar Andrews](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)):
```bash
curl -s 'https://crt.sh/?O=Target%2C+Inc.&output=json' | jq -r '.[].common_name' \
 | sed 's/^\*\.//' | sed 's#^#https://#' | unfurl -u apexes | sort -u > osint/cert-org-apexes.txt
```
⚑ DV certs (Let's Encrypt, most ACM) have no `O=`, so this does nothing for DV-only orgs.

**▸ 1.10 "CRT-time" sibling certs** · `L0`
Certs renewed by the same automation share near-identical `not_before` timestamps. Sort an org's certs by issuance time. Names issued in the same minute as a known in-scope cert are sibling candidates ([HackTricks](https://hacktricks.wiki/generic-methodologies-and-resources/external-recon-methodology/)).
```bash
curl -s 'https://crt.sh/?O=Target%2C+Inc.&output=json' | jq -r '.[] | "\(.not_before[0:16]) \(.common_name)"' | sort -u \
 | awk '{c[$1]++; a[$1]=a[$1]" "$2} END{for(k in c) if(c[k]>1) print c[k], k, a[k]}' | sort -rn | head
```
⚑ This gives Low confidence on its own. Pair it with another pivot.

**▸ 1.11 ASN / RADB → CIDR (`amass intel` is gone)** · `L0`
`amass intel` was **removed in v5**. Use [asnmap](https://github.com/projectdiscovery/asnmap) (needs a PDCP key), bgp.he.net, or RADB route objects ([six2dez pentest-book](https://www.pentest-book.com/recon/domain-enum)):
```bash
asnmap -org "Target Inc" -silent          # review every row by hand
asnmap -d target.com -silent
whois -h whois.radb.net -- '-i origin AS64500' | grep -E '^route6?:' | awk '{print $2}' | sort -u
```
⚑ Similar org names cause false matches. Cloud-native orgs have no ASN. A range is only a **target** if the program lists it. Until then it is pivot material (recon.sh saves it to `osint/org-cidrs.txt` and never scans it).

**▸ 1.12 IP → hostnames from datasets** · `L0` (PTR = `L1`)
Name the IPs of owned ranges without touching them:
```bash
curl -s https://ip.thc.org/203.0.113.10                       # rDNS + hostnames seen on the IP
curl -s "https://api.hackertarget.com/reverseiplookup/?q=203.0.113.10"
# Bing "ip:203.0.113.10" (bing-ip2hosts) — co-hosted vhosts
mapcidr -cidr 203.0.113.0/24 -silent | dnsx -silent -ptr -resp-only   # L1: PTR via resolvers
```
⚑ Run `cdncheck` first (§3.5). Reverse-IP on a CDN or shared-hosting IP returns thousands of strangers.

**▸ 1.13 Declared relationships: related-website-sets, urlscan reverse references, redirectors** · `L0`
From [Rhynorater & Rez0, CTBB Ep.109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/):
- **[Chrome related-website-sets](https://github.com/GoogleChrome/related-website-sets).** The org formally declares sibling sites here:
  ```bash
  curl -s https://raw.githubusercontent.com/GoogleChrome/related-website-sets/main/related_website_sets.JSON \
   | jq -r '.sets[] | select(.primary|test("target";"i")) | .primary, (.associatedSites//[])[], (.serviceSites//[])[], ((.ccTLDs//{})[]|.[])'
  ```
- **urlscan reverse references.** `domain:target.com AND NOT page.domain:target.com` finds third-party pages, buckets and functions that load target resources.
- **Domains that 30x to the target.** Use host.io-style datasets ([Miessler](https://danielmiessler.com/blog/mechanizing-the-methodology)).

**▸ 1.14 Root ledger: path + confidence, a human confirms scope** ★ · `offline`
Keep one row per candidate root. Only **High + confirmed** roots get vertical enumeration in active modes.

| root | discovery path | evidence | conf. | scope (human) |
|---|---|---|---|---|
| `target-labs.io` | crt.sh `O=Target, Inc.` → CN | OV cert O= matches legal entity | High | ⬜ ask / ✅ / ❌ |
| `tgt-promo.com` | GTM-ABC123 shared (BuiltWith) | same GTM + same footer | Med | ⬜ |
| `targetcorp.net` | ASN description keyword | none beyond the name | Low | ⬜ |

**Confidence rubric:**
- **High:** legal-entity evidence. OV/EV `O=`, registrant org+email match, 10-K subsidiary list, related-website-sets, custom-NS zone with a brand match.
- **Medium:** a shared analytics ID, favicon, DMARC `rua`, or SPF include.
- **Low:** keyword, copyright or ASN-description match only.

---

## 2. Passive subdomain enumeration

Aim for breadth across **independent** source families: CT, passive DNS, code search, archives and SNI scans. Agreement between families is what drives confidence (§9.2).

**▸ 2.1 Certificate Transparency from more than one log front-end** ★ · `L0`
crt.sh alone is no longer reliable. Query several CT front-ends:
```bash
curl -s --retry 3 "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sed 's/^\*\.//' | sort -u
psql -h crt.sh -p 5432 -U guest certwatch -Atc "SELECT DISTINCT lower(ci.NAME_VALUE) FROM certificate_identity ci
  WHERE ci.NAME_TYPE='dNSName' AND reverse(lower(ci.NAME_VALUE)) LIKE reverse(lower('%.target.com'));"   # when JSON 502s
curl -s "https://api.certspotter.com/v1/issuances?domain=target.com&include_subdomains=true&expand=dns_names" | jq -r '.[].dns_names[]'
subfinder -d target.com -s crtsh,certspotter,shodanct -silent     # shodanct = Shodan CT (v2.15+)
```
⚑ Keep Postgres queries narrow, or replication kills them. Unauthenticated certspotter returns one page; follow the `after=` id for more. Many CT names are long dead, so resolve before you trust them.

**▸ 2.2 subfinder `-all` with provenance** · `L0`
```bash
subfinder -d target.com -all -recursive -oJ -cs -o subs/subfinder.jsonl   # -cs records which source(s) found each name
subfinder -d target.com -all -silent -rls "virustotal=4/m,securitytrails=1/s"   # pace keyed sources
```
`-recursive` only uses sources that support recursion. `bevigil` (mobile-app-derived names) and `shodanct` are sources that are easy to forget to key. [ProjectDiscovery measured](https://projectdiscovery.io/blog/recon-series-2) subfinder at 500+ names in about 30 s, against amass at 227 names in 23 min.

**▸ 2.3 ip.thc.org bulk subdomains + reverse-CNAME** ★ · `L0`
A free dataset of 5.6B+ records, with no key:
```bash
curl -s "https://ip.thc.org/api/v1/subdomains/download?domain=target.com&limit=50000&hide_header=true"
curl -s "https://ip.thc.org/cn/target.com?nocolor=1"     # names that CNAME *into* target infra -> new roots/brands
```

**▸ 2.4 Chaos dataset** · `L0`
`chaos -d target.com -silent` (needs `PDCP_API_KEY`). The no-key alternative is the public per-program zips:
```bash
curl -s https://chaos-data.projectdiscovery.io/index.json | jq -r '.[] | select(.name|test("target";"i")) | .URL'
```
⚑ Everyone has this data. Use it as a seed and for diffing, not as an edge.

**▸ 2.5 Code-hosting subdomain scraping** · `L0`
```bash
for i in 1 2 3; do github-subdomains -d target.com -t "$GH1,$GH2" -e -o subs/github-$i.txt; sleep 60; done
gitlab-subdomains -d target.com -t "$GL_TOKEN"
```
Run the GitHub search several times, because code search is nondeterministic ([Haddix](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)). Tools: [gwen001](https://github.com/gwen001/github-subdomains). Names that only appear in code are the best **vhost candidates** (`04 §5`).

**▸ 2.6 BBOT 3.x passive preset** · `L1`
```bash
bbot -t target.com -p subdomain-enum -rf passive -S -y -n t-passive -o ./osint/bbot    # 3.x: -S = silent (-s is now --seeds)
```
⚑ `-rf passive` keeps modules off target *hosts*, but **BBOT's core still resolves DNS**, so this is L1, not L0. 3.x renamed several presets and modules (`web-basic`→`web`, `vhost`→`virtualhost`; see the [3.0 breaking changes](https://www.blacklanternsecurity.com/bbot/Stable/migration/3.0_breaking_changes/)).

**▸ 2.7 Amass v5 (engine + asset DB)** · `L0`
```bash
amass enum -d target.com -timeout 25          # passive is the v5 default; -passive deprecated; no -o
amass subs -names -d target.com > subs/amass.txt
```
⚑ It is slow, and v3/v4 scripts break (`intel` and `db` are gone). recon.sh detects the version and runs the right syntax.

**▸ 2.8 Passive / historical DNS datasets** · `L0`
```bash
echo target.com | haktrails subdomains
curl -s "https://www.virustotal.com/api/v3/domains/target.com/subdomains?limit=40" -H "x-apikey: $VT_KEY" | jq -r '.data[].id'
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/target.com/passive_dns" | jq -r '.passive_dns[].hostname' | sort -u
```
These catch names that were never in a cert, such as internal A records exposed once. The old free sources (Rapid7 FDNS, bufferover) are gone.

**▸ 2.9 Archive hostnames → unfurl** ★ · `L0`
Archive-only hostnames are often decommissioned or internal, and they still route ([TomNomNom's unfurl](https://github.com/tomnomnom/unfurl)):
```bash
gau --subs --threads 5 target.com | unfurl -u domains | python3 $RS/scope.py -s scope.txt | sort -u > subs/from-archive.txt
```

**▸ 2.10 Wildcard-certificate namespaces** · `L0`
A `*.dev.ap.target.com` cert proves the zone is populated but hides every name in it ([Gunnar Andrews](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)). Collect these zones now. They are brute-force targets in `04 §1.6`.
```bash
{ curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value'; cat subs/certspotter.txt 2>/dev/null; } \
 | grep '^\*\.' | sed 's/^\*\.//' | sort -u > subs/wild-zones.txt
```
⚑ recon.sh strips `*.` from `subs/crtsh.txt`, but `subs/certspotter.txt` keeps it. That is why the snippet re-reads crt.sh.

**▸ 2.11 Passive recursion on the top-10 parents** · `L0`
Re-run the passive sources against the busiest sub-zones ([sidxparab](https://sidxparab.gitbook.io/subdomain-enumeration-guide/)). Do it **last**, because it burns API quota.
```bash
sed -E 's/^[^.]+\.//' subs/all.txt | grep -E '\.target\.com$' | sort | uniq -c | sort -rn | head -10 | awk '{print $2}' > subs/parents.txt
subfinder -dL subs/parents.txt -all -silent | anew subs/all.txt
```

**▸ 2.12 kaeferjaeger cloud SNI datasets** ★ · `L0`
Precomputed TLS SAN/SNI scans of AWS, GCP, Azure, Oracle and DigitalOcean IP space. They find cloud hosts that have **no DNS record** ([CloudRecon by Gunnar Andrews & Haddix](https://github.com/g0ldencybersec/CloudRecon) is the scan-it-yourself version, which is L2).
```bash
for c in amazon digitalocean google microsoft oracle; do
  curl -s "https://kaeferjaeger.gay/sni-ip-ranges/$c/ipv4_merged_sni.txt" -o "sni-$c.txt"; done   # amazon ≈ 885 MB
grep -hiF '.target.com' sni-*.txt       # "IP:port -- [names…]"  (recon.sh --sni caches + greps these)
```
⚑ Cloud IPs churn, so a hit may now be another tenant's instance. Verify ownership in `04 §6` before you treat it as in scope.

---

## 3. Passive infrastructure intelligence

**▸ 3.1 Historical DNS → origin-IP leads** ★ · `L0`
Many orgs never re-IP the origin after putting a CDN in front of it ([blackbird-eu / Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/identifying-servers-origin-ip)).
```bash
echo www.target.com | haktrails historicaldns -type a      # + ViewDNS IP history, SecurityTrails UI
```
Record each IP as an **unverified lead**: (host, IP, last-seen, source). Verification sends traffic, so it belongs in `04 §6`.

**▸ 3.2 Shodan InternetDB / `naabu -passive`** · `L0`
This replaces a port scan: open ports, CPEs and tags per IP, with no key and no packets to the target. ⚑ Passive data like this is the only port data any recon mode uses: no `recon.sh` mode scans ports (owner policy, `04 §3`).
```bash
curl -s https://internetdb.shodan.io/203.0.113.10 | jq '{ports,hostnames,cpes,vulns}'
naabu -list $OUT/dns/ips.txt -passive -silent          # bulk InternetDB (smap does the same)
```
⚑ IPs come from L1 resolution (`dns/ips.txt`) or from datasets. The data can be days or weeks old.

**▸ 3.3 uncover across scan engines** · `L0`
```bash
uncover -q 'ssl:"target.com"' -e shodan,fofa,censys,netlas,zoomeye -l 200 -silent
uncover -shodan 'ssl.cert.subject.cn:"target.com"' -fofa 'cert="target.com"' -silent
```
[uncover](https://github.com/projectdiscovery/uncover) normalizes Shodan, FOFA, Censys (Platform `TOKEN:ORG_ID`), Netlas, ZoomEye, Hunter, CriminalIP, Driftnet and others. Full query packs are in `osint/dorks.md` (§7).

**▸ 3.4 Forgotten-host dorks** · `L0`
These find hosts the org forgot, per [blackbird-eu's Shodan/Censys guide](https://www.intigriti.com/researchers/blog/hacking-tools/complete-guide-to-finding-more-vulnerabilities-with-shodan-and-censys):
- `org:"Target Inc" ssl.cert.expired:true`
- `org:"Target Inc" http.title:Login,"Sign in"`
- `org:"Target Inc" -port:80 -port:443 -port:8080 -port:8443 http.status:200`
- `product:jenkins ssl:"target.com"`

⚑ `org:` is the **netblock owner**, so cloud-hosted assets never match it. Pivot on `ssl:` / `hostname:` too.

**▸ 3.5 CDN / cloud classification (offline ranges)** · `L0`
Split IPs into CDN-fronted and direct. Direct IPs are origin candidates (`04 §6`). They are never port-scanned: port scanning is excluded by policy.
```bash
cdncheck -i $OUT/dns/ips.txt -resp -silent        # matches published provider ranges; no traffic to the IPs
```

**▸ 3.6 Internal and RFC1918 naming map** · `L1`
Public names that resolve to private IPs reveal the internal naming convention and SSRF targets ([m0chan](http://blog.m0chan.co.uk/2019/12/17/Bug-Bounty-Cheetsheet.html)).
```bash
jq -r 'select(.a) | select(any(.a[]; test("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|127\\.)"))) | "\(.host) \(.a|join(","))"' \
  $OUT/dns/records.json > osint/internal-names.txt
```

**▸ 3.7 Passive takeover signal** · `L1`
Look for dangling CNAMEs (the target of the CNAME returns NXDOMAIN) and CNAMEs into takeover-prone SaaS. Collect the signal only; **no HTTP**. recon.sh `s_resolve` sweeps CNAMEs for **all** names with massdns (`dns/cnames-all.txt`; dnsx on the first 20k names without massdns), NXDOMAIN-checks the unique CNAME targets and writes `dns/nxdomain-cname.txt`. `s_takeover_passive` then greps `dns/cnames-all.txt` and writes `vulns/cname-3rdparty.txt` and `vulns/takeover.txt`. ip.thc.org `/cn/` (2.3) adds names you would never have resolved.
⚑ These are unverified candidates. Fingerprinting and PoC rules are in `04 §12` and [subdomain-takeover](../../subdomain-takeover/SKILL.md).

---

## 4. URL intelligence (archives and scan services)

**▸ 4.1 gau** · `L0`
Sources: Wayback, Common Crawl, OTX and urlscan ([Corben Leo](https://github.com/lc/gau)).
```bash
gau --subs --threads 5 --providers wayback,commoncrawl,otx,urlscan \
    --blacklist png,jpg,jpeg,gif,svg,ico,css,woff,woff2 --fc 404 --o urls/gau.txt target.com
gau --from 202401 --to 202612 target.com            # recent window on huge targets
```

**▸ 4.2 waymore: `-mode U` (URLs) and `-mode B` (URLs + archived responses)** ★ · `L0`
waymore covers more sources (adds VirusTotal, GhostArchive, IntelX) and can **download archived bodies** ([xnl-h4ck3r](https://github.com/xnl-h4ck3r/waymore)):
```bash
waymore -i target.com --check-only                                      # estimate requests/time first
waymore -i target.com -mode U -oU urls/waymore.txt -xvt                 # what recon.sh runs (passive/active)
waymore -i target.com -mode B -oU urls/waymore.txt -oR wm-responses/ -l -5000 -from 2019   # newest 5k bodies
```
`-mode B` output is the corpus for §5 and for xnLinkFinder/trufflehog. Old bodies keep endpoints, comments and keys from code that is no longer deployed.

**▸ 4.3 urlscan.io search: leaked URLs and tokens** ★ · `L0`
Security tools submit URLs as public scans. The results can include password-reset links, invites, share links and internal hosts ([Fabian Bräunlein, Positive Security](https://positive.security/blog/urlscan-data-leaks)):
```bash
curl -s "https://urlscan.io/api/v1/search/?q=domain:target.com&size=1000" -H "API-Key: $URLSCAN_KEY" | jq -r '.results[].page.url' | sort -u
# UI: page.domain:target.com AND page.url:(token OR reset OR invite OR apikey OR session)
```
⚑ **Never** use someone else's live token. Report the exposure.

**▸ 4.4 Common Crawl and OTX directly** · `L0`
```bash
CC=$(curl -s https://index.commoncrawl.org/collinfo.json | jq -r '.[0].id')
curl -s "https://index.commoncrawl.org/$CC-index?url=*.target.com&output=json&fl=url" | jq -r .url
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/target.com/url_list?limit=500&page=1" | jq -r '.url_list[].url'
```

**▸ 4.5 Surgical Wayback CDX filters** ★ · `L0`
Filter server-side by status, MIME type and extension ([mhmdiaa / chronos](https://github.com/mhmdiaa/chronos)):
```bash
cdx(){ curl -sG https://web.archive.org/cdx/search/cdx --data-urlencode "url=$1" -d matchType=domain \
         -d collapse=urlkey -d fl=timestamp,original,statuscode,mimetype "${@:2}"; }
cdx target.com -d filter=statuscode:200 --data-urlencode 'filter=original:.*\.(env|sql|bak|zip|ya?ml|config|json|log)$'
cdx target.com -d filter=mimetype:application/json
cdx target.com --data-urlencode 'filter=original:.*(swagger|openapi|api-docs|graphql).*'
```

**▸ 4.6 Raw `id_` snapshots and version history** · `L0`
`id_` returns the captured bytes with no toolbar and no URL rewriting. `collapse=digest` lists each **content change** of one URL, which is how you diff API specs and changelogs over time ([CTBB Ep.109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/)):
```bash
curl -sL "https://web.archive.org/web/${TS}id_/https://api.target.com/swagger.json" -o swagger-$TS.json
curl -sG https://web.archive.org/cdx/search/cdx -d url=api.target.com/swagger.json -d fl=timestamp,digest -d collapse=digest
diff <(jq -r '.paths|keys[]' swagger-OLD.json) <(jq -r '.paths|keys[]' swagger-NEW.json)   # new/removed routes
```

**▸ 4.7 Archived robots.txt** · `L0`
Every path ever listed under `Disallow:`, including ones later removed ([waybackrobots](https://github.com/mhmdiaa/waybackrobots), [zseano](https://www.bugbountyhunter.com/methodology/zseanos-methodology.pdf)):
```bash
echo target.com | waybackrobots -recent > osint/robots-paths.txt
```

**▸ 4.8 Dedupe and bucket by bug shape** · `L0`/offline
```bash
uro -i urls/archive.raw -o urls/archive.txt                       # collapse near-identical URLs
for p in redirect ssrf idor sqli lfi xss; do gf $p < urls/archive.txt > urls/gf-$p.txt; done
python3 $RS/triage.py $OUT                                         # targets/{redirect-params,ssrf-params,idor-params,api-specs,sensitive-files,admin-debug,auth-flows,upload,js}.txt
```
⚑ An archived URL proves only that it was public at capture time. Liveness is checked in `04 §8.4`.

**▸ 4.9 Target-derived wordlists from history** · `L0`
Parameter names and path words built from the target's own URLs beat generic lists ([TomNomNom](https://github.com/tomnomnom/unfurl)):
```bash
unfurl -u keys  < urls/all.txt | sort | uniq -c | sort -rn | awk '{print $2}' > wl/params.txt
unfurl -u paths < urls/all.txt | tr '/' '\n' | grep -vE '^$|^[0-9]+$' | sort -u > wl/pathwords.txt
```

**▸ 4.10 Preview and staging deployment URLs** · `L0`
Vercel, Netlify and Cloudflare Pages previews often carry production secrets and have no auth or WAF. Mine CT, urlscan, archives and GitHub PR comments (deploy bots post the URLs):
```bash
cat urls/all.txt subs/all.raw 2>/dev/null | grep -Eo '[a-z0-9-]+-git-[a-z0-9-]+\.vercel\.app|deploy-preview-[0-9]+--[a-z0-9-]+\.netlify\.app|[a-f0-9]{8}\.[a-z0-9-]+\.pages\.dev' | sort -u
```
⚑ `*.vercel.app` is not `*.target.com`. Check whether the program counts previews as in scope.

---

## 5. Archived JavaScript mining (no live contact)

**▸ 5.1 Collect archived JS** · `L0`
```bash
waymore -i target.com -mode R -ko '\.js(\?|$)' -oR js-archive/          # archived JS bodies only
cdx target.com --data-urlencode 'filter=original:.*\.js\.map$'           # archived source maps (5.5)
```
`recon.sh -m passive` does this for up to 400 JS URLs from `js/js-urls.txt`. It saves them to `js/files/` (with `js/index.txt` mapping hash → URL), pulled from `web.archive.org/web/2id_/<url>`. ⚑ For manual pulls, use `curl -L`. A non-exact Wayback timestamp answers with a redirect to the nearest capture.

**▸ 5.2 jsluice: AST-based URLs and secrets** ★ · `offline`
[jsluice](https://github.com/BishopFox/jsluice) (TomNomNom at Bishop Fox) recovers method, query and body params, not just strings:
```bash
find js-archive -name '*.js' | jsluice urls -R https://www.target.com/ | jq -c '{url,method,queryParams,bodyParams}' > js/endpoints.jsonl
find js-archive -name '*.js' | jsluice secrets | jq -c '{kind,data}' > js/secrets.jsluice
```

**▸ 5.3 xnLinkFinder over the response corpus** · `offline`
One pass gives links, parameter names and a target wordlist ([xnl-h4ck3r](https://github.com/xnl-h4ck3r/xnLinkFinder)):
```bash
xnLinkFinder -i wm-responses/ -sf target.com -o js/links.txt -op wl/params-js.txt -owl wl/words-js.txt
```
⚑ `-sf` is mandatory. Without it, output wanders off scope.

**▸ 5.4 Secret scanning of the archive** ★ · `L0`
```bash
trufflehog filesystem js-archive/ wm-responses/ --results=verified,unknown --json > js/secrets.trufflehog.json
```
- `--only-verified` is old syntax; use `--results=`.
- Verification calls the **provider's** API, never the target.
- recon.sh passive uses `--no-verification` so it makes zero outbound validation calls.
- Then run the recon.sh regex sweep. It covers formats scanners lag on: `sb_secret_`/`sb_publishable_` (Supabase), `sk-proj-`/`sk-ant-`, `github_pat_`, `glpat-`.

⚑ Publishable keys (Maps, Stripe `pk_`, Firebase web config) are usually N/A. Archived keys may already be rotated.

**▸ 5.5 Archived source maps → original source** · `L0`
A `.js.map` with `sourcesContent` rebuilds the pre-minification tree: internal API clients, feature flags, admin components ([denandz/sourcemapper](https://github.com/denandz/sourcemapper), [rarecoil](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d)):
```bash
sourcemapper -url "https://web.archive.org/web/${TS}id_/https://www.target.com/static/js/main.abc123.js.map" -output src/
rg -n 'api/|admin|internal|TODO|FIXME|secret|featureFlag' src/
```

**▸ 5.6 Framework route manifests from archives** · `offline`
These give a route list with no brute force, including auth-only pages ([c3l3si4n/thankunext](https://github.com/c3l3si4n/thankunext)):
- **Next.js:** CDX filter `original:.*_buildManifest\.js$`, then fetch with `id_`. Also `__NEXT_DATA__` in archived HTML.
- **Angular / React Router / Vue:**
  ```bash
  grep -rhoE 'path:"[^"]*"' js-archive/ | sort -u       # route tables; follow loadChildren into lazy chunks
  ```

**▸ 5.7 Diff archived JS versions** · `offline`
Endpoints removed from the current bundle often still answer, sometimes without their auth middleware ([xnl-h4ck3r](https://github.com/xnl-h4ck3r/waymore), [blackbird-eu](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities)).
1. List versions of a *logical* bundle (main, runtime, vendor) with CDX `collapse=digest`.
2. Run jsluice over each version.
3. `comm` the endpoint sets.

The comparison against the **live** bundle is L2 (`04 §7.6`).

**▸ 5.8 Dependency-confusion package names** · `L0`
Private scoped package names leak in maps and bundles (`webpack:///./node_modules/@target-int/…`). [Alex Birsan](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610) found JS bundles were the best source of these names.
```bash
rg -oN 'node_modules/(@[a-z0-9-]+/[a-z0-9._-]+)' src/ js-archive/ -r '$1' | sort -u > osint/pkgs.txt
while read -r p; do npm view "$p" name >/dev/null 2>&1 || echo "UNCLAIMED $p"; done < osint/pkgs.txt
```
⚑ **Never publish** a claim package. That is code execution on their build system. Report the unclaimed name.

---

## 6. Code, SaaS and people leaks

**▸ 6.1 GitHub code-search dork grid** ★ · `L0`
`osint/dorks.md` (from `dorks.py`) holds the full grid. Run it in the web UI (better ranking) or with `gh` ([Haddix / Bugcrowd University](https://github.com/jhaddix/tbhm), [techgaun/github-dorks](https://github.com/techgaun/github-dorks)):
```bash
gh search code '"target.com" password' --limit 100 --json repository,path,url
gh search code '"api.target.com" "Authorization: Bearer"' ; gh search code '"target.internal"'
```

**▸ 6.2 Org and member secret scans (full history)** ★ · `L0`
```bash
gh repo list targetorg --limit 1000 --json name,url,pushedAt
trufflehog github --org=targetorg --include-members --results=verified,unknown --issue-comments --pr-comments
gitleaks git -v --log-opts="--all" ./cloned-repo      # detect/protect deprecated; betterleaks is the successor
kingfisher scan github --organization targetorg --only-valid --format json   # Rust, validates live
```
⚑ Employee personal repos are sensitive. Report findings, never use them. Watch for honeytokens. Many programs pay only for **live, in-scope** credentials.

**▸ 6.3 grep.app, GitLab and developer dotfiles** · `L0`
- **grep.app** (now Vercel; MCP endpoint at `https://mcp.grep.app`): quoted internal hostnames, odd cookie names, internal labels.
- **gitlab.com/explore:** the same queries as GitHub.
- **Dotfiles and CI** ([CTBB Ep.109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/)): `"target.internal" path:.ssh/config`, `"target.com" path:.github/workflows`, `"target.com" filename:.npmrc _auth`.

⚑ Sourcegraph's public search narrowed after 2024, so don't rely on it for long-tail repos.

**▸ 6.4 Postman public workspaces** ★ · `L0`
Environment "initial values" sync to Postman's servers and are public in public workspaces ([Truffle Security](https://trufflesecurity.com/blog/postman-carries-lots-of-secrets), CloudSEK counted 30k+ leaking workspaces):
```bash
porch-pirate -s "target.com" --dump            # also search the org name and internal hostnames on postman.com/explore
trufflehog postman --token=$POSTMAN_API_KEY --workspace-id=‹id› --results=verified,unknown
```
⚑ Many workspaces belong to vendors or integrators. Attribute before you report.

**▸ 6.5 API-spec hubs (SwaggerHub and similar)** · `L0`
Public SwaggerHub specs (search by org or hostname, or use SwaggerSpy) and APIs.guru entries list every operation, including internal and admin ones missing from the UI. Diff them against archived specs (4.6).

**▸ 6.6 Docker Hub and marketplace images** · `L0`
A file deleted in a later layer still exists in the earlier layers ([Detectify / Alfred Berg](https://labs.detectify.com/how-to/look-for-tls-private-keys-on-docker-hub/)):
```bash
curl -s "https://hub.docker.com/v2/repositories/targetorg/?page_size=100" | jq -r '.results[].name'
trufflehog docker --image targetorg/‹image›:latest --results=verified,unknown
```
Cloud-marketplace images (AWS/Azure) of the target's product allow whitebox review ([Shubs/Assetnote](https://www.criticalthinkingpodcast.io/episode-30-recon-legend-shubs-from-burgers-to-bounties/)).

**▸ 6.7 Package registries and model hubs** · `L0`
```bash
curl -s "https://registry.npmjs.org/-/v1/search?text=scope:targetorg&size=250" | jq -r '.objects[].package.name'
npm pack @targetorg/‹pkg› && tar xzf *.tgz && trufflehog filesystem package/ --results=verified,unknown
trufflehog huggingface --org targetorg --results=verified,unknown       # model/dataset/space repos
```
Also check PyPI user pages and the RubyGems owner pages of known maintainers.

**▸ 6.8 Trello, Atlassian, Notion and paste exposure (search-engine only)** · `L0`
Use the dorks in `osint/dorks.md`: `site:trello.com "target.com"`, `site:*.atlassian.net "target"`, `site:notion.site "target"`, `site:pastebin.com "target.com"`. Precedents: [Kushagra Pathak (Trello)](https://www.freecodecamp.org/news/discovering-the-hidden-mine-of-credentials-and-sensitive-information-8e5ccfef2724/) and [Avinash Jain (Jira filters)](https://databreaches.net/2019/08/05/one-misconfig-jira-to-leak-them-all-including-nasa-and-hundreds-of-fortune-500-companies).
⚑ Probing the Jira instance itself (popular filters, user picker) is **L2**, so it belongs in `04 §8.3`. Many programs treat third-party leaks as out of scope.

**▸ 6.9 Mobile apps** · `L0`
Downloading from a store is not contact with the target. Mobile builds hard-code API hosts, staging URLs and Firebase projects ([apkleaks by Dwi Siswanto](https://github.com/dwisiswant0/apkleaks)):
```bash
apkeep -a com.target.app .                       # APKPure by default
apkleaks -f com.target.app.apk -o osint/apk-leaks.txt
apktool d com.target.app.apk -o app/ && rg -o 'https?://[A-Za-z0-9./?=_%:-]+' app/ | sort -u
```
BeVigil (CloudSEK) indexes app-derived hosts. It is the subfinder `bevigil` source.

**▸ 6.10 People and naming conventions** · `L0`
Sources:
- theHarvester (`-b` sources are P0, never contacting the target) for emails.
- The hunter.io email pattern.
- Job postings for the stack and internal product names ([Vickie Li, Bug Bounty Bootcamp ch.5](https://nostarch.com/bug-bounty-bootcamp)).

Feed the vocabulary into DNS and content wordlists.
⚑ Breach data: record exposure counts only. Never use credentials.

**▸ 6.11 Identity-provider and tenant discovery** · `L0`
These queries go to Microsoft, not the target, and reveal the federation host (often an on-prem ADFS missing from CT) and the tenant ID:
```bash
curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=nobody@target.com&json=1" | jq '{NameSpaceType,AuthURL,FederationBrandName}'
curl -s "https://login.microsoftonline.com/target.com/.well-known/openid-configuration" | jq -r .issuer
```

---

## 7. Search-engine dorking

**▸ 7.1 Generate the dork pack** · `offline`
`recon.sh` writes `osint/dorks.md` on every mode. Run it by hand with extra pivots:
```bash
python3 $RS/dorks.py -d target.com -d target.io -o "Target Inc" -g targetorg --favicon ‹mmh3› --ga ‹GTM-ID› --out osint/dorks.md
```
The pack covers Google/Bing exposure dorks, GitHub code search, Shodan, Censys Platform, FOFA/ZoomEye/Netlas/Hunter.how/CriminalIP, urlscan, CDX/crt.sh/OTX/CommonCrawl/certspotter URLs, and org-level manual pivots.

**▸ 7.2 Iterative `site:` exclusion** · `L0`
Start with `site:target.com -www`, then add `-site:‹each-new-host›` until results run dry. Repeat on Bing and DuckDuckGo ([Haddix](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)). This finds HTTP-only and old hosts with no CT footprint.

**▸ 7.3 Dork for functionality, not just hosts** · `L0`
Dork for features: `site:target.com inurl:login|register|upload|api|developer|affiliate|passwordreset`. Click "repeat the search with the omitted results included", and re-run with a **mobile UA**, because the results differ ([zseano](https://www.bugbountyhunter.com/methodology/zseanos-methodology.pdf)). For file and leak dorks, see the [TakSec library](https://taksec.github.io/google-dorks-bug-bounty/).
⚑ Google throttles automation and its ToS forbids scraping. Work by hand, or use the Programmable Search API (uncover `-e google` with `API_KEY:CX`).

**▸ 7.4 Bing `ip:` reverse IP** · `L0`
`ip:203.0.113.10` lists indexed vhosts on a dedicated IP ([bing-ip2hosts](https://github.com/urbanadventurer/bing-ip2hosts)). Run it only on non-CDN IPs (§3.5).

---

## 8. Cloud storage name generation (passive only)

Listing or reading a bucket contacts the provider, which makes it **L2** (`04 §13`). Passive work stops at *names*.

**▸ 8.1 Harvest real bucket names** ★ · `offline`
Pull names the target itself references, from archived JS, CSP (1.5), source maps, APKs and Postman dumps. These are the only names you can tie to the target ([Frans Rosén](https://labs.detectify.com/writeups/a-deep-dive-into-aws-s3-access-controls-taking-full-control-over-your-assets/)).
```bash
rg -ohN '[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com|s3://[a-z0-9.-]+|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net' \
   js-archive/ src/ app/ wm-responses/ 2>/dev/null | sort -u > osint/buckets-referenced.txt
```

**▸ 8.2 Generate candidates offline (do not check them)** · `offline`
```bash
for k in target targetinc target-corp; do for e in "" -dev -stg -staging -prod -backup -backups -assets -static -media -uploads -logs -data -internal -public; do
  echo "$k$e"; done; done | sort -u > osint/bucket-candidates.txt
```
Checking them is `04 §13.2`.

**▸ 8.3 Indexed-bucket search engines** · `L0`
Use GrayHatWarfare (`buckets.grayhatwarfare.com`) and ODIN/Cyble exposed-buckets search (178B+ files indexed). Search by org keyword. The listing work was already done by a third party.

**▸ 8.4 BaaS project identifiers** · `offline`
Record `‹p›.firebaseio.com`, Firebase `apiKey`/`projectId`, `‹ref›.supabase.co` with an `sb_publishable_` or anon JWT, and Appwrite/Pocketbase hosts found in JS or APKs. Read-only RLS and rules checks are L2 (`04 §13.3`).

---

## 9. Correlation, dedupe and diff

**▸ 9.1 Normalize, merge and audit the scope gate** · `offline`
recon.sh's `merge()` normalizes names: lowercase, strip `*.` and the trailing dot, keep only valid hostnames, `sort -u`. Then `scope.py` filters, and every rejected line goes to `scope-rejected.txt`. Skim that file. A real brand on an unexpected apex is a §1.14 candidate, not noise.

**▸ 9.2 Provenance and multi-source confidence** · `offline`
A name seen by two or more independent families (CT + pDNS + archive) is real. A single-source name from a lookalike-prone source is a hypothesis.
```bash
for f in subs/{subfinder,subfinder-rec,crtsh,certspotter,thc,chaos,amass,bbot,findomain,assetfinder,from-archive}.txt; do
  [ -f "$f" ] && sed "s/$/\t$(basename "$f" .txt)/" "$f"; done | sort -u \
| awk -F'\t' '{n[$1]++; s[$1]=s[$1]","$2} END{for(k in n) print n[k]"\t"k"\t"substr(s[k],2)}' | sort -rn > subs/provenance.tsv
```

**▸ 9.3 Unresolved does not mean dead** · `offline`
`comm -23 subs/all.txt subs/resolved.txt > subs/unresolved.txt`. These names still have archived pages ([Haddix](https://pentester.land/blog/levelup-2018-the-bug-hunters-methodology-v3/)) and are the **best vhost candidates** for `04 §5`. Internal names often resolve only privately while the public load balancer still routes them.

**▸ 9.4 Diff and monitor** ★ · `offline`
- `recon.sh --prev ‹old-run›` writes `new/subs.txt` and `new/live.txt`. Add `--notify` to push them.
- Cheaper alternatives:
  - [`anew`](https://github.com/tomnomnom/anew) pipelines.
  - Committing every run to a private git repo, so the commit history is the change log ([sw33tLie](https://www.bugcrowd.com/resources/levelup/implementing-recon-over-time/)).
- Cadence: CT/discovery daily, takeover signal every 8 h, certs every 24 h.

New assets have the highest bug density and the lowest duplicate rate.

**▸ 9.5 Hand-off package to active modes** · `offline`
Hand these over:
- the confirmed root ledger (1.14)
- `subs/all.txt` + `subs/unresolved.txt`
- origin-IP leads (3.1)
- SNI hits (2.12)
- wildcard-cert zones (2.10)
- `targets/*` buckets and archived sensitive paths (4.5/4.8)
- target wordlists (4.9, 5.3)
- referenced buckets (8.1)
- leaked hostnames from code and SaaS (§6)

Each item has a named consumer in `04`.

---

## 10. `recon.sh -m passive`: exact stage list

```bash
recon.sh -m passive -d target.com -O "Target Inc"                         # L1: resolves via public resolvers
recon.sh -m passive -d target.com --strict                                # L0: no DNS resolution of target names, BBOT skipped
recon.sh -m passive -l roots.txt -s scope.txt -x oos.txt -O "Target Inc" --sni --prev ‹old-run-dir› --notify
recon.sh -m quick   -d target.com --no-probe                              # ~5–15 min L1 subset (no httpx)
recon.sh -m rapid   -d target.com                                         # ~2–3 min L0 subset (no DNS, no probing); --resolve → L1
```
No `-s` means auto-scope (`.root` per domain), which rapid, passive and `quick --no-probe` allow. The default `-r` is 10, but passive stages send no HTTP to the target. Stages are skipped once `$OUT/.done/<stage>` exists, so delete that file to redo a stage.

| # | Stage (`s_*`) | Contact | What it runs | Writes |
|---|---|---|---|---|
| 1 | `org` (only with `-O`) | L0 | `asnmap -org` | `osint/org-cidrs.txt` (reference only, never scanned) |
| 2 | `subs_passive` | L0 (bbot L1) | all sources in parallel: subfinder `-all` + `-all -recursive`, assetfinder, findomain, crt.sh JSON, certspotter, ip.thc.org, chaos (key), github-subdomains (`GITHUB_TOKEN`), amass (v4 or v5 syntax, `-timeout 25`), `bbot -p subdomain-enum -rf passive` → merge → scope | `subs/*.txt`, `subs/all.raw`, `subs/all.txt` |
| 3 | `archive` | L0 | `gau --subs` + `waymore -mode U -xvt` → scope → `uro`; `unfurl -u domains` → new names merged | `urls/archive.txt`, `subs/from-archive.txt`, updated `subs/all.txt` |
| 4 | `sni` (only with `--sni`) | L0 | kaeferjaeger amazon/digitalocean/google/microsoft/oracle (cached in `~/.config/recon/sni`, refreshed weekly) → grep roots → scope | `osint/sni-hits.txt`, `subs/from-sni.txt` (merged into `subs/all.txt`; verify ownership of the cloud IPs before testing) |
| 5 | `resolve` (skipped by `--strict`) | L1 | `puredns resolve --wildcard-tests 30` with trickest public + trusted resolvers (dnsx fallback); `dnsx -a -aaaa -cname -resp -json`; massdns CNAME sweep over all names → dnsx `-rcode nxdomain` on the unique CNAME targets | `subs/resolved.txt`, `subs/wildcards.txt`, `dns/records.json`, `dns/ips.txt`, `dns/cnames.txt`, `dns/cnames-all.txt`, `dns/cname-targets-nx.txt`, `dns/nxdomain-cname.txt` |
| 6 | `takeover_passive` | L1 data, no HTTP | regex of takeover-prone CNAME targets over `dns/cnames-all.txt` + dangling CNAMEs | `vulns/cname-3rdparty.txt`, `vulns/takeover.txt` |
| 7 | `urls` | offline | merge archive URLs → scope; extract `.js`/`.mjs` | `urls/all.txt`, `js/js-urls.txt` |
| 8 | `js` | L0 | ≤400 archived JS via `web.archive.org/web/2id_/…`; jsluice urls/secrets; `trufflehog --no-verification`; high-signal regex sweep | `js/files/`, `js/index.txt`, `js/endpoints.txt`, `js/secrets.txt` |
| 9 | `dorks` | offline | `dorks.py` | `osint/dorks.md` |
| — | `diff` (only with `--prev`) | offline | `comm` vs previous run; `notify` | `new/subs.txt`, `new/live.txt` |
| — | `triage` | offline | `triage.py` | `report.md`, `targets/*.txt` (URL buckets, `params-wordlist.txt`; `priority.txt` stays empty with no httpx) |

Every command is logged to `commands.log`, with stderr in `errors.log`. Use `--dry-run` to print the plan without running anything.

**⚑ Contact gotchas in passive mode:**
- `--strict` skips resolution, so `takeover_passive` has no CNAME data and does nothing.
- `bbot` still resolves DNS. If the engagement is contractually L0, uninstall or skip bbot (and verify amass's behavior on your build) and confirm with a `tcpdump -ni any port 53` capture.
- `js` fetches only from archive.org, never the live host.

**Manual-only (not in the script):**
- §1 pivots 1.1–1.10 and 1.13
- crt.sh Postgres
- waymore `-mode B`
- CDX filters and `id_` diffs (4.5–4.6)
- urlscan and Common Crawl queries
- waybackrobots
- xnLinkFinder over the response corpus
- archived source maps and manifests
- all of §6 (code, SaaS and people leaks)
- bucket names (§8)
- re-feeding hostnames found in archived JS: `jq`/`unfurl -u domains` over `js/endpoints.txt` → `scope.py` → `anew subs/all.txt`. The `refeed` stage only exists in fast and active modes.
