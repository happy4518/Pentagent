# Subdomain & Asset Discovery

How to go from a seed (an apex domain, an org name, an ASN) to the full set of hosts and
cloud assets in scope. Passive first, then active resolution/brute, then pivots. Every
command assumes the asset is **in scope**; brute/resolve only wildcard roots and hosts
the program authorizes.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Passive subdomain enumeration (no packets to target)

**Certificate Transparency** — the single richest passive source. Every TLS cert logged
publicly names its hosts (SANs), including internal-looking ones.
```bash
# crt.sh (JSON), dedup to unique names
curl -s 'https://crt.sh/?q=%25.‹TARGET›.com&output=json' | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u
# via subfinder's CT + 30+ passive sources at once
subfinder -d ‹TARGET›.com -all -silent -o subs_passive.txt
```

**Aggregators** — `subfinder` queries SecurityTrails, VirusTotal, Censys, Shodan,
Chaos, etc. (add API keys in `~/.config/subfinder/provider-config.yaml` for depth).
```bash
amass enum -passive -d ‹TARGET›.com -o subs_amass.txt     # OWASP Amass passive mode
findomain -t ‹TARGET›.com -u subs_findomain.txt           # fast Rust enumerator
chaos -d ‹TARGET›.com -silent                              # ProjectDiscovery Chaos DB (BBP dataset)
```

**bbot** — modular recursive OSINT; passive-only subdomain flow in one command. It
recurses: a discovered subdomain feeds the next round.
```bash
bbot -t ‹TARGET›.com -f subdomain-enum -rf passive -o . --name recon1
```
See [bbot](https://github.com/blacklanternsecurity/bbot) (flag `-rf passive` keeps it
from touching the target; `-f subdomain-enum` enables the module set).

★ Union all passive sources, then dedup with `anew`/`sort -u`. Passive alone often yields
60–90% of the live surface.

---

## 2. Active DNS brute-force + resolution

Brute-force hostnames against a big wordlist, resolving through fast trusted resolvers.
This *is* active (DNS queries hit the target's authoritative NS) — in-scope roots only.

**Resolve candidate lists** (validate what passive found):
```bash
dnsx -l subs_all.txt -silent -a -resp -o resolved.txt       # keep only names that resolve
puredns resolve subs_all.txt -r resolvers.txt --write resolved.txt
```

**Brute new names** with `puredns` (wraps `massdns`) or `shuffledns`:
```bash
puredns bruteforce best-dns-wordlist.txt ‹TARGET›.com -r resolvers.txt -w brute.txt
shuffledns -d ‹TARGET›.com -w words.txt -r resolvers.txt -mode bruteforce -o brute.txt
```
⚑ **Use fresh, validated resolvers** (e.g. from `dnsvalidator`/`trusted-resolvers`).
Stale/poisoned resolvers produce garbage and false positives. `massdns` at high QPS can
be noisy — throttle on sensitive targets.

Wordlists: `SecLists/Discovery/DNS/` (e.g. `subdomains-top1million-110000.txt`,
`dns-Jhaddix.txt`) from [SecLists](https://github.com/danielmiessler/SecLists).

---

## 3. Permutation / alteration generation

Take known subdomains and generate plausible variants (`dev`, `stg`, `api-2`,
`uk.prod.`), then resolve them. Finds siblings brute-force misses.
```bash
dnsgen resolved.txt | puredns resolve -r resolvers.txt -w perms.txt      # dnsgen
gotator -sub resolved.txt -perm perms.txt -depth 1 -numbers 3 | dnsx -silent -o perms.txt
altdns -i resolved.txt -o altdns_out -w words-alterations.txt -r -s alt_resolved.txt
```
★ Permutation on an already-rich passive set is where "hidden" env tiers
(`staging-internal`, `admin-dev`) surface.

---

## 4. Virtual-host (VHost) brute-force

When many hostnames share one IP behind a proxy, the right `Host:` header reveals apps
not in DNS. Active, in-scope IPs only.
```bash
ffuf -w vhost-wordlist.txt -u https://‹IP›/ -H "Host: FUZZ.‹TARGET›.com" -fs ‹baseline-size›
gobuster vhost -u https://‹TARGET›.com -w vhosts.txt --append-domain
```
⚑ Filter by response size/words/lines against a known-bad baseline — vhost brute is
noisy with false positives. `httpx` can confirm with `-vhost`.

---

## 5. ASN → CIDR → host expansion

Map the org's owned netblocks, then enumerate hosts within them (great for finding assets
with no DNS name). Confirm the ASN/CIDR actually belongs to the target before scanning.
```bash
asnmap -d ‹TARGET›.com -silent                      # domain → ASNs → CIDRs
asnmap -a AS‹NNNN› -silent                           # ASN → CIDRs
amass intel -asn ‹NNNN›                              # alt path
whois -h whois.radb.net -- '-i origin AS‹NNNN›' | grep route   # route objects
# then probe the CIDRs (in-scope only, throttled):
httpx -l cidrs.txt -silent -title -tech-detect -status-code
```
⚑ Cloud/CDN IPs in an ASN lookup often belong to AWS/Cloudflare, **not** the target —
don't scan shared cloud ranges as if they were the target's own.

---

## 6. Acquisitions & related brands

Scope frequently includes acquired companies and alternate brands. Enumerate them:
- Crunchbase / Wikipedia "acquisitions" sections; SEC filings for public companies.
- Reverse-WHOIS on the org's registrant email/name (WhoisXML, `whoxy`).
- Shared TLS cert orgs / same favicon (see §9), same GA/GTM analytics IDs
  (`builtwith`, `publicwww` for the tracking code).
⚑ Confirm each brand is actually in the program scope before enumerating it as a target.

---

## 7. Cloud asset enumeration (S3 / GCS / Azure)

Public object storage is a top disclosure source. Guess bucket names from org/brand
permutations and check exposure. (Details + metadata hunting in `06`.)
```bash
cloud_enum -k ‹TARGET› -k ‹brand› -k ‹TARGET›-prod            # AWS+GCP+Azure in one pass
s3scanner scan -f buckets.txt                                 # permission check across providers
# direct checks
aws s3 ls s3://‹TARGET›-backups --no-sign-request             # anon list
curl -s https://‹TARGET›-assets.s3.amazonaws.com/             # XML listing if public
```
[cloud_enum](https://github.com/initstring/cloud_enum) ·
[S3Scanner](https://github.com/sa7mon/S3Scanner). Also search the indexed bucket DB at
[GrayHatWarfare](https://buckets.grayhatwarfare.com/). Azure blobs:
`‹name›.blob.core.windows.net`; GCS: `storage.googleapis.com/‹name›`.

---

## 8. GitHub / GitLab org enumeration

The org's public repos are both an asset source and a secrets source (`06`). Enumerate
members, repos, and linked identities:
```bash
# list org repos (then clone + scan for secrets — see 06)
gh repo list ‹ORG› --limit 1000 --json name,url
github-subdomains -d ‹TARGET›.com -t ‹token›        # subdomains mentioned in code
```
Pivot from repos: contributor emails/usernames → their personal repos (where employees
often leak internal configs). Keep to public data; don't attempt private-repo access.

---

## 9. Favicon-hash & internet-scanner pivots

The favicon is a fingerprint: hosts serving the same icon are often the same org/app —
useful to find **origin IPs behind a CDN** and related infra.
```bash
# compute Shodan-style MurmurHash3 of the favicon, then search
python3 -c "import mmh3,requests,codecs;r=requests.get('https://‹TARGET›/favicon.ico');print(mmh3.hash(codecs.encode(r.content,'base64')))"
# Shodan:  http.favicon.hash:‹HASH›      Censys: services.http.response.favicon_hash:‹HASH›
```
⚑ Base64 must be encoded with newlines every 76 chars to match Shodan's index — see
[Shodan deep dive](https://blog.shodan.io/deep-dive-http-favicon/) and
[Bishop Fox on favicons](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence).
A common favicon matches many unrelated hosts — pair the hash with a `product:`/`org:`
filter. Other scanner pivots: `ssl.cert.subject.cn`, `http.html:"‹unique-string›"`,
`http.title:"‹app name›"` across Shodan/Censys/FOFA (`06`).

---

## 10. Probe & normalize the live surface

Turn the merged host list into a live, annotated web surface. This is the handoff to
content discovery (`04`).
```bash
cat subs_passive.txt resolved.txt brute.txt perms.txt | sort -u > all_subs.txt
httpx -l all_subs.txt -silent -sc -title -tech-detect -cdn -ip -o live.txt
# -tech-detect flags frameworks/versions (feeds fingerprinting, 05); -cdn flags CDN/WAF
```
★ `httpx` tech-detect + title + status is the fastest way to bucket hundreds of hosts
into "interesting app" vs "parked/redirect/CDN edge."

---

## 11. Wildcard DNS handling

A wildcard record (`*.‹TARGET›.com → 1.2.3.4`) makes **every** brute name "resolve,"
flooding you with false positives.
- `puredns`/`shuffledns` auto-detect and filter wildcards (wildcard root detection +
  response-IP filtering). Prefer them over raw `massdns`.
- Manually: resolve a few random non-existent names; if they all return the same IP(s),
  that IP set is the wildcard — filter those out of results.
- After filtering, re-probe survivors with `httpx` (different content/title even on the
  same IP can still mean a distinct app).

⚑ Wildcards also hide *real* hosts that happen to share the wildcard IP — don't discard a
name solely because it matches the wildcard IP; check its HTTP response differs.

---

## Output you should have after this phase

- `all_subs.txt` — every discovered hostname (passive ∪ resolved ∪ brute ∪ perms).
- `live.txt` — live web hosts with status/title/tech/CDN/IP.
- `cidrs.txt` — owned netblocks (from ASN expansion).
- A cloud-asset list (buckets/blobs) and a GitHub-org repo list.
- Candidate origin IPs (favicon/cert pivots) for CDN-fronted hosts.

Feed `live.txt` into `04` (content/endpoint discovery) and fingerprint tech into `05`.
