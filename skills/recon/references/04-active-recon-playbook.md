# Active Recon Playbook (L1 / L2)

> **Authorized, in-scope targets only.** Every list passes through `scope.py` before a packet leaves, and every tool shares one program-wide request budget. **L3 is excluded**: DAST and fuzz payloads, `default-login` templates, credential brute force or spraying, DoS, and smuggling or desync probes. Recon maps the surface; testing it is a separate, explicitly allowed activity.

This file covers everything that touches target-owned hosts or their authoritative DNS. The zero-contact work it builds on (and hands off from) is in [`03-passive-recon-playbook.md`](03-passive-recon-playbook.md). Basics live in [`recon-info-disclosure/02`](../../recon-info-disclosure/references/02-subdomain-and-asset-discovery.md) and [`/04`](../../recon-info-disclosure/references/04-content-and-endpoint-discovery.md). JS depth is in [`05`](05-js-and-client-side-mining.md), and ranking and hand-off are in [`08`](08-triage-prioritization-and-handoff.md).

**Legend:**
- Markers: `▸` technique · `★` high-signal · `⚑` gotcha · `‹…›` placeholder.
- Contact levels:
  - `L0` strict passive
  - `L1` DNS-only (via resolvers, which reaches the target's NS)
  - `L2` active: HTTP and TLS on the default web ports, brute force; rate-limited (port scanning is **excluded**, §3)
  - `L3` intrusive: **excluded**
- Examples use `target.com` and `203.0.113.0/24` (TEST-NET). `RS=‹skills›/recon/scripts`, `OUT=‹run dir›`, `B=‹program RPS budget›`, `ID_HDR='‹program header›'`.

> **Count:** §0 5 · §1 14 · §2 5 · §3 0 (port scanning excluded by policy) · §4 9 · §5 3 · §6 5 · §7 6 · §8 4 · §9 11 · §10 5 · §11 5 · §12 5 · §13 3 · §14 2 · §15 2 = **84** numbered `▸` techniques. §16 maps them onto `recon.sh -m fast` and `-m active`.

---

## 0. Calibration

**▸ 0.1 Turn the program page into flags** ★ · `offline`
Before the first packet, write down five things:
- **RPS cap** → `-r`
- **required header or UA** → `-H`
- **banned techniques** ("no port scanning", "no automated scanners", "no brute force")
- **asset exclusions** → `!rules` in `scope.txt`
- **egress requirements** (static IP, HackerOne Gateway)

No stated cap? Use **5 rps**. recon.sh never scans ports in any mode (owner policy, §3). If brute force or content discovery is banned, pre-mark that stage done (§16) instead of hoping you remember.

**▸ 0.2 One global budget, split across tools** ★ · `offline`
The limit is **per program, not per tool**: "five tools running 5 RPS is 25 RPS" ([Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/aggressive-scanning-in-bug-bounty-and-how-to-avoid-it)). Tool defaults ignore that:

| Tool | Default | Set to (budget `B`) | What `recon.sh` uses |
|---|---|---|---|
| httpx | `-t 50 -rl 150`, random UA on | `-t 25 -rl B -random-agent=false` | `-rl $RATE -t 25` |
| katana | `-c 10 -p 10 -rl 150` | `-c 5 -p 5 -rl B` | `-rl $RATE -c 10 -p 5` |
| nuclei | `-rl 150 -c 25 -bs 25 -mhe 30` | `-rl B -c 10 -bs 10 -mhe 10` | `-rl $RATE -c 20 -bs 20 -mhe 10` |
| ffuf | **unlimited** | `-rate B -t 10` | `-rate $RATE/2` (min 5), `-t 20` |
| arjun / x8 | 5 threads / `-c 1 -d 0` | `-t 2 --rate-limit B` / `-c 1 -d 200` | `-t 5 --rate-limit $RATE` (auto-detected) |
| puredns | unlimited | `--rate-limit 1000–2000 --rate-limit-trusted 300–500` | not set (⚑ add by hand for fragile NS) |
| gowitness v3 | `-t 6 --delay 3` | `-t 4` | `-t 6 -T 20` |

`recon.sh` runs stages **sequentially**, so `-r` is effectively the global HTTP budget. Subtract anything you run alongside it (Burp, manual ffuf).
⚑ One stage scales differently from `-r`: the JS download runs `-r/5` parallel `curl`s (clamped to 1–5) with a 0.2 s pause.

**▸ 0.3 Calibrate on a 10-host sample** · `L2`
Run about 20 requests total to learn latency, CDN/WAF and server type. Then set timeouts and rates. Don't probe for the rate-limit ceiling; watch for 429s and `Retry-After` in real runs.
```bash
shuf -n 10 $OUT/subs/resolved.txt > sample.txt
httpx -l sample.txt -rl 2 -t 2 -sc -server -cdn -td -rt -random-agent=false -H "$ID_HDR" -j -o calib.jsonl
jq -r '[.url, .status_code, (.cdn_name//"-"), (.webserver//"-"), .time] | @tsv' calib.jsonl
wafw00f -i sample.txt          # WAF vendor per host; sets expectations for 403 noise
```
Measure your *real* RPS once by sending a short run through Burp or mitmproxy and counting requests per second ([Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/aggressive-scanning-in-bug-bounty-and-how-to-avoid-it)).

**▸ 0.4 Identification headers on every tool** · `offline`
Use whatever the program mandates. Examples: [HackerOne](https://docs.hackerone.com/en/articles/8369822-traffic-identification) `X-HackerOne-Research: ‹handle›`, Bugcrowd program-specific `X-Bug-Bounty: ‹user›`, Intigriti custom header or UA. Some programs cut payouts or suspend researchers for missing headers.

| Flag | Tools |
|---|---|
| `-H` | httpx, katana, nuclei, ffuf, feroxbuster, x8, xnLinkFinder, kiterunner |
| `--headers` | arjun |
| `--chrome-header` | gowitness |
| `web.http_headers` (preset YAML) | BBOT |
| Match & Replace | Burp |

`recon.sh -H` (repeatable) propagates to httpx, katana, ffuf, nuclei, arjun, gowitness and the JS `curl`.
⚑ httpx v1.13 has `-random-agent` **on by default**. When the program mandates a UA, run httpx by hand with `-random-agent=false -H 'User-Agent: …'`.

**▸ 0.5 Egress and back-off** · `offline`
- Run from one static VPS IP the program can allowlist, or the HackerOne Gateway if required. Never run from home ([Miessler](https://danielmiessler.com/blog/mechanizing-the-methodology)).
- A fleet (ax/axiom) spreads **DNS** work (never port scans — excluded, §3). It never raises the HTTP budget, because per-node rate × N is still you.
- Stop on 429/503 bursts:
  - `jq -r .status_code live/httpx.json | sort | uniq -c`
  - ffuf `-sf -se`
  - feroxbuster `--auto-bail`
  - xnLinkFinder `-s429`

---

## 1. DNS (L1)

**▸ 1.1 Resolve: mass public, then re-validate on trusted resolvers** ★ · `L1`
This is the [puredns](https://github.com/d3mondev/puredns) three-step: massdns on public resolvers, wildcard detection, then validation on trusted resolvers. Resolver lists come from [Trickest](https://github.com/trickest/resolvers); recon.sh refreshes them every 3 days.
```bash
puredns resolve subs/all.txt -r resolvers.txt --resolvers-trusted resolvers-trusted.txt \
  --wildcard-tests 30 --rate-limit 2000 --rate-limit-trusted 400 \
  --write subs/resolved.txt --write-wildcards subs/wildcards.txt --write-massdns dns/massdns.txt
shuffledns -d target.com -list subs/all.txt -r resolvers.txt -tr resolvers-trusted.txt -sw -mode resolve   # alt; -mode is now required
```

**▸ 1.2 Wildcard discipline** · `L1`
- Use 30 tests per parent. puredns defaults to 3, which is "very low"; [reconFTW](https://github.com/six2dez/reconftw) uses 30.
- Skip brute force under wildcard parents.
- If the live-HTTP set explodes past about 100k, treat it as wildcard pollution and rebuild (Osmedeus rule).
```bash
for p in $(cut -d. -f2- subs/resolved.txt | sort -u); do
  r=$(dig +short "$(openssl rand -hex 6).$p" A | head -1); [ -n "$r" ] && echo "WILDCARD $p -> $r"; done
```
⚑ A real host can sit on the wildcard IP. Keep any name whose HTTP response differs from the wildcard's.

**▸ 1.3 Brute force with a wordlist chosen by mode** · `L1`
```bash
puredns bruteforce ‹wordlist› -d roots.txt -r resolvers.txt --resolvers-trusted resolvers-trusted.txt \
  --wildcard-tests 30 --rate-limit 1500 --write subs/brute.txt
```

| Situation | Wordlist |
|---|---|
| fast mode (recon.sh) | SecLists `subdomains-top1million-20000.txt` |
| active mode (recon.sh) | Assetnote `best-dns-wordlist.txt` (~9M; auto-downloaded to `~/.config/recon`; falls back to SecLists 110k) |
| wildcard-heavy zone or small RAM | n0kovo `subdomains_*` + `--wildcard-batch 1000000` |
| home link / fragile NS | 100–110k list, `--rate-limit 500` |
| any mode, add-on | target words: CeWL/tok/`alterx -enrich` vocabulary ([Ars0n](https://github.com/R-s0n/ars0n-framework-v2)) |

⚑ Brute force ultimately hammers the target's authoritative NS through the resolvers, so keep `--rate-limit` modest.

**▸ 1.4 NOERROR / empty non-terminals** · `L1`
`corp.target.com` can exist only because `vpn.corp.target.com` does. Plain brute force drops these ENTs and everything under them ([Bastian Kanbach, APNIC](https://blog.apnic.net/2023/01/09/enhancing-subdomain-enumeration-ents-and-noerror/)).
```bash
dig "$(openssl rand -hex 8).target.com" | grep -q 'status: NOERROR' && echo "black lies: skip ENT hunting on this zone"
dnsx -d target.com -w words.txt -rcode noerror -silent | awk '{print $1}' | sort -u | comm -23 - <(sort -u subs/resolved.txt) > dns/ent.txt
puredns bruteforce small.txt -d dns/ent.txt -r resolvers.txt --write subs/brute-ent.txt
```
⚑ Cloudflare, Route 53 and NS1 "black lies" answer NOERROR for everything. Test with a random label first.

**▸ 1.5 Environment-recursive brute** ★ · `L1`
If `dashboard.dev.target.com` exists, brute-force `*.dev.target.com`. Do the same for `corp`, `internal`, `stg`, `uat` ([NahamSec](https://pentester.land/blog/levelup-2017-doing-recon-like-a-boss-disobey-2018-its-the-little-things/)). Trickest's level-aware environment words (dsieve/mksub) generalize this.
```bash
grep -oE '(^|\.)(dev|stg|stage|staging|uat|qa|test|corp|internal|int|preprod|sandbox)\.target\.com$' subs/resolved.txt \
 | sed 's/^\.//' | sort -u > dns/env-zones.txt
puredns bruteforce top-5k.txt -d dns/env-zones.txt -r resolvers.txt --write subs/brute-env.txt
```

**▸ 1.6 Brute force wildcard-certificate zones** · `L1`
Every `*.zone` in CT (`03 §2.10`) is a confirmed, populated namespace that CT will never list ([Gunnar Andrews](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)). `puredns bruteforce best-dns-wordlist.txt -d subs/wild-zones.txt …`. These zones often have wildcard DNS too, so trust the wildcard filter.

**▸ 1.7 Permutations with size guards** ★ · `L1`
Permute **resolved** names only (as [0xpatrik](https://0xpatrik.com/subdomain-enumeration-2019/) does). Gate by input size, the way reconFTW does: full at ≤500 names, short (`-limit`) at ≤1500, skip above that. Run round 2 on **new names only**.
```bash
n=$(wc -l < subs/resolved.txt); alterx -l subs/resolved.txt -enrich -es        # estimate first
if (( n <= 500 )); then L=0; elif (( n <= 1500 )); then L=200000; else echo "skip: use top-N parents"; fi
alterx -l subs/resolved.txt -enrich -limit $L -silent | puredns resolve -r resolvers.txt --resolvers-trusted resolvers-trusted.txt --write subs/perms.txt
gotator -sub subs/perms.txt -perm env-words.txt -depth 1 -numbers 3 -mindup -adv -md -silent \
 | puredns resolve -r resolvers.txt --write subs/perms2.txt                        # round 2 (recon.sh: --deep)
```
Tools: [alterx](https://github.com/projectdiscovery/alterx), [gotator (Josué Encinar)](https://github.com/Josue87/gotator). Staging siblings (`api-stg`, `dev2`) are disproportionately vulnerable, and sometimes sit outside the WAF ([Haddix](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition)).

**▸ 1.8 Learned and AI permutations** · `L1`
Two generators that learn from the names you already have:
- **[regulator](https://github.com/cramppet/regulator)** (cramppet) induces the target's naming grammar.
- **[subwiz](https://github.com/hadriansecurity/subwiz)** (Hadrian, a 17M-parameter transformer) predicts likely names. recon.sh active runs it when it is installed.
```bash
python3 regulator/main.py -t target.com -f subs/resolved.txt -o dns/regulator.brute
puredns resolve dns/regulator.brute -r resolvers.txt --write subs/perms-regulator.txt
subwiz -i subs/resolved.txt -n 2000 -q -o subs/subwiz.raw
```
⚑ Both need a seed set with real structure. Vendor yield claims (about +10%) are unverified.

**▸ 1.9 Recursion on the top-10 parents** · `L1`
Run passive sources plus a small brute force under the densest sub-zones ([sidxparab](https://sidxparab.gitbook.io/subdomain-enumeration-guide/), reconFTW `DEEP_RECURSIVE_PASSIVE=10`):
```bash
sed -E 's/^[^.]+\.//' subs/resolved.txt | grep -E '\.target\.com$' | sort | uniq -c | sort -rn | head -10 | awk '{print $2}' > dns/parents.txt
subfinder -dL dns/parents.txt -all -silent | anew subs/all.txt
puredns bruteforce top-20k.txt -d dns/parents.txt -r resolvers.txt --write subs/brute-rec.txt
```

**▸ 1.10 AXFR against every NS, including delegated sub-zones** · `L1`
[Ryan Dewhurst](https://github.com/ethicalhack3r/ethicalhack3r.github.io/blob/master/_posts/2013-08-08-zone-transfers-on-the-alexa-top-1-million-part-2.markdown) found about 6% of the Alexa Top 1M open. The apex is rarely open today, but secondary and delegated NS for sub-zones still sometimes are.
```bash
dnsx -l subs/resolved.txt -silent -ns -resp | awk '{print $1}' | sort -u > dns/zone-cuts.txt     # names that own NS records
for z in target.com $(cat dns/zone-cuts.txt); do for ns in $(dig +short NS "$z"); do
  dig AXFR "$z" @"$ns" +time=5 | grep -vE '^;|^$' && echo "^^ AXFR OPEN: $z @ $ns"; done; done
```
⚑ Also try each NS's IPv6 address (`dig +short AAAA $ns`).

**▸ 1.11 DNSSEC NSEC / NSEC3 walking** · `L1`
An NSEC-signed zone gives you the complete name list, deterministically, with no wordlist ([Kanbach, APNIC](https://blog.apnic.net/2023/01/17/subdomain-enumeration-with-dnssec)):
```bash
dig +dnssec +noall +authority "$(openssl rand -hex 6).target.com" @"$NS" | grep -E 'NSEC3?[[:space:]]'
ldns-walk @"$NS" target.com            # NSEC: whole zone   (or: dnsrecon -d target.com -t zonewalk)
n3map -o dns/target.nsec3 target.com   # NSEC3: hashes -> crack offline (hashcat -m 8300) with DNS wordlists
```
⚑ NSEC "black lies" (Cloudflare) and NSEC3 "white lies" defeat walking.

**▸ 1.12 SRV and full-record sweep** · `L1`
```bash
printf '%s\n' _autodiscover._tcp _sip._tls _sipfederationtls._tcp _xmpp-server._tcp _ldap._tcp _kerberos._tcp \
  _gc._tcp _caldav._tcp _imaps._tcp _submission._tcp _vlmcs._tcp | sed 's/$/.target.com/' | dnsx -silent -srv -resp
dnsx -l subs/resolved.txt -recon -j -o dns/recon.jsonl                                 # A/AAAA/CNAME/MX/NS/TXT/SOA/SRV/PTR
jq -r 'select(.txt) | .host + "  " + (.txt|join(" | "))' dns/recon.jsonl | grep -iE 'verification|v=spf1'   # SaaS inventory
dnsx -l subs/all.txt -silent -rcode servfail,refused -o dns/servfail.txt              # broken delegations -> §12.5
```
SRV records expose Exchange/Lync/LDAP hosts that no web source lists.

**▸ 1.13 PTR sweep of in-scope ranges only** · `L1`
```bash
grep -E '^[0-9.]+/[0-9]+$' scope.txt | mapcidr -silent | head -50000 | dnsx -silent -ptr -resp-only \
 | python3 $RS/scope.py -s scope.txt | sort -u > dns/ptr-names.txt          # or: prips ‹cidr› | hakrevdns -d
```
[hakluke's hakrevdns/hakip2host](https://github.com/hakluke/hakip2host) are the bulk versions. ⚑ CIDRs found by `asnmap` are **not** scope until the program lists them.

**▸ 1.14 Loop until nothing new (cap 3 rounds)** · `L1`/`L2`
New names feed permutations and TLS SANs, which feed more names. Stop when a round adds nothing ([Haddix's "recurse until no new subs"](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition), BBOT-style quiescence):
```bash
cp subs/resolved.txt subs/new.txt; r=0
while (( r++ < 3 )) && [ -s subs/new.txt ]; do
  alterx -l subs/new.txt -enrich -limit 50000 -silent | puredns resolve -r resolvers.txt -q --write subs/round.txt
  tlsx -l subs/new.txt -san -cn -resp-only -silent -p 443 >> subs/round.txt
  python3 $RS/scope.py -s scope.txt < subs/round.txt | sort -u | dnsx -silent | anew subs/resolved.txt > subs/new.txt
  echo "round $r: +$(wc -l < subs/new.txt)"; done
```

---

## 2. TLS and certificate harvesting, header oracles (L2)

**▸ 2.1 tlsx SAN/CN on resolved hosts and IPs** ★ · `L2`
Certificates name hosts that DNS never showed. recon.sh `s_tls_pivot` connects to IPs when they fall inside `scope.txt`, and hostnames (SNI) otherwise, on **port 443 only** (`-p 443`) at `-c 50`. New in-scope names go to `subs/from-tls.txt`.
```bash
tlsx -l dns/ips.inscope.txt -san -cn -silent -resp-only -p 443 -c 25 \
 | dnsx -silent | python3 $RS/scope.py -s scope.txt | anew subs/resolved.txt     # by hand: + re-resolve; 443 only (no port sweeps, §3)
```

**▸ 2.2 Owned-range cert sweep and cert hygiene** · `L2`
```bash
mapcidr -cidr 203.0.113.0/24 -silent | tlsx -san -cn -silent -resp-only | sort -u      # only CIDRs in scope
tlsx -l subs/resolved.txt -p 443 -ex -ss -mm -j -o dns/tls-hygiene.jsonl                # expired / self-signed / mismatched
```
Self-signed and expired certs flag forgotten dev boxes and exposed origins ([Sam Erb, CTBB Ep.48](https://www.criticalthinkingpodcast.io/episode-48-mvh-defcon-black-badge-googler-sam-erb/); [Ars0n](https://github.com/R-s0n/ars0n-framework-v2) scores bad TLS +25).
⚑ Default appliance and `localhost` certs are noise. A cert on a recycled cloud IP may belong to the previous tenant.

**▸ 2.3 Cloud-range SNI scanning: only when the range is in scope** · `L2`
[CloudRecon](https://github.com/g0ldencybersec/CloudRecon) (Gunnar Andrews & Haddix) scans cloud provider space for certs naming the target. Scanning AWS/GCP ranges contacts **third parties**, so almost no program allows it. Use the kaeferjaeger dataset (`03 §2.12`) instead, and verify single hits here.

**▸ 2.4 CSP oracle (live)** · `L2`
`connect-src` and `script-src` list API, upload and internal hosts ([csprecon by Edoardo Ottavianelli](https://github.com/edoardottt/csprecon)):
```bash
csprecon -l live/urls.txt -d target.com -c 10 -rl 5 -s -j -o dns/csp.jsonl
grep -rhi '^content-security-policy' live/responses/ | tr ' ;' '\n\n' | grep -Eo '([a-z0-9*-]+\.)+[a-z]{2,}' | sort -u   # from -sr store, zero extra requests
```

**▸ 2.5 CORS-origin oracle** · `L2`
APIs with an origin allowlist reflect only *valid* internal names ([HackTricks](https://hacktricks.wiki/generic-methodologies-and-resources/external-recon-methodology/)). ffuf substitutes `FUZZ` inside `-mr`, and the regex sees the headers:
```bash
curl -sk -o /dev/null -D - https://api.target.com/ -H "Origin: https://$(openssl rand -hex 5).target.com" | grep -i '^access-control-allow-origin'
ffuf -u https://api.target.com/ -H "Origin: https://FUZZ.target.com" -w dns/vhost-cands.txt -mc all \
     -mr '(?i)access-control-allow-origin: https://FUZZ\.target\.com' -rate 5 -t 5 -H "$ID_HDR"
```
⚑ If a random label is reflected (first line), there is no oracle. That is a CORS bug for the [cors](../../cors/SKILL.md) skill.

---

## 3. Port scanning — excluded from this recon system (owner policy)

⚑ **No port scanning, in any mode.** `recon.sh` has no `ports` stage and runs no naabu, nmap, masscan or service detection; `--deep` no longer means a full-port sweep. Every HTTP stage probes the **default web ports only** (80/443), and the TLS pivot (§2.1) uses `-p 443`. The techniques that used to live here (CDN-aware port tiers, `nmap -sV`, port→vhost mapping, port-triggered service checks) are removed, not just left out of the script.

Port and service data is still useful as **`L0` intel from third-party datasets**. Read it; never scan to confirm or extend it:
- Shodan InternetDB per in-scope IP (`curl -s https://internetdb.shodan.io/‹ip›`, no key), and Shodan/Censys/FOFA/ZoomEye/Netlas host records via uncover. See `03 §3.2–3.4`.
- The scan-engine query packs that `dorks.py` writes to `osint/dorks.md` (`03 §7`), and the kaeferjaeger cloud SNI datasets (`03 §2.12`).

A non-standard port seen in that data, or in an archived or crawled URL (`https://h.target.com:8443/…`), is a **lead to note in the report**. Follow it up by hand only if the program permits it. Never sweep ports to find more.

---

## 4. HTTP probing and fingerprinting (L2)

**▸ 4.1 httpx core probe** ★ · `L2`
The recon.sh `s_probe` flag set:
```bash
httpx -l live/probe-in.txt -json -o live/httpx.json -sc -title -td -server -ip -cname -cdn -favicon -hash mmh3 \
      -location -cl -ct -fr -rl $B -t 25 -timeout 10 -retries 1 -H "$ID_HDR"
#  every mode: default web ports only (80/443), no -ports list — no port scanning (§3)      active: + -sr -srd live/responses
```
Its outputs are the ranking input for everything that follows: `live/urls.txt` and `live/summary.tsv` (url · status · title · tech). ⚑ The ProjectDiscovery binary may be shadowed by Python's `httpx` CLI. Check `httpx -version`; on Kali it is `httpx-toolkit`.

**▸ 4.2 Store every response once, then hunt offline** ★ · `offline`
`-sr -srd` (recon.sh active) turns one probe pass into unlimited greps ([pry0cc](https://projectdiscovery.io/blog/building-one-shot-recon), [TomNomNom's gf/tok](https://github.com/tomnomnom/gf)):
```bash
grep -rliE 'AKIA[0-9A-Z]{16}|sb_secret_|-----BEGIN [A-Z ]*PRIVATE KEY' live/responses/
grep -rhi '^set-cookie:' live/responses/ | cut -d= -f1 | sort | uniq -c | sort -rn      # odd cookie names -> code-search pivots
cat live/responses/*/* | tok | sort | uniq -c | sort -rn | awk '$1>3{print $2}' > wl/words-responses.txt
gf aws-keys live/responses/ ; gf cors live/responses/ ; grep -rl 'dana-na' live/responses/   # 1-day fingerprint sweeps
```

**▸ 4.3 Collapse near-duplicates** · `L2`
Find the one server that differs from 500 identical default pages ([Bishop Fox, Ragan & Salazar](https://tldrsec.com/blog/pose-a-threat-how-perceptual-analysis-helps-bug-hunters/)):
```bash
httpx -l live/probe-in.txt -fd -sc -title -silent                                     # drop near-duplicate pages
httpx -l live/probe-in.txt -hash simhash -title -sc -cl -j -o live/simhash.jsonl
jq -r '[.hash.body_simhash, .title, .url] | @tsv' live/simhash.jsonl | sort | awk -F'\t' '{c[$1]++; l[$1]=$0} END{for(k in c) if(c[k]<=2) print l[k]}'
```

**▸ 4.4 Favicon, JARM and body-hash clustering** · `L2`
- Group hosts by `favicon` mmh3 and `-jarm`. The same JARM across "unrelated" IPs means the same TLS stack or backend, which is an origin hint for §6.
- Unknown favicon hashes are good pivots for `dorks.py --favicon` (see [FavFreak / Devansh Batham](https://github.com/devanshbatham/FavFreak)).
```bash
httpx -l live/urls.txt -favicon -jarm -silent -j | jq -r '"\(.favicon) \(.jarm)"' | sort | uniq -c | sort -rn | head
```

**▸ 4.5 CDN and WAF detection** · `L2`
httpx `-cdn` (on by default) adds `cdn`, `cdn_name` and `cdn_type`. Two more sources: `cdncheck -i dns/ips.txt -waf -cdn -cloud -j`, and `wafw00f` on a sample. Use it two ways:
- WAF-fronted hosts get lower rates and wordlists in §9.
- Direct, non-CDN siblings feed §6.

**▸ 4.6 ML page-type filter** · `L2`
httpx v1.13 classifies parked, captcha and login pages. Drop parked and captcha pages before crawling:
```bash
httpx -l live/urls.txt -kb -fpt parked,captcha -silent > live/urls.useful.txt     # -fep is deprecated -> -fpt
```

**▸ 4.7 Rare-tech histogram** · `offline`
Rare stacks are where custom bugs live, and the histogram routes each host to tech-matched wordlists (§9.2) and nuclei tags ([PD nuclei guide](https://projectdiscovery.io/blog/ultimate-nuclei-guide)).
```bash
jq -r '.tech[]?' live/httpx.json | sort | uniq -c | sort -n | head -30          # rarest first
```

**▸ 4.8 Malformed-request fingerprinting** · `L2`
Error pages leak the server, framework, proxy chain and WAF ([YesWeHack Recon #3](https://www.yeswehack.com/learn-bug-bounty/recon-series-recap-reconnaissance-footprinting)). Send at most 3 requests per host, to the top-N hosts only:
```bash
curl -sk "https://h.target.com/%" -o /dev/null -w '%{http_code} ' ; curl -sk -X FOO https://h.target.com/ | head -c 300
```

**▸ 4.9 Rank hosts before deep work** ★ · `offline`
`triage.py` scores every live host and writes `targets/priority.txt` and `report.md`.
- **Raises the score:** non-prod labels, admin/SSO/API words, a 401/403/404 root, unique body hash, a non-standard port already present in the URL (rare: probing is 80/443 only), rare tech.
- **Lowers the score:** parked pages and clones.

This follows the [Ars0n ROI](https://github.com/R-s0n/ars0n-framework-v2) score, plus Haddix's rule of skipping redirect-to-main and OWA/help portals. Crawl, content and parameter stages only take the top `-n` of this list.

---

## 5. Vhost / Host-header discovery (L2)

**▸ 5.1 Find shared IPs and ingress** · `offline`
Many names on one IP, or an ingress fingerprint, means Host-routed apps ([Corben Leo, CTBB Ep.21](https://www.criticalthinkingpodcast.io/episode-21-chill-chat-with-legendary-dod-hacker-corben-leo/), credited to Naffy). Ingress signs: ELB/ALB CNAMEs, `server: envoy|istio-envoy|kong|awselb`, "default backend - 404", "no healthy upstream".
```bash
jq -r 'select(.a) | .a[] as $ip | "\($ip) \(.host)"' dns/records.json | awk '{c[$1]++} END{for(i in c) if(c[i]>=3) print c[i], i}' | sort -rn
```

**▸ 5.2 Host fuzzing with the right candidates** ★ · `L2`
The best candidates are names you know but that do not resolve publicly: CT and GitHub names, TLS SANs, SNI hits and archive hosts. Internal names often resolve only privately while the LB still routes them ([blackbird-eu](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities), [VHostScan by codingo](https://github.com/codingo/VHostScan)).
```bash
{ comm -23 <(sort -u subs/all.txt) <(sort -u subs/resolved.txt); cat dns/tls-names.clean subs/from-sni.txt 2>/dev/null; } | sort -u > dns/vhost-cands.txt
ffuf -u https://203.0.113.10/ -H "Host: FUZZ" -w dns/vhost-cands.txt -ac -mc all -rate 5 -t 5 -H "$ID_HDR" -of json -o vhost-203.0.113.10.json
```
BBOT 3.x has the same capability as the `virtualhost` module (renamed from `vhost`).

**▸ 5.3 Confirm with correct SNI** · `L2`
ffuf sends no matching SNI, so SNI-routed load balancers hide hits, and calibration can produce false ones. Confirm every hit:
```bash
curl -sk --resolve admin.target.com:443:203.0.113.10 https://admin.target.com/ -o /dev/null -w '%{http_code} %{size_download}\n'
```
Feed confirmed vhosts back through §15. Absolute-URI and `X-Forwarded-Host` routing tricks are covered by [host-header-attacks](../../host-header-attacks/SKILL.md).

---

## 6. Origin discovery behind a CDN (L2 verification of L0 leads)

**▸ 6.1 Assemble the candidate set** · `offline`
Sources:
- historical A records (`03 §3.1`)
- SNI dataset hits (`03 §2.12`)
- JARM and favicon matches (§4.4)
- **unproxied siblings**: the apex, `direct.`, `origin.`, `mail.`, `ftp.` and `cpanel.` often skip the CDN while `www` is proxied ([Smit Gharat](https://medium.com/@smitgharat0001/cloudflare-bypass-origin-server-deserves-some-love-too-e8bd2182cfea))
```bash
jq -r 'select(.cdn|not) | "\(.input) \(.host)"' live/httpx.json | sort -u > origin/non-cdn-hosts.txt   # httpx: input = name, host = IP
```

**▸ 6.2 Certificate → IPv4 search** · `L0`
Search scan engines for non-CDN IPs that present the target cert or favicon ([CloudFlair by Christophe Tafani-Dereeper](https://github.com/christophetd/CloudFlair), [fav-up](https://github.com/pielco11/fav-up)):
```bash
uncover -shodan 'ssl.cert.subject.cn:"www.target.com" -org:"Cloudflare"' -fofa 'cert="target.com"' -silent | anew origin/cands.txt
```
Censys Platform `host.services.cert.names: "www.target.com"` (excluding CDN ASNs) needs a PAT and org ID.

**▸ 6.3 Verify by content, with the right Host and SNI** ★ · `L2`
```bash
ref=$(curl -sk https://www.target.com/ | sha256sum | cut -c1-16)
while read -r ip; do got=$(curl -sk --max-time 10 --resolve www.target.com:443:"$ip" https://www.target.com/ | sha256sum | cut -c1-16)
  echo "$ip $got $([ "$got" = "$ref" ] && echo MATCH)"; sleep 1; done < origin/cands.txt
```
⚑ Dynamic pages break exact hashes. Compare title, key headers and simhash instead. Old IPs get reassigned.

**▸ 6.4 Similarity sweep of owned ranges** · `L2`
`prips 203.0.113.0/24 | hakoriginfinder -h www.target.com` ([hakluke, Detectify Labs](https://labs.detectify.com/2022/05/09/discovering-the-origin-host-to-bypass-waf/)). Use it **only** on ranges the program lists.

**▸ 6.5 Origin leak in outbound mail** · `L2`
App-sent mail (signup, reset, export-ready notices) can carry `Received:` / `X-Originating-IP` headers pointing straight at the app server ([Detectify](https://blog.detectify.com/2019/07/31/bypassing-cloudflare-waf-with-the-origin-server-ip-address/)). Trigger it with your own test account only.
⚑ Many programs rate a bare origin IP as informational. Show WAF-bypassed impact, and check the IP itself is in scope.

---

## 7. Crawling (L2)

**▸ 7.1 katana standard crawl** · `L2`
recon.sh `s_crawl` runs on the top `-n` of `targets/priority.txt`: `-d 3` (fast: 2), `-jc -kf all`, `-c 10 -p 5 -rl $RATE`, static extensions excluded, `-ct 30m`. A safer manual profile adds a logout and destructive-path blacklist:
```bash
katana -list urls/crawl-seeds.txt -d 3 -jc -kf all -fs rdn -c 5 -p 5 -rl $B -ct 15m \
  -cos 'logout|signout|delete|remove|unsubscribe|deactivate' -ef png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,css,mp4 \
  -H "$ID_HDR" -jsonl -o urls/katana.jsonl
```
⚑ `-kf` needs depth ≥3. **Never** use `-aff` (automatic form fill): it submits forms.

**▸ 7.2 Headless + XHR on the top-15 SPA hosts** · `L2`
Static parsing misses runtime API calls. Run headless capture, but only where it pays; reconFTW caps it at 15 hosts (`KATANA_HEADLESS_SMART_LIMIT=15`).
```bash
jq -r 'select([.tech[]?] | any(test("React|Angular|Vue|Next.js|Nuxt|Svelte";"i"))) | .url' live/httpx.json | head -15 > urls/spa.txt
katana -list urls/spa.txt -hl -xhr -d 3 -c 3 -p 3 -rl 5 -ct 10m -cos 'logout|signout' -H "$ID_HDR" -jsonl -o urls/katana-hl.jsonl
```

**▸ 7.3 Mobile user-agent crawl** · `L2`
Mobile-only routes and bundles are often an older, weaker codebase ([blackbird-eu](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities)):
```bash
katana -list urls/crawl-seeds.txt -d 2 -jc -rl 5 -H 'User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1' -o urls/katana-mobile.txt
```
⚑ Some mobile APIs need app headers (`X-App-Version`, signatures). Take them from the APK (`03 §6.9`).

**▸ 7.4 Forms and page inputs → parameters** · `L2`
`katana -fx` extracts forms. Scraping `<input name>` and `var x = ""` from stored responses gives you parameter names to try as GET **and** POST ([zseano's InputScanner](https://www.bugbountyhunter.com/methodology/zseanos-methodology.pdf)):
```bash
grep -rhoE '<input[^>]+name="[^"]+"' live/responses/ | grep -oE 'name="[^"]+"' | cut -d'"' -f2 | sort | uniq -c | sort -rn > wl/params-inputs.txt
```

**▸ 7.5 Live JS pipeline** ★ · `L2`
recon.sh `s_js` does the following:
1. Downloads up to 150 JS files (fast) or 400 (active).
2. Runs [jsluice](https://github.com/BishopFox/jsluice) `urls`/`secrets`, `trufflehog --no-verification`, and a regex sweep (AWS, Google, Supabase `sb_secret_`, Slack, GitHub/GitLab PATs, Stripe, SendGrid, OpenAI/Anthropic `sk-`, private keys, bucket and BaaS URLs).
3. Probes `<bundle>.js.map` for `sourcesContent`.

Extras to run by hand:
```bash
B=$(curl -s https://app.target.com/ | grep -oP '"buildId":"\K[^"]+'); curl -s "https://app.target.com/_next/static/$B/_buildManifest.js" | grep -oE '"/[^"]*"' | sort -u   # Next.js routes
curl -s https://www.target.com/static/js/runtime-main.js | grep -oE '[0-9]+:"[a-f0-9]{8,20}"' | tr -d '"' \
 | awk -F: '{print "https://www.target.com/static/js/"$1"."$2".chunk.js"}' | httpx -silent -mc 200 -rl 5    # webpack lazy chunks
katana -u https://app.target.com -em js,json,map -silent                                                     # collect bundles + maps
```
Lazy admin chunks reveal privileged routes ([ElSicarius/chunkloader](https://github.com/ElSicarius/chunkloader), [c3l3si4n/thankunext](https://github.com/c3l3si4n/thankunext)). Source maps can be rebuilt with [sourcemapper](https://github.com/denandz/sourcemapper).

**▸ 7.6 Live vs archived JS diff** · `L2`
Endpoints present in archived bundles (`03 §5.7`) but gone from live ones are deprecated routes that often still answer, sometimes with no auth middleware ([xnl-h4ck3r](https://github.com/xnl-h4ck3r/xnLinkFinder)):
```bash
comm -13 <(sort -u js/endpoints.txt) <(sort -u js/endpoints-archive.txt) > js/removed-but-maybe-alive.txt
sed 's#^/#https://www.target.com/#' js/removed-but-maybe-alive.txt | httpx -silent -mc 200,401,403 -sc -cl -rl 5 -H "$ID_HDR"
```

---

## 8. Jackpot path sweep (L2)

**▸ 8.1 Few paths across every host, breadth-first** ★ · `L2`
Request a short, high-value path list against **all** live hosts before any deep fuzzing ([TomNomNom's meg](https://github.com/tomnomnom/meg), [m0chan](http://blog.m0chan.co.uk/2019/12/17/Bug-Bounty-Cheetsheet.html)). recon.sh `s_jackpot` (quick, fast, active) does this with httpx over `scripts/data/jackpot-paths.txt`, 79 paths:
- VCS and env files
- configs
- OpenAPI/Swagger and GraphQL
- Spring actuator, jolokia, pprof, elmah/trace.axd, telescope/horizon
- admin consoles
- `.well-known`, backups and SQL dumps
- CI files and package manifests
- MCP/LLM endpoints (`/mcp`, `/sse`, `/api/tags`, `/v1/models`)
```bash
httpx -l live/urls.txt -path $RS/data/jackpot-paths.txt -mc 200,401,403 -json -hash mmh3 -cl -ct -rl $B -t 25 -timeout 10 -H "$ID_HDR" -o vulns/jackpot.raw.json
meg -c 5 -d 1000 paths.txt hosts.txt out/ && grep -rl '\[core\]' out/        # meg alternative: per-host delay, grep offline
```
Budget: hosts × 79 requests. For example, 300 hosts is about 23.7k requests, roughly 20 min at 20 rps.

**▸ 8.2 Filter catch-alls by body hash** ★ · `offline`
SPAs and custom 404s answer 200 to everything. `jackpot_filter.py` keeps a hit only if all three hold:
1. Its body hash differs from that host's root page.
2. The same hash is not returned for 3 or more paths on that host.
3. *Data* paths (`.git/`, `.env`, `.json`, `.yml`, `.sql`, heapdump…) are not served as `text/html`.
```bash
python3 $RS/jackpot_filter.py vulns/jackpot.raw.json live/httpx.json > vulns/jackpot.txt     # "<status> <length> <ctype> <url>"
```
At scale this pays: Bishop Fox sent 880k requests, flagged 4,007 outliers and confirmed 321 exposures in 30 minutes of review ([Pose a Threat](https://tldrsec.com/blog/pose-a-threat-how-perceptual-analysis-helps-bug-hunters/)).

**▸ 8.3 Tech-routed path packs** · `L2`
Run extra packs only on hosts whose fingerprint matches:
```bash
jq -r 'select([.tech[]?]|any(test("Spring|Java";"i")))|.url' live/httpx.json | httpx -path paths-spring.txt -mc 200 -json -hash mmh3 -rl $B …
```

| Tech | Extra paths |
|---|---|
| Spring | `/actuator/{env,heapdump,mappings,configprops,beans,gateway/routes}` |
| Laravel / PHP | `/_ignition/health-check`, `/telescope/requests`, `/storage/logs/laravel.log` |
| .NET / IIS | `/elmah.axd`, `/trace.axd`, `/web.config` (then IIS shortname, §9.8) |
| Jira / Confluence ([Avinash Jain](https://databreaches.net/2019/08/05/one-misconfig-jira-to-leak-them-all-including-nasa-and-hundreds-of-fortune-500-companies)) | `/secure/ManageFilters.jspa?filterView=popular`, `/rest/api/2/dashboard?maxResults=100`, `/secure/popups/UserPickerBrowser.jspa` |
| AI / MCP (2026) | `/mcp`, `/sse`, `/messages`, `/.well-known/oauth-protected-resource`, `:11434/api/tags`, `/v1/models` |

**▸ 8.4 Replay archived paths, and keep a 401/403 inventory** · `L2`
Archived sensitive paths (`03 §4.5`, triage buckets) are rechecked live for access-control drift. A 403 is a lead, not a dead end ([Orwa Atyat](https://www.intigriti.com/researchers/blog/hacking-tools/web-fuzzing-for-hackers)). Attempt 403 bypasses only if the program allows it.
```bash
cat targets/{sensitive-files,api-specs,admin-debug}.txt 2>/dev/null | python3 $RS/scope.py -s scope.txt \
 | httpx -silent -mc 200,401,403 -sc -cl -ct -rl $B -H "$ID_HDR" -o vulns/archive-replay.txt
```

---

## 9. Content discovery (L2)

**▸ 9.1 ffuf baseline with auto-calibration** · `L2`
recon.sh `s_content` (active only) runs this on the top min(`-n`, 30) priority hosts (≤ 30 × 10 min worst case):
```bash
ffuf -u "$u/FUZZ" -w raft-medium-directories.txt -ac -mc all -fc 404,429 -rate $((B/2)) -t 20 -maxtime 600 -s -of json -o content/‹host›.json
```
Add `-se -sf` by hand (stop on spurious errors, or when more than 95% of responses are 403).
⚑ Do the math. At 10 rps, `-maxtime 600` covers about 6k words, and raft-medium-directories has about 30k, so only the first fifth gets tested. Use a sliced, tech-matched list (9.2), or raise `-maxtime` and lower `-n`. With `-n 100`, this stage alone can run up to 100 × 10 min.

**▸ 9.2 Tech-matched Assetnote wordlists** ★ · `L2`
Choose lists from the fingerprint (§4.7) ([Shubs/Assetnote](https://wordlists.assetnote.io)). Per-tech lists cut requests by about 10×.

| Stack | List family |
|---|---|
| IIS / ASP.NET | `httparchive_aspx_asp_cfm_svc_ashx_asmx_*` |
| Java | `httparchive_jsp_jspa_do_action_*` |
| PHP | `httparchive_php_*` |
| APIs | `httparchive_apiroutes_*` |
| Generic | `httparchive_directories_1m_*` |

Slice each list (`head -n 20000`). Lists are regenerated monthly.

**▸ 9.3 Fuzz where the app lives, not only `/`** ★ · `L2`
If `/` redirects to `/dashboard/`, fuzz `/dashboard/FUZZ`. Also brute-force asset directories (`/static/js/FUZZ.js`, `/assets/`) to find unlinked bundles ([Corben Leo, CTBB Ep.21](https://www.criticalthinkingpodcast.io/episode-21-chill-chat-with-legendary-dod-hacker-corben-leo/)):
```bash
jq -r 'select(.final_url) | .final_url' live/httpx.json | sed -E 's#[^/]*$##' | sort -u > content/app-roots.txt
ffuf -u https://app.target.com/static/js/FUZZ.js -w wl/js-names.txt -ac -mc 200 -rate $B     # names from tok over known bundles
```

**▸ 9.4 Recursion depth 2 with hard time-boxes** · `L2`
reconFTW defaults are `FUZZ_RECURSION_DEPTH=2` and `FFUF_MAXTIME=900`.
```bash
ffuf -u https://h.target.com/FUZZ -w list.txt -recursion -recursion-depth 2 -maxtime-job 600 -maxtime 1800 -ac -mc all -fc 404 -rate $B -H "$ID_HDR"
```

**▸ 9.5 Target-derived wordlists** · `L0`→`L2`
Combine:
- `unfurl` path words and parameter names (`03 §4.9`)
- `tok` over JS and stored responses (§4.2)
- xnLinkFinder `-owl`
- `triage.py` → `targets/params-wordlist.txt`
- CeWL over docs: `cewl -d 2 -m 4 -w wl/docwords.txt https://docs.target.com` (this one is a crawl, so L2)

Sources: [TomNomNom](https://github.com/tomnomnom/hacks/tree/master/tok), [digininja/CeWL](https://github.com/digininja/CeWL).

**▸ 9.6 Backup, extension and prefix variants** · `L2`
Try backup names ([YesWeHack](https://www.yeswehack.com/learn-bug-bounty/recon-series-recap-reconnaissance-footprinting)) and prefix patterns ([Orwa Atyat](https://www.intigriti.com/researchers/blog/hacking-tools/web-fuzzing-for-hackers)):
```bash
ffuf -u https://h.target.com/FUZZ -w content/hit-basenames.txt -e .bak,.old,.orig,.save,.swp,~,.zip,.tar.gz,.sql -ac -mc all -fc 404 -rate $B
ffuf -u https://h.target.com/PXWORD -w prefixes.txt:PX -w words.txt:WORD -ac -mc all -fc 404 -rate $B   # PX in: . _ - ~
```

**▸ 9.7 Method fuzzing** · `L2`
Write endpoints often 404/405 on GET ([blackbird-eu](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities)):
```bash
printf '%s\n' GET POST PUT PATCH OPTIONS > methods.txt          # never DELETE
ffuf -u https://api.target.com/PATH -X METHOD -w wl/api-words.txt:PATH -w methods.txt:METHOD -mc all -fc 404,405 -ac -rate 5 -H "$ID_HDR"
```
⚑ Send empty bodies only. A 2xx on PUT/PATCH means stop and test by hand.

**▸ 9.8 IIS short-name (tilde) enumeration** · `L2`
Run only on IIS hosts (`jq 'select(.webserver|test("IIS"))'`). This research is from Soroush Dalili and Ali Abbasnejad, and [shortscan by bitquark](https://github.com/bitquark/shortscan) implements it.
```bash
shortscan https://h.target.com/ --isvuln && shortscan https://h.target.com/
```
`BACKUP~1.ZIP` → targeted wordlist → `backup_2019_full.zip`.

**▸ 9.9 API specs and GraphQL** · `L2`
- **OpenAPI** ([Bishop Fox sj](https://github.com/BishopFox/sj)):
  ```bash
  sj brute -u https://api.target.com                       # locate the definition file
  sj endpoints -u https://api.target.com/v3/api-docs
  sj prepare -u https://api.target.com/v3/api-docs         # curl stubs: review before sending
  ```
  Avoid `sj automate` on production: it really sends every operation.
- **GraphQL** ([graphw00f by Dolev Farhi](https://github.com/dolevf/graphw00f)): `python3 main.py -d -f -t https://www.target.com` detects the endpoint and fingerprints the engine.
- Send introspection only if allowed. Schema recovery with clairvoyance is heavy, so it needs explicit permission. Next steps: [graphql](../../graphql/SKILL.md), [api-security](../../api-security/SKILL.md).

**▸ 9.10 Contextual API routes (Kiterunner datasets)** · `L2`
Dirbusters send GET to bare paths, so they miss routes that need the right method, path shape or typed IDs ([Assetnote Kiterunner](https://github.com/assetnote/kiterunner)):
```bash
kr scan api-hosts.txt -A=apiroutes-210328:20000 -x 5 -j 10 --delay 200ms --fail-status-codes 400,401,403,404,405,501,502 -H "$ID_HDR"
kr kb replay -w routes-large.kite "‹line from output›"      # rebuild a hit for Burp
```
⚑ Unmaintained since 2021. Equivalents: ffuf + `httparchive_apiroutes_*`, katana `-xhr`, spec discovery.

**▸ 9.11 Authenticated content discovery** · `L2`
Run the same lists with **your own** test account's session (`-H 'Cookie: …'`) and diff against the unauthenticated run ([Harsh Bothra](https://www.cobalt.io/blog/scope-based-recon-smart-recon-tactics)). The difference is the authorization surface. Keep it rate-limited and avoid destructive paths.

---

## 10. Parameter discovery (L2)

**▸ 10.1 Build the parameter corpus before sending anything** · `L0`/offline
```bash
{ unfurl -u keys < urls/all.txt; cat targets/params-wordlist.txt wl/params-js.txt wl/params-inputs.txt 2>/dev/null;
  find js/files -name '*.js' | jsluice urls | jq -r '(.queryParams//[])[], (.bodyParams//[])[]'; } | sort | uniq -c | sort -rn | awk '{print $2}' > wl/params-target.txt
arjun -u https://h.target.com/endpoint --passive target.com        # wayback/otx/commoncrawl names, L0
```

**▸ 10.2 Arjun** · `L2`
recon.sh `s_params` (active) takes the top `-n` dynamic endpoints (`/api`, `/v[0-9]`, `/search`, `/user`, `/admin`, `/export`…) and runs `arjun -t 5 --ratelimit $RATE --stable`. A manual JSON run with the target list ([s0md3v/Arjun](https://github.com/s0md3v/Arjun)):
```bash
arjun -u https://api.target.com/v2/report -m JSON -t 2 --rate-limit 5 --stable -w wl/params-target.txt --headers "$ID_HDR" -oJ params/report.json
```
⚑ Current Arjun source and `arjun -h` use `--rate-limit`; some wiki pages say `--ratelimit`. recon.sh checks `-h` and uses whichever the build accepts.

**▸ 10.3 x8** · `L2`
[x8](https://github.com/Sh1Yo/x8) compares responses line by line and tries non-random values (`admin=true`), so it catches toggles:
```bash
x8 -u "https://h.target.com/search" -w wl/params-target.txt -c 1 -d 200 -O json -o params/x8.json -H "$ID_HDR"
x8 -u "https://h.target.com/" --headers -w headers.txt -c 1 -d 200            # header discovery
x8 -u "https://h.target.com/api/x" -X POST -b '{"a":"b",%s}' -w wl/params-target.txt
```

**▸ 10.4 Param Miner (Burp)** · `L2`
Guess params, headers and cookies on the top endpoints, with cache-busters on. Use Kettle's timing mode for hidden parameters and routes behind front-ends ([Param Miner](https://github.com/PortSwigger/param-miner), [Listen to the whispers](https://portswigger.net/research/listen-to-the-whispers-web-timing-attacks-that-actually-work)). Unkeyed-header finds go to [web-cache](../../web-cache/SKILL.md).

**▸ 10.5 Classify endpoints by bug shape** · `offline`
Tag what you found ([InsiderPhD](https://gist.github.com/ayadim/ef6aec09b7ab2b6712331d7f6dd6dae8)):
- IDs → IDOR
- reflected values → XSS
- URL-ish params → SSRF/redirect
- multi-step flows → logic

`triage.py` buckets (`targets/{idor,ssrf,redirect,file}-params.txt`) are the hand-off to the vulnerability skills.

---

## 11. Nuclei safe profiles (L2)

**▸ 11.1 recon.sh profiles** · `L2`
Every profile excludes `-etags dos,fuzz,intrusive,bruteforce,default-login` and runs `-rl $RATE -c 20 -bs 20 -mhe 10 -timeout 10 -retries 1`.

| Mode | Selection |
|---|---|
| quick | `-tags exposure,takeover,misconfig,panel -severity medium,high,critical` |
| fast | `-tags exposure,takeover,misconfig,panel,cve,token,config -severity medium,high,critical` |
| active | `-severity low,medium,high,critical` (all non-excluded templates) |

⚑ The tag is `exposure`, not `exposures`. `-rlm` is deprecated.

**▸ 11.2 Tech-mapped scan (`-as`)** ★ · `L2`
Map Wappalyzer tech to template tags so only relevant templates run, roughly an order of magnitude fewer requests:
```bash
nuclei -l live/urls.txt -as -rl $B -c 10 -bs 10 -mhe 10 -etags dos,intrusive,fuzz,bruteforce,default-login -H "$ID_HDR" -jsonl -o vulns/nuclei-as.jsonl
```

**▸ 11.3 What stays off (L3 and data egress)** · `offline`
These stay off unless the program allows them:
- `-dast` (replaces `-fuzz`)
- `default-login`, `bruteforce`, `dos` and `intrusive` tags
- `-code` and headless templates

Unsigned community templates ([cent](https://github.com/xm1k3/cent)) need review, `nuclei -validate`, and signing (`-sign`; JS templates must be signed since 3.11).
⚑ `-ai "…"`, `-pd` and PDCP uploads send target data to ProjectDiscovery's cloud. Don't use them unless third-party processing is allowed.

**▸ 11.4 New templates on old assets, all templates on new assets** · `L2`
This keeps monitoring cost proportional to change ([PD Cloud practice](https://projectdiscovery.io/blog/pdcp-0-8-8)):
```bash
nuclei -ut && nuclei -l live/urls.txt -nt -rl $B -etags dos,intrusive,fuzz,bruteforce,default-login   # only templates added in the latest templates release
nuclei -l new/live.txt -s low,medium,high,critical -rl $B -etags dos,intrusive,fuzz,bruteforce,default-login   # new hosts from --prev diff
```
`-ntv v10.5.4` pins "new since version X".

**▸ 11.5 Surface-specific tags** · `L2`
- `-tags kev,vkev` covers known-exploited CVEs, as detection-only templates.
- `-tags exposure,panel,misconfig,takeover,tech` covers fast triage.
- For AI and MCP surfaces, confirm tag names first: `nuclei -tgl | grep -iE 'mcp|llm|ollama|langflow|litellm'`.

---

## 12. Subdomain takeover checks (L1/L2)

Full methodology and PoC rules are in [subdomain-takeover](../../subdomain-takeover/SKILL.md). Recon only produces **verified candidates**.

**▸ 12.1 Dangling CNAMEs** ★ · `L1`
Dangling names usually do **not** resolve, so recon.sh `s_resolve` sweeps CNAMEs for **all** names, not just resolved ones:
1. massdns CNAME sweep over `subs/all.txt` → `dns/cnames-all.txt` (`host target`). Without massdns it falls back to dnsx on the first 20k names.
2. dnsx `-rcode nxdomain` on the unique CNAME targets → `dns/cname-targets-nx.txt`.
3. Join → `dns/nxdomain-cname.txt` (`host -> target [CNAME target NXDOMAIN]`).

`takeover_passive` greps `dns/cnames-all.txt` for takeover-prone providers. Confirm each candidate by hand, then match the provider against [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz):
```bash
dig +short CNAME x.target.com; dig +short A "$(dig +short CNAME x.target.com)"
```
⚑ Provider nuances matter. `app.‹region›.elasticbeanstalk.com` is claimable but `app.elasticbeanstalk.com` is not, and some `trafficmanager.net` NXDOMAINs are false positives ([streaak](https://blog.detectify.com/industry-insights/streaak-my-recon-techniques-from-2019/)).

**▸ 12.2 subzy** · `L2`
```bash
subzy run --targets subs/resolved.txt --concurrency 10 --hide_fails --https --timeout 10  # recon.sh: same, + --vuln
```

**▸ 12.3 nuclei takeover templates** · `L2`
`nuclei -l subs/all.txt -tags takeover -rl $B -jsonl -o vulns/takeover-nuclei.jsonl` (or `-t http/takeovers/ -t dns/`). recon.sh merges subzy, nuclei and dangling-CNAME results into `vulns/takeover.txt`.

**▸ 12.4 dnsReaper and BBOT baddns** · `L1`/`L2`
These cover classes beyond CNAME: NS, MX, TXT/SPF, DMARC, MTA-STS and delegation.
```bash
docker run --rm -v "$PWD":/etc/dnsreaper punksecurity/dnsreaper file --filename /etc/dnsreaper/subs/resolved.txt --out stdout --out-format json
bbot -t subs/resolved.txt -p baddns-heavy -S -y          # 3.x name (was baddns-intense)
```

**▸ 12.5 NS-delegation takeover leads** · `L1`
SERVFAIL/REFUSED names (`dns/servfail.txt`, §1.12) and sub-zone NS records pointing at expired domains or deleted hosted zones are candidates ([streaak](https://blog.detectify.com/industry-insights/streaak-my-recon-techniques-from-2019/)). See [subdomain-takeover/05](../../subdomain-takeover/references/05-dns-and-ns-takeover.md).
⚑ Never claim a resource unless the program allows a benign PoC.

---

## 13. Cloud storage checks (L2, to the provider)

**▸ 13.1 Verify names the target references (read-only)** ★ · `L2`
Check the names from `03 §8.1` first, because they are tied to the target:
```bash
aws s3 ls s3://‹bucket› --no-sign-request | head
curl -s "https://storage.googleapis.com/storage/v1/b/‹bucket›/o?maxResults=5"
curl -s "https://‹acct›.blob.core.windows.net/‹container›?restype=container&comp=list&maxresults=5"
```

**▸ 13.2 Generated candidates** · `L2`
Check the candidates from `03 §8.2` with [cloud_enum (initstring)](https://github.com/initstring/cloud_enum) or S3Scanner, at low thread counts:
```bash
cloud_enum -k target -k targetinc -k target-prod -t 5 -l vulns/cloud_enum.log
s3scanner -bucket-file osint/bucket-candidates.txt -threads 4       # Go v3 flags — confirm with -h on your build
```
⚑ Bucket names are global. Prove ownership (a reference from the target's site, app or CSP) before reporting. **Never write** beyond a program-permitted, harmless proof ([Frans Rosén](https://labs.detectify.com/writeups/a-deep-dive-into-aws-s3-access-controls-taking-full-control-over-your-assets/)). More detail in [recon-info-disclosure/02 §7](../../recon-info-disclosure/references/02-subdomain-and-asset-discovery.md).

**▸ 13.3 BaaS read checks** · `L2`
```bash
curl -s "https://‹project›.firebaseio.com/.json?shallow=true"                              # RTDB world-readable?
curl -s "https://‹ref›.supabase.co/rest/v1/" -H "apikey: ‹sb_publishable_or_anon›"          # OpenAPI table list (read-only)
```
⚑ Firebase `accounts:signUp` and Supabase self-signup checks **create accounts**. Run them only with program-approved test identities. RLS testing belongs to [api-security](../../api-security/SKILL.md) and [access-control](../../access-control/SKILL.md).

---

## 14. Screenshots (L2)

**▸ 14.1 gowitness v3** · `L2`
recon.sh `s_shots` (active) takes the top 500 of `targets/priority.txt`. The v2 syntax (`gowitness file`, `single`, `--destination`, `server`) is gone ([SensePost](https://github.com/sensepost/gowitness)).
```bash
gowitness scan file -f shots/in.txt -s ./png --write-db -t 4 -T 20 --delay 3 --chrome-header "$ID_HDR"
gowitness report server --db-uri sqlite://gowitness.sqlite3
```

**▸ 14.2 Screenshot triage as a second pass** · `offline`
Screenshot only after dedupe and ranking ([Haddix](https://www.criticalthinkingpodcast.io/episode-63-jhaddix-returns/)). [eyeballer](https://github.com/BishopFox/eyeballer) labels pages old-looking, login, webapp, custom404 or parked, and expects about a 1.6:1 aspect ratio. "Old-looking + login" is the classic high-yield combination. `httpx -ss` is a lighter alternative.

---

## 15. Re-feed rule

Every new hostname found by any active step goes back through **scope → resolve → probe**, never straight to testing.

**▸ 15.1 The `refeed` stage** · `L1`/`L2`
In fast and active mode, recon.sh `s_refeed`:
1. Takes the hostnames in `urls/all.txt` and `js/endpoints.txt` (`unfurl -u domains`).
2. Runs `scope.py` and drops names already in `subs/resolved.txt`.
3. Resolves the rest with `dnsx`.
4. Probes them with `httpx` using the same flag set, appending to `live/httpx.json`.

It writes `subs/refeed.txt` and `subs/refeed.resolved.txt`. TLS SANs are re-fed inside `tls_pivot` (`subs/from-tls.txt`).

**▸ 15.2 Manual re-feed sources, and the new-root rule** · `L1`/`L2`
Other steps that surface new names: redirect `Location` headers, CSP hosts (2.4), CORS hits (2.5), confirmed vhosts (5.3), PTR names (1.13) and source-map hosts.
```bash
{ jq -r '.location // empty' live/httpx.json; cat dns/csp-hosts.txt dns/ptr-names.txt 2>/dev/null; } \
 | sed -E 's#^https?://##; s#[/:?].*##' | python3 $RS/scope.py -s scope.txt | sort -u | comm -23 - <(sort -u subs/resolved.txt) \
 | dnsx -silent | anew subs/resolved.txt | httpx -silent -json -sc -title -td -rl $B -H "$ID_HDR" >> live/httpx.json
```
Cap the loop at 3 rounds. A name on a **new apex** never auto-enters scope. It goes to the root ledger (`03 §1.14`) for human confirmation.

---

## 16. `recon.sh -m fast` and `-m active`: exact stage lists

```bash
recon.sh -m fast   -d target.com -s scope.txt -x oos.txt -r 10 -H 'X-HackerOne-Research: ‹handle›' --yes
recon.sh -m active -l roots.txt -s scope.txt -O "Target Inc" -r 10 -n 40 -H '‹program header›' --sni --prev ‹old-run-dir›
recon.sh -m active -d target.com -s scope.txt --deep -c ‹tech-matched-list›.txt --dry-run      # print every command first
mkdir -p ‹OUT›/.done && touch ‹OUT›/.done/{brute,content}; recon.sh -m active … -o ‹OUT›          # skip banned stages
```
- `-s` is **mandatory** for these modes, and an interactive `YES` authorization prompt appears unless you pass `--yes`.
- A stage marked in `$OUT/.done/` is skipped. Pre-marking stages is how you honor "no brute force" or "no content discovery" rules. Port scanning needs no pre-marking: no mode has a `ports` stage (§3).
- Every command goes to `commands.log` and stderr goes to `errors.log`.

| # | Stage | Contact | fast (time-box per command) | active | Main outputs |
|---|---|---|---|---|---|
| 0 | `org` | L0 | — | with `-O` | `osint/org-cidrs.txt` |
| 1 | `subs_passive` | L0 | 300 s; all sources in parallel; no amass/bbot/`-recursive` | full set in parallel, incl. amass, bbot, `subfinder -recursive` | `subs/all.txt` |
| 2 | `archive` | L0 | 180 s; gau `--providers wayback,otx,urlscan --timeout 30` + waybackurls in parallel (runs **after** takeover) | gau (all providers) + `waymore -mode U` | `urls/archive.txt`, `subs/from-archive.txt` |
| 3 | `sni` | L0 | — | with `--sni` | `osint/sni-hits.txt`, `subs/from-sni.txt` |
| 4 | `resolve` | L1 | 180 s | puredns `--wildcard-tests 30`; massdns CNAME sweep of all names + NXDOMAIN check (§12.1) | `subs/resolved.txt`, `subs/wildcards.txt`, `dns/*` (incl. `cnames-all.txt`, `nxdomain-cname.txt`) |
| 5 | `brute` | L1 | 300 s; SecLists top-20k | Assetnote best-dns (~9M) | `subs/brute.txt` |
| 6 | `perms` | L1 | 180 s; alterx `-limit 200000` | ≤500 full · ≤1500 `-limit 200000` · >1500 skip unless `--deep`; + subwiz; `--deep` + gotator round 2 | `subs/perms*.txt` |
| 7 | `tls_pivot` | L2 | 120 s; tlsx `-p 443` | same | `dns/tls-names.txt`, `subs/from-tls.txt` |
| 7b | `recursive` | L1 | — | puredns 5k words under the 10 busiest non-wildcard parents | `subs/recursive-parents.txt`, `subs/recursive.txt` |
| 8 | `probe` | L2 | 300 s; 80/443 only | + `-sr -srd live/responses` | `live/httpx.json`, `live/urls.txt`, `live/summary.tsv` |
| 9 | `jackpot` | L2 | 180 s | same | `vulns/jackpot.raw.json`, `vulns/jackpot.txt` |
| 10 | `takeover` | L2 | 120 s | same | `vulns/takeover.txt`, `vulns/takeover-nuclei.jsonl` |
| 11 | `crawl` | L2 | 420 s; `-d 2`, top 25 | `-d 3`, top 100 | `urls/katana.txt` |
| 11b | `crawl_headless` | L2 | — | katana `-hl -xhr -d 3`, top 15, `-ct 10m`, rate r/2 | `urls/katana-headless.txt` |
| 12 | `urls` | offline | — | same | `urls/all.txt`, `js/js-urls.txt` |
| 13 | `js` | L2 | 300 s; ≤150 files | ≤400 files | `js/files/`, `js/endpoints.txt`, `js/secrets.txt`, `js/sourcemaps.txt` |
| 14 | `refeed` | L1/L2 | 180 s | same | `subs/refeed*.txt`, appended `live/httpx.json` |
| 15 | `params` | L2 | — | arjun, top `-n` | `params/arjun.txt` |
| 16 | `content` | L2 | — | ffuf, top min(`-n`,30), `-maxtime 600`/host | `content/*.json`, `content/hits.txt` |
| 17 | `nuclei` | L2 | 720 s; fast tag profile | severity low+ | `vulns/nuclei.jsonl` |
| 18 | `shots` | L2 | — | gowitness, top 500 | `shots/` (sqlite + png) |
| 19 | `dorks` | offline | yes | yes | `osint/dorks.md` |
| — | `diff` → `triage` | offline | with `--prev` → always | same | `new/*.txt` → `report.md`, `targets/priority.txt` + buckets |

**Run order:**
- **fast:** subs_passive → resolve → brute → perms → tls_pivot → probe → jackpot → takeover → archive → crawl → urls → js → refeed → nuclei → dorks → diff → triage.
- **active:** org → subs_passive → archive → sni → resolve → brute → perms → recursive → tls_pivot → probe → jackpot → takeover → crawl → crawl_headless → urls → js → refeed → params → content → nuclei → shots → dorks → diff → triage.
- **quick** (for reference): subs_passive → archive → resolve → probe (default web ports 80/443 only) → jackpot → nuclei → urls → dorks → diff → triage. With `--no-probe`, `takeover_passive` replaces the three HTTP stages.
- **rapid** (for reference, pure passive, ~2–3 min): subs_passive → archive → [`--resolve`: resolve → takeover_passive] → urls → dorks → diff → triage. No probing, no scope file required, no authorization prompt; see [recon-rapid](../../recon-rapid/SKILL.md).
- No mode has a `ports` stage: port scanning is excluded by owner policy (§3).

**Mode defaults:**

| Setting | fast | active |
|---|---|---|
| `-r` | 30 | 20 |
| `-n` | 25 | 100 |
| DNS wordlist | SecLists top-20k | Assetnote best-dns (fallback SecLists 110k) |
| content wordlist | — | `raft-medium-directories.txt` |

**Time-box semantics:** `FAST_BOX` (and `QUICK_BOX` / `RAPID_BOX` in those modes) wraps each **`run` command** in `timeout -k 10 <box>`. It is per command, not per stage. Passive sources run in parallel, so `subs_passive` wall time is about one box; sequential multi-command stages (`resolve`, `js`) can exceed theirs slightly. Active mode has no boxes. Its duration is bounded by tool flags instead: amass `-timeout 25`, katana `-ct 30m`, ffuf `-maxtime 600` per host. Plan for content (≤ 30 hosts × 10 min) and nuclei to dominate.

**Not in the script (manual, from this file):**
- ENT/NOERROR, env-recursive and wildcard-zone brute (1.4–1.6)
- regulator (1.8), recursion on parents (1.9)
- AXFR, NSEC, SRV and PTR sweeps (1.10–1.13)
- CIDR cert sweeps and cert hygiene (2.2)
- CSP and CORS oracles (2.4–2.5)
- vhost fuzzing (§5), origin discovery (§6)
- headless and mobile crawl (7.2–7.3), webpack/Next manifests (7.5)
- tech path packs (8.3), archive replay (8.4)
- Corben placement, recursion, method fuzzing, IIS, API specs, Kiterunner (9.3–9.10)
- x8 and Param Miner (10.3–10.4)
- `-as` and `-nt` nuclei runs (11.2, 11.4)
- dnsReaper/baddns (12.4)
- cloud bucket and BaaS checks (§13)
- **Never, not even by hand:** port scanning or service detection (§3, excluded by policy)
