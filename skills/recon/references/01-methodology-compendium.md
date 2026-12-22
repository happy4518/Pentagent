# Recon Methodology Compendium — 70+ methodologies surveyed, best-of distilled

> **Authorization:** use only against in-scope bug-bounty assets, signed-engagement targets or your own lab, and never above the contact level the program allows.

This file distils the survey behind the recon skill's five modes:
- **39 hunter methodologies** (M1–M39): talks, blogs, books, podcasts and one-liner collections.
- **33 frameworks, pipelines and standards** (F1–F33): orchestrators, commercial ASM, OWASP/PTES/OSSTMM/NIST/ATT&CK.
- **6 honorable mentions** (H1–H6).

Six sources appear in both research sets, so each is merged into one full entry. The other number keeps a one-line pointer.

Research was compiled 2026-12-05 from public docs, READMEs, talk notes and show notes. No target was contacted. An unmarked entry was verified from its primary source or from faithful notes of it. **[recall]** means prior knowledge, or a fetch that was blocked: spot-check those items before encoding them in code.

**Legend:**
- `▸` idea · `★` high-signal · `⚑` gotcha.
- Contact levels:
  - **`L0`** strict passive: no DNS or HTTP to target infrastructure.
  - **`L1`** DNS-only, through public resolvers.
  - **`L2`** active recon: HTTP and TLS on the default web ports (port scanning is excluded from every mode by owner policy).
  - **`L3`** intrusive: never part of a recon mode.
- Modes are the `-m` values of `scripts/recon.sh`: `rapid` (Rapid: very fast pure passive), `quick` (Quick recon), `passive` (Full passive), `fast` (Fast active), `active` (Full active).
- ⚑ **No port scanning in any mode** (owner policy, `04 §3`). naabu, nmap, masscan and port-triggered service plugins appear in Parts 1–3 only as part of the surveyed third-party methodologies; they are **excluded from `recon.sh`**. Port data is used only as L0 intel (InternetDB, Shodan, Censys).

**Contents:**
1. Hunter methodologies (M1–M39)
2. Frameworks, pipelines and standards (F1–F33), plus honorable mentions (H1–H6)
3. Consensus core
4. Highest-signal unique ideas
5. Dead or obsolete
6. Contact-level model
7. How the five modes were derived
8. Standards mapping

---

## Part 1 — Hunter methodologies (M1–M39)

### M1. The Bug Hunter's Methodology v3 — Jason Haddix (2018)
Sources: [PentesterLand LevelUp 0x02 notes](https://pentester.land/blog/levelup-2018-the-bug-hunters-methodology-v3/) · [jhaddix/tbhm](https://github.com/jhaddix/tbhm)
- **Phases:** IP space (ASN/ARIN/RIPE, reverse WHOIS, Shodan org) → brands/TLDs (acquisitions, BuiltWith, dorks) → subdomain scraping → brute → ports → cred brute → visual ID → Wayback → platform/CVE → JS → content → param brute (tracked in XMind)
- **Steal this:**
  - ▸ ★ Linked discovery: set Burp advanced scope to a bare keyword (`tesla`), turn passive scan off, browse, then crawl recursively. Off-domain hosts the company owns fall into scope on their own.
  - ▸ BuiltWith "Relationships" tab (shared GA/AdSense/tracker IDs) + dorks on copyright footer / ToS / privacy text → sibling roots.
  - ▸ Wayback on *dead* subdomains — non-resolving hosts still have archived paths (old Basic-Auth config pages).
  - ▸ Visual-triage rule: skip hosts that redirect to the main site and help/OWA portals; prioritize custom apps unlike the main site.
- **Outdated/weak:** Sublist3r / EyeWitness / legacy Burp spider era; reverse.report dead; ASN-wide `1-65535` masscan + Brutespray default creds are OOS in most programs.
- **Used in our modes:** passive (tracker/copyright pivots, Wayback-on-dead) · active (keyword-scoped crawl) · all (triage rule)

### M2. TBHM v4 "Recon Edition" — Jason Haddix (2020) · merged with F25
Sources: [slides](https://docs.google.com/presentation/d/1ph71Dhu6iBHJB3xkevEFnw15tggS5c_zGbbh0ya4HdA/htmlpresent) · [Hacktivitycon talk](https://www.hacker101.com/conferences/hacktivitycon2020/tbhm) · [trickster.dev notes](https://www.trickster.dev/post/notes-on-tbhm-v4-recon-edition) · [sn0wlynx notes](https://andrei-sn0wlynx-morosan.gitbook.io/lair/bug-bounty-hunting-methodology/bug-hunters-methodology-v4-notes) · [punishell/bhmv4](https://github.com/punishell/bhmv4)
- **Phases:** scope → acquisitions (Crunchbase, Wikipedia) → ASN (bgp.he.net, Metabigor, ASNLookup, `amass intel -asn`) → reverse WHOIS (Whoxy, DomLink) → ad/analytics relationships → copyright/ToS dorks → Shodan → linked + JS discovery (*recurse until no new subs*) → scraping → brute → alterations → ports → GitHub dorks → "domain flyover" screenshots → takeover → Interlace
- **Steal this:**
  - ▸ ★ Acquisition-first wide recon: acquired companies (Twitch→Curse) often sit under "all assets" scope and are rarely tested. Verify each one is still owned.
  - ▸ Iterative Google exclusion `site:target.com -www.target.com -known.target.com …`, adding one exclusion per new host until results run dry.
  - ▸ Cloud-range cert scanning: scan public cloud IP ranges on 443 and read CN/SAN for the target name. This finds hosts with no DNS record. Re-run weekly.
  - ▸ Run `github-subdomains.py` 5–6 times with sleeps between runs, because code search is nondeterministic. Alterations (`dev`→`dev1`/`dev-2`) can land on a WAF-less origin or sibling.
- **Outdated/weak:** bufferover/Spyse/ThreatCrowd gone; altdns superseded; Amass slow; dnmasscan/brutespray OOS; ⚑ reverse WHOIS is the *least reliable* seed (parked/OOS domains).
- **Used in our modes:** passive (acquisitions, ASN, reverse WHOIS, dorks) · fast/active (alterations) · active (recurse-until-saturation, cert scan)

### M3. "Reverse-everything" apex expansion — Jason Haddix (2023–24)
Sources: [Critical Thinking Ep.63 "Jhaddix Returns"](https://www.criticalthinkingpodcast.io/episode-63-jhaddix-returns/) · [Arcanum](https://www.arcanum-sec.com/)
- **Phases:** apex expansion via reverse pivots → subdomains per new apex → metadata pass (ASN, title, favicon hash; screenshots deferred) → manual naming-convention review → deep on paid tiers, dev programs, reseller portals, geo/KYC-locked apps
- **Steal this:**
  - ▸ ★ Reverse NS: take the target's *custom* nameservers, run a WhoisXML reverse-NS lookup, and grep the co-hosted zones for the client name. This found about 12 apexes no other hunter had.
  - ▸ Reverse DMARC (dmarc.live), reverse CSP ([csprecon](https://github.com/edoardottt/csprecon)), and reverse-PTR sweeps (hakrevdns-style) across owned ASN ranges.
  - ▸ Egress: low-thread httpx with rotated UAs from residential/geo-local egress for cloud-blocking or region-locked ccTLDs. ⚑ Fireprox/API-Gateway rotation is widely blocklisted.
  - ▸ LLM at temperature 0 to pull API paths out of JS and to judge "does this domain belong to the company?"
- **Outdated/weak:** manual + paid data (WhoisXML, Flare); infostealer/leaked-cred use is usually OOS or legally gray; not a reproducible pipeline.
- **Used in our modes:** passive (reverse NS/DMARC, CSP from archives) · active (PTR sweeps, egress plan)

### M4. Recon like a Boss / It's the little things / lazyrecon — NahamSec (+ Jon Bottarini) (2017–19)
Sources: [PentesterLand notes](https://pentester.land/blog/levelup-2017-doing-recon-like-a-boss-disobey-2018-its-the-little-things/) · [HackerOne blog](https://www.hackerone.com/blog/how-to-recon-and-content-discovery) · [nahamsec/lazyrecon](https://github.com/nahamsec/lazyrecon)
- **Phases:** sub brute → mine naming patterns, re-brute recursively → AWS/S3 → GitHub → Censys/Shodan/certspotter → live + archived JS → archive.org → (lazyrecon) CNAME → probe → screenshots → Wayback → nmap → dirsearch → HTML report
- **Steal this:**
  - ▸ ★ Environment-recursive brute: if `dashboard.dev.target.tld` exists, brute `*.dev.target.tld`; also `*.corp.` and `*.internal.` labels.
  - ▸ Censys SAN search `443.https.tls.certificate.parsed.extensions.subject_alt_name.dns_names:target.com` + `"target" internal` (⚑ legacy Censys 1.0 field names; Search 2.0 uses `services.tls.certificates.leaf_data.*` [recall]).
  - ▸ Shodan service queries: `hostname:target.tld org:target ports:15672` (RabbitMQ), `product:tomcat`, Jenkins titles, ports 8443/8080/8180.
  - ▸ GitHub keyword grid `"target.tld" API_key|secret_key|aws_key|password|FTP|login|github_token`. lazys3-style bucket permutations (`attachments-dev.target`): keep 200 *and* 403.
- **Outdated/weak:** Sublist3r/knockpy/enumall, JSParser, gitrob, lazys3 unmaintained; lazyrecon superseded; little root-domain expansion.
- **Used in our modes:** active (env-recursive brute, bucket perms) · passive (cert/Shodan/GitHub queries)

### M5. Practical Recon Techniques for Bug Hunters — Bharath Kumar / Appsecco (2018)
Sources: [PentesterLand notes](https://pentester.land/blog/levelup-2018-practical-recon-techniques-for-bug-hunters-and-pentesters) · [appsecco repo](https://github.com/appsecco/practical-recon-levelup0x02) · [Bugcrowd LevelUp](https://www.bugcrowd.com/resources/levelup/practical-recon-techniques-for-bug-hunters-pen-testers/)
- **Phases:** horizontal (WHOIS/reverse WHOIS) → search engines → aggregators (VT pDNS, ViewDNS) → CT (+ Certstream) → CSP headers → SPF → DNSSEC zone walking → cloud storage → code repos + commit history → public datasets (FDNS, zone files, ARIN)
- **Steal this:**
  - ▸ ★ Mine CSP headers and SPF TXT records for hostnames, IP ranges and ASNs.
  - ▸ NSEC walking with `ldns-walk`. For NSEC3, collect hashes with nsec3walker/nsec3map and crack them offline.
  - ▸ Bulk datasets beat tools: on icann.org FDNS found 3,681 resolvable subs vs Sublist3r 278, NSEC3 182, crt.sh 46.
  - ▸ Mine commit history, not just HEAD: GithubCloner → trufflehog / git-all-secrets → language SAST (Brakeman, Bandit).
- **Outdated/weak:** Rapid7 FDNS not free since ~2022 (use commercial pDNS / Chaos); AWSBucketDump, Slurp stale.
- **Used in our modes:** passive (SPF, archived CSP, commit history) · active (live CSP, NSEC walk)

### M6. Asset Discovery the Hard Way + Subdomain Enumeration 2019 — 0xpatrik (2018–19)
Sources: [asset-discovery](https://0xpatrik.com/asset-discovery/) · [2019 workflow](https://0xpatrik.com/subdomain-enumeration-2019/) · [smarter enumeration](https://0xpatrik.com/subdomain-enumeration-smarter/)
- **Phases:** vertical meta-enumeration ↔ horizontal (registrant email → reverse WHOIS), iterate → IPs (`whois -h whois.cymru.com <ip>` → ASN → bgpview prefixes → massdns) → services (masscan/nmap, or Shodan/Censys passively) → (IP,port) → screenshots. 2019 workflow: `amass enum --passive` + FDNS + commonspeak2 → massdns → altdns on resolved names → massdns
- **Steal this:**
  - ▸ ★ Permute only *resolved* names, which keeps the second resolution pass small. He later built dnsgen for this.
  - ▸ Horizontal↔vertical loop: re-run vertical enumeration on every interesting domain found horizontally.
  - ▸ Passive port data when you can't scan: Shodan `net:<CIDR>`, Censys `autonomous_system.asn:`.
  - ▸ massdns `-s 15000 -t A -o J -r resolvers.txt --flush` with ndjson parsing.
- **Outdated/weak:** FDNS/Athena not free; commonspeak2 unmaintained; no wildcard handling or resolver-list guidance; Snapper dead.
- **Used in our modes:** fast/active (perms on resolved only) · passive (passive ports) · all (horizontal↔vertical loop)

### M7. Lightweight recon setup + meg — EdOverflow (2017–18)
Sources: [lightweight setup](https://edoverflow.com/2017/lightweight-reconnaissance-setup/) · [meg](https://edoverflow.com/2018/meg/)
- **Phases:** scope check → Sublist3r → resolve filter (`host`) → screenshots (webscreenshot) → dirsearch per domain → open-redirect path wordlist
- **Steal this:**
  - ▸ ★ meg breadth-first: request a few high-value paths across *all* hosts instead of deep-fuzzing one.
  - ▸ Visual-triage checklist: 404 pages, login panels, directory listings, old-looking pages.
  - ▸ A dedicated open-redirect path wordlist run as content discovery; shell-alias batching.
- **Outdated/weak:** Sublist3r, PhantomJS obsolete; no passive sources or resolver validation. Mostly historical.
- **Used in our modes:** quick · fast · active (jackpot sweep across every live host)

### M8. Unix-pipe recon — TomNomNom (2018–20)
Sources: [Miessler's primer](https://danielmiessler.com/blog/a-tomnomnom-tools-primer) · [github.com/tomnomnom](https://github.com/tomnomnom) · [Shopify live-recon summary](https://chaindesk.ai/tools/youtube-summarizer/live-recon-and-automation-on-shopifys-bug-bounty-program-with-tom-nom-nom-dot-com-SYExiynPEKM) · [talk](https://www.youtube.com/watch?v=DvS_ew77GXA)
- **Phases:** wildcards from scope → `assetfinder --subs-only` (+findomain) → dedupe → httprobe → `waybackurls | anew` → unfurl → gf → meg → grep stored responses
- **Steal this:**
  - ▸ ★ `anew` everywhere: append only new lines and print them, so every pipeline becomes a monitor (`cat new | anew old | httprobe | notify`).
  - ▸ unfurl wordlist mining: `unfurl -u keys` / `-u paths` over archived URLs → target-specific params/paths; `-u domains` → new hosts.
  - ▸ gf named-grep profiles (`aws-keys`, `cors`, `php-sources`, custom) over stored responses; `meg --savestatus 200 /robots.txt` across thousands of hosts, grep `out/` offline.
  - ▸ "Who/What/Where/When" questions to build custom brute-force wordlists.
- **Outdated/weak:** waybackurls = Wayback only (gau/waymore add OTX/CC/URLScan/VT); httprobe → httpx; no headless/JS crawl; little root expansion.
- **Used in our modes:** all (anew diffs) · quick/passive (unfurl over archives) · fast/active (store-and-grep)

### M9. Mechanizing the Methodology — Daniel Miessler (2020)
Sources: [PentesterLand notes](https://pentester.land/blog/mechanizing-the-methodology) · [blog](https://danielmiessler.com/blog/mechanizing-the-methodology) · [tl;dr sec](https://tldrsec.com/blog/mechanizing-the-methodology/)
- **Phases:** ASN → ranges (ipinfo.io) → live IPs (masscan top ~100 → nmap/NSE) → web servers → page HTML (headless Chromium, real UA) → parsers (JS, links, stack) → change detection → alerts; runs on cron on a Terraform/Ansible-built VPS
- **Steal this:**
  - ▸ ★ Methodology as discrete questions, one small Unix module each ("which IPs serve web?", "has this site changed?"). Each module's output feeds the next.
  - ▸ Redirecting-domain discovery: host.io lists domains that 30x *to* the target, which surfaces related roots that don't contain the brand name.
  - ▸ Fetch with headless Chromium, not curl, because servers serve different or blocked content to curl.
  - ▸ Ops discipline: never scan from a home IP; infra as code; alerts via email (msmtp/SES) + Slack webhook.
- **Outdated/weak:** philosophy, not a source list; host.io largely paid; no wildcard/resolver or JS-mining detail.
- **Used in our modes:** all (stage-as-question design) · passive (redirect pivots) · active (headless on top hosts)

### M10. My recon techniques from 2019 — streaak (2019)
Sources: [Detectify Crowdsource blog](https://blog.detectify.com/industry-insights/streaak-my-recon-techniques-from-2019/)
- **Phases:** subfinder (keys) + Amass + FDNS + massdns/commonspeak + dnsgen → wildcard filter → passive endpoints (CC, VT, urlscan, archive.is) → JS (subjs → meg → LinkFinder/gf) → takeovers → sensitive data (Slack/Firebase) → gobuster → gowitness → meg+gf
- **Steal this:**
  - ▸ ★ Takeover nuances: `app.region.elasticbeanstalk.com` is claimable but `app.elasticbeanstalk.com` is not. Some trafficmanager.net NXDOMAINs are false positives. ⚑ SERVFAIL ⇒ possible NS-delegation takeover.
  - ▸ Secret→impact pivots: take the Slack team_id from the no-SSO login page source, then search GitHub/Gists/web for webhooks. A Firebase key → Identity Toolkit `signUp` gives self-registration on "admin-only" apps. Validation is post-recon and scope-dependent.
  - ▸ meg + custom gf profiles as 1-day fingerprint sweeps (`dana-na` = Pulse Secure, Fortinet headers, vBulletin).
  - ▸ One text file per domain; skip a step if its output exists (idempotent, resumable runs).
- **Outdated/weak:** FDNS gone; ASN/Shodan CLI attempts abandoned (API limits); gobuster through GNU parallel invites abuse reports.
- **Used in our modes:** fast/active (takeover rules, gf sweeps) · passive (SERVFAIL/CNAME signal) · all (resumable stages)

### M11. Creating the perfect bug bounty automation + hak* tools — hakluke (2021)
Sources: [Detectify Labs](https://labs.detectify.com/2021/11/30/hakluke-creating-the-perfect-bug-bounty-automation/) · [github.com/hakluke](https://github.com/hakluke)
- **Phases:** roots → subfinder → httpx → dirsearch (php/aspx/asp/txt/bak) → targeted checks (`.git/config`) → nuclei → notify; architecture went Bash → Django/Postgres/RabbitMQ → Go tools (hakstore, hakscale) → Fargate/SQS with a dead-letter queue
- **Steal this:**
  - ▸ ★ Timestamp every record, so "new subs/ports in the last hour" is a single SQL query.
  - ▸ hakscale `_url_` placeholder fan-out: one command template becomes thousands of queued jobs across workers.
  - ▸ Reusable tools: haktrails (SecurityTrails, zero target traffic) · hakrevdns (mass PTR over CIDRs) · hakip2host (IP → names via PTR + TLS SAN/CN) · hakoriginfinder (origin behind a CDN by response comparison).
  - ▸ Monitor failures with a DLQ — his biggest regret was not knowing when jobs died.
- **Outdated/weak:** architecture-heavy, little technique; 100 always-on workers ≈ $500+/mo; dirsearch on every host is noisy.
- **Used in our modes:** active (PTR, hakip2host, origin finding) · all (timestamps, `errors.log` per stage)

### M12. Advanced subdomain reconnaissance for EASM — Gunnar Andrews (2023)
Sources: [Detectify Labs](https://labs.detectify.com/how-to/advanced-subdomain-reconnaissance-how-to-enhance-an-ethical-hackers-easm/)
- **Phases:** roots (Crunchbase, `katana` crawl of seeds, `allintitle:`/`allinurl:` copyright dorks, bgp.he.net, reverse WHOIS via Whoxy/ViewDNS/WhoisXML) → CT pivots → permutations (altdns/ripgen/regulator) → continuous monitoring
- **Steal this:**
  - ▸ ★ CT pivot on cert Organization: read the main cert's `O=`, query crt.sh by that org name, then query each returned CN with wildcard patterns (`%.dev.ap.target.services`).
  - ▸ Crawl the seeds to find new *roots*, not just subdomains (`katana -u https://target.com`), then scope-check each.
  - ▸ Run several permutation engines, because regulator (pattern-learning) and ripgen find different names. ⚑ He rates reverse WHOIS *low*-false-positive versus keyword ASN scraping, which contradicts M2.
- **Outdated/weak:** no brute/resolver detail and no JS/content phase; reverse WHOIS degraded post-GDPR.
- **Used in our modes:** passive (cert-O pivot, seed crawl via archives) · active (multi-engine perms)

**M13. reconFTW — six2dez (2020–26)** → merged into **F1** (modes, size gates, config defaults).

### M14. Pentest-book recon chapters — six2dez (2020–26)
Sources: [root domains](https://www.pentest-book.com/recon/domain-enum) · [subdomain enum](https://www.pentest-book.com/recon/subdomain-enum) · [webs recon](https://www.pentest-book.com/recon/webs-recon)
- **Phases:** roots (`amass intel -whois`, viewdns/WhoisXML, RADB, favicon hash, GA ID, dnsrecon, reverse IP, TLD brute) → subs (amass/subfinder/assetfinder, gau|unfurl, cero, ctfr, github-subdomains) → dnsvalidator → puredns → gotator → httpx + crawl → dnsx records → web recon (httpx meta, wafw00f, CMSeeK, gowitness, ffuf, URLs → uro/qsreplace/gf → JS → unfurl wordlists)
- **Steal this:**
  - ▸ ★ RADB prefix pull: `whois -h whois.radb.net -- '-i origin AS11535' | grep -Eo "([0-9.]+){4}/[0-9]+" | uniq` → `mapcidr` → `dnsx -ptr`.
  - ▸ katana twice: passive `-ps -pss waybackarchive,commoncrawl,alienvault`, then active `-jc -kf all -fx -xhr -ef woff,css,png,…` (⚑ drop his `-aff` auto form-fill for bug bounty).
  - ▸ roboxtractor: historical robots.txt `Disallow:` entries → path wordlist.
  - ▸ `ffuf -mc all -fc 404 -ac -sf`; build your own resolvers: `dnsvalidator -tL https://public-dns.info/nameservers.txt -threads 200`.
- **Outdated/weak:** command catalog without prioritization; crobat/Sonar dead, ctfr limits; CT streamers (gungnir) need a long-running process.
- **Used in our modes:** passive (RADB, katana `-ps`, roboxtractor) · fast/active (ffuf flags, katana active)

### M15. External Recon Methodology (HackTricks) — Carlos Polop (2020–26) · merged with F26
Sources: [hacktricks.wiki](https://hacktricks.wiki/generic-methodologies-and-resources/external-recon-methodology/) · [GitHub source](https://github.com/HackTricks-wiki/hacktricks/blob/master/src/generic-methodologies-and-resources/external-recon-methodology/README.md) · [mirror](https://www.mintlify.com/HackTricks-wiki/hacktricks/generic-methodologies/external-recon)
- **Phases:** acquisitions (+ SEC EDGAR, Companies House, OpenCorporates, GLEIF) → ASNs → PTR on ranges → reverse-WHOIS loop → trackers (BuiltWith, PublicWWW, SpyOnWeb) → favicon (mmh3 → Shodan `http.favicon.hash` / FOFA `icon_hash`) → copyright → CRT time → DMARC → passive takeover → subs (AXFR, OSINT, brute, perms incl. regulator, vhost brute, CORS brute) → buckets → CT monitoring (sublert) → IPs (historical → CDN bypass; port-scan non-CDN only) → web + screenshots (eyeballer) → cloud assets → emails → cred/secret leaks → public code
- **Steal this:**
  - ▸ ★ CORS brute as a subdomain oracle: fuzz `Origin: https://FUZZ.target.com`; only valid internal names come back in `Access-Control-Allow-Origin`.
  - ▸ "CRT time": certs renewed by the same cron have near-identical issuance timestamps, so search crt.sh by validity window for siblings.
  - ▸ One "related roots" phase (reverse DMARC, trackers, favicon, copyright), with reverse WHOIS looped on every new domain. ⚑ Favicon hashes are leads, not attribution.
  - ▸ "Passive takeover": cloud IPs you are randomly assigned may still be referenced by the target's DNS (dangling A records into provider pools).
- **Outdated/weak:** exhaustive but unprioritized; several services dead or paid; assumes you run everything (wiki fetch returned 402; verified from the GitHub source).
- **Used in our modes:** passive (related-roots phase, historical IPs) · active (CORS oracle, vhost brute, perms; the non-CDN port scans are excluded by policy)

### M16. Full Subdomain Enumeration workflow — Trickest / Carlos Polop (2022)
Sources: [Trickest blog](https://trickest.com/blog/full-subdomain-discovery-using-workflow) · [workflow docs](https://trickest.com/docs/library/attack-surface-management/workflows/full-subdomain-enumeration) · [trickest/resolvers](https://github.com/trickest/resolvers)
- **Phases:** domain → OSINT tools in parallel (OneForAll, Amass, jldc, Vita, Findomain, SecurityTrails) → puredns brute (500 threads, mksub candidates from all.txt) → permutations (part 2) → merge/dedupe
- **Steal this:**
  - ▸ ★ Two-tier resolvers: a big untrusted pool for speed, then re-validation on a small trusted set (`resolvers.txt` + `resolvers-trusted.txt`, re-validated every 24 h).
  - ▸ mksub: wordlist × discovered labels → multi-level brute candidates.
  - ▸ Per-node machine sizing: tiny boxes for API tools, large ones for brute force.
- **Outdated/weak:** commercial-platform specific; single-domain input; subdomains only. See F9 for the Inventory workflow.
- **Used in our modes:** fast/active (two-tier resolvers, mksub-style candidates)

### M17. Subdomain Enumeration Guide — sidxparab (2022–23)
Sources: [gitbook](https://sidxparab.gitbook.io/subdomain-enumeration-guide/) · [repo](https://github.com/sidxparab/Subdomain-Enumeration-Guide)
- **Phases:** horizontal vs vertical → passive (API keys) → CT → recursive passive → DNS brute → permutations → JS/source scraping → GA → TLS/CSP/CNAME probing → VHOST → web probing → automation
- **Steal this:**
  - ▸ ★ Recursive passive on hot parents: `rev | cut -d. -f3,2,1 | rev | sort | uniq -c | sort -nr | head` gives the top-10 parents; re-run subfinder/assetfinder/amass/findomain on each. Run it **last**, because it burns API quota.
  - ▸ puredns tuning: trusted re-validation, SERVFAIL retry, `--wildcard-batch 1000000` on small VPSs, `-l 2000-10000` rate cap.
  - ▸ Wordlist tiers: Assetnote best-dns (~9M, VPS) · n0kovo_subdomains_huge (~3M, wildcard-heavy targets) · six2dez small (~102k, home).
  - ▸ TLS/CSP/CNAME probing: `cero host | sed 's/^*.//'`, `httpx -csp-probe | unfurl -u domains`, `dnsx -cname`. ⚑ A CNAME target sometimes serves the same app *without the WAF*.
- **Outdated/weak:** subdomain-only; cero, analyticsrelationships lightly maintained.
- **Used in our modes:** passive/active (top-10 parent recursion) · fast/active (wordlist tiers, TLS/CSP/CNAME pivots)

### M18. zseano's methodology — Sean Roesner (~2020)
Sources: [methodology PDF](https://www.bugbountyhunter.com/methodology/zseanos-methodology.pdf) · [web version](https://www.bugbountyhunter.com/zseanos-methodology) · [Intigriti interview](https://www.intigriti.com/researchers/blog/hacker-spotlight/bug-business-3-zseanos-notes-on-hacking-mentoring)
- **Phases:** learn the main app by hand (features, filters, JS per page, mobile vs desktop, API docs) → expand: subdomain tools in background while dorking for functionality → robots.txt sweep over all subs → Wayback robots + homepages → keyword-pick hosts → custom-wordlist dir scans → mass param testing → revisit main app → rinse & repeat with change monitoring
- **Steal this:**
  - ▸ ★ Dork for *functionality*, not hosts: `site:target.com` + `login|register|upload|contact|feedback|join|signup|profile|user|comment|api|developer|affiliate|careers|mobile|upgrade|passwordreset`. Dorking for extensions (`php aspx jsp txt xml bak`) tells you which wordlist to use.
  - ▸ Google hygiene: click "repeat the search with the omitted results included"; re-run dorks with a mobile UA.
  - ▸ robots.txt across every sub + *historical* robots/homepages from Wayback as a triage signal; httprobe extra ports `81, 3000, 3001, 8000, 8080, 8443`.
  - ▸ Scrape `<input name/id>` and JS `var x = ""` as parameters (InputScanner/ParamScanner). Test params as GET *and* POST. AnyChanges-style page monitoring.
- **Outdated/weak:** deliberately light on infra (no ASN/CT/perm science); custom tools not public; Burp Intruder at scale is slow.
- **Used in our modes:** passive (functionality dorks, historical robots) · quick/fast (robots/metafiles; extra ports excluded by policy, 80/443 only) · active (input/var param scraping)

### M19. Scope Based Recon — Harsh Bothra (2020–23)
Sources: [Cobalt blog](https://www.cobalt.io/blog/scope-based-recon-smart-recon-tactics) · [mind map](https://xmind.app/m/hKKexj) · [deck](https://speakerdeck.com/harshbothra/scope-based-recon-for-mundane-bug-bounty-hunters)
- **Phases:** tiers, each a superset of the last — **small** (single URL: dir enum ± session → fingerprint/CVE → ports → broken-link hijack → JS secrets → params → Wayback → dorks → cloud storage) ⊂ **medium** (wildcard: + subs, resolvers + brute, takeover, templates, Shodan/Censys/FOFA, gf, misconfig sweeps) ⊂ **large** (org: + continuous tracking, subsidiaries to max depth, reverse lookups, ASN, automation)
- **Steal this:**
  - ▸ ★ Scope-tiered recon: the scope type (URL / wildcard / org) picks the depth. This is the mode router.
  - ▸ Directory enumeration with *and* without a session cookie (authenticated content discovery).
  - ▸ Broken-link hijacking (BurpBLH) as a recon output: dead social handles, expired third-party domains.
  - ▸ JS diffing over time (previous vs current bundle) to spot new code.
- **Outdated/weak:** lists without commands; Spyse dead, Jaeles stale, MassBleed obsolete; breach-data analysis usually OOS.
- **Used in our modes:** all (scope tier → mode choice) · active (authed content discovery, BLH) · monitoring (JS diffs)

**M20. Ars0n Framework v2 — rs0n (2024–25)** → merged into **F7** (workflows, consolidate-and-probe rounds, ROI score).

### M21. commonspeak2 / Assetnote wordlists / Kiterunner — Shubs / Assetnote (2018–23)
Sources: [contextual content discovery](https://labs.assetnote.io/tool/release/2021/04/05/contextual-content-discovery.html) · [kiterunner](https://github.com/assetnote/kiterunner) · [wordlists.assetnote.io](https://wordlists.assetnote.io/) · [commonspeak2](https://github.com/assetnote/commonspeak2) · [CTBB Ep.30](https://www.criticalthinkingpodcast.io/episode-30-recon-legend-shubs-from-burgers-to-bounties/)
- **Phases:** continuous discovery from public datasets + fast alerts → tech-stack tracking over time → contextual content discovery (Kiterunner on API hosts) → deep JS-bundle analysis → deep dives from "weird" assets (incl. whitebox via AWS Marketplace images)
- **Steal this:**
  - ▸ ★ Contextual API routes: `kr scan hosts.txt -A=apiroutes-210328:20000 -x 5 -j 100 --fail-status-codes 400,401,404,403,501,502,426,411`. Each route carries its method, headers and params, learned from ~67k Swagger specs; `--ignore-length` for custom 404s; `kr kb replay` rebuilds a hit in Burp; keep depth ≤ 1. ⚑ Scale `-j` down to the program budget.
  - ▸ Tech-specific wordlists regenerated monthly (`httparchive_aspx_asp_cfm_svc_ashx_asmx`, `best-dns-wordlist.txt`, parameter lists).
  - ▸ Recon-led depth: odd hosts on unexpected networks or deep paths are where criticals come from. GraphQL schema brute force *without* introspection yielded IDORs on Uber.
  - ▸ Track tech-stack changes over time to predict where new bugs appear.
- **Outdated/weak:** Kiterunner has had no release since ~2021 (datasets still useful); commonspeak2 unmaintained; blog moved to slcyber.io (old links 301). See F21.
- **Used in our modes:** fast (short best-dns slice) · active (Kiterunner, tech lists, full best-dns)

### M22. Reconnaissance 101–105 — ProjectDiscovery (2023)
Sources: [Recon 102](https://projectdiscovery.io/blog/recon-series-2) · [Recon 103](https://projectdiscovery.io/blog/reconnaissance-series-3-host-and-port-discovery) · [Recon 104](https://projectdiscovery.io/blog/reconnaissance-series-4)
- **Phases:** 101 active vs passive → 102 subs (`subfinder -d`, `amass enum`, `puredns bruteforce`) → 103 hosts/ports (`subfinder | httpx -status-code -tech-detect -title`, naabu) → 104 expanded (nuclei `-t technologies`/`-t cves`, gau, `katana -jc`, dirsearch, takeover) → 105 other active
- **Steal this:**
  - ▸ ★ Measured speed: subfinder returned 500+ subs in ~30 s, while amass found 227 in 23 min before being stopped. Use subfinder + puredns brute in the fast modes.
  - ▸ Template fingerprinting (`nuclei -t technologies`) as the bridge from recon to vuln checks.
  - ▸ [Chaos](https://chaos.projectdiscovery.io) as free bug-bounty-program DNS data.
- **Outdated/weak:** introductory; no root-domain expansion; sub404 old. Toolchain detail lives in F10.
- **Used in our modes:** quick/fast (subfinder over amass, Chaos) · fast/active (tech templates)

### M23. Fast one-shot recon script + Axiom — pry0cc (2022)
Sources: [PD blog](https://projectdiscovery.io/blog/building-one-shot-recon) · [pry0cc/axiom](https://github.com/pry0cc/axiom)
- **Phases:** manual roots (Whoxy; Censys/Shodan by cert CN → DNS-less IPs → reverse DNS) → subfinder → shuffledns brute → `puredns resolve` wildcard filter → nmap IPs → `tew -x nmap.xml -dnsx dns.json --vhost | httpx -json` → crawl → `httpx -sr -srd responses` → JS download → grep/gf/tok
- **Steal this:**
  - ▸ ★ Vhost-correct port→HTTP mapping: join the nmap XML with the dnsx JSON (`tew --vhost`), so each open port is probed with *every* hostname that resolves to it.
  - ▸ Store every response (`httpx -sr`) and hunt offline: `grep -Hrni set-cookie`, `gf aws-keys`, and `tok | sort | uniq -c | sort -rn` word frequency for target wordlists.
  - ▸ Strip default `:80`/`:443` before crawling. Keep dated scan dirs per run. Wildcard filtering cut one target from 28,711 to 12,039 names.
- **Outdated/weak:** full nmap on all IPs is heavy; gospider unmaintained (→ katana); depends on author tools (tew, vimprev). Fleet detail in F8.
- **Used in our modes:** active (`httpx -sr`) · all (dated run dirs) · the nmap-based port→vhost mapping is excluded (no port scanning by policy)

### M24. Recon Series #1–#6 — YesWeHack (2024–25)
Sources: [recap](https://www.yeswehack.com/learn-bug-bounty/recon-series-recap-reconnaissance-footprinting) · [#1 endpoints](https://www.yeswehack.com/learn-bug-bounty/discover-map-hidden-endpoints-parameters) · [#2 subdomains](https://www.yeswehack.com/learn-bug-bounty/subdomain-enumeration-expand-attack-surface) · [#6 Wayback](https://www.yeswehack.com/learn-bug-bounty/recon-wayback-machine-web-archive)
- **Phases:** #1 hidden endpoints/params → #2 subs (Shodan `hostname:`, `subfinder -oJ`, amass, `site:*.t -site:www.t`, gobuster dns, ffuf Host-header vhost, `dnsx -ptr -resp-only`) → #3 HTTP fingerprinting → #4 ports → #5 dorks → #6 archives
- **Steal this:**
  - ▸ ★ Keep passive output as JSON (`subfinder -oJ`) to retain per-source provenance, so you can judge source quality.
  - ▸ Fingerprint via malformed requests, because error pages leak server, framework and WAF.
  - ▸ Backup-name forced browsing: `settings.php.bak`, `.old`, `_old.php`, `~`, `config_old/`, `config_bak/`.
  - ▸ In-browser JS mining: Renniepak bookmarklet, JSLinkFinder, GAP, JSpector.
- **Outdated/weak:** beginner-oriented; ⚑ amass `-timeout` is in *minutes* (misdescribed there); no root expansion.
- **Used in our modes:** all (JSON provenance) · active (malformed-request fingerprint, backup names)

### M25. 8 essential tools / 7 overlooked techniques / Shodan+Censys guide — Intigriti (2023–24)
Sources: [8 essential tools](https://www.intigriti.com/researchers/blog/hacking-tools/recon-for-bug-bounty-8-essential-tools-for-performing-effective-reconnaissance) · [7 overlooked techniques](https://www.intigriti.com/researchers/blog/hacking-tools/7-overlooked-recon-techniques-to-find-more-vulnerabilities) · [Shodan & Censys guide](https://www.intigriti.com/researchers/blog/hacking-tools/complete-guide-to-finding-more-vulnerabilities-with-shodan-and-censys)
- **Phases:** Amass (keys) → dorks (Google/Bing/GitHub + trufflehog/gitleaks) → screenshots → Wappalyzer/httpx → gau → ffuf → Arjun/Param Miner → LinkFinder. Shodan/Censys track: org/ASN → cert names → favicon → unique body strings → tech filter → exposure hunts
- **Steal this:**
  - ▸ ★ Method fuzzing: `ffuf -u https://api.t/PATH -X METHOD -w paths:PATH -w methods:METHOD`. Some routes exist only for POST/PUT.
  - ▸ Mobile-UA crawling exposes mobile-only routes. Legacy JS versions from GitHub/Wayback leak removed endpoints and unrotated keys.
  - ▸ Search pivots: `ssl.cert.subject.CN:`, `http.favicon.hash:`, `http.html:"UA-XXXX"`, `ssl.cert.expired:true` (forgotten hosts), `http.title:"Index of"`, `X-Jenkins`. ⚑ In Shodan a comma in `http.title` acts as OR.
  - ▸ CeWL wordlists from the target's own docs; JS monitoring (JSMon).
- **Outdated/weak:** listicle depth; EyeWitness dated (gowitness / httpx `-ss` lighter).
- **Used in our modes:** passive (Shodan/Censys pivots, legacy JS) · active (method fuzz, mobile UA, CeWL)

### M26. Web Fuzzing crash course + "The Power of Shodan" — Orwa Atyat (+ Ayoub) (2023–26)
Sources: [Intigriti crash course](https://www.intigriti.com/researchers/blog/hacking-tools/web-fuzzing-for-hackers) · [Bugcrowd spotlight](https://www.bugcrowd.com/blog/researcher-spotlight-orwagodfather/)
- **Phases:** subs (crt.sh, amass, SecurityTrails, Shodan) → vhost fuzz → tech-matched content fuzz → 403/param/header fuzz → staging/dev siblings of patched bugs
- **Steal this:**
  - ▸ ★ A 403 is a lead, not a dead end, because protected apps are often weaker than public ones. If a bug was patched on prod, check staging/dev.
  - ▸ Prefix/extension shapes: `/.FUZZ`, `/-FUZZ`, `/~FUZZ`, `/../FUZZ`; `.env .sql .db .md .xml .7z .zip .tar.gz`; IIS `.asmx .ashx .aspx .dll .exe`.
  - ▸ Subdomain shapes around a known label: `admin-FUZZ`, `FUZZ-admin`, `adminFUZZ`, `admin.FUZZ`.
  - ▸ Header fuzzing (`X-Forwarded-For`, `X-Debug`, `X-Original-URL`, `X-HTTP-Method-Override`), watching size *and* timing. Use `-mc all -fs 0` for vhosts/params.
- **Outdated/weak:** fuzzing-centric; ⚑ the ~350 threads suggested can breach program rate limits; the Shodan talk is video-only (not profiled).
- **Used in our modes:** active (403 inventory, label shapes, extension lists) · fast (tech-matched short lists)

### M27. Bug Bounty Masterclass: Reconnaissance — Wiz (2025)
Sources: [wiz.io masterclass](https://www.wiz.io/bug-bounty-masterclass/reconnaissance/overview)
- **Phases:** company → main root → `subfinder -d -o` (`-v` shows the source) → `puredns resolve` → `puredns bruteforce` + `alterx | puredns resolve` → new roots (Crunchbase; `whois` Registrant Org → Whoxy; GitHub internal refs; LinkedIn/press/jobs/CTF/marketing domains) → repeat per root (`| anew resolved.txt`) → `httpx -title -status-code -ip -cname -tech-detect` → `nmap -sV -p- --min-rate 1000`
- **Steal this:**
  - ▸ ★ `alterx | puredns resolve` — the clean modern replacement for altdns/dnsgen.
  - ▸ "403/404 on `/` doesn't mean dead": probe `/admin`, `/api` and `/backup` on such hosts.
  - ▸ Marketing, CTF, event and job-posting domains as root sources.
- **Outdated/weak:** ⚑ "ask an AI for domains" hallucinates, so verify every answer; `nmap -p-` may exceed program rules; no JS/archive phase.
- **Used in our modes:** fast/active (alterx→puredns) · quick/fast (403/404-root jackpot probes) · passive (marketing/job roots)

### M28. Implementing Recon Over Time — sw33tLie (2022)
Sources: [Bugcrowd LevelUp](https://www.bugcrowd.com/resources/levelup/implementing-recon-over-time/)
- **Phases:** target list (bbscope, bounty-targets-data) → bash-chained tools (httpx, dnsx, puredns, ffuf) → schedule (cron/systemd/tmux) → commit text output to a private Git repo → diff commits → triage new → research
- **Steal this:**
  - ▸ ★ Git as the change log: commit outputs every run. History shows what changed and when, with zero extra infrastructure.
  - ▸ Filter diff noise: 429s caused by rate limiting look like changes.
  - ▸ Keep scope synced automatically (bbscope / bounty-targets-data). Use fresh-IP infra: Axiom, Fleex, ShadowClone (Lambda).
- **Outdated/weak:** infrastructure-level; light on discovery technique.
- **Used in our modes:** all (`--prev` diff, noise filter) · monitoring

### M29. Recon-focused hunting — Corben Leo (2023)
Sources: [CTBB Ep.21](https://www.criticalthinkingpodcast.io/episode-21-chill-chat-with-legendary-dod-hacker-corben-leo/) · [lc/gau](https://github.com/lc/gau) · [lc/subjs](https://github.com/lc/subjs)
- **Phases:** broad recon until a host looks interesting → focused recon, one host at a time → read the JS → hack; move on quickly if wordlists come up empty
- **Steal this:**
  - ▸ ★ Fuzz where the app lives, not at `/`. If `/` redirects to `/dashboard`, fuzz `/dashboard/FUZZ`. Brute-force asset dirs (`/js/`, `/css/`, `/static/`) for unlinked bundles (one find was an `.aspx` upload endpoint), and recurse into every hit.
  - ▸ Recognize load balancers and ingress (ELB CNAMEs, Kong/Istio/Envoy headers, "backend not found"). Then vary the Host header and diff responses to find routable internal vhosts (credited to Naffy).
  - ▸ Map domains to IPs: a CDN-fronted host's origin may answer directly, and non-resolving names may still be served by a known IP.
- **Outdated/weak:** intuition-heavy, conversational; no published pipeline.
- **Used in our modes:** active (post-redirect fuzz roots, ingress→vhost diffing, origin checks)

### M30. Infra/TLS-scale recon — Sam Erb (2023)
Sources: [CTBB Ep.48](https://www.criticalthinkingpodcast.io/episode-48-mvh-defcon-black-badge-googler-sam-erb/)
- **Phases:** structured recon folders → diff between runs → JS/webpack endpoint extraction → Discord alerts → manual testing (auth first; max-impact unauth bugs)
- **Steal this:**
  - ▸ ★ Internet-wide TLS cert scanning (he built TLS.bufferover.run). Self-signed dev certs and *exposed origins* drove many of his finds.
  - ▸ Webpack-bundle parsers → new-endpoint alerts → manual test.
  - ▸ Dev/prod shared secrets, and static secrets inside OSS dependencies the target uses (e.g. GHSA-5jw3-3rpx-7p27).
  - ▸ A sorted, hierarchical pDNS index for instant subdomain lookups.
- **Outdated/weak:** public bufferover services gone; self-run internet-wide scanning needs scanning-friendly hosting.
- **Used in our modes:** passive (cloud SNI/cert datasets via `--sni`) · active (TLS SAN harvest) · monitoring (JS diffs)

### M31. Creative Recon: Alternative Techniques — Rhynorater & Rez0 (2025)
Sources: [CTBB Ep.109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/)
- **Phases:** non-linear — alternative pivots layered on standard recon
- **Steal this:**
  - ▸ ★ URLScan reverse references: third-party pages whose HTML/JS *mention* the target. These surface buckets and functions found nowhere else; expect noise on common names.
  - ▸ Chrome [related-website-sets](https://github.com/GoogleChrome/related-website-sets) JSON lists the sites the target formally declares as related.
  - ▸ Docker Hub / cloud-marketplace images: pull them, grep the layers for secrets and target refs, and diff versions.
  - ▸ Custom-NS pivots; API spec and changelog diffs (deterministic, time-bounded leads); quoted-string search (odd cookie names, internal labels) across Google, GitHub and URLScan; developer dotfiles on GitHub.
- **Outdated/weak:** anecdotal; JS monitor paywalled; AI dork agents stall on CAPTCHAs.
- **Used in our modes:** passive (URLScan refs, RWS, Docker Hub, quoted strings) · monitoring (spec diffs)

### M32. Bug Bounty Cheatsheet — m0chan (2019)
Sources: [m0chan blog](http://blog.m0chan.co.uk/2019/12/17/Bug-Bounty-Cheetsheet.html)
- **Phases:** Burp scope regex + VPS → passive subs (subfinder, assetfinder, findomain, FDNS, reverse WHOIS, crt.sh, GitHub, assets-from-spf, wayback/CC hosts) → active (dnsgen→massdns, altdns, all.txt, CNAME cloud check, wfuzz vhost) → ASN (`amass intel -org`, `prips | hakrevdns`) → ports/HTTP → screenshots → S3Scanner on all names → content → JS → params → WAF → loot
- **Steal this:**
  - ▸ ★ Run a short "jackpot" path list across every host first (swagger, graphql, phpinfo, package.json, security.txt), and only then heavy brute force.
  - ▸ Subdomains that resolve to RFC1918 addresses give you an internal naming map and an SSRF/DNS-rebinding aid.
  - ▸ `waybackurls | qsreplace FUZZ` → ffuf mass-converts history into fuzzable requests. ⚑ Once payloads are involved this is L3, not recon.
  - ▸ Unauth-service ports: Elasticsearch 9200, Docker 2375, Kubelet 10250, Odoo 8069, Jenkins `X-Jenkins` + `/script`.
- **Outdated/weak:** unfinished 2019 brain dump; FDNS gone; mixes in exploitation.
- **Used in our modes:** quick/fast/active (jackpot sweep) · all (RFC1918 flag in triage) · service port list excluded (no port scanning by policy)

### M33. Bug Bounty Bootcamp, Ch.5 "Web Hacking Reconnaissance" — Vickie Li (2021)
Sources: [No Starch](https://nostarch.com/bug-bounty-bootcamp) · [ToC PDF](https://nostarch.com/download/samples/BugBounty_TOC.pdf) · [O'Reilly Ch.5](https://www.oreilly.com/library/view/bug-bounty-bootcamp/9781098129088/c05.xhtml)
- **Phases:** manual walkthrough → dorking → scope discovery (WHOIS/reverse WHOIS → IPs → certs → subs → services → dir brute → spidering → third-party hosting → GitHub) → other OSINT (jobs, employees, forums) → tech fingerprinting → your own recon scripts (dated output, getopts, jq master report, cron) → recon APIs
- **Steal this:**
  - ▸ ★ Walk through the app manually as a user before any tooling.
  - ▸ Build your own script stepwise: date-stamped output, tool flags, a jq master report, cron.
  - ▸ Job postings and employee OSINT reveal the tech stack and internal names.
- **Outdated/weak:** beginner level; Sublist3r-era tools; little on resolvers/perms/JS at scale (verified via the ToC only).
- **Used in our modes:** passive (job-post tech inference) · all (dated master report)

### M34. Methodology Notes / API recon — InsiderPhD (Katie Paxton-Fear) (2020–23)
Sources: [talk-notes gist](https://gist.github.com/ayadim/ef6aec09b7ab2b6712331d7f6dd6dae8) · [video](https://www.youtube.com/watch?v=5oUNvWwKPtI) · [Intigriti profile](https://www.intigriti.com/researchers/blog/hacker-spotlight/meet-the-hacker-katie-paxton-fear)
- **Phases:** click every feature through the proxy → classify endpoints by bug-shape → public + custom wordlists → fuzz API endpoints (ffuf, Intruder) → test
- **Steal this:**
  - ▸ ★ Endpoint → bug-class tagging during recon: IDs → IDOR, reflected input → XSS, multi-step flows → logic, large JSON → data exposure.
  - ▸ API recon via docs and versioning: old `/v1/` siblings of `/v2/`, doc-derived wordlists.
  - ▸ "A reason for every tool" — no blind tool runs.
- **Outdated/weak:** app-first; almost no infrastructure or asset discovery.
- **Used in our modes:** all (bug-class tags on URLs/params in triage) · fast/active (version siblings)

**M35. OWASP Amass intel → enum model — Jeff Foley / OWASP (2018–26)** → merged into **F4**.

### M36. waymore + xnLinkFinder + GAP — xnl-h4ck3r (2022–26)
Sources: [waymore](https://github.com/xnl-h4ck3r/waymore) · [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder) · [GAP-Burp-Extension](https://github.com/xnl-h4ck3r/GAP-Burp-Extension)
- **Phases:** archives (Wayback, Common Crawl, OTX, URLScan, VirusTotal, GhostArchive, Intelligence X) → download archived responses → xnLinkFinder over the response dir → trufflehog/gf over the same dir → GAP in Burp for live traffic → wordlists + params
- **Steal this:**
  - ▸ ★ Download archived *responses*, not just URLs (`waymore -i target.com -mode B`). Old JS/HTML bodies carry endpoints, params and comments for code that is no longer deployed.
  - ▸ Corpus extraction: `xnLinkFinder -i results/target.com -sp https://www.target.com -sf target.com -o out.txt` (also emits a param wordlist).
  - ▸ Rate-aware archive filters: `-fc`, `-ft`, `-mc`, `-ko` (keyword-only), `-from/-to`, `-ci` capture interval.
- **Outdated/weak:** slow and disk-heavy on large targets; Intelligence X needs a paid tier.
- **Used in our modes:** passive (archived responses → secrets/endpoints) · quick (`-mode U` URLs only) · active

### M37. KingOfBugBountyTips one-liners — OFJAAAH (2020–24) [recall]
Sources: [KingOfBugbounty/KingOfBugBountyTips](https://github.com/KingOfBugbounty/KingOfBugBountyTips)
- **Phases:** one-liner chains — subdomains (free endpoints) → httpx → gau/waybackurls → gf/qsreplace → nuclei/dalfox/airixss
- **Steal this:**
  - ▸ ★ Query crt.sh's public Postgres directly (`psql -h crt.sh -p 5432 -U guest certwatch`). On big orgs it is faster and more reliable than the JSON endpoint.
  - ▸ Chaos / bounty-targets dumps to bulk-load in-scope assets for all programs.
  - ▸ Shodan CLI cert pivot: `shodan search 'ssl.cert.subject.CN:"target.com"' --fields ip_str` → httpx.
- **Outdated/weak:** ⚑ unvetted XSS/SSRF spraying one-liners with no scope controls (L3, never recon); many referenced free APIs dead (bufferover, riddler, sonar, recon.dev). README fetch failed this session.
- **Used in our modes:** quick/passive (crt.sh Postgres fallback) · passive (Shodan cert pivot)

**M38. Osmedeus workflow-engine recon — j3ssie (2019–26)** → merged into **F2**.

### M39. Curated recon notes & writeup patterns — PentesterLand (Mariem) (2018–23)
Sources: [recon resources](https://pentester.land/blog/recon-resources) · [subdomains cheatsheet](https://pentester.land/blog/subdomains-enumeration-cheatsheet) · [writeups list](https://pentester.land/writeups/)
- **Phases:** meta-source — a cross-section of hunters' recon steps and of the recon-originated bug patterns visible in writeups
- **Steal this:**
  - ▸ ★ Auto-check the payoff list that keeps recurring in writeups: takeover (dangling CNAME/NS), exposed `.git`/backups, unauthenticated Jenkins/Kibana/Grafana/Elastic, open S3/GCS/Azure blobs, Swagger/GraphQL consoles on forgotten API hosts, `/actuator/env`, `/server-status`, staging copies lacking prod fixes, secrets in live or archived JS, leaked GitHub keys.
  - ▸ Normalize talks into comparable, greppable notes. This compendium's format is the same idea.
  - ▸ The subdomain cheatsheet works as a canonical command set.
- **Outdated/weak:** mostly 2017–22 era; some referenced sources dead.
- **Used in our modes:** quick/fast/active (jackpot list, nuclei exposure tags) · all (triage)

---

## Part 2 — Frameworks, pipelines & standards (F1–F33)

### F1. reconFTW — six2dez (2020–26) · merged with M13
Sources: [six2dez/reconftw](https://github.com/six2dez/reconftw) · [reconftw.cfg](https://raw.githubusercontent.com/six2dez/reconftw/main/reconftw.cfg) · [modes.sh](https://raw.githubusercontent.com/six2dez/reconftw/main/modules/modes.sh) · [subdomains.sh](https://raw.githubusercontent.com/six2dez/reconftw/main/modules/subdomains.sh)
- **Phases:** OSINT (whois, emails, dorks, GitHub repos/leaks/Actions, metadata, API leaks, cloud_enum, SPF/DMARC) → `subdomains_full` (asnmap → subfinder ∥ crt → puredns resolve → brute → gotator ×2 → regulator → subwiz → NOERROR ∥ `dnsx -recon` ∥ SRV ∥ PTR → tlsx ∥ analytics ∥ NS-delegation AXFR → recursive passive `dsieve -f 3 -top 10` → recursive brute → scraping) → takeover/S3 → webprobe → screenshots/CDN/ports/favicon/TLS pivots/vhosts → web analysis (WAF, nuclei, GraphQL, fuzz, IIS shortnames, swagger, URLs, JS). Modes: `-r` recon · `-s` subs · `-p` passive · `-a` all · `-w` web · `-n` OSINT · `-z` zen · `--deep`
- **Steal this:**
  - ▸ ★ Size gates: perms on the full list if `DEEP` or subs ≤ `DEEP_LIMIT=500`, on unresolved names only if ≤ `DEEP_LIMIT2=1500`, else **skipped**; recursive brute + scraping only if ≤ 500; `DEEP_RECURSIVE_PASSIVE=10`, `KATANA_HEADLESS_SMART_LIMIT=15`, `FUZZ_RECURSION_DEPTH=2`.
  - ▸ ★ Wildcard rigor: `PUREDNS_WILDCARDTEST_LIMIT=30`, `PUREDNS_WILDCARDBATCH_LIMIT=1500000`, trusted limit 400 / public 5000. Deep filter: resolve a random 12-char label under each parent on trusted resolvers and drop that parent's children if it resolves (≤ 5 iterations).
  - ▸ NOERROR discovery (dnsx): names that return NOERROR with no A record expose empty non-terminals to brute deeper. jsluice + sourcemapper for JS; smap (InternetDB) before any naabu.
  - ▸ `--quick-rescan` (skip web analysis with 0 new subs/webs), `--incremental`, `--adaptive-rate` (10–500, ×0.5 backoff, ×1.2 increase); `FFUF_FLAGS=" -mc all -fc 404 -ac -sf -noninteractive -of json"`, `GOTATOR_FLAGS=" -depth 1 -numbers 3 -mindup -adv -md"`.
- **Outdated/weak:** huge dependency surface, long runtimes, unprioritized output; ⚑ `-p` is semi-passive (L1: puredns, dnsx, SRV; maybe tlsx on 443); ⚑ `HTTPX_RATELIMIT=150`, `NUCLEI_RATELIMIT=150`, `FFUF_RATELIMIT=0` (unlimited) break program budgets; `-a` runs sqlmap/commix/smuggling (L3).
- **Used in our modes:** all four — `-z` → fast, `-r --deep` → active, `-p` → passive (tightened); size gates, wildcard logic and resolver handling copied

### F2. Osmedeus — j3ssie (2019–26) · merged with M38
Sources: [j3ssie/osmedeus](https://github.com/j3ssie/osmedeus) · [osmedeus-workflow](https://github.com/osmedeus/osmedeus-workflow) · [docs](https://docs.osmedeus.org)
- **Phases:** flows `fast`, `general`, `domain-lite/standard/extensive`, `cidr`, `url`, `web-analysis`, `repo`: `enum-subdomain` → `probe-dns` → `recon-http-fp` → ∥ (screenshot, spider, archive, ipspace, vuln, content) → `probe-port`. YAML step types (bash, parallel, foreach, remote-bash, http, llm, agent); Redis master/worker; cron/file-watch triggers; `-x`/`-X` exclusions; `--dry-run`
- **Steal this:**
  - ▸ ★ httpx fingerprint set: `-timeout 15 -no-fallback -json -title -favicon -hash sha256 -jarm -tech-detect -status-code -cdn -tls-grab -ztls -vhost -follow-host-redirects -include-chain`. Dedupe on `host,status,body_sha256` to get the "interesting" list.
  - ▸ ★ Wildcard guards: skip brute/perms when the target is a wildcard; perms only if subs ≤ `permLimit=8000`; if the HTTP list exceeds `wildcardLimit=100000`, delete it and re-probe only hosts containing the target.
  - ▸ ⚑ Public resolvers "often return root-server referrals that appear as false A records", so trusted re-validation (`dnsx -r trusted`) is mandatory.
  - ▸ DAG: sequential until http-fp, then everything in parallel. Threads scale as `threads × multiplier`.
- **Outdated/weak:** heavy, opinionated, opaque defaults; no passive/active split (every flow touches the target); run diffing still on roadmap; v4 `--tactic gently|default|aggressive` values undocumented.
- **Used in our modes:** quick (`fast` flow shape) · fast/active (httpx flags, body-hash dedupe, wildcard guards, DAG)

### F3. BBOT — Black Lantern Security (Stable docs, 2026)
Sources: [blacklanternsecurity/bbot](https://github.com/blacklanternsecurity/bbot) · [scanning docs](https://www.blacklanternsecurity.com/bbot/Stable/scanning/) · [presets list](https://www.blacklanternsecurity.com/bbot/Stable/scanning/presets_list/) · [PyPI](https://pypi.org/project/bbot/)
- **Phases:** recursive event engine: every event (DNS_NAME, IP, URL, FINDING…) feeds all consuming modules until quiescence. Presets: `subdomain-enum`, `spider`(-heavy), `web`/`web-heavy`, `kitchen-sink`, `fast`, `webbrute`, `nuclei-budget`, `baddns`(-heavy), `virtualhost`(-heavy), `paramminer`
- **Steal this:**
  - ▸ ★ Flag taxonomy: `passive` ("never connects to target systems") / `active` / `safe` / `loud` / `invasive`. Select with `-f` (enable), `-rf` (require), `-ef` (exclude).
  - ▸ ★ Scope distance: in-scope = 0, each hop +1. `asn` reaches distance 1 and DNS resolution reaches 2. `report_distance` is 0; `--strict-scope` excludes children.
  - ▸ Spider budget triplet: `spider_distance 2 / spider_depth 4 / links_per_page 25` (heavy: 4/6/50); blacklist logout URLs. Wildcards: `dns.wildcard_tests 10`, collapsed to `_wildcard.<parent>`.
  - ▸ The `fast` preset is a model for quick: `scope.strict`, `dns.minimal`, `speculate.essential_only`, and no excavate.
- **Outdated/weak:** ⚑ BBOT core still resolves DNS even under `-rf passive` (L1, not L0); 1.x/2.x flags `aggressive`/`deadly`/`web-basic`/`web-thorough` renamed; module lists vary by version.
- **Used in our modes:** all (contact taxonomy, scope distance, new hosts re-enter) · active (spider triplet, baddns-heavy, virtualhost-heavy)

### F4. OWASP Amass — Jeff Foley / OWASP (2018–26) · merged with M35
Sources: [owasp-amass/amass](https://github.com/owasp-amass/amass) · [user guide](https://github.com/owasp-amass/amass/blob/master/doc/user_guide.md) · [v5.0.0 release](https://newreleases.io/project/github/owasp-amass/amass/release/v5.0.0)
- **Phases:** `intel -org` (AS descriptions) → `intel -asn` → `intel -cidr <range> -p 80,443` (cert names on ranges) → `intel -whois -d` (reverse WHOIS) → `enum`: data sources → DNS validation → `-brute`/`-alts` → recursion (`-min-for-recursive`, `-max-depth`) → `-active` (TLS certs on `-p`, AXFR, NSEC walk, crawl) → graph DB
- **Steal this:**
  - ▸ ★ Active cert grabbing on IP ranges (`intel -cidr -p`) finds roots that passive sources never saw.
  - ▸ An org → ASN → CIDR → cert → root pipeline in one tool, with 80+ sources configured via `config.yaml` (`-list`, `-include`/`-exclude`).
  - ▸ Resolver controls: `-r/-rf` untrusted, `-tr/-trf` trusted, `-dns-qps` total, `-rqps`/`-trqps` per resolver. `-timeout` (minutes) is the time box.
  - ▸ The graph of findings (CNAME → provider, IP → ASN) is queryable.
- **Outdated/weak:** slow (PD: 227 names in 23 min); ⚑ `-passive` = "blindly accept" source data with no DNS validation; ⚑ v5 removed `intel`, made enum passive by default, deprecated `-passive`, and moved to `engine`/`subs`/`assoc`/`viz`/`track` on the Open Asset Model — check `amass <cmd> -h` per build; v4's storage change broke old scripts.
- **Used in our modes:** passive (horizontal intel, extra source) · active (`-cidr -p 443` cert grab only; other ports excluded by policy) · skipped in quick/fast (too slow)

### F5. reNgine / reNgine-ng — yogeshojha / Security-Tools-Alliance (fixtures, 2026)
Sources: [yogeshojha/rengine](https://github.com/yogeshojha/rengine) (`web/fixtures/default_scan_engines.yaml`) · [rengine-ng](https://github.com/Security-Tools-Alliance/rengine-ng)
- **Phases:** `subdomain_discovery` → `http_crawl` → `port_scan` → `osint` → `dir_file_fuzz` → `fetch_url` → `vulnerability_scan` → `waf_detection` → `screenshot`; an engine is a named YAML file (Full, Subdomain, OSINT, Vuln, Port, Recommended)
- **Steal this:**
  - ▸ ★ Engine-as-YAML: a mode is a named config, not code. "Recommended" (no dir fuzz, no crawl) is a ready fast-active template.
  - ▸ Endpoint dedupe on `content_length, page_title`; skip png/jpg/gif/mp4/mp3 in URL fetch; 12 gf patterns.
  - ▸ 14 dork categories (login_pages, admin_panels, dashboard_pages, config_files, exposed_documents, git_exposed …) with `documents_limit 50`.
  - ▸ Fuzz defaults: `dicc` list, 21 extensions (php, aspx, env, bak, sql, json, yml, git, log, conf…), match `200,204`, `recursive_level 2`, auto-calibration, `follow_redirect false`, ports `top-100`.
- **Outdated/weak:** no formal passive/active split; ⚑ `rate_limit 150` defaults; Sublist3r still in tool list.
- **Used in our modes:** fast (Recommended shape) · passive (dork categories) · active (fuzz defaults, endpoint dedupe)

### F6. Sn1per — 1N3 / Sn1perSecurity (README, 2026)
Sources: [1N3/Sn1per](https://github.com/1N3/Sn1per)
- **Phases:** modes `normal` · `stealth` ("quick, mostly non-intrusive") · `flyover` (fast, shallow, many hosts) · `airstrike` · `nuke` (full audit incl. brute) · `discover` (CIDR sweep) · `port`/`fullportonly` · `web`/`webscan`/`vulnscan` · `mass*`; `-o` OSINT and `-re` recon modifiers
- **Steal this:**
  - ▸ ★ Flyover (breadth-first, shallow, many hosts) is the shape of quick mode.
  - ▸ Make a named low-noise tier (`stealth`) explicit rather than implied.
- **Outdated/weak:** network-pentest oriented; no strict passive mode; `nuke` brute force and OpenVAS are L3 and OOS for most programs.
- **Used in our modes:** quick (flyover shape)

### F7. Ars0n Framework v2 — rs0n (2024–25) · merged with M20
Sources: [R-s0n/ars0n-framework-v2](https://github.com/R-s0n/ars0n-framework-v2)
- **Phases:** **Company** (ASN/ranges via Amass Intel, Metabigor → port-scan ranges for on-prem web → roots without keys (dorks, CT, reverse WHOIS) → roots with keys (SecurityTrails, GitHub, Shodan, Censys) → consolidate → auto-created Wildcard targets → cloud-asset DNS) → **Wildcard** (Amass enum → scrape (Assetfinder, GAU, CTL, Subfinder…) → **consolidate + live check R1** → CeWL wordlist + ShuffleDNS → **R2** → GoSpider + Subdomainizer → **R3** → ROI decision) → **URL** (manual modules, planned)
- **Steal this:**
  - ▸ ★ ROI score: 404 on root +50 · expired/self-signed/misconfigured TLS +25 each · missing CSP +10 · caching headers + dynamic content +10 · known-vulnerable tech +3 each · endpoints found +1..+3 each. Hosts scoring > 100 get manual focus.
  - ▸ Consolidate and probe after every discovery round (three rounds), so later stages only see validated data.
  - ▸ A CeWL target-language wordlist for DNS brute force.
  - ▸ "Help Me Learn" teaching notes on every step.
- **Outdated/weak:** weights are heuristic, not validated; heavy Docker stack; URL workflow incomplete; still ships Sublist3r.
- **Used in our modes:** all (ROI-style score + reasons in `triage.py`) · fast/active (consolidate-and-probe rounds, CeWL brute)

### F8. Ax / Axiom — attacksurge (formerly pry0cc) (README, 2026)
Sources: [attacksurge/ax](https://github.com/attacksurge/ax) · [pry0cc/axiom](https://github.com/pry0cc/axiom)
- **Phases:** `ax configure` → `ax build` (Packer image) → `ax fleet <prefix> -i N` → `ax scan input -m <module> -o out` → teardown. Providers: DO, IBM, Linode, Azure, AWS, Hetzner, GCP, Scaleway, Exoscale
- **Steal this:**
  - ▸ ★ ⚑ A fleet spreads source IPs, which helps against resolver and WAF per-IP limits. Program RPS limits apply to *you*, though: total rate = per-node rate × N.
  - ▸ Input is split by lines across nodes and the outputs merged. One-shot modules handle tools that need the whole input. For DNS brute, split the *wordlist* instead [recall].
  - ▸ reconFTW `-v` uses `axiom-scan puredns-resolve/puredns-single`, fleet 10, eu-central.
- **Outdated/weak:** cost and ops overhead; distribution internals thinly documented [recall].
- **Used in our modes:** active (optional fleet for DNS brute/resolve only — never to raise the HTTP budget; port scanning is excluded by policy)

### F9. Trickest Inventory + resolvers — Trickest (2023–26)
Sources: [Inventory 3.0 blog](https://www.trickest.com/blog/attack-surface-management-of-public-bug-bounty-programs/) · [trickest/inventory](https://github.com/trickest/inventory) · [trickest/resolvers](https://github.com/trickest/resolvers)
- **Phases:** targets (bounty-targets-data + Chaos, normalized) → per-program workers → passive (subfinder, vita, findomain + mksub/puredns) → active wordlist (mksub per root; dsieve per-level environments + `level2.txt`) → permutations (per-level env words → alterx → puredns) → diff vs `hostnames.txt` (anew) → reports (dnsx `dns-report.csv`, httpx `server-report.csv`)
- **Steal this:**
  - ▸ ★ Level-aware environment words: learn `dev`/`stg` *at level 2* from the target's own names (dsieve), then permute per level.
  - ▸ Resolver pipeline: 10 public sources → dedupe/chunk → parallel dnsvalidator → a second dnsvalidator pass to remove false positives → APNIC org/country tags → `resolvers.txt` / `resolvers-extended.txt` / `resolvers-trusted.txt`. Refresh every ≤ 7 days.
  - ▸ anew diff over a persistent hostname inventory.
- **Outdated/weak:** platform-bound; public-program focus. See M16.
- **Used in our modes:** fast/active (resolver lists, level-aware perms) · all (diff)

### F10. ProjectDiscovery open-source stack — ProjectDiscovery (docs, 2026)
Sources: [github.com/projectdiscovery](https://github.com/projectdiscovery) · [docs](https://docs.projectdiscovery.io/opensource) · [Chaos](https://chaos.projectdiscovery.io)
- **Phases:** asnmap ∥ uncover → subfinder + chaos → alterx → dnsx → tlsx → cdncheck → naabu → httpx → katana → nuclei → notify
- **Steal this:**
  - ▸ ★ ⚑ Override these defaults from the program budget: httpx/katana/nuclei `-rl 150`, dnsx `-rl -1` (unlimited), naabu `-rate 1000` pps.
  - ▸ The passive set is subfinder, chaos, uncover, asnmap and `naabu -passive` (Shodan InternetDB, no packets). dnsx is L1. Everything else is L2.
  - ▸ Knobs: dnsx `-wt 5` / `-rcode noerror` / `-recon`; alterx `-enrich -limit -estimate -exclude tried.txt`; tlsx `-san -cn -expired -self-signed -mismatched`; naabu `-exclude-cdn -verify`; katana `-fs rdn -jc -kf` (⚑ never `-aff`); nuclei `-as`, `-etags`, `-mhe`, `-execution-order tiered`.
  - ▸ subfinder `-max-time` (minutes) is the passive time box; `-oJ` keeps provenance.
- **Outdated/weak:** asnmap and some features need a PDCP key; defaults are aggressive for BB.
- **Used in our modes:** all four — the backbone toolchain

### F11. SpiderFoot — smicallef (README, 2026)
Sources: [smicallef/spiderfoot](https://github.com/smicallef/spiderfoot)
- **Phases:** 200+ publish/subscribe modules (each output feeds others) → YAML correlation engine (37 rules). Use cases: Passive · Footprint · Investigate · All
- **Steal this:**
  - ▸ ★ Correlation rules over collected events (e.g. "dev host + expired cert + exposed admin") turn recon data straight into triage findings.
  - ▸ Use case → module-set selection mirrors our modes. Module flags: `apikey`, `slow`, `invasive`, `tool`, `errorprone` [recall].
- **Outdated/weak:** "All" can take a very long time; use-case text via secondary sources; port scanner/DNS brute/spider are internal active modules [recall].
- **Used in our modes:** all (correlation-style triage) · passive (Passive use-case discipline)

### F12. recon-ng — lanmaster53 (wiki) [recall]
Sources: [recon-ng wiki](https://github.com/lanmaster53/recon-ng/wiki)
- **Phases:** per-engagement workspace → marketplace modules (`recon`, `discovery`, `exploitation`, `import`, `reporting`) → typed tables (`domains, companies, netblocks, hosts, ports, contacts, credentials, leaks, repositories, vulnerabilities…`) → reporting
- **Steal this:**
  - ▸ ★ Typed I/O graph encoded in the module name, `recon/<input>-<output>/<name>`. Examples: `recon/domains-hosts/certificate_transparency`, `recon/netblocks-hosts/reverse_resolve`, `recon/companies-domains/…`. You can see which stages a new artifact type unlocks.
  - ▸ Per-engagement workspaces; API keys in `~/.recon-ng/keys.db`.
- **Outdated/weak:** console-driven; manual dependency installs; module freshness varies.
- **Used in our modes:** all (stage I/O contracts: roots → subs → resolved → live → urls → findings)

### F13. theHarvester — laramies (README, 2026)
Sources: [laramies/theHarvester](https://github.com/laramies/theHarvester)
- **Phases:** **P0** third-party sources (63; 40 keyed: crtsh, certspotter, commoncrawl, waybackarchive, urlscan, otx, virustotal, securityTrails, censys, shodan, github-code, …) → **P1** DNS queries (`-r` resolve, `-c` brute, `-n` reverse) → **P2** target contact (HTTP, TLS, screenshots, takeover, vhosts, ports)
- **Steal this:**
  - ▸ ★ The P0/P1/P2 contact classes match our L0/L1/L2. `-b all` runs P0 only.
  - ▸ ⚑ P0 still leaks: "the target is not contacted directly, but the selected providers still receive the target string".
  - ▸ Capability selectors `-b subdomains|emails|ips|asns|urls|people|breaches` make it the email/people collector for full passive.
- **Outdated/weak:** some sources flaky or paid; breach lookups are counts-only in BB (never use creds).
- **Used in our modes:** passive (emails, people, naming convention) · all (contact vocabulary)

### F14. AutoRecon — Tib3rius (README, 2026)
Sources: [Tib3rius/AutoRecon](https://github.com/Tib3rius/AutoRecon)
- **Phases:** port scans → each discovered service triggers matching service plugins (HTTP → feroxbuster, curl, …) → per-target reports
- **Steal this:**
  - ▸ ★ Service-triggered enumeration: IIS → shortscan; GraphQL → introspection check; Jenkins → jenkins nuclei tags; TLS port → tlsx SAN.
  - ▸ Global concurrency caps: `--max-scans 50`, `--max-port-scans 10` (~20%), `--heartbeat 60`, per-target timeouts. Tag selection uses `+` for AND, `,` for OR, and `--exclude-tags`.
- **Outdated/weak:** OSCP/network-oriented; `-T4` nmap default too loud for BB.
- **Used in our modes:** active (service-triggered checks on web services httpx finds on 80/443, concurrency caps; the port-scan front end is excluded by policy)

### F15. ReconNess — ReconNess project (repo, 2026)
Sources: [reconness/reconness](https://github.com/reconness/reconness) · [reconness-agents](https://github.com/reconness/reconness-agents)
- **Phases:** continuous-recon .NET app; 34 agents (subdomain, directory, scanning, screenshots), each wrapping a tool + parser, run on a schedule or on events
- **Steal this:**
  - ▸ ★ Conditional triggers per asset: skip if run before, only if alive, only if HTTP is open, include/exclude by label or regex [recall].
  - ▸ Each user-added agent is a tool + output-parser pair.
- **Outdated/weak:** docs site defunct; agents aging (Sublist3r, Knockpy).
- **Used in our modes:** all (stage skip/resume, only-live gating) · monitoring

### F16. Findomain (monitoring) — Findomain (README, 2026)
Sources: [Findomain/Findomain](https://github.com/Findomain/Findomain)
- **Phases:** 55 passive sources via JSON APIs (paginated) → `--import-subdomains` (subfinder/amass) → resolve (> 60 q/s) → optional ports/screenshots/brute → DB diffs → Discord/Slack/Telegram
- **Steal this:**
  - ▸ ★ Global time budgets: `--source-timeout 30` s per source, `--source-budget 300` s for the whole search, `--archive-budget 20` s. A typical run takes ~20 s.
  - ▸ DB-backed diffs pushed to webhooks.
- **Outdated/weak:** fewer sources than `subfinder -all`; monitoring needs a DB.
- **Used in our modes:** quick (time-boxed passive) · monitoring

### F17. OneForAll — shmilylty (README, 2026)
Sources: [shmilylty/OneForAll](https://github.com/shmilylty/OneForAll)
- **Phases:** certificates (censys, certspotter, crtsh, entrust, google) → general checks (axfr, cdx, cert, CSP, robots, sitemap, NSEC) → archives → 24 datasets → DNS (SRV/MX/NS/SOA/TXT) → search engines → massdns brute → takeover → dedupe → resolve → probe → export
- **Steal this:**
  - ▸ ★ CSP-header host extraction and DNSSEC NSEC walking are cheap, high-yield sources that most pipelines miss.
  - ▸ An automatic wildcard-detection flowchart (`docs/wildcard_judgment.png`).
- **Outdated/weak:** ⚑ `--port` defaults to 80 only; China-centric sources; heavy Python deps.
- **Used in our modes:** active (live CSP, NSEC) · passive (CSP from archived responses)

### F18. puredns — d3mondev (README, 2026)
Sources: [d3mondev/puredns](https://github.com/d3mondev/puredns)
- **Phases:** mass-resolve via massdns on public resolvers → wildcard detection, using the step-1 output as a cache → validation on trusted resolvers (slower)
- **Steal this:**
  - ▸ ★ The reference active-DNS algorithm for every active mode: public → wildcard → trusted.
  - ▸ ⚑ Defaults to change: `--wildcard-tests` 3 ("very low") → 30; `--wildcard-batch` all-in-one → 1.5M; trusted resolvers default to 8.8.8.8/8.8.4.4, so set `--rate-limit-trusted`.
  - ▸ Recommended brute list: jhaddix `all.txt`. ⚑ `--skip-wildcard` / `--skip-validation` exist; never use them in our modes.
- **Outdated/weak:** needs massdns + a good resolver list; no permutation logic of its own.
- **Used in our modes:** quick (resolve) · fast/active (resolve + brute + perm resolution)

### F19. PD Cloud / nuclei-based continuous recon — ProjectDiscovery (2024–26)
Sources: [PDCP assets](https://docs.projectdiscovery.io/cloud/assets/overview) · [PDCP 0.8.8](https://projectdiscovery.io/blog/pdcp-0-8-8) · [one-shot recon](https://projectdiscovery.io/blog/building-one-shot-recon)
- **Phases:** seeds (≤ 50 roots / 50k hosts) → indexed passive → active enumeration (brute + perms, on by default since 0.8.8) → wildcard filtering in both passive and active (default on) → ports (Pro: top 1000; Enterprise: full) → httpx → scheduled nuclei
- **Steal this:**
  - ▸ ★ Monitoring cost = O(changes): new assets get all templates; old assets get *new* templates only (`nuclei -nt`).
  - ▸ DIY equivalent: cron → `subfinder | anew` → dnsx → httpx → nuclei → notify.
  - ▸ Wildcard-filter passive results too, not just brute output.
- **Outdated/weak:** commercial tiers; details from search excerpts only.
- **Used in our modes:** monitoring / `--prev` · passive (wildcard-filter resolved passive names)

### F20. Shodan (Monitor / InternetDB / search) — Shodan (2026) [recall]
Sources: [shodan.io](https://www.shodan.io) · [InternetDB](https://internetdb.shodan.io) · [help](https://help.shodan.io)
- **Phases:** passive port/banner layer → pivot queries → Monitor on owned ranges
- **Steal this:**
  - ▸ ★ InternetDB gives free per-IP ports and tags with zero packets to the target. `naabu -passive`, smap and reconFTW `PORTSCAN_PASSIVE` all use it.
  - ▸ Pivots: `ssl.cert.subject.cn:"target.com"`, `ssl:"Target Inc"`, `org:"Target"`, `hostname:target.com`, `http.favicon.hash:<mmh3>`, `http.html:"© Target"`, `net:<cidr>`.
  - ▸ Origin-IP discovery: look for non-CDN IPs that serve the target's cert or favicon.
- **Outdated/weak:** data staleness; paid tiers for volume; ⚑ never trigger on-demand scans of a target from a third party.
- **Used in our modes:** passive (port-scan substitute, pivots) · active (origin candidates)

### F21. Assetnote → Searchlight Cyber Exposure — Assetnote / Searchlight Cyber (2025)
Sources: [slcyber.io/assetnote](https://www.slcyber.io/assetnote) · [wordlists.assetnote.io](https://wordlists.assetnote.io/) · [acquisition release](https://www.businesswire.com/news/home/20250129424352/en/)
- **Phases:** single seed domain → continuous discovery → exposure checks (vendor claims hourly) → programmatic validation of every finding → alert
- **Steal this:**
  - ▸ ★ Validate before you report: the exposure engine verifies each finding before it alerts.
  - ▸ Monthly wordlists (28th), used in tiers: fast = a short top-N slice of the DNS list · deep = the full `best-dns-wordlist` · content = `httparchive_*` per technology · APIs = `.kite` + `swagger-wordlist.txt`; also `2m-subdomains.txt` [recall for names/sizes].
- **Outdated/weak:** commercial, priced by monitored assets. See M21.
- **Used in our modes:** fast/active (wordlist tiers) · all (validate-before-report)

### F22. Detectify Surface Monitoring — Detectify (docs, 2026)
Sources: [how it works](https://docs.detectify.com/attack-surface-management/how-it-works) · [discovery](https://docs.detectify.com/attack-surface-management/discovery)
- **Phases:** seeds (roots / IPv4 CIDRs, ownership-verified) → CT (continuous) + DNS (records, CNAME chains, MX/NS) + brute force with learned patterns → heuristic wildcard filter → Wappalyzer fingerprint → payload-based tests → subdomain recheck every ~72 h
- **Steal this:**
  - ▸ ★ Cadence: takeover every 8 h · GCP-bucket takeover every 8 h · TLS every 24 h · certificate every 24 h · web vulns every 4 d.
  - ▸ Auto-close rules: web issues after 2 clean cycles or 10 d; TLS after 7 d; takeover after 33 h.
  - ▸ Run takeover checks in *every* run: they are cheap and decay fast.
- **Outdated/weak:** commercial; brute-force wordlist not public.
- **Used in our modes:** all (takeover every run) · monitoring (cadence)

### F23. Censys ASM — Censys (docs, 2026)
Sources: [seed your attack surface](https://docs.censys.com/docs/asm-seed-your-attack-surface) · [find seeds](https://docs.censys.com/docs/asm-use-censys-to-find-seeds) · [investigate](https://docs.censys.com/docs/asm-understand-investigate-attack-surface)
- **Phases:** seeds (domains, IPs, CIDRs, ASNs) → registration-record pivots (registrant org, emails, email domains) → discovery paths → attribution when an org-owned cert is presented in a Censys TLS handshake → nightly seed refresh
- **Steal this:**
  - ▸ ★ ⚑ Never auto-pivot on shared or multi-tenant certs. Certs whose names are not all org-owned are marked *unknown* and not used for further pivots, which stops attribution drift.
  - ▸ Every root or asset carries a **discovery path + confidence**.
  - ▸ Subsidiaries come only from org-name selection, so scope them explicitly.
- **Outdated/weak:** commercial; verified via search excerpts only.
- **Used in our modes:** passive/active (horizontal output format, human scope confirmation)

### F24. Censys Search / FOFA / ZoomEye — internet-scan datasets used generically (2026)
Sources: [projectdiscovery/uncover](https://github.com/projectdiscovery/uncover) · (Shodan in F20)
- **Phases:** same "passive port-scan substitute" role as Shodan, queried directly or fanned out through `uncover`
- **Steal this:**
  - ▸ ★ Censys fields `services.tls.certificates.leaf_data.subject.common_name` and `autonomous_system.name` give cert-name and org pivots with zero target contact.
  - ▸ FOFA `icon_hash` for favicon pivots. `uncover` sends one query to Shodan/Censys/FOFA/Hunter/Quake/ZoomEye/Netlas/CriminalIP/PublicWWW.
- **Outdated/weak:** overlaps F20; query syntax differs per engine; quotas.
- **Used in our modes:** passive (pivots, banners) · active (origin candidates)

**F25. The Bug Hunter's Methodology v4 — Recon edition (Jason Haddix)** → merged into **M2**.

**F26. HackTricks — External Recon Methodology (Carlos Polop)** → merged into **M15**.

### F27. OWASP WSTG v4.2 — Information Gathering — OWASP (2020)
Sources: [WSTG v4.2 Information Gathering](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/01-Information_Gathering/)
- **Phases:** INFO-01 search-engine leakage → 02 web-server fingerprint → 03 metafiles → 04 enumerate apps on the webserver → 05 page-content leakage → 06 entry points → 07 execution paths → 08 framework fingerprint → 09 (merged into 08) → 10 architecture map
- **Steal this:**
  - ▸ ★ INFO-04 names three ways an app hides on an IP: a **different base URL, a non-standard port, or a virtual host**. Use them as the checklist for "did we find every app on this IP?"
  - ▸ INFO-10 architecture map, which feeds later cache-poisoning and smuggling work: firewall (filtered vs RST), reverse proxy/WAF (404 vs attack-request diff, TRACE), proxy cache (timing), load balancer (Date drift, `BIGipServer` cookie), app server (JSESSIONID).
  - ▸ INFO-03 metafiles: robots.txt, sitemap.xml, security.txt, humans.txt, `.well-known/*`, META tags.
- **Outdated/weak:** ⚑ INFO-09 is a stub in v4.2 ("merged into Fingerprint Web Application Framework"); INFO-04's full-range `nmap -p0-65535` needs program approval.
- **Used in our modes:** all (coverage map in Part 8) · quick/fast ≥ INFO-01/02/03/08 · active = all

### F28. PTES — Intelligence Gathering — PTES team (as of 2026)
Sources: [pentest-standard.org](http://www.pentest-standard.org/index.php/Intelligence_Gathering) · [readthedocs mirror](https://pentest-standard.readthedocs.io/en/latest/intelligence_gathering.html)
- **Phases:** target selection (scope, RoE, time, end goal) → corporate OSINT (physical, logical, electronic, infrastructure, financial) → individual OSINT → covert gathering → external footprinting (passive / active) → internal footprinting → identify protection mechanisms
- **Steal this:**
  - ▸ ★ Three forms: passive ("never be detected by the target") · **semi-passive** ("would appear like normal Internet traffic"; no port scans, DNS brute force or hidden-content searches) · active ("should be detected by the target").
  - ▸ Levels: L1 compliance-driven (click-button) → L2 best practice (automated + manual) → L3 state-sponsored. These map to quick → full → manual deep dive.
  - ▸ Job postings reveal tech; learn the email format. Treat "identify protection mechanisms" (WAF/CDN/rate limits) as an explicit early active step.
- **Outdated/weak:** network/physical-heavy; dated tool references.
- **Used in our modes:** passive (default DNS resolution = semi-passive) · fast/active (protection identification) · all (reporting)

### F29. OSSTMM 3 — ISECOM (2010) [partially recall]
Sources: [OSSTMM.3.pdf](https://www.isecom.org/OSSTMM.3.pdf)
- **Phases:** Four Point Process: Induction → Inquest → Interaction → Intervention. 17 modules in 4 phases (Regulatory · Definitions · Information · Interactive Controls) [recall]
- **Steal this:**
  - ▸ ★ Active Detection Verification: detect WAF/IPS/rate limiting on a small sample *before* full-speed scanning, then set rates.
  - ▸ Logistics: measure latency and timing from your vantage point, then calibrate timeouts.
  - ▸ Visibility Audit (= recon proper) and Exposure Verification (= leaked info) are named outputs.
- **Outdated/weak:** abstract; module list [recall].
- **Used in our modes:** fast/active (calibration on a ~10-host sample)

### F30. NIST SP 800-115 — NIST (2008) [recall + secondary sources]
Sources: [CSRC](https://csrc.nist.gov/pubs/sp/800/115/final) · [PDF](https://nvlpubs.nist.gov/nistpubs/legacy/SP/nistspecialpublication800-115.pdf)
- **Phases:** Planning → Discovery (info gathering & scanning; vulnerability analysis) → Attack → Reporting. Technique families: §3 Review · §4 Target Identification & Analysis (network discovery passive/active, port/service ID, vuln scanning, wireless) · §5 Target Vulnerability Validation
- **Steal this:**
  - ▸ ★ Attack loops back to Discovery: anything found later (hosts in JS, names in TLS SANs) re-enters discovery.
  - ▸ Banner grabbing and port/service identification are named discovery outputs.
- **Outdated/weak:** 2008; network-centric; no web-specific detail.
- **Used in our modes:** fast/active (new-host refeed loop) · all (plan → discover → report framing)

### F31. MITRE ATT&CK — Reconnaissance (TA0043) — MITRE (2020–26)
Sources: [attack.mitre.org TA0043](https://attack.mitre.org/tactics/TA0043/)
- **Phases (techniques):** T1595 Active Scanning (.001 IP blocks, .002 vuln, .003 wordlist) · T1592 host info · T1589 identity info · T1590 network info (.001 domain props, .002 DNS, .005 IPs, .006 security appliances) · T1591 org info (.002 business relationships) · T1598 phishing for info · T1597 closed sources · T1596 open technical DBs (.001 DNS/pDNS, .002 WHOIS, .003 certs, .004 CDNs, .005 scan DBs) · T1593 open websites (.002 search engines, .003 code repos) · T1594 victim-owned websites
- **Steal this:**
  - ▸ ★ Tag every stage with an ATT&CK ID. This gives clean reports and an objective passive/active audit trail.
  - ▸ ⚑ T1598 Phishing for Information is out of scope for bug bounty and appears in no mode.
  - ▸ Newer additions seen on the live page: T1681 Search Threat Vendor Data and T1682 Query Public AI Services.
- **Outdated/weak:** adversary taxonomy, not a procedure.
- **Used in our modes:** all (Part 8 tags)

### F32. Cyber Kill Chain — Reconnaissance — Lockheed Martin (Hutchins, Cloppert, Amin 2011) [recall]
Sources: [Lockheed Martin Cyber Kill Chain](https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html) · paper "Intelligence-Driven Computer Network Defense…" (2011)
- **Phases:** Reconnaissance → Weaponization → Delivery → Exploitation → Installation → C2 → Actions on Objectives
- **Steal this:**
  - ▸ ★ Defender view: active recon shows up in web logs and analytics, while passive recon does not. That is why full passive is its own mode.
  - ▸ Keep the active footprint honest: an identifying UA/header and a truthful rate.
- **Outdated/weak:** high-level; page returns 403 to automated fetch.
- **Used in our modes:** passive (rationale) · fast/active (identifying header via `-H`)

### F33. OSINT Framework — osintframework.com / lockfale (as of 2026)
Sources: [osintframework.com](https://osintframework.com) · [lockfale/OSINT-Framework](https://github.com/lockfale/OSINT-Framework)
- **Phases:** a curated tree of mostly free resources (Username, Email, Domain Name, IP & MAC, Search Engines, Public/Business Records, Threat Intel, … [recall])
- **Steal this:**
  - ▸ ★ Markers: (T) local tool · (D) dork · (R) registration · (M) manual URL edit. Tool metadata now includes an **OPSEC type**, which maps to L0 vs L1/L2.
  - ▸ Use it as the source catalog for people, org and business-records lookups in full passive.
- **Outdated/weak:** a catalog, not a method; link rot.
- **Used in our modes:** passive

### Honorable mentions (H1–H6)

These were researched, but their public text was too thin to profile in full.

### H1. Recon methodology ($15k bounties interview) — Th3G3nt3lman (NahamSec, ~2020)
Sources: [Class Central listing](https://classcentral.com/course/youtube-atth3g3nt3lman-shares-his-recon-methodology-and-how-he-consistently-collects-15-000-bounties-179276)
- **Steal this:** ▸ Four pillars: naming conventions, historic data, certificates, monitoring (outline only).
- **Used in our modes:** passive · monitoring

### H2. SecurityTrails + FDNS + Whoxy recon — codingo (NahamSec, ~2020)
Sources: [Class Central listing](https://classcentral.com/course/youtube-codingo-shares-his-recon-approach-using-securitytrails-fdns-whoxy-and-more-179210)
- **Steal this:** ▸ pDNS + reverse WHOIS as the core; Interlace for fan-out (TBHM v4 uses it).
- **Used in our modes:** passive

### H3. Bug bounties, recon methodology & tools / "Bug Bounty on steroids" — Hussein Daher (2020–22)
Sources: [Class Central listing](https://classcentral.com/course/youtube-athussein98d-talks-about-bug-bounties-recon-methodology-and-shows-some-of-the-tools-he-uses-179259)
- **Steal this:** ▸ URL-pattern fuzzing payloads (BSides Ahmedabad 2022); video only.
- **Used in our modes:** active

### H4. 0 to MVH — STÖK (Hacktivitycon 2020)
Sources: [Hacker101 conference page](https://www.hacker101.com/conferences/hacktivitycon2020/0tomvh)
- **Steal this:** ▸ Recon is one of several valid paths, so don't over-invest. STÖK hosted the TomNomNom interview that spread gf (M8).
- **Used in our modes:** — (mindset)

### H5. Bugcrowd University — Recon & Discovery / GitHub Recon — Bugcrowd (Sajeeb Lohani; content led by Haddix) (2018–20)
Sources: [Recon & Discovery webinar](https://www.bugcrowd.com/resources/webinar/recon-discovery) · [bugcrowd_university](https://github.com/bugcrowd/bugcrowd_university)
- **Steal this:** ▸ The "GitHub Recon & Sensitive Data Exposure" module as a structured GitHub-dorking curriculum.
- **Used in our modes:** passive

### H6. Recon Android apps to widen scope — Gerben Javado (~2018) [recall]
Sources: original domain lapsed · author of [LinkFinder](https://github.com/GerbenJavado/LinkFinder)
- **Steal this:** ▸ Decompile the APK and grep for API hosts and endpoints missing from the web app. Feed any in-scope web hosts back into resolution.
- **Used in our modes:** passive · active (scope widening; mobile apps themselves stay out of web scope)

ArmourInfosec and the Hacker101 recon video were also checked. Neither has a substantive standalone recon methodology text, so they are not counted.

---

## Part 3 — Consensus core

These ideas recur across most sources. "Hunters" counts approximate tallies over M1–M39. "Frameworks" lists where each idea is built into the Part 2 tooling.

| # | Consensus idea | Hunters (≈/39) | Frameworks | Modern implementation | Modes |
|---|---|---|---|---|---|
| 1 | Multi-source passive subdomain aggregation with API keys | ~32 | F1 F2 F3 F4 F5 F9 F10 F13 F16 F17 | `subfinder -all` + chaos + findomain + github-subdomains (+ amass passive in passive only); keep `-oJ` provenance | all |
| 2 | Live HTTP probing on non-default ports, with metadata | ~30 | F1 F2 F5 F10 F17 | `httpx -title -sc -td -ip -cname -favicon` (recon.sh: default web ports 80/443 only; non-default port probing is excluded by policy) | quick fast active |
| 3 | Historical URLs from archives | ~27 | F1 F3 F5 F13 F17 | gau/waymore (Wayback+CC+OTX+URLScan+VT) → uro → unfurl/gf | all |
| 4 | JS collection + endpoint/secret extraction | ~27 | F1 F3 F10 | `katana -jc` + subjs + jsluice/xnLinkFinder; source maps; trufflehog | passive (archived JS) fast active |
| 5 | Content discovery with tailored wordlists | ~26 | F1 F3 F5 F14 F21 | `ffuf -ac` + Assetnote/SecLists tech lists + CeWL/tok/unfurl-derived lists | fast (jackpot/top-N) active |
| 6 | Certificate Transparency | ~22 | F1 F4 F13 F17 F22 | crt.sh JSON or direct Postgres, certspotter, Censys; CT by Organization name | all |
| 7 | DNS brute force with validated resolvers + wildcard filtering | ~22 | F1 F2 F3 F9 F18 F22 | puredns + Trickest resolvers + trusted re-validation, `--wildcard-tests 30` | fast (small) active (big) |
| 8 | GitHub / code-search recon | ~21 | F1 F13 | github-subdomains/endpoints, dork grid `"target" api_key\|secret\|password\|token`, commit history, trufflehog/gitleaks | passive active |
| 9 | Google/Bing dorking | ~19 | F1 F5 F27 | iterative `site:` exclusion, copyright/ToS strings, functionality keywords, extensions | passive (query pack in all) |
| 10 | Root-domain expansion via acquisitions + reverse WHOIS | ~17 | F4 F7 F23 | Crunchbase/Wikipedia/EDGAR → Whoxy/ViewDNS → vertical enum per root; discovery path + confidence | passive active |
| 11 | ASN/IP-space mapping → ports/services | ~17 | F1 F4 F7 F10 F20 | asnmap/bgp.he.net/RADB → mapcidr → `dnsx -ptr` → InternetDB (naabu: excluded by policy) | passive active (`org`; port data from InternetDB only, no port scans) |
| 12 | Permutations of known names | ~16 | F1 F2 F3 F9 F10 | alterx/gotator/dnsgen + regulator on *resolved* names, gated ≤ 500 / ≤ 1500 | fast (1 round) active (2 rounds) |
| 13 | Shodan/Censys pivots | ~16 | F10 F20 F23 F24 | `ssl.cert.subject.CN:`, `org:`, `asn:`, `http.favicon.hash:`, `http.html:"UA-…"`, `ssl.cert.expired:true` | passive active |
| 14 | Tech fingerprinting → known-CVE mapping | ~16 | F1 F2 F10 F22 | `httpx -td` / `nuclei -as` / technologies templates → CVE templates | quick fast active |
| 15 | Subdomain takeover checks | ~16 | F1 F3 F17 F22 | `dnsx -cname` + NXDOMAIN/SERVFAIL + can-i-take-over-xyz fingerprints + nuclei takeover / dnstake / baddns | passive (signal) quick fast active |
| 16 | Visual triage / screenshots | ~15 | F1 F2 F5 | gowitness / `httpx -ss`, deferred to a second pass | active (fast optional) |
| 17 | Continuous monitoring and diffing | ~14 | F1 F9 F15 F16 F19 F22 | anew / dated dirs / git commits / timestamped DB / notify | all (`--prev`) |
| 18 | Naming-convention mining → custom wordlists | ~14 | F1 F7 F9 | env labels, env-recursive brute, CeWL, tok, unfurl keys/paths | active |
| 19 | Cloud storage enumeration | ~12 | F1 F3 | cloud_enum / S3Scanner on derived names + bucket permutations | active (off in passive) |
| 20 | Parameter discovery | ~11 | F1 F3 | Arjun / x8 / Param Miner; unfurl keys; `<input>`/JS-var scraping | active |
| 21 | VHost / Host-header fuzzing | ~9 | F1 F3 F27 | `ffuf -H "Host: FUZZ.t" -mc all -fs <baseline>` on shared IPs and load balancers | active |

Across both sets, the phase order is nearly universal:

> scope/seeds → horizontal (org → ASN/CIDR → roots) → passive subdomains → resolve + wildcard filter → active DNS (brute → permutations → recursion → records → TLS SAN) → host/port (⚑ port scanning excluded from recon.sh by policy) → HTTP probe and fingerprint → crawl, URLs and JS → content/param discovery → exposure checks → correlate, diff, monitor.

reconFTW, Osmedeus, BBOT, reNgine, Ars0n, TBHM, HackTricks and Trickest all follow it with small variations.

---

## Part 4 — Highest-signal unique ideas

Few sources list these ideas, but they pay off disproportionately.

1. ★ **Reverse-everything apex expansion.** Reverse NS (custom nameservers only), reverse DMARC, reverse CSP, PTR sweeps over owned ASNs, "CRT time" sibling certs, and domains that redirect to the target. Haddix's NS pivot alone found about 12 untouched apexes. *Src:* M3, M15, M9 · *Mode:* passive, active.
2. ★ **Cert scanning of cloud IP space.** Finds DNS-less cloud hosts, self-signed dev boxes and **CDN origins**. The passive substitute is cloud SNI/cert datasets (`--sni`). *Src:* M2, M30, F4 (`intel -cidr -p`), M11 (hakip2host) · *Mode:* active; passive via datasets.
3. **Origin/WAF-bypass discovery.** CNAME targets that serve the app without the WAF, alterations that land on unprotected siblings, response-matching origin finders, and CDN-fronted origins that answer directly. *Src:* M17, M2, M11, M29 · *Mode:* active.
4. ★ **Archived *responses*, not URLs.** `waymore -mode B` → xnLinkFinder/trufflehog, plus historical robots.txt. Revives endpoints and secrets from code that is no longer deployed. *Src:* M36, M18, M14 · *Mode:* passive.
5. **Contextual API route brute force.** Kiterunner with Swagger-derived routes, plus **method fuzzing** (`-X METHOD`). Classic dir fuzzing misses these routes. *Src:* M21, M25 · *Mode:* active.
6. **URLScan reverse references + Chrome `related-website-sets`.** Third-party-hosted assets and formally declared related sites that no DNS source lists. *Src:* M31 · *Mode:* passive.
7. **Docker Hub / cloud-marketplace image mining.** Image layers leak secrets and internal hostnames; marketplace images enable whitebox review. *Src:* M31, M21 · *Mode:* passive.
8. ★ **Fuzz where the app lives.** Fuzz under the post-redirect app root and inside JS/CSS asset dirs, and recurse into every hit. Fingerprint the ingress (ELB/Kong/Envoy/"backend not found") before Host-header vhost diffing. *Src:* M29 · *Mode:* active.
9. **CORS-origin brute force as a subdomain oracle.** `Origin: https://FUZZ.target` → `Access-Control-Allow-Origin` reflection. *Src:* M15 · *Mode:* active.
10. ★ **Vhost-correct port→HTTP mapping.** Probe every open port with every hostname that resolves to it, and apply WSTG's three hiding factors (base URL, port, vhost). Without this, multi-tenant IPs are probed by IP only and their apps are missed. *Src:* M23, F27 · *Mode:* ⚑ excluded (needs port-scan data; no port scanning by policy). Vhost discovery on 80/443 survives in `04 §5`.
11. **Store every response once, hunt offline.** `httpx -sr` / meg + gf profiles + tok word-frequency wordlists. One probe pass then supports unlimited greps, including 1-day fingerprint sweeps such as `dana-na`. *Src:* M8, M10, M23 · *Mode:* active.
12. ★ **ROI scoring + bug-class tagging.** Ars0n weights (root 404 +50, bad TLS +25, missing CSP +10, dynamic+cache +10), InsiderPhD's endpoint→bug-class tags, and Haddix's "skip redirect-to-main and OWA/help portals". *Src:* F7, M34, M1 · *Mode:* all (`triage.py`).
13. **Recursive passive on the top-10 parents + environment-recursive brute (`*.dev.`, `*.corp.`) + NOERROR empty-non-terminal digging.** *Src:* M17, M4, F1 · *Mode:* passive (recursion), active.
14. **Secret-to-impact pivots.** Slack team_id → webhook search; Firebase key → `signUp`; OSS-dependency static secrets; dev/prod shared secrets. These hand off to the testing skills. *Src:* M10, M30 · *Mode:* passive → testing.
15. **Change-driven hunting.** JS/webpack bundle diffs and API spec/changelog diffs → alerts. Git-commit diffs and timestamped DB rows are the cheap implementations. *Src:* M30, M18, M31, M19, M28, M11 · *Mode:* monitoring (`--prev`).
16. **Google hygiene.** "Include omitted results", mobile-UA dorking, and functionality-keyword dorks that find *features*, not hosts. *Src:* M18 · *Mode:* passive (dork pack).
17. **Egress engineering.** Never scan from home. Use fresh or rotating IPs; use residential or geo-local egress for cloud-blocking or region-locked targets; keep threads low. ⚑ Fireprox is blocklisted. *Src:* M3, M28, M9 · *Mode:* fast, active.
18. ★ **Level-aware environment words.** Learn `dev`/`stg` *per label level* from the target's own names and permute per level. *Src:* F9 · *Mode:* active.
19. ★ **Wildcard rigor triplet.** `--wildcard-tests 30`, a random-label purge per parent (≤ 5 iterations), and a 100k live-HTTP sanity limit. Add body-hash dedupe before expensive stages. *Src:* F1, F2, F18 · *Mode:* fast, active.
20. ★ **Attribution discipline.** Every root carries a discovery path + confidence; never pivot on shared or multi-tenant certs; a human confirms scope. *Src:* F23, M2 · *Mode:* passive, active.
21. **Monitoring at O(changes).** New assets × all templates, old assets × *new* templates (`nuclei -nt`), on a takeover-8 h / TLS-24 h / web-4 d cadence. *Src:* F19, F22 · *Mode:* monitoring.
22. **Calibrate before you scan.** Probe a ~10-host sample for WAF, IPS and rate limiting, then set rates and timeouts; identify protection mechanisms explicitly. *Src:* F29, F28 · *Mode:* fast, active.
23. **Service-triggered enumeration.** A discovered service picks its checks: IIS → shortscan, Jenkins → jenkins tags, GraphQL → introspection check. *Src:* F14 · *Mode:* active.
24. **Correlation rules over recon events.** Combinations such as "non-prod + auth-less + old tech" or "dev host + expired cert + admin" become ranked findings. *Src:* F11 · *Mode:* all (triage).
25. **Recursion until quiescence.** Any new hostname from TLS, JS, crawl or archives re-enters resolution (BBOT events, NIST attack→discovery loop, TBHM "until no new subs"), with a loop cap. *Src:* F3, F30, M2 · *Mode:* fast, active (`refeed`).
26. **Cheap forgotten DNS sources.** CSP headers, SPF includes and NSEC walking. *Src:* M5, F17 · *Mode:* passive (SPF, archived CSP), active.
27. **RFC1918-resolving subdomains.** An internal naming map, and an aid for SSRF and DNS rebinding. *Src:* M32 · *Mode:* all (triage flag).

---

## Part 5 — Dead / obsolete — don't build on

| Item | Status | Use instead |
|---|---|---|
| Rapid7 Sonar FDNS free dumps, AWS Athena access, crobat, Snapper | restricted/dead since ~2022 | commercial pDNS (SecurityTrails, VT, DNSDB), Chaos |
| bufferover.run (DNS + TLS) | gone | crt.sh/Censys; cloud SNI/cert datasets |
| Spyse, ThreatCrowd, riddler, recon.dev, reverse.report | dead | subfinder `-all` sources |
| host.io | largely paid | archives + CT for redirect pivots |
| Sublist3r, enumall, knockpy (as primary) | unmaintained | subfinder, findomain, chaos, amass passive |
| altdns | superseded | alterx, gotator, dnsgen, regulator, ripgen |
| commonspeak2 | unmaintained | Assetnote lists (regenerated monthly) |
| PhantomJS screenshotters; EyeWitness | obsolete / dated | gowitness, `httpx -ss` |
| gospider | unmaintained | katana |
| httprobe | no tech detection | httpx |
| waybackurls alone | single source | gau, waymore |
| Kiterunner | no release since ~2021 | still use its datasets and `.kite` lists |
| JSParser, gitrob, lazys3, lazyrecon, AWSBucketDump, Slurp | unmaintained | jsluice/xnLinkFinder, trufflehog/gitleaks, S3Scanner/cloud_enum |
| Jaeles, MassBleed/Heartbleed checks, sub404 | stale/obsolete | nuclei templates |
| Fireprox / API-Gateway IP rotation | widely blocklisted | residential/geo-local egress, fleets with honest rates |
| Brutespray / default-cred attacks; ASN-wide `1-65535` masscan | L3 / OOS by default | only with explicit written program permission |
| Amass `intel` subcommand and `-passive` flag | removed / deprecated in v5 | v5 `engine`/`subs`/`assoc`; asnmap + Whoxy for intel |
| BBOT flags `aggressive`, `deadly`, `web-basic`, `web-thorough` | renamed | `loud`, `invasive`, `web`, `web-heavy` |
| WSTG v4.2 INFO-09 | stub (merged into INFO-08) | test under INFO-08 |
| Censys 1.0 query syntax (`443.https.tls.certificate.parsed…`) | legacy [recall] | Search 2.0 `services.tls.certificates.leaf_data.*` |
| Tool default rates (httpx/katana/nuclei 150 rps, dnsx/ffuf unlimited) | violates typical 2–10 rps program limits | one global budget (Part 7) |
| "Ask an AI for the company's domains" without verification | hallucinates | AI only to *rank* or extract, then verify by DNS/WHOIS/CT |
| Assetnote blog URLs; ReconNess docs site | moved (301 to slcyber.io) / defunct | slcyber.io; repo READMEs |

---

## Part 6 — Contact-level model

| Level | Definition | Allowed | Equivalent in other taxonomies |
|---|---|---|---|
| **L0** strict passive | No DNS or HTTP to target-owned infrastructure. Only third parties see the target string. | CT logs, pDNS, search-engine/Shodan/Censys/InternetDB lookups, archives (archive.org, CommonCrawl), GitHub/code search, WHOIS/RDAP, BGP/RIR data, cloud SNI datasets | theHarvester P0 · PTES passive · BBOT `passive` flag (modules) · SpiderFoot Passive · ATT&CK T1596/T1593/T1597 · OSSTMM Induction |
| **L1** DNS-only | DNS queries for target names via public/trusted recursive resolvers; nothing else touches target hosts. | resolving known names, record capture (A/AAAA/CNAME/MX/TXT), wildcard detection | theHarvester P1 · PTES semi-passive (published NS) · Amass default mode · ATT&CK T1590.002 |
| **L2** active recon | Direct, rate-budgeted contact with target hosts, non-intrusive. | HTTP probes, TLS handshakes, port scans (⚑ excluded from every recon.sh mode by policy), AXFR/NSEC, DNS brute force, crawling, content/param/vhost discovery, non-intrusive templates | theHarvester P2 · PTES active · BBOT `active`/`loud` · ATT&CK T1595/T1594 · OSSTMM Interaction |
| **L3** intrusive | Payloads or state change. | DAST/fuzz payloads, default logins, credential brute force, form auto-fill, exploit checks | BBOT `invasive` · reconFTW `-a` · OSSTMM Intervention · ATT&CK T1598 (always OOS) |

**Why "passive" means three different things across tools.** Never say "passive" without the level.

1. **"No contact at all" (L0).**
   - theHarvester `-b all` (P0) and SpiderFoot Passive work this way.
   - `naabu -passive` / smap read Shodan InternetDB and send no packets.
   - Amass `-passive` goes further: it "blindly accepts" source data without even validating it.
   - ⚑ L0 is still not invisible: "the selected providers still receive the target string".
2. **"No HTTP, but DNS is fine" (L1).**
   - PTES *semi-passive* ("would appear like normal Internet traffic").
   - BBOT `-rf passive`, whose modules never connect but whose core still resolves DNS.
   - reconFTW `-p`, which keeps puredns resolution, dnsx records and SRV lookups.
3. **"Gentle but touching" (L2-light).**
   - reconFTW `-p` may still run tlsx on 443.
   - Sn1per `stealth` is "quick, mostly non-intrusive" active enumeration.
   - BBOT `safe` means non-destructive, not non-contact.
   - PTES semi-passive also allows "normal page views".

**Activity → level (classify every stage this way):**

| Activity | Level | Note |
|---|---|---|
| crt.sh/certspotter/Censys CT, pDNS, SecurityTrails, VT/OTX *lookups*, Chaos | L0 | provider sees the query |
| Shodan/Censys/FOFA search, InternetDB, `naabu -passive`, smap | L0 | ⚑ never trigger on-demand scans from those services |
| Wayback/CommonCrawl/URLScan *search*, fetching archived copies (`waymore -mode B`) | L0 | request goes to the archive, not the target; ⚑ never *submit* URLScan/VT scans (a third party then fetches the target and publishes it) |
| GitHub/GitLab/Postman/Docker Hub/npm search, dorks, WHOIS/RDAP, BGP/RIR/RADB, M365 tenant metadata (queries Microsoft) | L0 | — |
| Resolving known/passive names via public/trusted resolvers; `dnsx -recon` records | L1 | indistinguishable from normal users |
| DNS brute force / permutations via public resolvers | L1 transport, **target-visible** | ⚑ each miss reaches the target's authoritative NS as an NXDOMAIN storm → treat as active (fast/active only), cap qps |
| AXFR, NSEC/NSEC3 walking | L2 | talks to the target's nameservers directly (Amass `-active`, PTES active) |
| TLS handshake (tlsx SAN/CN), favicon/robots/security.txt/JS fetch from live hosts | L2 | "just one request" is still contact |
| Cloud bucket guessing (S3Scanner, cloud_enum) | L2 (provider endpoints) | guessing in the target's name; off in passive |
| httpx (80/443), crawl, ffuf, vhost/CORS-origin fuzzing, non-intrusive nuclei | L2 | inside the global request budget |
| Port scans (naabu, nmap, masscan) | L2 | ⚑ **excluded from every recon.sh mode by owner policy**; use InternetDB/Shodan/Censys data (L0) instead |
| DAST/fuzz payloads, `qsreplace` spraying, default logins, cred brute, `katana -aff`, sqlmap/commix/smuggling | **L3** | never part of any recon mode |

**Mode ceilings:**

| Mode | Default ceiling | Flag-adjusted |
|---|---|---|
| `rapid` | L0 (third-party APIs and archives only) | `--resolve` → L1 |
| `quick` | L2-light (httpx on 80/443, jackpot paths, high-signal templates) | `--no-probe` → L1 |
| `passive` | L1 | `--strict` → L0 (unresolved inventory) |
| `fast` | L2, rate-budgeted | — |
| `active` | L2 at scale | L3 never inside recon |

Full passive defaults to **L1**, not L0, for two reasons:
- Live/dead separation, wildcard filtering and takeover signals all need resolution.
- Resolving names already published in CT or pDNS is ordinary Internet traffic (PTES semi-passive).

Use `--strict` when the program or engagement forbids *any* automated interaction.

---

## Part 7 — How the five modes were derived

### 7.0 Global guards (every mode)

| Guard | Rule | Drawn from |
|---|---|---|
| Scope gate | Every target-touching list passes `scope.py` (include + exclude rules). Without `-s`, only `rapid`, `passive` (and `quick --no-probe`) may run. | F3 (scope distance), F23 (attribution), M28 (bbscope) |
| **Global request budget** | One budget per *program*, not per tool. Take the rate from the program page; if it is unknown, assume **5 rps** (programs commonly allow 2–10 rps in total). Concurrent HTTP tools split it. A fleet does **not** multiply it. DNS-brute qps is capped separately, because the authoritative NS sees it. `recon.sh` runs stages sequentially, so `-r` = the program limit (its defaults — rapid 30 (nominal: no target traffic), quick 20, fast 30, active 20 rps — assume a program with no stated limit; set `-r 5` when the program is sensitive or says nothing about automation). | [Intigriti rate guidance](https://www.intigriti.com/researchers/blog/hacking-tools/aggressive-scanning-in-bug-bounty-and-how-to-avoid-it), F8, F10, F1 |
| Identifying header | `-H 'X-Bugcrowd-Ninja: …'` (or the program's header) on every HTTP tool | F32, Intigriti |
| Resolvers | Trickest `resolvers.txt`, refreshed every ≤ 7 days, plus `resolvers-trusted.txt` | F9, M16, F1 |
| **Trusted re-validation** | Every DNS hit from public resolvers is re-resolved on trusted resolvers before use | F18, F2, M16 |
| **Wildcard tests 30** | `--wildcard-tests 30` per parent (puredns default 3 is "very low"; BBOT uses 10; dnsx `-wt 5`). Skip brute/perms under a wildcard parent. | F1, F18, F2, F3 |
| Wildcard sanity | A live HTTP list > 100k means wildcard pollution: rebuild from names containing the target. `--deep` adds a random-12-char-label purge per parent (≤ 5 iterations). | F2, F1 |
| **Permutation gate** | ≤ **500** resolved subs → full permutations · ≤ **1500** → short/limited (`alterx -limit`, unresolved-only) · > 1500 → skip unless `--deep`. Never feed more than 8000 inputs. | F1 (`DEEP_LIMIT`/`DEEP_LIMIT2`), F2 (`permLimit`) |
| **Recursion** | Only the **top-10** most frequent parent labels (passive first, then brute). Runs last, because it burns API quota. | M17, F1 (`DEEP_RECURSIVE_PASSIVE=10`) |
| **Headless crawl** | Only the **top-15** ROI hosts (SPA-looking). Never `-aff`. Logout and destructive verbs are blacklisted. | F1 (`KATANA_HEADLESS_SMART_LIMIT=15`), F3, F10 |
| Refeed loop | New hostnames from TLS/JS/crawl/archives re-enter resolve → probe (`refeed`), at most 3 loops | F3, F30, M2 |
| Time boxes | Each phase is boxed. The boxes in 7.1–7.5 are ceilings that sum to the mode budget. On overrun the next phase works on the top-N ROI subset (cut, don't stall) | F16 (`source-budget`), F1 (`--quick-rescan`) |
| Dedupe before cost | Body-hash dedupe (`host,status,body_sha256`) and endpoint dedupe (`content_length,page_title`) before crawl/fuzz/templates | F2, F5 |
| Resumable stages | Done-markers; idempotent outputs; per-stage error log | M10, F15, M11 |
| No L3 | Payloads, default logins, cred brute, auto form-fill and payload spraying are never part of any mode | F3 (`invasive`), F31 (T1598), M37 |
| **No port scanning** | No mode scans ports: no naabu, nmap or masscan. HTTP stages probe the default web ports (80/443) only, and the TLS pivot uses `-p 443`. Port data comes only from InternetDB/Shodan/Censys as L0 intel (`04 §3`) | owner policy |

**Mode levers** (the same knobs every framework turns; see F1, F2, F3 and F10):

| Lever | `rapid` | `quick` | `passive` | `fast` | `active` |
|---|---|---|---|---|---|
| Time budget | ~2–3 min (verified live: 129 s) | 5–15 min | 1–3 h (API-bound) | 30–60 min hard box | 3–12 h per wildcard; ≤ 24 h org-wide; 2–6 h with a 10-node fleet on DNS |
| Contact ceiling | L0 (`--resolve` L1) | L2-light (`--no-probe` L1) | L1 (`--strict` L0) | L2 | L2 |
| Passive time box | 100 s box; all sources in parallel; subfinder without `-all`, `-max-time 1` | 240 s box; all sources in parallel; subfinder `-all` | `-max-time 15`, all sources | 300 s box; all sources in parallel | full passive phase |
| DNS brute list | — | — | — | 5–20k (top-20k / Assetnote slice / CeWL) | 2–9M (Assetnote best-dns, n0kovo big, all.txt) |
| Permutations | — | — | — | 1 alterx round, gated | 2 rounds (alterx + gotator + dnsgen/regulator + level-aware words), gated |
| Recursion | — | — | passive, top-10 parents | — | passive + brute, top-10 parents |
| TLS SAN harvest | CT only | — | CT/datasets only | tlsx `-p 443` on in-scope IPs | tlsx `-p 443` + owned CIDRs |
| Ports | none (no probing at all) | no port scan; httpx on the default web ports 80/443 only | InternetDB/Shodan data only | no port scan (excluded by policy); httpx 80/443 | no port scan (excluded by policy); httpx 80/443 |
| Crawl | archives only (gau `wayback,otx,urlscan` + waybackurls) | — | archives only | katana `-d 2 -jc`, top-N, no headless | katana `-d 3 -jc -kf all`, headless top-15 |
| Content discovery | — | jackpot paths | — | jackpot (+ optional ffuf on top 5–10, `-maxtime 120`) | ffuf on deduped top-N, `-maxtime 900`, recursion 2, tech lists |
| Templates | — (`--resolve`: passive CNAME takeover signal) | exposure/takeover/misconfig/panel, medium+ | — (passive CNAME takeover signal) | + cve/token/config (or `-as`) | full non-intrusive set |
| Screenshots | — | — | — | optional ≤ 300 | second pass, top-N |
| Fleet | no | no | no | no | optional, DNS only |

### 7.1 `quick` — Quick recon
- **Purpose:** situational awareness and a ranked shortlist, so hunting can start in ~15 minutes.
- **Budget:** 5–15 min.
- **Contact:** ≤ L2-light; `--no-probe` → L1.
- **Never:** brute force, permutations, port scans (excluded in every mode), crawling, fuzzing.
- **Modelled on:** Osmedeus `fast` (F2), the BBOT `fast` preset (F3), Sn1per `flyover` (F6), reconFTW `-s` minus brute (F1).

| Phase | Box | What runs · guards | Drawn from | `recon.sh` stage |
|---|---|---|---|---|
| Q0 Preflight | ≤ 1 min | scope rules, budget, header, key check, resolvers ≤ 7 d | F1, F9, M28 | setup |
| Q1 Passive subdomains | ≤ 4 min | all sources **in parallel**: subfinder `-all`, assetfinder, findomain, crt.sh, Cert Spotter, ip.thc.org, chaos, github-subdomains → normalize → scope | M8, M22, M37, F10, F16 | `subs_passive` |
| Q2 Archive URLs + hosts | ≤ 2 min | gau `--providers wayback,otx,urlscan --timeout 30` ∥ waybackurls → `unfurl -u domains` → Q1 | M8, M36 | `archive` |
| Q3 Resolve + wildcard | ≤ 2 min | puredns public → trusted, `--wildcard-tests 30`; A/AAAA/CNAME capture; dangling-CNAME flags | F18, F2, M10 | `resolve` |
| Q4 Probe | ≤ 2 min | httpx on the default web ports 80/443 only, no port scanning (`-sc -title -td -server -ip -cname -cdn -favicon -cl -fr`), `-rl` = budget; body-hash dedupe | F2, F10, M18, M32 | `probe` |
| Q5 Jackpot sweep | ≤ 1 min | meg-style: a short high-value path list × every live host, catch-all filtered | M7, M8, M32, M39, M27 | `jackpot` |
| Q6 High-signal templates | ≤ 2 min | nuclei `-tags exposure,takeover,misconfig,panel -severity medium,high,critical`, `-etags dos,fuzz,intrusive,…` | F10, F22, M39 | `nuclei` |
| Q7 Triage + pack | ≤ 1 min | ROI score + reasons, bug-class tags, takeover leads, dork/OSINT query pack (generated, not executed), `--prev` diff | F7, M34, M1, M18, M28 | `urls`, `dorks`, `diff`, `triage` |

`recon.sh` enforces looser per-command ceilings (`QUICK_BOX`): subs_passive 240 s, archive 120 s, resolve 180 s, probe 180 s, jackpot 120 s, nuclei 240 s; takeover_passive 60 s with `--no-probe` (`07 §9.4`).

### 7.2 `passive` — Full passive
- **Purpose:** maximum coverage with zero HTTP/port traffic to target-owned assets. For programs that forbid scanning, pre-engagement intel, or stealth.
- **Budget:** 1–3 h, bound by API quotas.
- **Contact:** L1 by default (resolving known names only); `--strict` → L0.
- **Off:** brute force, permutations, AXFR/NSEC, tlsx, any fetch from live hosts (favicon/JS/robots), bucket guessing, URLScan/VT *submissions*.
- **Modelled on:** theHarvester `-b all` (F13), SpiderFoot Passive (F11), BBOT `-rf passive` (F3), reconFTW `-p` without its tlsx/resolution leakage beyond L1 (F1).

| Phase | Box | What runs · guards | Drawn from | `recon.sh` stage |
|---|---|---|---|---|
| P0 Preflight | ≤ 1 min | auto-scope = roots + subdomains if no `-s`; key check | F1, F3 | setup |
| P1 Horizontal / org | 15–30 min | See P1 details below the table. Output: **candidate roots with discovery path + confidence**, human scope confirmation, no shared-cert pivots | M2, M3, M9, M12, M14, M15, M31, F4, F7, F23 | `org` |
| P2 Vertical subdomains | 15–45 min | subfinder `-all -max-time 15`, amass passive, findomain, assetfinder, chaos, github/gitlab-subdomains (spaced re-runs), crt.sh + certspotter full history, theHarvester P0, archive host extraction, cloud SNI datasets (`--sni`); **recursive passive on top-10 parents, last** | M2, M8, M17, M22, M30, F1, F4, F13, F16 | `subs_passive`, `archive`, `sni` |
| P3 Passive infra | 10–20 min | pDNS history → historical IPs (origin leads, unverified); InternetDB / smap / `naabu -passive`; uncover banners + tech; offline cdncheck ranges; trusted-resolver resolution (L1) unless `--strict` | M6, M25, F10, F19, F20, F24, F28 | `resolve` |
| P4 Passive URL intel | 10–30 min | gau + waymore (`-mode B` archived responses) + urlfinder + github-endpoints → uro → gf classes → extension buckets → param-name wordlist; historical robots.txt (roboxtractor); archived JS → jsluice/xnLinkFinder/trufflehog → new hosts → P2 | M8, M14, M18, M36, F1 | `urls`, `js` |
| P5 Code, leaks, people | 10–30 min | GitHub/GitLab org repos + commit history → gitleaks/trufflehog; GitHub dork grid; Postman/SwaggerHub; Docker Hub layers; URLScan reverse refs (search only); dork pack (functionality, iterative exclusion, copyright); emails + naming convention; job postings → tech; breach *counts* only | M4, M5, M18, M31, M33, F13, F28, F33 | `dorks` |
| P6 Correlate | 5–10 min | passive takeover signal (CNAME fingerprints, SERVFAIL; unverified), RFC1918 names, dedupe, `--prev` diff, ROI hints, ATT&CK tags, hand-off list for active modes | M10, M32, F7, F11, F31 | `takeover_passive`, `diff`, `triage` |

P1 runs these pivots:
- WHOIS/RDAP, then a reverse-WHOIS loop (Whoxy, ViewDNS, `amass intel -whois`).
- Acquisitions: Crunchbase, Wikipedia, SEC EDGAR, OpenCorporates, GLEIF. Verify each is still owned.
- ASN/CIDR: asnmap, bgp.he.net, RADB.
- Cert `O=` pivots on crt.sh and Censys.
- Trackers: BuiltWith relationships, SpyOnWeb, PublicWWW.
- Favicon and copyright via Shodan/Censys/FOFA.
- CRT time; reverse DMARC, custom-NS and archived-CSP pivots.
- related-website-sets, and domains that redirect to the target.

### 7.3 `fast` — Fast active
- **Purpose:** the most active value per minute, for when you will hunt today.
- **Budget:** 30–60 min hard box. Every stage has a per-command time box: cut, don't stall.
- **Contact:** ≤ L2, inside the global budget; L3 off. **No port scanning** (owner policy): probing stays on 80/443.
- **Modelled on:** reconFTW `-z` zen (F1), reNgine "Recommended" (F5), Osmedeus `domain-standard` (F2), BBOT `subdomain-enum` + `web` + `nuclei-budget` (F3).

| Phase | Box | What runs · guards | Drawn from | `recon.sh` stage |
|---|---|---|---|---|
| FA0 Preflight + calibration | ≤ 1 min | scope, budget, header; WAF/CDN/rate-limit check on a ~10-host sample → set rates and timeouts | F28, F29 | setup |
| FA1 Passive harvest | ≤ 6 min | the Q1 set, all sources in parallel; amass and BBOT skipped (too slow) | M22, F4, F16 | `subs_passive` |
| FA2 Active DNS (bounded) | ≤ 10 min | puredns resolve (public → trusted, wildcard-tests 30) → small brute (5–20k) → **one** alterx round (`-enrich`, limited) only within the ≤ 500 / ≤ 1500 gate → `tlsx -san -cn -p 443` on in-scope IPs → resolve → trusted re-validation. No NOERROR, no recursion. | F1, F9, F10, F18, M6, M17, M21, M27 | `resolve`, `brute`, `perms`, `tls_pivot` |
| FA3 Ports | — | **Removed: port scanning is excluded by owner policy.** No naabu or nmap; CDN/WAF classification comes from httpx `-cdn` in FA4 | owner policy | — (no `ports` stage) |
| FA4 HTTP fingerprint | ≤ 6 min | httpx fingerprint flags on resolved in-scope hosts, default web ports 80/443 only; `-rl` = budget; body-hash dedupe | F2, F10, M18, M32 | `probe` |
| FA5 Jackpot + takeover | ≤ 6 min | jackpot path sweep; takeover verification (nuclei takeovers / dnstake / baddns) | M7, M10, M32, M39, F22 | `jackpot`, `takeover` |
| FA6 Endpoints | ≤ 12 min | archive URLs for live hosts; `katana -d 2 -jc` on the top-N ROI hosts (default 25; no `-kf` below depth 3, no headless, no `-aff`); JS → jsluice/xnLinkFinder → endpoints and secrets; new hosts → resolve/probe once | M36, F1, F10, F30 | `archive`, `crawl`, `urls`, `js`, `refeed` |
| FA7 Targeted templates | ≤ 10 min | nuclei `-tags exposure,takeover,misconfig,panel,cve,token,config` (or `-as`), medium+, `-etags dos,fuzz,intrusive,…`; optional ffuf on the top 5–10 ROI hosts (~5k list, `-ac -mc all -fc 404 -maxtime 120`); shortscan on IIS | F10, F5, F14, M14 | `nuclei` |
| FA8 Report | ≤ 2 min | ROI ranking, takeovers, exposures, diff, suggested deep-dive targets | F7, M28, M34 | `dorks`, `diff`, `triage` |

`recon.sh` enforces per-command ceilings (`FAST_BOX`, no `ports` entry): subs_passive 300 s, resolve 180, brute 300, perms 180, tls_pivot 120, probe 300, jackpot 180, takeover 120, archive 180, crawl 420, refeed 180, js 300, nuclei 720 (`07 §9.4`).

### 7.4 `active` — Full active
- **Purpose:** exhaustive attack-surface mapping for wide-scope or company-level programs, or the baseline before monitoring.
- **Budget:** 3–12 h per wildcard on one VPS; up to 24 h org-wide; 2–6 h with a 10-node fleet on DNS. The boxes below are per-wildcard ceilings (sum ≈ 11 h, with A1 overlapping A2). Org-wide scope multiplies A1–A3, and a fleet shortens A2.
- **Contact:** ≤ L2 at scale. L3 only with explicit program permission, and outside recon. **No port scanning** (owner policy): probing stays on 80/443.
- **Modelled on:** reconFTW `-r --deep` without `-a` (F1), Osmedeus `domain-extensive`/`general` (F2), BBOT `kitchen-sink` minus invasive (F3), TBHM v4 / HackTricks in full (M2, M15).

| Phase | Box | What runs · guards | Drawn from | `recon.sh` stage |
|---|---|---|---|---|
| A0 Preflight + calibration | ≤ 10 min | Q0 + OSSTMM logistics/active-detection on a ~10-host sample; wordlists; optional `ax fleet -i 10` | F29, F28, F8 | setup |
| A1 Full passive | ≤ 1 h (overlaps A2) | `passive` P1–P5 entire | see 7.2 | `org`, `subs_passive`, `archive`, `sni` |
| A2 Active DNS (exhaustive) | ≤ 3 h | See A2 steps below the table. Guards: **perms ≤ 500 full / ≤ 1500 short / else skip (`--deep`: top-N parents), cap 8000**; recursion on the **top-10 parents** only; at most 3 loops. | F1, F2, F4, F9, F10, F17, F18, M2, M4, M5, M6, M11, M12, M14, M16, M17, M21 | `resolve`, `brute`, `perms`, `tls_pivot` |
| A3 Hosts & origins (no port scan) | ≤ 1 h | **Port scanning removed — excluded by owner policy** (no naabu, nmap or port→HTTP mapping; `--deep` no longer means a full-port scan). Remaining: CDN/WAF classification (httpx `-cdn`, cdncheck, wafw00f); CDN origin discovery (historical IPs + cert/favicon match, validated by Host-header compare on 443); reverse IP (hakip2host) | F1, F10, F20, M11, M23, M29, M30 | manual (`04 §4.5`, `§6`); no `ports` stage |
| A4 Web layer | ≤ 1 h | httpx full flags + store responses (`-sr`); body-hash dedupe; 100k sanity check; jackpot sweep; vhost fuzzing per shared IP (known names + SANs + wordcloud); CORS-origin oracle; ingress/LB recognition → Host-header diffs; architecture map (INFO-10); screenshots as a second pass | F2, F3, F27, M1, M8, M15, M23, M29 | `probe`, `jackpot`, `takeover`, `shots` |
| A5 Content & endpoints | ≤ 4 h | See A5 steps below the table. | F1, F3, F5, F10, M14, M18, M21, M25, M26, M29, M34, M36 | `crawl`, `urls`, `js`, `refeed`, `params`, `content` |
| A6 Exposure validation | ≤ 1.5 h | nuclei non-intrusive full set (`-etags dos,fuzz,intrusive,bruteforce,default-login`); takeovers (nuclei, dnstake, baddns-heavy: CNAME/NS/MX/TXT/SPF/DMARC); cloud storage on derived names (S3Scanner/cloud_enum); TLS hygiene (`tlsx -expired -self-signed -mismatched`); service-triggered checks (Jenkins/Grafana/Kibana/Swagger/GraphQL/Actuator → matching tags) | F3, F10, F14, F22, M4, M10, M39 | `nuclei`, `takeover` |
| A7 Correlate & monitor | ≤ 20 min | asset graph; ROI + correlation rules; `--prev` diff; monitoring cadence (discovery daily, takeover 8 h, TLS/cert 24 h, web 4 d; `nuclei -nt` on old assets, all templates on new ones); quick-rescan when nothing is new | F1, F7, F11, F12, F19, F22, M11, M28 | `dorks`, `diff`, `triage` |

A2 steps, in order:
1. Resolve everything.
2. Deep brute force per root (best-dns / n0kovo / all.txt; a fleet splits the *wordlist*).
3. NOERROR digging (`dnsx -rcode noerror`; skip on DNSSEC black lies).
4. Permutations round 1: alterx `-enrich`, gotator `-depth 1 -numbers 3 -mindup -adv -md`, dnsgen, level-aware env words and regulator (+ optional subwiz). Resolve the output.
5. Round 2, on new names only.
6. Recursion on the top-10 parents (passive + brute), including env-recursive `*.dev.` / `*.corp.`.
7. Records: `dnsx -recon`, SRV, NS delegation + AXFR per NS, NSEC walk.
8. PTR sweep over owned CIDRs (≤ 50k IPs).
9. TLS SAN harvest on 443 (`tlsx -p 443`).
10. Loop while new names appear (≤ 3 loops).
11. Deep random-label wildcard purge, then trusted re-validation.

A5 steps, in order:
1. Crawl with `katana -d 3 -jc -kf all`. Add headless on the **top-15** SPA hosts and a mobile-UA pass; exclude logout and destructive verbs; never `-aff`.
2. Live-validate the archive URLs.
3. JS pipeline: jsluice/xnLinkFinder → trufflehog/mantra → sourcemapper → new hosts back to A2.
4. ffuf (`-mc all -fc 404 -ac -sf -maxtime 900`, recursion 2) with target-specific + tech lists, placed at post-redirect app roots and inside asset dirs.
5. Method fuzzing.
6. API discovery: Kiterunner / OpenAPI / GraphQL detection (introspection only if allowed).
7. IIS shortnames.
8. Params on the top hosts: arjun/x8/paramminer, unfurl keys, `<input>`/JS-var scraping.
9. A 401/403 inventory (bypass only if the program allows it).
10. CMS detection.

### 7.5 `rapid` — Rapid: very fast pure passive (~2–3 min)
- **Purpose:** a first look in minutes with zero packets to the target: a raw subdomain inventory, archive URLs bucketed by bug class, a dork pack and a triage report. Use it for programs that forbid scanning, quick scope sanity checks, or a cheap daily new-asset diff (`--prev`).
- **Budget:** ~2–3 min (verified live: 129 s). Every command is time-boxed (`RAPID_BOX`): subs_passive 100 s, archive 90 s; with `--resolve`, resolve 200 s and takeover_passive 30 s (adds ~2–3 min).
- **Contact:** L0, third-party APIs and archives only. `--resolve` → L1 (public resolvers only).
- **No scope file, no prompt:** without `-s` it auto-scopes to the roots and all their subdomains (`.‹root›` rules), and it never shows the authorization prompt, because nothing reaches the target.
- **Never:** HTTP or TLS to target hosts, port scans, brute force, permutations, crawling, live JS fetching, nuclei.
- **Modelled on:** the cheapest slice of Q1/Q2: TomNomNom's assetfinder/waybackurls pipe (M8), the PD passive set (M22, F10), Findomain (F16) and theHarvester's no-contact P0 collection (F13), all run in parallel under a hard box.

| Phase | Box | What runs · guards | Drawn from | `recon.sh` stage |
|---|---|---|---|---|
| R0 Preflight | seconds | roots → auto-scope if no `-s`; no authorization prompt; cached resolver lists (used only with `--resolve`) | F1, F3 | setup |
| R1 Parallel passive subdomains | ≤ 100 s | **every source at once**: subfinder (default sources, no `-all`, `-max-time 1`), assetfinder, findomain, crt.sh JSON, Cert Spotter, ip.thc.org, Chaos (with `PDCP_API_KEY`), github-subdomains (with `GITHUB_TOKEN`) → merge → scope | M8, M22, F10, F16 | `subs_passive` |
| R2 Archive URLs + hosts | ≤ 90 s | gau `--providers wayback,otx,urlscan --timeout 30` ∥ waybackurls → scope → `uro`; archive-only hostnames folded back into `subs/all.txt` | M8, M36 | `archive` |
| R3 DNS validation (optional) | ≤ 200 s + 30 s | `--resolve` only: puredns (or dnsx) resolve via public resolvers, `--wildcard-tests 30`; massdns CNAME sweep over **all** names → NXDOMAIN check on the unique CNAME targets → dangling CNAMEs + takeover-prone providers (no HTTP) | F18, M10 | `resolve`, `takeover_passive` |
| R4 URL buckets + dork pack | seconds | merge URLs, extract JS URLs; Google/GitHub/Shodan/Censys/FOFA/urlscan query pack (generated, not executed) | M18, M33 | `urls`, `dorks` |
| R5 Diff + triage | seconds | `--prev` diff → `new/`; triage report (subdomains, URL buckets by bug class, takeover candidates with `--resolve`) | F7, M28 | `diff`, `triage` |

Rapid output is an **unvalidated** inventory: names are not resolved unless `--resolve` is set, and nothing is probed. Hand the result to `quick` or `fast` when you need live data. Skill: [recon-rapid](../../recon-rapid/SKILL.md).

**Mode router** (scope tiers from M19; ceilings from Part 6):
- **"Give me something in 2–3 minutes", a cheap daily new-asset diff, or a quick scope sanity check:** `rapid` (pure passive; add `--resolve` for DNS validation and the dangling-CNAME signal).
- **The program forbids automated scanning, the work is pre-engagement, or stealth is needed:** `passive`. Add `--strict` if even DNS resolution is unwelcome.
- **"I want to hunt in 15 minutes":** `quick`, then optionally `fast` on its top-N.
- **New program, normal rules, one sitting (single wildcard or URL scope):** `fast`.
- **Wide wildcard or org-level scope, long engagement, or a baseline before monitoring:** `active` (+ fleet), then monitoring cadence via `--prev`.
- **Always:**
  - Stay inside scope and keep one global request budget.
  - Re-validate DNS on trusted resolvers and filter wildcards before brute force.
  - Gate permutations by count.
  - Send new hostnames from any phase back to resolution.

---

## Part 8 — Standards mapping

| Our phase (modes · phase IDs) | OWASP WSTG v4.2 | PTES Intelligence Gathering | MITRE ATT&CK TA0043 | NIST SP 800-115 |
|---|---|---|---|---|
| Preflight: scope, RoE, budget, calibration (R0 Q0 P0 FA0 A0) | — | Target selection (scope, RoE, time, end goal); identify protection mechanisms | — | Planning phase |
| Horizontal / org expansion (P1, A1) | INFO-01 | Corporate OSINT: logical (partners, acquisitions), infrastructure (netblocks), financial (EDGAR); external footprinting – passive (WHOIS, BGP looking glasses) | T1591.002, T1590.001, T1590.005, T1596.002 | Discovery – info gathering (host names/IPs via DNS, WHOIS) |
| Passive subdomains: APIs, CT, pDNS, archive hosts (R1 R2 Q1 Q2 P2 FA1) | INFO-01; INFO-04 (DNS / web-based DNS search) | External footprinting – passive | T1596.001, T1596.003, T1593.002 | Discovery – info gathering |
| Passive infra: InternetDB/Shodan/Censys, historical IPs (P3) | INFO-04 (passive) | External footprinting – passive | T1596.005, T1596.004, T1597.002 | Discovery – info gathering |
| Archive / passive URL intel (R2 Q2 P4) | INFO-01, INFO-05 (archived content) | Electronic OSINT (document metadata, marketing) | T1593.002 | Discovery – info gathering |
| Code, leaks, people (R4 P5) | INFO-01 | Corporate OSINT (job postings, email format); Individual OSINT | T1593.003, T1593.001, T1589.002, T1589.003, T1597 | Discovery – employee names/contacts |
| Resolve + wildcard filter (R3 Q3 P3 FA2 A2) | INFO-04 | Semi-passive (published name servers); forward DNS | T1590.002 | Discovery – host names via DNS |
| Active DNS: brute, perms, NOERROR, AXFR, NSEC, PTR (FA2 A2) | INFO-04 (zone transfers, reverse-IP) | External footprinting – active: DNS discovery, forward/reverse DNS, DNS brute force, zone transfer | T1595.003, T1590.002 | §4 network discovery (active) |
| TLS SAN / cert harvest (FA2 A2) | INFO-04 | Active footprinting: banner grabbing | T1595.001 (handshakes), T1596.003 (CT side) | §4 port & service identification |
| CDN / WAF / LB classification (FA0 FA4 A0 A3 A4) | INFO-10 | Identify protection mechanisms | T1590.006, T1596.004 | Discovery – application/service info |
| Port scan + service fingerprint — **excluded from every mode (owner policy)**; passive port data only (P3) | INFO-04 (non-standard ports) | Active footprinting: port scanning, banner grabbing | T1595.001, T1592.002 | §4 port & service identification |
| HTTP probe + tech fingerprint (Q4 FA4 A4) | INFO-02, INFO-08 (INFO-09 merged) | Active footprinting: web application discovery | T1592.002, T1594 | §4 port & service ID (banner grabbing) |
| Vhost / base-path / origin discovery (A3 A4) | INFO-04 (virtual hosts, base URLs) | Active footprinting: virtual host enumeration | T1595.003, T1590.005 | §4 network discovery |
| Metafiles, crawl, JS mining (Q5 FA5 FA6 A5) | INFO-03, INFO-05, INFO-06, INFO-07 | Active footprinting: web application discovery | T1594, T1595.003 | Discovery – info gathering |
| Content / param / API discovery (FA7 A5) | INFO-06; INFO-04 (base URLs) | Active: hidden-content search ("unpublished directories") | T1595.003 | §4 target identification |
| Exposure checks: takeover, non-intrusive templates, cloud storage, TLS (Q6 FA5 FA7 A6) | INFO-02/08 as inputs; beyond INFO: WSTG-CONF-10 subdomain takeover, CONF-11 cloud storage [recall] | hand-off to Vulnerability Analysis | T1595.002 | §4 vulnerability scanning; Discovery part 2 (vulnerability analysis) |
| Correlate, ROI, diff, monitor (R5 Q7 P6 FA8 A7) | INFO-10 (architecture map as output) | External footprinting → target list (version mapping, patch levels, weak web apps) | tag every finding | Reporting; attack → discovery feedback loop |
| Phishing for information | — | — | T1598 | §5 social engineering |

The phishing row has no counterpart in any mode: it is never part of recon and is out of scope.

**Coverage by mode** (● full · ◐ partial · — none):

| Mode | INFO-01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 | PTES | ATT&CK | NIST 800-115 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `rapid` | ◐ | — | — | ◐ | ◐ | — | — | — | →08 | — | passive (+ semi-passive with `--resolve`) | T1596.001/.003, T1593.002 (+ T1590.002 with `--resolve`) | Discovery – info gathering only |
| `quick` | ◐ | ● | ◐ | ◐ | — | — | — | ● | →08 | — | Level 1 (compliance-driven) | T1596.001/.003, T1590.002, T1592.002, T1594, T1595.002 (light) | Discovery (part 1) |
| `passive` | ● | — | — | ◐ | ◐ | — | — | — | →08 | — | passive (+ semi-passive resolution) | T1596.*, T1593.*, T1597, T1589.002/.003, T1590.001/.002/.005, T1591.002 | Discovery – info gathering only |
| `fast` | ● | ● | ● | ◐ | ◐ | ◐ | — | ● | →08 | ◐ | Level 1–2 | + T1595.001/.002/.003, T1594, T1590.006 | Discovery parts 1–2 |
| `active` | ● | ● | ● | ● | ● | ● | ● | ● | →08 | ● | Level 2 (best practice) | full TA0043 except T1598 | Discovery + attack→discovery loop |

---

The count: 39 hunter methodologies (M1–M39) + 33 frameworks/pipelines/standards (F1–F33) = 72 numbered slots. Six cross-listed pairs are merged:

| Merged pair | Full entry |
|---|---|
| M13 = F1 | reconFTW |
| M38 = F2 | Osmedeus |
| M35 = F4 | Amass |
| M20 = F7 | Ars0n |
| F25 = M2 | TBHM v4 |
| F26 = M15 | HackTricks |

That leaves 66 distinct numbered entries; adding 6 honorable mentions (H1–H6) gives 72 distinct entries, one `###` heading each.

**Total: 72 methodologies/frameworks surveyed**

<!-- count-check: 72 -->
