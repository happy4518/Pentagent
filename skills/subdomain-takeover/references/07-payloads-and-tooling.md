# Payloads & Tooling

Copy-paste command and fingerprint library for finding, confirming, and responsibly
proving subdomain takeovers. Every automated hit is a **lead, not a finding** — manual-
confirm per `02` before claiming. Keep the proof marker benign and short-lived.

Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## The benign proof-marker approach ★

The only content you ever serve on a claimed resource:

```html
<!-- subdomain-takeover-poc ‹CANARY› — authorized security test, no data collected, contact ‹you› -->
<!doctype html><title>takeover-poc-‹CANARY›</title>
<h1>Authorized subdomain-takeover PoC</h1>
<p>Marker: ‹CANARY›. This resource was claimed to prove control and will be released.</p>
```
Or a single file: `https://sub.target.com/‹CANARY›.txt` containing `‹CANARY›`.
- **No JavaScript, no redirects, no forms, no third-party calls, no realistic content.**
- For **NS**: publish only `takeover-poc.sub.target.com TXT "‹CANARY›"`.
- For **MX**: send yourself one test message; don't read real mail.
- Screenshot + save `dig`/HTTP capture + provider dashboard, then **release**:
  `aws s3 rb … --force` / delete app / `surge teardown` / delete hosted zone, etc.

Use a unique `‹CANARY›` per subdomain so the proof maps to exactly one record.

---

## DNS / resolution library

```bash
# classify a single host
dig +noall +answer sub.target.com                 # CNAME/A chain
dig +noall +answer sub.target.com NS              # delegation
dig target.com MX +short                          # mail
dig +trace sub.target.com                         # follow delegation; spot SERVFAIL/NXDOMAIN
dig +short <handle>.herokudns.com                 # resolve the CNAME TARGET (NXDOMAIN signal)

# wildcard check (do this first)
dig random-$RANDOM.target.com +short              # resolves → wildcard present

# NS takeover probe
for ns in $(dig +short sub.target.com NS); do
  echo "== $ns =="; dig @"$ns" sub.target.com SOA +noall +comments   # SERVFAIL/REFUSED = lame
  dig +short "$ns" || echo "NS host NXDOMAIN → check if its domain is registerable"
done

# MX / SPF / DKIM dangle probe
for mx in $(dig +short target.com MX | awk '{print $2}'); do dig +short "$mx"; done
dig target.com TXT +short | grep -i spf
dig ‹selector›._domainkey.target.com TXT +short
```

---

## Enumeration → candidate pipeline (wide scope)

```bash
# 1. subdomains (→ ../recon-info-disclosure for the full catalog)
subfinder -d target.com -all -silent > subs.txt
amass enum -passive -d target.com >> subs.txt
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' >> subs.txt
sort -u subs.txt -o subs.txt

# 2. resolve + keep CNAMEs pointing off-domain (likely third-party backings)
dnsx -l subs.txt -cname -resp -silent

# 3. run takeover fingerprinting (two tools — different signature sets)
subzy run --targets subs.txt --hide_fails
dnsReaper file --filename subs.txt
nuclei -l subs.txt -t http/takeovers/ -silent          # update templates first

# 4. second-order dependency hosts referenced by live apps
katana -u https://app.target.com -jc -silent | grep -oE 'https?://[^"]+' \
  | unfurl -u domains | sort -u > ext-hosts.txt
subzy run --targets ext-hosts.txt --hide_fails
```
⚑ Cross-run `subzy` + `nuclei` + `dnsReaper`; none covers every provider, and all produce
false positives on live-app 404s / parked pages / WAFs. Manual-confirm each hit (`02`).

---

## Tool reference

### Takeover scanners (DNS + fingerprint)
- **subzy** (`secinto/subzy`) — matches **can-i-take-over-xyz** fingerprints against live
  HTTP responses; good verifier. `subzy run --targets subs.txt` / `--target sub.target.com`.
- **subjack** (`haccer/subjack`) — classic Go scanner; concurrent, flags dangling CNAMEs to
  unclaimed services. `subjack -w subs.txt -t 100 -ssl -c fingerprints.json -v`. Reports
  *candidates* → verify manually.
- **nuclei takeover templates** (`http/takeovers/`) — ~70+ templated checks incl. specific
  providers/CVEs. `nuclei -update-templates` then `-t http/takeovers/`.
- **dnsReaper** (`punk-security/dnsReaper`) — 50+ signatures, confidence labels, works from
  a provider's zone data or a file; `--pipeline` exits non-zero on detection (CI). Docker:
  `punksecurity/dnsreaper`.
- **dnstake** (`pwnesia/dnstake`) — focused on **NS** takeover / dangling delegation.
- **baddns** (`blacklanternsecurity/baddns`) — CNAME/NS/MX/TXT checks "and other DNS
  tomfoolery"; integrates with BBOT.
- **Subdominator**, **subtake**, **dnscheck** (`mdeous`) — alternates with differing
  fingerprint sets; useful as a third opinion.

### Fingerprint source of truth
- **EdOverflow/can-i-take-over-xyz** — the status DB (`Vulnerable` / `Edge case` /
  `Not vulnerable`, `nxdomain` flag); `fingerprints.json` drives subzy/subjack. **Re-check
  before every claim.** Mirror refs: OWASP **Subdomain Takeover Prevention Cheat Sheet**,
  OWASP **WSTG WSTG-CONF-10**, HackerOne "A Guide To Subdomain Takeovers 2.0", HackTricks
  "Domain/Subdomain takeover", PayloadsAllTheThings.

### Supporting recon (→ `../recon-info-disclosure`)
- `subfinder`, `amass`, `assetfinder`, `github-subdomains`, `crt.sh` (CT logs) — enumeration.
- `dnsx`, `puredns`/`massdns`, `shuffledns` — resolution at scale.
- `dnsgen`, `gotator`, `altdns` — permutation (dev/old/service names dangle often).
- SecurityTrails / VirusTotal **historical DNS** — spot changed/removed CNAME targets.
- `katana`, `gau`, `waybackurls`, `unfurl` — pull external dependency hosts for second-order.

### Claim/provider tooling (for the actual PoC)
- `aws` CLI (S3 `mb`/`website`/`rb`; Beanstalk; Route 53), `az` CLI (App Service, Storage,
  Traffic Manager, CDN/Front Door, DNS), `gcloud`, `heroku`, `surge`, `gh` (Pages), and each
  SaaS dashboard's **add-custom-domain** flow. Register only the exact targeted handle;
  release immediately after proof.

---

## Quick fingerprint grep table (high-signal, Vulnerable providers)

```text
S3              The specified bucket does not exist | <Code>NoSuchBucket</Code>
GitHub Pages    There isn't a GitHub Pages site here.
Surge.sh        project not found
Ghost           Site unavailable | Failed to resolve DNS path for this host
WordPress.com   Do you want to register .*.wordpress.com?
Bitbucket       Repository not found
Readme.io       The creators of this project are still working on making everything perfect!
Pantheon        404 error unknown site!
Help Scout      No settings were found for this company:
Help Juice      We could not find what you're looking for.
Strikingly      PAGE NOT FOUND.
Ngrok           Tunnel .*.ngrok.io not found
Gemfury         404: This page could not be found.
Uptimerobot     page not found
Short.io        Link does not exist
JetBrains       is not a registered InCloud YouTrack
Agile CRM       Sorry, this page is no longer available.
Anima           The page you were looking for does not exist.
Campaign Monitor Trying to access your account?
HatenaBlog      404 Blog is not found
SurveySparrow   Account not found.
Uberflip        The URL you've accessed does not provide a hub.
Heroku          No such app                                 (+ NXDOMAIN on *.herokudns.com)
Azure/Beanstalk/Discourse   (no body — NXDOMAIN on the CNAME target)
```
⚑ Generic strings (`404 Not Found`, `The requested URL was not found on this server.`)
belong to Cargo / Unbounce etc. — confirm the provider via CNAME + headers before trusting
them (`02` A8). Full table incl. edge/not-vulnerable services: `04`.
