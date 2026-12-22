# Detection & Fingerprinting

Finding a takeover is a two-step proof: **(1)** a DNS record points at a resource, and
**(2)** that resource is unclaimed *and* re-registerable. Step 1 is DNS. Step 2 is a
provider fingerprint plus a check on the provider itself. The whole discipline exists to
avoid the dominant false positive — a plain 404 from a live app looks nothing like a
takeover, but scanners report both.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## Step 0 — enumerate subdomains (→ `../recon-info-disclosure`)

Takeover hunting is only as good as your subdomain list. Pull the fullest set you can; dead
and forgotten names are *exactly* the ones that dangle. Use the `recon-info-disclosure`
skill's enumeration catalog; the essentials:

- **Passive / CT logs:** `crt.sh` (`%.target.com`), `subfinder`, `amass enum -passive`,
  `assetfinder`, Censys/Shodan, `github-subdomains`. CT logs surface names that were
  provisioned (got a cert) then abandoned — prime dangling candidates.
- **Historical:** `gau`, `waybackurls`, VirusTotal, SecurityTrails **historical DNS**
  (shows a subdomain's past CNAME targets — a changed/removed target hints at a dangle).
- **Active:** `puredns`/`massdns` + `shuffledns` with a big wordlist; permutation with
  `dnsgen`/`gotator`/`altdns` (dev/staging/old-service permutations dangle often).
- **Dangling-prone sources:** old `README`/docs, `security.txt`, status pages, marketing
  microsites, `*-staging`, `*-old`, `vendor`/`partner`/`careers`/`blog`/`shop`/`help`/
  `status`/`cdn`/`assets` names — SaaS-backed subdomains that outlive their service.

⚑ Enumerate recursively: dangling NS delegations create *subzones*; names under a taken-
over NS won't appear in CT logs. Re-enumerate after you find a delegation.

---

## Step 1 — resolve the record and classify it

```bash
dig +noall +answer sub.target.com                 # see CNAME/A/AAAA chain
dig +noall +answer sub.target.com NS              # delegation?
dig +noall +answer target.com MX                  # mail?
dig +trace sub.target.com                         # follow delegation, spot SERVFAIL/NXDOMAIN
```

Classify by what you see:

- **CNAME → third-party provider domain** (`*.github.io`, `*.herokudns.com`,
  `*.s3.amazonaws.com`, `*.azurewebsites.net`, `*.ghost.io`, `*.surge.sh`, …) → CNAME-
  takeover candidate. Follow the *whole* chain: CNAME→CNAME→A. The dangle can be two hops
  down.
- **NS records** that don't match the apex's nameservers, or that **SERVFAIL/REFUSED** →
  delegation-takeover candidate (`05`).
- **MX** to a SaaS mail host → mail candidate (`05`).
- **A/AAAA into a cloud range** with nothing serving → IP-reclaim candidate (`05`).

⚑ **Resolve the CNAME *target* directly**, not just the subdomain:
```bash
dig +noall +answer <handle>.herokudns.com         # NXDOMAIN here = classic Heroku dangle
```

---

## Step 2 — the NXDOMAIN / SERVFAIL vs 404-fingerprint distinction ★

There are **two fundamentally different detection signals**, one per provider class. Using
the wrong one is the single biggest source of errors.

### Class A — NXDOMAIN providers (the CNAME *target* doesn't resolve)

For providers that return your content on a hostname that only exists while the resource
exists, a freed resource means the **CNAME target returns NXDOMAIN**. The subdomain's CNAME
is valid DNS, but resolving the *target* fails.

- can-i-take-over-xyz marks these `"nxdomain": true`: **Heroku** (`*.herokudns.com`),
  **Microsoft Azure** (`*.azurewebsites.net`, `*.cloudapp.net`, `*.cloudapp.azure.com`,
  `*.trafficmanager.net`, `*.blob.core.windows.net`, …), **AWS Elastic Beanstalk**
  (`*.elasticbeanstalk.com`), **Discourse** (`*.trydiscourse.com`), and others.
- Signal: `dig <target>` → `status: NXDOMAIN`. That is the takeover indicator.
- ⚑ `elb.amazonaws.com` (ELB) is *also* NXDOMAIN-on-delete but **not vulnerable** — you
  cannot re-register a specific ELB DNS name. NXDOMAIN alone is necessary, not sufficient;
  the provider must allow re-registration of the same name.

### Class B — fingerprint providers (the target resolves; the *page body* tells you)

The CNAME target still resolves (it's the provider's shared frontend, e.g. GitHub Pages'
IPs, S3's regional endpoint), and the provider returns a **specific error/claim page** for
an unbound host. You match the exact string.

- S3: `The specified bucket does not exist` (`NoSuchBucket` in XML).
- GitHub Pages: `There isn't a GitHub Pages site here.`
- Fastly: `Fastly error: unknown domain:`
- Surge.sh: `project not found`
- Ghost: `Site unavailable` / `Failed to resolve DNS path for this host`
- WordPress.com: `Do you want to register .*.wordpress.com?`
- …full table in `04`.

### SERVFAIL / REFUSED — the delegation signal

For NS takeover: a delegated nameserver that returns **SERVFAIL** or **REFUSED** (lame
delegation), or whose own domain **NXDOMAINs**, means the zone has no authoritative server
you don't control (`05` §B).

---

## Step 3 — fingerprint, then verify on the provider (don't trust the string alone)

A matched fingerprint is a *candidate*. Before claiming:

1. **Confirm it's the real provider**, not a WAF/error page that happens to contain the
   string. Check response headers (`Server:`, `Via:`, `X-Served-By:`, provider-specific
   headers), TLS cert SAN, and the CNAME chain all agree.
2. **Check the provider actually frees the name.** Many providers moved to domain-
   verification; a fingerprint can persist while the name is *not* re-registerable (that's
   the difference between `Vulnerable`, `Edge case`, and `Not vulnerable` in can-i-take-
   over-xyz).
3. **Try to register the handle** on the provider (this *is* the proof) — but stop the
   moment you've bound it and shown control (Step 5).

---

## The can-i-take-over-xyz methodology

EdOverflow's **can-i-take-over-xyz** is the canonical, community-maintained status
database. Each entry carries:

- **Service** name and the **CNAME**/target pattern,
- the **Fingerprint** string to match,
- a **Status**: `Vulnerable` (claimable now), `Edge case` (claimable only under specific
  conditions — e.g. GitHub unverified custom domain, Heroku freed app name), or
  `Not vulnerable` (provider verifies ownership / cannot be re-registered),
- **`nxdomain`**: whether the signal is NXDOMAIN-on-target (Class A) vs body fingerprint
  (Class B).

Use it as the source of truth for *current* exploitability, because fingerprints and
provider policies change constantly. The machine-readable list lives at
`fingerprints.json` in the repo and drives tools like `subzy`. (`04` reproduces the table
with 2024-2026 notes; always re-check the live repo before claiming.) Mirror references:
OWASP **Subdomain Takeover Prevention Cheat Sheet** and the OWASP **WSTG** test
`WSTG-CONF-10`.

---

## Automated detection discipline (avoid false positives)

Scanners (`subjack`, `subzy`, `nuclei` takeover templates, `dnsReaper`, `dnstake`) match
DNS + fingerprints at scale, but **a hit is a lead, not a finding**. Known pitfalls:

- ⚑ **Live-app 404 ≠ takeover.** An app that returns 404/`Not Found` for an unknown path
  trips naïve matchers. Confirm the response is the *provider's unbound-resource* page, not
  the *app's* 404.
- ⚑ **Parked / for-sale / WAF pages** contain "not found"-style text and match loose rules.
- ⚑ **Stale fingerprints** flag providers that have since added verification (false
  positive) or miss providers that changed their error page (false negative). Keep
  templates/signatures updated; cross-run two tools (they carry different fingerprint sets).
- ⚑ **Geo/edge variance.** CDNs return different bodies per PoP; resolve and fetch from
  multiple vantage points before concluding.
- ⚑ **Wildcard DNS** (`*.target.com → A x.x.x.x`) makes *every* name "resolve" and can mask
  or fake dangles — detect the wildcard first (`dig random-$RANDOM.target.com`).

**Rule:** every automated hit gets manual confirmation — correct provider, genuinely
unclaimed, actually re-registerable — before you attempt a claim.

---

## Responsible-claim rules (do this every time)

When a candidate is confirmed re-registerable:

1. **Claim the minimum.** Register only the specific handle/bucket/app/env that the CNAME
   targets. Don't grab extra names.
2. **Serve one benign marker, nothing else.** A static page or file proving control:
   `<!-- subdomain-takeover-poc <CANARY> — authorized test, contact <you> -->` in the HTML,
   or a file at `https://sub.target.com/<CANARY>.txt`. No JS, no data collection, no
   redirect, no real-looking content.
3. **Capture proof fast:** screenshot the marker loading over `sub.target.com`, save the
   HTTP response + `dig` output + the provider dashboard showing the resource is now yours.
4. **Release immediately.** Delete the resource / app / bucket / zone right after proving
   control. Don't leave a claimed subdomain live — someone malicious could use it, and
   holding it harms the program.
5. **Report at once**, with the claim timestamp and the release timestamp, so the owner can
   remove the dangling record.

⚑ Never claim a resource outside scope, never host content that could receive real user
traffic or mail, and for **MX/NS** takeovers prove control with a benign, non-intercepting
configuration (e.g. an authoritative zone that answers only a TXT marker; a mail setup that
doesn't actually read victim mail) — or demonstrate the *capability* without capturing real
mail. Describe intended impact in prose instead of exercising it on real users.
