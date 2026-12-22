# Subdomain Takeover Technique Catalog (55+)

The core of this skill. Each entry (`▸`) is a distinct technique with a concrete
fingerprint / claim-procedure and when to use it. Grouped §A–§E. Foundation is
EdOverflow's **can-i-take-over-xyz**, OWASP WSTG/cheat-sheet, HackTricks, PayloadsAllThe-
Things, Patrik Hudak's research, and Infoblox/Eclypsium "Sitting Ducks." Per-service deep
procedures live in `04`; DNS-level variants in `05`; impact in `06`. **Claim responsibly**:
one benign marker, then release (`02`). Status notes reflect 2024-2026 — re-check can-i-
take-over-xyz before claiming.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

> **Count check:** §A 8 · §B 26 · §C 10 · §D 5 · §E 8 = **57** distinct techniques.
> Pick detection by record type (`02`), service by fingerprint (`04`), impact by trust (`06`).

---

## §A — Detection & fingerprinting primitives

**▸ A1. CNAME-chain resolution ★.** Follow every hop; the dangle is often one deeper.
```bash
dig +noall +answer sub.target.com          # sub → CNAME <handle>.provider.tld → ...
dig +noall +answer <handle>.provider.tld    # resolve the TARGET, not just the sub
```

**▸ A2. NXDOMAIN-on-target signal ★.** For Class-A providers (Heroku/Azure/Beanstalk/
Discourse), the subdomain's CNAME is valid but its *target* NXDOMAINs.
```bash
dig <app>.herokudns.com +short      # empty + status NXDOMAIN = classic dangle
```

**▸ A3. Body-fingerprint match (Class B).** Target resolves; the unbound-resource page body
carries a provider-specific string (`04` table).
```bash
curl -sk https://sub.target.com | grep -F "There isn't a GitHub Pages site here."
```

**▸ A4. SERVFAIL / REFUSED delegation probe.** A delegated NS that fails to answer
authoritatively = lame delegation / NS-takeover candidate (`05`).
```bash
dig +trace sub.target.com ; dig @ns-of-record sub.target.com   # SERVFAIL/REFUSED?
```

**▸ A5. Historical-DNS diff.** SecurityTrails/VirusTotal passive DNS shows a subdomain's
*past* CNAME targets; a target that changed or vanished flags a likely dangle to probe.

**▸ A6. CT-log harvest of abandoned names.** Names that got a cert then went dark
(`crt.sh %.target.com`) are prime dangles — provisioned, then the service was dropped.

**▸ A7. Wildcard-DNS sanity check ⚑.** Detect `*.target.com` before concluding; it makes
every name resolve and both masks and fakes dangles.
```bash
dig random-$RANDOM.target.com +short        # resolves? wildcard present → re-reason
```

**▸ A8. Provider-agreement check.** Confirm CNAME chain + response headers (`Server`,
`Via`, `X-Served-By`) + TLS SAN all point at the same provider before trusting a body
match (defeats WAF/parked-page false positives).

---

## §B — Per-service CNAME takeover techniques

Each entry: fingerprint → claim action → status. **Register the exact handle the CNAME
targets**, bind it, serve one marker, release. Full steps + proof in `04`.

**▸ B1. AWS S3 ★.** Fingerprint `The specified bucket does not exist` / XML `NoSuchBucket`.
Create a bucket with the **exact** name in the CNAME target; enable static website hosting.
Status: **Vulnerable** (bucket names are global, first-come). ⚑ name is region-global.

**▸ B2. AWS CloudFront.** Fingerprint `ViewerCertificateException` / 403 for a CNAME with no
distribution. Create a distribution with that **alternate domain name (CNAME)**. Status:
**Not vulnerable** in general — AWS now requires you to own/verify the alt-domain (cert),
so treat as edge case; still check for legacy/misowned distributions.

**▸ B3. AWS Elastic Beanstalk.** CNAME to `*.elasticbeanstalk.com`, target NXDOMAIN.
Create an EB environment reusing the freed **environment CNAME** (region-specific:
`<env>.<region>.elasticbeanstalk.com`). Status: **Vulnerable** (region-dependent).

**▸ B4. Microsoft Azure (multi-target) ★.** CNAME to `*.azurewebsites.net`, `*.cloudapp.net`,
`*.cloudapp.azure.com`, `*.trafficmanager.net`, `*.blob.core.windows.net`,
`*.azureedge.net`, `*.azurefd.net`, …; target NXDOMAIN. Create the matching Azure resource
(App Service / Cloud Service / Traffic Manager profile / Storage account / CDN / Front
Door) reusing the freed global name. Status: **Vulnerable** (many Azure namespaces are
first-come; see per-service nuance in `04`).

**▸ B5. GitHub Pages ★.** Fingerprint `There isn't a GitHub Pages site here.` CNAME to
`<user>.github.io`. Create a repo, add a `CNAME` file with `sub.target.com`, publish Pages.
Status: **Edge case** — GitHub now rejects a custom domain already *verified* by another
org; works when the domain is **unverified** and the Pages binding was freed.

**▸ B6. Heroku ★.** CNAME to `*.herokudns.com`/`*.herokuapp.com`, target NXDOMAIN,
`No such app`. Create an app, then `heroku domains:add sub.target.com`. Status: **Edge
case** — Heroku added custom-domain checks; exploitable when the app name/domain binding
was released and not re-verified.

**▸ B7. Fastly.** Fingerprint `Fastly error: unknown domain:`. Add the domain to a Fastly
service. Status: **Not vulnerable** generally — Fastly requires domain verification / TLS
setup; keep as historical/edge.

**▸ B8. Shopify.** CNAME to `shops.myshopify.com`; `Sorry, this shop is currently
unavailable.` Add the domain to a Shopify store. Status: **Edge case** — Shopify requires
domain ownership; historically exploitable, mostly fixed. ⚑ (Separate from the Shopify
`/discount` open-redirect, which is platform behavior, not takeover.)

**▸ B9. Zendesk.** `Help Center Closed`. Add the host as a Zendesk host-mapping.
Status: **Not vulnerable** — Zendesk verifies host mapping; legacy only.

**▸ B10. Netlify.** `Not Found - Request ID:`. Claim the Netlify site name / add custom
domain. Status: **Edge case** — depends on freed site name vs domain verification.

**▸ B11. Surge.sh ★.** `project not found`, CNAME to `*.surge.sh`. `surge` CLI, deploy to
the **exact project name** and `surge --domain sub.target.com`. Status: **Vulnerable**.

**▸ B12. Readme.io ★.** `The creators of this project are still working on making
everything perfect!`, CNAME to `*.readme.io`. Register the project subdomain, set the
custom domain. Status: **Vulnerable**.

**▸ B13. Tumblr.** `Whatever you were looking for doesn't currently exist at this address.`
Create a blog, add the custom domain. Status: **Edge case**.

**▸ B14. WordPress.com ★.** `Do you want to register .*.wordpress.com?`, CNAME to
`wordpress.com`. Claim the freed `*.wordpress.com` subdomain / map the domain. Status:
**Vulnerable** (freed subdomain handle).

**▸ B15. Pantheon ★.** `404 error unknown site!`. Add the domain to a Pantheon site.
Status: **Vulnerable**.

**▸ B16. Webflow.** `The page you are looking for doesn't exist or has been moved.`
Add the custom domain to a Webflow project. Status: **Edge case**.

**▸ B17. Ghost ★.** `Site unavailable` / `Failed to resolve DNS path for this host`,
CNAME to `*.ghost.io`. Claim the freed `*.ghost.io` handle / set custom domain. Status:
**Vulnerable** (freed handle).

**▸ B18. Statuspage (Atlassian).** Empty/`Not Found` page. Add the domain to a Statuspage.
Status: **Not vulnerable** — Atlassian verifies domain ownership; legacy only.

**▸ B19. Campaign Monitor ★.** `Trying to access your account?`. Configure the domain in a
Campaign Monitor account. Status: **Vulnerable** (verify current behavior).

**▸ B20. SendGrid.** Empty fingerprint; CNAME to SendGrid link/branded-domain host.
Status: **Not vulnerable** generally — but dangling SendGrid **link-branding/CNAME**
records are worth checking for mail-reputation abuse (`05`/`06`).

**▸ B21. Wix.** `Looks Like This Domain Isn't Connected To A Website Yet!`. Connect the
domain to a Wix site. Status: **Edge case**.

**▸ B22. Bitbucket ★.** `Repository not found`, CNAME to `*.bitbucket.io`. Create a repo
`<handle>.bitbucket.io` matching the target. Status: **Vulnerable**.

**▸ B23. Cargo Collective ★.** `404 Not Found` (Cargo-specific). Claim the Cargo site and
set the domain. Status: **Vulnerable**.

**▸ B24. Unbounce.** `The requested URL was not found on this server.` Status: **Not
vulnerable** — verifies domain; legacy only (⚑ generic fingerprint → high false-positive).

**▸ B25. Tilda.** `Please renew your subscription`. Status: **Edge case** — claim the
freed Tilda project and map the domain.

**▸ B26. Help Scout / Help Juice / JetBrains YouTrack / Strikingly / Uptimerobot /
Short.io / Gemfury / Ngrok / Uberflip (grouped) ★.** All **Vulnerable** freed-handle
providers with distinct fingerprints — `No settings were found for this company:` (Help
Scout), `We could not find what you're looking for.` (Help Juice), `is not a registered
InCloud YouTrack` (JetBrains), `PAGE NOT FOUND.` (Strikingly), `page not found`
(Uptimerobot), `Link does not exist` (Short.io), `404: This page could not be found.`
(Gemfury), `Tunnel .*.ngrok.io not found` (Ngrok), `The URL you've accessed does not
provide a hub.` (Uberflip). Claim the freed handle on each. (Full list + fingerprints: `04`.)

---

## §C — DNS record-type & infrastructure takeover variants

**▸ C1. Dangling NS → zone takeover ★.** One/more NS records delegate to a nameserver you
can control (expired NS domain, or cloud-DNS zone deleted but delegation left). Become
authoritative for the whole subtree. (`05` §B.)
```bash
dig sub.target.com NS +short ; for ns in $NSs; do dig @"$ns" sub.target.com SOA; done
```

**▸ C2. Cloud-DNS hosted-zone reclaim ★.** NS points into Route 53 / Azure DNS / NS1 /
DigitalOcean / Cloudflare, but the hosted zone was deleted. Re-create a zone of the same
name in the same provider until you're assigned the delegated nameserver set. (`05` §B.)

**▸ C3. Lame-delegation / "Sitting Ducks" ★.** Registrar set NS before the DNS provider's
zone existed, *and* the provider doesn't verify account ownership → claim the domain at the
provider without any registrar access (Infoblox/Eclypsium 2024). (`05` §B.)

**▸ C4. Expired-nameserver-domain takeover.** The NS hostname's *registrable domain* is
expired/available — buy it, stand up a nameserver, answer for the delegated zone. (`05` §B.)

**▸ C5. Dangling MX → inbound interception ★.** MX points at a freed mail resource / a
host that is itself a dangling CNAME. Claim it to receive the domain's mail (resets, SSO,
verifications). (`05` §D, `06`.)

**▸ C6. Dangling MX → authenticated spoofing.** Reclaim a sender/host still authorized by a
lingering SPF `include:`/`a`/`mx` or an unrotated DKIM selector → send mail that passes
SPF/DKIM/DMARC. (`05` §D, `06`.)

**▸ C7. Dangling A/AAAA → cloud-IP reclaim.** A-record to a released elastic/public cloud
IP. Allocate resources in the same provider/region to land on that IP, then serve content.
(`05` §A.) ⚑ probabilistic; document the technique even when you can't win the IP race.

**▸ C8. Dangling A → shared-hosting / PaaS IP.** A-record to a shared-hosting or legacy
PaaS IP where you can register a vhost for that hostname (older Heroku/GitHub apex-IP
cases). Bind the hostname on the platform at that IP.

**▸ C9. Expired-domain CNAME.** CNAME target's *registrable domain* is expired/available
(not a SaaS handle) — register the whole domain and serve the hostname. Common with dead
vendor/partner/CDN domains. (`05` §E.)

**▸ C10. TXT/SPF/verification-record abuse.** A dangling TXT (domain-verification token,
SPF `include:` of a dead provider) lets you pass a provider's "prove you own this domain"
check or widen SPF — chain into claiming an otherwise-verified SaaS binding. (`05` §D.)

---

## §D — Broken-link, second-order & content hijack

**▸ D1. Broken-link hijacking (BLH) ★.** A live page links to / embeds a resource on an
**expired external domain or dead social handle**. Register it; control the linked content/
destination. Scope = anywhere the app renders attacker-reclaimable external references.
(`05` §E.)

**▸ D2. Second-order script takeover ★.** A fully-owned page loads
`<script src="//widget.lapsed-vendor.com/x.js">` from a takeover-able host. Take over that
host → your JS runs in the referencing origin = **XSS** without touching the app's own DNS.
(`05` §E; impact `06` → `../xss`.)

**▸ D3. Second-order CSS/font `@import`.** A stylesheet `@import`/`url()` / web-font from a
reclaimable host → CSS injection / exfil channel, and sometimes script via CSS-in-HTML
contexts. (`05` §E.)

**▸ D4. Config/JSON/CORS-endpoint takeover.** App fetches runtime config / feature flags /
API base from a dangling host → control app behavior, inject endpoints, or satisfy a CORS
allowlist that trusts the reclaimed origin. (`05` §E; `../cors`.)

**▸ D5. Subresource / CDN-asset reclaim.** A dangling `cdn.`/`assets.`/`static.` subdomain
(itself a CNAME takeover) that the main app loads scripts/styles from → second-order XSS on
the main app via the subdomain you now control. (Chains §B takeover into §D impact.)

---

## §E — Exploitation & impact techniques

**▸ E1. Domain-scoped cookie theft ★.** If a cookie is set `Domain=.target.com`, the
browser sends it to your taken-over `sub.target.com`; read it from your request logs.
(`06`.)

**▸ E2. Stored XSS in parent cookie scope ★.** Serve JS from the taken subdomain; it runs
same-site and can ride/read domain-scoped cookies and session state. (`06` → `../xss`.)

**▸ E3. CSP allowlist residency ★.** The parent's `script-src`/`connect-src` trusts
`*.target.com` or your specific subdomain → your scripts/fetches execute under the
parent's CSP. (`06` → `../xss` §05.)

**▸ E4. CORS trust abuse.** The parent reflects/allows `*.target.com` as a trusted origin →
from the taken subdomain, read cross-origin responses with credentials. (`06` → `../cors`.)

**▸ E5. OAuth trusted-subdomain `redirect_uri` ★.** An authorization server allows any
`*.target.com` (or the taken subdomain) as a redirect target → host a page that captures
the `code`/token → account takeover. (`06` → `../oauth-saml`.)

**▸ E6. Phishing on a trusted name.** Serve a credential/2FA form with a valid TLS cert on
a real target subdomain — no browser warning, maximal credibility. (`06`.)

**▸ E7. Email interception → account recovery ★.** Via dangling MX, receive the victim
domain's password-reset / SSO / verification mail → reset accounts. (`05` §D, `06`.)

**▸ E8. Zone-wide hijack (NS).** With an NS takeover, mint arbitrary records under the
subtree, answer ACME challenges, issue TLS for any name, and chain every impact above
across the whole delegation. (`05` §B, `06`.)

---

## Choosing fast

- See a CNAME to a provider? → §A1/A2/A3 to detect, then the matching §B entry + `04`.
- Target NXDOMAINs? → Class-A provider (§A2); confirm re-registerable before claiming.
- NS/MX/A record? → §C and `05`.
- App loads an external script/style/config? → §D (second-order / BLH).
- Confirmed control? → §E / `06` to establish the highest realistic impact, then report.
- Scaling a wide scope? → `07` tooling + `08` methodology; manual-verify every hit.
