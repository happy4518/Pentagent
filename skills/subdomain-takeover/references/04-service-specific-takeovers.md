# Service-Specific Takeovers

The big enumerated set: per-service **fingerprint → claim procedure → proof → 2024-2026
status**. Source of truth is EdOverflow's **can-i-take-over-xyz** (`fingerprints.json`) plus
provider docs; fingerprints and policies change constantly, so **re-check the live repo
before claiming**. Status values: **Vulnerable** = claimable now · **Edge case** =
claimable only under a stated condition · **Not vulnerable** = provider verifies ownership
(listed so you don't waste time / so you recognize legacy exposures).

Every claim = register the **exact** handle the CNAME targets, bind the host, serve **one**
benign marker, screenshot, **release**, report (`02` responsible-claim rules).

Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## Full status table (2024-2026)

| Service | CNAME / target | Fingerprint | Signal | Status |
|---|---|---|---|---|
| **AWS S3** | `*.s3*.amazonaws.com` | `The specified bucket does not exist` / `NoSuchBucket` | body | **Vulnerable** ★ |
| **AWS Elastic Beanstalk** | `*.elasticbeanstalk.com` | — | NXDOMAIN | **Vulnerable** |
| **AWS CloudFront** | `*.cloudfront.net` | `ViewerCertificateException` / 403 | body | Not vulnerable (edge) |
| **AWS ELB** | `*.elb.amazonaws.com` | — | NXDOMAIN | Not vulnerable ⚑ |
| **Microsoft Azure** | `*.azurewebsites.net`, `*.cloudapp.net`, `*.cloudapp.azure.com`, `*.trafficmanager.net`, `*.blob.core.windows.net`, `*.azureedge.net`, `*.azurefd.net`, +more | — | NXDOMAIN | **Vulnerable** ★ |
| **GitHub Pages** | `*.github.io` | `There isn't a GitHub Pages site here.` | body | **Edge case** ★ |
| **Heroku** | `*.herokudns.com` / `*.herokuapp.com` | `No such app` | NXDOMAIN/body | **Edge case** ★ |
| **Fastly** | — | `Fastly error: unknown domain:` | body | Not vulnerable |
| **Shopify** | `shops.myshopify.com` | `Sorry, this shop is currently unavailable.` | body | **Edge case** |
| **Zendesk** | — | `Help Center Closed` | body | Not vulnerable |
| **Netlify** | — | `Not Found - Request ID:` | body | **Edge case** |
| **Surge.sh** | `*.surge.sh` | `project not found` | body | **Vulnerable** ★ |
| **Readme.io** | `*.readme.io` | `The creators of this project are still working on making everything perfect!` | body | **Vulnerable** ★ |
| **Bitbucket** | `*.bitbucket.io` | `Repository not found` | body | **Vulnerable** ★ |
| **Cargo Collective** | — | `404 Not Found` (Cargo) | body | **Vulnerable** |
| **Tumblr** | — | `Whatever you were looking for doesn't currently exist at this address` | body | **Edge case** |
| **WordPress.com** | `wordpress.com` | `Do you want to register .*.wordpress.com?` | body | **Vulnerable** ★ |
| **Pantheon** | — | `404 error unknown site!` | body | **Vulnerable** ★ |
| **Webflow** | — | `The page you are looking for doesn't exist or has been moved.` | body | **Edge case** |
| **Ghost** | `*.ghost.io` | `Site unavailable` / `Failed to resolve DNS path for this host` | body | **Vulnerable** ★ |
| **Statuspage** | — | (empty / not found) | body | Not vulnerable |
| **Campaign Monitor** | — | `Trying to access your account?` | body | **Vulnerable** |
| **SendGrid** | — | (empty) | — | Not vulnerable ⚑ (mail-branding risk) |
| **Wix** | — | `Looks Like This Domain Isn't Connected To A Website Yet!` | body | **Edge case** |
| **Unbounce** | — | `The requested URL was not found on this server.` | body | Not vulnerable ⚑ |
| **Tilda** | — | `Please renew your subscription` | body | **Edge case** |
| **Help Scout** | `*.helpscoutdocs.com` | `No settings were found for this company:` | body | **Vulnerable** |
| **Help Juice** | `*.helpjuice.com` | `We could not find what you're looking for.` | body | **Vulnerable** |
| **Desk** | — | `Please try again or try Desk.com free for 14 days.` | body | Not vulnerable |
| **JetBrains YouTrack** | `*.youtrack.cloud` | `is not a registered InCloud YouTrack` | body | **Vulnerable** |
| **Strikingly** | `*.strikinglydns.com` | `PAGE NOT FOUND.` | body | **Vulnerable** |
| **Uptimerobot** | `stats.uptimerobot.com` | `page not found` | body | **Vulnerable** |
| **Short.io** | — | `Link does not exist` | body | **Vulnerable** |
| **Gemfury** | `*.furyns.com` | `404: This page could not be found.` | body | **Vulnerable** |
| **Ngrok** | `*.ngrok.io` | `Tunnel .*.ngrok.io not found` | body | **Vulnerable** |
| **Uberflip** | `read.uberflip.com` | `The URL you've accessed does not provide a hub.` | body | **Vulnerable** |
| **Discourse** | `*.trydiscourse.com` | — | NXDOMAIN | **Vulnerable** |
| **Agile CRM** | `*.agilecrm.com` | `Sorry, this page is no longer available.` | body | **Vulnerable** |
| **Anima** | `*.animaapp.io` | `The page you were looking for does not exist.` | body | **Vulnerable** |
| **Canny** | — | `Company Not Found` / `There is no such company.` | body | **Vulnerable** |
| **Getresponse** | — | `With GetResponse Landing Pages, lead generation has never been easier` | body | **Vulnerable** |
| **HatenaBlog** | `*.hatenablog.com` | `404 Blog is not found` | body | **Vulnerable** |
| **Helprace** | — | 301 redirect pattern | header | **Vulnerable** |
| **LaunchRock** | `*.launchrock.com` | HTTP 500 pattern | status | **Vulnerable** |
| **SurveySparrow** | `*.surveysparrow.com` | `Account not found.` | body | **Vulnerable** |
| **Readthedocs** | — | `The link you have followed or the URL that you entered does not exist.` | body | **Vulnerable** |
| **Pingdom** | — | `Sorry, couldn't find the status page` | body | **Vulnerable** |
| **DigitalOcean** | — | `Domain uses DO name servers with no records in DO.` | — | **Vulnerable** |
| **Vercel** | `*.vercel.com` | `DEPLOYMENT_NOT_FOUND.` | body | **Edge case** |
| **Intercom** | — | `Uh oh. That page doesn't exist.` | body | **Edge case** |
| **Landingi** | — | `It looks like you're lost...` | body | **Edge case** |
| **Smartling** | — | `Domain is not configured` | body | **Edge case** |
| **Mashery** | — | `Unrecognized domain` | body | **Edge case** |
| **Frontify** | — | `404 - Page Not Found` / `Oops… looks like you got lost` | body | **Edge case** |
| **Kinsta** | — | `No Site For Domain` | body | Not vulnerable |
| **Acquia** | — | `Web Site Not Found` | body | Not vulnerable |
| **Firebase / Google Cloud Storage / Google Sites** | — | `NoSuchBucket` (GCS) / not-found | body | Not vulnerable |
| **UserVoice** | — | `This UserVoice subdomain is currently available!` | body | Not vulnerable |
| **Mailchimp / HubSpot / Freshdesk / Feedpress / Squarespace / WP Engine / Dreamhost / Key CDN / Instapage / Smugmug / Fly.io / Gitlab / Akamai** | various | various not-found strings | body | Not vulnerable (listed to recognize) |

⚑ **Generic-fingerprint services** (Unbounce `The requested URL was not found on this
server.`, Cargo/Fly.io `404 Not Found`) overlap with ordinary web-server 404s — never
flag on the string alone; confirm provider via CNAME + headers (`02` A8).

---

## Deep per-service procedures

### AWS S3 ★ (Vulnerable)
Fingerprint `NoSuchBucket`. The CNAME target `‹bucket›.s3.‹region›.amazonaws.com` (or
path-style) names a globally-unique bucket. Claim:
```bash
aws s3 mb s3://‹bucket›                 # same name the CNAME points at
aws s3 website s3://‹bucket›/ --index-document index.html
echo '<!-- takeover-poc ‹CANARY› -->' > index.html && aws s3 cp index.html s3://‹bucket›/
# verify over the subdomain, screenshot, then: aws s3 rb s3://‹bucket› --force
```
⚑ Region matters for the website-endpoint host; bucket **name** is global.

### AWS Elastic Beanstalk (Vulnerable, region-bound)
CNAME `‹env›.‹region›.elasticbeanstalk.com` NXDOMAINs. Create an EB environment in the
**same region** and let it reuse the freed environment CNAME (EB CNAMEs are first-come per
region). Serve the marker app, release the environment.

### Microsoft Azure ★ (Vulnerable — many namespaces)
Target NXDOMAINs. Match the namespace to the resource and recreate it with the **same
global name**:
- `*.azurewebsites.net` → App Service (Web App) of that name.
- `*.cloudapp.net` / `*.cloudapp.azure.com` → Cloud Service / public-IP DNS label.
- `*.trafficmanager.net` → Traffic Manager profile of that name.
- `*.blob.core.windows.net` (+ `.queue`/`.table`/`.file`) → Storage account of that name.
- `*.azureedge.net` / `*.azurefd.net` → CDN endpoint / Front Door of that name.
Create the resource, bind, marker, release. ⚑ Azure IP/CNAME reclaim also enables the
A-record and `trafficmanager` nested-CNAME variants (`05`).

### GitHub Pages ★ (Edge case)
`There isn't a GitHub Pages site here.` Create a repo, add a `CNAME` file containing
`sub.target.com`, enable Pages. **Condition:** GitHub rejects a custom domain **verified**
by another account/org — works only when the domain is *unverified* (no `_github-pages-
challenge-*` TXT or an org that didn't verify) and the old binding was freed.

### Heroku ★ (Edge case)
`No such app`, `*.herokudns.com` NXDOMAIN. `heroku create ‹app›`; `heroku domains:add
sub.target.com`; deploy a marker. **Condition:** exploitable when the app/domain binding
was released and Heroku's domain check doesn't block re-add.

### Surge.sh ★ (Vulnerable)
`project not found`. `npm i -g surge`; `surge ./poc --domain sub.target.com` (serves the
marker on the freed project). Release with `surge teardown sub.target.com`.

### Ghost ★ / WordPress.com ★ / Bitbucket ★ / Readme.io ★ / Pantheon ★ (Vulnerable)
Freed-handle providers: register the exact `*.ghost.io` / `*.wordpress.com` /
`<repo>.bitbucket.io` / `*.readme.io` / Pantheon site handle the CNAME targets, then set
the custom domain `sub.target.com` in the provider's dashboard. Marker, release.

### Shopify / Zendesk / Statuspage / Fastly / Unbounce (Not vulnerable / Edge — verify)
These now require **domain-ownership verification** (TXT/CNAME challenge or TLS). A matched
fingerprint usually means a stale record the owner should clean up, **not** a claimable
host. Only report takeover if you can actually complete the provider's add-domain flow —
otherwise report the dangling record as hygiene / possible legacy exposure.

---

## Reading the status column for triage

- **Vulnerable** → claim now (responsibly). Highest-yield: S3, Azure, Surge, Ghost,
  WordPress.com, Bitbucket, Readme.io, Pantheon, Help Scout/Juice, Strikingly, Ngrok,
  Gemfury, Uptimerobot, Short.io, JetBrains, Agile CRM, Anima, Canny, HatenaBlog.
- **Edge case** → identify the condition (unverified domain, freed app/site name) before
  spending time: GitHub, Heroku, Shopify, Netlify, Webflow, Wix, Tumblr, Tilda, Vercel,
  Intercom, Landingi, Smartling, Mashery, Frontify.
- **Not vulnerable** → recognize the fingerprint so you don't false-positive; report only
  as dangling-record hygiene unless you prove the add-domain flow succeeds.

> Providers move between columns over time (both directions). The repo is the clock — a
> service "fixed" last year can regress, and vice-versa. Confirm empirically by attempting
> the add-domain flow, and stop at proof of control.
