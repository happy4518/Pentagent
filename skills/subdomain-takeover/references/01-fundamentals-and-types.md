# Fundamentals & Types

Everything here follows from one fact: **a DNS record can outlive the resource it points
at.** The record keeps resolving; the resource is gone or re-registerable; the provider
lets someone else claim it. That someone serves content, DNS, or mail in your target's
name. This file defines the dangling record, walks each record-type variant, and sets up
the impact that `06` weaponizes.

Legend: `‹…›` placeholder · `▸` technique (in `03`) · `⚑` gotcha · `★` high-signal.

---

## What is a dangling DNS record?

A **dangling (or "stale") DNS record** is a record in the victim's zone that resolves to
a backing resource the victim no longer owns or never finished provisioning:

- A team spins up `blog.target.com → CNAME target.ghost.io`, then cancels the Ghost plan.
  The CNAME stays. Ghost frees the `target.ghost.io` handle. Anyone can register it.
- `shop.target.com → CNAME shops.myshopify.com` after the store is closed.
- `app.target.com → A 52.1.2.3` (an elastic/ephemeral cloud IP) after the instance is
  terminated and the IP returned to the provider's pool.
- `ns2.target.com` delegated to a nameserver whose domain expired.
- `target.com MX 10 mail.target-sendgrid...` after the SaaS mail tenant is torn down.

The record is the vulnerability; the **provider's re-registration policy** decides whether
it is exploitable. Providers that require **domain-ownership verification** (serve a TXT/
CNAME challenge before binding a custom domain) are largely immune — you cannot claim the
hostname without proving you own `target.com`. Providers that bind **first-come-first-
served** on a handle/bucket/app-name are exploitable.

⚑ **"Dangling" is about ownership, not reachability.** The subdomain usually resolves
perfectly (the CNAME is valid DNS). What's broken is one hop deeper — the *target* of the
CNAME no longer exists or is claimable.

---

## The record-type variants

### 1. Dangling CNAME → unclaimed SaaS / cloud resource (the classic, 90% of cases)

`sub.target.com` is a CNAME to a provider hostname (`<handle>.github.io`,
`<app>.herokuapp.com`, `<bucket>.s3.amazonaws.com`, `<site>.azurewebsites.net`,
`<name>.surge.sh`, …). The handle has been freed. You register the same handle on the
provider, bind that provider hostname, and now the CNAME resolves to *your* content.
Detection: provider error-page fingerprint, or NXDOMAIN on the CNAME target. Full per-
service procedures in `04`. (`03` §B.)

### 2. Dangling A/AAAA → reclaimable cloud IP

`sub.target.com → A <cloud-IP>` where the IP belonged to an ephemeral/elastic resource
(EC2, Azure VM, GCP VM, elastic IP, App Service) that was released back to the provider's
shared pool. By rapidly allocating resources in the same region you can land on that IP
and serve content. Harder (probabilistic, IP-churn races) but real — documented for
Azure and legacy EC2 public IPs. (`05` §A; `03` §C.)

### 3. Dangling NS → zone / delegation takeover (highest impact)

One or more of the subdomain's (or apex's) **NS records** delegate to a nameserver you can
control: the NS hostname's domain expired, or it points into a cloud DNS provider
(Route 53, Azure DNS, DigitalOcean, NS1, Cloudflare) where the hosted zone was deleted but
the delegation remains. Register the nameserver domain / recreate the hosted zone and you
become **authoritative for the entire subtree** — every record under it (A, further CNAMEs,
MX, TXT/SPF, more delegations). This is the **"Sitting Ducks" / lame-delegation** class
(Infoblox/Eclypsium, 2024). (`05` §B–§C; `03` §C.)

⚑ Severity: a CNAME takeover gives you *one* hostname. An NS takeover gives you the
*whole zone below the delegation point* — you can mint arbitrary records, answer ACME
challenges, and issue TLS certs for any name under it.

### 4. Dangling MX → email interception & spoofing

`target.com` (or a subdomain) has an **MX** pointing at a mail resource that's gone —
a cancelled transactional-mail tenant, or an MX whose host is itself a dangling CNAME.
Claim the mail resource / the host and you **receive inbound mail** for that domain
(password resets, SSO magic links, invoices) and, with a matching SPF/DKIM that still
authorizes the reclaimed sender, **send spoofed mail** that passes authentication.
(`05` §D; impact in `06`.)

### 5. Cloud-resource reclaim (the cross-cutting primitive)

The mechanism behind #1, #2 and some of #3: cloud/SaaS **namespaces are global and
recyclable**. S3 bucket names, CloudFront alternate-domain bindings, Elastic Beanstalk
environment CNAMEs, Azure resource names (`*.azurewebsites.net`, `*.cloudapp.net`,
`*.blob.core.windows.net`, `*.trafficmanager.net`), Heroku app names, Fastly/Netlify
service bindings — once freed, re-registerable by anyone unless the provider pins them to
a verified domain. The attack is "re-register the freed global name." (`04`; `03` §B/§C.)

### 6. Broken-link hijacking (BLH)

Not strictly a *DNS* takeover: a live page (on any origin) references a resource on an
**expired/unregistered external domain or handle** — a dead social-media link, an
abandoned CDN/widget domain, a dead `<script src>`/`<link href>`/`<img>`. Register that
domain/handle and you control what the page loads or where the link sends users. When the
referenced resource is a **script/stylesheet**, it is effectively XSS on the referencing
page (see #7). (`05` §E; `03` §D.)

### 7. Second-order takeover (resource referenced in JS/CSS/config)

A subtype of BLH with direct code execution: `app.target.com` (fully owned, not dangling)
loads `<script src="//widget.vendor-that-lapsed.com/w.js">`, or a CSS `@import`, or a
JSON config URL, from a host that is **itself takeover-able** (dangling CNAME / expired
domain). Take over *that* host and your JS runs in `app.target.com`'s origin — XSS without
touching `app.target.com`'s own DNS. These are "second-order" because the vulnerable
record isn't the one you first enumerated; it's a dependency the page pulls in. (`05` §E;
`03` §D; impact = full XSS, `06`.)

---

## How & why takeover grants control

Browsers, mail servers, resolvers and CAs trust **the name**, not the backing resource.
Once your content answers for `sub.target.com`:

- **Same-site origin.** Content on `sub.target.com` is same-site (and often same-origin-
  adjacent) to `target.com`. **Domain-scoped cookies** (`Domain=.target.com`) are sent to
  it; a lax **CSP** (`script-src *.target.com`) trusts scripts it serves; **CORS** policies
  that allow `*.target.com` trust it; **`postMessage`** handlers keyed on
  `*.target.com` accept it. (See `../cors`, `../xss`.)
- **Trust relationships.** OAuth/OIDC `redirect_uri` allowlists that trust any
  `*.target.com`, SSO assertion-consumer URLs, SAML endpoints, and "trusted subdomain"
  logic all now trust *you*. (See `../oauth-saml`.)
- **TLS.** You can obtain a valid certificate for the hostname (ACME HTTP-01/DNS-01,
  since you control the content/zone) → no browser warning → fully convincing phishing.
- **Mail.** Inbound MX control intercepts account-recovery and verification mail; a
  still-valid SPF/DKIM lets you send authenticated spoofed mail.
- **DNS (NS case).** You answer *all* queries under the delegation → every above lever,
  for every name in the subtree, plus the ability to pass domain-validated cert issuance.

---

## Impact overview (detail in `06`)

| Takeover type | Typical ceiling |
|---|---|
| CNAME → static/SaaS content | Phishing on trusted name, cookie theft (domain-scoped), CSP/CORS allowlist abuse, OAuth redirect_uri abuse → ATO |
| CNAME → you can run JS (your own HTML) | Stored XSS in parent cookie scope, token theft, session riding |
| Second-order / BLH script | XSS in the *referencing* app's origin (no DNS change needed) |
| A/AAAA → reclaimed IP | Same as CNAME content control once you land the IP |
| MX dangling | Intercept password-reset/SSO mail → ATO; send SPF-valid spoofed mail |
| NS / lame-delegation | Full zone control: all subdomains, MX, TXT/SPF, cert issuance — domain hijack |

Severity tracks **what trusts the name**. A takeover of a marketing subdomain with no
cookie scope and no CSP/OAuth trust is low; a takeover of a subdomain inside the session
cookie's `Domain` scope, or an NS/MX takeover, is critical. Always map the trust before
you rate it.
