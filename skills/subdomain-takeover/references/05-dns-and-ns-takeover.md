# DNS-Level & Infrastructure Takeovers

CNAME takeovers (`04`) are the common case; the record-type variants here are rarer but
**much higher impact** — a dangling NS hands you a whole zone, a dangling MX hands you the
domain's mail, and second-order/broken-link hijacks give you code execution on apps whose
own DNS is perfectly fine.

Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## §A — Dangling A/AAAA → reclaimable cloud IP

`sub.target.com → A ‹cloud-IP›` where the IP belonged to an ephemeral/elastic resource
(EC2 instance, Azure VM/App Service, GCP VM, elastic/public IP) that was released back to
the provider's **shared regional pool**. Whoever next gets that IP can serve content for
the hostname.

**Detect:**
```bash
dig +short sub.target.com A                 # a bare IP, no CNAME, into a cloud range
whois ‹IP› | grep -iE 'amazon|microsoft|google|digitalocean'   # confirm cloud-owned
curl -skI https://sub.target.com            # nothing meaningful served → candidate
```

**Claim (probabilistic IP race):** rapidly allocate-and-release public IPs / instances in
the **same provider + region** until you're assigned the target IP, then bind the
hostname's vhost and serve the marker.
```bash
# Azure historically fastest: churn public-IP objects in the region until the IP lands.
# AWS: allocate/release Elastic IPs in a loop (respect account limits & program rules).
```
⚑ This is a race against IP churn — low success per attempt, and **noisy**; many programs
disallow the allocation storm. Often the right move is to **document the capability and the
dangling A record** rather than win the race. Azure public-IP reclaim and legacy EC2
public-IP reuse are the best-documented cases.

**▸ A-record on shared hosting / PaaS.** If the IP is a shared-hosting or legacy-PaaS
frontend that routes by `Host:`, you may be able to register a vhost for the exact hostname
on that platform (no IP race) — check the platform's add-domain flow.

---

## §B — Dangling NS → delegation / zone takeover ★ (highest impact)

If the victim delegates a subdomain (or apex) to nameservers that are **no longer
authoritative and are claimable**, you can become authoritative for the **entire subtree** —
mint any record (A, CNAME, MX, TXT/SPF), answer ACME challenges, and issue TLS for any name
under it. This is a full **domain/zone hijack**, not just one page.

**Three ways an NS dangles:**

1. **Expired nameserver domain.** An NS record points to `ns1.‹somedomain›` whose
   *registrable domain* is expired/available. Register that domain, run a nameserver, and
   answer for the delegated zone.
2. **Cloud-DNS hosted-zone reclaim ★.** NS points into a managed DNS provider (Route 53,
   Azure DNS, DigitalOcean, NS1, Google Cloud DNS, Cloudflare) but the **hosted zone was
   deleted** while the registrar delegation stayed. Re-create a hosted zone of the same name
   in that provider; it assigns you nameservers — keep creating until you're assigned the
   **same delegated nameserver set** (providers assign from a pool; Route 53 needs you to
   match all four NS, so iterate / use the delegation-set trick).
3. **Lame delegation / "Sitting Ducks" ★ (Infoblox/Eclypsium, 2024).** The registrar
   configured NS before the DNS provider's zone existed (lame delegation), **and** the
   provider doesn't verify that the account claiming the domain actually owns it. You claim
   the domain **at the provider** with no access to the registrar or the owner's account.
   Over 35,000 domains were hijacked this way; not tracked as a CVE. Also covers *partially
   lame* delegation (some NS answer, some don't) and redelegation to another provider.

**Detect:**
```bash
dig sub.target.com NS +short                       # delegated NS set
for ns in $(dig +short sub.target.com NS); do
  echo "== $ns =="; dig @"$ns" sub.target.com SOA +noall +comments   # SERVFAIL/REFUSED = lame
  dig +short "$ns"                                  # NS host itself NXDOMAIN? domain expired?
done
dig +trace sub.target.com                           # watch where delegation breaks
```
Signals: **SERVFAIL / REFUSED** from a delegated NS, an NS host that **NXDOMAINs** or whose
domain is **registerable**, or a provider-owned NS (`*.awsdns`, `*.azure-dns`,
`*.digitalocean`, `*.nsone.net`) with **no answers** for the zone. Tools: `dnstake`,
`dnsReaper` (NS signatures), `nmap --script dns-check-zone`, manual `dig`.

**Claim responsibly:** stand up the authoritative zone (register the NS domain, or recreate
the cloud hosted zone), then **prove control with a single benign TXT marker** under the
subtree — e.g. `takeover-poc.sub.target.com TXT "‹CANARY›"` — resolvable publicly.
Screenshot the resolution, tear the zone down, report. Do **not** mint real A/MX/cert
records or intercept live traffic.

⚑ Zone takeover subsumes every other impact: you can create a CNAME-takeover-free A record
to your own box, satisfy DNS-01 to get a real cert, add your own MX to intercept mail, and
publish SPF/DKIM to send authenticated mail — for any name in the subtree.

---

## §C — Google Cloud / Azure IP & zone reclaim (specifics)

- **Azure:** the most practically reclaimable public-IP pool; combine with `trafficmanager`
  nested CNAMEs (`sub → profile.trafficmanager.net → endpoint`) where any hop dangles. Azure
  DNS zones are reclaim-able by name (recreate the zone; match the assigned NS set).
- **Google Cloud:** GCS buckets return `NoSuchBucket` but GCS is **not** takeover-able
  (bucket binding requires domain verification); GCP **VM public IPs** can be reclaimed via
  the IP-race in §A. Cloud DNS zones follow the §B cloud-reclaim pattern.
- **AWS:** S3/Beanstalk per `04`; Route 53 hosted-zone reclaim per §B (match all four NS via
  reusable **delegation sets**). CloudFront/ELB bind to verified domains → not reclaimable
  by name.

---

## §D — Dangling MX → email interception & spoofing

**Inbound interception ★.** `target.com` (or a subdomain) has an **MX** whose host is a
freed mail resource, or an MX host that is itself a **dangling CNAME** you can take over.
Claim it → you receive the domain's mail: **password resets, SSO magic links, email
verification, invoices, internal notifications** → account recovery / ATO (`06`).

**Detect:**
```bash
dig target.com MX +short
for mx in $(dig +short target.com MX | awk '{print $2}'); do
  dig +short "$mx"                 # MX host → dangling CNAME / NXDOMAIN / claimable?
done
```

**Authenticated spoofing (outbound) ★.** If a lingering **SPF** record still authorizes a
sender you can reclaim (`include:‹dead-provider›`, `a`/`mx`/`ip4` of a reclaimed host) or a
**DKIM selector** wasn't rotated, you can send mail that passes **SPF/DKIM → DMARC**,
producing fully-authenticated spoofed mail from the domain.
```bash
dig target.com TXT +short | grep -i spf        # include: of a dead/claimable provider?
dig ‹selector›._domainkey.target.com TXT +short # orphaned DKIM selector?
```

**▸ TXT/verification-record abuse.** A dangling TXT (an old provider's domain-verification
token, or an SPF `include:` of a dead SaaS) can let you **pass a provider's "prove you own
this domain" check** and thereby claim an otherwise-verified SaaS binding — chaining a DNS
hygiene gap into a CNAME takeover of a normally-`Not vulnerable` service.

**Prove responsibly:** demonstrate the *capability* (show the MX/SPF is reclaimable, stand
up a receiver that logs only a test message you send yourself, or send one SPF-valid test
mail to your own address) — **do not** capture real victim mail or spoof to third parties.

---

## §E — Broken-link hijacking & second-order resource takeover

The vulnerable record isn't on the host you first tested — it's a **dependency the page
pulls in** from a reclaimable external name. Fix nothing on `app.target.com`; take over what
it loads.

**▸ Broken-link hijacking (BLH).** A live page links to / embeds a resource on an
**expired external domain or dead social/handle** (dead `<a href>`, social profile,
widget domain). Register the domain / claim the handle → control the destination or embedded
content. Impact ranges from reputation/phishing (links) to XSS (scripts).

**▸ Second-order script takeover ★.** The page loads
`<script src="//widget.‹lapsed-vendor›.com/x.js">` (analytics, chat, A/B, tag manager, old
CDN) from a **takeover-able** host. Take over that host and your JS executes in
`app.target.com`'s **origin** = full XSS, no change to the app's own DNS. This is the
highest-value second-order case — treat the referencing app's cookies/CSP as yours (`06`,
`../xss`).

**▸ CSS / font `@import`.** A stylesheet `@import url(//‹reclaimable›/...)` or `@font-face`
from a dangling host → CSS injection / data-exfil oracle, and script in CSS-in-markup
contexts.

**▸ Runtime config / JSON / API-base takeover.** SPAs often fetch `config.json`,
feature-flags, or an API base URL from a host at app boot. If that host is takeover-able,
you steer app behavior, inject endpoints, or satisfy a CORS allowlist that trusts the
reclaimed origin (`../cors`).

**Find second-order dependencies:**
```bash
# pull external hosts referenced by the app's pages/JS, then test each for takeover
katana -u https://app.target.com -jc -silent | grep -oE '"https?://[^"]+"' \
  | unfurl -u domains | sort -u \
  | while read h; do dig +short "$h" | head -1 | grep -q . || echo "NXDOMAIN host: $h"; done
# also: grep built JS/source-maps for src=/href=/import()/fetch() to external hosts,
# then run those hosts through subzy/dnsReaper for takeover fingerprints.
```
⚑ A second-order takeover's **blast radius is every page that loads the resource** — often
the whole app, and sometimes multiple apps sharing a vendor script.

---

## Putting record types in severity order

```
NS / lame-delegation  → whole zone (all subs, MX, TXT, certs)      ← critical
MX dangling           → inbound reset/SSO mail + authenticated spoofing
Second-order script   → XSS in a live app's origin (no DNS change on the app)
CNAME → you run JS    → XSS / cookie / CSP / OAuth in that subdomain's origin
CNAME → static only   → phishing / trust-boundary abuse on a real name
A/AAAA → IP reclaim    → same as CNAME once the IP is won (probabilistic)
```
Rate by trust, not by how easy the claim was (`01` impact overview, `06`).
