---
name: subdomain-takeover
description: >-
  Deep reference for finding and exploiting Subdomain Takeover (dangling-DNS
  hijacking) during authorized testing. Covers every variant (dangling CNAME to
  unclaimed cloud/SaaS resource, dangling A/AAAA to reclaimable cloud IP,
  dangling NS / lame-delegation / "Sitting Ducks" zone takeover, dangling MX
  email interception, broken-link hijacking, second-order resource takeover in
  JS/CSS), a catalog of 55+ techniques, per-service claim procedures with current
  (2024-2026) fingerprints and exploitable/fixed status (GitHub Pages, S3,
  CloudFront, Elastic Beanstalk, Azure, Heroku, Fastly, Shopify, Zendesk,
  Netlify, Surge, Readme, Tumblr, WordPress, Pantheon, Webflow, Ghost,
  Statuspage, Campaign Monitor, Wix, etc.), NXDOMAIN-vs-404 detection discipline,
  tooling (subjack/subzy/nuclei/dnsReaper/dnstake/can-i-take-over-xyz), responsible
  proof-of-control, and impact escalation (cookie-scope XSS, session theft, CSP
  allowlist bypass, OAuth trusted-subdomain abuse, SPF/email spoofing). Use for
  subdomain-takeover hunting, fingerprinting, claiming, triage, and writeups on
  in-scope / lab / CTF targets.
---

# Subdomain Takeover

Subdomain takeover is control of a subdomain's content (or its whole DNS zone, or its
mail) by an attacker, because the DNS record still points at a **resource the owner no
longer controls**. The bug is always the same shape: **a DNS record outlives the
resource it targets** — a CNAME to a deleted Heroku app, an A record to a released
cloud IP, an NS delegation to an expired nameserver, an MX to a cancelled mail tenant —
and the backing provider lets *anyone* re-register that resource. Whoever claims it
serves content (or receives mail, or answers DNS) in the victim's trusted name.

> **Authorization & responsible claiming.** Only test subdomains in scope. A takeover
> PoC means *proving control* — claim the resource, serve a single benign marker
> (`<!-- takeover-poc <CANARY> -->` or a text file at `/<CANARY>.txt`), screenshot,
> then **release/delete it and report immediately**. Never host real content, never
> collect victim traffic, never leave a claimed resource sitting. Hold the subdomain
> only long enough to prove and document control.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- confirm a subdomain resolves to a **dangling / unclaimed** resource,
- tell a genuine takeover apart from a benign 404 / parked page (false-positive discipline),
- find the **claim procedure** for a specific provider and its current 2024-2026 status,
- take over via **CNAME, A/AAAA, NS, or MX**, or via **broken-link / second-order** script,
- turn "I control `assets.target.com`" into real **impact** (cookie theft, CSP bypass,
  OAuth ATO, phishing, mail spoofing) for a report.

## The one mental model

```
DNS RECORD  (CNAME | A/AAAA | NS | MX)  points at ──▶  BACKING RESOURCE
                                                        (SaaS app | cloud bucket |
                                                         cloud IP | nameserver | mail tenant)
   owner deletes / lets lapse the resource  ──▶  record is now DANGLING
   provider allows re-registration          ──▶  ATTACKER CLAIMS the resource
   ──▶ attacker now serves content / answers DNS / receives mail AS the subdomain
```

Your job: for each resolving subdomain, ask **"is the thing this record points at still
owned by my target, and if not, can I register it?"** Everything else — fingerprints,
tools, impact — hangs off that single question. The record is the liability; the provider's
re-registration policy decides exploitability.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Dangling records; CNAME vs A vs NS vs MX takeover; cloud-resource reclaim; broken-link & second-order; how/why takeover grants control; impact overview |
| `references/02-detection-and-fingerprinting.md` | Enumeration (→`../recon-info-disclosure`), CNAME resolution, NXDOMAIN/SERVFAIL vs 404-fingerprint distinction, error-page fingerprints, can-i-take-over-xyz methodology, false-positive discipline, responsible-claim rules |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-service-specific-takeovers.md` | Per-service claim procedure + fingerprint + proof, with 2024-2026 exploitable/fixed status (the big enumerated set) |
| `references/05-dns-and-ns-takeover.md` | NS delegation / lame-delegation / Sitting Ducks, dangling MX email interception, dangling A to reclaimable cloud IP, expired-domain CNAME, second-order via scripts |
| `references/06-exploitation-and-impact.md` | Cookie-scope XSS, session/cookie theft, phishing on trusted subdomain, OAuth redirect_uri abuse (→`../oauth-saml`), CSP allowlist bypass, SPF/mail spoofing, SSO/trust bypass, reporting checklist |
| `references/07-payloads-and-tooling.md` | subjack/subzy/nuclei/dnsReaper/dnstake/can-i-take-over-xyz, benign proof-marker approach, copy-paste command & fingerprint library |
| `references/08-methodology.md` | End-to-end workflow + wide-scope continuous monitoring |

## Fast triage decision tree

1. **Does the subdomain resolve, and to what kind of record?** `dig +noall +answer sub.target.com`.
   - CNAME to a third-party provider domain (`*.herokudns.com`, `*.s3.amazonaws.com`,
     `*.github.io`, `*.azurewebsites.net`) → *CNAME-takeover* candidate → §B / `04`.
   - NS records delegating to a nameserver → check each NS resolves and is authoritative →
     *NS/lame-delegation* candidate → `05`.
   - MX to a SaaS mail provider → *mail-interception* candidate → `05`.
   - A/AAAA to a cloud range (AWS/Azure/GCP) with no app behind it → *IP-reclaim* candidate → `05`.
2. **Is the backing resource unclaimed?** Fetch the subdomain. A provider **error/claim
   page** fingerprint (see `02` / can-i-take-over-xyz) or an **NXDOMAIN on the CNAME
   target** is the signal — *not* a plain 404 from a live app.
3. **Can you actually register it?** Look up the provider in can-i-take-over-xyz
   (`Vulnerable` / `Edge case` / `Not vulnerable`) and `04`. Many providers now verify
   domain ownership (TXT/CNAME challenge) — those are fixed or edge-cases.
4. **Claim minimally → prove control with a benign marker → release → report.** Then in
   the writeup, state the **highest realistic impact** (`06`).

## Core principles that save requests

- **Resolve the whole chain.** Follow CNAME → CNAME → A; the dangling link may be two
  hops down (`dig +trace`, or chase each CNAME).
- **NXDOMAIN on the *target*, not the subdomain, is the gold signal** for NXDOMAIN-class
  providers (Heroku `*.herokudns.com`, Azure `*.azurewebsites.net`, Fastly, etc.).
  The subdomain itself resolves fine (it's a CNAME); the *target* is gone.
- **A 404 is not a takeover.** A live app returning 404, a parked page, or a WAF block is
  the #1 false positive. Match the *specific provider fingerprint*, then confirm the
  resource is genuinely unclaimed on the provider.
- **Fingerprints rot.** Providers change error pages and add ownership verification
  constantly. Always re-check can-i-take-over-xyz for *current* status before claiming.
- **"Edge case" ≠ unexploitable.** GitHub, Heroku, Shopify, Netlify, Wix, Webflow and
  others are edge-cases — exploitable only under specific conditions (unverified custom
  domain, released app name). Learn the condition (`04`), don't skip them.
- **NS/MX takeovers are rarer but far higher impact** — a dangling NS can hand you the
  whole zone (all subdomains, MX, TXT/SPF). Always check delegation.

## Impact ladder (what to aim for in a report)

`control of sub.target.com content` → serve HTML/JS in a **trusted same-site origin** →
**steal domain-scoped cookies** / run **stored XSS in parent cookie scope** → sit inside
the parent's **CSP allowlist** (`script-src *.target.com`) → abuse a **trusted-subdomain
OAuth `redirect_uri`** for token theft → **account takeover** → credible **phishing** on
a real target subdomain → (dangling **MX**) intercept password-reset / SSO mail & **spoof
outbound mail** → (dangling **NS**) **control the entire DNS zone**. Always state the
*highest demonstrated or clearly-reachable* impact and tie it to in-scope assets.

> Keep the claimed resource benign and short-lived. Prove control with one marker, pull
> it down, and report. Don't pivot to systems or subdomains outside scope.
