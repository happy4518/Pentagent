# Methodology & Continuous Monitoring

A repeatable end-to-end workflow for hunting subdomain takeover, plus the wide-scope,
continuous-monitoring discipline that catches dangles the moment they appear. Works for a
single domain or a whole bug-bounty program. Keep everything within authorized scope and
honor the responsible-claim rules (`02`).

Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## End-to-end workflow

### 1. Enumerate the full subdomain set (→ `../recon-info-disclosure`)
Maximize coverage — forgotten names are the ones that dangle. Passive (CT logs/`crt.sh`,
`subfinder`, `amass -passive`, `assetfinder`, `github-subdomains`), historical (`gau`,
VirusTotal/SecurityTrails passive DNS), active brute/permutation (`puredns`+`massdns`,
`dnsgen`/`gotator`). ★ CT logs and historical DNS are gold: a name that got a cert or once
had a CNAME target that's now gone is a prime candidate.

### 2. Resolve & classify every name
```bash
dnsx -l subs.txt -cname -a -resp -silent           # CNAME chains, A records, NS where present
dig random-$RANDOM.target.com +short               # wildcard first (don't reason on wildcards)
```
Bucket by record type: **CNAME→third-party** (→ `04` §B), **NS delegation** (→ `05` §B),
**MX** (→ `05` §D), **A/AAAA into cloud range** (→ `05` §A). Follow every CNAME chain to its
end; resolve CNAME *targets* directly to catch the NXDOMAIN signal.

### 3. Fingerprint candidates (two+ tools, then manual)
```bash
subzy run --targets subs.txt --hide_fails
dnsReaper file --filename subs.txt
nuclei -update-templates && nuclei -l subs.txt -t http/takeovers/ -silent
dnstake -l subs.txt                                 # NS-focused
```
Cross-reference each hit against **can-i-take-over-xyz** for current status. Discard live-
app 404s, parked pages, WAF blocks, and stale fingerprints (`02` false-positive discipline).

### 4. Confirm it's genuinely claimable
- Correct provider (CNAME + headers + TLS SAN agree).
- Status is `Vulnerable`, or an `Edge case` whose condition you can satisfy (`04`).
- The provider's **add-custom-domain / register-handle** flow actually accepts it (attempt
  it — that *is* the confirmation), stopping at proof.

### 5. Claim → prove control → release (responsibly)
Register only the exact targeted resource; serve one benign marker (web marker / TXT for NS
/ single test mail for MX); screenshot the marker over `sub.target.com` plus the provider
dashboard; **delete the resource immediately**; note claim + release timestamps. (`02`, `07`.)

### 6. Map trust & escalate impact (on paper + safe PoC)
Enumerate domain-scoped cookies, CSP/CORS allowlists, OAuth/SSO redirect rules, and mail
flows that trust the name (`06` §1). Demonstrate the highest rung safely (your own accounts
/ infra). Rate by trust, not claim-ease.

### 7. Document
Report per the `06` checklist: record + provider, fingerprint evidence, proof-of-control
with timestamps, trust map, highest impact, affected scope, remediation (remove the
dangling record; de-provision *before* deleting DNS).

### 8. Second-order sweep
For each live app, pull external dependency hosts (scripts/styles/config/API bases) and run
them through the same fingerprint pass (`05` §E, `07`). These live outside the target's own
DNS and are routinely missed.

---

## Wide-scope continuous monitoring ★

Dangles are **created by ordinary operations** — a team cancels a SaaS plan, deletes a
bucket, or tears down a VM, and the DNS record lingers. The window between "resource
deleted" and "attacker claims it" is the whole game, so the highest-yield posture is
**continuous**, not one-shot.

```
for each program/domain:
  (daily) refresh subdomain set  → diff against yesterday (new names? removed backings?)
  (daily) re-resolve all names   → flag NEW NXDOMAIN-on-target / SERVFAIL / changed CNAME
  (daily) re-fingerprint         → subzy + dnsReaper + nuclei (auto-updated templates)
  (on hit) alert → manual confirm → claim → prove → release → report, fast
  (weekly) re-pull can-i-take-over-xyz → re-test providers that changed status
  (weekly) second-order sweep of app dependency hosts
```

Practical glue:
```bash
# nightly diff of resolving state; alert on newly-dangling targets
dnsx -l subs.today -cname -resp -silent | sort > state.today
comm -13 state.yesterday state.today | tee new-or-changed.txt
subzy run --targets <(cut -d' ' -f1 new-or-changed.txt) --hide_fails
# dnsReaper --pipeline exits non-zero on detection → wire into cron/CI alerting
```

Tips:
- **Monitor CT logs in near-real-time** (certstream-style): a fresh cert for a name whose
  backing you know is gone = a race you can win first (and report).
- **Speed matters on `Vulnerable` providers** (S3, Surge, Ghost, WordPress.com, Bitbucket,
  Readme.io, Pantheon, Azure) — freed handles are claimed by *someone*; be the researcher
  who claims-and-reports rather than letting it go malicious.
- **Keep fingerprints/templates fresh** (nuclei `-update-templates`, re-pull dnsReaper
  signatures and can-i-take-over-xyz) — provider pages and policies drift constantly.
- **Re-enumerate under new delegations** — an NS takeover (or a newly-found delegation)
  opens a subzone your CT/passive enum never saw.

---

## Program-hygiene framing (for reports & retests)

The durable fix is **process**, not a per-host patch:
- **De-provision order:** always remove the DNS record *before* (or together with) deleting
  the backing resource — never leave the record pointing at a freed resource.
- **Ownership-verified bindings:** prefer providers that require domain verification; adopt
  their verification for every custom-domain binding.
- **Inventory + ownership:** maintain an authoritative DNS inventory mapping each record to a
  live, owned resource; alert on records whose target stops resolving/authenticating.
- **Cookie/CSP/CORS/OAuth hardening:** host-only / `__Host-` cookies instead of
  `Domain=.target.com`; exact-host CSP/CORS/redirect allowlists so a single taken subdomain
  can't inherit org-wide trust.
- **Lame-delegation audits:** periodically check every NS delegation is authoritative and
  every MX/SPF/DKIM points at an owned, active resource (guards NS/MX/Sitting-Ducks).

> ⚑ A scanner hit is never the report. Confirm the provider, confirm it's claimable, prove
> control with a benign marker, release, and tie impact to in-scope trust. Respect program
> rate limits and out-of-scope lists throughout.
