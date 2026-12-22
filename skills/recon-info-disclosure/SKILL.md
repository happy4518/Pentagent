---
name: recon-info-disclosure
description: >-
  Deep reference for reconnaissance and information-disclosure hunting on
  authorized targets. Covers the full recon loop (passive→active attack-surface
  mapping, scope discipline) and every disclosure class: subdomain & asset
  discovery (CT logs, subfinder/amass/bbot, DNS brute, permutations, ASN→CIDR,
  cloud buckets, GitHub org enum, favicon/Shodan pivots), content & endpoint
  discovery (ffuf/feroxbuster, JS analysis, source-map recovery, gau/waybackurls,
  param discovery), and reportable leaks (.git/.env/.DS_Store, verbose errors &
  stack traces, debug/trace endpoints, directory listing, source-code & source-map
  disclosure, API keys/tokens in JS, PII, internal IP/host leaks, version
  fingerprinting, Spring Actuator/heapdump, GraphQL introspection, user/email
  enumeration). Includes a 55+ technique catalog, a secrets & dorking playbook
  (GitHub/Google/Shodan/Censys/FOFA, trufflehog/gitleaks, bucket & document
  metadata), exploitation/impact chaining with a reporting checklist, a modern
  pipeline (bbot, findomain, subfinder, httpx, katana, nuclei+templates), and a
  copy-paste command library. Use for recon, attack-surface mapping, asset/endpoint
  enumeration, secret hunting, triage, and writeups on in-scope / lab / CTF targets.
---

# Recon & Information Disclosure

Authorized-testing reference. Everything here is for systems you own or are explicitly
authorized to test (signed engagement, in-scope bug-bounty program, lab, CTF). **Stay
within program scope at all times**: passive recon first, confirm an asset is in scope
before you touch it, and never brute-force, port-scan, or fuzz out-of-scope hosts.

Recon is not a vulnerability class; it is the **map-making phase that feeds every other
skill** in this library, and it is *also* a bug class of its own when the map itself
leaks something it shouldn't. Two intertwined jobs:

1. **Reconnaissance** — discover the full attack surface (hosts, apps, endpoints,
   params, tech) so later testing has targets.
2. **Information disclosure** — find places where the app, server, or org leaks data
   that aids an attacker: source code, secrets, credentials, PII, internal topology,
   debug state, versions.

The two feed each other in a loop: recon surfaces a `.js` file → the file leaks an API
path and an S3 bucket → the bucket is public and holds a `.env` → the `.env` key unlocks
an admin API discovered in the same JS. **Each leak is both a finding and a lead.**

## When to use this skill

- Kicking off an engagement / new bug-bounty scope and you need an attack-surface map.
- Enumerating subdomains, hosts, endpoints, parameters, JS, or cloud assets.
- You found an exposed file/endpoint and need to know *what it is* and *how to escalate*.
- Hunting hardcoded secrets (JS, repos, buckets, pastes, document metadata).
- Fingerprinting software/versions to pivot into a CVE or a class-specific skill.
- Triaging and writing up an information-disclosure finding at the right severity.

## The one mental model

```
SCOPE  →  PASSIVE recon (no packets to target: CT, OSINT, archives, code search)
       →  ACTIVE recon (resolve, probe, brute, crawl — in-scope only)
       →  ATTACK SURFACE (hosts · apps · endpoints · params · tech · cloud · code)
       →  TRIAGE: each artifact is either a TARGET (feed another skill)
                                       or a LEAK (reportable disclosure)
       →  CHAIN: leak → access → more surface  (loop back)
```

Your discipline question at every step: *is this asset in scope, and is this action
passive or active?* Passive-first both protects you from scope violations and is often
where the best leaks already sit (archived URLs, indexed secrets, public repos).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-methodology.md` | Passive vs active, attack-surface model, scope discipline, the recon→triage loop, what qualifies as reportable disclosure |
| `references/02-subdomain-and-asset-discovery.md` | CT/passive enum, DNS brute + resolvers, permutations, VHost, ASN→CIDR, acquisitions, cloud assets, GitHub org, favicon/Shodan pivots, wildcard handling |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-content-and-endpoint-discovery.md` | Dir/file brute, backup/temp files, JS endpoint+secret analysis, source-map recovery, historical URLs, metafiles, API docs, param discovery |
| `references/05-information-disclosure-bugs.md` | Every disclosure bug: errors/stack traces, debug endpoints, VCS exposure, env/dotfiles, dir listing, source maps, keys in JS, PII, internal leaks, version fingerprint, actuator/heapdump, introspection, user enum |
| `references/06-secrets-and-dorking.md` | GitHub dorking + trufflehog/gitleaks, Google/Shodan/Censys/FOFA dorks, pastes, public buckets, document metadata, code-search engines |
| `references/07-exploitation-and-impact.md` | Turning leaks into access, chaining, severity framing, responsible secret handling, reporting checklist |
| `references/08-methodology-and-tools.md` | Full modern pipeline (bbot/findomain/subfinder/httpx/katana/nuclei), automation, wide-scope workflow, continuous monitoring |

## Fast triage decision tree

1. **New scope?** Read the program scope + out-of-scope list first. List wildcard roots,
   explicit in-scope hosts, excluded assets (e.g. third-party SaaS), and rules on active
   testing. Everything below is gated on an asset being in scope.
2. **Passive sweep first.** CT logs (`crt.sh`), `subfinder`/`amass` passive, `bbot`
   passive flags, `gau`/`waybackurls`, GitHub/Google/Shodan dorks. No packets to the
   target yet — just build the candidate list.
3. **Resolve + probe (active).** `dnsx`/`puredns` to resolve, `httpx` to find live web
   hosts with status/title/tech/CDN. Now you have the live surface.
4. **Per host: discover content.** Crawl (`katana`), historical URLs, JS analysis,
   dir/file brute with sane wordlists, param discovery.
5. **Per artifact: TARGET or LEAK?** If it's an endpoint/param → hand to the matching
   vuln skill. If it exposes data (file, error, key, PII, version) → classify it in
   `05`, confirm, escalate per `07`.
6. **Chain.** Feed every new host/key/path back to step 2.

## Core principles that keep you safe and effective

- **Passive before active, always.** You can map 80% of a surface without sending the
  target a single attributable packet. Start there.
- **Scope is a hard boundary, not a guideline.** A leaked key for an out-of-scope asset
  is still reported, but you do **not** actively test that asset. Brute/scan only
  in-scope hosts; respect rate limits.
- **A leak's value is contextual.** `Server: nginx/1.18.0` alone is usually
  informational; the same version tied to a known CVE, or a stack trace exposing a DB
  connection string, is high. See `05`/`07` for severity framing.
- **Secrets are radioactive.** When you find a live credential, prove *minimal* access
  (identity call only), never pivot into real data, rotate-notify fast. `07`.
- **Recon is continuous.** Scope changes, new subdomains appear, buckets get created.
  Monitoring beats one-shot scans (`08`).

## Impact ladder (what a leak is worth)

```
version banner / internal path        (often informational)
 → verbose error / stack trace leaking stack, query, config
 → directory listing / backup / source map (partial source)
 → .git / full source disclosure       (whole codebase + history)
 → hardcoded secret in JS/repo/bucket   (API key, token, cloud cred)
 → live credential → authenticated API / cloud account access
 → PII / customer data exposure         (regulatory + bounty impact)
 → chained to RCE/ATO via a leaked key, actuator heapdump, or source-derived bug
```

Always report the **highest demonstrated** rung with a minimal, safe PoC — and name the
chain (what the leak unlocked), because that is what moves severity.

> Keep examples scoped (`‹TARGET›`, `‹YOUR-HOST›`, `‹ID›`). Run active tooling only
> against in-scope assets, throttle to program limits, and use your own collaborator
> infrastructure for any callback.
