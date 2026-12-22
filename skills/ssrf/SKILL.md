---
name: ssrf
description: >-
  Deep reference for finding and exploiting Server-Side Request Forgery (SSRF)
  in web apps and APIs during authorized testing. Covers every type (basic/
  in-band, blind, semi-blind/partial, time-based), every injection point and
  entry vector (URL params, webhooks, link previewers/unfurlers, HTML/PDF-to-
  image renderers, SVG/XML processors, file-import-by-URL, media processors like
  ImageMagick/ffmpeg/Ghostscript, proxy/fetch endpoints, Host/forwarded headers,
  XXE→SSRF, open-redirect chains, OAuth/OIDC redirect & JWKS, document
  generators), a catalog of 65+ techniques, cloud metadata exploitation (AWS
  IMDSv1/IMDSv2, GCP, Azure, DigitalOcean, Alibaba, Oracle, Kubernetes, Docker
  socket), filter/WAF/allowlist bypass (IP encodings, IPv6, DNS rebinding,
  TOCTOU, redirect-to-internal, URL-parser confusion), protocol smuggling
  (gopher/dict/file/ftp/ldap to Redis/Memcached/MySQL/PostgreSQL/SMTP/FastCGI),
  blind/OOB detection, impact escalation (cloud-cred theft → ATO, internal RCE),
  payload libraries, methodology and tooling. Use for SSRF hunting, payload
  crafting, filter bypass, cloud pivots, triage, and writeups on in-scope / lab
  / CTF targets.
---

# Server-Side Request Forgery (SSRF)

> **Authorization first.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug bounty, deliberately vulnerable
> lab, CTF). Never aim a callback at third-party infrastructure; use your own.

SSRF is making the **server** issue a request you control, to a resource it can reach
but you can't. The bug is always the same shape: **attacker-influenced input becomes
the target (or part of the target) of a server-side network request, without a correct
destination allowlist enforced *at connection time*.** The server's network position —
loopback, link-local metadata, internal VPC, service mesh, cloud control plane — is the
prize, not the HTTP client itself.

Mastering SSRF is 30% getting the fetch to fire somewhere internal and 70% knowing
*what lives at the other end* and how to turn one request into credentials, data, or
code execution.

## When to use this skill

Reach for it on an authorized target when you need to:
- find a parameter/header/field/document that makes the server fetch a URL,
- confirm **blind** SSRF via an out-of-band callback,
- bypass an **allowlist / denylist / WAF** (IP encodings, parser confusion, rebinding),
- reach **cloud metadata** and steal instance credentials,
- smuggle a protocol (**gopher/dict/file**) into an internal service (Redis, FastCGI,
  SMTP, databases) for RCE or data theft,
- turn a fetch into **maximum impact** for a report (cloud ATO, internal admin, RCE).

## The one mental model

```
INPUT (URL / host / path / header / doc / webhook)
   → [server-side URL parse + optional validation]           ← bypass HERE (TOCTOU)
   → [DNS resolution]                                         ← rebinding HERE
   → [HTTP client / fetch / renderer / media lib]             ← redirect follows HERE
   → NETWORK REQUEST from the server's position
   → TARGET: loopback | metadata (169.254.169.254) | internal VPC | control plane
   → RESPONSE back to you (in-band) | side-channel (blind) | nowhere (fire-and-forget)
```

Two parsers never agree. The **validator** parses the URL one way (string checks,
`urllib`, a regex), the **HTTP client / resolver** parses it another way. Every
allowlist bypass lives in that gap, and every rebinding/TOCTOU bug lives in the gap
between *when you validate the IP* and *when you connect to it*. **Validate the
resolved IP at connection time or you have already lost.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Basic/in-band, blind, semi-blind/partial, time-based — how each manifests and how to detect |
| `references/02-injection-points.md` | **Every entry point** (params, webhooks, unfurlers, PDF/image renderers, SVG/XML, media libs, proxies, headers, XXE, OAuth/JWKS) and how to exploit each |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-cloud-metadata.md` | AWS (IMDSv1 & IMDSv2 token flow), GCP, Azure, DO, Alibaba, Oracle, Kubernetes, Docker socket — exact endpoints, headers, and the creds/impact each yields |
| `references/05-filter-and-waf-bypass.md` | IP encodings, IPv6, DNS rebinding, TOCTOU, redirect-to-internal, URL-parser confusion, allowlist/denylist defeats |
| `references/06-protocol-smuggling.md` | gopher/dict/file/ftp/ldap/tftp; building gopher payloads for Redis/Memcached/MySQL/PostgreSQL/SMTP/FastCGI/Zabbix |
| `references/07-blind-ssrf-and-oob.md` | Collaborator/interactsh detection, internal port scanning, timing oracles, DNS-only exfil, error-message leaks |
| `references/08-exploitation-and-impact.md` | PoC → max severity: cloud ATO, internal RCE, admin/file read, pivoting, reporting checklist |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste payload library (placeholdered) |
| `references/10-methodology-and-tools.md` | End-to-end workflow + SSRFmap, Gopherus, interactsh, Collaborator, ffuf, recon |

## Fast triage decision tree

1. **Does any input become a request target?** Look for: a URL/host/path/`src`/
   `image_url`/`callback`/`webhook`/`redirect`/`feed`/`proxy`/`fetch` parameter; a
   feature that imports/previews/renders a URL (avatar-by-URL, link unfurl, PDF/HTML
   export, "test webhook", RSS/feed, image resize, document convert); or a header the
   backend forwards (`Host`, `X-Forwarded-Host`, `Referer`, `Forwarded`).
2. **Point it at your OOB canary first.** Send `http://‹ID›.‹your-collab›` and watch for
   **DNS *and* HTTP** hits (`references/07`). DNS-only hit = blind SSRF confirmed even if
   HTTP never lands.
   - Response body returns your fetched content → **in-band / basic** (best case).
   - Only timing/status/error changes → **semi-blind / time-based** (oracle).
   - Only the DNS/HTTP callback → **blind** (route to port-scan + protocol smuggling).
3. **Point it at the metadata IP** `http://169.254.169.254/` (and the per-cloud variants
   in `04`). If it resolves/returns — even a timeout difference — you likely have
   cloud reach.
4. **Hit a filter?** Climb the bypass ladder (`05`): IP encoding → parser confusion →
   redirect → DNS rebinding. **Validate which parser you're fighting** before spraying.
5. **Need more than a fetch?** Change scheme (`06`): `file://` to read, `gopher://` to
   smuggle a protocol into an internal service for RCE.
6. **Escalate + document** (`08`): highest demonstrated impact, minimal safe PoC.

## Core principles that save requests

- **OOB-probe before you fight filters.** A DNS callback proves the server resolves and
  (often) connects; it tells you blind-vs-in-band *and* confirms the sink in one shot.
- **The destination is validated by one parser and fetched by another.** Find the
  disagreement (`05` §URL-parser confusion) instead of brute-forcing encodings blindly.
- **Rebinding/redirect beats almost any *string* allowlist**, because the string that
  was validated is not the IP that gets connected to (`05`).
- **Blind ≠ low impact.** Blind SSRF + gopher + an unauthenticated internal Redis is
  RCE (`06`/`08`). Blind SSRF + reachable metadata is cloud account takeover.
- **IMDSv2 is not a wall.** A sink that lets you set the method/headers (many webhook and
  "custom HTTP" features do) still completes the `PUT`-token handshake (`04`).
- **`file://`, `dict://`, `gopher://` only exist if the client supports them** — PHP
  `curl`, Java `URL`, and some libraries do; `fetch`/headless-Chrome do not. Fingerprint
  the client (`01`/`06`).

## Impact ladder (what to aim for in a report)

```
OOB callback (proof of fetch)
 → read internal-only app / admin panel / unauth internal API
 → read local files (file://) / internal source / config
 → internal port scan + service fingerprint (map the VPC)
 → cloud metadata → instance IAM credentials / SA token / managed-identity token
 → use those creds → S3/GCS/blob read, secrets, lateral cloud movement → CLOUD ATO
 → gopher → internal Redis/FastCGI/DB/SMTP → data theft / RCE on an internal host
 → pivot deeper (Kubernetes API, Docker socket) → cluster / node takeover
```

Always report the **highest demonstrated** rung with a minimal reproducible PoC, and
name the exact internal resource reached.

## Safety note

Keep every callback on **your own** collaborator/interactsh/host. Don't port-scan or
pivot outside the authorized scope, don't read other tenants' data to "prove" it beyond
one benign marker, and when demonstrating metadata access to a client, lift a single
non-sensitive field (e.g. the instance `ami-id` or a redacted role name) rather than
dumping live credentials. For gopher/protocol RCE, prove the primitive on your own test
service or a lab, not against production data.
