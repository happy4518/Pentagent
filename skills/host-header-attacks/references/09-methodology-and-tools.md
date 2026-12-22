# Methodology & Tooling

A repeatable workflow for hunting Host header bugs on one app or a wide bug-bounty scope,
plus the tools that make each step fast. Keep everything inside the authorized scope,
respect rate limits, and use your own OAST/collaborator host.

---

## End-to-end workflow

### 1. Map the surface & the stack
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and logged-out.
- Identify the **edge**: is there a CDN / reverse proxy / LB? (Server/`Via`/`X-Cache`/
  `CF-*` headers, timing, error-page fingerprints.) That decides routing-SSRF/cache vs
  pure app-logic.
- Inventory **Host sinks**: every endpoint that emails/renders an absolute link (reset,
  verify, invite, magic-login), every redirect, `<base>`/canonical/`og:url`, cacheable
  pages, admin/debug/metrics endpoints, OAuth/SAML callbacks, tenant-scoped routes
  (`02-injection-points.md`).

### 2. One-canary sweep (reflection + routing + cache at once)
- Send `X-Forwarded-Host: ‹CANARY›.oast.site` (and a `Host` variant) across endpoints.
- Simultaneously watch: response **body**, `Location`, `Set-Cookie` domain, `Link`,
  **OOB logs** (DNS/HTTP = routing SSRF), and **cache headers** (reflected + cacheable =
  poisoning lead).
- Grep responses for the canary; grep OOB for any callback.

### 3. Enumerate which header is honored
- If raw `Host` is validated, fire **Burp Param Miner → Guess headers** to learn which
  forwarding header the stack reflects/honors in one pass.
- Manually try the `06` matrix: `X-Forwarded-Host` → `Forwarded` → `X-Host` →
  `X-Forwarded-Server` → `X-HTTP-Host-Override` → `X-Original-Host`, then absolute-URI,
  duplicate, indented/folded, port/`@`.

### 4. Classify the sink → pick the attack
- Reflected in a link/email → **reset poisoning** (`04`) / redirect / base-href (`03` §F).
- Reflected in a **cacheable** response → **cache poisoning** (`07`, `../web-cache`).
- OOB callback, no reflection → **routing SSRF** (`05`) → internal/metadata.
- Admin/debug differs by host → **auth bypass** (`05` Part 2).
- OAuth/SAML callback mirrors host → **SSO takeover** (`03` §H, `../oauth-saml`).

### 5. Weaponize + escalate
- Build the real exploit, state the **highest demonstrated** impact with a safe PoC (`07`).
- Minimize blast radius on cache poisoning (cache-buster, purge instructions).

### 6. Document
- Raw request(s), artifact proof (email screenshot / OOB log / `X-Cache: hit` / internal
  response), impact, scope, remediation (`07` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater (hand-craft every vector), **Param Miner** (Guess headers;
  also detects unkeyed/cache inputs and does the heavy lifting for cache poisoning),
  **Collaborator** (routing-SSRF OOB), Intruder/**Turbo Intruder** (internal-IP brute,
  connection-locked first-request routing, port sweeps), match/replace to inject
  `X-Forwarded-Host` globally.
- **Caido** — fast modern alternative; good for scripted header injection.
- Raw **`openssl s_client`** / **netcat** — for absolute-URI request lines, duplicate and
  folded Host, and anything curl/Burp "fix up" automatically.

### OOB / collaborator
- **Burp Collaborator**, **interactsh** (`interactsh-client`), or your own logging DNS/HTTP
  server — the oracle for routing SSRF and dangling-markup reset exfil.

### Scanners / automation
- **nuclei** — `http/misconfiguration` and `http/cves` templates for Host injection,
  `X-Forwarded-Host` reflection, cache poisoning, and routing SSRF. Example:
  `nuclei -l hosts.txt -tags host-header,cache,ssrf -H 'X-Forwarded-Host: ‹CANARY›.oast.site'`.
  Write a custom template that sets `X-Forwarded-Host` to a collaborator and matches on
  OOB or reflection.
- **Param Miner** (above) for header discovery + cache.
- **qsreplace / httpx / katana / gau** — collect URLs, then replay with an injected
  `X-Forwarded-Host` and grep for reflection.

### Param / recon glue
- `subfinder`/`amass` → `httpx` (live + tech) → `katana`/`gau` (URLs) → feed the
  reset/redirect/cacheable candidates into the canary sweep.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts (httpx) → crawl + historical URLs (katana/gau)
   → bulk inject X-Forwarded-Host: ‹CANARY›.oast.site  (+ Host variant)
   → bucket: (a) reflects  (b) OOB callback  (c) reflects AND cacheable
   → (a) → chase reset/redirect/base-href    (b) → routing SSRF → internal/metadata
   → (c) → cache poisoning (Param Miner)      → manual confirm + escalate each
```

Example glue (reflection sweep):
```bash
httpx -l hosts.txt -silent \
  | while read u; do
      curl -sk "$u" -H 'X-Forwarded-Host: ‹CANARY›.oast.site' -D - \
      | grep -qi '‹CANARY›' && echo "REFLECTS: $u";
    done
# then: check your OOB logs for routing-SSRF callbacks from the same sweep.
```

Blind/async: leave the OAST canary planted in reset/invite flows and in `X-Forwarded-Host`
across the scope; routing SSRF and internal-tool renders can fire minutes-to-days later.

> ⚑ A reflected or overridable Host is not automatically a bug — it must reach a real sink
> (link/route/cache/decision). Confirm the sink and demonstrate impact before reporting,
> and keep all activity within the authorized scope and rate limits.
