# Methodology & Tooling

A repeatable end-to-end workflow for hunting broken access control at scale, plus the tools
that make each step fast. The whole discipline reduces to one idea: **build a grid of
(identity × action) and find the cell where an identity that should be denied got the
action.** Everything below is how you build that grid cheaply and replay it automatically.
Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha.

---

## The accounts you need (set up first) ★

Access control can only be *proven* with multiple identities. Provision, up front:

- **Anonymous** — no cookie/token.
- **Low-priv A** and **Low-priv B** — two equally-privileged normal users you control (B is
  the "victim object owner" for horizontal/object tests).
- **High-priv X** — a legitimately privileged account (admin/staff/manager) you control, used
  as the **baseline** so you know the exact privileged request/response to recognize.
- **Two tenants/orgs** (Org-A attacker, Org-B victim) you control, for multi-tenant tests.

⚑ If the program doesn't grant you a high-priv account, you can still find bugs (replay admin
requests sourced from JS/Swagger as low-priv), you just lose the clean baseline — reconstruct
the expected privileged shape from docs/JS instead.

---

## End-to-end workflow

### 1. Map the attack surface (the "action" axis)
- Proxy everything through **Burp** (or ZAP/Caido). Browse the whole app as **each** identity
  logged-in and logged-out; let proxy history build per-identity.
- **Enumerate privileged actions** (`02`): admin panels, `/api/admin/*`, export/bulk/delete,
  old API versions, host variants, secondary (print/preview/download) routes.
- **Mine routes, don't guess them:** pull & beautify JS (`katana`/`hakrawler` → `subjs`/`getJS`
  → `js-beautify`), load source maps, grab Swagger/OpenAPI (`/v3/api-docs`, `/swagger-ui/`),
  run GraphQL introspection, read `robots.txt`/`sitemap.xml`.
- **Inventory role inputs:** every param/cookie/header/hidden-field/JWT-claim that could carry
  privilege (`02` §3, `08` §6). Param-mine with `arjun`/`x8`/Burp **Param Miner**.
- **Force-browse the rest:** wordlist with `feroxbuster`/`ffuf` as a low-priv identity.

### 2. Baseline as the privileged identity
- For each privileged action, capture the exact request **and response** as High-priv X. This
  is your success oracle — it makes a low-priv replay unambiguous and kills decoy-200s (`03`
  §A3/§A4).

### 3. Replay as under-privileged identities (the core test) ★
- Resend every privileged request as **anonymous** and as **low-priv A**, session unchanged.
- Automate across the *whole* history with **Autorize** / **Auth Analyzer** / **AuthMatrix**
  (below) — don't hand-replay hundreds of endpoints.
- Classify each: performed (broken) / 403-401-redirect (enforced) / decoy-200.

### 4. For each enforced endpoint, climb the bypass ladder
- Forced browse variants (`04` §1) → verb tamper + override (`04` §3) → role param/cookie/
  hidden-field flip + HPP (`04` §2/§5) → routing header (`05` §1) → path normalization
  (`05` §2) → source-IP/identity/tenant headers (`05` §3/§5) → reach-the-origin + protocol
  downgrade (`05` §6) → Referer/Origin (`05` §7). Re-run step 3 after each rung.

### 5. Escalate (the "elevation" axis)
- Mass-assign a privileged field (`06` §1), pivot horizontal→vertical (`06` §2), break a
  tenant boundary (`06` §5), skip a workflow step (`06` §4), exploit GraphQL field/batch authz
  (`06` §6), abuse impersonation/import (`06` §7/§8).

### 6. Prove impact + document
- Highest demonstrated rung with a **safe** PoC on your own accounts/tenants (`07`), full
  identity-matrix evidence, the bypass used, and remediation (`07` checklist).

---

## Tools

### Proxies / manual (the workhorses)
- **Burp Suite** — Repeater, Intruder, Turbo Intruder, Match & Replace (inject bypass headers /
  swap tokens on every request), and the authz extensions below.
- **Caido** — fast modern alternative; good replay/automation and a "replace session" workflow.
- **ZAP** — free; "Access Control Testing" add-on lets you define users/roles and flag
  unauthorized access across the site tree.

### Authorization-matrix extensions ★ (the ones that find these bugs)
- **Autorize** (Burp) — set a low-priv session as the enforcement token; browse as high-priv;
  it replays every request with the low-priv token and marks `Bypassed!` / `Enforced!` /
  `Is enforced???`. The single highest-yield access-control tool.
- **Auth Analyzer** (Burp) — multi-identity; define several sessions and auto-replay all
  traffic as each, with parameter extraction/replacement (good for CSRF-token and id handling).
- **AuthMatrix** (Burp) — explicit role×request grid; define roles and expected
  allow/deny per request, run, and read the matrix. Best for a formal engagement deliverable.
- **AutoRepeater** (Burp) — bulk conditional replace (e.g. swap token, swap id) across history.

### Forced browsing / content discovery
- **feroxbuster** — fast recursive forced browse; pass the low-priv cookie:
  `feroxbuster -u https://‹t› -w raft-medium-words.txt -H "Cookie: session=‹LOW›" -r`.
- **ffuf** — flexible fuzzing: `ffuf -u https://‹t›/FUZZ -w ‹wl› -H "Cookie: session=‹LOW›"
  -mc all -fc 404` (then diff status/size across identities with `-H` swaps).
- **dirsearch / gobuster** — alternatives.
- **kiterunner** — API-route discovery from Swagger/route patterns (finds `/api/...` the
  generic wordlists miss).

### 401/403-bypass automation
- **byp4xx**, **nomore403**, **Forbidden-Buster**, **bypass-403** (iamj0ker),
  **NoMoreForbidden**, **fuzzhttpbypass**, Burp **403 Bypasser** extension — spray the
  path/header mutations from `05`/`08`
  ([HackTricks](https://book.hacktricks.xyz/network-services-pentesting/pentesting-web/403-and-401-bypasses)).
  ⚑ Noisy; confirm every hit manually and keep it in scope/throttled.

### API / GraphQL
- **Postman / Insomnia** — replay documented ops as each identity.
- **InQL** (Burp), **graphql-cop**, **clairvoyance** (schema recovery when introspection is
  off), **graphw00f** (engine fingerprint) — for GraphQL field/batch authz (`06` §6).
- **mitmproxy / Caido** scripting — programmatic identity-swap replays.

### Recon / param & route discovery
- `katana`, `hakrawler`, `gospider` (crawl); `gau`, `waybackurls`, `urlfinder` (historical
  URLs → old/forgotten admin routes); `arjun`, `x8`, `paramspider` (param discovery);
  `subjs`/`getJS` + `js-beautify` and source-map extractors (route mining).

### Platform-specific
- **git-dumper** (`.git` exposure → source+secrets), **nuclei** (templates for exposed
  actuator/swagger/`.git`/debug and known AC CVEs), **trufflehog**/**gitleaks** (secrets in
  dumped source).

### Wordlists
- **SecLists** `Discovery/Web-Content/` (raft, AdminPanels, api endpoints, spring-boot,
  swagger, CMS); **Assetnote**/**commonspeak2** for large API scope.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs + JS/source-map route mining + Swagger/GraphQL
   → build the privileged-action inventory (admin, api/admin, exports, old versions)
   → proxy browse as each identity (anon / low-A / low-B / high-X)
   → Autorize/Auth Analyzer replay EVERYTHING as low-priv + anon   ← the core sweep
   → for each enforced hit: run the 403/verb/header/path ladder (byp4xx + manual)
   → mass-assignment probe on every self-service write endpoint
   → nuclei pass for actuator/swagger/.git/debug exposures
   → manually confirm + escalate the promising hits
```

Example glue (verb+status sweep across a route list, per identity):
```bash
while read path; do
  for m in GET POST PUT DELETE; do
    code=$(curl -s -o /dev/null -w '%{http_code}' -X "$m" --path-as-is \
      -H "Cookie: session=‹LOW›" "https://‹t›$path")
    [ "$code" = 200 ] && echo "CHECK: $m $path -> $code (low-priv)"
  done
done < privileged-routes.txt
# then verify each hit manually — 200 ≠ action performed (decoy pages, own-object echoes).
```

> ⚑ Automated "200" ≠ exploitable. A grep/status hit still needs a manual confirm that an
> under-privileged identity truly performed a privileged action or read privileged data — and
> that it wasn't your own object echoed back or a 200-status "denied" page. Keep all activity
> within the authorized scope, respect rate limits and out-of-scope lists, and demonstrate
> only on accounts/tenants you control.
