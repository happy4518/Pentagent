# Methodology & Workflow

A repeatable end-to-end workflow for hunting API bugs — single app or wide bug-bounty
scope. The spine is: **discover → map → build the authz matrix → test each Top-10 class →
abuse → escalate → document.** Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## End-to-end workflow

### 0. Set up identities (do this first) ★
- **Two accounts, two tenants** (A high-priv/org-1, B low-priv/org-2) + a **no-auth**
  client. Authz bugs (the bulk of API findings) are invisible with one account.
- Proxy everything through Burp; place B's token in Autorize / a match-replace rule.

### 1. Discover the surface (`02`)
- Pull every spec (`/swagger.json`, `/openapi.json`, `/api-docs`, GraphQL introspection).
- Extract endpoints from **JS bundles** and the **mobile app** (decompile + unpin).
- Brute routes/params (**Kiterunner**, ffuf, Arjun) where no spec exists.
- Enumerate **versions and hosts** (`/v1` vs `/v2`, `dev-/staging-/internal-`) — API9.

### 2. Build the inventory table (`02` §5)
One row per endpoint: **method · path · version/host · auth? · object-id? · interesting
params · body fields · UI-visible?** Tag each row: BOLA (id), BFLA (privileged/verb),
BOPLA-read (rich response), BOPLA-write (body), API9 (undocumented), injection sink.
This table drives everything below.

### 3. Build the authz matrix (`04`) ★
Replay every request **as A, as B, as no-auth**, and with **method flips**. Autorize
automates the sweep; record every "unexpectedly allowed" cell. This single pass surfaces
**BOLA (API1)**, **BFLA (API5)**, and function/version auth gaps at once.

### 4. Test each Top-10 class against the tagged rows
- **API1 BOLA** — swap/enumerate every id, every nesting level, every tenant (`04` §BOLA).
- **API3 BOPLA** — `jq` every response for hidden fields; mass-assign discovered
  properties on the body (`04` §BOPLA).
- **API5 BFLA** — admin endpoints as B, method flips, method-override, privileged
  self-service functions (`04` §BFLA).
- **API2 auth** — rate limits (per-IP/account/token), key leakage, JWT/OAuth, replay (`05`).
- **API4/API6** — pagination/size/batch/cost caps, sensitive-flow automation + race (`06`).
- **API7/API8/API10** — URL/webhook SSRF, CORS/errors/methods/content-type, upstream
  trust; injection via bodies (`07`).
- **API9** — version/host downgrade across the well-guarded functions you found (`02`).

### 5. Abuse & escalate (`08`)
Climb the impact ladder: one cross-account read → enumerate space → write/privesc →
ATO → cross-tenant / SSRF-to-cloud / financial. State the highest demonstrated rung.

### 6. Document (`08` checklist)
OWASP class, exact endpoint (method+path+version), the two identities, minimal raw
request/response PoC (plus a re-`GET` proving a write took effect), the missing control,
impact + scope, and remediation.

---

## Wide-scope (bug bounty) playbook

```
subdomains → live hosts → flag API hosts (api., *-api., /api, graphql, content-type: json)
   → per host: grab specs + introspection; pull JS + historical URLs for endpoints
   → Kiterunner/ffuf the hosts with no spec; version-sweep (/v0../v3, header versions)
   → build one inventory table across the whole scope
   → Autorize pass with a low-priv token everywhere (BOLA+BFLA at scale)
   → jq every JSON response for exposed secrets/ids (excessive data exposure)
   → mass-assignment spray (role/isAdmin/price) on every body endpoint
   → version/host downgrade on anything that looked well-guarded (API9)
   → SSRF probe every url/webhook/import param to a collaborator
   → manual confirm + escalate the hits
```

Prioritize by expected impact: **BOLA on object endpoints** (breach), **mass assignment
on profile/role endpoints** (privesc), **SSRF on import/webhook endpoints** (cloud), and
**shadow `/v1`** (everything that was "fixed" in v2). JSON-heavy hosts and multi-tenant
SaaS reward the authz matrix most.

### Glue example
```bash
# flag likely API hosts from a subdomain list
cat hosts.txt | httpx -silent -ct -mc 200 \
 | grep -iE 'json|api' | tee api_hosts.txt
# spec sweep across all of them
cat api_hosts.txt | while read h; do
  for p in openapi.json swagger.json api-docs v2/api-docs; do
    curl -sk -o /dev/null -w "%{http_code} $h/$p\n" "$h/$p"; done; done | grep -vE '^(404|000)'
```

---

## Mindset reminders

- **Authorization is 70% of API bounties.** If you do nothing else, run the two-account
  Autorize matrix over every id and every method.
- **The surface is the edge.** The bug is usually in the endpoint the docs don't list,
  the version that wasn't retired, or the host that shouldn't be reachable — out-work
  everyone at discovery (`02`).
- **Read the raw JSON, not the UI.** Half of API3 lives in fields the front-end drops.
- **Method + version + content-type are inputs.** Flip all three on every interesting
  endpoint.
- **Confirm before you report.** Scanner/Autorize hits are leads; reproduce with two real
  accounts and a raw request/response, and prove impact took effect.

> Keep every demonstration on your own accounts/tenants and collaborator host; bound
> enumeration; respect program rate limits and out-of-scope lists (`08`).
