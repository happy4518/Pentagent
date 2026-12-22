# Discovery & Inventory (the surface is the game — API9)

You cannot test what you cannot see, and the best API bugs live in the endpoints the
docs *don't* list. Spend real time here: enumerate every spec, every version, every
host, every endpoint reachable from JS and the mobile app. Legend: `‹…›` placeholder ·
`▸` technique · `⚑` gotcha · `★` high-signal.

---

## 1. Specifications & documentation (fast wins)

Public and even "internal" APIs frequently ship a machine-readable spec. Grab it — it
hands you every path, param, verb, auth scheme, and example value.

**▸ Probe the common spec paths ★:**
```
/swagger.json            /swagger/v1/swagger.json     /swagger-ui.html      /swagger-ui/
/openapi.json            /openapi.yaml                /v2/api-docs          /v3/api-docs
/api-docs                /api/swagger.json            /.well-known/openapi  /redoc
/api/v1/openapi.json     /docs                        /graphql (→ introspection)
/postman.json            /collection.json             /apidocs              /swagger/resources
```
⚑ Try each path across every version prefix and host you know (`api.`, `dev-api.`,
`staging-api.`, `internal-api.`). A spec disabled on `/v2` is often live on `/v1`.

**▸ Parse the spec into a request set.** Import into Burp (OpenAPI Parser / "Import OpenAPI"),
Postman ("Import"), or convert for ffuf/Kiterunner:
```bash
# dump every path+method from an OpenAPI doc
curl -s https://api.‹target›/openapi.json | jq -r '.paths | to_entries[] | .key as $p | .value | keys[] | ascii_upcase + " " + $p'
```

**▸ Leaked Postman collections ★.** Search Postman's public API/workspaces, GitHub, and
the target's own JS for `postman.com/.../collection`, `*.postman_collection.json`,
embedded `_postman_id`. Collections leak base URLs, auth headers, and *example tokens*.

**▸ Stale/verbose docs (API9).** Docs listing retired endpoints, old versions, or
sample creds. Also check `robots.txt`, `sitemap.xml`, `/.well-known/`.
> OWASP WSTG: [API Reconnaissance](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-API_Reconnaissance);
> [weaponizing API discovery metadata](https://securityboulevard.com/2024/07/weaponizing-api-discovery-metadata).

---

## 2. Extract endpoints from client code

**▸ JavaScript bundles ★.** SPAs embed the full API map in JS. Pull, beautify, and grep:
```bash
# collect JS, then extract paths/strings that look like endpoints
cat js_urls.txt | while read u; do curl -s "$u"; done > all.js
grep -oE '"/(api|v[0-9]|graphql|internal)[a-zA-Z0-9_/{}.-]*"' all.js | sort -u
grep -oE '(fetch|axios|\.ajax|XMLHttpRequest)\(' all.js        # call sites
```
Tools: `LinkFinder`, `xnLinkFinder`, `getjswords`, `katana -jc`, Burp's JS-miner, source
maps (`.js.map` → original source with route tables).

**▸ Mobile app capture ★.** The mobile client often talks to a *richer* API than the web
app (older versions, extra admin/debug calls, hardcoded keys).
- Decompile: `apktool d app.apk`, `jadx-gui app.apk` (Android); Hopper/class-dump (iOS).
- Grep the decompiled source for `http`, `/api/`, `Bearer`, `apiKey`, base URLs,
  `BuildConfig`, `strings.xml`, `.plist`.
- Dynamic capture: proxy the device through Burp; defeat cert pinning with
  **Frida** + `objection` (`android sslpinning disable`) → see the real traffic.
- Mobile intercept setup → **`09-payloads-and-tooling.md`**.

**▸ `OPTIONS` / verb probing.** `OPTIONS` sometimes returns the `Allow:` header listing
supported methods — reveals BFLA-worthy verbs the UI never uses.

---

## 3. Brute-force routes & parameters

When no spec exists, fuzz. API routes are *structured* (nouns under `/api/v{n}/`), so
use **API-aware** wordlists, not generic dirbuster lists.

**▸ Kiterunner (API-route brute) ★.** Assetnote built it from a huge OpenAPI/Swagger
corpus, so it knows real route shapes and default verbs.
```bash
kr scan https://api.‹target› -w routes-large.kite -x 20 -j 100 --ignore-length=1053
kr scan https://api.‹target› -A=apiroutes-latest -H 'Authorization: Bearer ‹JWT›'
kr brute  https://api.‹target› -w routes-small.kite      # when you have no context
kr kb compile input.json routes.kite                     # compile your own from a spec
```
⚑ Default method is `GET`; feed it other methods/headers for authed APIs. The large
`.kite` is memory-hungry — start with `routes-small` or an Assetnote `-A` list.
> [Assetnote Kiterunner](https://github.com/assetnote/kiterunner);
> [Contextual Content Discovery](https://labs.assetnote.io/tool/release/2021/04/05/contextual-content-discovery.html).

**▸ ffuf path + version brute.**
```bash
ffuf -u https://api.‹target›/FUZZ -w api_wordlist.txt -mc all -fc 404
ffuf -u https://api.‹target›/api/vFUZZ/users -w <(seq 0 5) -mc 200        # version sweep
ffuf -u https://api.‹target›/api/v1/FUZZ -w /path/SecLists/Discovery/Web-Content/api/api-endpoints.txt
```
Wordlists: SecLists `Discovery/Web-Content/api/*`, `common-api-endpoints`, assetnote
`httparchive_apiroutes`.

**▸ Parameter discovery ★.** Hidden params unlock mass assignment / excessive exposure.
```bash
arjun -u https://api.‹target›/api/users/me -m JSON          # JSON-aware param mining
x8 -u https://api.‹target›/api/users -X POST -b '{}' -w params.txt
# Burp Param Miner: "Guess JSON parameter names"
```
Seed JSON param guesses: `role admin is_admin isAdmin status verified approved
emailVerified balance credit discount price id user_id account_id tenant parent
permissions scopes grant_type debug test internal expand include fields`.

---

## 4. Versioning, shadow / zombie / deprecated APIs (API9) ★

The single highest-yield API9 move: **diff versions and environments**.

**▸ Version downgrade.** Take a request that's well-guarded on `/v2` and replay it on
`/v1`, `/v0`, `/beta`, `/internal`, `/legacy`, no-version (`/api/users` vs
`/api/v2/users`). Old handlers often lack the authz/validation added later → BOLA/BFLA/
mass-assignment resurface.
```
GET /api/v2/users/999   → 403        GET /api/v1/users/999  → 200 ★
```

**▸ Date/header-pinned versions.** Some APIs version via header, not path:
```
Accept: application/vnd.‹target›.v1+json
X-API-Version: 2019-01-01
Accept-Version: 1
```
Downgrade the version header to reach legacy behavior.

**▸ Environment/host enumeration.** Map every host: `api`, `api-dev`, `api-staging`,
`api-internal`, `api2`, `apigw`, `edge`, `mobile-api`, `partner-api`. Passive CT-log /
subdomain recon → **`../recon-info-disclosure`**. Non-prod hosts frequently have debug
on, weaker auth, and real data.

**▸ Zombie endpoint hunting.** Grep old JS (Wayback / `gau` / `waybackurls`) and old app
versions for endpoints removed from the current client but still *live* on the server.
```bash
gau api.‹target› | grep -oE '/api/[^"? ]+' | sort -u        # historical paths
```

**▸ Shadow admin/internal.** `/internal/*`, `/admin/api/*`, `/__debug`, `/actuator`,
`/metrics`, `/graphql` behind a feature flag. Often unauthenticated because "it's not
exposed."

---

## 5. Build the inventory (feed everything else)

Produce a table before you attack: **method · path · version/host · auth required? ·
object id present? · interesting params · UI-visible?** This table *is* your authz
matrix (`04`) and your abuse target list (`06`). Mark every row that takes an id (→
BOLA), every privileged/verb-flippable row (→ BFLA), every row returning rich objects
(→ BOPLA read), every row with a body (→ BOPLA write / injection), and every
undocumented row (→ API9).

Next: **`03-techniques-catalog.md`** (attacks) and **`04-authz-bola-bfla-bopla.md`**
(the authz trinity workflow).
