# JavaScript & Client-Side Mining

> **Authorization:** run this only against in-scope assets of a program or engagement that
> authorizes you, at the program's rate limit and with its identification header. Every list
> goes through `../scripts/scope.py` before anything fetches from it.

Legend: `▸` technique · `★` high-signal · `⚑` gotcha · `‹…›` placeholder.
Mode tags: `[P]` passive (third-party data or offline analysis, no target traffic) ·
`[D]` DNS-only · `[A]` active (requests to target-owned hosts).

This file goes deeper than the JS section of
[`recon-info-disclosure/04`](../../recon-info-disclosure/references/04-content-and-endpoint-discovery.md)
(§6 JS analysis, §7 source maps). That file covers basic collection and LinkFinder. This one
covers the full pipeline, framework internals, impact triage, and handoff to the bug-class
skills.

---

## 0. Why JS is the richest recon source

A modern single-page app (SPA) ships its **API client** to every visitor. The bundle holds:

- **Every route the UI can call**, including ones your role never triggers: admin views,
  staff tools, unreleased features in lazy chunks.
- **Request shape**: HTTP method, JSON body keys, required headers, and how IDs are built.
  That is a ready-made IDOR/BOLA test plan.
- **Environment config**: API base URLs, staging hosts, BaaS project IDs (Supabase, Firebase),
  OAuth client IDs, feature-flag keys, and sometimes real secrets.
- **History**: old bundles in web archives still name endpoints that were removed from the UI
  but not from the backend
  ([xnl-h4ck3r's waymore approach](https://github.com/xnl-h4ck3r/waymore): archive the
  *responses*, not just the URLs).

Client-side route guards hide UI. They do not enforce authorization. Every route found in JS
is a server-side authorization test.

---

## 1. The pipeline at a glance

```
 collect ──► dedupe (content hash) ──► beautify/unpack ──► extract ──► triage ──► hand off
 live [A]       keep url↔hash map       js-beautify,         endpoints   impact     bug-class
 archive [P]                             webcrack, maps       secrets     scoring    skills (§16)
 mobile [P]                                                   routes/ops
                                                              flags/config
                       └──────────── re-run on a schedule: diff = new attack surface (§12)
```

Working layout used by every command below:

```bash
T=‹target.com›; J=recon/$T/js; mkdir -p $J/{live,arch,uniq,beauty,maps,src}
ID='X-HackerOne-Research: ‹handle›'     # use exactly the header/UA the program brief mandates
S=‹path-to›/skills/recon/scripts          # scope.py lives here
```

---

## 2. Collect

### 2.1 Live collection `[A]`

```bash
# Static crawl that parses JS for more links (-jc); collect js/json/map URLs
katana -list live.txt -d 3 -jc -kf all -c 5 -p 5 -rl 10 -H "$ID" \
  -cos 'logout|signout|delete' -em js,mjs,json,map -silent | anew $J/js-urls.txt

# SPA: headless hybrid crawl with XHR capture (finds lazy chunks loaded at runtime)
katana -u https://app.$T -hl -xhr -d 3 -rl 5 -H "$ID" -jsonl -o $J/katana-hl.jsonl
jq -r '.request.endpoint' $J/katana-hl.jsonl | grep -Ei '\.m?js(\?|$)' | anew $J/js-urls.txt
#   ⚑ JSONL field names drift between katana versions; inspect one line with `head -1 | jq .`

# Script-tag scrapers as a cross-check
cat live.txt | subjs -c 5 | anew $J/js-urls.txt
getJS --input live.txt --complete --output $J/getjs.txt && anew $J/js-urls.txt < $J/getjs.txt

# Scope gate, then download with a stable hash name and a url→file index
python3 $S/scope.py -s scope.txt < $J/js-urls.txt > $J/js-urls.scoped
while read -r u; do f=$(printf %s "$u" | sha1sum | cut -c1-16)
  curl -fsS --max-time 20 -H "$ID" "$u" -o "$J/live/$f.js" && printf '%s %s\n' "$f" "$u" >> $J/index.txt
  sleep 0.2; done < $J/js-urls.scoped
```

[katana](https://github.com/projectdiscovery/katana) (v1.9: `-hl` hybrid headless, `-xhr`
XHR capture, `-em` extension match) ·
[subjs](https://github.com/lc/subjs) · [getJS](https://github.com/003random/getJS).
⚑ `-kf` (known files) needs depth ≥ 3. Use `-cos` to keep the headless crawler away from
logout and destructive links.

### 2.2 Archive collection `[P]`

Archived bodies are passive. You fetch from the Internet Archive, Common Crawl, URLScan and
similar services, not from the target.

```bash
# waymore: URLs (-mode U), archived responses (-mode R), or both (-mode B)
waymore -i $T --check-only                                   # estimate request volume first
waymore -i $T -mode U -oU $J/arch-urls.txt                   # all archived URLs
waymore -i $T -mode R -ko '\.m?js(\?.*|$)' -oR $J/arch/      # only JS response bodies
#   add -from 2019 -to 2026 / -l -5000 on huge targets; keys for URLScan/VT/IntelX in config.yml

# Surgical Wayback CDX: every distinct JS body ever captured, then the raw bytes via id_
curl -s "https://web.archive.org/cdx/search/cdx?url=$T&matchType=domain&filter=statuscode:200\
&filter=mimetype:.*javascript.*&collapse=digest&fl=timestamp,original&output=txt" > $J/cdx-js.txt
while read -r ts u; do
  curl -s "https://web.archive.org/web/${ts}id_/$u" -o "$J/arch/$(printf %s "$u$ts" | sha1sum | cut -c1-16).js"
  sleep 2; done < $J/cdx-js.txt                              # IA throttles hard since Oct 2024
```

- `id_` after the timestamp returns the **original bytes**, with no Wayback toolbar and no
  rewritten URLs. Always use it for JS and `.map` files
  ([CDX API](https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server)).
- `collapse=digest` drops identical captures, so you only pull distinct bundle versions.
- Also pull archived `.map`, `swagger.json`, `config.json` and `env.js` the same way. Change
  the `mimetype`/`original` filter (`filter=original:.*\.map$`).

Other passive JS sources:
- [urlscan.io](https://urlscan.io) result pages list every script a scanned page loaded,
  including logged-in flows that other users submitted
  ([Positive Security on urlscan leaks](https://positive.security/blog/urlscan-data-leaks)).
- Common Crawl WARC records.
- `gau --providers wayback,commoncrawl,otx,urlscan`.

### 2.3 Where the extra JS hides `[A]`

- **Brute-force asset directories, not just `/`** (Corben Leo,
  [CTBB ep. 21](https://www.criticalthinkingpodcast.io/episode-21-chill-chat-with-legendary-dod-hacker-corben-leo/)).
  Fuzz `/static/js/FUZZ`, `/assets/FUZZ` and `/js/FUZZ` with names from your own bundle
  vocabulary (§14) to find unlinked bundles.
- **Fuzz from where the app lives.** If `/` redirects to `/portal/`, the bundles and the
  chunk `publicPath` are under `/portal/`.
- **Mobile user agent.** Some sites serve a separate, older mobile bundle:
  `katana -H 'User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) …'`.
- **Authenticated crawl.** Pages behind login load different chunks. Use katana `-al`/`-rf` or
  your own Burp history (GAP, §4) with a test account the program allows.

---

## 3. Dedupe & beautify `[P]`

The same bundle is served from many hosts and CDN paths. Dedupe by content and keep the
mapping so you can cite the real URL in a report.

```bash
for f in $J/live/*.js $J/arch/*.js; do
  h=$(sha256sum "$f" | cut -c1-16); [ -e "$J/uniq/$h.js" ] || cp "$f" "$J/uniq/$h.js"
  echo "$h $(basename "$f" .js)" >> $J/hash-map.txt; done
for f in $J/uniq/*.js; do js-beautify -f "$f" -o "$J/beauty/$(basename "$f")"; done
```

- [js-beautify](https://github.com/beautifier/js-beautify) or `prettier --parser babel` for
  layout.
- [webcrack](https://github.com/j4k0xb/webcrack) to unpack webpack/browserify bundles into
  modules and undo common obfuscator.io transforms. Check its flags with `-h`.
- ⚑ Run the **secret regexes on the un-beautified files** as well. Beautifiers can split long
  string concatenations, and some tools key on the original line.

---

## 4. Extract endpoints `[P]`

```bash
# jsluice (AST, tree-sitter): URL + method + query/body params + headers; -R resolves relative paths
find $J/beauty -name '*.js' | jsluice urls -R https://app.$T/ -I > $J/jsluice-urls.jsonl
jq -r '.url' $J/jsluice-urls.jsonl | sort -u > $J/endpoints.txt
jq -c 'select(.method != null and .method != "GET") | {url, method, bodyParams, headers}' \
  $J/jsluice-urls.jsonl > $J/write-endpoints.jsonl          # write paths = highest authz value

# xnLinkFinder: links + parameter names + a target wordlist, over a directory of bodies
xnLinkFinder -i $J/beauty -sp https://app.$T -sf $T -o $J/xnl-links.txt -op $J/xnl-params.txt -owl $J/xnl-words.txt

# LinkFinder: quick regex pass (misses concatenated paths)
python3 linkfinder.py -i "$J/beauty/*.js" -o cli | sort -u > $J/linkfinder.txt
```

- [jsluice](https://github.com/BishopFox/jsluice)
  ([deep dive](https://bishopfox.com/blog/jsluice-javascript-technical-deep-dive)) reads
  `fetch`, `XMLHttpRequest`, `$.ajax` and `location` assignments, so the results are
  replayable request shapes with few false positives.
- [xnLinkFinder](https://github.com/xnl-h4ck3r/xnLinkFinder) also takes Burp/Caido/ZAP exports,
  HAR files, and a waymore results directory. `-sf` is mandatory, or it wanders off scope.
- [GAP](https://github.com/xnl-h4ck3r/GAP-Burp-Extension) does the same inside Burp over the
  site map you built by hand. That map includes authenticated flows the crawlers never see.
- [LinkFinder](https://github.com/GerbenJavado/LinkFinder) is the classic. Keep it as a second
  opinion.

⚑ Endpoints built with template literals (`` `${base}/v2/orgs/${id}/export` ``) show up with
placeholders. Keep them and rebuild the IDs from real traffic.

---

## 5. Secrets `[P]` (verification is a provider-API call)

```bash
find $J/uniq -name '*.js' | jsluice secrets > $J/secrets-jsluice.jsonl
trufflehog filesystem $J/uniq $J/arch --results=verified,unknown -j > $J/secrets-th.jsonl

# High-signal prefix sweep (one pattern per line; no comments in the file)
cat > $J/patterns.txt <<'EOF'
AKIA[0-9A-Z]{16}
ASIA[0-9A-Z]{16}
AIza[0-9A-Za-z_-]{35}
sb_secret_[A-Za-z0-9_-]{20,}
sb_publishable_[A-Za-z0-9_-]{20,}
eyJhbGciOi[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*
[sr]k_live_[0-9A-Za-z]{20,}
sk-proj-[A-Za-z0-9_-]{20,}
sk-ant-api0[0-9]-[A-Za-z0-9_-]{20,}
gh[pousr]_[A-Za-z0-9]{36}
github_pat_[A-Za-z0-9_]{60,}
xox[abprs]-[A-Za-z0-9-]{10,}
hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+
-----BEGIN [A-Z ]*PRIVATE KEY-----
[a-z0-9-]+\.supabase\.co
[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app
EOF
rg -no -f $J/patterns.txt $J/uniq | sort -u > $J/secrets-regex.txt
```

- [TruffleHog v3](https://github.com/trufflesecurity/trufflehog): use
  `--results=verified,unknown`. `--only-verified` is the old spelling; don't use it in new
  notes.
- Alternatives: [Kingfisher](https://github.com/mongodb/kingfisher) (validates by default) and
  [Betterleaks](https://github.com/betterleaks/betterleaks) (successor to gitleaks).
- Supabase keys are moving to `sb_publishable_` and `sb_secret_`. Match those as well as the
  legacy `eyJ…` JWTs
  ([Supabase API keys](https://supabase.com/docs/guides/api/api-keys)).
- Full regex reference:
  [`recon-info-disclosure/06`](../../recon-info-disclosure/references/06-secrets-and-dorking.md).

⚑ **Decode every JWT you find.** For Supabase, `"role":"anon"` is public by design, while
`"role":"service_role"` bypasses Row-Level Security (RLS) and is critical.
⚑ Verification hits the key's *provider*, not the target. Make one minimal, read-only call
(`trufflehog analyze` or [KeyHacks](https://github.com/streaak/keyhacks)), then stop. Never use
a key beyond proving it is valid and what it can reach.

---

## 6. Source maps `[A]` to probe, `[P]` to analyze

**Detect**
- A trailer line `//# sourceMappingURL=main.abc.js.map`, which may also be an inline
  `data:application/json;base64,…`.
- The response headers `SourceMap:` or `X-SourceMap:`.
- Simply appending `.map` to each bundle URL.
- Archived `.map` captures (§2.2), which stay passive.

```bash
# trailer + header detection over what you already downloaded / probed
rg -l 'sourceMappingURL=' $J/uniq | wc -l
sed 's/$/.map/' $J/js-urls.scoped | httpx -silent -mc 200 -mr '"mappings"' -rl 10 -H "$ID" -o $J/maps.txt

# reconstruct the original tree (needs sourcesContent)
while read -r m; do sourcemapper -url "$m" -output "$J/src/$(printf %s "$m" | sha1sum | cut -c1-8)"; done < $J/maps.txt
unwebpack-sourcemap --make-directory --detect https://app.$T/static/js/main.abc.js $J/src/main/
```

- [sourcemapper](https://github.com/denandz/sourcemapper) and
  [unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap)
  ([write-up](https://medium.com/@rarecoil/spa-source-code-recovery-by-un-webpacking-source-maps-ef830fc2351d)).
- Without `sourcesContent`, the `sources` array alone still gives the **file tree**: route
  folders, `admin/`, `internal/`, and `node_modules/@corp-private/…` package names (the input
  for dependency-confusion checks, file `06` §15).
- After recovery, grep the readable source:
  `rg -n "api/|admin|internal|isAdmin|role ?===|hasPermission|TODO|FIXME|process\.env|import\.meta\.env" $J/src`

⚑ Many programs rate an exposed map alone as informational. Report it with what it led to.

---

## 7. Webpack / Vite lazy-chunk enumeration `[A]`

Code-splitting means admin and internal views live in chunks that your role never loads. The
**runtime** chunk holds the full id→hash map.

```bash
# Webpack (CRA/Angular-classic/Next): find the runtime, rebuild every chunk URL
curl -s -H "$ID" https://app.$T/static/js/runtime-main.‹hash›.js \
 | grep -oE '[0-9]+:"[a-f0-9]{8,20}"' | tr -d '"' \
 | awk -F: -v b="https://app.$T/static/js/" '{print b $1 "." $2 ".chunk.js"}' \
 | httpx -silent -mc 200 -rl 10 -H "$ID" | anew $J/js-urls.txt

# Vite/Rollup: dynamic imports and the preload dependency map in the entry bundle
rg -o 'import\("\./[^"]+\.js"\)|__vite__mapDeps\(\[[^]]+\]' $J/beauty | sort -u
```

- Next.js: `/_next/static/chunks/webpack-‹hash›.js` holds the map.
- Angular 17+ (esbuild) emits `chunk-‹HASH›.js` files that are referenced from `main-‹HASH›.js`.
- Vite with `build.manifest` sometimes ships `/.vite/manifest.json` (Vite 5+) or
  `/manifest.json`, which is a complete module→chunk list. Probe for both.
- [chunkloader](https://github.com/ElSicarius/chunkloader) loads every chunk in the browser.
- Background:
  [Intigriti: testing JS files](https://www.intigriti.com/researchers/blog/hacking-tools/testing-javascript-files-for-bug-bounty-hunters).

⚑ The URL template varies with bundler, version and `publicPath`. Read the runtime's
`__webpack_require__.u` / `.p` instead of guessing.

---

## 8. Framework route extraction

### Next.js `[A]` to fetch, `[P]` to parse ★

- **Pages Router**
  - `<script id="__NEXT_DATA__">` holds `buildId`, `page`, and `props`. Props sometimes
    contain PII, internal IDs or keys meant for the server.
  - `/_next/static/‹buildId›/_buildManifest.js` maps **every page route** to its chunks,
    including auth-gated pages and dynamic segments like `/org/[id]/billing`. In the
    console: `__BUILD_MANIFEST.sortedPages`.
  - `_ssgManifest.js` lists statically generated paths.
  - `/_next/data/‹buildId›/‹route›.json` returns `getServerSideProps` data. Check that it
    enforces the same authorization as the page.
- **App Router (13+)**
  - There is no `__NEXT_DATA__`. The RSC flight data arrives in
    `self.__next_f.push([...])` scripts.
  - Route segments are visible in chunk paths:
    `/_next/static/chunks/app/(group)/admin/[id]/page-‹hash›.js`.
  - Grep these paths from HTML and from the webpack/Turbopack runtime. `_buildManifest`
    does not list App Router routes.
- **RSC and Server Actions**
  - A request with `RSC: 1` (and a `?_rsc=` cache-buster) returns `text/x-component`.
  - Client chunks contain `createServerReference("‹40+ hex id›", …)`. Each ID is a
    server-side POST handler, invoked with the `Next-Action:` header.
  - The list of action IDs is an inventory of server functions to test for authorization
    → [access-control](../../access-control/SKILL.md).
- **Version and hosting**
  - Get the version from `window.next.version` or `x-powered-by`. It matters for
    CVE-2025-29927 and React2Shell (file `06` §9; detection only).
  - Self-hosted vs Vercel: an `x-vercel-id` header means Vercel.

```bash
B=$(curl -s -H "$ID" https://www.$T | grep -oP '"buildId":"\K[^"]+')
curl -s -H "$ID" "https://www.$T/_next/static/$B/_buildManifest.js" | grep -oE '"/[^"]*"' | sort -u
curl -s -H "$ID" https://www.$T | grep -oE '/_next/static/chunks/app/[^"]+\.js' | sed -E 's#.*/app/##; s#/page-[^/]+$##' | sort -u
rg -o 'createServerReference\)?\("[a-f0-9]{40,}"' $J/beauty | sort -u        # server action IDs
```

Tools: [thankunext](https://github.com/c3l3si4n/thankunext) and
[njsdump](https://github.com/cosad3s/njsdump).

### Nuxt / SvelteKit / Remix `[A]`/`[P]`

- **Nuxt 2:** `window.__NUXT__` and `/_nuxt/*.js` chunks.
- **Nuxt 3:** `<script id="__NUXT_DATA__" type="application/json">`, per-route `/_payload.json`,
  and the app manifest `/_nuxt/builds/meta/‹buildId›.json` (Nuxt ≥3.8; verify on target).
- **SvelteKit:** `/_app/version.json` and `/_app/immutable/nodes/‹n›.js`. The route dictionary
  is in `/_app/immutable/entry/app.‹hash›.js`.
- **Remix:** `window.__remixManifest.routes` lists every route with its path. React Router v7
  framework mode exposes the same as `window.__reactRouterManifest`.

### SPA routers `[P]`

```bash
rg -o 'path:\s*"[^"]*"' $J/beauty | sort -u                                   # Angular / React Router / Vue
rg -o 'loadChildren:\(\)=>[^)]*\)|loadComponent:\(\)=>[^)]*\)' $J/beauty       # Angular lazy modules → §7
rg -o 'canActivate:\[[^]]+\]|canMatch:\[[^]]+\]|meta:\{[^}]*requiresAuth[^}]*\}' $J/beauty   # what the guard protects
rg -o 'createBrowserRouter\(\[' $J/beauty -l                                   # React Router v6+ data router
```

The guarded routes are your target list. A guard that only hides a view means the API behind
it must be tested directly.

---

## 9. GraphQL operations & persisted queries in bundles `[P]` ★

Introspection is often disabled in production. The client bundle still contains every
operation the UI can send, including admin-only mutations.

```bash
# raw gql`` strings
rg -o --pcre2 '\b(query|mutation|subscription|fragment)\s+[A-Za-z_]\w*\s*[({]' $J/beauty | sort | uniq -c | sort -rn
# Apollo/graphql-tag precompiled AST
rg -o 'operation:"(query|mutation|subscription)",name:\{kind:"Name",value:"[^"]+"' $J/beauty | sort -u
# Relay persisted operations (id = server-side stored query hash)
rg -o 'id:"[a-f0-9]{32,64}",metadata:\{[^}]*\},name:"[^"]+",operationKind:"[a-z]+"' $J/beauty | sort -u
# Automatic Persisted Queries
rg -n 'persistedQuery|sha256Hash' $J/beauty
```

- Rebuild full documents (query text plus fragments) from the AST and replay them as your own
  low-privilege user.
- Persisted-query IDs can be replayed by hash, even when arbitrary queries are blocked.
- Look for a `persisted-query-manifest.json` or a similar build artifact next to the bundles.
- → [graphql](../../graphql/SKILL.md),
  [`graphql/02`](../../graphql/references/02-discovery-and-introspection.md) for endpoint and
  engine fingerprinting.

---

## 10. Feature flags & hidden admin routes `[P]`

```bash
rg -n -i 'featureflag|feature_flag|isEnabled\(|useFlag|variation\(|ldclient|launchdarkly|growthbook|unleash|split\.io|optimizely|statsig|configcat|flagsmith' $J/beauty
rg -n -i '"/(admin|internal|staff|debug|impersonat|superuser|backoffice|ops|support-tools)[^"]*"|isAdmin|isStaff|role\s*===\s*"' $J/beauty
rg -n -i 'localStorage\.(get|set)Item\("(debug|beta|feature|devtools)|[?&](debug|beta|preview|internal)=' $J/beauty
```

- **Flag providers.** Note which flag datafile your browser already loads: LaunchDarkly
  client-side ID, Optimizely datafile, GrowthBook client key, Unleash frontend token. Read flag
  *names* from that datafile in your proxy history. Unreleased-feature names map to API routes.
- **Client-only toggles.** `?debug=1` and `localStorage` switches only reveal UI. They are
  useful because the UI then shows you the API calls to test. A hidden *server* behavior
  behind such a toggle is the finding.
- A server-side SDK key in client JS (e.g. LaunchDarkly `sdk-…`) is a real leak. Client-side
  IDs are public by design.

---

## 11. API base URLs & runtime env config

**Runtime config `[A]`**

```bash
for p in config.json env.js env-config.js runtime-config.js app-config.json assets/config.json \
         assets/env.js assets/config/config.json __/firebase/init.json; do
  printf '%s ' "$p"; curl -s -o /dev/null -w '%{http_code} %{content_type}\n' -H "$ID" "https://app.$T/$p"; done
```

Also look in the page itself for `window.__ENV__`, `window._env_`, `window.__RUNTIME_CONFIG__`
and `window.__APP_CONFIG__`.

**Build-time inlined config `[P]`**

```bash
rg -o '(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC|EXPO_PUBLIC)_[A-Z0-9_]+' $J/beauty | sort -u
rg -o 'https?://[a-z0-9.-]*(dev|stag|stage|qa|uat|test|sandbox|preprod|internal|corp|local)[a-z0-9.-]*\.[a-z]{2,}[^"'"'"' ]*' $J/beauty | sort -u
rg -o '\b(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}(:[0-9]+)?' $J/beauty | sort -u
```

- **Output:** new hosts go to the scope gate and then to `httpx`. Staging and dev API bases
  are often weaker than production.
- **Auth config is also recon:**
  - Auth0 domain and client ID.
  - Cognito user-pool and identity-pool IDs. An identity pool that hands out unauthenticated
    identities goes to file `06` (BaaS).
  - Okta/Entra issuer, which leads to the tenant (file `06` §11).
  - OAuth `redirect_uri` lists → [oauth-saml](../../oauth-saml/SKILL.md).

---

## 12. Third-party keys: judging impact before you report

| Found in JS | Default verdict | Becomes reportable when | Minimal proof |
|---|---|---|---|
| Google `AIza…` (Maps, Places) | Public by design; usually N/A | Key has no referrer/API restriction **and** costly APIs are enabled. Check whether the key's project also has Gemini (Generative Language) enabled | One call per [KeyHacks](https://github.com/streaak/keyhacks); state the cost exposure |
| Firebase web config (`apiKey`, `projectId`) | Public by design | Backend rules are open: RTDB/Firestore/Storage readable, or open sign-up gives data access | File `06` §5 checks |
| Supabase `sb_publishable_…` / anon JWT | Public by design | A table readable or writable without RLS | File `06` §4 (row count, not a dump) |
| Supabase `sb_secret_…` / `service_role` JWT | **Critical** | Always (bypasses RLS) | Decode the JWT role; one HEAD with a count |
| Stripe `pk_live_` | Public | Never by itself | n/a |
| Stripe `sk_live_` / `rk_live_` | **Critical** / depends on scope | Valid | One read-only `GET /v1/balance`, or check the restricted key's scope |
| AWS `AKIA`/`ASIA` + secret | **Critical** | Valid | `aws sts get-caller-identity` only |
| OpenAI `sk-proj-`, Anthropic `sk-ant-` | **High** (billing + org data) | Valid | Models-list call only |
| Algolia search-only key | Public | ACL includes `addObject`/`deleteIndex`/`listIndexes`, or the index exposes private records | `GET /1/keys/‹key›` (key's own ACL) |
| Mapbox `pk.` / `sk.` | Public / secret | `sk.` valid | Token-info call |
| Sentry DSN, Segment write key, Datadog RUM `pub…` token | Public ingest | Rarely (spam-only) | Don't report alone |
| Slack incoming webhook | Medium | Valid | **Do not post.** Report the URL format and source |
| Google OAuth `GOCSPX-` client secret | Medium–High | Paired client ID valid | Report; don't run flows |

⚑ Programs differ. Read the "out of scope / known issues" list for public keys before you
spend time on one. Rotate-and-report beats any demo that costs the target money.

---

## 13. JS diffing & monitoring over time `[A]` (scheduled)

New code ships before it is hardened. Monitor **logical** bundle names, not hashed URLs.

```bash
# fetch, normalize, hash; alert only on changed bundles; extract only *new* endpoints
while read -r u; do
  n=$(printf %s "$u" | sed -E 's#^https?://##; s#[.-][a-f0-9]{8,}(\.chunk)?\.js#.js#')   # strip build hash
  curl -fsS -H "$ID" "$u" | js-beautify - > "$J/mon/$n.new" 2>/dev/null || continue
  if ! cmp -s "$J/mon/$n.new" "$J/mon/$n.cur" 2>/dev/null; then
    jsluice urls -R "https://app.$T/" "$J/mon/$n.new" | jq -r '.url' | anew $J/mon/endpoints.all | notify -bulk -id js
    mv "$J/mon/$n.new" "$J/mon/$n.cur"
  else rm "$J/mon/$n.new"; fi
done < <(katana -u https://app.$T -d 2 -jc -em js -rl 5 -H "$ID" -silent)
```

- [jsmon](https://github.com/robre/jsmon) is the packaged version.
- Re-discover entry bundles from the HTML on every run, because hashed names change on every
  deploy.
- Pair this with a diff of the API spec or changelog. New endpoints are time-bounded leads
  ([CTBB ep. 109](https://www.criticalthinkingpodcast.io/episode-109-creative-recon-alternative-techniques/)).

---

## 14. Mobile apps as a sibling JS source `[P]`

The mobile app usually talks to the same, or an older, API. Downloading it from a store sends
no traffic to the target.

```bash
apkeep -a com.‹target›.app .                       # fetch APK from a public mirror
apkleaks -f com.‹target›.app.apk -o $J/apkleaks.txt  # URLs, endpoints, keys
jadx -d $J/apk com.‹target›.app.apk
rg -o 'https?://[A-Za-z0-9./?=_%:-]+' $J/apk | sort -u > $J/apk-urls.txt
rg -n 'google_api_key|firebase_database_url|google_storage_bucket|gcm_defaultSenderId' $J/apk/resources
# React Native: assets/index.android.bundle is JS → run §4–§5 on it (Hermes bytecode needs a decompiler first)
```

- [apkleaks](https://github.com/dwisiswant0/apkleaks) and
  [jadx](https://github.com/skylot/jadx).
- [BeVigil](https://bevigil.com) (CloudSEK) indexes app-derived hosts and URLs. subfinder's
  `bevigil` source uses it.
- Copy app-only headers such as `X-App-Version` or a client ID from the decompiled code
  before you replay requests.

⚑ Only the API hosts must be in scope. The app binary itself often isn't, so check the brief.
R8/ProGuard obfuscation and Flutter `libapp.so` hide strings; use `strings` or move to dynamic
interception.

---

## 15. Target-specific wordlists from JS `[P]`

```bash
cat $J/beauty/*.js | tok | sort | uniq -c | sort -rn | awk '$1>2 && length($2)>3 {print $2}' > $J/words-tok.txt
cat $J/endpoints.txt $J/arch-urls.txt | unfurl -u paths | tr '/' '\n' | grep -vE '^$|^[0-9]+$' | sort -u > $J/words-paths.txt
cat $J/endpoints.txt $J/arch-urls.txt | unfurl -u keys | sort -u > $J/params-urls.txt
jq -r '(.queryParams // [])[], (.bodyParams // [])[]' $J/jsluice-urls.jsonl | sort -u > $J/params-js.txt
sort -u $J/params-*.txt $J/xnl-params.txt > $J/params.txt        # → x8 / Arjun
sort -u $J/words-*.txt $J/xnl-words.txt > $J/words.txt           # → ffuf at the app root and API prefixes
```

- `tok` is in [tomnomnom/hacks](https://github.com/tomnomnom/hacks/tree/master/tok);
  [unfurl](https://github.com/tomnomnom/unfurl); xnLinkFinder `-owl`/`-op`.
- Target-vocabulary lists find `/api/v2/acmeLedger/export`, which no generic list contains.
- Drop English stop-words and framework tokens (`function`, `prototype`, `webpack`) or the
  lists balloon.

---

## 16. Bounded AI triage of JS findings `[P]`

The pattern that works in 2025–26:

1. Run the deterministic extractors first (jsluice, xnLinkFinder, AST queries).
2. Give an LLM the **extracted hints**, not the whole bundles. Cap the input (e.g. ≤200 hints
   per bundle).
3. Ask it to label likely admin-only routes, write operations, ID-bearing paths, feature-flag
   gates and internal hosts.

- Use a **local model** (e.g. via Ollama) for program data unless the program allows
  third-party processing.
- Treat the output as a ranked hypothesis list. Every item still gets a real request.

---

## 17. Technique catalog (JS & client-side)

**▸ J1. Headless + XHR crawl for SPAs `[A]` ★.** `katana -hl -xhr` captures chunks and API
calls that only load at runtime. Static crawling misses them.

**▸ J2. Static JS-parsing crawl `[A]`.** `katana -jc -kf all -em js,json,map` on every live
host, throttled. This is the baseline JS inventory.

**▸ J3. Script-tag scrapers `[A]`.** `subjs` and `getJS` over live URLs, as a cross-check on
the crawler.

**▸ J4. Archived JS response bodies `[P]` ★.** `waymore -mode R -ko '\.js'` recovers old
bundles whose endpoints may still be live server-side.

**▸ J5. Wayback CDX + `id_` raw snapshots `[P]` ★.** Filter on `mimetype:.*javascript.*` and
`collapse=digest`, then fetch `‹ts›id_/` for original bytes, including `.map` files and
`config.json`.

**▸ J6. URLScan script inventory `[P]`.** Third-party scans list the scripts loaded on pages
(sometimes authenticated flows) you can't reach yourself.

**▸ J7. Asset-directory brute force `[A]`.** Fuzz `/static/js/`, `/assets/` and `/js/` with
bundle-vocabulary words to find unlinked bundles (Corben Leo).

**▸ J8. Mobile-UA and authenticated crawls `[A]`.** Different user agents and roles load
different bundles. Crawl each separately and diff.

**▸ J9. Content-hash dedupe with a URL index `[P]`.** Analyze each distinct bundle once and
keep the URL map for reporting.

**▸ J10. Beautify / unpack `[P]`.** js-beautify or prettier for layout, webcrack to split
webpack modules and undo common obfuscation.

**▸ J11. AST URL extraction with request shape `[P]` ★.** `jsluice urls -R` gives method,
query and body params, and headers. Replay the request directly.

**▸ J12. Write-endpoint isolation `[P]` ★.** Filter jsluice output to non-GET methods. Write
paths carry the highest authorization impact.

**▸ J13. xnLinkFinder / GAP corpus extraction `[P]`.** Links, params and a wordlist over
archive directories, Burp exports and HAR files in one pass.

**▸ J14. LinkFinder regex pass `[P]`.** A quick second opinion. It misses concatenated paths.

**▸ J15. Secret sweep: jsluice secrets + TruffleHog `[P]`.** `--results=verified,unknown` over
live and archived bodies.

**▸ J16. Prefix regex sweep incl. 2026 formats `[P]`.** `sb_secret_`, `sb_publishable_`,
`AIza`, `AKIA`/`ASIA`, `sk-proj-`, `sk-ant-`, `github_pat_`, PEM headers, all run on
un-beautified files.

**▸ J17. JWT role decoding `[P]` ★.** Decode every `eyJ…` you find. A Supabase
`service_role`, or any admin-scoped token in JS, is critical.

**▸ J18. Key impact triage table `[P]`.** Classify each key as public-by-design or secret
before verifying (§12). One read-only provider call, then stop.

**▸ J19. Source-map detection `[A]`/`[P]`.** Look for the trailer, the `SourceMap`/`X-SourceMap`
header, `.map` probes, and archived maps.

**▸ J20. Source-tree reconstruction `[P]` ★.** sourcemapper or unwebpack-sourcemap, then grep
the readable source for routes, role checks and `process.env`.

**▸ J21. File tree from `sources[]` alone `[P]`.** Even without `sourcesContent`, file paths
show admin modules and private package names.

**▸ J22. Webpack runtime chunk-map rebuild `[A]` ★.** Rebuild every lazy-chunk URL from
`__webpack_require__.u` and fetch the admin chunks your role never loads.

**▸ J23. Vite/Rollup dynamic-import and manifest mining `[A]`.** `__vite__mapDeps`,
`import("./…")`, and `/.vite/manifest.json` when it is shipped.

**▸ J24. Next.js `_buildManifest` / `__NEXT_DATA__` / `_next/data` `[A]` ★.** The full Pages
Router route list, server props that leak data, and per-route JSON to check for authorization.

**▸ J25. Next.js App Router chunk paths `[A]`/`[P]`.** Derive `app/(group)/…/[id]/page` routes
from chunk URLs. `_buildManifest` does not list them.

**▸ J26. Server Action ID inventory `[P]` ★.** `createServerReference("‹id›")` IDs are
server-side POST handlers. Test each one's authorization.

**▸ J27. Nuxt / SvelteKit / Remix manifests `[A]`.** `__NUXT_DATA__`, `/_payload.json`,
`/_app/version.json` plus the immutable entry, `__remixManifest.routes`.

**▸ J28. SPA router-table and guard extraction `[P]`.** Angular `path:`/`loadChildren`/
`canActivate`, React Router, and Vue `meta.requiresAuth`. Guarded routes are the authorization
targets.

**▸ J29. GraphQL operations from bundles `[P]` ★.** gql strings, the Apollo precompiled AST,
and Relay persisted IDs. Works even when introspection is off.

**▸ J30. Persisted-query replay inventory `[P]`.** Map APQ `sha256Hash` and Relay `id` values
to operation names so allow-listed operations can be tested as a low-privilege user.

**▸ J31. Feature-flag key and name harvesting `[P]`.** Flag names from the provider datafile
your browser already loads point to unreleased features and their APIs.

**▸ J32. Hidden admin, debug and staff route grep `[P]`.** `/admin`, `/internal`,
`impersonate`, `isAdmin`, `role===`, and `?debug=` / `localStorage` toggles.

**▸ J33. Runtime env-config probes `[A]`.** `config.json`, `env.js`, `__/firebase/init.json`,
`window.__ENV__`. These give API bases, BaaS IDs and staging hosts.

**▸ J34. Build-time env var harvesting `[P]` ★.** `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` and
similar values, plus staging/internal hostnames and RFC 1918 IPs, sent back into the host
pipeline.

**▸ J35. Auth-provider config extraction `[P]`.** Auth0, Cognito pool IDs, Okta/Entra issuers
and OAuth redirect URIs. These open tenant and BaaS checks (file `06`).

**▸ J36. JS change monitoring by logical name `[A]` ★.** Strip build hashes, diff the
beautified output, and `anew` new endpoints into `notify`.

**▸ J37. Archived-vs-live endpoint diff `[P]`.** `comm -13 live old` gives endpoints removed
from the UI that may still be served without their old middleware.

**▸ J38. APK/IPA string and bundle extraction `[P]`.** apkleaks, jadx and `strings.xml` keys.
A React Native bundle runs through the same JS pipeline.

**▸ J39. Target vocabulary wordlists `[P]`.** `tok`, `unfurl paths/keys`, jsluice param keys
and xnLinkFinder `-owl`/`-op`, fed into ffuf, x8 and Arjun.

**▸ J40. Endpoint → bug-class tagging `[P]`.** InsiderPhD-style tagging: IDs → IDOR, URLs in
params → SSRF, sinks → DOM XSS, merges → prototype pollution (§19).

**▸ J41. DOM sink and source grep `[P]`.** `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
`document.write`, `eval`, `new Function`, `setTimeout("…")`,
`addEventListener("message"` with no origin check, `location.hash`/`search` reads.

**▸ J42. Deep-merge and prototype-pollution source grep `[P]`.** `merge(`, `extend(`,
`Object.assign(` on parsed query or hash data, `$.extend(true`, `qs`/`deparam` parsers.

**▸ J43. Bounded LLM triage `[P]`.** Run the deterministic pass first, then a capped LLM pass
on extracted hints with a local model. Treat the output as hypotheses only.

> **Count check:** J1–J43 = **43** `▸` techniques.

---

## 18. Copy-paste one-liners

Assumes `ID` and `S` from §1.

```bash
# 1. All JS for a host list, deduped, throttled [A]
katana -list live.txt -d 3 -jc -em js,mjs -c 5 -rl 10 -H "$ID" -silent | python3 $S/scope.py -s scope.txt | anew js-urls.txt

# 2. Archived JS bodies only [P]
waymore -i ‹target.com› -mode R -ko '\.m?js(\?.*|$)' -oR arch-js/

# 3. Distinct archived versions of one bundle, raw bytes [P]
curl -s "https://web.archive.org/cdx/search/cdx?url=‹app.target.com/static/js/main.js›&collapse=digest&fl=timestamp,original&output=txt" | while read ts u; do curl -s "https://web.archive.org/web/${ts}id_/$u" -o "main.$ts.js"; sleep 2; done

# 4. Endpoints with method + params [P]
find js/ -name '*.js' | jsluice urls -R https://‹app.target.com›/ | jq -c '{url,method,queryParams,bodyParams}' | sort -u

# 5. Secrets, verified + unknown [P]
trufflehog filesystem js/ --results=verified,unknown -j | jq -c '{DetectorName,Verified,Raw}'

# 6. Which bundles advertise a source map? [P]
rg -o 'sourceMappingURL=[^ ]+' js/ | sort -u

# 7. Which .map files are actually served? [A]
sed 's/$/.map/' js-urls.txt | httpx -silent -mc 200 -mr '"mappings"' -rl 10 -H "$ID"

# 8. Next.js Pages Router routes [A]
B=$(curl -s https://‹www.target.com› | grep -oP '"buildId":"\K[^"]+'); curl -s "https://‹www.target.com›/_next/static/$B/_buildManifest.js" | grep -oE '"/[^"]*"' | sort -u

# 9. GraphQL operation names from bundles [P]
rg -oh 'operation:"(query|mutation|subscription)",name:\{kind:"Name",value:"[^"]+"' js/ | sed -E 's/.*operation:"([a-z]+)".*value:"([^"]+)"/\1 \2/' | sort -u

# 10. Staging/internal hosts leaked in JS → back into the host pipeline [P]
rg -oh 'https?://[a-z0-9.-]*(dev|stag|qa|uat|test|internal|corp)[a-z0-9.-]*\.‹target›\.com' js/ | unfurl -u domains | python3 $S/scope.py -s scope.txt | anew hosts-from-js.txt

# 11. Param wordlist from JS + archives [P]
{ jq -r '(.queryParams//[])[],(.bodyParams//[])[]' jsluice-urls.jsonl; cat archive-urls.txt | unfurl -u keys; } | sort -u > params.txt

# 12. Server Action IDs (Next.js App Router) [P]
rg -oh 'createServerReference\)?\("[a-f0-9]{40,}"' js/ | grep -oE '[a-f0-9]{40,}' | sort -u

# 13. Supabase / Firebase project discovery in JS → file 06 [P]
rg -oh '[a-z0-9]{20}\.supabase\.co|[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app|projectId:"[a-z0-9-]+"' js/ | sort -u

# 14. Old-vs-new endpoint delta [P]
comm -13 <(sort -u live-endpoints.txt) <(sort -u archived-endpoints.txt) > removed-but-maybe-alive.txt
```

---

## 19. Handoff: what you found → which skill tests it

| Signal in JS / client-side | Likely bug class | Go to |
|---|---|---|
| Paths/params with numeric IDs, UUIDs, `/orgs/{id}/…`, `userId` in bodies | IDOR / BOLA | [idor](../../idor/SKILL.md) |
| Guarded or admin routes, Server Action IDs, `isAdmin` checks, staff-only chunks | Broken function-level authz | [access-control](../../access-control/SKILL.md) |
| REST base URLs, versioned APIs (`/v1` next to `/v2`), OpenAPI references, write endpoints | API Top 10 (BOLA/BFLA/BOPLA) | [api-security](../../api-security/SKILL.md) |
| gql operations, persisted-query IDs, `/graphql` endpoints | GraphQL authz, batching, introspection | [graphql](../../graphql/SKILL.md) |
| `innerHTML`, `document.write`, `postMessage` handlers, `location.hash` reads | DOM XSS | [xss](../../xss/SKILL.md) ([`06-dom-xss`](../../xss/references/06-dom-xss.md)) |
| Deep merge/extend on query, hash or JSON input; `qs`/`deparam` | Client-side prototype pollution | [prototype-pollution](../../prototype-pollution/SKILL.md) |
| `next=`, `returnUrl`, `redirect_uri`, `window.location = param` | Open redirect / OAuth token theft | [open-redirect](../../open-redirect/SKILL.md), [oauth-saml](../../oauth-saml/SKILL.md) |
| Params named `url`, `webhook`, `callback`, `imageUrl`, `feed`, `import` | SSRF | [ssrf](../../ssrf/SKILL.md) |
| Body keys like `role`, `isAdmin`, `plan`, `verified`, `ownerId` | Mass assignment | [mass-assignment](../../mass-assignment/SKILL.md) |
| Tokens in `localStorage`, custom JWT handling, `alg` hints | JWT flaws | [jwt](../../jwt/SKILL.md) |
| `credentials:"include"` fetches to sibling origins | CORS misconfig | [cors](../../cors/SKILL.md) |
| `wss://` URLs, socket.io / STOMP clients | WebSocket authz / CSWSH | [websocket-security](../../websocket-security/SKILL.md) |
| Upload endpoints, presigned-URL requests | File upload | [file-upload](../../file-upload/SKILL.md) |
| `/api/chat`, LLM SDKs, agent/tool calls | Prompt injection, tool abuse | [prompt-injection-llm](../../prompt-injection-llm/SKILL.md) |
| Static-looking API paths with cache headers | Cache deception/poisoning | [web-cache](../../web-cache/SKILL.md) |
| Secrets, source maps, internal hosts | Information disclosure | [`recon-info-disclosure/05`](../../recon-info-disclosure/references/05-information-disclosure-bugs.md), [`/07`](../../recon-info-disclosure/references/07-exploitation-and-impact.md) |
| Supabase/Firebase/Cognito IDs, preview URLs, MCP/AI endpoints | Modern surface | [`06-modern-attack-surface-2026.md`](06-modern-attack-surface-2026.md) |

---

## Output you should have after this phase

- `js-urls.scoped`, `index.txt` and `hash-map.txt`: every in-scope bundle, live and archived,
  with its source URL.
- `endpoints.txt` and `write-endpoints.jsonl`: replayable request shapes, write paths first.
- `secrets-*.json[l]`: candidates, each labelled public-by-design or secret, and
  verified/unknown.
- `src/`: recovered source trees, if maps were served.
- Route lists per framework, GraphQL operation inventory, flag names, env and API bases.
- `params.txt` and `words.txt`: target-vocabulary lists for content and parameter discovery.
- A monitoring baseline (`mon/`) so the next run reports only what changed.
