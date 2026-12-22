# Modern Attack Surface (2024–2026): What to Look For and How to Find It

> **Authorization:** discovery and minimal-proof verification on in-scope, target-owned
> assets only, at the program's rate limit and with its identification header. No exploitation
> chains. Stop at the smallest proof that shows impact.

Legend: `▸` technique · `★` high-signal · `⚑` gotcha · `‹…›` placeholder.
Mode tags: `[P]` passive (third-party data, no target traffic) · `[D]` DNS-only ·
`[A]` active (requests to target-owned hosts or the target's tenant on a provider).

The classic pipeline (subdomains → httpx → nuclei) misses these classes for three reasons:

- They live on **provider domains** (`supabase.co`, `vercel.app`, `atlassian.net`), not under
  the target's apex.
- They sit on **non-web ports**.
- They only answer a **protocol handshake** (JSON-RPC for MCP, the RSC Flight protocol for
  React Server Components).

Most are found from JS (file [`05`](05-js-and-client-side-mining.md)), public code, and scoped
internet-scanner queries.

**Three rules that apply to every section**

1. **Ownership + scope before any probe.** A provider-hosted asset is in scope only if the
   program says so, or if it is provably the target's and serves the target's data. Prove it:
   the target's own JS, DNS or CNAME references it, or the target's repo deploys it. Bugs in the
   *provider itself* go to the provider's program.
2. **Minimal-data proof.** Use counts, names, versions, and at most one redacted
   non-sensitive record. Never dump, write, delete, invoke actions, or run inference on the
   target's compute.
3. **Template and tag names drift.** Before relying on a nuclei tag, list it:
   `nuclei -tgl | grep -Ei '‹word›'` and `nuclei -tl -tags ‹tag›`. Read any CVE template before
   running it, and exclude intrusive ones:
   `-etags intrusive,dos,fuzz,bruteforce,default-login`.

```bash
T=‹target.com›; ID='X-HackerOne-Research: ‹handle›'; S=‹path-to›/skills/recon/scripts
nuclei -ut && nuclei -tgl | grep -Ei 'mcp|ollama|llm|langflow|litellm|supabase|firebase|nextjs|grafana|kibana|prometheus|jaeger|registry|jenkins|salesforce|jira|okta'
```

---

## 1. Exposed MCP servers ★

Model Context Protocol (MCP) servers give AI agents tools: database queries, file access,
ticketing, email. They were designed for local or trusted networks. The spec does not *require*
authentication, and older deployments predate the authorization spec.

How common exposure is:
- [Censys](https://censys.com/blog/mcp-servers-on-the-internet/) counted 12,520 internet-facing
  MCP services on 8,758 IPs (Apr 2026).
- [Trend Micro](https://www.trendmicro.com/vinfo/us/security/news/cybercrime-and-digital-threats/mcp-security-network-exposed-servers-are-backdoors-to-your-private-data)
  found most exposed servers still use the deprecated SSE transport.
- [Wiz](https://www.wiz.io/blog/the-risk-hiding-behind-exposed-mcp-servers) and
  [Bitsight](https://www.bitsight.com/blog/exposed-mcp-servers-reveal-new-ai-vulnerabilities)
  found unauthenticated servers at large companies.

**Discovery signals**
- Host names `mcp.`, `ai.`, `agent.`, `tools.`.
- Paths `/mcp`, `/sse`, `/messages`, `/mcp/sse`.
- `Content-Type: text/event-stream`.
- An `Mcp-Session-Id` response header.
- `/.well-known/oauth-protected-resource`.
- Developer docs pages such as "connect Claude/Cursor to ‹Target›".
- The target's GitHub repos named `*-mcp-server`.

Transports ([spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)):
- **Legacy HTTP+SSE** (protocol `2024-11-05`): `GET /sse` opens a stream whose first event is
  `event: endpoint`, naming the POST URL.
- **Streamable HTTP** (`2025-03-26`+): a single endpoint that accepts JSON-RPC POSTs.
- **Authorization** (`2025-06-18`+): a protected server is an OAuth resource server and
  publishes protected-resource metadata
  ([authorization spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)).

**Passive `[P]`**
- Grep your subdomain list and archived URLs for `mcp|/sse`:
  `grep -Ei '(^|[./-])mcp([./-]|$)|/sse(\?|$)' all-urls.txt`.
- Check MCP registries for the org's *remote* server URLs: the official
  [MCP Registry](https://registry.modelcontextprotocol.io), Smithery, Glama, mcp.so. The
  registry's search API shape is unverified; browse the web UI first.
- GitHub code search: `org:‹org› "mcp" path:*.json "url"`, plus `"‹target.com›/mcp"`.
- Scoped scanner queries (starting points, verify syntax):
  - Shodan: `hostname:"‹target.com›" "text/event-stream"`
  - Shodan: `net:‹in-scope-CIDR› "event: endpoint"`
  - Censys: MCP is labelled in its dataset. Filter by the target's cert names.

**Active safe checks `[A]`** (handshake and listing only)

```bash
H=https://‹mcp-host›
# Legacy SSE: does the first event name a message endpoint?
curl -s -N -m 5 -H "$ID" -H 'Accept: text/event-stream' "$H/sse" | head -4
# Streamable HTTP: initialize handshake (creates a session; no tool runs)
curl -s -m 10 -D - -H "$ID" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bb-recon-check","version":"0"}}}' \
  "$H/mcp" | head -30
# Does it advertise an authorization server? (absence + successful initialize = unauthenticated)
curl -s -H "$ID" "$H/.well-known/oauth-protected-resource"
```

- If `initialize` succeeds without credentials, enumerate with the official
  [MCP Inspector](https://github.com/modelcontextprotocol/inspector): connect, then run
  **`tools/list`, `resources/list` and `prompts/list` only**.
- Record the tool names and descriptions. **Never send `tools/call`.**

**Reportable when**
- An unauthenticated server owned by the target lists tools that act on non-public data or
  systems: SQL/DB query, file read, internal HTTP fetch, ticket or email creation, cloud APIs.
- Or `resources/list` exposes internal documents.
- Impact is the tool list itself plus its descriptions. You do not need to run anything.

⚑ **Public-by-design servers exist.** A docs-search MCP server that only reads public docs is
not a finding. Read what the tools do.
⚑ Tool descriptions are untrusted text (tool-poisoning vector). Never connect your own
auto-approving agent to a target MCP server.
⚑ Some servers bind `0.0.0.0` behind a reverse proxy path such as `/api/mcp`. Check paths from
JS and docs before concluding "not exposed".

→ [prompt-injection-llm](../../prompt-injection-llm/SKILL.md)
([`05-tool-and-agent-abuse`](../../prompt-injection-llm/references/05-tool-and-agent-abuse.md)) ·
[access-control](../../access-control/SKILL.md) · [ssrf](../../ssrf/SKILL.md) (for URL-fetch
tools).

---

## 2. Self-hosted LLM / AI gateways & vector databases ★

Teams stand up inference servers, LLM proxies and RAG stores quickly, often with auth off.

How common exposure is:
- [Cisco Talos](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama)
  found 1,100+ exposed Ollama hosts in minutes.
- [Rapid7](https://rapid7.com/blog/post/tr-self-hosted-ai-renting-compute-exposed-servers)
  counted thousands of unauthenticated AI and notebook APIs.

| Product | Default port | Read-only fingerprint / proof | Notes |
|---|---|---|---|
| Ollama | 11434 | `GET /` → `Ollama is running`; `GET /api/tags` (models); `/api/version` | Model list is the proof. Never `generate`/`pull`/`delete` |
| OpenAI-compatible (vLLM, llama.cpp, LocalAI, TGI) | 8000/8080 | `GET /v1/models`; vLLM `/version`; llama.cpp `/health` | No inference calls |
| LiteLLM proxy | 4000 | `/health/liveliness`; Swagger at `/`; admin UI `/ui`; `/v1/models` | Version vs. LiteLLM CVEs (several in nuclei-templates 2026) |
| Langflow | 7860 | Title "Langflow"; `/health`; version from UI/API | [CVE-2025-3248](https://nvd.nist.gov/vuln/detail/CVE-2025-3248) (< 1.3.0, unauth RCE, KEV): compare **version only** |
| Flowise | 3000 | Title "Flowise" | Older versions ship with auth off |
| Open WebUI | 3000/8080 | Title "Open WebUI"; `/api/config` (name, version, sign-up flag) | Open sign-up = org's models and keys for anyone. Don't register unless allowed |
| Gradio / Streamlit | 7860 / 8501 | Gradio `/config`; Streamlit `/_stcore/health` | Internal demos with real data |
| Jupyter | 8888 | `/api` (version); `/api/kernels` 200 without token = critical | Never open a kernel or terminal |
| Ray dashboard | 8265 | `/api/version` | Job API is unauthenticated by design (ShadowRay, CVE-2023-48022): report the exposure, don't submit |
| MLflow | 5000 | UI title; REST under `/api/2.0/mlflow/` | Artifacts, experiment params |
| Qdrant | 6333 | `GET /` → `qdrant - vector search engine`; `GET /collections` | Collection names + `points_count` = proof |
| Weaviate | 8080 | `/v1/meta`; `/v1/schema` | Class names |
| Chroma | 8000 | `/api/v1/heartbeat` (newer `/api/v2/heartbeat`); collection list | |
| Milvus | 19530 (gRPC) / 9091 | `:9091/healthz` | REST list endpoints vary by version |

**Passive `[P]`**

Scope every query. `org:` misses cloud-hosted assets, so prefer `hostname:`, `ssl:` or the
program's `net:` ranges.

```
Shodan:  port:11434 "Ollama is running" net:‹in-scope-CIDR›
Shodan:  http.title:"Open WebUI" hostname:"‹target.com›"     ·  http.title:"Langflow" ssl:"‹target.com›"
Shodan:  "qdrant - vector search engine" net:‹in-scope-CIDR›  ·  http.title:"Flowise" hostname:"‹target.com›"
FOFA:    title="Open WebUI" && domain="‹target.com›"          ·  title="Langflow" && cert="‹target.com›"
uncover: uncover -q 'http.title:"LiteLLM" hostname:"‹target.com›"' -e shodan,fofa,netlas -f host
```

Also check `ai.`, `llm.`, `chat.`, `rag.`, `gpt.` and `ollama.` subdomains, and AI base URLs in
JS (`OPENAI_BASE_URL`, `baseURL: "http…:11434"`).

**Active safe checks `[A]`**

```bash
# ⚑ Excluded from recon.sh modes (no port scanning by policy): never sweep the AI default ports
#   (3000,4000,5000,6333,7860,8000,8080,8265,8501,8888,9091,11434). Take host:port leads from the passive
#   queries above, and probe the default web ports (80/443) only:
python3 $S/scope.py -s scope.txt < hosts.txt | httpx \
  -mr 'Ollama is running|qdrant|Langflow|Flowise|Open WebUI|LiteLLM|Jupyter|Streamlit|gradio|mlflow|Ray Dashboard' \
  -title -td -rl 10 -t 10 -random-agent=false -H "$ID" -o ai-hits.txt
nuclei -l ai-hits.txt -tags tech,panel,exposure,misconfig -rl 10 -H "$ID" -etags intrusive,dos,fuzz,bruteforce,default-login
# a single host:port lead from passive data only, and only if the program permits it:
curl -s -H "$ID" "http://‹host›:11434/api/tags" | jq -r '.models[].name'      # proof: model list only
curl -s -H "$ID" "http://‹host›:6333/collections" | jq -r '.result.collections[].name'
```

**Reportable when**
- The target owns an unauthenticated inference API (compute and billing abuse, `:cloud` models
  tied to the org's account).
- A chat UI exposes other users' history or uploaded documents.
- A gateway exposes upstream provider keys or spend controls.
- A vector database lists collections built from customer or internal documents.

⚑ Shared cloud IPs. Tie the host to the target with DNS, cert or content before you report.
⚑ Don't run prompts or pulls. Inference spends the target's money, and pulls write to their
disk.

→ [prompt-injection-llm](../../prompt-injection-llm/SKILL.md) ·
[`recon-info-disclosure/05`](../../recon-info-disclosure/references/05-information-disclosure-bugs.md)
§12 (management surfaces).

---

## 3. AI chat widgets & in-app AI backends

**Discovery signals (JS, file `05`)**
- Widget loaders: `widget.intercom.io` (Fin), `js.driftt.com`, `static.zdassets.com`,
  `cdn.botpress.cloud`, `chatbase.co/embed`, `cdn.voiceflow.com`, `udify.app` (Dify),
  `flowise-embed`.
- AI SDK usage: `useChat(` (Vercel AI SDK, default `/api/chat`), LangServe `/invoke`, `/stream`,
  `/playground`.
- Proxy routes: `/api/completion`, `/v1/chat/completions`.
- ID-bearing calls: `conversationId`, `threadId`, `assistant_id`.
- Provider SDK imports inside **client** bundles, which suggests a key is in the browser.

**Passive `[P]`**
- File `05` §4–§5 over live and archived bundles.
- Search archives and URLScan for `/api/chat`, `/playground` and `/v1/chat/completions` on
  in-scope hosts.

**Active safe checks `[A]`** (one benign session through your proxy, as your own test user)
1. Map the endpoints, auth model (session cookie vs. public bot key), streaming format, and ID
   formats.
2. Look for provider keys in the client: `sk-proj-`, `sk-ant-`, and Dify `app-` keys meant for
   backends. These are critical (file `05` §12).
3. Check whether the backend is an **open model proxy**: does it accept arbitrary `model`,
   `messages` and `max_tokens`? Show it with one tiny request and stop.
4. Check whether history, thread or file endpoints take IDs you could swap. Hand those to the
   IDOR skill, which uses two of your own accounts.
5. Check whether responses echo the tool or function schema or the system prompt. Hand that to
   the prompt-injection skill.

**Reportable when**
- Another user's conversations or files are readable.
- Backend keys are in the client.
- An unauthenticated open proxy bills the org.
- Prompt injection reaches a tool with real side effects (the skill proves it).

⚑ Many programs exclude content-only jailbreaks and "model said something bad". Read the AI
section of the policy.

→ [prompt-injection-llm](../../prompt-injection-llm/SKILL.md) · [idor](../../idor/SKILL.md) ·
[api-security](../../api-security/SKILL.md)
([`06`](../../api-security/references/06-resource-consumption-and-business-flows.md) for
resource consumption).

---

## 4. Supabase ★

Supabase is a Postgres backend reached directly from the browser. Security rests entirely on
**Row-Level Security (RLS)** policies. "Vibe-coded" apps (Lovable, Bolt, v0) shipped without
them at scale: [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) (Lovable,
CVSS 9.3).

**Discovery signals (JS)**
- `https://‹ref›.supabase.co` (20-character ref), `createClient(`.
- Keys: `sb_publishable_…`, or legacy `eyJ…` JWTs whose payload has `"iss":"supabase"`,
  `"ref"`, and `"role":"anon"`.
- Calls: `.from('‹table›')`, `.rpc('‹fn›')`, `.storage.from('‹bucket›')`,
  `functions.invoke('‹name›')`.
- Custom API domains that CNAME to Supabase.
- Hosting on `*.lovable.app` and similar app-builder domains.

**Key model** ([docs](https://supabase.com/docs/guides/api/api-keys))
- `sb_publishable_` and the anon JWT are **public by design**.
- `sb_secret_` and the `service_role` JWT **bypass RLS**. Finding one in client code is
  critical on its own.

**2026 change:** the `/rest/v1/` OpenAPI root **no longer lists tables for anon or publishable
keys** ([changelog, Feb 2026](https://supabase.com/changelog/42949-breaking-change-removing-access-to-openapi-spec-via-the-anon-key)).
Get table names from the client code instead.

**Passive `[P]`**

```bash
rg -oh "\.from\(['\"][A-Za-z0-9_]+['\"]\)" js/ | sort -u            # tables
rg -oh "\.rpc\(['\"][A-Za-z0-9_]+['\"]" js/ | sort -u               # Postgres functions
rg -oh "storage\.from\(['\"][A-Za-z0-9_-]+['\"]\)" js/ | sort -u     # storage buckets
rg -oh "functions\.invoke\(['\"][A-Za-z0-9_-]+['\"]" js/ | sort -u   # edge functions
rg -n "Tables:\s*\{" src/                                            # generated DB types in source maps = full schema
```

**Active safe checks `[A]`** (the target's project on Supabase)

```bash
SB=https://‹ref›.supabase.co; K='‹key from JS›'
AUTHZ=(-H "apikey: $K"); [[ $K == eyJ* ]] && AUTHZ+=(-H "Authorization: Bearer $K")   # legacy anon JWT also goes in Authorization
# Auth settings: is sign-up open? auto-confirm? providers?
curl -s "$SB/auth/v1/settings" "${AUTHZ[@]}" | jq '{disable_signup, mailer_autoconfirm, external}'
# RLS proof with ZERO row data: HEAD + exact count → "Content-Range: 0-0/N"
for t in $(cat tables.txt); do printf '%s ' "$t"; curl -sI "$SB/rest/v1/$t?select=*" "${AUTHZ[@]}" \
  -H 'Prefer: count=exact' -H 'Range: 0-0' | grep -i '^content-range' || echo '(denied)'; done
```

- `0-0/N` with N > 0 on a sensitive table (`profiles`, `users`, `orders`, `messages`) means the
  anon role can read N rows.
- `*/0` means RLS filtered every row, or the table is empty.
- An HTTP 401/404 or a `42501` error means access is denied.
- If the table name doesn't show sensitivity, fetch one row selecting a single column, and
  redact it in the report.

**Further checks** (the RLS skill work goes to access-control and IDOR)
- Policies that only check `authenticated`: sign-up is open, so any signed-up user may read
  everything. This needs a test account. Create one only if the program allows.
- Edge functions deployed with JWT verification off.
- `SECURITY DEFINER` RPCs named like `admin_*`. List them; don't invoke state-changing ones.
- Public storage buckets: `/storage/v1/object/public/‹bucket›/‹path›`.

**Reportable when**
- Sensitive rows are readable (or writable) beyond the user's own data.
- A secret or service-role key is exposed.
- Storage holds private files publicly.

⚑ The publishable/anon key alone is **not** a finding.
⚑ **Never** insert, update or delete to "prove" a write policy on production. Describe the
policy gap from read evidence, or ask the program for a test project.
⚑ Lovable/Bolt apps may belong to a vendor or a marketing agency. Confirm ownership.

→ [access-control](../../access-control/SKILL.md) · [idor](../../idor/SKILL.md) ·
[api-security](../../api-security/SKILL.md) · [mass-assignment](../../mass-assignment/SKILL.md)
(role columns on insert/update).

---

## 5. Firebase (and other BaaS) ★

**Discovery signals**
- A `firebaseConfig` object (`apiKey`, `authDomain: ‹p›.firebaseapp.com`, `projectId`,
  `databaseURL`, `storageBucket: ‹p›.appspot.com` or `‹p›.firebasestorage.app`).
- `/__/firebase/init.json` on Firebase Hosting sites (`*.web.app`, `*.firebaseapp.com`).
- In Android apps: `google-services.json` and `strings.xml` keys (`firebase_database_url`,
  `google_api_key`).

Firebase web API keys are [not secrets](https://firebase.google.com/docs/projects/api-keys).
The bug lives in the **Security Rules**.

**Active safe checks `[A]`** (the target's project on Google)

```bash
P=‹projectId›; KEY=‹apiKey›
# Realtime Database: shallow=true returns only top-level key names (true/false), not values
for u in "https://$P-default-rtdb.firebaseio.com" "https://$P.firebaseio.com"; do
  echo "== $u"; curl -s "$u/.json?shallow=true" | head -c 400; echo; done
#   regional instances: https://$P-default-rtdb.‹region›.firebasedatabase.app
# Firestore: one document, one non-sensitive field, from a collection name seen in JS
curl -s "https://firestore.googleapis.com/v1/projects/$P/databases/(default)/documents/‹collection›?pageSize=1&mask.fieldPaths=‹harmless_field›"
# Storage: can the bucket be listed?
curl -s "https://firebasestorage.googleapis.com/v0/b/$P.appspot.com/o?maxResults=1"
curl -s "https://firebasestorage.googleapis.com/v0/b/$P.firebasestorage.app/o?maxResults=1"
```

How to read the responses:
- `"Permission denied"` means the rules lock it.
- `null` means an empty database or a wrong instance.
- A JSON object of keys means it is **world-readable**. Key names can themselves be PII (emails),
  so redact them.

Other checks:
- **Open sign-up.** Identity Toolkit `accounts:signUp?key=$KEY` creates a real user. Do it once,
  with a clearly labelled test identity, **only if** the program allows test accounts. It
  matters only when rules grant broad `auth != null` access.
- **Remote Config.** A fetch that uses the web key and app ID can leak config values. Fetch
  only through the app's own normal flow (check the endpoint shape against current docs).
- `nuclei -tags firebase` (verify the tag with `-tgl`) automates the RTDB read checks.

**Reportable when**
- RTDB, Firestore or Storage data is readable or writable without auth (or by any
  self-registered user) and is sensitive.

⚑ Never `PUT`/`PATCH`/`POST` to an open RTDB to prove writes. Report readability, and note
that write rules are usually the same.

**Other BaaS, same pattern** (identify from JS config, prove with minimal reads)

- **AWS Amplify/Cognito** (`aws_user_pools_id`, `aws_cognito_identity_pool_id` in
  `aws-exports.js` or `amplifyconfiguration.json`).
  - If the identity pool allows *unauthenticated* identities,
    `aws cognito-identity get-id` then `get-credentials-for-identity` returns temporary AWS
    credentials.
  - The proof is `aws sts get-caller-identity` only. Analyze permissions only with program
    approval.
  - User pools with self-sign-up enabled go to the [auth](../../auth/SKILL.md) skill.
- **Hasura** (`/v1/version`, `/v1/graphql` with an anonymous role) →
  [graphql](../../graphql/SKILL.md).
- **PocketBase** (`/api/collections/‹c›/records`) and **Appwrite** (`X-Appwrite-Project`
  header): same read-only, count-first approach.

→ [access-control](../../access-control/SKILL.md) · [idor](../../idor/SKILL.md) ·
[auth](../../auth/SKILL.md).

---

## 6. Preview / ephemeral deployments ★

Preview builds often run with **production secrets and backends** but without the WAF, rate
limits or auth. They may also contain debug builds, source maps and unreleased features.

| Platform | Preview URL patterns | Fingerprint |
|---|---|---|
| Vercel | `‹project›-‹hash›-‹scope›.vercel.app` (per deploy) · `‹project›-git-‹branch›-‹scope›.vercel.app` (per branch, stable; >63 chars gets truncated + hashed) | `x-vercel-id`, `server: Vercel` |
| Netlify | `deploy-preview-‹n›--‹site›.netlify.app` · `‹branch›--‹site›.netlify.app` · `‹deployid›--‹site›.netlify.app` | `x-nf-request-id`, `server: Netlify` |
| Cloudflare Pages | `‹hash›.‹project›.pages.dev` · `‹branch›.‹project›.pages.dev` | `cf-ray`; Workers: `‹name›.‹acct›.workers.dev` |
| AWS Amplify | `‹branch›.‹appid›.amplifyapp.com` · `pr-‹n›.‹appid›.amplifyapp.com` | CloudFront headers |
| Firebase Hosting | `‹project›--‹channel›-‹hash›.web.app` | |
| Render | `‹service›.onrender.com`; PR previews `‹service›-pr-‹n›.onrender.com` (verify) | `x-render-origin-server` |
| Fly.io / Heroku | `‹app›.fly.dev`; Heroku review apps `‹app›-pr-‹n›-‹hash›.herokuapp.com` (naming varies) | `fly-request-id` / `via: …vegur` |
| Azure Static Web Apps | PR environments `‹name›-‹n›.‹region›.azurestaticapps.net` (verify) | |
| Custom | `*.preview.‹target.com›`, `pr-‹n›.staging.‹target.com›` | CT logs work here |

**Passive `[P]`**

⚑ **CT logs don't see most of these.** `*.vercel.app` and `*.netlify.app` are covered by
wildcard certificates. Use these sources instead:

```bash
# Deploy bots post preview URLs on PRs (public repos)
gh search prs --owner ‹org› --match comments "vercel.app" --limit 100 --json url,repository
gh search prs --owner ‹org› --match comments "deploy-preview" --limit 100 --json url,repository
# GitHub Deployments API: environment_url of every deployment status
gh api "repos/‹org›/‹repo›/deployments?per_page=100" -q '.[].statuses_url' | head -50 \
  | xargs -I{} gh api {} -q '.[].environment_url' | sort -u
# Pages / Amplify previews ARE subdomains of the project host → normal passive enum works
subfinder -d ‹project›.pages.dev -silent; subfinder -d ‹appid›.amplifyapp.com -silent
```

More passive sources:
- Inlined env in JS: `VERCEL_URL`, `NEXT_PUBLIC_VERCEL_URL`, `NEXT_PUBLIC_VERCEL_BRANCH_URL`,
  `DEPLOY_PRIME_URL`.
- `vercel.json` and `netlify.toml` in public repos (they give the project and site names).
- URLScan and search-engine hits for `"--‹site›.netlify.app"` and `"‹project›-git-"`.

**Active safe checks `[A]`** (after the ownership and scope check)

```bash
python3 $S/scope.py -s scope.txt < previews.txt | httpx -sc -title -td -location -rl 5 -H "$ID" -j -o previews.jsonl
jq -r 'select(.status_code==200) | .url' previews.jsonl   # 401/302→vercel.com/sso = Deployment Protection on
```

For each preview that is **open**, compare it with production:
- Same API backend and database (check the inlined env in its JS)?
- Source maps served?
- Debug or verbose errors?
- Features or admin routes missing from production?

Run the file `05` pipeline on its bundles.

**Reportable when**
- An open preview serves production data or secrets.
- It exposes an internal or admin app.
- It runs a debug build that leaks secrets or env, or bypasses production auth.
- A deleted preview's custom domain still CNAMEs to the platform. That is a takeover
  candidate.

⚑ Vercel's Standard Deployment Protection covers generated URLs on **new** projects. Older
projects and "protection exceptions" may still be public
([Vercel docs](https://vercel.com/docs/deployments/generated-urls)).
⚑ The platform domains belong to the platform. Report through the in-scope app the preview
belongs to, and confirm the program covers it.

→ [access-control](../../access-control/SKILL.md) ·
[subdomain-takeover](../../subdomain-takeover/SKILL.md) ·
[`recon-info-disclosure/05`](../../recon-info-disclosure/references/05-information-disclosure-bugs.md).

---

## 7. CI/CD artifacts & public build logs

**Discovery signals**
- Public org repos with `.github/workflows/`, `.gitlab-ci.yml`, `.circleci/`, `Jenkinsfile`
  or `.travis.yml`.
- CI badges in READMEs.
- `ci.`, `jenkins.`, `build.`, `argocd.`, `drone.` or `teamcity.` subdomains.

**Passive `[P]`** (GitHub and GitLab, not target infrastructure)

```bash
gh repo list ‹org› --visibility public --limit 500 --json name -q '.[].name' > repos.txt
while read -r r; do gh run list -R ‹org›/$r --limit 10 --json databaseId -q '.[].databaseId' \
  | while read -r id; do gh run view "$id" -R ‹org›/$r --log 2>/dev/null; done; done < repos.txt \
  | trufflehog stdin --results=verified,unknown -j > ci-log-secrets.jsonl
gh api "repos/‹org›/‹repo›/actions/artifacts?per_page=100" -q '.artifacts[] | select(.expired|not) | [.id,.name] | @tsv'
#   download with `gh run download`, then: trufflehog filesystem ./artifacts --results=verified,unknown
```

- **Artifacts.** Uploaded artifacts have contained `.git/config` with persisted checkout tokens
  ([Unit 42 "ArtiPACKED", 2024](https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/)).
- **Masking gaps.** Logs mask *registered* secrets as `***`, but not values derived from them
  (base64, URL-encoded, split strings).
- **Workflow files as a map.** They show deploy targets (bucket names, clusters, registries),
  internal hostnames, and self-hosted runner labels.
- **Static workflow audit.** [zizmor](https://docs.zizmor.sh) runs offline over cloned repos and
  flags `pull_request_target` with head checkout, template injection (`${{ github.event.* }}`
  in `run:`), and over-broad tokens. Report these. **Never** open PRs or issues to trigger them.
- **Other CI.** GitLab public job logs (`/-/jobs/‹id›/raw`) and Travis/CircleCI public build
  logs follow the same pattern.

**Active safe checks `[A]`** (CI servers on in-scope hosts)

| Product | Unauthenticated read-only check |
|---|---|
| Jenkins | `X-Jenkins` header; `/api/json?tree=jobs[name]` (anonymous read = finding); `/whoAmI/` |
| GitLab self-managed | `/api/v4/version` (401 is normal); `/explore/projects` and `/api/v4/projects?visibility=public` |
| Argo CD | `/api/version`; `/api/v1/applications` (should be 401) |
| TeamCity | Guest login enabled; version |

`nuclei -l live.txt -tags jenkins,gitlab,argocd,teamcity,panel -etags intrusive,default-login,bruteforce -rl 10 -H "$ID"`

**Reportable when**
- Valid secrets appear in logs or artifacts.
- A CI server gives anonymous read of jobs, config or workspaces.
- An exploitable workflow-injection path exists in an in-scope org repo (report it from the
  static evidence).

⚑ Secret *names* in YAML are not findings.
⚑ Fork runs and contributor repos may not belong to the org. Attribute them carefully.
⚑ Logs expire, so capture evidence promptly.

→ [`recon-info-disclosure/06`](../../recon-info-disclosure/references/06-secrets-and-dorking.md) ·
[command-injection](../../command-injection/SKILL.md) (workflow script injection).

---

## 8. Next.js / React Server Components / middleware (detection only)

**Fingerprints**
- `x-powered-by: Next.js`, `/_next/` assets.
- `__NEXT_DATA__` (Pages Router) or `self.__next_f.push` (App Router).
- `Vary: RSC, Next-Router-State-Tree, Next-Router-Prefetch`.
- `x-nextjs-cache` and `x-nextjs-prerender` headers.
- A request with `RSC: 1` returns `text/x-component`.

**Version**
- `window.next.version` in the console, or the version string in `/_next/static/chunks/main-*.js`.
- The React version from the `react-dom` or framework chunk.
- **Hosting:** `x-vercel-id` means Vercel. Netlify and Vercel run their own middleware edge.

| Issue | Affected | Safe detection | Proof standard |
|---|---|---|---|
| [CVE-2025-29927](https://nextjs.org/blog/cve-2025-29927): middleware authorization bypass via the internal `x-middleware-subrequest` header | **Self-hosted** `next start`/standalone with middleware; < 12.3.5, 13 < 13.5.9, 14 < 14.2.25, 15 < 15.2.3. **Not** Vercel/Netlify/static export | 1) version from chunks; 2) self-hosted; 3) find one route where middleware redirects unauthenticated users to login; 4) run the vetted nuclei CVE template against **that route only** | Protected page status/content changes for an unauthenticated request. Stop there |
| [CVE-2025-55182 "React2Shell"](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components) (+ Next.js CVE-2025-66478): pre-auth RCE in RSC Flight handling, CISA KEV | `react-server-dom-*` 19.0.0, 19.1.0, 19.1.1, 19.2.0 (fixed 19.0.1 / 19.1.2 / 19.2.1); Next.js App Router 15.x/16.x before patched releases | App Router signals + React/Next version from client chunks. **No payloads.** Many public "PoCs" are fake or malicious | Version evidence + RSC in use. Report as vulnerable-version if the program accepts that; else only a vendor-vetted non-exploit check |
| Cache poisoning chains (PortSwigger [Top 10 of 2025](https://portswigger.net/research/top-10-web-hacking-techniques-of-2025) #7) | Pages Router data routes, `x-nextjs-data`, RSC/HTML cache-key confusion | Note the cache headers and CDN | → [web-cache](../../web-cache/SKILL.md) |
| `/_next/image?url=` optimizer | Over-broad `remotePatterns` | Does it fetch arbitrary hosts? Test with your own OAST host | → [ssrf](../../ssrf/SKILL.md) |
| Server Actions / route handlers | Any App Router app | Action-ID inventory (file `05` §8) | → [access-control](../../access-control/SKILL.md) |

⚑ CDN-cached old chunks can show a stale version. Confirm with two signals.
⚑ A proxy or WAF that strips `x-middleware-subrequest` makes a vulnerable version
non-exploitable. Report what you observed, not what the version implies.

---

## 9. Cloud storage naming (2024–26 deltas)

The basics are in [`recon-info-disclosure/02`](../../recon-info-disclosure/references/02-subdomain-and-asset-discovery.md)
§7 and [`/06`](../../recon-info-disclosure/references/06-secrets-and-dorking.md) §5. The
patterns to grep JS, CSP headers, APKs and source maps for:

| Provider | Hostname / URL forms | Signed-URL marker |
|---|---|---|
| AWS S3 | `‹b›.s3.amazonaws.com` · `‹b›.s3.‹region›.amazonaws.com` · `s3.‹region›.amazonaws.com/‹b›` · `‹b›.s3-website[-.]‹region›.amazonaws.com` | `X-Amz-Signature=` |
| GCS | `storage.googleapis.com/‹b›` · `‹b›.storage.googleapis.com` · `storage.cloud.google.com/‹b›` | `X-Goog-Signature=` |
| Azure Blob | `‹acct›.blob.core.windows.net/‹container›` · `‹acct›.z‹n›.web.core.windows.net` · `‹acct›.dfs.core.windows.net` | SAS `sv=…&sig=` (read `sp=` perms, `se=` expiry) |
| Cloudflare R2 | `‹acctid›.r2.cloudflarestorage.com` (always auth) · `pub-‹32hex›.r2.dev` (public by design) · custom domain | presigned S3-style |
| DO Spaces / B2 / OCI / OSS | `‹b›.‹region›.digitaloceanspaces.com` · `f00‹n›.backblazeb2.com/file/‹b›` · `objectstorage.‹region›.oraclecloud.com/n/‹ns›/b/‹b›` · `‹b›.oss-‹region›.aliyuncs.com` | |

```bash
rg -oh '[a-z0-9.-]+\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com|s3\.[a-z0-9-]+\.amazonaws\.com/[a-z0-9._-]+|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net|pub-[a-f0-9]{32}\.r2\.dev|[a-z0-9-]+\.[a-z0-9]+\.digitaloceanspaces\.com' js/ src/ apk/ | sort -u
rg -oh 'sv=20[0-9-]+&[^"'"'"' ]*sig=[^"'"'"' &]+' js/ | sort -u        # Azure SAS tokens: check sp= and se=
```

**Passive `[P]`**
- [GrayhatWarfare](https://buckets.grayhatwarfare.com) and [ODIN](https://docs.odin.io) index
  open buckets and files by keyword.
- Dorks: `site:s3.amazonaws.com "‹target›"`, `site:blob.core.windows.net "‹target›"`.

**Active (provider requests) `[A]`**
- `aws s3api list-objects-v2 --bucket ‹b› --max-items 5 --no-sign-request`
- `curl -s "https://storage.googleapis.com/storage/v1/b/‹b›/o?maxResults=5"`
- `curl -s "https://‹acct›.blob.core.windows.net/‹c›?restype=container&comp=list&maxresults=5"`

**Reportable when**
- A target-owned bucket lists or serves sensitive objects.
- A bucket is writable and serves the site's JS (supply-chain grade; prove with permission
  only).
- A long-lived SAS token or presigned URL in JS grants write or list access.
- A referenced bucket returns `NoSuchBucket` (takeover candidate).

⚑ Public asset buckets (images, CDN) and `r2.dev` URLs are intentionally public.
⚑ Bucket names are global, so prove the target references the bucket.
⚑ Never upload without explicit permission.

→ [subdomain-takeover](../../subdomain-takeover/SKILL.md) ·
[`recon-info-disclosure/07`](../../recon-info-disclosure/references/07-exploitation-and-impact.md).

---

## 10. SaaS tenants (identity, support, collaboration, CRM)

**Find the tenants `[D]`/`[P]`**
- **MX records:** `dig +short MX ‹target.com›` shows Google Workspace (`aspmx.l.google.com`)
  or Microsoft 365 (`*.mail.protection.outlook.com`).
- **SPF includes:** `dig +short TXT ‹target.com›` lists `include:` entries for Zendesk,
  Salesforce, HubSpot, Atlassian and others.
- **Domain-verification TXT records** (`atlassian-domain-verification=`, `MS=`, `docusign=`,
  …) list the SaaS the org has *verified*.
- Then guess slugs on each provider: `‹org›`, `‹org›inc`, `‹org›-dev`, `‹org›-sandbox`.

### Microsoft Entra ID / Okta (identity) `[P]`

```bash
D=‹target.com›
curl -s "https://login.microsoftonline.com/$D/.well-known/openid-configuration" | jq -r .issuer   # tenant GUID
curl -s "https://login.microsoftonline.com/getuserrealm.srf?login=nobody@$D&xml=1"
#   NameSpaceType Managed|Federated, FederationBrandName, AuthURL → the org's ADFS/Okta/Ping host (new asset)
curl -s "https://‹org›.okta.com/.well-known/openid-configuration" | jq -r .issuer                  # also ‹org›.oktapreview.com
```

- The federation `AuthURL` and Okta custom domains (`login.‹target.com›`) are new in-scope
  candidates for the auth skill.
- [AADInternals](https://aadinternals.com/aadinternals/) `Invoke-AADIntReconAsOutsider` bundles
  the outsider checks.

⚑ User-existence APIs (e.g. Entra `GetCredentialType`) are user enumeration. Skip them unless
the program allows it.

### Atlassian `[P]`/`[A]`
- `‹org›.atlassian.net/_edge/tenant_info` returns a `cloudId` if the site exists.
- Read-only checks (see the Jira/Confluence misconfiguration research in
  [`recon-info-disclosure/06`](../../recon-info-disclosure/references/06-secrets-and-dorking.md)):
  - Public Jira filters and dashboards: `/secure/ManageFilters.jspa?filterView=popular`,
    `/rest/api/2/dashboard`.
  - The user picker.
  - Anonymous Confluence spaces.
  - Jira Service Management customer sign-up at `/servicedesk/customer/user/signup`.

### Zendesk / Freshdesk / Help Scout `[A]`
- `‹org›.zendesk.com/hc/` and public Help Center APIs.
- **"Ticket Trick"**
  ([Inti De Ceukelaire](https://medium.com/intigriti/how-i-hacked-hundreds-of-companies-through-the-helpdesk-b7680ddc2d4c)):
  if anyone can email `support@‹target.com›` and read the ticket thread, that address can
  receive verification emails for services that trust `@‹target.com›`.
- Detection: does mail to support create a ticket you can view? Don't register on third-party
  services with it unless the program allows.

### Salesforce Experience Cloud `[A]`
- Sites live on `‹org›.my.site.com`, legacy `‹org›.force.com`, and sandboxes on
  `‹org›--‹sbx›.sandbox.my.site.com`. They have `/s/` paths and an Aura endpoint at
  `/s/sfsites/aura` (or `/aura`).
- The guest-user misconfiguration class (Aaron Costello's research; later "ghost sites") lets
  unauthenticated guests read CRM objects.
- **Detection only:**
  1. Confirm the Aura endpoint responds.
  2. Use a vetted checker (nuclei `-tags salesforce`; verify the tag) or the host-config call
     to list the *object names* the guest profile can access.
  3. Stop at object names and a count. Record-level testing goes to access-control.

### ServiceNow, HubSpot, Slack and others
- ServiceNow (`‹org›.service-now.com`): public knowledge-base pages and Service Portal widgets
  have exposed records to guests. Check what an unauthenticated session can list.

**Reportable when**
- The tenant exposes org data to the public: issues, KB pages, CRM records, internal docs.
- Self-registration lands users in internal apps.
- The support-address verification path works.
- Tenant existence or a tenant ID alone is **not** a finding.

⚑ Many programs scope "our SaaS tenants" separately or exclude them. Bugs in the platform
itself go to the vendor.

→ [auth](../../auth/SKILL.md) · [oauth-saml](../../oauth-saml/SKILL.md) ·
[access-control](../../access-control/SKILL.md).

---

## 11. API gateways & developer portals

**Fingerprints**
- **Kong:** `Via: kong/…`, `X-Kong-Proxy-Latency`.
- **AWS API Gateway:** `x-amzn-requestid`, `x-amz-apigw-id`,
  `‹id›.execute-api.‹region›.amazonaws.com`.
- **Azure APIM:** `‹name›.azure-api.net`, `Ocp-Apim-Subscription-Key`, developer portal
  `‹name›.developer.azure-api.net`.
- **Google API Gateway:** `*.gateway.dev`.
- **MuleSoft:** `*.cloudhub.io`.
- **Apigee:** `*.apigee.net`.
- **WSO2:** `/devportal`, `/publisher`.
- **Backstage:** `/api/catalog/entities`.
- **Portals:** `developer.‹target.com›`, `/docs`, `/redoc`, `/swagger-ui/`.

**Passive `[P]`**
- SwaggerHub public org APIs (`app.swaggerhub.com/apis/‹org›`).
- Postman public workspaces (see `recon-info-disclosure/06`).
- GitHub `filename:openapi.yaml "‹target.com›"`.
- `execute-api` IDs in JS, CSP headers and archives.
- Spec discovery: [`recon-info-disclosure/04`](../../recon-info-disclosure/references/04-content-and-endpoint-discovery.md)
  §8.

**Active safe checks `[A]`**
- **Default endpoint vs. custom domain.** If a WAF or authorizer sits only on the custom
  domain or CloudFront, the default `execute-api` URL may skip it. Compare one harmless
  request on both. Owners can disable the default endpoint, which is the fix.
- **Kong Admin API** on `:8001`/`:8444` (`GET /` returns node config; `/routes`, `/services`).
  An unauthenticated admin API is critical. Read-only listing only.
- **Developer portals with self-sign-up** issue API keys. Check whether a self-issued key
  reaches partner or internal products (BFLA).
- **Stage names** (`/dev`, `/staging`, `/internal`) on API Gateway, and older `/v1` next to
  `/v2`.

**Reportable when**
- An admin or control-plane API is exposed.
- An internal or partner spec is reachable *and* its calls work unauthenticated.
- Gateway authorization can be bypassed via the default endpoint.
- Keys are exposed in the portal.

⚑ AWS `{"message":"Missing Authentication Token"}` usually means **the route does not exist**,
not that it needs auth.
⚑ Azure APIM `401 … missing subscription key` is the normal gate.

→ [api-security](../../api-security/SKILL.md) · [access-control](../../access-control/SKILL.md) ·
[graphql](../../graphql/SKILL.md).

---

## 12. Status & observability exposures

| Product | Port | Unauthenticated read-only check | Why it matters |
|---|---|---|---|
| Grafana | 3000 | `/api/health` (version); `/api/search` (anonymous dashboards); `/api/datasources` (must be 401) | Business data, datasource proxy → SSRF |
| Kibana | 5601 | `/api/status` (version); app loads without login | Front-end to Elasticsearch |
| Elasticsearch / OpenSearch | 9200 | `/`; `/_cat/indices?v` (names + doc counts) | Index names + counts are the proof. No broad `_search` |
| Prometheus | 9090 | `/api/v1/status/buildinfo`; `/api/v1/targets` (internal hosts:ports); `/api/v1/status/config` | Internal topology; scrape configs can hold credentials |
| Alertmanager / Pushgateway | 9093 / 9091 | `/api/v2/status`; `/metrics` | |
| Jaeger / Zipkin | 16686 / 9411 | `/api/services`; Zipkin `/api/v2/services` | Traces carry headers, tokens, PII |
| OTel Collector | 13133 / 55679 | Health `:13133/`; zPages `/debug/tracez` | |
| Consul | 8500 | `/v1/catalog/services`; `/v1/agent/self` | Service map, sometimes ACL-off KV |
| Envoy admin / Traefik | 9901 / 8080 | Envoy `/server_info`; Traefik `/api/rawdata` | Full routing config (critical for Envoy `/config_dump`) |
| Spring Actuator | app | `/actuator` | See `recon-info-disclosure/05` §12 |
| App `/metrics`, Netdata | app / 19999 | `/metrics`; `/api/v1/info` | Paths, versions, sometimes tokens |
| Status pages | — | `‹org›.statuspage.io/api/v2/components.json` `[P]` | Component names = internal service inventory |

```
Shodan: http.title:"Grafana" hostname:"‹target.com›"  ·  product:"Kibana" ssl:"‹target.com›"
Shodan: "Prometheus Time Series" net:‹in-scope-CIDR›   ·  http.title:"Jaeger UI" hostname:"‹target.com›"
FOFA:   app="Grafana" && domain="‹target.com›"
```

```bash
nuclei -l live.txt -tags panel,exposure,misconfig,grafana,kibana,prometheus,jaeger -rl 20 -c 10 -H "$ID" \
  -etags intrusive,dos,fuzz,bruteforce,default-login -jsonl -o obs.jsonl
```

**Reportable when**
- Unauthenticated access exposes data: traces with tokens, indices with PII, dashboards with
  business data, or configs with credentials.
- Topology alone is usually low.

⚑ Default-credential checks are banned by many programs. Keep `-etags default-login` unless
the program allows them.
⚑ Grafana public dashboards and snapshots can be intentional.

→ [`recon-info-disclosure/05`](../../recon-info-disclosure/references/05-information-disclosure-bugs.md)
§12 · [ssrf](../../ssrf/SKILL.md) (datasource proxies) ·
[access-control](../../access-control/SKILL.md).

---

## 13. Container registries

**Passive `[P]`** (public registries)

```bash
curl -s "https://hub.docker.com/v2/repositories/‹org›/?page_size=100" | jq -r '.results[].name'
curl -s "https://quay.io/api/v1/repository?namespace=‹org›&public=true" | jq -r '.repositories[].name'
crane ls ghcr.io/‹org›/‹image›                     # GHCR public packages: github.com/orgs/‹org›/packages
crane ls public.ecr.aws/‹alias›/‹repo›             # ECR Public gallery
crane config ‹org›/‹image›:‹tag› | jq '.config.Env, [.history[].created_by]'   # ENV + build steps, no pull
trufflehog docker --image ‹org›/‹image›:‹tag› --results=verified,unknown
```

- [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane) reads manifests
  and configs without pulling images.
- A file deleted in a later Dockerfile layer is still in the earlier layers.
- Secrets in public images are common
  ([Truffle Security](https://trufflesecurity.com/blog/how-secrets-leak-out-of-docker-images);
  [Detectify on TLS keys in Docker Hub](https://labs.detectify.com/how-to/look-for-tls-private-keys-on-docker-hub/)).

**Active safe checks `[A]`** (self-hosted registries on in-scope hosts)
- **Docker Registry v2:** a `GET /v2/` that returns 200 without auth means the registry is
  open. A 401 with `Www-Authenticate: Bearer realm=…` means token auth. Then
  `GET /v2/_catalog?n=20` lists repositories
  ([API spec](https://distribution.github.io/distribution/spec/api/)).
- **Harbor:** `/api/v2.0/systeminfo`, `/api/v2.0/projects?public=true`.
- **Nexus:** `/service/rest/v1/repositories`.
- **Artifactory** (`‹org›.jfrog.io` or self-hosted): `/artifactory/api/repositories` as
  anonymous.

**Reportable when**
- Valid secrets appear in layers, ENV or history.
- An open private registry lets you list and pull private images. The proof is the catalog
  names plus one manifest.

⚑ **Never push.**
⚑ Image names get squatted, so attribute them to the org.
⚑ Intentionally public images are only findings if they hold secrets.

→ [`recon-info-disclosure/06`](../../recon-info-disclosure/references/06-secrets-and-dorking.md).

---

## 14. Package registries & dependency-confusion name harvesting (detection only)

Background: [Birsan, 2021](https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610).
JS bundles and source maps are the best source of private package names.

**Harvest `[P]`**
- Source-map `sources[]` entries (`webpack:///./node_modules/@corp-int/…`) and banner comments
  (`/*! @corp/ui v2.3.1 */`).
- Leaked `package.json`, lockfiles, `requirements.txt` and `pom.xml` (on hosts, in archives,
  or in public repos).
- CI logs (§7) and image layers (§13).

**Check `[P]`** (public registry APIs only)

```bash
# npm: 404 = unclaimed name (URL-encode the scope slash)
while read -r p; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "https://registry.npmjs.org/${p/\//%2f}")" "$p"; done < npm-pkgs.txt | grep '^404'
# whole scope unclaimed? → check https://www.npmjs.com/org/‹scope› by hand
# PyPI / RubyGems / NuGet
while read -r p; do curl -s -o /dev/null -w "%{http_code} $p\n" "https://pypi.org/pypi/$p/json"; done < py-pkgs.txt | grep '^404'
#   https://rubygems.org/api/v1/gems/‹name›.json · https://api.nuget.org/v3-flatcontainer/‹lowercase-name›/index.json
confused -l npm package.json                       # visma-prodsec/confused over a leaked manifest
```

**Reportable when**
- An internal package name (or a whole npm scope) is unclaimed publicly, **and** there is
  evidence the target's build could resolve it there. Examples: no scoped-registry pin in a
  leaked `.npmrc`, or an `--extra-index-url` pattern in pip configs.

⚑ **Never publish a package** to "prove" it. That is code execution on the target's build
systems. Publish only with explicit written permission and the program's own PoC rules.
⚑ Monorepo `workspace:` packages are never fetched from a registry, so they are not
candidates.

→ [`recon-info-disclosure/07`](../../recon-info-disclosure/references/07-exploitation-and-impact.md)
(reporting) · [confused](https://github.com/visma-prodsec/confused).

---

## 15. WAF / CDN origin discovery

**Passive `[P]`/`[D]`**
- **Historical DNS** from before the CDN (SecurityTrails, ViewDNS, `haktrails historicaldns`).
- **Certificate search** for the target's cert on non-CDN IPs: Censys Platform
  `host.services.cert.names: "‹target.com›"`, or Shodan
  `ssl.cert.subject.cn:"‹target.com›" -org:"Cloudflare"`.
- **Favicon hash:** `httpx -favicon`, then Shodan `http.favicon.hash:‹h›`.
- **Cloud SNI dumps:** grep the kaeferjaeger files.
- **Unproxied siblings:** `dnsx -a -resp-only | cdncheck -resp`.
- **App-sent email headers:** `Received:` lines from signup or reset mails.
- Tools: [CloudFlair](https://github.com/christophetd/CloudFlair),
  [hakoriginfinder](https://github.com/hakluke/hakoriginfinder) (in-scope ranges only),
  [cdncheck](https://github.com/projectdiscovery/cdncheck).

**Verify `[A]`** (only if the origin IP is in scope)

```bash
curl -sk --resolve www.‹target.com›:443:‹IP› https://www.‹target.com›/ -H "$ID" | sha256sum
curl -sk https://www.‹target.com›/ -H "$ID" | sha256sum                     # compare (dynamic pages: compare title/structure instead)
```

**Reportable when** the origin lets you get around a control with impact:
- A bug the WAF blocks is reachable on the origin.
- A rate limit applies only at the edge.
- The origin serves an admin path the edge blocks.

A bare origin IP is usually informational.

⚑ IPs get reassigned, and shared hosting gives false matches. Confirm with cert, content and
Host routing.

→ [access-control](../../access-control/SKILL.md)
([`05-header-and-403-bypass`](../../access-control/references/05-header-and-403-bypass.md)) ·
[web-cache](../../web-cache/SKILL.md) · [request-smuggling](../../request-smuggling/SKILL.md).

---

## 16. Technique catalog (modern surface)

**▸ M1. MCP path and handshake probe `[A]` ★.** Check `/sse` for `event: endpoint` and
`/mcp` with `initialize`. No credentials needed plus actionable tools = finding.

**▸ M2. MCP tool, resource and prompt listing `[A]`.** List with MCP Inspector, never call.
Tool descriptions are the impact evidence.

**▸ M3. MCP registry and repo harvest `[P]`.** Find the org's remote MCP URLs in the official
registry, Smithery/Glama, and its GitHub `*-mcp-server` repos.

**▸ M4. OAuth protected-resource metadata check `[A]`.** If
`/.well-known/oauth-protected-resource` is absent and the handshake succeeds, the server is
unauthenticated.

**▸ M5. Scoped AI-infra scanner queries `[P]` ★.** Ollama, Open WebUI, Langflow, Flowise,
LiteLLM and Qdrant via Shodan/FOFA/uncover, filtered by `hostname:`, `ssl:` or `net:`.

**▸ M6. AI port and title sweep `[A]`.** httpx on AI default ports with a title/body regex,
where port probing is allowed.

**▸ M7. Read-only AI fingerprints `[A]`.** Ollama `/api/tags`, `/v1/models`, Qdrant
`/collections`, Weaviate `/v1/schema`, Jupyter `/api/kernels`. Never run inference.

**▸ M8. Version-only CVE mapping for AI stacks `[A]`.** Langflow < 1.3.0 (CVE-2025-3248),
LiteLLM CVEs, Ray job API: compare versions, no exploit templates.

**▸ M9. AI widget and backend mapping `[A]`.** Identify the widget vendor or `useChat`, the
history ID formats, open-proxy behavior, and any provider keys in the client.

**▸ M10. Supabase project and key extraction `[P]` ★.** Get the `‹ref›.supabase.co` URL and
key from JS. `sb_secret_` / `service_role` = critical.

**▸ M11. Supabase table/RPC/bucket names from bundles `[P]`.** `.from()`, `.rpc()`,
`storage.from()`, and generated types in source maps. The anon OpenAPI root is gone (2026).

**▸ M12. RLS count-only proof `[A]` ★.** `HEAD` + `Prefer: count=exact` + `Range: 0-0` gives
readable row counts with zero data returned.

**▸ M13. Supabase auth-settings check `[A]`.** `/auth/v1/settings` shows open sign-up and
auto-confirm. Combine with `authenticated`-only policies.

**▸ M14. Firebase RTDB `shallow=true` read check `[A]` ★.** Covers the default, legacy and
regional instance URLs. Shows key names only.

**▸ M15. Firestore and Storage minimal-read checks `[A]`.** One document with one field
masked in; one object listed.

**▸ M16. Cognito unauthenticated-identity check `[A]`.** Identity pool from JS → `get-id` →
credentials → `sts get-caller-identity` only.

**▸ M17. Preview URL harvest from PR bot comments `[P]` ★.** `gh search prs --match comments`
for `vercel.app` and `deploy-preview`.

**▸ M18. GitHub Deployments API `environment_url` sweep `[P]`.** Every preview and staging URL
for public repos.

**▸ M19. Preview vs. production diff `[A]`.** Protection on or off, shared backend, source
maps, debug output, unreleased routes.

**▸ M20. Inlined deploy-URL env harvesting `[P]`.** `VERCEL_URL`,
`NEXT_PUBLIC_VERCEL_BRANCH_URL` and `DEPLOY_PRIME_URL` in bundles.

**▸ M21. Public CI log secret scan `[P]` ★.** `gh run view --log | trufflehog stdin`, plus
GitLab job logs.

**▸ M22. CI artifact secret scan `[P]`.** Download non-expired artifacts and scan them for
`.git/config` tokens (ArtiPACKED class).

**▸ M23. Offline workflow audit `[P]`.** zizmor over cloned public repos. Report
injection-prone triggers without triggering them.

**▸ M24. CI server anonymous-read checks `[A]`.** Jenkins `/api/json`, GitLab public
projects, Argo CD `/api/v1/applications`.

**▸ M25. Next.js / RSC version and hosting fingerprint `[A]`.** `window.next.version`, React
chunk versions, `x-vercel-id`, `RSC: 1` → `text/x-component`.

**▸ M26. CVE-2025-29927 single-route check `[A]`.** Self-hosted plus vulnerable version plus
a middleware-guarded route, then the vetted template on that route only.

**▸ M27. React2Shell version-only detection `[A]`.** App Router in use plus
`react-server-dom` 19.0.0–19.2.0. No payloads.

**▸ M28. Cloud storage URL regex sweep `[P]`.** S3/GCS/Azure/R2/Spaces/B2/OSS forms in JS,
CSP, APKs and maps.

**▸ M29. SAS token and presigned-URL audit `[P]`.** Long expiry (`se=`) or write/list
permissions (`sp=`) in client code.

**▸ M30. Open-bucket index search `[P]`.** GrayhatWarfare and ODIN by org keyword, before any
name brute force.

**▸ M31. SaaS tenant discovery from DNS `[D]` ★.** MX, SPF `include:` and
domain-verification TXT records give the org's SaaS list.

**▸ M32. Entra realm and OIDC discovery `[P]`.** Tenant ID, managed vs. federated, and the
federation `AuthURL` (a new IdP host).

**▸ M33. Atlassian tenant checks `[A]`.** `/_edge/tenant_info`, public filters and dashboards,
anonymous Confluence, JSM customer sign-up.

**▸ M34. Helpdesk "Ticket Trick" exposure check `[A]`.** Can an outsider read
support-address ticket threads?

**▸ M35. Salesforce Experience Cloud guest exposure `[A]`.** Aura endpoint present, then guest
object names and a count only.

**▸ M36. Gateway default-endpoint comparison `[A]`.** `execute-api` vs. custom domain
(WAF/authorizer drift). Note that "Missing Authentication Token" means no such route.

**▸ M37. Gateway admin and developer-portal exposure `[A]`.** Kong `:8001`, Backstage catalog,
self-sign-up keys that reach partner APIs.

**▸ M38. Observability unauthenticated-read sweep `[A]` ★.** Grafana, Kibana, ES
`_cat/indices`, Prometheus `/targets`, Jaeger `/api/services`, Envoy/Traefik admin, with
nuclei `panel,exposure` and no default-login templates.

**▸ M39. Status-page component inventory `[P]`.** `statuspage.io/api/v2/components.json` gives
internal service names for wordlists.

**▸ M40. Public registry image audit `[P]`.** Docker Hub, Quay, GHCR and ECR Public listing,
then `crane config` ENV/history and `trufflehog docker`.

**▸ M41. Self-hosted registry catalog check `[A]`.** `/v2/` + `/v2/_catalog`, Harbor public
projects, anonymous Artifactory/Nexus listing.

**▸ M42. Private package name harvesting `[P]` ★.** From source maps, bundle banners, leaked
manifests, CI logs and layers.

**▸ M43. Public-registry claim check `[P]`.** npm/PyPI/RubyGems/NuGet 404s and npm scope
ownership. Detection only, never publish.

**▸ M44. Origin discovery via cert, favicon and history `[P]`.** Censys/Shodan cert and
favicon pivots, historical A records, unproxied siblings.

**▸ M45. Origin verification by content hash `[A]`.** `curl --resolve` compared with the CDN
response, only for in-scope IPs. Report only with impact.

> **Count check:** M1–M45 = **45** `▸` techniques.

---

## Output you should have after this phase

- `modern-surface.tsv`: one line per asset with
  `class · url/host · owner proof · scope status · mode used · evidence file · next skill`.
- For each exposure:
  - the minimal proof (handshake output, model or collection list, row count, object names,
    version string), with secrets and PII redacted;
  - a note of what you deliberately did **not** do (no tool calls, no writes, no inference,
    no publishing).
- New hosts discovered along the way (IdP hosts, previews, origins, gateway default endpoints),
  sent back through `scope.py` into the main host pipeline.
