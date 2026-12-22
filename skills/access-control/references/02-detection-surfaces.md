# Detection Surfaces — where access control breaks

Access control fails at *places*, not just in theory. Before firing bypasses you need an
inventory of **every privileged action and every way to reach it**. The grid you fill is
*(identity × action)* (see `SKILL.md`); this file is how you discover the *actions* column
and the hidden ways into it. Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha.

Golden rule: **enumerate the surface before you brute-force it.** The app usually tells you
its own privileged routes — in JS, in Swagger, in old API versions, in error messages — and
mined routes beat guessed ones.

---

## 1. Admin panels & hidden/unlinked endpoints ★

The highest-value surface. Find them, then request them as a low-priv and anonymous identity.

- **Obvious roots:** `/admin`, `/administrator`, `/manage`, `/management`, `/dashboard`,
  `/console`, `/panel`, `/backend`, `/cms`, `/wp-admin`, `/staff`, `/internal`, `/support`,
  `/moderator`, `/sysadmin`, `/portal/admin`, `/admin/v1`, `/api/admin`.
- **Privileged actions under them:** `…/users`, `…/users/all`, `…/deleteUser`,
  `…/createUser`, `…/users/‹id›/role`, `…/impersonate`, `…/export`, `…/export_all`,
  `…/settings`, `…/config`, `…/feature-flags`, `…/audit`, `…/billing`, `…/keys`.
- **"Obscure" admin URLs** (`/administrator-panel-yb556`): don't assume they're secret —
  grep JS, source maps, and API responses for the literal path; it is usually built
  client-side from a role check the server never enforces
  ([PortSwigger](https://portswigger.net/web-security/access-control)).
- **Sources to mine before wordlisting:** `robots.txt`, `sitemap.xml`,
  `/.well-known/`, `security.txt`, HTML comments, `<link>`/`<script>` src, 404/403 pages
  that differ for real-but-forbidden paths.

## 2. API functions, old versions & parallel routes ★

APIs are where BFLA lives. One un-migrated route undoes the whole policy.

- **Version pivots:** if `/api/v3/users/‹id›/role` is guarded, try `/api/v2/…`,
  `/api/v1/…`, `/api/beta/…`, `/api/internal/…`, `/api/legacy/…`, `/api/mobile/…`. Older
  serializers also leak more fields (excessive data exposure).
- **Host pivots:** `api.`, `api-internal.`, `internal-api.`, `admin.`, `staging.`,
  `dev.`, `mobile-api.` subdomains; the same object via `/graphql` vs REST.
- **Method surface:** for each resource path, the privileged action may hide on a verb you
  didn't try — enumerate `GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS` (`04` verb tampering).
  `OPTIONS` often reveals allowed methods via the `Allow` header.
- **Schema/docs exposure:** Swagger UI (`/swagger-ui.html`, `/swagger-ui/`),
  OpenAPI JSON (`/v2/api-docs`, `/v3/api-docs`, `/openapi.json`, `/swagger.json`),
  WADL/WSDL, **GraphQL introspection** (`POST /graphql` `{__schema{types{name fields{name}}}}`)
  — these hand you the full admin operation list to replay as a low-priv user
  ([OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)).
  ⚑ Even with introspection off, **field-suggestion** error messages ("Did you mean …") and
  "Cannot query field X" responses enumerate the schema.

## 3. Role / privilege-controlling parameters ★

Anything the client sends that the server uses to decide privilege is a target. Hunt them
by diffing an admin's requests against a normal user's, and by param-mining.

- **Query/body params:** `role`, `roles`, `isAdmin`, `is_admin`, `admin`, `is_staff`,
  `superuser`, `privilege`, `perm`, `permissions`, `access_level`, `user_level`,
  `group`, `groupId`, `account_type`, `plan`, `tier`, `verified`, `approved`, `status`,
  `type`, `debug`, `test`, `preview`, `edit`, `impersonate`, `act_as`, `on_behalf_of`,
  `org_id`, `tenant_id`, `company_id`, `workspace_id`, `owner`, `ownerId`, `user_id`.
- **Hidden form fields & disabled inputs ⚑** — view source; forms frequently ship a hidden
  `role`/`account_type`/`price` the server trusts, or a `disabled` field the browser won't
  send but the server would accept if you send it.
- **JSON you can extend:** registration/profile/update bodies that echo the user object —
  try adding privileged keys the server may bind (mass assignment, `06`).
- **Cookies:** `role`, `admin`, `isAdmin`, `usertype`, `level`, `session_role`. If a role
  rides unsigned in a cookie, flip it (`04`).
- **Param discovery tooling:** `arjun`, `x8`, `paramspider`, Burp **Param Miner**, and the
  guessing lists in `08`.

## 4. UI-hidden-but-reachable actions ★

The front end hides privileged controls from under-privileged users; the back end often
still accepts the request.

- **Greyed/absent buttons:** find the endpoint they *would* call by reading the admin build
  of the JS, a feature-flag payload, or the high-priv account's traffic — then send it as
  low-priv.
- **Client-side guards only ⚑:** `if (user.isAdmin) renderDeleteButton()` — the check is in
  the browser. The `DELETE /api/users/‹id›` behind it is the real surface.
- **Feature flags / entitlements in responses:** APIs that return `{"features":{"admin":false}}`
  or `{"permissions":[...]}` tell you exactly which gated actions exist; flip the flag
  client-side to unhide, then test the server.
- **Conditional fields:** an edit form that renders `role` only for admins — submit `role`
  anyway from a normal account.

## 5. Static & secondary resources

Access control is frequently missing on resources that aren't "pages":

- **Generated/exported files:** `/exports/‹id›.csv`, `/reports/‹id›.pdf`, `/invoices/‹id›.pdf`,
  backup archives, avatars/attachments served by a path or signed URL. Often no authz at all
  on the file route even when the generating action was guarded.
- **Cache/CDN-served copies:** a privileged page cached and served without re-auth.
- **Secondary/derived endpoints:** the "print", "download", "share", "preview", "email a
  copy" variant of a guarded action frequently skips the guard.
- **Backups & temp:** `*.bak`, `*.old`, `*.zip`, `*~`, `.swp`, `config.php.bak`,
  `web.config`, `.DS_Store` (lists filenames).

## 6. JS-revealed routes & client-side authz logic ★

The single richest source of hidden privileged routes.

- **Pull & beautify all JS:** `katana`/`hakrawler` to collect, `subjs`/`getJS` to fetch,
  `js-beautify` to read; load **source maps** (`.map`) to recover original route tables.
- **Grep for:** route tables / `path:`/`route(`, `fetch(`/`axios`/`XMLHttpRequest` URLs,
  `/api/`, `admin`, `role`, `isAdmin`, `permission`, `can(`, `hasRole`, feature-flag keys,
  and hardcoded tokens/ids.
- **Client-side route guards are a map, not a lock:** an SPA router that blocks the `/admin`
  *view* client-side still lets you call every API it would have called. List those APIs and
  hit them directly.
- **GraphQL operations in JS:** the bundle usually contains every query/mutation string,
  including admin-only ones — copy them and fire as low-priv.

## 7. Platform / infrastructure surfaces ★

Force-browse these early; they're often unauthenticated and critical:

- **Spring Boot Actuator:** `/actuator`, `/actuator/env`, `/actuator/heapdump`,
  `/actuator/jolokia`, `/actuator/gateway/routes`, `/actuator/mappings`,
  `/actuator/configprops`, `/actuator/beans`, `/actuator/threaddump`; also the pre-2.x
  roots `/env`, `/heapdump`, `/trace`, `/jolokia`
  ([Wiz](https://www.wiz.io/blog/spring-boot-actuator-misconfigurations)).
- **VCS/metadata:** `/.git/HEAD` (+ `git-dumper`), `/.svn/`, `/.hg/`, `/.env`,
  `/.DS_Store`, `/WEB-INF/web.xml`, `/META-INF/`.
- **Debug/admin consoles:** `/debug`, `/_debug`, `/__debug__`, Django DEBUG tracebacks,
  `/h2-console`, `/console`, `/phpinfo.php`, `/server-status`, `/metrics`, `/graphiql`.
- **Cloud metadata (via SSRF chains, see `../ssrf` when built):** noted here because an
  SSRF into `169.254.169.254` is an access-control break on infra creds.

---

## Turning a surface into evidence

For every action you find, record the **privileged request** (method, path, headers, body)
and the **expected privileged response** (ideally captured from a high-priv account you
control). That baseline is what makes a low-priv replay unambiguous: you compare against a
known-good shape, so a `200` with the admin payload is instantly a confirmed bug and a
decoy `200` ("access denied" page with status 200 ⚑) is instantly discarded. Feed the whole
inventory into the role-matrix workflow in `09`.
