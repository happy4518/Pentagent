# Types & Variants

Every broken-access-control bug is the same root failure — **the server trusted the
request instead of re-deriving the caller's rights from the session** — but it shows up in
distinct shapes. Knowing which shape you're looking at tells you *which test proves it* and
*which file to jump to*. Legend: `‹…›` placeholder · `★` high-signal · `⚑` gotcha.

Primary axes:

- **Direction of escalation:** *vertical* (gain higher privilege) vs *horizontal* (reach a
  peer's resources at your own level).
- **Granularity of the broken check:** *function-level* (reach an endpoint/feature) vs
  *object-level* (reach a specific record → `../idor`) vs *property-level* (read/write a
  field → `06`).

---

## 1. Vertical privilege escalation ★

A user reaches functionality their role is not permitted to use — a normal user hitting
admin features. This is the heart of this skill. Sub-shapes
([PortSwigger](https://portswigger.net/web-security/access-control)):

- **Unprotected functionality** — the privileged function enforces *nothing*; any
  authenticated (or anonymous) user who sends the request succeeds. The classic
  `/admin`, `/admin/deleteUser`. Often discoverable in `robots.txt` or by wordlist.
- **Security through obscurity** — the admin URL is "hidden" (`/administrator-panel-yb556`)
  but still reachable; the real URL leaks via client-side JS that builds role-based menus,
  source maps, or an API that returns it. Not a control.
- **Missing function-level authorization (BFLA)** — the endpoint checks that you are
  *logged in* but not that you hold the *right role*. The API-world name (OWASP API5:2023,
  [OWASP](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)).
- **Parameter/cookie/header-controlled role** — the role is read from something the client
  sends (`?role=admin`, `admin=true`, `Cookie: Admin=true`, a hidden field, a JWT claim the
  server doesn't verify). Flip it. Detail in `04`.
- **Platform-layer misconfig** — authz enforced by a front-end rule keyed on *URL + method*
  (`DENY: POST /admin/deleteUser, managers`) that the app router can be made to disagree
  with (case, suffix, trailing slash, routing header, verb). Detail in `05`.

**How to detect:** enumerate privileged functions (`02`), then call each one as a low-priv
and an anonymous identity with the session fixed. Any success = vertical privesc.

## 2. Horizontal privilege escalation

A user reaches another user's resources *at the same privilege level* — your account view
showing someone else's data. When the reference names a specific **object**, this is
**IDOR/BOLA** and belongs to **`../idor`** (ID formats, discovery, enumeration, swapping).
It appears here because:

- **Horizontal → vertical pivot ★** — if the "peer" you can reach horizontally happens to
  be an **admin** (swap `id=456` to an administrator's account, then reset their password
  or ride their session), a horizontal break becomes vertical. Detail in `06`.
- **Redirect-with-leak ⚑** — the app returns a redirect to login when access is denied, but
  the *body of the 302* still contains the target user's data. Read the raw response, not
  the rendered page ([PortSwigger](https://portswigger.net/web-security/access-control)).

## 3. Function-level (BFLA) vs object-level (BOLA → idor)

Draw the line explicitly:

| | Function-level (BFLA / here) | Object-level (BOLA / `../idor`) |
|---|---|---|
| Question | May I *call this operation* at all? | May I touch *this specific object*? |
| Example | `POST /api/admin/users` as a normal user | `GET /api/users/124` as user 123 |
| Fix lives in | Role/permission check on the route/action | Ownership check on the resolved object |
| Test | Replay the admin action with a low-priv token | Swap the id, keep the token |

⚑ They frequently co-exist: an endpoint may enforce *neither*. Test both — call the admin
function (BFLA), and within an allowed function swap the object id (BOLA). Many "admin API"
bugs are BFLA (you shouldn't reach `/api/admin/*`) *and* BOLA (once there, ids aren't
scoped).

## 4. Missing function-level access control (the most common shape) ★

The server authenticates every request but only *some* handlers re-check role. Causes:

- A guard wired to the UI/router but not to a **new or forgotten endpoint**.
- A guard on **one verb** (`GET`) but not the others (`POST`/`PUT`/`DELETE`/`PATCH`) on the
  same path (`04` verb tampering).
- A guard on the **current API version** but not an **old/parallel** one (`/api/v1`,
  `/internal`, `/mobile`, `/beta`) (`02`, `05`).
- A guard at the **gateway** keyed on the request line, bypassed with a routing header or
  path-normalization quirk (`05`).

**Detect:** route-replay the *entire* proxy history as a low-priv identity with Burp
**Autorize** / **Auth Analyzer** (`09`) — it flags every request the low-priv token should
not have been allowed.

## 5. Forced browsing (direct request / unlinked functionality)

Reaching a resource by requesting its URL directly, with no link in the UI and often no
server-side gate. "Forced browsing" / "direct browsing." Targets: admin panels, export/
bulk endpoints, internal tools, backup/old files, debug routes, unreferenced API methods.

**Detect:** wordlist the app with `ffuf`/`feroxbuster` (`09`), diff anonymous vs low-priv
vs high-priv responses, and mine JS/Swagger/sitemaps for paths (`02`). A `200` on a
privileged path to an identity that shouldn't have it is the bug.

## 6. Context-dependent & multi-step / state-machine flaws

Access depends on *application state or workflow order*, and the check is applied to some
steps but not the decisive one:

- **Multi-step process** — a workflow (e.g. edit-user: load form → preview → **confirm**)
  guards the early steps but the final `POST` can be sent directly with the required
  params ([PortSwigger](https://portswigger.net/web-security/access-control)). Detail/PoC
  in `06`.
- **Approval / dual-control skip** — submit straight to the "approved" state, or approve
  your own request, when the approver role isn't re-checked on the state transition.
- **Context violation** — perform an action the current state forbids (modify a cart after
  payment, re-use a one-time step token) because the guard is stateless.

**Detect:** map the full state machine; replay each transition out of order and without the
preceding steps, as the identity that should not be allowed to reach it.

## 7. Referer-based access control

Access is granted because a request *header* "looks right" — most often `Referer`. If
`/admin` is protected but `/admin/deleteUser` only checks that `Referer` contains `/admin`,
forge the header ([PortSwigger](https://portswigger.net/web-security/access-control)).
Fully attacker-controlled → never a control. Also seen: `Origin`, custom "internal" markers.
Detail in `05`.

## 8. Platform-level / infrastructure access control

The access-control failure is in a framework/infra component rather than app code. These
are force-browse + fingerprint finds, often unauthenticated, and frequently the highest
impact because they skip the app entirely:

- **Spring Boot Actuator** — `/actuator/env`, `/heapdump`, `/jolokia`, `/gateway`,
  `/mappings`, `/threaddump` exposed without auth → secrets, in-memory creds, often RCE
  ([Wiz](https://www.wiz.io/blog/spring-boot-actuator-misconfigurations),
  [Veracode](https://veracode.com/blog/research/exploiting-spring-boot-actuators)).
- **API docs / schema** — Swagger UI / OpenAPI JSON / GraphQL introspection exposing the
  full admin surface to enumerate (`02`, `06`).
- **Source/metadata exposure** — `/.git/`, `/.svn/`, `/.env`, `/WEB-INF/`,
  `/.well-known/`, backup files → source + secrets.
- **Debug / management consoles** — `/debug`, `/_debug`, Django debug pages, H2/console,
  Jolokia, PHP `phpinfo`, admin frameworks shipped with defaults.
- **Reverse-proxy vs origin normalization gaps** — e.g. Tomcat treating `/..;/` as `/../`
  while the proxy passes it literally, reaching paths the proxy was supposed to block
  ([Invicti](https://www.invicti.com/web-application-vulnerabilities/tomcat-path-traversal-via-reverse-proxy-mapping)).
  Detail in `05`/`08`.

## 9. Property-level: mass assignment / excessive data exposure (BOPLA)

The function and object checks pass, but a **field** you shouldn't control is accepted
(write: mass assignment of `role`/`isAdmin`/`price`/`ownerId`) or returned (read: excessive
data exposure of other users' PII, internal flags). OWASP API3:2023 merges both as
**BOPLA** ([OWASP WSTG — Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/20-Testing_for_Mass_Assignment)).
Full treatment in `06`; where the field names an object, cross-ref `../idor`.

## 10. Multi-tenant / organization-boundary breaks ★

In SaaS, authz must also enforce the **tenant** boundary (`org_id`, `tenant_id`, workspace,
project). Breaks: a `tenant_id`/`org_id` you can change in a body/header/JWT, an invite/
member endpoint that accepts an arbitrary org, a shared-resource id that isn't tenant-scoped.
Impact is cross-tenant read/write — usually critical. Detail in `06`.

---

## Quick selector

- "Reach an admin feature / endpoint I shouldn't" → vertical / BFLA → `03` §B/§C, `04`.
- "Blocked by 401/403 on a privileged URL" → `05`.
- "Role rides in a param/cookie/header/claim" → `04` (params), `05` (headers).
- "Reach another user's *object*" → **`../idor`**.
- "Set a field I shouldn't (role/price/owner)" → `06` mass assignment.
- "Skip a workflow/approval step" → `06` multi-step.
- "Cross a tenant/org boundary" → `06` multi-tenant.
- "Framework/infra endpoint exposed" → `02` surfaces, `05`/`08` platform.
