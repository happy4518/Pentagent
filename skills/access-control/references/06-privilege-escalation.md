# Privilege Escalation

Reaching a gated function (BFLA) is the *access*; privilege escalation is turning that access
into **elevated standing** — becoming admin, owning another account, or crossing a tenant
boundary. This file covers the write-side escalations: mass assignment of privileged fields,
horizontal→vertical pivots, multi-tenant/org-boundary breaks, approval/workflow step-skips,
GraphQL/field-level authz, and import/impersonation features. For the **object-level ID
swapping** that underpins several pivots (predicting/decoding another user's id), use
**`../idor`** — this file references it rather than repeating it. Legend: `‹…›` placeholder ·
`★` high-signal · `⚑` gotcha.

---

## 1. Mass assignment of role / group / flags (BOPLA) ★

**Concept.** An API binds client-supplied JSON/form fields directly to a server-side
model/entity with **no allow-list of writable fields**, so you can set fields the UI never
exposes — most dangerously `role`/`isAdmin`. OWASP files this under broken access control and
tests it by repeating an update with an added privileged field and treating a persisted change
as the indicator ([OWASP WSTG — Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/20-Testing_for_Mass_Assignment)).
Same bug, many names: *mass assignment* (Rails/Node), *autobinding/over-posting* (Spring MVC,
ASP.NET MVC), *object injection* (PHP).

**Best targets:** self-service `POST /register`, `PATCH /me`, `PUT /api/users/‹me›`,
profile/settings update, onboarding, and any endpoint that round-trips the whole object.

**Method (how to learn the field names):**
1. Do the legit update; capture the request **and** the full object the API returns.
2. Every key the *response* contains is a candidate to add to the *request* — the serializer
   usually mirrors the model. Add the privileged ones.
3. Re-read your object (ideally from a second session) to confirm the field stuck.

**Privileged fields to inject:**
```json
{"role":"admin","roles":["admin"],"isAdmin":true,"is_admin":true,"is_staff":true,
 "superuser":true,"admin":true,"permissions":["*"],"scopes":["admin:all"],
 "groupId":1,"group":"admins","team":"owners","account_type":"staff",
 "verified":true,"emailVerified":true,"approved":true,"status":"active",
 "plan":"enterprise","tier":"premium","balance":999999,"price":0,"credits":99999,
 "ownerId":"‹me›","user_id":"‹me›","org_id":"‹target›","tenant_id":"‹target›"}
```
**At registration ★** — do it before any admin exists to stop you:
```http
POST /api/register HTTP/1.1
Content-Type: application/json

{"email":"‹you›@test","password":"‹x›","role":"admin","emailVerified":true}
```
**Type-juggle when a validator rejects the obvious value ⚑:**
```json
{"isAdmin":"true"}   {"isAdmin":1}   {"role":["admin"]}   {"role":{"name":"admin"}}
```
⚑ Nested/relationship assignment: some ORMs let you write a related record
(`{"profile":{"role":"admin"}}`, `{"user":{"id":1}}`) that re-parents your object.

**Excessive data exposure (the read side of BOPLA).** The same model that over-accepts often
over-returns: an older serializer or `/api/v1` response leaks other users' PII or internal
flags (`password_hash`, `mfa_secret`, `role`, `internal_notes`). Diff response fields across
versions/endpoints.

---

## 2. Horizontal → vertical pivot ★

A horizontal break (reach a *peer* account) becomes vertical when the peer is **privileged**:

1. Find the id of an **admin/staff** account (leaked in a user list, a review/comment author,
   an `@company` email, a predictable/low id, or GraphQL — id sourcing is `../idor`
   §discovery).
2. Reach that account horizontally (swap `?id=‹admin›`, see `../idor` for the swap/bypass).
3. **Escalate on arrival:**
   - Trigger a **password reset** to an address you control, or read the reset token from the
     admin's account page.
   - Change the admin's **email** then reset (ATO).
   - Read/lift the admin's **session/API token** if exposed.
   - Directly invoke the admin functions you can now reach as them.
```http
GET /myaccount?id=‹admin-id›          → capture reset token / change email → full admin ATO
```
⚑ Don't actually seize a real admin. On an authorized test, create your own high-priv account
as "the admin" and demonstrate the pivot against it.

---

## 3. BFLA role-change on self (self-grant) ★

The "change a user's role" function is reachable without the admin role (missing
function-level authz). Point it at **yourself**:
```http
POST /api/admin/users/‹me›/role HTTP/1.1
Cookie: session=‹LOW-PRIV›
Content-Type: application/json

{"role":"admin"}
```
Also: `PUT /api/users/‹me›` with `{"role":"admin"}`, `POST /api/users/‹me›/permissions`, or an
admin "edit user" form submitted against your own id.

---

## 4. Approval / dual-control / workflow step-skip

Guards on early steps of a state machine, not the decisive transition
([PortSwigger](https://portswigger.net/web-security/access-control)).

- **Final-step skip ★:** post the confirming request directly with the required params.
```http
POST /admin/users/update/confirm HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=‹you›&role=admin&confirmed=true
```
- **Self-approve:** submit an elevation request and approve it from the same low-priv session
  when the approver role isn't re-checked on the transition.
```http
POST /api/access-requests           {"level":"admin"}
POST /api/access-requests/‹id›/approve
```
- **Step reorder / replay:** jump to a later state, or replay a completed step, to reach a
  state your role shouldn't.
- **Second-order token reuse ⚑:** a token/id issued at a checked step is trusted blindly at a
  later unguarded step (cross-ref `../idor` §second-order).
- **Context violation:** perform a state-forbidden action (modify cart after payment; edit a
  submitted/approved record) because the guard is stateless.

---

## 5. Multi-tenant / organization-boundary breaks ★

In SaaS, authz must also enforce the **tenant** (`org_id`/`tenant_id`/workspace/project). If
you can change that identifier and the server doesn't re-scope to your session's tenant, you
cross orgs — usually critical.

- **Tenant id in body/path/query:**
```http
POST /api/orgs/‹otherOrg›/members          {"email":"‹you›","role":"admin"}
GET  /api/reports?org_id=‹otherOrg›
PUT  /api/projects/‹other-org-project›/settings
```
- **Tenant id in a header/JWT ⚑:** `X-Tenant-Id: ‹other›`, `X-Org-Id: 2`, or an `org`/`tenant`
  JWT claim the server trusts without checking membership (`05` §5; `../jwt` when built).
- **Global (non-scoped) resource id:** a report/file/template id that resolves across tenants
  despite your scoped session — `GET /api/reports/‹id›` returns org B's data.
- **Sub-resource gap:** parent is tenant-checked, a nested route isn't —
  `GET /api/orgs/‹mine›/projects/‹other-org-project›/secrets`.
- **Invite/transfer into another org:** invite yourself or move a resource into/out of a
  tenant you don't belong to.

**Prove it safely:** use two orgs you control (Org-A attacker, Org-B victim), read/modify only
Org-B's own objects, and report the *reachable range* instead of enumerating real tenants.

---

## 6. GraphQL / field-level authorization

GraphQL breaks authz where REST wouldn't because checks live at different granularities and
batching defeats per-request middleware
([OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html);
[OWASP WSTG — Testing GraphQL](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/99-Testing_GraphQL)).

- **Field-level gap ★:** the object is readable; a sensitive field isn't re-checked.
```graphql
query { me { id email role apiKey mfaSecret auditLog } }    # fields never shown in the UI
```
- **Nested-resolver gap:** top-level resolver authorizes; the nested one doesn't.
```graphql
query { organization(id:"‹mine›"){ members { email paymentMethods { number } } } }
```
- **Alias/batch to bypass per-request checks ★:** many ops in one HTTP request; middleware
  runs once.
```graphql
mutation { a:setRole(user:"‹me›",role:ADMIN){ok} b:setRole(user:"x",role:ADMIN){ok} }
```
- **Mutation missing ownership/role check:** `updateUser(id,data)` that verifies only
  authentication, not that the caller owns `id` or holds the role.
```graphql
mutation { updateUser(id:"‹me›", data:{role:ADMIN}){ id role } }
```
- **Schema leak even with introspection off ⚑:** "Did you mean …"/"Cannot query field X"
  errors enumerate restricted fields/ops; mine them, then call the admin mutation directly.

---

## 7. Impersonation / "act as" / login-as abuse ★

Support/admin consoles ship an impersonation feature. If its endpoint is reachable without the
admin role (BFLA), it's instant takeover of any account:
```http
POST /api/impersonate          {"user_id":"‹admin›"}
GET  /admin/login-as/‹admin›
POST /api/sessions/switch      {"target":"‹admin›"}
```
Also: an "act on behalf of" param (`?on_behalf_of=`, `act_as=`) honored without a delegation
check; a returned impersonation token not scoped to the caller's permissions.

---

## 8. Import / restore / bulk features

Bulk importers set fields the interactive UI won't:
```http
POST /api/users/import          # CSV/JSON that includes a role column
email,role
‹you›@test,admin
```
Also: restore a crafted backup/export, a "migrate from CSV" that creates admin users, or a
template/seed loader that assigns privileged defaults.

---

## 9. Chaining with other classes

- **IDOR → privesc:** swap an id to reach an admin object, then mass-assign its role
  (`../idor` for the swap, §1/§2 here for the elevation).
- **SSRF → infra access control:** reach internal-only admin endpoints or cloud metadata
  (`../ssrf` when built; §platform in `03`/`05`).
- **JWT → role/tenant claim tamper:** flip `role`/`org` in an unverified/weakly-signed token
  (`../jwt` when built).
- **XSS in an admin console → BFLA at the admin's privilege:** a stored payload firing in
  staff context performs every admin action you couldn't reach directly (`../xss`
  `10-exploitation-and-impact.md`).

---

## Escalation checklist (pick the highest you can safely prove)

```
[ ] self-grant a role/flag via mass assignment (register/profile/update)
[ ] self-grant via a BFLA role-change endpoint pointed at your own id
[ ] horizontal→vertical: reach an admin account you control, demonstrate ATO primitive
[ ] cross-tenant read/write between two orgs you control
[ ] skip an approval/workflow step to reach a privileged state
[ ] GraphQL field/nested/batch authz gap exposing admin fields or ops
[ ] impersonation/"act as" reachable without the admin role
[ ] import/restore that provisions privilege
```
Report the **highest demonstrated** rung with identity-matrix evidence (which identity sent
what, what the privileged response proved). Impact framing and the full reporting checklist
are in `07`.
