# The Authorization Trinity — BOLA (API1), BFLA (API5), BOPLA (API3)

Authorization failures are the bulk of API bounties. Three independent questions must
each be answered *server-side, per request*:

| Question | If "no" | Class | File §|
|----------|---------|-------|------|
| May this user access **this object**? | BOLA | API1 | §BOLA |
| May this user invoke **this function/method**? | BFLA | API5 | §BFLA |
| May this user read/write **these properties**? | BOPLA | API3 | §BOPLA |

Legend: `‹…›` placeholder · `▸` · `⚑` · `★`. **Prerequisite:** two accounts (**A**, **B**)
in two tenants, each with its own token — authz bugs are invisible with one account.

---

## The authz-matrix workflow (run once, finds all three)

1. **Browse the whole app as A** (high-priv where possible), proxying through Burp.
2. **Replay every request as B** (low-priv / other tenant) and **as no-auth**. Use
   **Autorize** (set B's cookie/token; it replays each request and flags
   `enforced / bypassed / is enforced??`) or Burp match-and-replace on the token.
   > [Autorize](https://github.com/PortSwigger/autorize) replays every request with the
   > low-privileged user's session while you browse as high-privileged.
3. For each endpoint record, in a matrix: **A-allowed? B-allowed? no-auth? method-flip?
   id-swap? extra-field-accepted? extra-field-returned?** Every "unexpectedly allowed"
   cell is a finding.
4. Confirm manually (Autorize false-positives on content-length coincidences), minimize,
   escalate (`08`).

⚑ A `200` isn't always success and a `403` isn't always enforcement — compare the
*body*, not just the status. Some APIs return `200` with an empty/filtered object
(enforced) or `403` with the data still in an error field (not enforced).

---

## §BOLA — Broken Object Level Authorization (API1)

**The test:** take an object identifier under A's token and access it with B's token (or
no token). If B gets A's data, it's BOLA. Shares the full IDOR technique set with
**`../idor`** — read it for id formats, hashed/encoded ids, and predictable-GUID tricks.
API-specific emphases:

**▸ Ids are everywhere — test all of them.** Path (`/users/{id}`), query (`?id=`), body
(`{"userId":…}`), nested child (`/orders/{mine}/items/{theirs}`), headers
(`X-Account-Id`), and inside JWT claims (does the server trust the `sub`/`tenant` claim
instead of re-checking ownership?).

**▸ "me" is a trap.** `/users/me/...` passes the top-level check, but a child id under it
is often unscoped (§catalog 1.4). Always test the *sub-resource* id even on `me` routes.

**▸ Harvest, then swap.** When ids are UUIDs, collect them from list/search/export
endpoints, `Location` headers, notification/email payloads, and *other users' objects
that reference them*. A "random" id you can read elsewhere is still BOLA-able.

**▸ Write-BOLA is higher impact than read-BOLA.** Don't stop at reading A's object — try
`PUT`/`PATCH`/`DELETE` on it as B (that's also BFLA via method, below). Modifying/deleting
another user's object scores far higher than reading it.

**▸ Enumeration = the real impact.** One record is a PoC; proving the *id space* is
reachable (sequential, or harvestable in bulk) is the breach. Size it with a *small,
bounded* sweep on your own + a couple of IDs — **do not mass-exfiltrate real users'
data** (`08` safe-PoC rules).

**▸ Multi-tenant isolation (below)** is BOLA across the tenant boundary — the highest-
severity flavor.

---

## §BFLA — Broken Function Level Authorization (API5)

**The test:** take a *privileged* function (one A/admin can do) and invoke it as B
(unprivileged), or invoke a function via a *method/path* the client never uses. BFLA is
about **role**, BOLA about **ownership** — the Autorize pass surfaces both. Overlaps
vertical privesc in **`../access-control`**.

**▸ Replay admin requests as a normal user.** If you have (or can make) an admin account,
capture its requests and replay with a user token. No admin account? Guess the routes
(`/admin`, `/manage`, `/internal`, `/v1/admin`; brute with `02`).
```
GET  /api/admin/users          Bearer ‹user›    → 200 = vertical BFLA
POST /api/admin/users/‹id›/ban Bearer ‹user›
```

**▸ Method flips ★.** The UI sends `GET`; try `POST`/`PUT`/`PATCH`/`DELETE`/`HEAD` on the
same path. Gateways and authz filters frequently guard only the verbs the client uses.
```
GET /api/posts/42 (allowed) → DELETE /api/posts/42 → PUT /api/posts/42 {"body":"x"}
```
Use `OPTIONS` / the `Allow:` header to learn which verbs the handler actually accepts.

**▸ Method-override smuggling.** When the edge only guards real verbs:
```
POST /api/posts/42   X-HTTP-Method-Override: DELETE          POST ...?_method=PUT
```

**▸ Privileged self-service functions.** `promote`, `approve`, `verify`, `refund`,
`impersonate`, `reset-password`, `grant` — reachable by non-admins, first on your own
object then on others (chains BFLA→BOLA).
```
POST /api/users/me/roles {"add":"admin"}        POST /api/sessions/impersonate {"userId":"‹victim›"}
```

**▸ Client-trusted role signals.** A role/scope sent *by the client* (header, body field,
JWT claim the server doesn't verify) that selects a privileged branch.
```
X-Role: admin      {"isAdmin":true}      JWT {"role":"admin"}  (unsigned/weak → ../jwt)
```

**▸ Seeded admin objects at fixed ids.** User 1, org 1, role 0 are commonly the bootstrap
superadmin — a self-service function pointed at them = instant privesc.

---

## §BOPLA — Broken Object Property Level Authorization (API3)

The object-level check passes, but the API doesn't police *which fields* you may read or
write. Two halves (the 2023 merge of *excessive data exposure* + *mass assignment*). The
`../mass-assignment` material lives here.

### Read side — Excessive Data Exposure ★

The server returns the full object and relies on the client to hide fields. **Diff the
raw JSON against the rendered UI** — every extra field is a potential leak.

**▸ `jq` every response for sensitive keys.**
```bash
curl -s .../api/users/me -H 'Authorization: Bearer ‹t›' \
 | jq 'paths(scalars) as $p | {($p|join(".")): getpath($p)}' \
 | grep -iE 'pass|hash|secret|token|ssn|mfa|role|internal|balance|salary|private|email'
```

**▸ List/search endpoints leak more than detail endpoints.** `/api/users` (list) often
returns per-user fields that `/api/users/{id}` filters — and leaks *other users'* data
wholesale.

**▸ `expand`/`include`/`fields` over-fetch.** Pull related objects (payment methods,
other users) the base response omitted (§catalog 3.6).

**▸ Error/debug responses echo the object.** A 4xx/5xx body sometimes dumps the object
state that the 200 path redacts.

> Impact: excessive exposure of ids/tokens *feeds* BOLA (now you have the ids) and ATO
> (now you have a reset token / MFA secret). Escalate, don't just report the leak.

### Write side — Mass Assignment ★

The handler binds the whole request body onto the backing model (`User(**body)`,
`user.update(body)`, ORM `fill()`, auto-deserialization), so you set properties the form
never exposes.

**▸ Discover the bindable property names.** From the spec, the *read* response (fields you
see returned are usually settable), similar endpoints, framework conventions, and Arjun/
Param Miner (`02`). Seed list: `role is_admin isAdmin admin superuser permissions scopes
status verified approved emailVerified active enabled balance credit price discount
amount user_id owner_id account_id tenant_id org_id parent_id id created_at type plan
accountType grant_type`.

**▸ Privilege/flag injection.**
```
PATCH /api/users/me {"email":"x@y.z","role":"admin","emailVerified":true,"active":true}
POST  /api/registrations {"user":"x","pass":"p","accountType":"enterprise"}
```

**▸ Value/ownership injection.** Set price/balance/status, or reassign `owner_id`/`user_id`
to steal or revalue an object.
```
POST /api/orders {"itemId":9,"quantity":1,"price":0}     PATCH /api/docs/42 {"owner_id":"‹me›"}
```

**▸ Nested & array binding.** Restricted fields inside a nested object or as an array to
dodge a flat allowlist (§catalog 3.4, 3.7).
```
PATCH /api/users/me {"account":{"role":"admin"}}         {"role":["admin"]}
```

**▸ Copy legitimate object → modify → PUT.** `GET` your object, add the restricted field,
`PUT` the whole thing back — `PUT` handlers that replace the record often skip field
allowlisting.

⚑ Confirm the write *took effect* and *crosses a trust boundary*: re-`GET` the object and
check the privileged field actually changed and is honored (e.g. you can now call an
admin function). A field that's accepted but ignored is not a finding.

---

## Multi-tenant isolation (cross-tenant BOLA/BFLA) ★

SaaS APIs scope data by tenant/org/workspace. The highest-severity authz bugs cross that
boundary. Test every tenant-scoping mechanism independently:

**▸ Tenant id in path/body/header, object id trusted.** Keep your valid token, change only
the tenant/org id.
```
GET /api/orgs/‹other-org›/members          X-Tenant-Id: ‹other-org›       {"workspace":"‹other›"}
```

**▸ Object id without tenant re-check.** The classic: `/api/documents/{id}` where the id
is globally unique and the handler never confirms it belongs to *your* tenant.

**▸ Shared/global id space.** Sequential or UUID ids minted globally → objects from other
tenants are directly addressable.

**▸ JWT/claim-trusted tenant.** Server reads `tenant`/`org` from the JWT and skips a DB
ownership check — tamper the claim (if the token is forgeable → `../jwt`) or find the
endpoint that trusts a *client-sent* tenant override.

**▸ Sub-resource / invite / sharing leaks.** Cross-tenant access via a shared object,
stale invite link, or a "collaborator" relationship that was never revoked.

Report cross-tenant impact explicitly — it drives severity to critical.

Next: **`05-auth-and-tokens.md`** (who you are), then
**`06-resource-consumption-and-business-flows.md`** (how much / which flow).
