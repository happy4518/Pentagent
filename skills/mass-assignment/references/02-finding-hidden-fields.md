# Finding Hidden Bindable Fields

The payload is trivial (`"role":"admin"`). The skill is knowing **which field name**
the binder will accept and that you shouldn't be able to write. This file is the
discovery playbook, roughly in order of signal-to-effort.

---

## 1. Read-back the object (GET → diff vs POST) ★

The single highest-yield technique. Most REST APIs serialize the **whole** object on
read, so a `GET` leaks the exact field names the write side binds.

```
GET /api/users/me            → {"id":99,"name":"Bob","email":"b@x.test",
                                 "role":"user","verified":false,"credit":0,
                                 "owner_id":99,"created_at":"..."}
PUT /api/users/me  body:     {"name":"Bob"}        ← form only exposes name
```

Diff the two: `role`, `verified`, `credit`, `owner_id`, `created_at` are in the read
model but not the form → **candidate write keys**. Re-send the `PUT` with each added:

```
PUT /api/users/me  {"name":"Bob","role":"admin","verified":true}
```

Then `GET` again and confirm the value changed. ⚑ A field can be in the response via
a *computed getter* and not be a real column — read-back-after-write is the proof.

**Automate the diff:** capture the GET JSON, capture the form POST, and subtract keys.
A quick one-liner mindset: keys_in_response − keys_in_request = your candidate set.

---

## 2. Mine the schema & docs

- **Swagger / OpenAPI** (`/swagger.json`, `/openapi.json`, `/v2/api-docs`,
  `/api-docs`) — request schemas list every bindable property, often including
  `readOnly:true` ones the binder *still* accepts server-side. ⚑ `readOnly` in the
  spec is documentation, not enforcement.
- **GraphQL introspection** — input types for mutations map 1:1 to bindable fields
  (`../graphql`).
- **JSON Schema / `*.proto` / RAML / WSDL** — same idea for other API styles.
- **Spring `@ModelAttribute` command classes** — if source or decompiled jars are in
  scope, the bean's setters are the bindable set (`04`).
- **ORM model files** in leaked/opensource repos — `models/User.js`, `User.rb`,
  `User.php` `$fillable`/`$guarded`, `models.py`, JPA `@Entity` — give you the exact
  column names.

---

## 3. Review client-side JS & mobile apps

- Search bundles for the model shape: `role`, `isAdmin`, `is_staff`, `permissions`,
  `accountType`, `tier`, `status`. Front-end TypeScript interfaces/`class User {}`
  declare every property.
- Hidden/disabled form inputs and `ng-model`/`v-model`/React state fields name server
  properties even when not submitted.
- API client SDKs (`api.updateUser({...})`) list accepted keys.
- Decompile mobile apps (`jadx`, `class-dump`) — they often use richer DTOs than the
  web form.

---

## 4. Provoke error messages

- Send a field with a **wrong type** (`"role":{}`) or an unknown-but-close key —
  frameworks echo "unknown attribute 'rol'", "did you mean role?", unpermitted
  parameter warnings (Rails logs `Unpermitted parameters: :role`), or validation
  errors that enumerate valid fields.
- Trigger a 500 on a malformed object — stack traces (JPA/Hibernate, ActiveRecord,
  Mongoose `ValidationError`) list column/property names.
- DRF/Django return `{"field":["error"]}` maps naming serializer fields.

---

## 5. Response diffing for *silent* binds

When a field binds but isn't returned, detect it indirectly:
- **Behavioral diff** — after binding `role=admin`, does a previously-403 admin
  endpoint now return 200? Does a UI element unlock? Does `is_verified` remove a
  "verify your email" banner?
- **Timing/flow diff** — binding `status=paid`/`approved` skips a payment/review step.
- **Second-order read** — the value surfaces later in an export, email, admin panel,
  or a different endpoint (`GET /admin/users` showing `role`).

---

## 6. Guess from the sensitive-field wordlist

When you have no read-back, spray the usual suspects (full library in `06`). Group by
intent and match the API's naming convention (snake vs camel vs flat):

```
# privilege / role
isAdmin  is_admin  admin  role  roles  role_id  user_role  group  groups
is_staff  is_superuser  permissions  perms  privilege  scope  scopes
accountType  account_type  type  tier  plan  level  access_level  usergroup

# trust / state flags
verified  is_verified  email_verified  email_confirmed  confirmed  active
is_active  enabled  approved  is_approved  banned  locked  kyc_verified
status  state  stage  published  visibility  featured

# ownership / identity (object takeover)
user_id  userId  owner_id  ownerId  account_id  accountId  org_id  tenant_id
author_id  created_by  customer_id  parent_id  id  uuid

# money
balance  credit  credits  wallet  points  price  amount  cost  discount
discount_percent  total  subtotal  currency  is_paid  paid  free  quota  limit

# lifecycle / audit (tampering / anti-forensics)
created_at  updated_at  createdAt  deleted  is_deleted  deleted_at  version
```

⚑ **Confirm one benign unknown key first** (e.g. `zqxjtest:1`) — if it's silently
accepted (no error, round-trips, or the request still succeeds where a strict parser
would 400), autobinding is live and permissive; if it's rejected as unpermitted, the
app has an allow-list and you need a bypass (`04`).

---

## 7. Wire-shape enumeration — the same key, every encoding

A binder that ignores a flat key often accepts a nested/dotted/array one. Try each
shape of the candidate key (full matrix in `06`):

| Shape | Form-encoded | JSON |
|-------|-------------|------|
| **Flat** | `role=admin` | `{"role":"admin"}` |
| **Nested object** (Rails/Laravel/Spring bean) | `user[role]=admin` | `{"user":{"role":"admin"}}` |
| **Dotted path** (Spring/Struts OGNL, some binders) | `user.role=admin` | — |
| **Array / multi-value** (role as collection) | `role[]=admin` / `roles[0]=admin` | `{"roles":["admin"]}` or `{"role":["admin"]}` |
| **Bracketed index** (Rails nested attrs) | `user[roles_attributes][0][name]=admin` | nested JSON |
| **Bracket + type coercion** | `verified=true` vs `verified=1` vs `verified[]=` | `true` vs `1` vs `"true"` |

⚑ The *same endpoint* may parse JSON and form bodies differently (different binder
path) — test both `Content-Type: application/json` and
`application/x-www-form-urlencoded`. Also test `application/xml` where a serializer
accepts it; XML binding has bound fields form parsers reject.

---

## 8. GET → POST (and method) parameter smuggling ★

- Fields accepted on one method may bind on another. A `GET` query param
  (`?role=admin`) can bind if the controller reads merged params; conversely a field
  rejected in the body may bind as a **query string** appended to a `POST`
  (`POST /users?role=admin`) because many stacks merge query + body into one params
  bag (Rails `params`, Express `req.query`+`req.body`).
- Promote a read endpoint to a write: if `PATCH` is filtered, try `PUT`/`POST`, or an
  older unversioned route (`/v1/` vs `/v2/`), or a GraphQL mutation for the same
  model.
- **HTTP Parameter Pollution:** send the key twice (`role=user&role=admin`) — the
  binder may take the last/first and the earlier validation the other, letting the
  privileged value through (see `../business-logic`, `06`).

---

## 9. Look for shared DTOs / internal endpoints

- The same model class backing an **admin** API and a **user** API means the user
  endpoint binds admin-only fields. Find admin routes (`/admin`, `/internal`,
  `/api/admin`) to learn the privileged field names, then send them to the user
  endpoint.
- Bulk/import endpoints (`POST /api/import`, CSV→object) typically ingest the whole
  object — enumerate their accepted columns.

---

## Discovery checklist

- [ ] GET the object; diff response keys vs the form's submitted keys.
- [ ] Pull Swagger/OpenAPI/GraphQL/JSON-Schema; note `readOnly` fields (still try them).
- [ ] Grep JS bundles / TS interfaces / mobile DTOs for field names.
- [ ] Provoke type/unknown-field errors to enumerate columns.
- [ ] Spray the sensitive-field wordlist in the API's naming style (`06`).
- [ ] Confirm autobinding with one benign unknown key.
- [ ] Try every wire shape (flat/nested/dotted/array) and both JSON & form bodies.
- [ ] Try GET↔POST param smuggling and query+body merge.
- [ ] Always **read back** to confirm the field actually bound.
