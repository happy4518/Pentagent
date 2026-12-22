# Fundamentals & Variant Types

Mass assignment is a **binding** bug, not an injection bug. No metacharacter escapes a
context; instead a convenience feature — "bind the whole request onto the whole
object" — is used to write fields the caller should not control. Understanding the
binder is the whole game.

---

## The autobinding model

Modern web frameworks offer a one-liner that constructs or updates a domain object
directly from request parameters:

```
params = { "name": "Bob", "bio": "hi" }          ← what the form sends
user.update(params)                               ← framework maps each key → field
```

The framework iterates the incoming key/value pairs and, for each key that matches a
writable property/column/setter on the target object, assigns the value. This is
**mass assignment** (assign many fields at once) or **autobinding** (the framework
binds request → object automatically). It is wildly productive and the default idiom
in most frameworks' tutorials.

The vulnerability appears when the set of keys the binder *accepts* is larger than the
set the UI *exposes*, and no per-field authorization gate sits in between. The
attacker simply adds keys:

```
params = { "name": "Bob", "bio": "hi", "role": "admin", "verified": true }
```

If `role`/`verified` are real columns and the binder is unrestricted, they persist.
This is why OWASP frames the root cause as **property-level authorization failure**:
object-level authz (can I touch *this object*?) can pass while property-level authz
(can I write *this field of it*?) is never checked
([OWASP API3:2023](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)).

### Why the binder sees fields the UI hides
- The object (ActiveRecord row, JPA bean, Mongoose document, DTO) has **every**
  column/property, not just the form's fields.
- Binders map by **name**, at runtime, from the raw request — they have no idea which
  fields a template rendered.
- Serializers often round-trip the *whole* object on read (`GET`), so the response
  tells you the field names the write side will also accept (`02`).

---

## Terminology — the same bug, three names

| Term | Origin | Meaning |
|------|--------|---------|
| **Mass assignment** | Rails / Laravel / general | Assigning many object attributes at once from a parameter hash; the vuln when unrestricted. |
| **Autobinding** / **auto-binding** | Spring (`DataBinder`), ASP.NET (model binding), Struts (`ParametersInterceptor`) | Framework binds request params onto an object/command automatically. |
| **Over-posting** | ASP.NET MVC community | The attacker *posts more fields than the form had*, and MVC binds the extras onto the model. |

They describe one mechanism. Pentest reports and CWE use **CWE-915: Improperly
Controlled Modification of Dynamically-Determined Object Attributes**; bug-bounty
triage uses "mass assignment"; OWASP API uses **API3:2023 BOPLA**.

⚑ Don't confuse with **Excessive Data Exposure** (the *read* side of API3): that is
the API *returning* fields it shouldn't. Mass assignment is the *write* side. They
share a root cause and often coexist on the same endpoint — the extra read-back field
(excessive exposure) is your map to the writable field (mass assignment) (`02`).

---

## Frameworks that autobind (and their one-liners)

Full binding model, allow/deny-list mechanics, and bypasses per framework in `04`.
Shorthand here so you can fingerprint fast.

| Stack | Binding one-liner / mechanism | Default protection | Wire shape |
|-------|-------------------------------|--------------------|-----------|
| **Rails (ActiveRecord)** | `Model.new(params)`, `update(params)` | Strong Parameters (`params.require.permit`) since 4.0; `attr_accessible` pre-4.0 | nested form `user[role]=` or JSON |
| **Spring MVC/Boot** | `@ModelAttribute`, `DataBinder`, `@RequestParam` command objects | none by default; `@InitBinder setAllowedFields/setDisallowedFields` opt-in | form `role=` / nested `addr.city=` / JSON |
| **Django** | `ModelForm` with `fields='__all__'`, `Model(**request.POST)` | `fields`/`exclude` allow-list on the form/serializer | form or DRF JSON |
| **Laravel (Eloquent)** | `Model::create($request->all())`, `->update(...)`, `->fill(...)` | `$fillable` (allow) / `$guarded` (deny); `$guarded=['*']`-ish defaults vary | nested form `user[role]=` or JSON |
| **ASP.NET MVC / Core** | model binding on action params, `TryUpdateModel`, `UpdateModel` | `[Bind(Include=...)]`, `[BindNever]`, view models | form or JSON |
| **Node — Mongoose** | `new Model(req.body)`, `Model.create(req.body)`, `doc.set(req.body)`, `findOneAndUpdate(f, req.body)` | schema limits keys *defined in schema*; `strict` lets undefined keys drop, but defined-but-privileged keys still bind | JSON |
| **Node — Sequelize** | `Model.create(req.body)`, `instance.update(req.body)` | `fields:[...]` option (allow-list) — **omitted by default** | JSON |
| **Node — TypeORM** | `repo.create(req.body)`, `repo.merge(entity, req.body)` | none; maps any matching entity property | JSON |
| **Grails (GORM)** | `new Domain(params)`, `domain.properties = params`, `bindData` | `bindable` constraint / `bindData(obj, params, [include:...])` | form or JSON |
| **Struts 2** | `ParametersInterceptor` (OGNL) binds `params` onto the action/value stack | ParameterNameAware / excludeParams | form `user.role=` (OGNL expr) |
| **Play (Scala/Java)** | form/JSON binding onto case classes | explicit mapping shields it; `Json.reads` on full model exposes it | JSON |

★ The two that bite most in modern bug bounty: **Node ORMs** (devs pass
`req.body` straight into `create`/`update` with no field list) and **Spring** (any
command-object controller + Spring4Shell for the RCE tail).

---

## Root cause — in one paragraph

A framework's binder performs a **name-keyed, bulk write** of untrusted input onto a
privileged object, and the application relies on the *client* (the form it rendered)
to limit which fields are sent — a control the client cannot enforce. The fix is an
explicit server-side allow-list of bindable fields per action (strong params, view
models/DTOs, `fields:[...]`, `$fillable`) **plus** property-level authorization for
sensitive fields (only an admin may set `role`). Deny-lists (`$guarded`,
`setDisallowedFields`) fail open as the model grows and are repeatedly bypassed
(Spring4Shell was a deny-list hole; see `04`).

---

## Where it hides (beyond obvious profile forms)

- **Registration / signup** — bind `role`/`is_staff`/`verified` at account creation.
- **Profile / settings update** — the canonical `isAdmin`/`email` case.
- **Any create/update API** — orders, carts, invoices, tickets, comments, webhooks.
- **Bulk / batch endpoints** — `PATCH /users` arrays; per-object field smuggling.
- **Admin import / CSV / JSON upload** — whole-object ingestion with no field filter.
- **GraphQL mutations** — input objects bound onto models (see `../graphql`).
- **Internal→external DTO reuse** — one class used for both the admin and user API;
  the user endpoint binds the admin-only fields.
- **State machines** — `status`/`state`/`stage` fields that gate workflow
  (order `paid`, KYC `approved`) bound directly (`../business-logic`).
