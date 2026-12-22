---
name: mass-assignment
description: >-
  Deep reference for finding and exploiting mass assignment / autobinding /
  over-posting (OWASP API3:2023 Broken Object Property Level Authorization) in
  web apps and APIs during authorized testing. Covers every variant across
  frameworks (Rails strong-params, Spring DataBinder + Spring4Shell, Django
  ModelForm, Laravel $fillable/$guarded, ASP.NET MVC model binding, Node
  Mongoose/Sequelize/TypeORM, Grails, Struts), how to discover hidden bindable
  fields (response diffing, Swagger/JS review, field guessing), a catalog of
  50+ techniques, JSON/form/nested/array/dotted payload shapes, WAF &
  validation-bypass, privesc/ATO/price-tampering/flag-flip/object-takeover
  impact, Spring4Shell RCE path, param-discovery tooling (Arjun, Param Miner,
  x8, Autorize), and reporting. Use for mass-assignment hunting, bindable-field
  discovery, payload crafting, triage, and writeups on in-scope / lab / CTF
  targets.
---

# Mass Assignment / Autobinding / Over-posting

Mass assignment is the execution of an **unauthorized object-property write** by
supplying request parameters that the framework binds onto a server-side object the
caller was never meant to control. The bug is always the same shape: **a framework
auto-maps untrusted request keys onto model/DTO fields with no per-field
authorization — so a key the UI never shows (`isAdmin`, `role`, `user_id`,
`balance`, `verified`) gets bound and persisted.** Mastering it is 20% payloads and
80% *discovering which hidden field the binder will accept*.

OWASP tracks this as **API3:2023 Broken Object Property Level Authorization**
(BOPLA), which merges the 2019 risks *Mass Assignment* and *Excessive Data Exposure*
under one root cause: object **property**-level authorization failures — the write
side is mass assignment, the read side is excessive data exposure
([OWASP API3:2023](https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/)).

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find object properties the binder accepts but the UI never exposes,
- flip a privilege/role/verified/approved flag or tamper price/balance,
- take over an object by rebinding `user_id`/`owner_id`/`account_id`,
- reach ATO by rebinding `email`/`email_confirmed`/`password_reset`,
- defeat a `$fillable`/strong-params/allow-list via a framework-specific bypass,
- escalate Spring autobinding to **RCE** (Spring4Shell),
- craft the right wire shape (JSON vs form vs nested vs array vs dotted).

## The one mental model

```
REQUEST KEYS  →  [framework binder: params → object fields]
              →  [allow-list / deny-list check?  (often absent or bypassable)]
              →  OBJECT (ActiveRecord | Eloquent | JPA bean | Model | Mongoose doc | DTO)
              →  PERSIST / AUTHORIZE on object state
```

Your job: *which keys does the binder accept, and is any of them a field the caller
should not write?* A field absent from the HTML form is **not** absent from the
binder. The binder maps by **name**, so any name you can guess and the object
possesses is a candidate — authorization, not visibility, is what should stop you,
and that check is exactly what is missing. **The hidden field is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | The autobinding model, which frameworks do it, mass assignment vs over-posting vs autobinding, root cause |
| `references/02-finding-hidden-fields.md` | Discovering bindable fields: response/GET diffing, Swagger/JS/error mining, the field-name wordlist, wire-shape enumeration, GET→POST |
| `references/03-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/04-framework-specific.md` | Per-framework binding model, allow/deny-list bypass, payload shape (Rails, Spring+Spring4Shell, Django, Laravel, ASP.NET, Node ORMs, Grails) |
| `references/05-exploitation-and-impact.md` | Privesc, ATO, price/balance tampering, flag flips, object takeover, Spring4Shell RCE, reporting checklist |
| `references/06-payloads-and-cheatsheet.md` | Sensitive field-name library + every wire-shape variant, copy-paste |
| `references/07-methodology-and-tools.md` | End-to-end workflow + tooling (Arjun, Param Miner, x8, Autorize, response-diff), wide-scope |

## Fast triage decision tree

1. **Is there a binder?** Any endpoint that accepts an object (`PUT/PATCH/POST` with
   a JSON/form body that updates or creates a record) on Rails/Spring/Django/Laravel/
   ASP.NET/Node is a candidate. Framework fingerprint (`04`) narrows the payload shape.
2. **What fields does the object really have?** `GET` the same resource and diff its
   JSON against what the form submits (`02`). Every extra read-back field is a
   candidate write key. Add Swagger/GraphQL schema, JS models, and error-message
   leaks.
3. **Guess the sensitive ones** from the wordlist (`isAdmin`, `role`, `is_staff`,
   `verified`, `approved`, `active`, `balance`, `credit`, `price`, `owner_id`,
   `user_id`, `status`, `created_at`) in the object's own naming style.
4. **Pick the minimal injection** → add ONE extra key → confirm it bound (read it
   back) → then weaponize + escalate (`05`).

## Core principles that save requests

- **Confirm the write before claiming impact** — read the object back (`GET`) and
  prove the field changed; a 200 does not mean it bound.
- **Match the object's naming convention** — `is_admin` vs `isAdmin` vs `admin`;
  Rails snake_case, JS camelCase. Guess in the style the API already uses.
- **Shape matters** — a field the binder ignores as flat `role=admin` may bind as
  nested `user[role]=admin` / `{"user":{"role":"admin"}}` or dotted `user.role`
  (`06`).
- **Allow-lists are bypassable** — Laravel `$guarded=[]`, Rails `permit!`/nested
  permit gaps, Spring deny-list holes (`class.module.classLoader`) all reopen the
  door (`04`).
- **A benign field proves the binder; a sensitive field proves the bug** — bind a
  harmless unknown key first to confirm autobinding is live, then target the
  sensitive one.
- **IDOR-adjacent:** rebinding `owner_id`/`user_id` is object takeover; cross-check
  the `idor`/`access-control` skills for the authz model.

## Impact ladder (what to aim for in a report)

bind unknown field (PoC) → flip a low-value flag → **privilege escalation**
(`role=admin`/`isAdmin`/`is_staff`) → **account takeover** (rebind
`email`/`email_confirmed`, reset token, `password`) → **object takeover** (rebind
`owner_id`/`user_id` to seize another user's resource) → **financial** (set
`balance`/`credit`/`price`/`discount`) → **RCE** where autobinding reaches class
internals (Spring4Shell, `class.module.classLoader.*`). Always state the *highest
demonstrated* impact.

> Keep every write on your own test accounts/objects. Prove the property changed with
> a read-back, don't tamper with other users' real records, and prefer a reversible
> benign field for the live demo to a client. See `../access-control`, `../idor`,
> `../api-security` (API3), `../business-logic`, and `../el-ognl-injection`
> (Spring4Shell gadget detail) — reference them, don't duplicate.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha/parser-quirk · `★` high-signal.
