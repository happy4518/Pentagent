# Types & Variants

IDOR is one failure — **missing per-object authorization** — wearing many names.
Classify what you have before you weaponize it: the variant decides how you *confirm*
it (direct read vs blind vs second-order) and how you *score* it (horizontal vs
vertical, read vs write vs delete, single-tenant vs cross-tenant).

The umbrella taxonomy: OWASP files this under **A01 Broken Access Control** (web) and
splits the API view into **BOLA** (object level, API1), **BFLA** (function level, API5),
and **BOPLA** (object *property* level / mass assignment, API3)
([OWASP API Top 10 2023](https://owasp.org/API-Security/editions/2023/en/)).

---

## 1. Direct object reference (classic IDOR)

The application exposes a direct handle to a back-end object and trusts it. Two
PortSwigger archetypes ([ref](https://portswigger.net/web-security/access-control/idor)):

- **Database object:** `GET /customer_account?customer_number=132355` — the number is a
  row index; changing it returns another customer.
- **Static file:** `GET /static/12144.txt` — transcripts/invoices written to disk with
  incrementing names; change the filename for someone else's file.

The user *may* call the endpoint; the violation is swapping the object reference. That
makes "direct object reference" a special case of **BOLA**.

## 2. BOLA — Broken Object-Level Authorization (API1:2023)

The API view of IDOR. *"The user has access to the endpoint; the violation occurs when
the object ID is changed"* ([OWASP API1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)).
IDs live in the path, query, headers, or body and may be ints, UUIDs, or strings.
Canonical scenario: `GET /shops/{shopName}/revenue_data.json` — grab shop names from
another endpoint, script the substitution, harvest thousands of stores' sales.

## 3. BFLA — Broken Function-Level Authorization (API5:2023)

Not "which object" but "which *function*." The attacker *should not reach the endpoint
at all* ([OWASP API5](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)).
Two moves:
- **Hit an admin/privileged endpoint as a normal user** — `GET /api/admin/v1/users/all`
  returns every user because there's no function-level check; attacker simply *guessed
  the path*.
- **Change the method to reach a privileged action** — the app only calls
  `GET /api/invites/{guid}`, but `POST /api/invites/new {"email":...,"role":"admin"}`
  is unguarded, minting an admin invite.
> ⚑ OWASP's warning: *"Don't assume an endpoint is regular or administrative based on
> the URL path."* `/api/users/export_all` may have no check even though it isn't under
> `/admin`. This is **vertical** escalation by definition.

## 4. BOPLA / mass-assignment-adjacent (API3:2023)

Object **property**-level: the server lets you read or write object *fields* you
shouldn't. The write side is **mass assignment** — the request body auto-binds to model
attributes, so adding `"role":"admin"` / `"isAdmin":true` / `"ownerId":<you>` sets
properties only a privileged user should set
([OWASP WSTG Mass Assignment](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/20-Testing_for_Mass_Assignment)).
It rides *alongside* IDOR: an IDOR gets you to B's object; mass assignment changes a
field on it that flips ownership or role (full detail in `06` §3, catalog §G).

## 5. The access vector: horizontal / vertical / context-dependent

Three access-control axes ([PortSwigger access control](https://portswigger.net/web-security/access-control)):

- **Horizontal** — reach a *same-type* resource of another user at the same privilege:
  `myaccount?id=123` → `?id=124`. The pure IDOR case.
- **Vertical** — reach *higher-privilege* functionality/data: a normal user hitting an
  admin function (= BFLA), or mass-assigning `role=admin`.
- **Horizontal → vertical** — swap to a *more-privileged* user's object
  (`?id=456` where 456 is an admin), then use that account's exposed password/reset to
  climb. A horizontal IDOR onto an admin becomes vertical.
- **Context-dependent** — the object is only off-limits at a certain state (edit a cart
  after payment, resubmit a completed step). Overlaps with multi-step bypass (§8).

## 6. Read vs write vs delete (the operation axis)

The HTTP method/operation sets both severity and how you confirm it:

| Operation | Typical method | Confirm by | Severity driver |
|---|---|---|---|
| **Read** | `GET` | B's data visibly in A's response | PII/secret disclosure |
| **Write/modify** | `PUT` / `PATCH` / `POST` | re-read B's object (from B or a read endpoint) shows your change | integrity, ATO |
| **Delete** | `DELETE` / `POST …/delete` | B's object is gone (B's session / 404) | availability, destruction |
| **Create-as** | `POST` | object created owned by/attributed to B | impersonation, spoofed records |

⚑ A read check and a write check are **separate code paths**. Apps routinely guard
`GET /order/{id}` but forget `PUT /order/{id}` — always test each verb independently
(`05` §1).

## 7. Blind / write-only IDOR

You can trigger the action but **can't see the result** in the response — delete,
status change, async job, a `204 No Content`, or a write whose read path *is* guarded.
Don't discard it: confirm the side effect out-of-band.

- **Confirm from B's session:** perform the blind write as A against B's object, then
  log in as B (or hit a second read endpoint) and observe the change/deletion.
- **Confirm via a second channel:** notification, email, audit log, export, webhook
  that reflects the mutation.
- **Oracle the response envelope:** even with no body, differing status/length/timing
  between "valid other object" and "nonexistent object" can prove the write landed.

Blind write IDOR is frequently **higher** impact than a read IDOR (you're changing
B's data), so the invisibility is not a downgrade — it's a confirmation problem.

## 8. Second-order IDOR

The object reference is **stored in step 1 and acted on in step 2**, and the check
only (if ever) runs in step 1. The classic is a **scheduled export / report job**: you
create a schedule that stores *your* user ID (or a target object ID) in metadata; when
the job later runs it reads that ID back and generates the export **without re-checking
access** ([Intigriti advanced IDOR](https://www.intigriti.com/blog/news/idor-a-complete-guide-to-exploiting-advanced-idor-vulnerabilities)).
Variants: async webhooks, notification fan-out, "share" links generated server-side,
import/merge jobs, PDF/CSV generators. Point step 1 at a second account's data; harvest
in step 2. Also called **stored IDOR**.

## 9. Cross-tenant isolation break (multi-tenant BOLA)

The sharpest-scoring IDOR in SaaS. The app correctly checks `user_id` *within* a tenant
but forgets the **tenant/org boundary**: an object reference (or a missing/ignored
`tenant_id` / `org_id` / `space` field) lets a user in Org X read or write Org Y's data
([Steedos cross-tenant report](https://hackmd.io/@hieuPenguinnn/steedos-platform-reports-cross-tenant-idor)).
Test with two accounts in **separate organizations**, not two users in one org — the
org boundary is the code path developers forget. Impact is tenant-wide, often critical.

## 10. GraphQL object-level authz failure

GraphQL concentrates many objects behind one `POST /graphql`. If a resolver (e.g.
`node(id:)`, `user(id:)`, a mutation like `deleteReports(reportKeys:[...])`) trusts the
ID without an ownership check, it's BOLA
([OWASP API1 GraphQL scenario](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/);
[Escape GraphQL IDOR](https://escape.tech/blog/idor-in-graphql)). Aliases/batching let
one request hit the weak resolver hundreds of times, amplifying a single missed check
([Checkmarx batching](https://checkmarx.com/blog/didnt-notice-your-rate-limiting-graphql-batching-attack/)).
Detail in `02` (global IDs) and catalog §D10.

---

## Quick classifier

```
Can you change who the object belongs to?        → IDOR/BOLA (object level)
Can you reach a function you shouldn't call?      → BFLA (function level, vertical)
Can you set a field you shouldn't (role/owner)?   → BOPLA / mass assignment
Same-privilege other user?  horizontal.  Higher-privilege? vertical.
See the result?  direct.   Can't?  blind.   Stored then used later?  second-order.
Crosses an org/tenant boundary?  cross-tenant (score it high).
```
