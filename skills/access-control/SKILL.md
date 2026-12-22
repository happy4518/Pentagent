---
name: access-control
description: >-
  Deep reference for finding and exploiting Broken Access Control and privilege
  escalation in web apps and APIs during authorized testing. Covers every
  variant (vertical vs horizontal privilege escalation, missing/broken
  function-level authorization (BFLA), forced browsing to unprotected
  functionality, parameter/cookie/header/referer-controlled roles,
  context-dependent & multi-step/state-machine flaws, platform-level
  misconfig), every surface (admin panels, hidden & unlinked endpoints, API
  functions and old versions, role/privilege-controlling params, UI-hidden-but-
  reachable actions, static/secondary resources, JS-revealed routes,
  actuator/swagger/.git/debug), a catalog of 80+ distinct techniques, URL &
  parameter tampering, the full 401/403-bypass ladder (X-Original-URL /
  X-Rewrite-URL, X-Forwarded-For/-Host, X-Custom-IP-Authorization, path
  normalization: case, //, /./, /..;/, %2e, %2f, %252f, matrix params,
  trailing slash, %09/%20/#, verb tampering, protocol/version downgrade),
  privilege escalation (mass assignment of role/group/flags, horizontal→vertical
  pivots, multi-tenant/org-boundary breaks, approval/workflow step-skip, GraphQL
  field-level authz, import/impersonation features), exploitation & impact
  (admin takeover, cross-tenant data, destructive privileged actions), a
  copy-paste payload/header library, and the two-account + role-matrix
  methodology with Burp Autorize / AuthMatrix / Auth Analyzer and forced-browse
  tooling (ffuf, feroxbuster). The function-level / privilege sibling of the
  `idor` skill — see `../idor` for object-level (BOLA) ID swapping. Use for
  access-control hunting, privilege escalation, 403 bypass, triage, and
  writeups on in-scope / lab / CTF targets.
---

# Broken Access Control & Privilege Escalation

Access control is how an app decides **who may do what**. It sits on two legs:
*authentication* (who are you) and then **authorization** (are you allowed to perform
*this action* on *this resource*). Broken access control is the failure of the second
leg — and it is **#1 on the OWASP Top 10 (A01:2021)**
([OWASP](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)). The bug is always
the same shape: **authentication passed, but the server did not enforce that this
identity is permitted to reach this function or object.**

Access control splits into three enforcement questions, and this skill owns two of them:

- **Function-level** — *may you call this endpoint / use this feature at all?* Failures
  here are **vertical privilege escalation** and **missing function-level authorization
  (BFLA, OWASP API5:2023)**. **This skill's core.**
- **Object/record-level** — *may you touch this specific object?* Failures are
  **IDOR / BOLA**. Covered in depth by the **`../idor`** skill; this skill references it
  rather than duplicating ID-swapping mechanics.
- **Property/field-level** — *may you read/write this field?* **BOPLA / mass assignment
  / excessive data exposure.** Covered here under privilege escalation (`06`) and
  cross-referenced to `../idor` where it overlaps object-level.

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Access-control testing crosses trust boundaries by definition —
> prove it with **your own low-priv and high-priv test accounts**, act only on your own
> objects/second account, stop at the minimum needed to demonstrate the boundary break,
> and never reach a real user's or tenant's data to "prove" severity.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find **vertical** privilege escalation (reach admin/staff-only functions),
- find **missing function-level authorization (BFLA)** on API endpoints,
- **force-browse** to unprotected/unlinked/hidden privileged functionality,
- flip a **role/privilege via a parameter, cookie, header, or Referer**,
- bypass a **401/403** on a privileged URL (routing header, verb, path normalization),
- **mass-assign** a privileged field (`role`, `isAdmin`, `groupId`, tenant/org id),
- skip a step in a **multi-step / approval / workflow** that only guards early steps,
- break a **multi-tenant / org boundary**,
- find **platform-level** exposures (Spring actuator, Swagger, `.git`, debug consoles),
- escalate any of the above into **admin takeover / cross-tenant / destructive** impact.

For *object-level* bugs (swap `?id=123` to read user 124's invoice; decode a UUID/hashid
and re-encode it), go to **`../idor`** — that is its whole subject. Use *this* skill when
the question is **"can I reach a function or privilege I shouldn't have,"** not "can I
reach another instance of my own object type."

## The one mental model — the role matrix

```
                 function / endpoint / action  →  does the server CHECK my role here?
 anonymous   ─┐
 low-priv  A  ─┤   for EVERY action, send it as EACH identity, holding the action fixed:
 low-priv  B  ─┤     • anonymous (no cookie/token)
 high-priv X  ─┘     • a low-priv user you control
                     • (compare against) a legitimately high-priv user you control

   low-priv session  +  privileged action  →  200 / action performed   =  BROKEN AC
                                             →  403 / 401 / redirect     =  enforced
```

You are filling in a grid of **(identity × action)**. The only cell that proves a bug is
**"an identity that should be denied got the action."** Everything else in this skill —
forced browsing, verb tricks, header spoofing, path normalization, mass assignment — is
just *how you deliver a privileged action as an under-privileged identity when the naïve
attempt is blocked.* Keep the **low-priv session fixed**; only the request's shape
changes ([PortSwigger](https://portswigger.net/web-security/access-control)).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Vertical vs horizontal, BFLA vs BOLA(→idor), missing function-level AC, forced browsing, context-dependent / multi-step, referer-based, platform-level — how each works and how to detect |
| `references/02-detection-surfaces.md` | Where to look: admin panels & hidden endpoints, API functions & old versions, role/privilege params, UI-hidden-but-reachable actions, static/secondary resources, JS-revealed routes |
| `references/03-techniques-catalog.md` | **The enumerated 80+ technique catalog** — the core of this skill |
| `references/04-url-and-parameter-based.md` | Forced browsing to privileged URLs, parameter/cookie-based AC (`role=admin`, `isAdmin=true`, `?debug`/`?admin`), hidden/forgeable params, verb tampering, path manipulation, parameter pollution |
| `references/05-header-and-403-bypass.md` | The full 401/403→200 ladder: `X-Original-URL`/`X-Rewrite-URL`, `X-Forwarded-*`, `X-Custom-IP-Authorization`, path normalization (`/Admin`, `//admin`, `/./admin`, `/admin%2f`, `/admin..;/`, `/admin%09`, matrix params, double-encoding), protocol/version, Referer allowlist |
| `references/06-privilege-escalation.md` | Mass assignment of role/group/flags, horizontal→vertical pivots, multi-tenant/org-boundary, approval/workflow step-skip, GraphQL/field-level, import/impersonation; cross-refs `../idor` for ID swapping |
| `references/07-exploitation-and-impact.md` | Admin takeover, cross-tenant data, destructive privileged actions, severity, and the reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | 403-bypass payload list, header set, forced-browse wordlist pointers, role/param name lists, copy-paste requests |
| `references/09-methodology-and-tools.md` | Two-account & role-matrix workflow + Burp Autorize / AuthMatrix / Auth Analyzer / AutoRepeater, forced browsing (ffuf, feroxbuster), wordlists |

## Fast triage decision tree

1. **Is this a function or an object?**
   - "Reach a feature/endpoint I shouldn't use at all" (admin page, `/api/admin/*`,
     delete-user, export-all) → **function-level**, continue here.
   - "Reach another instance of my own object type" (another user's invoice via an id) →
     **object-level**, go to **`../idor`**.
2. **Baseline as the privileged identity.** If you have a high-priv account, capture the
   exact privileged request/response first — you now know the target shape and can
   recognize success instantly.
3. **Replay as the under-privileged identity**, session unchanged (anonymous or low-priv).
   - 200 / action performed → **broken AC**. Confirm it actually happened (not a decoy).
   - 403/401/redirect/empty → enforced *for that exact shape* → go to step 4.
4. **Change the shape, not the identity.** Climb the ladder: forced-browse variants (`04`)
   → verb tamper (`04`/`05`) → parameter/role injection (`04`) → routing-header override
   (`05`) → path normalization (`05`) → identity/IP/Referer header spoof (`05`). Re-run
   step 3 after each rung.
5. **No single-request win? Look sideways.** Mass-assign a privileged field, skip a
   workflow step, break a tenant boundary, or pivot horizontal→vertical (`06`).
6. **Got it? Escalate + prove safely.** Pick the highest impact (`07`) and document with
   identity-matrix evidence (which identity, which request, which response).

## Core principles that save requests

- **Test every endpoint as every identity.** 99/100 endpoints enforcing authz still loses
  if one forgotten resolver, one old `/v1`, or one unlinked admin route doesn't
  ([OWASP API5](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)).
  The bug is the *one* that was missed, so coverage beats cleverness.
- **Obscurity is not authorization.** A guessable admin URL, a hidden form field, a
  client-side `if(user.isAdmin)` that only *hides* a button — none of these are access
  control. If the server doesn't re-check on the request, it falls
  ([PortSwigger](https://portswigger.net/web-security/access-control)).
- **The client is the attacker.** Anything the client sends — parameter, cookie, header,
  Referer, JWT claim, hidden field — is attacker-controlled. If the role lives there, flip
  it. Trust must be re-derived server-side from the session, never read back from the
  request.
- **Two components disagreeing = your bypass.** A gateway/WAF authz filter vs the app
  router; a validator vs the ORM; a per-request middleware vs a per-resolver check. Find
  the disagreement and put the privileged action on the side that isn't checked (`05`).
- **Read ≠ write ≠ delete.** Guards are applied unevenly across verbs and steps. A guarded
  `GET` says nothing about `POST`/`PUT`/`DELETE`/`PATCH` on the same path (`04` §verb).
- **UI-hidden still runs.** A greyed-out/absent button is a front-end decision; the
  endpoint behind it usually still accepts your request (`02`).
- **Enumerate the surface, don't guess it.** Pull routes from JS bundles, Swagger/OpenAPI,
  `robots.txt`, sitemaps, and old API versions before you brute-force (`02`).

## Impact ladder (what to aim for in a report)

`reach a low-value gated page` → **read privileged data** (admin list, other users'
records, config) → **call a privileged function** (create user, change another's role,
read secrets) → **mass-assign yourself a privileged field** (`role=admin`, `isAdmin=true`)
→ **ADMIN / STAFF TAKEOVER** (self-provision admin, seize an admin account) →
**cross-tenant** read/write (ignore `org_id`/`tenant_id`) → **destructive privileged
actions** (delete users/data, disable security, mass export) → **platform compromise**
(actuator→RCE, `.git`→source+secrets, impersonation→any account). Always report the
**highest demonstrated** rung with identity-matrix evidence.

> Keep every demonstration on your own accounts and tenants. Self-provision privilege only
> on an account you control; never seize a real admin, read another tenant's data, or run
> a destructive privileged action against live data to "prove" it — describe the reachable
> blast radius instead of exercising it.
