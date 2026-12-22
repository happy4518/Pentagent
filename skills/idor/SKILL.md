---
name: idor
description: >-
  Deep reference for finding and exploiting IDOR / Broken Object-Level
  Authorization (BOLA) and its function-level sibling (BFLA) in web apps and
  APIs during authorized testing. Covers every variant (direct object
  reference, object-level BOLA, function-level BFLA, horizontal vs vertical
  privilege escalation, read/write/delete, blind & write-only IDOR,
  second-order, mass-assignment-adjacent / BOPLA, cross-tenant isolation
  breaks), every place an object reference appears (numeric IDs, UUID/GUID,
  hashes, base64/hex/url-encoded IDs, hashids/sqids, MongoDB ObjectIds,
  composite keys, filenames/signed URLs, GraphQL node/global IDs, JWT claims,
  slugs, timestamps), a catalog of 70+ techniques, ID discovery & enumeration,
  access-control & verb-tampering bypasses (HPP, array/JSON wrapping, method
  change, content-type switch, API downgrade, X-Original-URL, header role
  spoofing), exploitation & impact (PII, ATO, financial, cross-tenant,
  privesc), a copy-paste request/decoder library, and the two-account
  methodology with Burp Autorize / Auth Analyzer / AutoRepeater. Use for IDOR
  hunting, ID decoding/prediction, access-control bypass, triage, and writeups
  on in-scope / lab / CTF targets.
---

# IDOR / Broken Object-Level Authorization (BOLA)

IDOR is an access-control bug: the application takes a user-supplied reference to an
object (an ID, filename, key, claim) and returns or mutates that object **without
checking whether the current user is allowed to touch it**. The bug is always the same
shape: **authentication passed, but per-object authorization was never enforced.** In
API terms this is **BOLA** (OWASP API1:2023) — the #1 API risk. Its function-level
cousin, where you reach an endpoint you shouldn't call at all, is **BFLA** (API5:2023).
Finding it is 10% payloads and 90% noticing *which value in the request names the object
and whether the server re-checks ownership when you change it*.

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). IDOR touches *other people's* data by definition — prove it
> with **your own two test accounts**, read/modify only your own second account's
> objects, stop at the minimum needed to demonstrate the boundary break, and never
> enumerate or exfiltrate real users' records to "prove" scale.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find object-level (**BOLA**) or function-level (**BFLA**) access-control bugs,
- recognize **what kind of reference** names the object and how to tamper with it
  (numeric, UUID, hash, base64, hashid, GraphQL global ID, JWT claim, filename),
- **source or predict valid IDs** belonging to another account,
- bypass an authorization check with **verb tampering, HPP, array/JSON wrapping,
  content-type switch, API downgrade, or header spoofing**,
- confirm a **blind / write-only / second-order** IDOR you can't see directly,
- escalate a single swapped ID into **PII disclosure, account takeover, financial
  impact, cross-tenant compromise, or privilege escalation** for a report.

## The one mental model — two accounts

```
Account A (attacker)  ── authenticated ──►  request for OBJECT that belongs to B
Account B (victim)        the only test:    does the server return / mutate B's object?

  ┌ capture A's request to A's own object        (baseline — learn the shape)
  ├ note every value that NAMES the object        (id, uuid, file, key, claim, slug)
  ├ substitute B's object reference               (swap / decode+edit / predict)
  ├ keep A's session (cookie / token) unchanged    ◄── this is the whole test
  └ compare: 200 + B's data  →  IDOR.   403/404/own-data  →  enforced.
```

Everything else — encodings, verb tricks, HPP — is just *how* you substitute B's
reference when the naïve swap is blocked. The question never changes: **A's credentials,
B's object — did it work?** Always keep a **second, equally-privileged account** so
"B's object" is real and you never touch a stranger's data
([PortSwigger](https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/access-controls/horizontal-access-controls)).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | BOLA vs BFLA, horizontal/vertical, read/write/delete, blind/write-only, second-order, mass-assignment/BOPLA, tenant-isolation breaks — how each works and how to detect |
| `references/02-identifying-object-references.md` | Every form an object reference takes (numeric, UUID v1/v4, hashes, base64/hex, hashids/sqids, ObjectId, composite, filename/signed-URL, GraphQL global ID, JWT claim, slug, timestamp) + how to abuse each |
| `references/03-techniques-catalog.md` | **The enumerated 70+ technique catalog** — the core of this skill |
| `references/04-id-discovery-and-enumeration.md` | Sourcing/predicting/decoding valid IDs: other endpoints, search, exports, errors, share links, GraphQL introspection, wordlists/sequences |
| `references/05-access-control-bypass.md` | Verb tampering, HPP, array/JSON wrapping, ID placement, content-type, API downgrade, trailing chars, `X-Original-URL`/`X-Rewrite-URL`, header role/tenant spoofing, forced browsing |
| `references/06-exploitation-and-impact.md` | PII, ATO (reset/email/role), financial, horizontal+vertical privesc, cross-tenant — plus the two-account reporting checklist |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste request patterns + decoders (base64/hex/hashids/UUIDv1/ObjectId/JWT) |
| `references/08-methodology-and-tools.md` | The two-account / low-vs-high-priv workflow + Burp Autorize, Auth Analyzer, AutoRepeater, Authz, token swapping, match/replace, logging |

## Fast triage decision tree

1. **Does the request name an object?** Look at every request for a value that
   identifies a record: path segment, query param, body field, header, cookie, JWT
   claim, GraphQL `id`, filename. If something names an object → candidate.
   (See `02-identifying-object-references.md`.)
2. **Can I get a *second* valid reference?** From your account B, or sourced/decoded/
   predicted (`04-id-discovery-and-enumeration.md`). No valid other-user reference =
   no clean test.
3. **Swap it, keep A's session.** Replace A's reference with B's; send with **A's**
   cookie/token unchanged.
   - 200 + **B's data / B's object changed** → **BOLA/IDOR** (read or write).
   - 403 / 404 / "not found" / only A's own data → enforced *for that shape*.
   - Can't see the result (delete, async, export) → **blind** — confirm from B's
     session (`01` blind/second-order).
4. **Blocked? Change the shape, not the session.** Verb tamper, HPP, wrap `[id]`,
   move the ID to another location, switch content-type, downgrade API version, spoof a
   role/tenant header (`05-access-control-bypass.md`). Re-test step 3.
5. **Got it? Escalate + prove safely.** Pick the highest impact
   (`06-exploitation-and-impact.md`) and document with two-account evidence.

## Core principles that save requests

- **Always test with two accounts.** A swap that returns data could be *your own*
  object echoed back. Only "A's session returns **B's** object" proves the bug. Keep A
  and B equally privileged for horizontal, plus a low-priv and high-priv account for
  vertical/BFLA.
- **Baseline your own object first.** Learn the exact 200 response shape for A's own
  record, so you instantly recognize B's data (different name/email/balance) versus a
  decoy 200.
- **Encoding/obfuscation is not authorization.** A base64, hashid, UUID, or hash only
  slows *enumeration*; if the server doesn't check ownership, decode→swap→re-encode and
  it still falls ([OWASP IDOR Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)).
- **Write/delete/blind ≠ unexploitable.** If you can't read the response, confirm the
  mutation from B's session or a second read endpoint (`01`).
- **The ID is often not where you first look.** It can ride in a header, a JWT `sub`, a
  signed-URL path, a nested JSON object, a second step of a workflow, or a stored export
  job (second-order) (`04`, `05`).
- **99/100 endpoints enforcing it still loses.** One forgotten resolver, one new `/v1`
  left up, one `PUT` where only `GET` was guarded — that's the bug. Test *every* verb and
  *every* object-bearing endpoint, not just the obvious one
  ([OWASP BFLA](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/)).

## Impact ladder (what to aim for in a report)

`swap one ID → read B's record` (PII/info disclosure) → **read sensitive object**
(invoice/message/document, financial data) → **write/modify B's object** (change B's
email/profile/order) → **delete B's object** → **mass-assign a privileged field**
(`role=admin`, `ownerId`, `isAdmin`) → **account takeover** (reset B's creds / change
B's email / seize B's 2FA) → **cross-tenant** read/write (ignore `tenant_id`/`org_id`) →
**vertical privesc / BFLA** (reach admin function, create admin invite) → tenant-wide or
platform compromise. Always report the **highest demonstrated** rung with two-account
proof.

> Keep every demonstration on your own test accounts. Swap only between **A** and **B**
> that you control; never read, change, or delete a real user's object to show severity —
> describe the enumerable range instead of walking it.
