---
name: oauth-saml
description: >-
  Deep reference for finding and exploiting flaws in federated identity and
  single sign-on (SSO) during authorized testing: OAuth 2.0 / 2.1, OpenID
  Connect (OIDC), and SAML 2.0. Covers every grant/flow (authorization code,
  code+PKCE, implicit, hybrid, client credentials, device code, ROPC, token
  exchange) and every attackable parameter (redirect_uri, state, scope,
  response_type, response_mode, nonce, code_challenge, prompt, request/request_uri,
  jku, kid). OAuth attacks: redirect_uri bypasses (subdomain/path/regex/@-confusion/
  open-redirect/extra-param/encoding), authorization-code leakage & injection,
  CSRF via missing/weak state, implicit-token leakage, mix-up, code/token
  substitution & replay, scope escalation, prompt/response_mode abuse, PKCE
  downgrade, refresh-token abuse, device-code phishing. OIDC: id_token validation
  flaws, nonce missing/reuse, alg confusion & alg:none (→../jwt), JWKS/jku/
  request_uri SSRF, aud/iss/azp spoofing, dynamic-client-registration abuse. SAML:
  XML Signature Wrapping (XSW1-8), signature exclusion/stripping, algorithm/key
  confusion, XML-comment (canonicalization) injection, XXE (→../xxe), unsigned-
  assertion acceptance, recipient/audience/NotOnOrAfter/InResponseTo validation,
  replay, IdP-initiated abuse. Plus account-takeover chains (unverified-email
  linking, pre-account-takeover, provider confusion), a 70+ technique catalog,
  payload libraries, Burp/SAML-Raider/EsPReSSO tooling, and impact escalation
  with a reporting checklist. Use for SSO/OAuth/OIDC/SAML hunting, PoC crafting,
  signature-validation bypass, ATO chaining, triage, and writeups on in-scope /
  lab / CTF targets.
---

# OAuth 2.0 / OIDC / SAML / SSO

Federated identity lets one party (an **authorization server** / **identity provider**)
vouch for a user to another (a **client** / **relying party** / **service provider**).
Almost every bug here is the same shape: **the party that consumes an assertion or token
trusts it without fully validating who it was issued to, who issued it, and that it was
not altered or replayed.** Mastering it is 20% payloads and 80% understanding *which
redirect/parameter the attacker controls, which signature or binding is actually checked,
and whose identity the token ends up asserting.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, a lab, a CTF, or
> your **own** registered OAuth client / test IdP). SSO bugs lead straight to account
> takeover — use your own test accounts and your own IdP/collaborator host, never a real
> victim's, and keep PoCs to the minimum that proves the flaw.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find OAuth `redirect_uri` flaws, code/token leakage, missing-`state` CSRF, mix-up, scope
  escalation, PKCE downgrade, or device-code phishing,
- break **OIDC** `id_token` validation — `alg` confusion / `none`, `jku`/JWKS/`request_uri`
  SSRF, missing `nonce`, `aud`/`iss`/`azp` spoofing, dynamic-registration abuse,
- bypass **SAML** signature validation — XSW, signature exclusion, comment injection, key
  confusion — or abuse recipient/audience/replay/IdP-initiated handling,
- chain any of the above into **account takeover** (unverified-email linking, pre-ATO,
  provider confusion, code theft → ATO),
- pick the right tool (Burp + extensions, SAML Raider, EsPReSSO, JWT Editor) and write it up.

## The one mental model

```
RESOURCE OWNER (user) ── authenticates at ──► AUTHZ SERVER / IdP
      ▲                                            │  issues: code / token / SAML assertion
      │ user-agent redirects carry the artifact    │  (signed? bound to client? to nonce?)
      ▼                                            ▼
   CLIENT / RELYING PARTY / SERVICE PROVIDER ◄── artifact returned via redirect_uri / ACS
        validates: issuer · audience · signature · redirect/recipient · state/nonce · freshness
        then: "this artifact = this identity"  → logs the user in / links the account
```

Your job at each hop: *what does the attacker control, and what does the consumer fail to
check?* Three leverage points recur — **(1)** where the artifact is delivered
(`redirect_uri` / SAML `Recipient`/ACS), **(2)** the integrity of the artifact (OAuth state
binding, OIDC signature + `nonce`/`aud`/`iss`, SAML XML signature), and **(3)** how the
consumer maps the artifact to an account (email trust, identity linking). **Delivery +
integrity + identity-mapping is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-oauth-fundamentals.md` | Actors, every grant/flow, endpoints, token types, and the attack-relevant parameters (`redirect_uri`, `state`, `scope`, `response_type`, `response_mode`, `nonce`, `code_challenge`, `prompt`) |
| `references/02-oauth-attacks.md` | The OAuth attack playbook: `redirect_uri` manipulation, code leakage & injection, state/CSRF, implicit leakage, mix-up, substitution/replay, scope, `prompt`/`response_mode`, PKCE downgrade, refresh tokens, device code |
| `references/03-techniques-catalog.md` | **The enumerated 70+ technique catalog (OAuth + OIDC + SAML)** — the core of this skill |
| `references/04-openid-connect.md` | OIDC on top of OAuth: `id_token` validation, `nonce`, `alg` confusion/`none` (→`../jwt`), `jku`/JWKS/`request_uri` SSRF, `aud`/`iss`/`azp`, claim spoofing, dynamic-client-registration abuse |
| `references/05-saml.md` | SAML flow, XSW1-8, signature exclusion, algorithm/key confusion, comment/canonicalization injection, XXE (→`../xxe`), unsigned assertions, recipient/audience/time/InResponseTo validation, replay, IdP-initiated |
| `references/06-account-takeover-chains.md` | Unverified-email linking, pre-account-takeover, login-with-provider → victim linking, code-theft → ATO, email collision, provider confusion |
| `references/07-exploitation-and-impact.md` | Full ATO chains end-to-end + severity + reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste: `redirect_uri` test list, state/nonce tests, XSW templates, SAML/OIDC payloads |
| `references/09-methodology-and-tools.md` | End-to-end workflow + Burp, SAML Raider, EsPReSSO, JWT Editor (→`../jwt`), oauth-testing recipes |

> The **JWT signature attacks** (`alg:none`, HS/RS confusion, `kid` injection, `jwk`/`jku`
> header smuggling) that power OIDC `id_token` and bearer-JWT forgery live in the adjacent
> **`../jwt`** skill. This skill references them where OIDC uses them; it does not duplicate
> the token-cracking mechanics.

## Fast triage decision tree

1. **Which protocol?** Response/redirect carries `code=`/`access_token=`/`id_token=` and an
   `authorize` endpoint → **OAuth/OIDC**. A base64 `SAMLResponse`/`SAMLRequest` POST to an
   ACS URL, or XML with `<saml:Assertion>` → **SAML**. A JWT in a header/cookie with no
   browser redirect → mostly `../jwt`.
2. **OAuth/OIDC — map the request.** Capture the `/authorize` call and note every param you
   control: `redirect_uri`, `state`, `scope`, `response_type`, `response_mode`, `nonce`,
   `code_challenge`, `prompt`, `request`/`request_uri`, `client_id`. Each is a lever (`01`/`02`).
3. **Attack delivery first.** Can you bend `redirect_uri` to a host/path you control (or an
   open redirect on an allowed host)? → code/token theft (`02` §redirect, `03` §A). Is
   `state` missing/static/unverified? → login CSRF / forced linking (`03` §C).
4. **Then integrity.** OIDC: is the `id_token` signature, `nonce`, `aud`, `iss` actually
   checked? Try `alg:none`/confusion, `jku`/`kid` swaps (`04`, `../jwt`). SAML: is the
   signature present, over the *assertion*, by the *right key*? Try exclusion, XSW, key
   confusion, comment injection (`05`, `03` §F).
5. **Then identity-mapping.** Does the client link/log-in by **email** without checking
   `email_verified`? Can you register an account to pre-seize a victim's email, or link your
   provider identity to their account? → ATO (`06`).
6. **Minimal confirm → weaponize → escalate** to account takeover; report the highest rung
   with a safe PoC (`07`).

## Core principles that save requests

- **Read the whole `/authorize` → callback round-trip** in proxy history before touching
  anything. The bug is usually a parameter the client echoes or a check it skips, visible
  on the first capture.
- **Delivery beats cryptography.** You rarely need to break a signature if you can make the
  signed artifact land on *your* `redirect_uri`/ACS, or replay it. Try delivery bugs first.
- **A missing check is the bug.** Most SSO findings are an *absent* validation (no `state`,
  no `nonce`, no signature, no `email_verified`, no `aud`), not a clever payload. Enumerate
  what *should* be checked and test each one's absence.
- **Confirm which key/binding is enforced before forging.** Strip the signature first
  (does it still log you in?), then try confusion, then full XSW — cheapest to most costly.
- **Two accounts, one email.** Most ATO chains need your attacker account and a victim
  account (both yours in testing) that collide on an identifier the client trusts.
- **Blind SSRF counts.** `jku`/`request_uri`/SAML metadata/dynamic-registration fields that
  fetch a URL are SSRF primitives even when no token is forged — route to a collaborator.

## Impact ladder (what to aim for in a report)

`parameter reflected / signature not checked` → **leak one victim's code/token/assertion**
→ **impersonate / log in as the victim** (full session) → **account takeover** (change
email/password, bind attacker 2FA/OAuth identity) → **pre-account-takeover** (seize an
account before the victim registers) → if the identity is **admin/tenant-scoped** or the
IdP is shared across many RPs: **cross-application / cross-tenant compromise**. SSRF via
`jku`/`request_uri`/metadata can branch to **internal service access / cloud metadata**.
Always state the *highest demonstrated* rung.

> Keep every demonstration on your own test accounts and your own IdP/collaborator host.
> Don't replay a real user's assertion, don't link to a real user's account, and prefer a
> benign marker (log in as your *own* second test user) over touching anyone else's data.
