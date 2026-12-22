---
name: jwt
description: >-
  Deep reference for finding and exploiting JSON Web Token (JWT/JWS/JWE) flaws in
  web apps and APIs during authorized testing. Covers every attack class
  (signature-not-verified, alg:none, HS/RS key confusion, weak-secret brute
  force, psychic-signature CVE-2022-21449, null signature, blank password), every
  key-source header surface (kid path-traversal/SQLi/command-injection, jku
  attacker-JWKS + allowlist/SSRF bypass, embedded jwk, x5u/x5c/x5t cert
  injection), claim tampering (role/sub/user_id → ATO/privesc/IDOR, scope
  escalation, iss/aud/exp/nbf/iat/jti validation flaws, cross-service replay),
  JWE attacks (direct/zero key, invalid-curve ECDH-ES, RSA1_5 Bleichenbacher,
  nested-JWT inner-signature skip, zip-bomb DoS, JWS/JWE confusion), a catalog of
  55+ techniques with real tokens, exploitation/impact (authz bypass, account
  takeover, privilege escalation) with a reporting checklist, a copy-paste
  payload library with jwt_tool/hashcat/Burp JWT Editor recipes, and an
  end-to-end methodology. Use for JWT hunting, token forging, signature-bypass,
  key-confusion, claim tampering, triage, and writeups on in-scope / lab / CTF
  targets.
---

# JWT Attacks (JSON Web Tokens)

A JWT is a signed (JWS) or encrypted (JWE) claims blob the server hands the client and
trusts on return. The bug is almost always the same shape: **the server treats the
token's contents as authoritative but fails to correctly verify that the token is
authentic and unmodified** — it skips signature verification, verifies with a key or
algorithm the attacker controls, or trusts claims it never cryptographically bound.
Mastering it is 20% base64 and 80% understanding *who chose the verification key and
algorithm, and whether the attacker can influence that choice.*

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Forging a token that authenticates as another user is a live
> auth bypass — only ever target your own test accounts, use your own JWKS/collaborator
> host, and never pivot a forged admin token into other users' data to "prove" it.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- forge a token the server will accept (**alg:none**, **key confusion**, **weak-secret
  crack**, **self-signed jwk/jku**, **kid** key redirection),
- find a **signature that isn't verified at all**, or is verified with the wrong
  algorithm/key,
- turn a decoded token into **account takeover / privilege escalation / IDOR** by
  tampering claims (`role`, `sub`, `user_id`, `scope`, `aud`),
- abuse **validation gaps** (expired/`nbf`-future tokens accepted, `aud`/`iss`
  unchecked, `jti` replay, cross-service token reuse),
- attack **JWE** (direct/zero key, invalid-curve, nested-signature skip, DoS),
- crack an HMAC secret with **hashcat/jwt_tool**, and write it up with a safe PoC.

## The one mental model

```
TOKEN  →  [transport: Authorization: Bearer | Cookie | body | custom header]
       →  header{alg, kid, jku, jwk, x5u, x5c, cty, typ}  .  payload{claims}  .  signature
       →  SERVER picks KEY  (from kid? jku URL? embedded jwk? x5u/x5c? static secret? JWKS?)
       →  SERVER picks ALG   (hard-coded allowlist? or trusts header `alg`?)
       →  VERIFY  (correct? wrong alg? wrong key? skipped entirely?)
       →  TRUST CLAIMS  (iss/aud/exp/nbf/jti checked? role/sub trusted blindly?)
```

Your job at each stage: *can I influence which key or algorithm the server verifies
with, or make it skip verification — and then are the claims it trusts worth tampering?*
A token signed RS256 is useless to forge **unless** the server will also accept HS256
with the public key, or `none`, or a key you host. **Key source + algorithm choice +
claim trust is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | JWS vs JWE, the three parts, base64url, alg families (HS/RS/ES/PS/none/EdDSA), registered claims (iss/sub/aud/exp/nbf/iat/jti), key-source headers (kid/jku/jwk/x5u/x5c/x5t) |
| `references/02-signature-and-alg-attacks.md` | alg:none variants + empty sig, HS/RS key confusion, weak-HMAC brute force, psychic-signature CVE-2022-21449, signature-not-verified, signature stripping, null sig, PS/ES/EdDSA specifics |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-key-source-attacks.md` | kid (path traversal/SQLi/command/LFI/force-known-key), jku attacker-JWKS + allowlist/open-redirect/SSRF bypass, embedded jwk, x5u/x5c/x5t cert injection, JWKS SSRF |
| `references/05-claims-and-logic.md` | role/sub/user_id/scope tampering → ATO/privesc/IDOR, exp/nbf/iat/aud/iss validation flaws, jti replay, cross-service reuse, type-confusion |
| `references/06-jwe-and-advanced.md` | JWE direct/zero key, invalid-curve ECDH-ES, RSA1_5 Bleichenbacher, nested JWT, JWS/JWE confusion, zip-bomb/billion-hashes DoS, cty injection |
| `references/07-exploitation-and-impact.md` | Authz bypass, account takeover, privilege escalation, pivoting, reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste tokens + jwt_tool / hashcat / openssl / Burp recipes by goal |
| `references/09-methodology-and-tools.md` | jwt_tool (`/home/ram/jwt_tool`), hashcat, Burp JWT Editor, end-to-end workflow |

## Fast triage decision tree

1. **Decode the token first.** Base64url-decode header + payload (`jwt_tool ‹JWT›`, or
   jwt.io, or the Burp JWT Editor). Note the `alg`, any `kid`/`jku`/`jwk`/`x5u`/`x5c`
   header, and which claims look authorization-bearing (`role`, `isAdmin`, `sub`,
   `user_id`, `scope`, `aud`, `iss`).
2. **Is the signature even checked?** Change one payload byte and keep the signature;
   if the app still accepts it → **signature not verified** (`02` §Verify-skip). Strip
   the signature / set `alg:none` → if accepted, you can forge anything.
3. **Which key will it verify with, and can I steer it?**
   - Header carries `kid`/`jku`/`jwk`/`x5u`/`x5c` → **key-source attack** (`04`): can I
     point it at a file, a URL I host, or a key I embed?
   - Asymmetric (`RS*`/`ES*`/`PS*`) with a public key you can obtain/derive →
     **algorithm-confusion** HS256 with that public key (`02`).
   - Symmetric (`HS*`) → **brute-force the secret** (`02`/`09`), then re-sign.
4. **Are the claims trusted without binding?** Even without a signature bypass, test
   `exp`/`nbf`/`aud`/`iss`/`jti` validation and **replay** / **cross-service reuse**
   (`05`).
5. **Minimal forge → then weaponize + escalate** (`07`): flip `role`/`sub`/`user_id`,
   prove ATO/privesc/IDOR, state the highest demonstrated impact.

## Core principles that save requests

- **Decode before you attack.** The header tells you the whole strategy — `alg` and the
  presence of `kid`/`jku`/`jwk`/`x5u` decide which branch of `03`/`04` applies.
- **Test "is it verified" before anything clever.** A huge share of real JWT bugs are
  simply *the signature is never checked* or *`alg:none` is accepted* — try those first.
- **Key confusion needs the exact public-key bytes.** Every byte (trailing newline,
  PEM header line) must match the server's copy; if the key isn't published, derive it
  from two tokens with `rsa_sign2n`/`sig2n` (`02`/`04`).
- **`kid` is a parameter, not just a label.** Path traversal, SQLi, and command
  injection all live there — and pointing it at a predictable/empty file lets you *know*
  the verification key (`04`).
- **Claims can be exploitable with no crypto flaw at all.** Unchecked `exp`, missing
  `aud`, and `jti` replay are valid findings on their own (`05`).
- **Bruteforce is cheap for HS256.** If the secret is human-chosen, hashcat `-m 16500`
  cracks it in seconds — then you sign arbitrary tokens (`09`).

## Impact ladder (what to aim for in a report)

decode PoC → forge a token the server accepts (none / confusion / cracked secret /
jku / kid) → **tamper an authorization claim** (`role=admin`, `sub=victim`,
`user_id=N`) → **privilege escalation** (user→admin) / **IDOR** (act as another user) →
**full account takeover** (impersonate any user, including admin) → if the forging
primitive is key-independent (none / no-verify / hosted JWKS), **auth bypass for the
entire user base** → pivot to admin-only features / other services that trust the same
token. Always state the *highest demonstrated* rung with a minimal PoC.

> Keep every demonstration on your own test accounts and your own JWKS/collaborator
> host. Forge a token for *your* second test user or a benign marker claim to prove the
> primitive; do not mint admin tokens against real users' data. The owner already has
> **jwt_tool** at `/home/ram/jwt_tool` (config/keys in `/home/ram/.jwt_tool`) — see
> `09-methodology-and-tools.md`.
