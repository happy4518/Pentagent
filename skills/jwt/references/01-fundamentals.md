# JWT Fundamentals

You cannot attack a token you don't understand. This is the structure, the algorithm
families, the claims, and the key-source headers — the surface every later file maps
onto. Standards: [RFC 7519 (JWT)](https://datatracker.ietf.org/doc/html/rfc7519),
[RFC 7515 (JWS)](https://datatracker.ietf.org/doc/html/rfc7515),
[RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516),
[RFC 7517 (JWK)](https://datatracker.ietf.org/doc/html/rfc7517),
[RFC 7518 (JWA)](https://datatracker.ietf.org/doc/html/rfc7518). The security bible is
[RFC 8725 — JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725).

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## JWS vs JWE — know which you're holding

A **JWT** is a general term; what you see on the wire is almost always one of two things:

- **JWS (JSON Web Signature)** — `header.payload.signature`, **three** base64url parts
  separated by dots. The payload is *signed* (integrity + authenticity) but **readable**
  by anyone (base64url, not encrypted). This is 95% of what you'll test. Attacks target
  the signature/verification.
- **JWE (JSON Web Encryption)** — **five** base64url parts:
  `header.encrypted_key.iv.ciphertext.tag`. The payload is *encrypted* (confidential).
  Attacks target the encryption (key management alg) and whether an inner JWS is
  re-verified. See `06-jwe-and-advanced.md`.

⚑ Count the dots: **2 dots → JWS** (3 parts), **4 dots → JWE** (5 parts). A JWE header's
`alg` is a *key-management* algorithm (`RSA-OAEP`, `RSA1_5`, `dir`, `ECDH-ES`,
`A128KW`…) and it carries an `enc` member (`A256GCM`, `A128CBC-HS256`…); a JWS header's
`alg` is a *signature* algorithm (`HS256`, `RS256`…) and has no `enc`.

---

## The three parts of a JWS

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9   .   eyJzdWIiOiIxMjM0Iiwicm9sZSI6InVzZXIifQ   .   9I_L-_8fYyJ6Ryw...
└──────────── header ───────────────┘       └──────────── payload ──────────────┘       └──── signature ────┘
       {"alg":"HS256","typ":"JWT"}                 {"sub":"1234","role":"user"}            HMAC-SHA256(h.p, key)
```

- **Header** — JSON, base64url. Declares the signing algorithm (`alg`) and, dangerously,
  often *how to find the verification key* (`kid`/`jku`/`jwk`/`x5u`/`x5c`).
- **Payload** — JSON, base64url. The *claims*. Readable, so never put secrets here; from
  an attacker's view, the thing you want to tamper.
- **Signature** — base64url of the MAC/signature over `base64url(header) + "." +
  base64url(payload)`. The *only* thing standing between you and arbitrary claims.

### base64url (not base64)

JWT uses **base64url without padding**: `+`→`-`, `/`→`_`, trailing `=` stripped. Decode
manually when a tool isn't handy:
```bash
# decode header or payload (re-pad to a multiple of 4):
echo 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' | tr '_-' '/+' | base64 -d 2>/dev/null; echo
# or let jwt_tool do it:
python3 /home/ram/jwt_tool/jwt_tool.py ‹JWT›
```
⚑ Because header/payload are only *encoded*, you can read and rewrite them freely — the
signature is the control. Everything in `02`–`04` is about defeating that control.

---

## Algorithm families (`alg`)

| `alg` | Family | Key | Verify needs | Attacker angle |
|-------|--------|-----|--------------|----------------|
| `HS256/384/512` | **HMAC** (symmetric) | one shared secret | same secret | brute-force weak secret; **confusion** target (sign with a *public* key) |
| `RS256/384/512` | **RSA PKCS#1 v1.5** (asymmetric) | priv signs / pub verifies | public key | **HS confusion** (use pub as HMAC secret); forge via hosted/embedded key |
| `PS256/384/512` | **RSA-PSS** (asymmetric) | priv / pub | public key | same as RS; confusion if server routes PS→HS |
| `ES256/384/512` | **ECDSA** (asymmetric) | EC priv / pub | public key | **psychic signature** (CVE-2022-21449, r=s=0); nonce reuse |
| `EdDSA` (Ed25519/Ed448) | **EdDSA** (asymmetric) | EC priv / pub | public key | confusion to HS; implementation bugs |
| `none` | **unsecured** | — | nothing | **alg:none** forge-anything |

★ The single most important split: **symmetric (HS\*) uses the *same* key to sign and
verify; asymmetric (RS/ES/PS/EdDSA) uses a *secret* private key to sign and a *public*
key to verify.** Algorithm-confusion attacks exploit a server that mixes these up — it
hands its *public* key to an HMAC verifier, so you can sign with that public key
(`02-signature-and-alg-attacks.md`). Per
[RFC 8725 §3.1](https://datatracker.ietf.org/doc/html/rfc8725#section-3.1), a key must
be bound to exactly one algorithm, checked at verify time.

---

## Registered claims (the payload)

[RFC 7519 §4.1](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1) defines seven
standard claims. Each is a validation step the server *should* perform — and each is a
bug when it doesn't (`05-claims-and-logic.md`):

| Claim | Meaning | What to test |
|-------|---------|--------------|
| `iss` | Issuer | Is it validated? Can a token from another issuer/service be reused? |
| `sub` | Subject (the principal) | **Tamper it** → impersonate another user (ATO/IDOR). |
| `aud` | Audience (intended recipient) | Unchecked → **cross-service token reuse**. |
| `exp` | Expiry (NumericDate) | Not enforced → expired tokens accepted (replay forever). |
| `nbf` | Not-before (NumericDate) | Not enforced → future-dated tokens accepted. |
| `iat` | Issued-at (NumericDate) | Trusted for freshness/logic? Tamperable. |
| `jti` | JWT ID (unique) | No server-side tracking → **replay** the same token. |

Beyond these, apps invent authorization-bearing claims — `role`, `roles`, `isAdmin`,
`admin`, `scope`/`scp`, `permissions`, `groups`, `tenant`, `user_id`, `email`,
`email_verified` — all prime tamper targets once you can forge or the signature isn't
checked.

⚑ NumericDate is **seconds since epoch** (not ms). `exp` in the past = expired. jwt_tool
tampers these with `-T` (interactive) and warns on skew.

---

## Key-source headers (the attack surface in the header)

These header members tell the server *where to get the verification key*. If any is
attacker-influenceable, you often control verification outright
(`04-key-source-attacks.md`).
[RFC 7515 §4.1](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1) defines them;
[RFC 8725 §3.10](https://datatracker.ietf.org/doc/html/rfc8725#section-3.10) warns they
are injection/SSRF vectors.

| Header | Purpose | Attack |
|--------|---------|--------|
| `alg` | which signature algorithm | `none`, confusion, downgrade |
| `kid` | **Key ID** — selects a key by identifier | path traversal to a known/empty file, SQLi, command injection, LFI, force a predictable key |
| `jku` | **JWK Set URL** — fetch the JWKS from a URL | point at **attacker-hosted JWKS**; allowlist bypass; **SSRF** |
| `jwk` | **embedded JWK** — the public key, inline in the header | embed *your own* key, self-sign ([CVE-2018-0114](https://nvd.nist.gov/vuln/detail/CVE-2018-0114)) |
| `x5u` | **X.509 cert URL** | point at an attacker cert; allowlist bypass; SSRF |
| `x5c` | **X.509 cert chain** (inline, base64 DER) | embed a self-signed cert and sign with its key |
| `x5t` / `x5t#S256` | cert SHA-1 / SHA-256 thumbprint | key-selection confusion, force a known cert |
| `cty` | content type (e.g. nested `JWT`) | nested-token / deserialization vectors (`06`) |
| `typ` | token type | type confusion; `typ` spoofing to reuse another token kind (`05`) |
| `crit` | critical headers that MUST be understood | bypass checks if ignored |

### A JWK (what sits in `jwk` or inside a JWKS)

```json
{ "kty":"RSA", "kid":"jwt_tool", "use":"sig", "e":"AQAB",
  "n":"jE6R-ySp-HVf2obXNqzHeQLbRGLRduL9SYL4teC0U5LZkGeVLPM...",
  "alg":"RS256" }
```
`kty`=key type (`RSA`/`EC`/`oct`), `n`/`e`=RSA modulus/exponent, `x`/`y`/`crv`=EC point,
`k`=symmetric key bytes. A **JWKS** (`/.well-known/jwks.json`) is `{"keys":[ ...JWKs ]}`.
The server matches a token's `kid` against the JWKS `kid` to pick a key.

★ Common JWKS locations to find the real key (from jwt_tool's `jwks-common.txt`):
`/.well-known/jwks.json`, `/jwks.json`, `/oauth2/v1/keys`,
`/.well-known/openid-configuration` (→ `jwks_uri`), `/openid/connect/jwks.json`.

---

## What "verification" actually does (and where it breaks)

A correct verifier, on receiving a token:
1. parses the header, **constrains `alg` to a server-side allowlist** (never trusts the
   header blindly),
2. selects the **key from a trusted source** (its own config / a pinned JWKS — *not* an
   attacker-supplied URL/embedded key),
3. recomputes/validates the signature with that key+alg,
4. validates `exp`/`nbf`/`iat`, then `iss`/`aud`/`sub`/`jti` against expectations,
5. only then trusts the claims.

Every attack in this skill is a failure of one of those five steps: **(1)** → alg:none /
confusion / downgrade (`02`); **(2)** → kid/jku/jwk/x5u key-source attacks (`04`); **(3)**
→ signature-not-verified / null-sig / psychic-sig / weak-secret (`02`); **(4)** →
claim-validation flaws (`05`); **(5)** → claim tampering → impact (`05`/`07`).
