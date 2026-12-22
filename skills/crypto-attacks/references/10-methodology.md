# Methodology & Black-Box Discipline

A repeatable workflow for applied-crypto bugs: **identify → fingerprint → classify →
attack → escalate → document**. The discipline that matters most here is *not theorizing
before you've decoded and measured*. Most time is lost attacking "encryption" that was
encoding, or hunting an oracle that was a bit-flip the whole time.

---

## End-to-end workflow

### 1. Inventory every value the server trusts
Proxy the app through **Burp/Caido**. Enumerate every opaque, server-trusted value:
cookies, hidden fields, `?id=`/`?token=`/`?data=` params, custom auth headers
(`X-Signature`, `Authorization`), signed URLs, reset/invite/CSRF tokens, OAuth `state`,
API request signatures, password-hash dumps (if in scope). These are the crypto attack
surface (`01` §1).
- Grep JS bundles, source maps, mobile apps, `.git`, `.env`, CI artifacts for **keys,
  secrets, and the crypto library/mode in use** — a leaked key ends the engagement fastest
  (`04` §5).

### 2. Fingerprint each value (never skip) (`01` §6)
For each blob:
1. **Decode** all layers (base64/base64url/hex/urlenc/gzip). Readable text/JSON ⇒ it's
   **encoding**, go straight to tamper (`08`).
2. **Measure** length; `%16==0`/`%8==0` ⇒ block cipher. Note any fixed IV prefix / tag
   suffix.
3. **ECB probe** — repeated-block test with 32×`A` (one request).
4. **Malleability/auth probe** — flip a byte; accepted/different-error ⇒ no MAC; clean
   integrity reject ⇒ MAC present.
5. **Oracle probe** — corrupt only the last block; distinct padding/decryption response or
   timing delta ⇒ oracle.
6. **Token corpus** — for random-looking tokens, harvest many and inspect structure/entropy/
   time-correlation.

### 3. Classify the construction
Map observations to a construction with the `01` §6 cheat table: ECB / CBC(+oracle) /
CBC-no-MAC / CTR-stream / GCM / appended-hash-MAC / predictable-token / RSA / ECDSA /
just-encoding. **Write down what you believe it is before firing attacks.**

### 4. Pick the attack (catalog `03`)
- ECB → byte-at-a-time / cut-and-paste (`04` §1).
- CBC + oracle → padbuster decrypt + forge (`02`).
- CBC/CTR no-MAC → bit-flip / IV-flip; keystream reuse (`02`/`04`).
- GCM → nonce-reuse forbidden attack (`04` §3).
- appended MAC → length extension / stripping / timing / truncation (`05`).
- random token → PRNG/time-seed/UUIDv1 prediction (`06`).
- RSA/ECDSA → malleability / low-e / common-modulus / nonce reuse (`07`).
- weak/leaked/reused key → brute / use directly (`04` §5).

### 5. Prove minimally, then weaponize
Prove the primitive with the smallest demo (decrypt one block, flip one field, predict one
token). *Then* build the real exploit (forge an admin cookie, predict the victim's reset
token) and establish the **highest demonstrated impact** (`08`).

### 6. Document reproducibly
Exact requests, the oracle signal, the tool invocation + parameters, decoded/forged values,
impact on your own test account, remediation (`08` checklist).

---

## Black-box discipline (the rules that save hours)

1. **Decode before you theorize.** `base64 -d | xxd` first, always. Encoding ≠ encryption.
2. **One variable at a time.** Flip *one* byte, change *one* input byte, to learn where
   fields sit and whether integrity is enforced. Full payloads teach nothing when they fail.
3. **Find the boundary.** Grow input a byte at a time and watch block/length changes — you
   need exact offsets for ECB and CBC work.
4. **A boolean difference is an oracle.** Status, error string, length, redirect, *or
   timing*. Confirm it reacts specifically to the crypto (padding/MAC), not to any error.
5. **Reuse is the jackpot.** Always check for reused nonce/keystream/IV/key across messages,
   users, and environments — it collapses the problem to offline algebra.
6. **Harvest your own tokens.** Reverse a token scheme using *your* account's tokens, then
   demonstrate prediction against a *second* account you own. Never harvest real users'.
7. **Mind the query budget.** Padding oracles, timing, and Bleichenbacher are query-heavy.
   Thread sanely, respect rate limits and out-of-scope lists, and if you must stop early,
   prove feasibility on a short field and state the full cost.
8. **Offline is better than online.** Recover a key/state offline from captured samples, then
   touch the target only to confirm the forged value. Keep cracking/factoring local.

---

## Where to hand off to another skill

- JWT/JWS/JWE specifics (`alg:none`, HS/RS confusion, `kid`/`jku`/`jwk`, JWE RSA1_5/ECDH)
  → **`../jwt`** (this skill supplies the raw Bleichenbacher/length-extension/nonce math it
  references).
- The account-takeover *flow* around reset/OTP/session tokens, rate-limit bypass → **`../auth`**
  (this skill supplies the token-prediction mechanics).
- Object (de)serialization gadget chains (sometimes reached via a forged signed blob) →
  **`../deserialization`**.
- OAuth `state`/PKCE/nonce predictability and SSO → **`../oauth-saml`**.
- Tampered price/quantity/flag business impact → **`../business-logic`**; forged `?id=`/
  `?tenant=` cross-object access → **IDOR/access-control**.

---

## Quick mental checklist per blob

```
[ ] decoded all layers?            [ ] block size / mode fingerprinted?
[ ] ECB repeated-block tested?     [ ] authenticated (MAC/GCM) or malleable?
[ ] oracle (error/timing) checked? [ ] key/nonce/IV reuse checked?
[ ] token entropy/time measured?   [ ] key leaked in client/repo?
[ ] minimal proof → weaponize → highest impact → documented?
```
