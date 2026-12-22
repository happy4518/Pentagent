# JWE & Advanced

JWE (JSON Web Encryption) and nested/advanced token handling. Rarer than JWS in the wild
but high-impact when present — and a frequent source of "we encrypt so it's safe"
over-confidence. Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.
Standard: [RFC 7516 (JWE)](https://datatracker.ietf.org/doc/html/rfc7516);
security guidance: [RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725).

---

## Recognising and decomposing a JWE

A JWE has **five** base64url segments (4 dots):
```
BASE64URL(header) . BASE64URL(encrypted_key) . BASE64URL(iv) . BASE64URL(ciphertext) . BASE64URL(tag)
```
The header carries two algorithms:
- **`alg`** — *key management*: `RSA-OAEP`, `RSA-OAEP-256`, `RSA1_5`, `dir` (direct
  shared key), `A128KW`/`A256KW` (AES key-wrap), `ECDH-ES`(+`A128KW`…), `PBES2-*`.
- **`enc`** — *content encryption*: `A128GCM`, `A256GCM`, `A128CBC-HS256`,
  `A256CBC-HS512`.

⚑ Confidentiality ≠ integrity of the *claims the app trusts*. The danger is almost always
in **key management** (which key decrypts) and in **whether an inner JWS is re-verified**.

---

## ▸ Direct / zero key (`alg:dir`)

With `alg:dir` the content-encryption key (CEK) is a pre-shared symmetric key. If that
key is weak, guessable, all-zero, or attacker-known (leaked, defaulted), you can **decrypt
and re-encrypt** arbitrary claims. Test known/zero keys and any symmetric secret you
cracked from a sibling JWS (key reuse across JWS and JWE is a real misconfig).

## ▸ Invalid-curve attack on ECDH-ES ★

`ECDH-ES` derives the CEK from an ephemeral EC public key the sender puts in the header
(`epk`). If the recipient doesn't validate that `epk` lies on the curve, crafted invalid
points leak the recipient's **private key** across many queries — total compromise of the
encryption key. Affected go-jose, node-jose, jose2go, Nimbus, jose4j historically.
[Auth0: critical vulnerability in JSON Web Encryption](https://auth0.com/blog/critical-vulnerability-in-json-web-encryption/),
[RFC 8725 §2.5/§3.4](https://datatracker.ietf.org/doc/html/rfc8725#section-3.4).
```json
{"alg":"ECDH-ES","enc":"A128GCM","epk":{"kty":"EC","crv":"P-256","x":"‹invalid-point-x›","y":"‹invalid-point-y›"}}
```
⚑ Needs a decryption oracle (observe success/failure or decrypted output). Validate the
curve point is the fix.

## ▸ RSA1_5 Bleichenbacher padding oracle

`alg:RSA1_5` is PKCS#1 v1.5 — if decryption failures are distinguishable (error vs
timing), a Bleichenbacher "million-message" oracle recovers the CEK, then the plaintext.
Prefer forcing a downgrade to `RSA1_5` if the server also supports stronger `RSA-OAEP`.
Fix is RSAES-OAEP + constant-time handling (RFC 8725 §3.2).

## ▸ Nested JWT — inner signature not verified ★

A common pattern: a JWE (`cty:"JWT"`) wraps a signed JWS. Buggy libraries **decrypt the
outer JWE but never verify the inner JWS**, so once you can produce the inner structure
(or the outer uses a key you control), you tamper inner claims freely.
[RFC 8725 §2.3/§3.3](https://datatracker.ietf.org/doc/html/rfc8725#section-3.3) requires
validating *every* cryptographic layer.
```json
# outer header:
{"alg":"dir","enc":"A128GCM","cty":"JWT"}   # inner is a JWS whose signature must ALSO be checked
```
⚑ Also set the **inner** `alg:none` — if the inner token's signature check is skipped,
you win even without the outer key.

## ▸ JWS ↔ JWE type confusion

Feed a JWS where a JWE is expected (or vice versa) to a library that "auto-detects" the
token type. Lenient detection can route your token down a path that skips the check you
needed to pass. Related: supply 3-part vs 5-part tokens and see which validator runs.

## ▸ Deflate / zip-bomb & PBES2 DoS

- **`zip:"DEF"` bomb:** JWE can DEFLATE-compress plaintext before encryption. A tiny,
  highly-compressible payload expands to gigabytes on decompression → memory/CPU
  exhaustion (RFC 8725 §3.6 also warns compression leaks plaintext length).
- **PBES2 `p2c` "billion hashes" ★:** `PBES2-*` derives the key with PBKDF2 over `p2c`
  iterations taken from the *attacker-supplied header*. A huge `p2c` forces the server to
  burn CPU before it can even reject the token.
  ```json
  {"alg":"PBES2-HS256+A128KW","p2c":99999999,"p2s":"‹salt›","enc":"A128CBC-HS256"}
  ```
  Cap `p2c` server-side is the fix.

---

## `cty` / content-type injection

Once a signature/encryption bypass is in hand, the `cty` header can steer the server into
a different parser: `cty:"JWT"` (nested), or a content type that reaches XML/deserializer
machinery → XXE/insecure-deserialization chains. Pair with the XXE / deserialization
skills. [PortSwigger notes `cty`/`x5c` as further-vector headers](https://portswigger.net/web-security/jwt).

---

## EdDSA / ECDSA signing edge cases (JWS, advanced)

- **ECDSA nonce (`k`) reuse:** two ES256 signatures made with the same per-message `k`
  leak the private key (classic lattice recovery; Minerva-style timing leaks the nonce).
  Collect many tokens, look for repeated `r` components. Deterministic ECDSA
  ([RFC 6979](https://datatracker.ietf.org/doc/html/rfc6979)) is the defense.
- **Signature-encoding confusion:** DER vs raw (P1363) signature forms; mismatches
  underlie the psychic-signature class (`02` §7) and some library parse bugs.

---

## Quick JWE triage

1. Count dots → 5 = JWE. Read the header (it's cleartext) for `alg`/`enc`/`cty`/`epk`/`zip`/`p2c`.
2. `alg:dir`/weak CEK? → try known/zero/cracked keys (decrypt+re-encrypt).
3. `ECDH-ES`? → invalid-curve (needs an oracle).
4. `RSA1_5`? → Bleichenbacher (needs a distinguishable error/timing).
5. `cty:"JWT"` / nested? → check inner JWS is re-verified; try inner `alg:none`.
6. `zip`/`p2c`? → DoS.
7. If you control the key half anywhere → forge the inner claims and go to `05`/`07`.
