# RSA & Asymmetric Attacks

Asymmetric crypto rarely breaks because someone guessed the public key — it breaks because
the **private operation was done badly** (no padding, tiny exponent, reused nonce, shared
modulus) or **verification was implemented wrong**. This file covers the RSA and ECDSA
misuse you actually meet in web apps and CTFs: malleability, low-exponent, broadcast,
common-modulus, Franklin–Reiter, Wiener, Bleichenbacher/ROBOT, signature-forgery, and
ECDSA nonce reuse.

RSA basics: public `(n,e)`, private `d`, `n=p·q`, `ed ≡ 1 mod φ(n)`. Encrypt
`c=m^e mod n`; sign `s=m^d mod n` (over a padded hash). Everything below exploits a
*deviation* from proper OAEP/PSS padding and good key generation.

---

## 1. Textbook RSA malleability (no padding) ★

Raw RSA is homomorphic: `(m1·m2)^e ≡ c1·c2 mod n`. With **no OAEP/PKCS padding**, a
decryption or signing oracle becomes a tool to decrypt/sign *related* values.

**Blinding a decryption oracle** (server decrypts anything except your target `c`):
```
pick s; submit c' = c · s^e mod n  → server returns m' = m·s mod n  → m = m'·s^{-1} mod n
```
**Blinding a signing oracle** (server signs anything except target `m`):
```
want sig(m): pick m1·m2 = m ; get s1=sig(m1), s2=sig(m2) ; sig(m) = s1·s2 mod n
```
Use wherever an app will "decrypt this blob" or "sign this message" with unpadded RSA.

---

## 2. Low public exponent `e=3`, no padding ★

If `e=3` and the message is short enough that `m^3 < n`, then `c = m^3` over the **integers**
— just take the integer cube root, no modulus, no key.
```python
from gmpy2 import iroot
m, exact = iroot(c, 3)      # if exact: plaintext = m  (works when m^e < n)
```
Common with encrypted session blobs / OTP values that are short. If `m^3` slightly exceeds
`n` (wraps a few times), try adding `k·n` before the root for small `k`.

---

## 3. Håstad broadcast (same message, many recipients) ★

Same plaintext `m` encrypted to **≥ e** recipients with the same small `e` (e.g. `e=3`,
three different `n_i`) → combine with CRT to get `m^e mod (n1·n2·n3)`; since `m^e` is less
than the product, take the integer `e`-th root.
```python
# c1,n1 c2,n2 c3,n3 with e=3
from sympy.ntheory.modular import crt
M,_ = crt([n1,n2,n3],[c1,c2,c3])      # M = m^3
from gmpy2 import iroot; m,_ = iroot(int(M),3)
```
Applies when one token/message is sent (encrypted) to several services/keys.

---

## 4. Common-modulus attack ★

Same modulus `n`, two **coprime** public exponents `e1,e2`, same message `m` → recover `m`
with no factoring via Bézout coefficients.
```python
def egcd(a,b):
    if b==0: return a,1,0
    g,x,y=egcd(b,a%b); return g,y,x-(a//b)*y
g,a,b = egcd(e1,e2)                      # a*e1 + b*e2 = 1
inv = pow(c2, -1, n) if b<0 else c2
m = (pow(c1,a,n) * pow(c2,b,n)) % n      # handle negative exps via modular inverse
```
⚑ "Same `n` for two users/purposes with different `e`" is the giveaway — a real
misconfiguration when a shared keypair is reused with different exponents.

---

## 5. Franklin–Reiter related-message (low `e`)

Two messages with a **known linear relation** (`m2 = a·m1 + b`, `a,b` known) encrypted under
the same small-`e` key → the two polynomials `x^e − c1` and `(a·x+b)^e − c2` share the root
`m1`; their GCD over `Z_n` reveals it. (Generalizes to Coppersmith for partially-known
messages / stereotyped padding.)
```
gcd( x^e - c1 , (x+r)^e - c2 )  over Z_n  → linear factor → m1    (use SageMath, §09)
```
Use when the app encrypts two predictable variants (e.g. `token` and `token+1`, or a
message with a known fixed prefix).

---

## 6. Wiener / Boneh–Durfee (small private exponent)

If `d` is small (`d < n^{0.25}` for Wiener; up to `n^{0.292}` for Boneh–Durfee), `d` is
recoverable from the public key alone via continued fractions / lattices — full key
compromise.
```bash
RsaCtfTool --publickey key.pem --attack wiener --private
RsaCtfTool --publickey key.pem --attack boneh_durfee --private
```
Giveaway: a suspiciously large `e` (small `d` ↔ large `e`).

---

## 7. Weak-modulus factoring ★

Bad key generation lets you factor `n` → full private key.
- **Close primes** → **Fermat** factoring (`|p−q|` small).
- **Shared factor across keys** (bad entropy at generation) → **batch GCD** over many
  public keys (`n1`,`n2` share `p` → `gcd(n1,n2)=p`). ROCA (CVE-2017-15361) for Infineon.
- **Small/known `n`** → `factordb`, ECM, Pollard p−1/rho.
```bash
RsaCtfTool --publickey key.pem --attack fermat,factordb,pollard_p_1,ecm,londahl --private
# batch GCD across a corpus of collected moduli to find shared primes
```

---

## 8. Bleichenbacher PKCS#1 v1.5 padding oracle / ROBOT (overview) ★

A server that distinguishes **valid vs invalid PKCS#1 v1.5** RSA *encryption* padding is a
decryption/signing oracle (the "Million Message Attack", 1998; **ROBOT** 2017 revived it in
TLS). Appears in: TLS RSA key exchange, **JWE `RSA1_5`** (see `../jwt` JWE), XML
encryption, and homemade RSA decryption endpoints. The attack adaptively narrows the
plaintext interval over many thousands of queries.
```
oracle(c) → "padding ok?" bit  →  adaptive multiply-and-test  →  recover m (or forge a sig)
```
Deep and query-heavy — **detect**, then use a maintained tool. Detection: the **ROBOT**
scanner (`testssl.sh --robot`, Hanno Böck's `robot-detect`). Any differential response
(error code, alert, timing) to malformed vs well-formed PKCS#1v1.5 ciphertext is the
oracle. Marvin (2023) is the timing-side revival — check your TLS/library versions.

---

## 9. RSA signature-verification bypass ★

- **Bleichenbacher '06 (BERserk-class):** with `e=3` and a **lazy PKCS#1 v1.5 verifier**
  that doesn't check all padding bytes / the ASN.1 trailer position, you can **forge a
  signature without the private key** by crafting a perfect cube whose high bits look like
  valid padding + the target hash. Recurs constantly (OpenSSL, GnuTLS, Python-RSA, many
  libraries over the years).
- **"Any `s` accepted" / hash-not-bound:** apps that recompute the hash but compare the
  wrong value, don't compare at all, or accept a self-provided "expected hash".
- **Key confusion:** verifier takes the key/alg from attacker-controlled data (RS→HS, or
  wrong key) — the JWT family, see `../jwt`.

Test: submit a signature over a *modified* message; a trivially malformed signature
(all-zero, `s=1`, `s=0`); and a message with `e=3` crafted padding.

---

## 10. ECDSA nonce reuse / bias ★

ECDSA signs with a per-signature secret nonce `k`; `r = (k·G).x`, `s = k^{-1}(z + r·d) mod
n`. The nonce is the whole ballgame:

- **Reused `k` (same `r` in two signatures)** → recover `k`, then the **private key** `d`:
```
k = (z1 − z2) · (s1 − s2)^{-1}  mod n
d = (s1·k − z1) · r^{-1}         mod n
```
This is the PS3 jailbreak (Sony reused `k`) and recurs in Bitcoin wallets, IoT, and JWT
ES256 signers with bad RNGs. Spot it by collecting signatures and grouping by `r`.
- **Biased / partially-known `k`** (low bits zero, short nonce, leaked bits) → **lattice
  (LLL/Hidden Number Problem)** recovers `d` from many signatures (Minerva, LadderLeak).
- **k from weak PRNG** → predict `k` (`06`) → recover `d` from a single signature.

Tooling: `ecdsa-nonce-reuse-attack` scripts, SageMath HNP/LLL (`09`).

---

## 11. Diffie–Hellman / ECDH quick hits

- **Small-subgroup / invalid-curve** (ECDH): server doesn't validate the peer point is on
  the curve → send points of small order to leak the private key bit by bit (also JWE
  ECDH-ES, `../jwt`).
- **Non-ephemeral / reused DH secret**, or small/weak DH params (Logjam) → offline break.

---

## 12. Decision flow

```
RSA ciphertext, no padding?           → malleability (§1); e small & m short? cube root (§2)
same m to many keys (small e)?        → Håstad broadcast (§3)
same n, two exponents?                → common-modulus (§4)
two related messages, small e?        → Franklin–Reiter / Coppersmith (§5)
public key only, big e / weird n?     → Wiener/Boneh–Durfee (§6) / factoring (§7)  [RsaCtfTool]
PKCS#1v1.5 decryption oracle?         → Bleichenbacher/ROBOT (§8)  [detect first]
signature verify in play?             → e=3 forge / not-verified / key confusion (§9, ../jwt)
ECDSA signatures?                     → same r → nonce reuse (§10); biased k → lattice
```

> Attack only keys/endpoints in scope. Factor/forge against your own or lab keys to build
> the PoC; demonstrate on a test account.
