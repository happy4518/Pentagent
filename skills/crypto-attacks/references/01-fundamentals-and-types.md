# Fundamentals & Where Crypto Appears in Web Apps

You almost never break AES or SHA-256. You break the **construction** an app wraps around
them. This file maps where crypto shows up, the building blocks you must recognize on
sight, and how to fingerprint a blob black-box before you pick an attack. Read it first;
every other file assumes you can tell CBC from CTR and a MAC from a signature.

---

## 1. Where crypto hides in a web app (the attack surface)

Every one of these is a place the app makes a **trust decision** based on a value a user
can see or influence. That is exactly where applied-crypto bugs live.

| Surface | Typical construction | What breaks it |
|---------|----------------------|----------------|
| **Session cookie** | encrypted blob (ECB/CBC/CTR/GCM) or signed value (`data.mac`) | padding oracle, bit-flip, cut-and-paste, MAC flaw, length extension |
| **"Remember me" / auth token** | `base64(user\|ts).HMAC` or encrypted | signature stripping, length extension, forge after key recovery |
| **Password-reset token** | random, or `hash(email+time)`, or PRNG output | predictable PRNG, time-seed, low entropy (`06`) |
| **CSRF token** | random, or derived from session | PRNG prediction, fixed/guessable |
| **Encrypted URL parameter / "encrypted id"** | `?id=‹b64 ciphertext›` ECB/CBC | ECB cut-and-paste / byte-at-a-time, bit-flip, padding oracle |
| **API request signature** | `HMAC(secret, canonical-request)` (AWS-SigV4-style) | signature not verified, `hash(secret‖req)` length extension, timing |
| **Signed/stateless JWT** | `header.payload.sig` | see **`../jwt`** (alg confusion, key source) |
| **Password storage** | bcrypt/argon2/scrypt, or MD5/SHA1(+salt), or unsalted | fast-hash/unsalted cracking, bcrypt 72-byte truncation (`05`) |
| **License / coupon / referral code** | signed or encrypted structured data | forge via malleability or key recovery |
| **OAuth `state` / nonce / PKCE verifier** | should be CSPRNG random | predictable → CSRF/code injection (see `../oauth-saml`) |
| **File-download / signed S3-style URL** | `?sig=HMAC(path+expiry)` | length extension, param not in signature, timing |
| **Encrypted data at rest (DB/export)** | AES-CBC/GCM, sometimes ECB | ECB leakage, key reuse, static IV, nonce reuse |

⚑ The moment you see a long opaque string the server later *trusts*, treat it as a crypto
target: decode it, measure it, and test whether you can change or predict it.

---

## 2. Encoding ≠ encryption ≠ hashing ≠ signing (tell them apart)

This single confusion causes more false "it's encrypted" dead-ends than anything else.

- **Encoding** (base64, base64url, hex, URL-encode, gzip, ASN.1/DER) — *reversible with no
  key*. Reveals, does not protect. `dGVzdA==` → `test`. **Decode it; tamper freely.**
- **Hashing** (MD5, SHA-1/2/3) — one-way, fixed length, *no key*. Integrity/identity, not
  secrecy. Crackable if the input space is small/unsalted (`05`).
- **Keyed hash / MAC** (HMAC-SHA256, naive `hash(secret‖msg)`) — one-way **with a key** →
  *integrity + authenticity*. Anyone with the key can verify **and forge**. Not secrecy.
- **Encryption** (AES in some mode) — reversible **with a key** → *secrecy*. Not integrity
  unless authenticated (AEAD/GCM or encrypt-then-MAC).
- **Signature** (RSA/ECDSA) — asymmetric: *private* key signs, *public* key verifies. Only
  the holder can produce it, anyone can check. MAC ≠ signature: a MAC is symmetric (the
  verifier can forge), a signature is not.

**Recognize encodings fast:**
```
=/==  trailing, A–Z a–z 0–9 + /      → base64            ( - _ instead of + / → base64url )
only 0–9 a–f, even length            → hex
%XX sequences                        → URL-encoded (decode then re-check)
starts 0x1f 0x8b                     → gzip
starts 0x30 0x82 …                   → ASN.1/DER (keys, certs, PKCS structures)
eyJ...                               → base64url JSON → almost certainly a JWT (→ ../jwt)
```
```bash
echo "‹blob›" | base64 -d | xxd | head        # peel layer 1
echo "‹blob›" | base64 -d | base64 -d | xxd    # often double-encoded
```
★ Always peel **all** encoding layers before deciding it's "encrypted". Half the time the
plaintext (e.g. `{"user":"bob","admin":false}`) is right there.

---

## 3. Symmetric vs asymmetric (what key does what)

- **Symmetric** (AES, ChaCha20, HMAC): one shared secret encrypts/decrypts & MACs. If the
  app can verify it, so can anyone who recovers the key — and some constructions let you
  forge **without** the key (bit-flip, cut-and-paste, length extension).
- **Asymmetric** (RSA, ECDSA/EdDSA, DH/ECDH): key *pair*. Public key is, well, public —
  so the attack is never "guess the public key", it's "the private operation was done
  badly" (small `e`, reused nonce, textbook padding) or "verify was implemented wrong".

---

## 4. Block cipher modes — the ones you'll actually meet

Block size for AES = **16 bytes** (DES/3DES/Blowfish = 8). Mode decides how blocks chain,
and the mode is where the exploitable structure lives.

- **ECB** — each block encrypted independently. `C_i = E(P_i)`. **Identical plaintext
  blocks → identical ciphertext blocks.** Leaks structure (the ECB-penguin), and enables
  byte-at-a-time decryption + cut-and-paste. Never authenticated. (`04`)
- **CBC** — `C_i = E(P_i ⊕ C_{i-1})`, `C_0` uses the IV. Decryption:
  `P_i = D(C_i) ⊕ C_{i-1}`. **Each plaintext byte is XORed with the previous ciphertext
  block**, so flipping a byte in `C_{i-1}` flips the same byte in `P_i` (and garbles
  `C_{i-1}`'s own block) — the basis of **bit-flipping** and the **padding oracle**. (`02`)
- **CTR** (and OFB/CFB, and stream ciphers like RC4/ChaCha20) — turns the cipher into a
  **keystream**: `C = P ⊕ keystream(key, nonce)`. **Malleable bit-for-bit** (flip a
  ciphertext bit → flip that plaintext bit, no garble) and **catastrophic on nonce/key
  reuse**: two messages under the same keystream → `C1 ⊕ C2 = P1 ⊕ P2`. (`04`)
- **GCM** — CTR for secrecy **+** a GHASH authentication tag (AEAD). Secure *until a nonce
  repeats under one key* — then the auth subkey `H` falls out and you can **forge** tags
  (the "forbidden attack"). (`04`)

**Padding (for ECB/CBC):** **PKCS#7** pads to the block size with `N` bytes each of value
`N` (e.g. 3 missing → `03 03 03`; a full extra block of `10 10 …` when already aligned).
The decryptor validates this padding — and a chatty "invalid padding" response is a
**padding oracle** (`02`).

---

## 5. MAC placement & AEAD (why order matters)

- **Encrypt-then-MAC** (good): MAC over the ciphertext; verify MAC *before* decrypting →
  no padding oracle, tamper rejected cleanly.
- **MAC-then-Encrypt** / **Encrypt-and-MAC** (fragile): decrypt first → padding checked on
  attacker-controlled data → classic padding-oracle territory (TLS CBC, many homegrown
  cookie schemes).
- **AEAD** (AES-GCM, ChaCha20-Poly1305, AES-CCM/SIV): encryption + integrity in one,
  with optional **associated data** (AAD) bound but not encrypted. Breaks only on misuse
  (nonce reuse, truncated tag, AAD confusion).
- **Naive keyed hash** `H(secret‖msg)` with a Merkle–Damgård hash (MD5/SHA1/SHA2) → **length
  extension** (`05`). Use HMAC.

⚑ "There's a MAC" doesn't mean you're done: check *what* it covers (does it include the
param you want to tamper?), *when* it's checked (before or after decryption), *how* it's
compared (constant-time?), and *how* it's built (HMAC vs raw hash).

---

## 6. Black-box fingerprinting workflow

Before any attack, profile the blob. You can learn mode, block size, and construction
without any source.

**Step 1 — Decode & measure.**
```bash
B=$(printf %s "‹blob›" | sed 's/%/\\x/g' | xargs -0 printf '%b')   # urldecode if needed
printf %s "$B" | base64 -d 2>/dev/null | wc -c                      # byte length after decode
printf %s "$B" | base64 -d 2>/dev/null | xxd | head
```
- Length a multiple of **16** (or 8) → block cipher (ECB/CBC). Multiple of 16 **+16** extra
  → likely CBC with a prepended IV, or an appended 16-byte tag/MAC.
- Not block-aligned, high entropy → stream/CTR/GCM, or random token.
- Decodes to text/JSON → encoding, go tamper.

**Step 2 — Detect ECB (free, one request).** Submit a plaintext field containing **≥2
blocks of identical bytes** (e.g. 32×`A`). If two ciphertext blocks come back identical →
**ECB** (or at least ECB-like independence). (`04` §B / catalog B1)
```
input: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA   (32 'A')
cipher: … |b4e9..| b4e9..| …   ← repeated 16-byte block = ECB
```

**Step 3 — Probe malleability / authentication.** Flip the last byte of the decoded
ciphertext, re-encode, resubmit.
- Still "works" but data changed / different app error → **no integrity check** → bit-flip
  & padding-oracle candidate.
- Specific **"padding" / "decryption" error** distinct from "bad value" → **padding
  oracle** (`02`).
- Generic integrity rejection (HMAC/GCM) → attack the MAC construction instead (`05`).

**Step 4 — Locate boundaries.** Grow your controlled input one byte at a time and watch
which ciphertext block changes and when a **new block** appears (length jumps by one
block). That tells you block size, your offset, and how much the server prepends/appends —
required for ECB byte-at-a-time and cut-and-paste (`04`).

**Step 5 — Entropy / structure on tokens.** Harvest many tokens; look for:
- shared prefixes/suffixes (counter or timestamp), monotonic movement,
- fixed length & charset (hex→ maybe MD5/SHA/UUID; base64→ raw bytes),
- correlation with request time (time-seeded PRNG, `06`).
```bash
for i in $(seq 1 20); do curl -s ‹reset-endpoint› -d 'email=me@x.test' >/dev/null; \
  curl -s ‹token-shows-up-here›; done   # then diff/sort the tokens, eyeball structure
```

**Fingerprint cheat table:**
| Observation | Likely construction | Go to |
|---|---|---|
| decodes to readable text/JSON | encoding only | tamper (`08`) |
| len %16==0, identical blocks on repeated input | **ECB** | `04` B |
| len %16==0, 16-byte IV prefix, flips cause padding error | **CBC (+oracle)** | `02` |
| len %16==0, flip byte → same byte flips in next block, no error | **CBC, no MAC** | `02` bit-flip |
| arbitrary length, flip bit → that plaintext bit flips | **CTR/stream, no MAC** | `04` C |
| 12-byte nonce + ciphertext + 16-byte tag | **GCM** (watch nonce reuse) | `04` D |
| 16/20/32/48/64-byte tail changes with content | appended **hash/MAC** | `05` |
| 32-hex / 40-hex / 64-hex token | MD5 / SHA1 / SHA256 hash | `05`, `06` |
| token `xxxxxxxx-xxxx-1xxx-…` (version nibble 1) | **UUIDv1** (time+MAC) | `06` |
| big integer, or DER with `30 82` | RSA (modulus/sig) | `07` |

---

## 7. What "success" looks like per surface

- **Encrypted cookie/param** → recover plaintext (padding oracle / ECB) or forge a new
  valid one (bit-flip / cut-and-paste / key recovery) that changes a trust field.
- **Signed token / API sig** → produce a signature the server accepts for a message you
  chose (length extension, nonce reuse, stripping, or a broken verify).
- **Random token** → predict a *future* or *another user's* token (PRNG/time-seed).
- **Password hash** → recover the plaintext password (cracking), or bypass via a
  truncation/comparison flaw.

Each of these maps to a concrete impact in `08-exploitation-and-impact.md`.
