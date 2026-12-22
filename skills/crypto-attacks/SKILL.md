---
name: crypto-attacks
description: >-
  Deep reference for finding and exploiting APPLIED cryptography flaws in web
  apps and APIs during authorized testing — attacking how an app USES crypto, not
  breaking the primitives. Covers where crypto hides (session/reset/CSRF tokens,
  encrypted cookies & parameters, API request signatures, "encrypted" IDs),
  symmetric vs asymmetric, modes (ECB/CBC/CTR/GCM), MAC vs signature, and
  encoding≠encryption. Attack classes: CBC padding oracles (decrypt + forge,
  padbuster), CBC/CTR bit-flipping & IV manipulation, ECB identical-block
  detection + byte-at-a-time decryption + cut-and-paste, stream/CTR keystream
  (XOR) reuse, AES-GCM nonce reuse (forbidden attack → auth-key recovery +
  forgery), static/predictable IV, key reuse across contexts; hash length
  extension (Merkle–Damgård MD5/SHA1/SHA2, hash_extender), HMAC vs
  hash(secret‖msg), signature stripping / MAC-not-verified, timing side channels
  on comparison, truncated MAC, MD5 collisions, bcrypt 72-byte truncation,
  fast-hash/unsalted cracking; weak PRNG prediction (Math.random, PHP mt_rand,
  java.util.Random, SecureRandom misuse), time-seeded & predictable
  reset/session/CSRF tokens, UUIDv1; RSA textbook/no-padding malleability, low
  exponent e=3, Håstad broadcast, common-modulus, Franklin–Reiter, Wiener,
  Bleichenbacher PKCS#1v1.5 (overview), signature-verification bypass, ECDSA
  nonce reuse/bias. Includes a catalog of 60+ techniques with real payloads,
  detection/fingerprinting, exploitation & impact (token forgery → ATO/privesc,
  secret decryption, tamper) with a reporting checklist, a copy-paste
  payload/script library (padbuster, hash_extender, CyberChef, pycryptodome,
  RsaCtfTool, sage, openssl), and a black-box-to-exploit methodology. Cross-refs
  ../jwt (JWT alg confusion), ../auth (reset/OTP/session predictability),
  ../deserialization. Use for crypto bug hunting, oracle building, token forging,
  triage, and writeups on in-scope / lab / CTF targets.
---

# Applied Cryptography Attacks (Web)

> **Authorization first.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug bounty, deliberately vulnerable lab, CTF). Forging
> tokens or decrypting data on a target you are not authorized to test is out of bounds.

This skill is about **breaking how web apps *use* crypto**, not breaking AES or SHA-256.
The primitives are almost always fine; the *construction around them* is where the bugs
live. The bug is always the same shape: **the app trusts a value it cannot actually
guarantee — because it used the wrong mode, reused a nonce/key, forgot to authenticate a
ciphertext, built a MAC the naive way, or generated a "secret" from a predictable
source.** Mastering it is 20% math and 80% recognizing where a construction is
malleable, unauthenticated, or predictable.

## When to use this skill

Reach for it when, on an authorized target, you need to:
- decrypt or **tamper** with an encrypted cookie / parameter / "encrypted ID",
- turn a **padding error** (or timing difference) into full plaintext recovery + forgery,
- detect **ECB** and peel a secret out of it byte-by-byte,
- **forge an HMAC/signature** via length extension, signature stripping, or nonce reuse,
- **predict** a password-reset / session / CSRF token or API key from a weak PRNG,
- break a homemade **RSA** signature check or decrypt a low-exponent ciphertext,
- recognize **encoding masquerading as encryption** and just decode it.

For JWT-specific crypto (`alg:none`, HS/RS confusion, `kid`/`jku`), use **`../jwt`**.
For the account-takeover *flow* around reset/OTP/session tokens, use **`../auth`**. For
object (de)serialization gadget chains, use **`../deserialization`**. This skill owns the
raw crypto mechanics those skills reference.

## The one mental model

```
APP SECRET (key / nonce / seed)                         ← can you predict or recover it?
   │
INPUT → [transport: cookie / param / header / body / "id"]
   │     base64|hex|urlencoded  ← ENCODING, not encryption
   ▼
[CRYPTO CONSTRUCTION]  mode(ECB/CBC/CTR/GCM) · MAC-then-/encrypt-then-? · sign/verify
   │
   ├─ malleable?  (unauthenticated ciphertext → bit-flip / cut-and-paste)
   ├─ oracle?     (padding / timing / error leaks a bit per query)
   ├─ reused?     (nonce / keystream / key across contexts)
   └─ predictable?(seed / token / key from time, PID, weak PRNG)
   ▼
TRUST DECISION the server makes (authN / authZ / integrity)  ← what you subvert
```

Your job at each stage: *does the construction actually bind the value to the secret, or
can I change/predict/recover it?* A value that looks random is often just base64; a
ciphertext with no MAC is clay; a "random" token is often `time()` + a counter.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | Where crypto appears in web apps, symmetric vs asymmetric, modes, MAC vs signature, **encoding≠encryption**, black-box fingerprinting (block size, base64/hex, entropy) |
| `references/02-padding-oracle-and-cbc.md` | CBC padding-oracle decrypt + forge, oracle detection (error/timing), padbuster, CBC bit/byte-flipping, IV manipulation, IV=key |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-mode-and-key-attacks.md` | ECB block detection / byte-at-a-time / cut-and-paste, CTR & stream keystream reuse (XOR), GCM nonce reuse → forgery, static IV, key reuse, weak keys |
| `references/05-hash-and-mac-attacks.md` | Length extension (hash_extender), HMAC vs `hash(secret‖msg)`, signature stripping, timing comparison, truncation, MD5 collision, bcrypt 72-byte, fast-hash/unsalted cracking |
| `references/06-randomness-and-tokens.md` | Weak PRNG prediction (Math.random, mt_rand, java.util.Random), time-seeded tokens, predictable reset/session/CSRF tokens, UUIDv1, low entropy, nonce reuse |
| `references/07-rsa-and-asymmetric.md` | Textbook/no-padding RSA malleability, low `e`, Håstad broadcast, common-modulus, Franklin–Reiter, Wiener, Bleichenbacher (overview), signature-verify bypass, ECDSA nonce reuse |
| `references/08-exploitation-and-impact.md` | Forging auth/session/reset tokens → ATO/privesc, decrypting secrets, tamper, reporting checklist |
| `references/09-payloads-and-tooling.md` | padbuster, hash_extender, CyberChef, pycryptodome/python snippets, RsaCtfTool, sagemath, openssl — copy-paste |
| `references/10-methodology.md` | identify → fingerprint → attack workflow, black-box discipline |

## Fast triage decision tree

1. **Grab the blob.** Cookie, hidden field, `?id=`, header, signed URL. Decode layers:
   is it base64 / base64url / hex / URL-encoded? **Decode first — half of "encrypted"
   values are just encoded** (`01`). If it decodes to readable JSON/text → not crypto,
   it's encoding; tamper freely.
2. **Measure it.** Length a multiple of 8 or 16 bytes after decoding → **block cipher**
   (`01` fingerprinting). Fixed 16/20/32/48/64-byte tail that changes with content → a
   **hash/MAC** appended. High entropy throughout → keystream/AEAD or real random.
3. **Is it authenticated?** Flip one byte and resubmit. *Accepted / different error* →
   **malleable, no MAC** → bit-flipping (CBC/CTR, `02`/`04`) or padding oracle (`02`). A
   clean integrity rejection → look for a MAC construction flaw (`05`).
4. **Does an error/timing leak a bit?** Distinct "bad padding" vs "bad data" response, or
   a timing delta → **oracle** (`02`). Automate with padbuster.
5. **Is the secret predictable?** Token = reset/session/CSRF/API key → collect many,
   check entropy, test for time-seed / PRNG state recovery (`06`).
6. **Asymmetric?** RSA/ECDSA signature or ciphertext in play → small `e`, shared modulus,
   reused ECDSA nonce, or a verify that doesn't actually verify (`07`).

## Core principles that save requests

- **Decode before you theorize.** `base64 -d | xxd` beats guessing. Encoding is not
  encryption; a MAC is not a signature; "hashed" is not "encrypted".
- **Unauthenticated ciphertext is clay.** No MAC/AEAD → you can usually tamper (flip,
  cut-and-paste) or decrypt (padding oracle) without ever knowing the key.
- **One oracle bit is enough.** A boolean difference (error text, status, timing,
  content-length) per query decrypts whole messages; don't need the key.
- **Reuse is the whole game.** Reused keystream (CTR/stream), reused GCM/ECDSA nonce, key
  reused across contexts — each collapses the security to algebra you can do offline.
- **"Random" is a claim to test, not a fact.** Harvest tokens, check the clock, fingerprint
  the PRNG. Mersenne Twister and `java.util.Random` are fully recoverable from output.
- **Keep PoCs scoped:** forge *your own* test token, decrypt *your own* cookie, use your
  own collaborator host. Prove the ceiling with the least-invasive demo.

## Impact ladder (what to aim for in a report)

`tamper one byte` → decode/decrypt an "encrypted" value → **forge a valid token/cookie/
signature** → change `user_id`/`role`/`isAdmin` inside an authenticated blob →
**authentication bypass / privilege escalation / account takeover** → recover a signing
key (length extension, GCM/ECDSA nonce reuse) → **forge arbitrary trusted messages** (any
user, any API request) → decrypt stored secrets / PII at rest. Always state the
*highest demonstrated* impact with a safe PoC on your own account.

## Legend of symbols

- `‹…›` — placeholder you replace (`‹YOUR-HOST›`, `‹CIPHERTEXT-B64›`, `‹N›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-or-math quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
