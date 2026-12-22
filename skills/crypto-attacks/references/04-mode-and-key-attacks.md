# Mode & Key Attacks (ECB, CTR/Stream, GCM, IV & Key Reuse)

CBC and padding oracles live in `02`. This file covers the rest of the mode-level attack
surface: **ECB** (identical-block detection, byte-at-a-time decryption, cut-and-paste),
**stream/CTR** keystream reuse, **GCM** nonce reuse, and **IV/key-reuse** misuse. All of
these let you decrypt or forge **without the key** because the *mode* was used wrong.

---

## 1. ECB — because blocks are independent

`C_i = E_k(P_i)`. No chaining, no IV. Identical plaintext blocks → identical ciphertext
blocks. That single property gives three attacks.

### 1.1 Detect ECB (one request)
Put ≥2 adjacent blocks of identical bytes into any field that gets encrypted, then look for
repeated 16-byte ciphertext blocks.
```
input : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"   (32 'A')
cipher: ... | 9f2c..a1 | 9f2c..a1 | ...       two equal blocks ⇒ ECB
```
```python
ct = bytes.fromhex(hexct); blocks=[ct[i:i+16] for i in range(0,len(ct),16)]
print("ECB" if len(blocks)!=len(set(blocks)) else "not obviously ECB")
```

### 1.2 ECB byte-at-a-time decryption (adaptive chosen-plaintext)
When the server computes `E_k(attacker_input ‖ SECRET)` (e.g. a cookie that appends a
server secret/role after your username), you can peel `SECRET` out **one byte per round**,
no key.

Algorithm (suffix secret, block size `B=16`):
1. Send `B-1` bytes (`"A"*15`). The first unknown secret byte is pushed into position 16,
   so the **first ciphertext block** = `E("AAAAAAAAAAAAAAA" + S0)`.
2. Brute the full block `"A"*15 + X` for `X` in 0..255; the `X` whose ciphertext block
   matches step 1 reveals `S0`.
3. Shorten the pad to `"A"*14` so the known `S0` and unknown `S1` align; brute `S1` as
   `"A"*14 + S0 + X`. Continue, sliding one byte at a time and across blocks.
```python
def decrypt_ecb(oracle, B=16, maxlen=64):
    known=b''
    for i in range(maxlen):
        pad=b'A'*((B-1)-(len(known)%B))
        target=oracle(pad)[:(len(pad)+len(known)+1+B)//B*B]  # block covering next byte
        blk=(len(pad)+len(known))//B
        for x in range(256):
            if oracle(pad+known+bytes([x]))[blk*B:blk*B+B]==target[blk*B:blk*B+B]:
                known+=bytes([x]); break
        else: break
    return known
```
⚑ Prefix secret (`E(SECRET ‖ attacker)`): first find the secret length by watching when a
new block appears, then align from the other side. ⚑ A random prefix the server adds can
be defeated by prepending enough filler to reach a block boundary and detecting it via a
duplicate-block marker.

### 1.3 ECB cut-and-paste forgery
Rearrange whole ciphertext blocks to build a record you couldn't request directly. Classic:
forge `role=admin` in `email=…&role=user`.

1. Learn the layout (where `role=` starts). Choose an email length so `admin` + PKCS#7 pad
   lands as its **own** block:
```
email = "AAAAAAAAAA" + "admin" + "\x0b"*11   → block 2 = E("admin"+pad)
```
2. Make a second request where `role=user` (or the value you want to overwrite) starts a
   fresh block (adjust email length).
3. Splice the `E("admin"+pad)` block over the role block. The decryptor sees
   `…role=admin` with valid padding → **admin cookie forged, no key**.

⚑ Only works when ECB is used *and* the blob is unauthenticated. If there's a MAC, you must
break that too (`05`).

---

## 2. Stream ciphers & CTR — because it's XOR with a keystream

CTR/OFB/CFB and RC4/ChaCha20 produce `C = P ⊕ KS(key, nonce)`. Two consequences:

### 2.1 Bit-flipping (no oracle, no alignment)
Flip a ciphertext bit → the same plaintext bit flips, nothing else changes.
```python
# flip byte j from known old→new
ct = bytearray(ct); ct[j] ^= ord(old) ^ ord(new)
```
Great for `admin=0`→`admin=1`, toggling flags, editing known fields in an unauthenticated
CTR cookie. Cleaner than CBC bit-flipping (no collateral block garble).

### 2.2 Keystream / two-time-pad reuse ★
If the **same (key, nonce)** encrypts two messages, the keystream cancels:
```
C1 ⊕ C2 = P1 ⊕ P2
```
Recover plaintexts by **crib-dragging** (slide a probable word along `P1⊕P2`; where it
yields printable text on both sides, you've found a match) or with any known plaintext:
```python
xored = bytes(a^b for a,b in zip(c1,c2))     # = P1 ⊕ P2
# know P1? → P2 = C2 ⊕ (C1 ⊕ P1) = C2 ⊕ KS
ks  = bytes(c^p for c,p in zip(c1,p1))
p2  = bytes(c^k for c,k in zip(c2,ks))       # decrypt the other message, forge new ones
```
Any field you can control in one message (known plaintext) → recover the keystream →
decrypt and **re-encrypt arbitrary plaintext** of equal length on that stream. This is a
full compromise of every message sharing the nonce.

### 2.3 When reuse happens in the wild
- Nonce = fixed constant, or `0`, or derived only from the key.
- Nonce = counter that resets (per-boot, per-deploy) or wraps.
- Same message key reused across users/sessions for "encrypted" cookies.
- RC4 with a per-message key = long-term-key ‖ IV (WEP-style) → related-key leakage.

---

## 3. AES-GCM — secure until a nonce repeats

GCM = CTR encryption + a GHASH tag over `H = E_k(0^128)`. It's an excellent AEAD **until a
nonce is reused under one key**, which is a realistic misuse (random 96-bit nonces collide
after enough messages; counters reset on redeploy).

### 3.1 Nonce reuse → authentication-key recovery ("forbidden attack") ★
With two messages sharing `(key, nonce)`, the tag equations become a polynomial over
GF(2^128) whose unknown is the subkey `H`. Solving it (root-finding over the field) yields
`H`, and with `H` you can **forge a valid tag for any ciphertext you choose** — without the
master key. You also lose confidentiality of the colliding messages (CTR two-time pad,
§2.2).
```
(C1,T1),(C2,T2) with same nonce → build poly in H from the GHASH relation → factor → H
→ forge T* for arbitrary C*  (see Joux "forbidden attack"; Böck/Zauner/Devlin 2016)
```
Tooling: `nonce-disrespecting-adversaries` (Joux-attack implementation), or SageMath over
`GF(2^128)` with the GCM polynomial. 2016 internet scans found 70k+ HTTPS servers emitting
repeated/random GCM nonces.
[Nonce-Disrespecting Adversaries (Black Hat 2016)](https://www.blackhat.com/docs/us-16/materials/us-16-Devlin-Nonce-Disrespecting-Adversaries-Practical-Forgery-Attacks-On-GCM-In-TLS.pdf).

### 3.2 Truncated tags
GCM allows tag truncation (down to 32 bits in some configs). Short tags → **blind forgery**:
resubmit a chosen ciphertext with random short tags; acceptance probability ≈ `2^-t`, and
each successful forgery leaks more of `H` (Ferguson). Flag any system using <96-bit tags.

### 3.3 AAD confusion
GCM's associated data is authenticated but not encrypted. If the app puts a security-
relevant field (role, tenant) in AAD but the verifier doesn't actually bind/compare it, or
swaps AAD between contexts, you can relocate a valid (ct, tag) to a different AAD. Check
that AAD is *checked*, not merely *present*.

---

## 4. IV attacks (recap + beyond CBC)

- **CBC IV bit-flip** (clean first-block tamper) and **IV = key** → see `02` §5–6.
- **Static IV in CBC/CFB** → identical first blocks across messages leak equality of first
  plaintext blocks; with chosen plaintext, distinguish/decrypt.
- **Predictable IV (counter/time/prev-ct)** → BEAST-style adaptive decryption in
  interactive channels; chosen-boundary attacks.
- **GCM nonce (the "IV")** must be unique per key; reuse → §3.1. A random 96-bit nonce is
  safe only for a bounded number of messages per key (~2^32 before collision risk matters).

---

## 5. Key-reuse & weak-key attacks

**▸ Key reused across contexts.** One secret for cookie encryption *and* CSRF, or the same
HMAC key across microservices/environments → a token valid in one place is valid/forgeable
in another. Cross-service replay. (Mirrors `../jwt` cross-service replay.)

**▸ Weak / guessable key.** Short, dictionary, or default keys fall to offline brute force
against any known `(plaintext, ciphertext)` or `(data, MAC)` pair.
```bash
# HMAC-SHA256 secret (e.g. JWT or cookie MAC) — brute with hashcat
hashcat -m 1450 '‹b64data›.‹b64sig›' wordlist.txt      # JWT mode; adapt for raw cookie HMACs
```

**▸ Hardcoded / leaked key ★.** The fastest "crypto attack" is finding the key. Hunt JS
bundles, source maps, mobile APK/IPA resources, `.git`, `.env`, CI logs, Docker layers,
and public docs.
```bash
grep -rEi 'APP_KEY|SECRET_KEY|JWT_SECRET|HMAC|AES_KEY|ENCRYPTION_KEY|base64:' ‹dump/bundle›
```

**▸ Default-key fingerprints.** Framework defaults (sample `APP_KEY`, demo HMAC secrets,
tutorial IVs) are in public repos — test known defaults first; dev keys shipped to prod are
common.

**▸ Derivable key.** Key = `md5(username)`, `hash(constant)`, or a value exposed elsewhere
in the app → derive and own everything. Always ask: *where does the key actually come
from?*

---

## 6. Decision flow

```
ECB (identical blocks)?        → byte-at-a-time (§1.2) / cut-and-paste (§1.3)
CTR/stream, unauthenticated?   → bit-flip (§2.1); nonce/keystream reused? two-time pad (§2.2)
GCM?                           → nonce reused across msgs? forbidden attack → forge (§3.1)
                                 tag truncated? blind forgery (§3.2); AAD unchecked? relocate (§3.3)
IV controllable/static/=key?   → 02 §5–6
key weak / reused / leaked?    → §5 (often the shortest path — check first)
```
