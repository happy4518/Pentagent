# Padding Oracles & CBC Manipulation

CBC is the richest source of applied-crypto web bugs because its decryption is both
**malleable** (each plaintext byte is XORed with the previous ciphertext block) and often
**unauthenticated** and **chatty about padding**. This file covers: detecting a padding
oracle, the decrypt + forge math, driving padbuster, and CBC bit/byte-flipping and IV
tricks that don't even need an oracle.

Foundation: Vaudenay's 2002 padding-oracle result; OWASP "Fun with Padding Oracles"; the
2010 ASP.NET MVC `ScriptResource.axd` oracle (MS10-070). See
[Wikipedia: Padding oracle attack](https://en.wikipedia.org/wiki/Padding_oracle_attack)
and [OWASP: Fun with Padding Oracles](https://wiki.owasp.org/images/e/eb/Fun_with_Padding_Oracles.pdf).

---

## 1. CBC in one diagram

```
Encrypt:  C_i = E_k(P_i ⊕ C_{i-1})          C_0 chains from the IV
Decrypt:  P_i = D_k(C_i) ⊕ C_{i-1}          P_1 = D_k(C_1) ⊕ IV
```
Two facts do all the work:
1. **`C_{i-1}` is XORed straight into `P_i` after decryption.** Change a byte of `C_{i-1}`
   → the *same* byte of `P_i` changes by the same XOR (and `C_{i-1}`'s own block becomes
   garbage). → **bit-flipping** and **the oracle's lever**.
2. **PKCS#7 padding is validated on the decrypted bytes.** If the server tells you
   (directly or via a side effect) whether padding was valid, each query reveals one bit
   about `D_k(C_i)`. → **padding oracle**.

---

## 2. Detecting a padding oracle

You need to distinguish **"padding invalid"** from **"padding valid but the plaintext was
garbage/unexpected"**. Any observable that splits those two cases is an oracle.

**Signals (in rough order of how often they work):**
- Different **HTTP status** (500 vs 200/302/403) when you corrupt the last block.
- Different **error string** ("padding is invalid and cannot be removed",
  "decryption failed", generic "error") vs a later app-level error.
- Different **response length** or body.
- **Timing** delta — padding checked first (fast fail) vs full processing (slow) — the
  stealthy oracle; measure with many samples.
- A **redirect vs an error page**.

**Probe procedure (manual):**
1. Take the ciphertext (with its IV). It's `IV | C_1 | C_2 | … | C_n`.
2. Submit unchanged → note the "happy" and "valid-but-wrong" responses.
3. Flip the **last byte** of the **second-to-last** block (`C_{n-1}`). This corrupts the
   last plaintext byte → almost always breaks padding.
   - Distinct new response → **oracle present**.
4. Confirm: flip a byte in an *earlier* block instead — if that changes the padding
   response too, you really are seeing padding validation (not just "any corruption =
   500"). The cleanest oracle reacts only to the final block's padding.

⚑ If *any* corruption yields the same generic 500, you may still have a **timing** oracle
or no oracle at all — try timing, else pivot to bit-flipping (no oracle needed, §5).

---

## 3. Decrypting one block (the math)

To decrypt block `C_i`, you attack the pair `(C_{i-1}, C_i)`. Call the attacker-controlled
preceding block `C'` (start it all zero). The server computes
`P' = D_k(C_i) ⊕ C'`. You never learn `D_k(C_i)` directly, but the oracle tells you when
`P'` ends in **valid padding**.

**Last byte:** vary `C'[15]` through 0..255. Exactly one value makes `P'` end in `0x01`
(valid 1-byte pad) → oracle says "valid". Then:
```
D_k(C_i)[15] = C'[15] ⊕ 0x01
P_i[15]      = D_k(C_i)[15] ⊕ C_{i-1}[15]      ← the real plaintext byte
```
⚑ False positive: a found `C'[15]` might be producing `0x02 0x02` by luck. Disambiguate by
also flipping `C'[14]` — if the "valid" still holds, it was really `0x01`.

**Next byte:** now force the last byte to `0x02` (set
`C'[15] = D_k(C_i)[15] ⊕ 0x02`) and brute-force `C'[14]` until the oracle accepts
`… 0x02 0x02`. Then `D_k(C_i)[14] = C'[14] ⊕ 0x02`. Repeat down to byte 0. **≤256 queries
per byte, ≤16 bytes per block** — whole message in minutes.

Chain over all blocks (use the real `C_{i-1}` to convert `D_k(C_i)` into `P_i`). To decrypt
the **first** block use the IV as `C_{i-1}`; if the IV isn't given, you can still recover
`D_k(C_1)` but not `P_1` without it.

---

## 4. Forging ciphertext (CBC-R) — encrypt arbitrary plaintext

The same oracle that decrypts also **encrypts chosen plaintext with no key**. Once you can
compute `D_k(C_i)` for any block `C_i` (via §3), pick your desired plaintext `P*` and
solve for the preceding block:
```
want P_i = P*  →  choose C_{i-1} = D_k(C_i) ⊕ P*
```
Work **right to left**: pick a final `C_n` (any 16 bytes), oracle-decrypt it to get
`D_k(C_n)`, set `C_{n-1} = D_k(C_n) ⊕ P*_last`; now treat `C_{n-1}` as the next block to
decrypt, and so on, down to a forged IV for the first block. Result: a brand-new, valid
ciphertext that decrypts to **your** plaintext (e.g. `{"user":"admin","role":"admin"}`
padded correctly). This is how a padding oracle becomes **token/cookie forgery → ATO**.

---

## 5. CBC bit-flipping / byte-flipping (no oracle needed)

If the ciphertext is **unauthenticated** (no MAC/GCM) and you can *predict or know* part of
the plaintext, you tamper directly — no oracle, often one request.

**Mechanism:** to change plaintext byte `P_i[j]` from known `old` to desired `new`, flip
the corresponding byte of the **previous** ciphertext block:
```
C_{i-1}[j]  :=  C_{i-1}[j] ⊕ old ⊕ new
```
This also **destroys** block `C_{i-1}`'s own plaintext (it becomes random). So flip in a
block whose garbling you can tolerate (padding, a throwaway field, or a region the app
ignores).

**Classic uses:**
- Cookie `…&role=user&…` → flip bytes to `…&role=admin…` (pad/pack the lengths).
- `admin=0` → `admin=1`; `price=0100` → tamper a digit; `user=guest ` → shift a flag.
- Login-as: flip the username/role field while sacrificing an adjacent, unchecked block.

**The PortSwigger-style trick** when you must preserve *every* block: put your target in
block `N`, flip `C_{N-1}` to fix block `N`, which garbles block `N-1`; then if you also
control the content of block `N-1`'s plaintext via an oracle or a second controllable
field, repair it — or simply arrange the garbled block to land on a don't-care field.

**First-block tamper = IV manipulation:** block 1's XOR mask is the **IV**. If the IV is
sent with the ciphertext (very common), flipping the IV flips block-1 plaintext **with no
collateral damage** — the cleanest bit-flip of all.
```
IV[j] := IV[j] ⊕ old ⊕ new      # changes P_1[j], nothing else garbles
```

---

## 6. IV attacks

- **Attacker-controlled IV** → free, clean tamper of the first plaintext block (above).
- **Static / hardcoded IV** → first blocks of different messages under the same key relate
  predictably; combined with chosen plaintext this leaks info and enables some forgeries.
  (More in `04` static-IV.)
- **IV = Key** (a real, common misconfig, e.g. older Rails `MessageEncryptor`, many
  tutorials): if you can recover the IV (sometimes it's derivable, or equals a known
  value) you've recovered the key. Even without that, predictable IVs undermine CBC's
  semantic security. Flag any scheme that sets `iv = key` or a constant.
- **Predictable IV** (counter, timestamp, or "the previous ciphertext's last block" —
  TLS 1.0 BEAST) → chosen-plaintext distinguishing / decryption in interactive settings.

---

## 7. Driving padbuster (and friends)

`padbuster` automates §3/§4 against an HTTP oracle.

**Decrypt an encrypted cookie:**
```bash
padbuster https://‹target›/page "‹URL-ENC-CIPHERTEXT›" 16 \
  -cookies "auth=‹URL-ENC-CIPHERTEXT›" -encoding 0
# 16 = block size (bytes). -encoding: 0=base64 1=lower-hex 2=upper-hex 3=.NET-urltoken-b64
# padbuster auto-detects the oracle by clustering responses; pick the "invalid padding" signature when prompted.
```
**Forge (encrypt) chosen plaintext → a valid cookie:**
```bash
padbuster https://‹target›/page "‹SAMPLE-CIPHERTEXT›" 16 \
  -cookies "auth=‹SAMPLE-CIPHERTEXT›" -encoding 0 \
  -plaintext '{"user":"admin","role":"admin"}'
```
**Useful flags:** `-error "‹padding error substring›"` (pin the oracle signal),
`-noiv` (ciphertext has no prepended IV), `-post "‹body›"`, `-headers`, `-proxy`,
`-usebody` (use body not status for the oracle), `-log`, `-threads`.

⚑ Oracle in a **header/JSON/body field** instead of a cookie: use `-post`/`-headers`, or
script it with the Python snippet in `09` (any boolean `oracle(ciphertext)->bool` works).
⚑ Watch rate limits; the attack is query-heavy (≈ `256×16×blocks`). Thread carefully and
stay inside program limits.

Alternatives: **python-paddingoracle**, **PadBuster**, Bletchley, or a 30-line custom
script (`09`) when the oracle lives somewhere padbuster can't reach.

---

## 8. Quick decision flow

```
unauthenticated CBC ciphertext?
 ├─ padding error/timing observable?  → padding oracle: decrypt (§3) + forge (§4) [padbuster]
 ├─ know/predict some plaintext?      → bit-flip tamper (§5); IV present? flip the IV (§6)
 └─ neither, but IV reused/static?    → §6 + chosen-plaintext (interactive)
authenticated (MAC/GCM)?              → attack the MAC/nonce instead (05 / 04-D)
```
