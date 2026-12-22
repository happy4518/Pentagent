# Hash & MAC Attacks

Hashes and MACs are where apps try to guarantee **integrity/authenticity** — signed
cookies, API request signatures, download URLs, password storage. The bugs come from
**building the MAC wrong** (naive prefix-keyed hash), **not verifying it**, **comparing it
unsafely**, **truncating it**, or using **crackable password hashes**.

---

## 1. Hash length extension ★

**Vulnerable construction:** `MAC = H(secret ‖ message)` where `H` is a **Merkle–Damgård**
hash: **MD4, MD5, RIPEMD-160, SHA-0, SHA-1, SHA-256, SHA-512, WHIRLPOOL**. These hashes
process message blocks sequentially and expose their full internal state as the output —
so from `H(secret‖msg)` and `len(secret‖msg)` you can **continue hashing** and compute a
valid `H(secret ‖ msg ‖ padding ‖ attacker-data)` **without knowing `secret`**.

Not vulnerable: **HMAC** (nests the hash, masking the internal state) and **SHA-3/Keccak**
(sponge, not Merkle–Damgård). A *suffix* MAC `H(message‖secret)` resists length extension
but is weak to hash collisions instead.
[SANS: Hash Length Extension Attacks](https://isc.sans.edu/diary/22792) ·
[Length extension attack (Wikipedia)](https://en.wikipedia.org/wiki/Length_extension_attack) ·
[HMAC (Wikipedia)](https://en.wikipedia.org/wiki/HMAC).

**Where it bites in web apps:** signed query strings / cookies like
`?user=bob&role=user&sig=‹H(secret‖"user=bob&role=user")›`, download tokens
`?file=a.pdf&sig=…`, API signatures `sig=sha256(secret‖canonical_request)`. If appending
`&role=admin` / `&file=/etc/passwd` to the data and producing a matching `sig` is accepted
→ length extension.

**Exploit with hash_extender (iagox86):**
```bash
# Known: data="count=10&user=bob", known MAC (hex), you want to append "&admin=true".
# Secret length unknown → loop it.
for L in $(seq 8 40); do
  hash_extender -d 'count=10&user=bob' -s ‹KNOWN-MAC-HEX› -a '&admin=true' \
    -f sha256 -l $L --out-data-format=html
done
# Output per L: a new (data, signature) pair. Submit each; one length yields acceptance.
```
⚑ `--out-data-format=html` URL-encodes the glue (the `\x80..\x00 len` padding bytes) so it
survives in a query string/cookie. ⚑ The forged data *contains* the Merkle–Damgård padding
bytes between the original message and your appendix — the app must tolerate them in the
parsed value (most do: duplicate param wins, trailing junk ignored). ⚑ You must know (or
brute) the **secret length**; the SANS walkthrough brute-forced 10–40 bytes and found 34.

**Manual / library:** `hashpumpy` (Python), `hlextend.py`:
```python
import hashpumpy
new_sig, new_msg = hashpumpy.hashpump(known_sig, b'count=10&user=bob', b'&admin=true', keylen)
```

---

## 2. HMAC vs naive hash (and how to tell) ★

- `H(secret‖msg)` (naive prefix) → **length extension** (§1).
- `H(msg‖secret)` (suffix) → length-extension-safe but **collision-weak** (find
  `msg≠msg'` with `H(msg)=H(msg')` → same MAC).
- `HMAC(secret,msg)` → resists both; the only generic attack is **brute-forcing the key**
  (short/dictionary keys only) or a **timing** compare flaw (§4).

**Diagnostic:** if a length-extension forge (§1) ever works, it's naive prefix. If it never
works across all secret-length guesses, assume HMAC/SHA-3 and pivot to key brute-force
(`04` §5 / `09`) or timing (§4).

---

## 3. Signature/MAC stripping & "not verified" ★

The most common MAC bug is the app **not checking it** (or checking it only sometimes):
- **Empty/absent MAC accepted:** send `data.` (empty sig) or drop the `sig` param entirely.
- **MAC checked only on some code paths** (e.g. verified on login but not on a secondary
  endpoint that reads the same cookie).
- **Algorithm downgrade:** a `alg`/`type` field selects the MAC; set it to `none`/`plain`
  (the JWT `alg:none` analogue — see `../jwt`).
- **Verify-by-recompute mismatch:** app recomputes the MAC but compares the wrong field, or
  URL-decodes/normalizes inconsistently so a tampered value still matches.

Always test: tamper the data, *remove* the MAC, *blank* the MAC, and *duplicate* the
parameter, independently.

---

## 4. Timing side channel on comparison ★

A non-constant-time comparison (`==`, `strcmp`, early-exit byte loop) over a MAC/token
leaks how many leading bytes are correct via response time. Recover the valid MAC one byte
at a time:
1. Fix all bytes to `00`, vary byte 0 over 256 values, send each many times, keep the one
   with the largest median time → correct byte 0.
2. Repeat for byte 1, etc. (`256 × N_samples × MAC_len` requests).
```python
# pseudo: for each position, pick the guess byte with the max median round-trip time
```
⚑ Network jitter swamps the signal; take many samples, use medians/percentiles, and
co-locate when possible. Works best on LAN/API gateways; still demonstrable remotely with
enough samples (see `A6` probe).

---

## 5. MAC truncation & collision abuse

- **Truncated compare:** app checks only `sig[:8]` (or first few hex) → brute a match in
  feasible queries, or offline if you know the construction. Flag any `startswith`/prefix
  compare.
- **Short MAC output:** 32–64-bit custom MACs → blind forgery by resubmission.
- **Collision MAC (suffix construction):** find two messages with the same hash → they
  share the MAC; abuse where the app trusts "same MAC ⇒ same meaning".

---

## 6. MD5 / SHA-1 collision abuse ★

MD5 (and SHA-1, SHAttered 2017) are broken for collision resistance. **Chosen-prefix
collisions** (Marc Stevens' `hashclash`) let you build two *meaningfully different* blobs
with the same hash.
- **"Signed by hash" bypass:** systems that identify/authorize artifacts by MD5/SHA-1
  (allowlists, dedup, license checks) can be fooled with a benign + malicious pair.
- **Certificate/update forgery** (Flame malware used an MD5 chosen-prefix collision).
- **Upload allowlist bypass:** if an uploader trusts a file's MD5 to decide handling.

⚑ Collisions are *not* preimages — you can't match an *existing* hash of someone else's
value; you craft a *pair* you control. Useful only where you supply both/one side.

---

## 7. Password-storage attacks

### 7.1 bcrypt 72-byte truncation ★
bcrypt silently ignores input beyond **72 bytes**. Consequences:
- Two passwords sharing a 72-byte prefix are **equivalent** → login with a truncated or
  padded variant.
- Pre-hashing schemes (`bcrypt(base64(sha256(pw)))`) can cap entropy or, if the pre-hash
  output + pepper exceeds 72 bytes, **ignore the pepper** → auth bypass (cf. Okta
  AD/LDAP DelAuth bypass CVE-2024-... where a long `username+password` crossed 72 bytes and
  the password became irrelevant for cached auth).
```
"AAAA…(72)…" and "AAAA…(72)…+Z" verify identically under bcrypt
```

### 7.2 Fast-hash / unsalted cracking ★
MD5/SHA1/SHA256 as password hashes are GPU-crackable; unsalted enables rainbow tables and
shared-hash identification across users.
```bash
hashcat -m 0    hashes rockyou.txt            # raw MD5
hashcat -m 100  hashes rockyou.txt            # raw SHA1
hashcat -m 1400 hashes rockyou.txt            # raw SHA256
hashcat -m 10   hashes rockyou.txt            # md5($pass.$salt)
hashcat -m 3200 hashes rockyou.txt            # bcrypt (slow — only if leaked & worth it)
john --format=... --wordlist=rockyou.txt hashes
```
Identify first: `hashid`, `hash-identifier`, or by length (32-hex=MD5, 40=SHA1, 64=SHA256,
`$2b$`=bcrypt, `$argon2`=argon2, `$6$`=sha512crypt).

### 7.3 Salt & pepper flaws
- **No salt** → identical passwords share a hash (spot admins reusing a common password);
  rainbow tables apply.
- **Predictable salt** (username, sequential, timestamp) → precompute per target.
- **No server-side pepper / weak KDF** → a DB leak alone cracks offline; flag absence of
  a slow KDF (bcrypt/scrypt/argon2) and of a secret pepper.

---

## 8. Where each hash/MAC bug shows up

| Surface | Likely flaw | Technique |
|---|---|---|
| `?...&sig=` signed URL/cookie | naive `H(secret‖data)` | length extension (§1) |
| API `X-Signature` header | not verified / timing / naive hash | §3, §4, §1 |
| "remember me" token | stripping / downgrade | §3 |
| password DB dump | fast/unsalted/bcrypt-72 | §7 |
| artifact/license allowlist | MD5/SHA1 identity | §6 |
| custom short MAC | truncation | §5 |

> Forge only your own test token; crack only hashes you are authorized to test; keep
> wordlists and cracking local. Report the construction flaw and the forged PoC.
