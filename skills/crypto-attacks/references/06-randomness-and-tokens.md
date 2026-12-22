# Randomness & Token Prediction

"Random" is a claim to test, not a fact. Web apps mint reset tokens, session IDs, CSRF
tokens, API keys, OAuth `state`, invite codes — and constantly build them from
**non-cryptographic PRNGs**, **predictable seeds**, or **too little entropy**. If you can
predict a *future* or *another user's* token, you get account takeover with no "crypto"
math at all. This pairs with **`../auth`** (the reset/OTP/session flow) — this file owns the
randomness mechanics.

Primary research:
[Argyros–Kiayias, "I Forgot Your Password" (USENIX 2012)](https://www.usenix.org/conference/usenixsecurity12/i-forgot-your-password-randomness-attacks-against-php-applications) ·
[OWASP/Android: weak PRNG](https://developer.android.com/privacy-and-security/risks/weak-prng).

---

## 1. CSPRNG vs PRNG — know which the app used

| Language | ❌ Predictable (never for secrets) | ✅ CSPRNG (correct) |
|---|---|---|
| JS/Node | `Math.random()` | `crypto.randomBytes`, `crypto.getRandomValues`, `crypto.randomUUID` |
| PHP | `rand()`, `mt_rand()`, `lcg_value()`, `uniqid()` | `random_bytes()`, `random_int()` |
| Python | `random.*` (Mersenne Twister) | `secrets.*`, `os.urandom` |
| Java | `java.util.Random` (48-bit LCG) | `java.security.SecureRandom` |
| Ruby | `rand`, `Random` | `SecureRandom` |
| Go | `math/rand` | `crypto/rand` |
| C# | `System.Random` | `RandomNumberGenerator` / `RNGCryptoServiceProvider` |

⚑ `SecureRandom` can still be misused: `new SecureRandom(seed)` with a known/low-entropy
seed, or Android's old `SecureRandom` bug (CVE-2013-7372, Bitcoin wallet thefts). ⚑
`uniqid()` is just microtime-derived → predictable. ⚑ UUIDv4 from a weak RNG is not random.

**First question on any token:** *what function produced it?* Grep source/JS, check docs,
or infer from structure (§4–6).

---

## 2. Mersenne Twister state recovery (PHP mt_rand, Python random) ★

MT19937 is deterministic: observe **624 consecutive 32-bit outputs**, "untemper" them, and
you've cloned the generator — predict all future (and past) outputs.
```python
# Python 'random' / any MT19937 — recover state with randcrack
from randcrack import RandCrack
rc = RandCrack()
for v in observed_32bit_outputs[:624]:   # must be consecutive getrandbits(32)-equivalent
    rc.submit(v)
print(rc.predict_getrandbits(32))        # next outputs → next tokens
```
**PHP `mt_rand`:** outputs are 31-bit and tempered; tools like
`php_mt_seed` brute the **seed** (if seeded, e.g. `mt_srand(time())`) far faster than full
state recovery. Partial/truncated outputs (e.g. a token using only some bytes) → use the
Argyros–Kiayias truncated-MT state-recovery technique.
⚑ You need outputs that are actually consecutive raw PRNG draws; if the app transforms each
output (mod, substring, charset map) you must invert that mapping first.

---

## 3. `java.util.Random` 48-bit seed solve ★

`java.util.Random` is a **linear congruential generator** with only a **48-bit** seed:
`seed = (seed*0x5DEECE66D + 0xB) & ((1<<48)-1)`. Two consecutive outputs pin the seed
(brute the top 16 bits, or solve directly), then the entire stream is deterministic.
```
nextInt() gives 32 bits of the 48-bit state → with ~2 outputs, recover seed → predict all
```
Real cases: JHipster/Apache Commons `RandomStringUtils` built tokens on a predictable RNG —
one observed token let a PoC derive others (14.6k vulnerable apps on GitHub).
[PortSwigger: JHipster Kotlin token prediction](https://portswigger.net/daily-swig/app-generator-tool-jhipster-kotlin-fixes-fundamental-cryptographic-bug).

---

## 4. Time-seeded token prediction ★

If a PRNG is seeded from the clock (`srand(time())`, `mt_srand(time())`,
`new Random(System.currentTimeMillis())`, `random.seed(time.time())`), the seed space is
tiny — the few seconds around the request. Brute it:
```python
import random, time
observed = "‹token-the-app-issued-to-you›"
now = int(time.time())
for t in range(now-10, now+2):
    random.seed(t)
    if gen_token_like_the_app() == observed:
        print("seed =", t)  # now generate the VICTIM's token by seeding at their request time
```
Combine with a **timestamp signal** you can observe (HTTP `Date` header, a visible
`created_at`, email send time) to pin the victim's seed window tightly.

---

## 5. Predictable reset / session / CSRF token patterns ★

Recognize and exploit homemade token schemes:
- `md5(email)`, `md5(email+timestamp)`, `md5(username+secret?)`, `sha1(userid.time())` →
  compute the victim's token directly once you know the inputs (email is known; time is
  observable; constant parts cancel across your own test tokens).
- **Counter / sequential** session IDs or API keys → enumerate neighbors (also IDOR).
- **Timestamp-embedded** tokens → predict issuance window.
- **Short tokens** (6–8 chars, or 4-digit OTP) → brute if rate limits are weak (`../auth`).
- **Token = base64(userid:expiry)** with no/weak MAC → forge (this is really `05`/`08`).

**Workflow:** mint many tokens *for your own account*, reverse the construction, then
produce the *victim's* token from public inputs. Verify entropy empirically — don't trust
length. A 32-hex token with only `time()` of entropy is ~30 bits, not 128.

---

## 6. UUID attacks ★

UUID **version** is the 13th hex digit (`xxxxxxxx-xxxx-Vxxx-…`):
- **v1 / v2 (time-based):** encode a 60-bit timestamp + clock sequence + the host **MAC
  address**. Given one v1 UUID (or the server's MAC via any v1 it emits), you can **narrow
  and guess** other UUIDs issued around a known time — dangerous for reset/invite/object
  tokens. Tools: `uuidtools`, custom search over the timestamp/clock-seq space.
- **v3/v5 (hash of name):** deterministic — if you know the namespace+name, you reproduce
  the UUID exactly. Enumerate if names are guessable (emails, ids).
- **v4 (random):** safe *only* if from a CSPRNG; a v4 built on `Math.random`/MT is
  predictable (§2).
```
token …-11ef-… (version '1') → time-based → reconstruct node/time, brute clock seq → neighbors
```

---

## 7. Insufficient entropy & nonce reuse (tokens)

- **Low entropy:** measure it — collect N tokens, check unique-char positions, run through
  `ent`/a quick chi-square, or just see if a few hundred samples collide. Collisions ⇒
  broken.
- **Nonce/`state` reuse:** OAuth `state`, CSRF nonces, or signing nonces reused or fixed →
  CSRF defeat, OAuth code injection (`../oauth-saml`), or (for ECDSA) key recovery (`07`).
- **Seeded-once, served-many:** a per-process seed used for all users' tokens → recover it
  from your own tokens, predict everyone's.

---

## 8. From prediction to impact

```
weak token source → recover PRNG state / seed / construction (from YOUR tokens)
  → compute the VICTIM's reset token  → reset their password  → ATO (chain with ../auth)
  → or predict session/API token      → impersonate
  → or predict CSRF/state              → CSRF / OAuth code injection
```

> Harvest tokens only for your own test accounts to reverse the scheme; demonstrate victim
> prediction against a second account you control. Never pull real users' tokens.
