# Methodology & Tooling

A repeatable end-to-end workflow for testing JWT implementations, plus the tools that
make each step fast. Legend: `‹…›` placeholder · `⚑` · `★`.

---

## End-to-end workflow

### 1. Find & capture tokens
- Proxy everything through **Burp** (or Caido/ZAP). Log in, log out, reset password,
  step-up — capture tokens from each flow.
- Locate tokens in `Authorization: Bearer`, cookies, request bodies, `localStorage`/
  `sessionStorage`, and custom headers. Burp search regex (Regex + case-sensitive):
  ```
  [= ]eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9._-]*
  ```
- **Grab two+ tokens** for the same user/key (needed for `sig2n` public-key derivation).

### 2. Decode & profile
- `jwt_tool ‹JWT›` (or jwt.io / Burp JWT Editor). Record:
  - `alg` (HS? RS/ES/PS? none? EdDSA?),
  - key-source headers present (`kid`/`jku`/`jwk`/`x5u`/`x5c`/`x5t`),
  - authorization-bearing claims (`role`/`sub`/`user_id`/`scope`/`aud`/`iss`),
  - temporal claims (`exp`/`nbf`/`iat`/`jti`).
- Pull the public key / JWKS: hit `/.well-known/jwks.json`, `/jwks.json`,
  `/oauth2/v1/keys`, the OIDC discovery doc, or the TLS cert.

### 3. Attack the signature/verification first (fastest wins)
Decode drives the branch:
- **Any alg** → is it verified at all? keep-sig tamper (`02` §1), `alg:none` (`-X a`),
  null sig (`-X n`), blank key (`-X b`).
- **RS/ES/PS** → key confusion (`-X k -pk public.pem`); derive key via `sig2n` if
  unpublished; psychic sig for ES on Java (`-X p`).
- **HS** → brute the secret (hashcat `-m 16500` / `jwt_tool -C`), then re-sign.

### 4. Attack the key source
- `kid` present → traversal (`/dev/null`), SQLi, cmdi, LFI, force-known-key (`04`).
- `jku`/`x5u` → host a JWKS/cert (`-X s -ju`), allowlist bypass, SSRF.
- `jwk`/`x5c` → embed self-signed key (`-X i`).

### 5. Attack the claims / logic
Even if the signature holds, test validation with the *real* token: expired replay,
`nbf` future, `aud`/`iss` unchecked, `jti` replay, cross-service reuse (`05`).

### 6. Weaponize + escalate
Tamper the authorization claim, prove privesc/ATO/IDOR against your own test account,
state the highest demonstrated impact (`07`).

### 7. Document
Original + forged token (decoded), exact forge commands, the request/response showing
acceptance, impact, remediation (`07` checklist).

---

## jwt_tool (`/home/ram/jwt_tool`) ★

The owner's primary JWT tool. `python3 /home/ram/jwt_tool/jwt_tool.py` (alias `jtool`).
Config and custom keys/JWKS live in `/home/ram/.jwt_tool/`:
`jwtconf.ini` (set `jwksloc`/`jwksdynamic` for your hosted JWKS, `httplistener` for a
Collaborator/RequestBin, `proxy = 127.0.0.1:8080` to route through Burp),
`jwttool_custom_jwks.json`, and RSA/EC public+private PEMs.

**Flags that matter:**
| Flag | Purpose |
|------|---------|
| `‹JWT›` (no flag) | decode + quick checks |
| `-T` | tamper (interactive edit of header/payload/timestamps) |
| `-I -hc/-pc ‹claim› -hv/-pv ‹val›` | inject/update a header (`-hc/-hv`) or payload (`-pc/-pv`) claim; value can be a file (fuzz) |
| `-S hs256\|rs256\|es256\|ps256` | sign the result (`-k` secret, `-p` password, `-pr` private key, `-kf` key file) |
| `-X a\|n\|b\|p\|s\|k\|i` | exploit: alg:none / null-sig / blank-pw / psychic / spoof-JWKS / key-confusion / inject-JWK |
| `-C -d/-p/-kf` | crack HMAC secret (dict / single / key-file) |
| `-V -pk/-jw` | verify a signature against a public key / JWKS |
| `-ju ‹URL›` | JWKS URL for the spoof (`-X s`) attack |
| `-pk / -pr / -jw` | public key / private key / JWKS file for asymmetric ops |
| `-M pb\|er\|cc\|at` | scan a live target: playbook / fuzz-errors / fuzz-common-claims / all-tests |
| `-t ‹URL›` / `-r ‹file›` | send the forged token to a URL, or base it on a saved raw HTTP request (auto-populates) |
| `-rc / -rh / -pd` | request cookies / headers / POST data to carry the token |
| `-cv ‹text›` | canary string that marks a successful response |
| `-rt ‹n›` / `-np` / `-nr` | rate limit / no-proxy / no-redirect |
| `-Q jwttool_‹id›` | query the logfile for a past request's details |
| `-b` | output the token only (scripting) |

**Canonical runs:**
```bash
jtool ‹JWT›                                              # recon
jtool -t https://‹t›/ -r req.txt -M pb                   # playbook audit from a saved request
jtool ‹JWT› -X k -pk public.pem                          # key-confusion forge
jtool ‹JWT› -C -d rockyou.txt                            # crack HS secret
jtool ‹JWT› -I -pc role -pv admin -S hs256 -k "‹secret›" # tamper + re-sign
```
⚑ On first run jwt_tool generates the config, logfile, and a key set. To automate the
`jku`/JWKS attacks, host `jwttool_custom_jwks.json` and set its URL as `jwksloc`.
Full methodology: the [JWT Attack Playbook wiki](https://github.com/ticarpi/jwt_tool/wiki).

---

## hashcat (secret cracking) ★

```bash
hashcat -a 0 -m 16500 token.jwt wordlist.txt                       # dictionary
hashcat -a 0 -m 16500 token.jwt wordlist.txt -r rules/best64.rule  # + rules
hashcat -a 3 -m 16500 token.jwt '?a?a?a?a?a?a'                     # mask / brute (short secrets)
```
Mode **16500** = JWS HMAC. Feed the *entire* JWT as the hash line. John the Ripper:
`john --format=HMAC-SHA256` after `jwt2john`, or use jwt_tool's built-in `-C`.

---

## Burp Suite — JWT Editor extension ★

Install **JWT Editor** (BApp store). It adds:
- a **JWT** tab in Repeater/Proxy to decode and edit header/payload live, then re-sign;
- a **JWT Editor Keys** tab to generate/import RSA/EC/symmetric keys (New RSA Key →
  paste JWK → export **PEM**);
- one-click **Attacks**: *Embedded JWK* (`jwk` injection), *none* signing, *Sign* with a
  chosen key.
- **Algorithm-confusion recipe:** New RSA Key (paste the server's JWK) → copy PEM →
  Decoder: base64-encode the PEM → New Symmetric Key → Generate → replace `k` with the
  base64(PEM) → in the JWT tab set `alg:HS256` and **Sign** with that symmetric key.
Burp's own JWT guidance:
[Working with JWTs in Burp Suite](https://portswigger.net/burp/documentation/desktop/testing-workflow/vulnerabilities/session-management/jwts).

Also useful: **Collaborator** (confirm `jku`/`x5u` SSRF and blind `kid` cmdi), and
**JWT Scanner**/**JSON Web Tokens** BApps for automated checks. For API scale, Nuclei has
JWT templates (alg:none, weak-secret, known-CVE).

---

## Public-key derivation

When the server never publishes its RSA public key, recover candidates from two tokens:
```bash
docker run --rm -it portswigger/sig2n ‹token1› ‹token2›   # PortSwigger simplified sig2n
git clone https://github.com/silentsignal/rsa_sign2n      # original jwt_forgery.py
python3 rsa_sign2n/standalone/jwt_forgery.py ‹token1› ‹token2›
```
Each candidate prints a PEM (X.509 + PKCS1) and a forged HS256 token; one is accepted —
use its key for the confusion attack (`03` §B1/§B2).

---

## Scaling across a wide scope (bug bounty)

```
collect subdomains → crawl + history → grep responses for eyJ... tokens
   → decode each, bucket by alg + key-source headers present
   → for each bucket, run jwt_tool -M at from a saved request (alg:none, confusion, kid, blank, null, psychic)
   → brute HS secrets with hashcat across all captured HS tokens
   → manual key-source + claim-validation review on anything interesting
   → escalate confirmed forges to privesc/ATO/IDOR
```
⚑ A scanner "hit" (e.g. alg:none accepted on a page) still needs a proof that a *forged
authorization* actually works against a protected endpoint before you report it. Keep all
activity within the authorized scope, route OOB to your own collaborator, and respect
rate limits.
