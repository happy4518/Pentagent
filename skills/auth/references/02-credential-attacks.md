# Credential Attacks & Username Enumeration

How to discover valid identifiers and then guess the matching secret at scale. These are
the "classic" authentication attacks; they only become *practical* once you've defeated
lockout / rate-limiting (`08`). Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha ·
`★` high-signal. Foundation: [PortSwigger — Authentication](https://portswigger.net/web-security/authentication)
and [password-based vulnerabilities](https://portswigger.net/web-security/authentication/password-based).

---

## 1. Username / account enumeration

Knowing *which accounts exist* turns a 2-dimensional guess (user × pass) into a
1-dimensional one, and is itself a reportable info-leak. The app leaks existence through
any observable difference between "valid user" and "invalid user." Probe with a known-good
account (yours) vs a known-bad one and diff everything.

**▸ Message-difference oracle ★.** The error text differs.
```
"Invalid username"            vs   "Invalid password"
"No account with that email"  vs   "Incorrect password"
"User not found"              vs   "Wrong credentials"
```
⚑ Also on **registration** ("email already taken"), **reset** ("if an account exists…"
vs "we sent you an email"), and **email-change**. Check all three, not just login.

**▸ Status-code difference.** `200` for valid user / `403` or `401` for invalid (or vice
versa), even when the body looks identical.

**▸ Response-length / subtle-content difference.** Bodies look the same but differ by a
few bytes (a trailing space, a hidden field, a slightly different template). Sort Intruder
results by length. PortSwigger's lab hinges on `Invalid username or password.` vs
`Invalid username or password` (trailing period).

**▸ Timing oracle ★.** A valid username triggers a real password-hash comparison
(bcrypt/argon2 = tens–hundreds of ms); an invalid one returns early. Measure response time
over many samples; a consistent delta leaks existence even with identical responses.
Amplify by sending an **over-long password** (`'A'*10000`) — the hash runs only for real
users. See [PortSwigger lab: username enumeration via subtly different responses](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-subtly-different-responses)
and [via response timing](https://portswigger.net/web-security/authentication/password-based/lab-username-enumeration-via-response-timing).

**▸ Account-lockout enumeration.** If the app locks (or says "too many attempts") only
for *real* accounts after N tries, the lockout message itself confirms existence — spray
one wrong password N+1 times and watch which users lock.

**▸ Registration / profile / API enumeration.** `/api/users?email=`, `/api/check-email`,
`/username-available`, GraphQL `user(email:)`, autocomplete endpoints, and avatar/gravatar
endpoints all leak existence. Password-reset "code sent" vs "no such user" is the most
common.

**▸ OAuth / SSO enumeration.** "This email is registered with Google — sign in with
Google" vs the password prompt reveals both existence and auth method.

**▸ Enumeration without a login oracle.** Even when login is uniform, *side* flows
(reset, register, change-email, support, newsletter) are often not — enumerate there, then
return to login/brute.

⚑ A uniform response that still differs in **timing** is the most-missed oracle; a uniform
response that differs on **reset/register** is the second.

---

## 2. Password brute force

Guess the password for a known user. Only viable without lockout/rate-limit (`08`).

**▸ Targeted dictionary ★.** Policy-shaped wordlists beat raw rockyou: respect min length
/ complexity rules (generate with `pydictor`, `cupp` for OSINT-based guesses, or filter
`rockyou` to the policy). People satisfy rules predictably: `Companyname2026!`,
`Season+Year!` (`Summer2026!`), `Welcome1`, `Password1!`.

**▸ Credential-from-breach seeding.** Seed the wordlist from the target's known breach
passwords / past patterns (for *your own* account or OSINT), then mutate.

**▸ Hash-shaped login brute** — where the login error leaks a hash or the reset reveals
it, crack offline (`hashcat`) instead of online guessing.

⚑ Online brute is noisy and slow; prefer enumeration + spraying + stuffing first, and
always check whether a rate limit is bypassable (`08`) before declaring brute
"infeasible."

---

## 3. Password spraying ★

Flip the loop: **one** common password across **many** usernames, staying under the
per-account lockout. This is how real-world mass compromise happens and is often in scope
where per-user brute is not.

```
for user in users.txt:  try  Welcome2026!   (then wait out the window, rotate password)
```
- Pick 1–3 high-probability passwords per round (`Season+Year!`, `CompanyName1`,
  `Welcome1`). Round 2 after the lockout window resets.
- Needs a good **username list** (enumeration §1, employee OSINT, email format
  `first.last@corp`).
- ⚑ Watch for *account*-based lockout that doesn't apply to spraying (different password
  each round) and *IP*-based limits (rotate source, `08`).

---

## 4. Credential stuffing ★

Replay **username:password pairs from third-party breaches** against the target. High hit
rate because of password reuse; the dominant real-world attack. In authorized testing:
use only pairs for *your own* seeded accounts, or demonstrate the *missing control* (no
anti-automation / no breached-password check) with a tiny set — don't replay other
people's breached creds against their accounts.

- Tools: `hydra`, `patator`, or a Turbo Intruder stuffer (`11`); normalize breach combos
  with `creds.txt` of `user:pass`.
- The finding is usually "login has no anti-automation and no breached-credential check,"
  escalated by a successful stuffed login on a test account.

---

## 5. Default & weak credentials

**▸ Default creds.** `admin:admin`, `admin:password`, `root:root`, product defaults
(router/appliance/CMS/DB admin consoles), setup/installer accounts left enabled.
Check vendor docs and [SecLists Default-Credentials](https://github.com/danielmiessler/SecLists/tree/master/Passwords/Default-Credentials).

**▸ Weak-password-policy acceptance.** Register/reset to `password`, `12345678`,
`aaaaaaaa` — if accepted, the policy itself is the finding and makes spraying trivial.

**▸ Test / demo / seeded accounts.** `test:test`, `demo:demo`, `guest:guest`,
`qa@corp:...`, accounts referenced in JS/source maps or docs.

---

## 6. Account-lockout analysis (the gate on everything above)

Lockout/rate-limit design decides whether brute/spray/stuff is feasible. Characterize it:

- [ ] **Trigger** — N failed attempts per *account*? per *IP*? per *session*? per
      *device*? (each rotates away, `08`).
- [ ] **Window & reset** — how long is the lock, and does it reset on a successful login,
      a new OTP/reset request, logout, or a new session? *(owner's checklist §6.7–6.8)*
- [ ] **Counter scope** — does a *correct* password during lockout still reveal success
      (lockout that checks the password anyway = brute oracle)? PortSwigger's
      [broken brute-force protection, multiple creds per request](https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-multiple-credentials-per-request)
      and [IP block](https://portswigger.net/web-security/authentication/password-based/lab-broken-brute-force-protection-ip-block) labs show both.
- [ ] **Lockout ≠ enumeration** — if only real accounts lock, lockout leaks existence (§1).
- [ ] **DoS angle** — attacker-triggerable lockout of *arbitrary* users (lock the victim
      out by failing their login) is itself a (usually low/medium) finding; note it,
      don't weaponize it broadly.
- [ ] **CAPTCHA / PoW / device-fingerprint** sit on top — each is bypassable (`08`).

⚑ The most common real finding isn't "no lockout" — it's "lockout keyed on something the
attacker controls" (IP header, session cookie, `device_id`). Prove the bypass (`08`),
then run a small documented burst to demonstrate practical brute.

---

## From here

- Have valid users + a feasible guess rate? → brute/spray/stuff, then escalate any hit
  to ATO (`09`).
- Blocked by a limit? → `08-rate-limit-bypass.md`.
- Login is logic-broken, not guess-limited? → `07-logic-and-sso-bypass.md` (type
  juggling, NoSQL, response manipulation) and the catalog `03`.

Sources: [PortSwigger Authentication](https://portswigger.net/web-security/authentication),
[password-based labs](https://portswigger.net/web-security/authentication/password-based),
[OWASP WSTG — Testing for Account Enumeration](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account),
[OWASP WSTG — Weak Lockout Mechanism](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism).
