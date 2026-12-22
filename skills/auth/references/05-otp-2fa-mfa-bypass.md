# OTP / 2FA / MFA Bypass

The second factor is a state machine bolted onto login/reset/change flows, and almost
every bypass is a flaw in that machine rather than in the code's randomness: the code
isn't checked, isn't bound, can be replayed, can be skipped, can be read, or the limiter
that makes brute "impossible" is bypassable. This file folds in the owner's own
OTP/2FA/MFA bypass checklist and attributes its contributions as **(owner's checklist)**.
Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal. Foundation:
[PortSwigger — multi-factor authentication](https://portswigger.net/web-security/authentication/multi-factor).

> **The one rule that kills false positives:** after *any* manipulation, confirm
> server-side — a new session cookie/JWT that works, the `email_verified`/`phone_verified`
> flag actually flipped, the password actually changed, MFA actually disabled, or a
> protected API actually returns data. A UI that advances but a server that still rejects
> is not a bug. *(owner's checklist §3.14, §18.3)*

---

## 0. Map + behavior matrix (do this first)

Capture the full chain (`send → resend → verify → next → final`) and fingerprint the OTP:
length (4/6/8), charset, expiry, single-use, attempt limit, resend limit, lockout, channel
(email/SMS/voice/TOTP/push). Identify **what proves "OTP passed"**: a session cookie, a JWT
claim, a server flag, a hidden field, `localStorage`, a redirect, or nothing. Build a matrix
of valid / invalid / expired / reused / missing / wrong-user / wrong-session responses — the
differences are your oracle. *(owner's checklist §1)*

Which identifiers are attacker-controlled in the verify request? `email`, `phone`,
`user_id`, `session_id`, `device_id`, `request_id`, `otp_id`, `transaction_id` — each is a
candidate for cross-account/IDOR (§5). *(owner's checklist §1.7)*

---

## 1. Read the code instead of guessing it (OTP leakage)

The fastest "bypass" is that the code is disclosed. Check, in order:
- **▸ Send/resend response body** — `{"otp":"123456"}`, `{"data":{"code":123456}}`; the
  **resend** response often leaks more than the first send. *(owner's checklist §2.1, §2.17)*
- **▸ Response headers / cookies** — `X-OTP:`, `X-Verification-Code:`, `Set-Cookie: otp=`.
- **▸ Client storage & HTML** — `localStorage`/`sessionStorage`/IndexedDB, hidden inputs,
  HTML comments, `data-otp`, inline JS. *(owner's checklist §2.3–2.4)*
- **▸ JS bundles & source maps** — grep `otp|code|verify|master|debug|000000`. *(§2.5)*
- **▸ Delivery channel** — email subject/preheader/HTML-comment/plaintext part, SMS/push
  preview, voicemail, delivery reports. *(owner's checklist §2.7–2.9, §10)*
- **▸ IDOR on the OTP resource** — `GET /api/otp/‹id›`, `/api/users/‹victim›/otp`,
  `/verification-codes?user_id=victim`. *(§2.13)*
- **▸ Logs / debug / third-party** — `/actuator`, Sentry/Datadog/LogRocket events, cache
  leakage of another user's response. *(§2.10–2.15)*
- **▸ JWT/session claims** containing `otp`/`code`/`mfa`. *(§2.18)*

---

## 2. Brute force (+ rate-limit bypass)

Keyspace: 4-digit = 10,000; 6-digit = 1,000,000; alphanumeric-6 = 56.8 billion. A short
code with a short TTL and no limit is critical; a strong limit makes brute informational —
so the real work is bypassing the limiter (`08`). *(owner's checklist §6.34)*

**▸ E1 — No limit on verify ★.** Intruder/ffuf the full range.
```http
POST /api/verify-otp HTTP/1.1
Content-Type: application/json

{"email":"victim@example.com","otp":"§000000§"}     # numbers 000000–999999, zero-padded
```

**▸ E2 — Limit present but bypassable ★.** The counter is keyed on something you control
or resets on an event:
- resets on **resend / new OTP request** → request a new code every N attempts;
- resets on **new session / logout** → rotate cookie per batch;
- **per-IP** → rotate `X-Forwarded-For` (`08` G1); **per-session** → new cookie (G5);
  **per-device** → rotate `device_id` (G6).
*(owner's checklist §6.1–6.8)*

**▸ Oracle-reduced brute.** Different error text / status / length / timing for "wrong
code" vs "expired" vs "too many" shrinks the search and tells you when you've won.
*(owner's checklist §6.35)*

**▸ Multi-account distribution.** Many accounts × few attempts each, under any per-account
limit. *(§6.36)*

See `08-rate-limit-bypass.md` for the full ladder and `11` for Intruder/Turbo-Intruder
recipes. PortSwigger's
[2FA bypass via brute-force lab](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack)
resets the code mid-attack, so you keep a session alive and re-run.

---

## 3. Missing / weak backend validation

**▸ E3 — Code never validated ★.** Send a wrong code; if a session/flag is issued anyway,
the server isn't comparing. The strongest and most-missed bug.

**▸ E4 — Remove / empty / null / type-juggle the OTP ★.** Delete the parameter, send
`""`, `null`, `[]`, `{}`, `true`, or an int-vs-string. Real 2025 case: HackerOne #3255473
(hover.com signup) — deleting `code` completed registration with a valid session.
```json
{"email":"victim@example.com"}        {"otp":null}        {"otp":true}
```
*(owner's checklist §4.1–4.7)*

**▸ E18 — Array / NoSQL / HPP on the OTP.** Some validators iterate an array and accept any
match, or pass an object straight to the DB.
```json
{"otp":["1234","1111","1337"]}    {"otp":{"$ne":null}}    {"otp":{"$regex":".*"}}
otp=000000&otp=123456             {"otp":"000000","otp":"123456"}   (dup key)
```
*(owner's checklist §4.5–4.9)*

**▸ E5 — Default / magic / backdoor code.** `000000`, `123456`, `111111`, `999999`, a fixed
debug code, a code derived from a debug flag. *(owner's checklist §4.4, §5.24, §13)*

**▸ Comparison flaws.** Loose equality, `startsWith`/prefix, case-insensitive, trim, or
truncated comparison (`===` not used). *(owner's checklist §13.40–13.44)*

---

## 4. Response & client-trust manipulation

Only meaningful if the client decides access from the response — then **confirm server-side**
(§0 rule).

**▸ E6 — Boolean flip ★.** Intercept the verify response and flip the decision field.
```json
{"success":false}  → {"success":true}      {"verified":false} → {"verified":true}
{"mfa_required":true} → false              {"status":3} → {"status":1}
```
*(owner's checklist §3.1, §3.3 nested/renamed fields)*

**▸ E7 — Status-code flip.** `401/403/422` → `200`. *(§3.2)*

**▸ Redirect / next-step tampering.** `Location: /otp` → `/dashboard`;
`{"next_step":"otp"}` → `"dashboard"`. *(§3.4)*

**▸ F11 — Client-trusted flag injection.** Add `token`/`access_token` to the response, or
set `Set-Cookie: verified=true` / `localStorage.otp_verified="true"`. *(§3.5–3.6)*

**▸ JWT / partial-session claim tamper.** `mfa:false`, `otp_verified:true`,
`amr:["pwd"]`→`["pwd","otp"]`, `acr:"0"`→`"2"` (see `jwt` skill). *(§3.7)*

---

## 5. Lifecycle, binding & cross-account

**▸ E8 — Reuse / no single-use ★.** Verify, then verify the **same** code again; reuse
across sessions, after logout, after a new code is issued, or after reset/email-change.
Old code still valid after a new one. *(owner's checklist §5.1–5.14)*

**▸ No / long expiry.** Use a code minutes–days later; client says "expired" but the API
still accepts (expiry only enforced client-side, or via a client-controlled
`expires_at`/`timestamp` in the body). *(§5.8–5.12)*

**▸ E9 — Cross-account OTP ★.** The code is bound to the code itself (or to phone/email),
not to the account+session. Request the code for **A** (you control), submit it to verify
**B**.
```http
POST /api/verify-otp
{"email":"victim@example.com","otp":"‹code sent to attacker›"}
```
*(owner's checklist §5.15–5.19, §9.1–9.7)*

**▸ IDOR on generate/verify.** `user_id=victim` on the send (code goes to victim; use a
leaked/predictable one) or on the verify (attacker's code, victim's id). Swap
`request_id`/`transaction_id`/`otp_id` between accounts. *(owner's checklist §9.5–9.19)*

**▸ Cross-scope reuse.** Same code valid across subdomains (`app.` vs `api.`), across
staging→prod, or for an unregistered user that then completes registration. *(§5.20–5.23)*

**▸ E10 — OTP race ★.** Parallel verifies (single-packet, `08`/`11`) land before the
single-use flag or attempt counter updates; races also appear in email-change→verify,
signup→verify, resend→verify, and MFA enable→confirm. *(owner's checklist §7)*

---

## 6. Flow / step bypass (skip the factor entirely)

**▸ E11 — Step-skip / direct navigation ★.** After the password step, POST/GET the
post-2FA step directly. `step=2`→`3`, `stage=otp`→`done`, `action=verify`→`register`.
*(owner's checklist §8.1–8.3)*

**▸ C9/E12 — Forced browse + partial-session token ★.** Navigate straight to `/dashboard`
/`/account`/`/admin`, or use the token issued after the password step (pre-OTP) directly
on protected APIs.
```http
GET /api/me HTTP/1.1
Authorization: Bearer ‹partial_token›
```
*(owner's checklist §3.8–3.9, §8.5)*

**▸ E13 — 2FA not enforced on all flows ★.** The web login enforces 2FA but the mobile,
legacy, partner, GraphQL, WebSocket, admin, or API-gateway path doesn't. Enumerate every
variant (`01`, `11`). *(owner's checklist §8.34–8.42)*

**▸ Session not rotated / fixation after OTP.** Pre-auth cookie still valid post-OTP, or
old session ID survives (`06`). *(§8.6–8.7)*

**▸ Account/session swap.** Verify in session A, act in session B; verify account A then
switch the id to B before the final action. *(§8.16–8.17)*

---

## 7. Remember-device & persistent-auth abuse

**▸ E14 — Trusted-device bypass ★.** The "don't ask again" cookie/`device_id`/fingerprint
is static, guessable, or reusable → replay it to skip 2FA; or "remember me" skips the
second factor outright (`06` F9). *(owner's checklist §8.26–8.28)*

**▸ Deep-link / WebView / biometric bypass (mobile).** `myapp://dashboard` skips OTP;
load the post-OTP URL directly in a WebView; local biometric gate bypassed with
Frida/Objection. *(owner's checklist §8.29–8.33, §14)*

---

## 8. TOTP / backup-code / push specifics

**▸ TOTP secret leak / reuse.** Secret or `otpauth://` QR returned in the enable response;
TOTP reused within its 30s window; validation window too large (±N steps); secret not
rotated on re-enable. *(owner's checklist §10.43–10.50)*

**▸ E15 — Backup/recovery-code brute / reuse / leak ★.** Codes short/predictable, not
rate-limited, reusable after use, not invalidated, shared across accounts, or returned in a
response. *(owner's checklist §10.51–10.57)*

**▸ Push / MFA fatigue.** Rate-limit the *send* to spam approval prompts; number-matching
bypass; "approve" button CSRF; payload leaks the code. *(owner's checklist §10.58–10.64)*

---

## 9. Enabling attacker 2FA on the victim ★

A powerful, often-overlooked ATO: if you can reach the victim's account *before* 2FA is set
(weak/known password, a session, a reset that doesn't clear MFA, or a flow that lets you set
up 2FA without re-auth), **enroll the attacker's own TOTP secret / phone**. Now the second
factor is yours: the victim is locked out and recovery routes through you.
```
1. obtain pre-2FA access to B (reset / stuffed cred / partial session)
2. POST /2fa/enable  {"secret":"‹ATTACKER TOTP secret›"}   (no re-auth required)
3. attacker logs in with B's password + attacker's TOTP → durable ATO
```
*(owner's checklist §8.20, §11.1 disable-without-reauth; mirror of the PortSwigger 2FA
broken-logic lab)*

Related: **MFA reset/disable without re-auth** — disable MFA, or reset it via password
reset / email change / backup code, with no step-up. The owner's checklist §11 enumerates
40+ reset vectors (via reset, email/phone change, OAuth linking, admin/legacy/mobile/API,
race, IDOR, HPP, response manipulation, JWT/cookie/session-fixation) — walk them when the
disable/reset flow is in scope.

---

## Triage & false-positive gate (OTP/2FA)

- [ ] Two of your own accounts (A attacker, B victim) + a mailbox/phone you control.
- [ ] Which class: leak / brute+limit-bypass / missing-validation / response-manip /
      lifecycle-binding / step-bypass / remember-device / enable-on-victim.
- [ ] **Server-side proof**, not UI: working session, flipped flag, changed password,
      disabled MFA, protected data read. *(owner's checklist §18.2)*
- [ ] Avoid FPs: UI-only response edits, `200` with no `Set-Cookie`/token, reuse within an
      already-authenticated session (by design), long-expiry alone, a code that works only
      because you're already logged in. *(owner's checklist §18.3)*
- [ ] Reproduce 3× from a clean session; capture exact request/response + before/after state.
- [ ] Remediation: validate server-side; single-use; short TTL; bind to user+session;
      attempt limits that can't be reset by resend/new-session/IP-header; constant-time
      compare; no code in responses/logs; re-auth for MFA changes; rotate session post-verify.

**Quick-win order (do first):** remove/empty/`000000` the OTP → read the send response for a
leak → flip `success`/`verified` + status → reuse the same code twice → use A's code on B →
force-browse/direct-API past the step → 10–20-request burst to test the limit → `X-Forwarded-For`
rotation → race 20 parallel verifies → swap email/phone in send+verify → check the mobile/legacy
API → check MFA disable/reset for missing re-auth. *(owner's checklist §17)*

Sources: [PortSwigger MFA](https://portswigger.net/web-security/authentication/multi-factor),
[2FA simple bypass](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-simple-bypass),
[2FA broken logic](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-broken-logic),
[2FA brute-force](https://portswigger.net/web-security/authentication/multi-factor/lab-2fa-bypass-using-a-brute-force-attack),
[HackTricks — 2FA/OTP bypass](https://book.hacktricks.xyz/pentesting-web/2fa-bypass),
[PayloadsAllTheThings — 2FA bypass](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Account%20Takeover/README.md),
plus the owner's OTP-Bypass Master Checklist.
