# Auth Surfaces & Variants

Every place an app decides *who you are* is an attack surface. Map all of them before
firing payloads — most high-severity auth bugs live in a flow nobody tested (the mobile
API's reset, the legacy login, the "change email" confirmation) rather than the main
login box. Legend: `‹…›` placeholder · `▸` surface/variant · `⚑` gotcha · `★` high-signal.

> **Golden rule of mapping:** for each surface capture the *full* request chain
> (`send → resend → verify → next step → final action`), every cookie/`Set-Cookie`,
> every redirect, and **what proves the step passed** (session cookie, JWT claim,
> server-side flag, hidden field, `localStorage`, redirect, or nothing). Then build a
> behavior matrix of valid / invalid / missing / wrong-user proof — the differences are
> your oracle. *(owner's checklist §1)*

---

## 1. Login / sign-in

The front door. Variants, each with its own logic:

- **▸ Password login** — `username`+`password` → session. The classic. Enumeration,
  brute force, type juggling, NoSQL, SQLi auth bypass (`02`, `07`).
- **▸ Passwordless / magic-link** — email a one-time login URL. Token predictability,
  reuse, no-expiry, cross-account (treat like a reset token, `04`).
- **▸ OTP / email-code login** — "we sent you a code." Brute, reuse, leak, missing
  validation (`05`).
- **▸ Social / SSO login** (OAuth/OIDC, "Sign in with Google/Apple/GitHub") — email not
  verified by IdP, account linking/overwrite, `oauth-saml` skill (`07` §SSO).
- **▸ SAML / enterprise SSO** — signature wrapping/stripping, `jwt`/`oauth-saml` skills.
- **▸ API-token / Basic-auth / API-key login** — key in header; enumeration, default
  keys, no rotation.
- **▸ Multi-step login** — password → device check → OTP → risk check. Each transition
  is skippable or reorderable (`05` §step).
- **▸ "Stay signed in" / re-auth prompts** — sudo-mode / step-up before sensitive
  actions; often missing on the API or the mobile path.

⚑ **Web vs mobile vs partner vs legacy.** The same login often exists at `/login`,
`/api/v2/login`, `/mobile/login`, `/partner/auth`, `/v1/`, `/internal/`. The older one
frequently skips a newer control (lockout, CAPTCHA, device check, MFA). Enumerate all
of them (`11`). *(owner's checklist §1.5–1.6)*

---

## 2. Registration / sign-up

- **▸ Self-service signup** — create account with email/username/password. Mass
  assignment of `role`/`isAdmin`/`plan` (`07`), null/array password, weak-password
  acceptance.
- **▸ Username/email collision** — registering an existing identifier may **overwrite**
  the victim's account or merge into it (`07` §overwrite), or leak existence via the
  "already taken" error (enumeration, `02`).
- **▸ Invitation / team-join** — invite token reuse, cross-account, role escalation on
  accept.
- **▸ Email/phone verification step** — the "confirm you own this" gate. Bypassable by
  skipping, by response flip, or by it simply not being enforced (`05`, `07`).
- **▸ Pre-account / unverified account** — account usable (or claimable) before the
  identifier is verified → **account pre-hijacking** (`04` §pre-ATO).

---

## 3. Password reset / forgot password

The single most productive ATO surface. Variants:

- **▸ Email reset link (token in URL)** — host-header poisoning, token
  predictability/leak/reuse/no-expiry, token in response (`04`).
- **▸ Email/SMS reset code (OTP)** — same flaws as OTP login (`05`).
- **▸ Security questions / KBA** — guessable answers, enumeration, no rate limit.
- **▸ "Reset to" identifier in the request** — if the destination email/phone/user-id is
  in the request body, swap it → reset *the victim's* account to *your* email, or send
  the victim's token to you (`04` §arbitrary-email, §array).
- **▸ Admin/support-initiated reset** — IDOR on the admin reset endpoint.

Capture: does the reset **invalidate the old password immediately or on token use**? Is
the token **single-use**? Does resetting **invalidate existing sessions**? (`06`)

---

## 4. Email / phone change (and other identifier changes)

Changing the identifier is a quiet takeover path and is often *less* protected than
reset:

- **▸ Change email** — if it doesn't require the current password/OTP, or doesn't confirm
  the *new* address, attacker-set email → reset → ATO.
- **▸ Change phone** — repoints SMS OTP / recovery to the attacker.
- **▸ Unexpired change-confirmation link** — a "confirm your new email" URL issued earlier
  stays valid after a password reset → **pre-ATO unexpired-email-change** variant (`04`).
- **▸ Re-auth missing** — the sensitive change doesn't demand current credentials
  (`03` §F, `09`).

---

## 5. OTP / 2FA / MFA

The surfaces where a second factor is sent, verified, enrolled, or removed:

- **▸ 2FA at login** — after password, a code/push/TOTP. Bypass by brute, reuse, missing
  validation, response flip, step-skip, forced browse (`05`).
- **▸ 2FA enrollment / enable** — if an attacker can **enable 2FA on the victim's
  account** (their secret, victim's account), they lock the victim out and own recovery
  (`05` §enable-on-victim).
- **▸ 2FA disable / reset** — must re-auth; often doesn't. Disable via password reset,
  email change, backup code, support (`05`, owner's checklist §11).
- **▸ Channels** — email code, SMS code, voice, **TOTP/authenticator**, **push/number-
  matching**, **backup/recovery codes**, hardware/WebAuthn. Each has its own flaws
  (`05`).
- **▸ Trusted / remembered device** — "don't ask again"; spoofable cookie/`device_id`
  skips MFA (`05` §remember-device, `06`).
- **▸ Step-up MFA** — required before sensitive actions (transfer, add payee, API key);
  frequently missing on one code path.

---

## 6. Remember-me / persistent login

- **▸ Remember-me cookie** — a long-lived token that re-authenticates without a password.
  Predictable/weak value, no expiry, not invalidated on logout/password-change, offline-
  crackable (`hash(username+secret)`), or it **bypasses 2FA** entirely (`06`).
- **▸ "Keep me signed in" + 2FA interaction** — remember-me that skips the second factor
  is a 2FA bypass (`05`).

---

## 7. Session issuance & lifecycle

Every successful auth *issues* something; how it's issued and retired is a surface:

- **▸ Session ID / cookie** — entropy, fixation (accepts a pre-set ID), rotation on
  privilege change, flags (`HttpOnly`/`Secure`/`SameSite`), scope/domain (`06`).
- **▸ JWT / bearer token** — `alg:none`, weak HS256 secret, `kid`/`jku`/`jwk` injection,
  unverified claims (`mfa:false`→skip), see `jwt` skill (`06` §JWT).
- **▸ Partial / step-up session** — the token issued *after password but before OTP*;
  test it directly on protected endpoints (`05` §partial-session).
- **▸ Invalidation events** — logout, password change, reset, email change, MFA change,
  admin force-logout. Any that **doesn't** invalidate is a finding (`06`).
- **▸ Concurrent sessions** — multiple active sessions, no cap, no visibility, no revoke.

---

## 8. SSO / OAuth / federation entry points

Entry points where an external identity becomes a local session (full depth in the
`oauth-saml` skill; here they're surfaces to inventory):

- **▸ OAuth `redirect_uri` / `state`** — open-redirect token theft, CSRF on linking.
- **▸ Account linking** — link attacker's social identity to the victim's local account
  (account-linking CSRF), or log in as victim because the IdP didn't verify email (`07`).
- **▸ IdP-issued session** — the local app trusts the IdP's assertion; weak claim
  validation, SAML signature wrapping (`jwt`/`oauth-saml` skills).
- **▸ Logout / single-logout** — SSO logout that doesn't kill the local session.

---

## 9. Recovery & "other mechanisms"

- **▸ Account recovery flow** — the fallback when all factors are lost; often the weakest
  link and a path to disable MFA (`05`, owner's checklist §11).
- **▸ Backup / recovery codes** — brute-forceable, reusable, predictable, leaked, not
  invalidated after use (`05` §backup).
- **▸ Delete / re-create account** — identifiers/tokens that survive deletion (`04` pre-ATO).
- **▸ Support / help-desk reset** — usually out of scope (social engineering); note as a
  risk, don't exploit.

---

## Surface inventory checklist (per target)

For every surface above, record:
- [ ] All transport variants (web / mobile / partner / legacy / GraphQL / WebSocket / API
      version) and which controls each enforces.
- [ ] The full request chain and the "proof of pass" signal.
- [ ] Which identifiers are attacker-controlled in the request (`email`, `phone`,
      `user_id`, `session_id`, `device_id`, `request_id`, `otp_id`, `token`).
- [ ] The behavior matrix (valid / invalid / missing / expired / reused / wrong-user).
- [ ] Hidden endpoints from JS bundles, source maps, APK, Swagger/OpenAPI, GraphQL
      introspection (`11`). *(owner's checklist §1)*

> Then move to `02` (who can you target — enumeration + credential strategy), the catalog
> `03` (pick techniques), and the per-flow files `04`–`08`.
