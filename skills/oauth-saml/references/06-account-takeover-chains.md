# Account-Takeover Chains (identity-mapping bugs)

The highest-impact SSO findings rarely require breaking cryptography — they exploit how the
**client/RP maps a token or assertion to a local account**. Email is mutable, reassignable,
and asserted by many providers; identity linking is often sloppy. These chains turn a login
into **account takeover (ATO)** or **pre-account-takeover (pre-ATO)**. Use two of **your own**
test accounts (an "attacker" and a "victim") that collide on the identifier the RP trusts.
Foundation: [HackTricks OAuth→ATO](https://book.hacktricks.xyz/pentesting-web/oauth-to-account-takeover),
[WorkOS auto-link ATO](https://workos.com/blog/oauth-auto-link-email-account-takeover).
Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## The core question

> When a provider says "this user's email is `victim@‹target›`", does the RP **(a)** check
> the provider actually *verified* that email, **(b)** bind the account to the stable
> `iss`+`sub` (not the email), and **(c)** require re-authentication before linking a new
> provider to an existing account?

A "no" to any of these is an ATO. The chains below are the concrete exploitations.

---

## 1. Unverified-email account linking ★

**Bug:** the RP links a provider login to a local account by **email alone**, never checking
`email_verified`. Many IdPs (notably Discord, and any IdP you control) will assert an
**unverified** email.

**Chain:**
1. At a provider that returns an unverified email — or your **own** test OIDC IdP — set the
   account email to `victim@‹target›`.
2. "Sign in with ‹provider›" at the target RP.
3. The RP sees `email=victim@‹target›`, finds the victim's local account, and logs you in as
   the victim.

**Real instances:** Pingvin Share (generic OIDC never checked `email_verified`); Supabase auth
[DetermineAccountLinking queried identities by email alone while Discord returns unverified
primary emails](https://red.anthropic.com/2026/cvd/findings/ANT-2026-7WJV60DR); Authorizer
[CVE-2026-35511 (Google login merged into an unverified account and marked it verified)](https://securelayer7.net/lab/cve-2026-35511-authorizer-oauth-account-takeover-unverified-email-linking).

**Test with your own IdP:** stand up a minimal OIDC provider, mint an `id_token` with
`email=‹your-second-test-user›` and `email_verified:false` (and separately `true`), and see
which the RP honors.

---

## 2. Pre-account-takeover (pre-ATO)

**Bug:** the RP lets you create a local account with an email you don't control, or links a
later provider login to a pre-existing unverified local record **without clearing the
attacker's credentials**.

**Chain (classic):**
1. Register locally at the RP with `victim@‹target›` and **your** password (RP doesn't verify
   email ownership, or lets registration sit unverified).
2. Victim later signs up via "Sign in with ‹provider›" using their real `victim@‹target›`.
3. The RP **merges** the provider identity into your pre-existing record instead of creating a
   fresh one → you still know the password → shared/attacker-controlled account.

**Reverse direction:** the victim registered first; you "Sign in with ‹provider›" and the RP
auto-links your provider identity to their account (see #1). Either ordering is pre-ATO.
⚑ Also test: does provider login *verify* and thereby **mark the attacker-created account's
email as verified** while leaving the attacker's password set? (The Authorizer CVE pattern.)

---

## 3. Forced linking to the attacker (OAuth login CSRF) ★

**Bug:** the account-linking callback (`/connect/‹provider›/callback`) has **no `state`/CSRF
token** and doesn't re-prompt for a password.

**Chain:**
1. Start "link ‹provider›" in **your** attacker account; capture the callback carrying *your*
   provider `code` — but don't complete it.
2. Deliver that callback URL to the logged-in victim (CSRF).
3. The victim's session links **your** provider identity to **their** account.
4. You now "Sign in with ‹provider›" → land in the victim's account.

Mirror of self-XSS→CSRF: the missing `state` makes a self-only action attacker-triggerable.
See `03` §C1/§G3.

---

## 4. `redirect_uri` code/token theft → ATO (the canonical chain)

1. Find a `redirect_uri` bypass or an open redirect on an allowed host (`03` §A / `02` §1).
2. Send the victim a crafted `/authorize` (add `prompt=none` for silent issuance) while they
   have an AS session.
3. Their `code`/`token` lands on your host; redeem the code (`POST /token`) or use the token.
4. Full victim session → change email/password, bind your 2FA/OAuth identity → permanent ATO.

This is the end-to-end chain walked in `07`.

---

## 5. Email-collision / normalization

**Bug:** the RP normalizes emails inconsistently between registration, linking, and lookup.
Collide with the victim via:
- **Case:** `Victim@x` vs `victim@x`.
- **Gmail dots / plus:** `v.i.c.t.i.m@gmail.com`, `victim+anything@gmail.com` all deliver to
  `victim@gmail.com` but may be distinct records until a normalize step merges them.
- **Unicode / homoglyph / trailing dot / whitespace:** `victim@x.com.`, `victim@x.com%00`,
  full-width characters that normalize to ASCII.
- **Sub-addressing & punycode** of the domain.

Register the variant, then trigger the operation that normalizes and merges → account merge.

---

## 6. Provider confusion (same email, two IdPs)

**Bug:** the RP trusts **whichever** IdP asserts a given email, keying on email not
`iss`+`sub`. If the victim uses "Sign in with Google" (`victim@gmail.com`), but the RP also
accepts another IdP — or your **own** registered IdP/client — asserting the same email, you
log in as the victim through the weaker path. Overlaps with OIDC `iss`/`aud` non-validation
(`04`). Also: a provider that lets you set an **arbitrary** email on your profile
(unverified) becomes an identity-spoofing oracle.

---

## 7. Link-endpoint CSRF / no re-authentication

Beyond #3's missing `state`: linking/unlinking a provider should require a **fresh password
prompt**. If `/account/connect` performs linking from a simple GET/POST with no re-auth and no
CSRF token, an attacker force-links (or unlinks the victim's real provider and links theirs).
Test unlink too — removing the victim's legitimate IdP then adding yours.

---

## 8. 2FA / step-up bypass via the OAuth path

**Bug:** the local username/password login enforces 2FA, but "Sign in with ‹provider›" skips
it. Once any provider identity is linked to the victim (via #1–#3), the OAuth path logs you in
**without** the 2FA challenge.
([Discord OAuth misconfig → ATO/2FA bypass](https://sallam.gitbook.io/sec-88/write-ups/discord-oauth-misconfig-ato-pre-ato-and-2fa-bypass).)
Also test: does linking a provider *disable* or *reset* the victim's 2FA?

---

## Putting a chain together (worked skeleton)

```
Recon:  does RP offer "Sign in with X"? local+social on same email? link endpoint? 2FA?
Probe:  mint id_token / provider profile with email=‹second-test-user› (verified AND unverified)
Map:    how does RP resolve the account? (email vs sub; auto-link vs prompt; verify check?)
Exploit: pick the matching chain (#1 unverified-link, #2 pre-ATO, #3 forced-link, #6 provider-confusion)
Confirm: log in as your SECOND test user via the attacker path; screenshot the session
Escalate: change email/password, show persistence; note 2FA bypass if present
```

> Every step uses **your own** two test accounts. Never seize or link a real user's account to
> "prove" it — demonstrating login as your own second identity through the attacker path is
> sufficient and safe.
