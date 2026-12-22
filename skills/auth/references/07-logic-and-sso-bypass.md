# Logic & SSO Bypass

Not every auth bypass is a guess or a stolen token — many are the server simply trusting
the wrong thing: a client-set flag, a loosely-compared value, an identifier it never
verified, a field it never meant to accept. These are the bugs that return "access as any
user" with a single crafted request. Legend: `‹…›` placeholder · `▸` technique · `⚑`
gotcha · `★` high-signal.

---

## 1. Registration logic

**▸ Registration overwrite of an existing user ★.** Re-register the victim's email/username
and the app **overwrites** the existing record (resets the victim's password to yours, or
re-points the account) instead of rejecting the duplicate. Test: register `victim@…` with
your password; if signup succeeds and you can then log in, it's an overwrite. Variants:
case/whitespace/unicode-normalized duplicates (`Victim@x` vs `victim@x`, trailing dot,
homoglyph) that dodge the uniqueness check but collide server-side.

**▸ Mass-assignment of privileged fields ★.** The signup (or profile/login) handler binds
the whole request object; inject fields the form never showed.
```json
{"email":"a@b.test","password":"x","role":"admin","isAdmin":true,
 "email_verified":true,"plan":"enterprise","email_verified_at":"2020-01-01"}
```
⚑ Also try nested/alternate casings (`roleId`, `is_admin`, `account[role]`) and sending
them on the *update* endpoint if signup rejects them.

**▸ Email-verification bypass ★.** The "verified" state is (a) set client-side, (b) skipped
by going straight to the post-verify step, (c) granted by a reset/other flow, or (d) simply
not enforced before privileged use. Combine with overwrite/pre-ATO for takeover.

---

## 2. Login logic & type/parser bypasses

**▸ PHP `==` "magic hash" type juggling ★.** PHP's loose `==` casts strings that look like
`0e[0-9]+` to float `0`, so two such hashes compare equal regardless of content. If the
code does `md5($input) == $stored` and the stored hash is a 0e-hash (or you control a
compared value), supply input whose hash is also 0e.
```
md5("240610708")  = 0e462097431906509019562988736854   ← == any other 0e-hash
sha1("10932435112") = 0e07766915004133176347055865026311692244
# login:  {"password":"240610708"}   when the stored md5 is a 0e magic hash
```
⚑ PHP 8 changed `"abc"==0` (now false) but **two numeric-string 0e-hashes still compare
equal**, so hash-vs-hash magic collisions survive. Fix the app would use: `===` +
`hash_equals()`. [PayloadsAllTheThings — Type Juggling](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Type%20Juggling/README.md),
[Invicti — PHP type juggling](https://www.invicti.com/blog/web-security/php-type-juggling-vulnerabilities).

**▸ Array / type-confusion password ★.** Submit the credential as an array/object/bool so a
loose compare, `strcmp()`, or `hash()` returns `NULL`/`true`.
```
password[]=x          # strcmp(array, string) → NULL == 0 → "equal" in PHP5-era code
{"password":[]}  {"password":true}  {"password":{"$ne":null}}   # framework-dependent
```

**▸ NoSQL operator injection ★.** The app forwards a JSON object straight into a Mongo
query; supply operators instead of strings.
```json
{"user":{"$gt":""},"pass":{"$ne":"x"}}          # match any non-empty user, any pass
{"user":"admin","pass":{"$regex":"^a"}}          # pin a user, brute pass char-by-char
```
Form-encoded: `user[$ne]=x&pass[$ne]=x`. `$where`/`$regex` also enable blind extraction.
[Invicti — MongoDB operator injection auth bypass](https://www.invicti.com/web-application-vulnerabilities/authentication-bypass-via-mongodb-operator-injection),
[Intigriti — exploiting NoSQLi](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-nosql-injection-nosqli-vulnerabilities.pdf).

**▸ SQL auth bypass (cross-ref `sqli` skill).** Comment out or short-circuit the password
check.
```sql
username = admin'-- -                 ' OR '1'='1'-- -
```
Full depth — UNION/boolean/time/second-order — in the **`sqli` skill** (§A detection,
§I second-order/auth-form).

**▸ LDAP / XPath injection bypass.** Wildcard or always-true filter in a directory-backed
login.
```
LDAP:  username=*)(uid=*))(|(uid=*     password=*
XPath: username=' or '1'='1
```

**▸ Comparison-logic flaws.** Prefix/`startsWith`, truncation (first-N chars), case-folding,
or trim makes a partial/normalized credential pass. *(owner's checklist §13.40–13.44)*

---

## 3. Response / state / request manipulation

**▸ Response manipulation (false→true) ★.** The client decides access from the login/verify
response; flip the decision field, then **confirm the server actually issued a working
session** (else it's a UI-only false positive).
```json
{"loggedIn":false} → true     {"error":"bad creds"} → remove the error key
```

**▸ Status-code manipulation.** `401/403` → `200` when the client gates on the code only.

**▸ Forced browse past login ★.** Request the authenticated page/API directly; the gate is
client-side routing or the endpoint never checks the session.
```
GET /dashboard   GET /admin   GET /api/me   GET /account/settings
```

**▸ Content-type / HPP / method-override validation skip.** Switch JSON↔form↔multipart,
duplicate the identity param, or use `X-HTTP-Method-Override`/`X-Original-URL` so a
different parser/route skips the auth check. *(owner's checklist §4.22–4.24)*

**▸ Null / missing credential field.** Omit the password or send `null`/`undefined`; a
loose check (`input == stored` with both undefined, or "absent means skip") passes.

---

## 4. SSO / OAuth / SAML / federation (cross-ref `oauth-saml` + `jwt` skills)

Entry points covered in depth by the **`oauth-saml` skill**; the auth-bypass-relevant
patterns:

**▸ Non-verifying-IdP / email-not-verified login ★.** The app trusts the IdP's `email`
claim without checking `email_verified`. Register the victim's email at an IdP that doesn't
verify ownership (or self-host one), "Sign in with X," and land in the victim's local
account — or the mirror: register the victim's email locally, then SSO-login merges you in.

**▸ Account-linking CSRF.** The "link your Google account" flow lacks state/CSRF
protection; force the victim to link the **attacker's** IdP identity → attacker then logs in
as the victim via their own provider.

**▸ `redirect_uri` / `state` abuse.** Open-redirect or weak `redirect_uri` validation leaks
the `code`/token to the attacker; missing `state` enables login CSRF. (`open-redirect` +
`oauth-saml` skills.)

**▸ SAML signature wrapping / stripping / comment injection.** Alter the assertion the app
trusts for its session — XSW, remove the signature where it's optional, or
`admin<!---->@x` parser-differential on the `NameID`. Depth in `oauth-saml` + `jwt` skills.

**▸ ID-token / JWT trust flaws.** The federated session is a JWT with the weaknesses in
`06` §8 and the `jwt` skill (`alg:none`, weak secret, `kid`/`jku`).

---

## 5. Pre-account-takeover (claim before the victim) ★

From the [Microsoft/Sudhodanan pre-hijacking research](https://msrc.microsoft.com/blog/2022/05/pre-hijacking-attacks)
(USENIX Security '22). The service lets an account be created/used/recovered before the
identifier is verified; the attacker acts first and keeps access after the victim later
"creates" the account. None of these require compromising the victim's IdP. Five variants:

| Variant | Attacker pre-action | Why it survives the victim's takeover |
|---|---|---|
| **Classic-federated merge** | register B's email + password (unverified) | B signs up via SSO; accounts merge; A's password still works |
| **Unexpired-session** | create account, keep a long-lived session | B resets password but A's session isn't invalidated (`06` §3) |
| **Trojan-identifier** | add a recovery email/phone A controls | survives B's reset; A recovers via it |
| **Unexpired-email-change** | start email-change to A's address | "confirm new email" link not killed by B's reset; A confirms later |
| **Non-verifying-IdP** | SSO-register B's email at a non-verifying IdP | A's federated login lands in B's account |

Proof: do the pre-action as A, register/verify the account as B, then show A still has (or
can recover) access. Reset/email-change-specific detail in `04` §5.

---

## 6. Putting logic bugs together

Logic bypasses chain especially well:
- registration overwrite **+** no email verification → instant ATO of any email;
- mass-assign `email_verified:true` **+** reset-also-verifies → claim unverified accounts;
- forced-browse past 2FA **+** session not rotated → persistent access;
- non-verifying-IdP **+** sessions survive reset → pre-ATO that outlives recovery.

Build the chain, prove server-side impact on your B account, and report the highest rung
(`09`).

Sources: [MSRC pre-hijacking](https://msrc.microsoft.com/blog/2022/05/pre-hijacking-attacks),
[PayloadsAllTheThings — Account Takeover](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Account%20Takeover/README.md),
[PayloadsAllTheThings — Type Juggling](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Type%20Juggling/README.md),
[Invicti — MongoDB operator injection](https://www.invicti.com/web-application-vulnerabilities/authentication-bypass-via-mongodb-operator-injection),
[OWASP WSTG — Authentication Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/).
