# OAuth Attack Playbook

How to attack each stage of an OAuth/OIDC flow. This is the *narrative* companion to the
enumerated catalog in `03`; it explains the mechanism and when each works. Foundation:
[PortSwigger OAuth labs](https://portswigger.net/web-security/oauth) +
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700). Legend: `‹…›` placeholder · `⚑` gotcha
· `★` high-signal. Use your **own** client registration / test accounts.

---

## 1. `redirect_uri` manipulation — the #1 OAuth bug

The `redirect_uri` tells the AS where to send the `code`/`token`. If you can bend it to a
host/path/channel you control, you **steal the artifact** and log in as the victim. The AS
*should* match it against a registered allowlist by **exact string**; weak matching is the bug.

**How victims get hit:** send the victim a crafted `/authorize` link (they're already
logged in to the AS); the AS issues a code and 302s it to your `redirect_uri`; you capture
it and redeem it. For public clients / implicit, you get the token directly.

**Validation weaknesses to test (each is a catalog entry in `03` §A):**
- **No/weak validation** — any `redirect_uri` accepted → send to your host.
- **Subdomain** — `https://attacker.client.example` accepted (prefix/suffix match, or a
  subdomain takeover you control).
- **Path append / traversal** — allowed `https://client.example/callback`, accepted
  `.../callback/../../attacker` or `.../callback/..%2f..%2f`, open-path, or an open redirect
  under the allowed path.
- **Allowlisted open redirect ★** — `redirect_uri` is strictly on the allowed host, but that
  host has an **open redirect** (`/out?url=`, `/login?returnTo=`); the code lands on the
  allowed host, then bounces to you (fragment/`code` survives via a 307 or JS redirect).
  Highest-yield because exact-match validation doesn't stop it.
- **`@`-confusion / userinfo** — `https://client.example@attacker.example` (browser host =
  `attacker.example`; naive parser sees `client.example`). Also `https://attacker.example#@client.example`,
  `https://attacker.example\@client.example`, backslash variants.
- **Regex anchor flaws** — allowlist regex missing `^`/`$`/escaped `.` →
  `https://client.example.attacker.com`, `https://clientXexample` (`.` matches any char),
  `https://evilclient.example`.
- **`localhost`/loopback & scheme** — `http://localhost:‹port›`, custom scheme
  (`myapp://`), `https://127.0.0.1`, or a different port if port isn't matched.
- **Encoding & parser differential** — double-encode (`%252f`), add `%00`/`#`/`?`/`\`,
  unicode dot (`。`/`%E3%80%82`), to split the AS's parser from the matcher.
- **Extra/duplicate parameters (HPP)** — keep the registered `redirect_uri` and add a second
  one, or append `&redirect_uri=‹yours›`; some AS validate the first, redirect to the last.

⚑ Even when the AS validates strictly, the **client's own callback** may forward the code
onward (open redirect, `returnTo`), leaking it. Test both ends.

See the full test list in `08`; each bypass is enumerated in `03` §A.

---

## 2. Authorization-code leakage (steal the code without touching the AS)

The code is in the browser; anything that exfiltrates URLs leaks it:
- **Open redirect on the client** after the callback (code in `Referer` or forwarded URL).
- **`Referer` leakage** — the callback page loads a third-party resource; the full callback
  URL (with `?code=`) goes out in `Referer`. Also leaks `state`.
- **Misconfigured/overly-broad `redirect_uri`** (above) → code to your host.
- **Browser history / logs / proxies** — codes in URLs persist; relevant for implicit tokens too.
- **`web_message` / `postMessage` response mode** with a weak `targetOrigin` → read the code
  cross-origin.
- **XSS on the callback origin** reads `location.search`/`hash` → code/token (`../xss`).

Then **redeem**: `POST /token` with the code + `redirect_uri` (+ `code_verifier` if you also
captured/stripped PKCE). A single-use code must be redeemed before the victim's client does —
race it, or use a `prompt=none` re-issue.

---

## 3. Authorization-code injection / substitution

You have a **valid code of your own**; you force it into the **victim's session** so the
victim's client binds *your* identity — or the reverse (inject the victim's code into your
session). Works when the code isn't bound to the browser session (no PKCE, no `state`
binding). This is the engine of **login CSRF** and **forced account linking** (`06`).
Countermeasures are PKCE (binds code to the initiating client instance) and strict `state`.

**Token substitution (implicit/hybrid):** swap the `access_token`/`id_token` in the callback
for one you obtained for a *different* client/user; if the client accepts it without checking
`aud`/`azp` or the `at_hash`/`c_hash`, you impersonate. See OIDC `04`.

---

## 4. CSRF via missing / weak `state` (and `nonce`)

`state` is the OAuth CSRF token: the client generates it, sends it on `/authorize`, and
**must** verify the callback's `state` equals what it stored for that session.
- **No `state`** → attacker completes a flow with *their own* code and delivers the callback
  URL to the victim → victim's browser binds the **attacker's** identity (**login CSRF /
  forced linking**): the victim is silently logged into/ linked to the attacker's account and
  then enters data the attacker can read. The reverse (attacker captures their own
  authorization and replays the victim's) yields ATO.
- **Static/guessable/non-session-bound `state`** → same as missing.
- **`state` not verified server-side** (echoed but never checked) → same.
- **`nonce` (OIDC) missing/unverified** → `id_token` replay (`04`).

⚑ A reliable test: complete a flow, grab the callback `...?code=X&state=Y`, change nothing,
and replay it in a *different* browser session — if it logs you in, `state` isn't bound.

---

## 5. Implicit-flow token leakage

`response_type=token` puts the `access_token` in the URL **fragment**. Fragments aren't sent
to servers but reach JS, history, and — via a crafted `redirect_uri`/open-redirect — your
page (`location.hash`). No code exchange means **no second chance to validate**; a leaked
token is immediately usable. Also: implicit rarely uses PKCE and often omits `state`. If the
AS still supports implicit, prefer it as your extraction channel.

---

## 6. Mix-up attack (client talks to multiple AS/IdPs)

When a client supports **several** identity providers, an attacker who controls (or
MITM-influences) one AS can confuse the client about *which* AS a response came from, so the
client sends a code issued by the **honest** AS to the **attacker's** token endpoint (leaking
it), or redeems the attacker's code at the honest AS. Root cause: the client doesn't bind the
authorization response to the AS it started with. **Defense (now REQUIRED by
[RFC 9700 §4.4](https://www.rfc-editor.org/rfc/rfc9700#name-mix-up-attacks) when >1 AS is
possible):** the `iss` response parameter, and/or distinct `redirect_uri` per AS. Test by
starting a flow at AS-A and returning the response as if from AS-B.

---

## 7. Scope escalation & consent abuse

- **Request broader `scope`** than the UI offers; see if the AS grants it and the client
  honors it (e.g. add `admin`, `offline_access`, extra OIDC scopes, provider API scopes).
- **Scope upgrade on refresh/re-auth** — some AS let a refresh add scopes.
- **Consent bypass** — `prompt=none` (silent re-issue for already-consented clients), or a
  pre-authorized first-party client that skips the consent screen; combine with a
  `redirect_uri` bug for a zero-interaction token grab.
- **Downgrade `scope`** to dodge step-up auth / consent while keeping the identity claim.

---

## 8. `prompt` / `response_mode` / `response_type` abuse

- **`prompt=none`** → AS returns a token without UI if a session exists → silent code/token
  issuance; deadly with a `redirect_uri` leak.
- **`response_mode` switch** — flip `query`→`fragment` (leaks like implicit) or
  `form_post`→`query`, or request `web_message`/`fragment` to move the artifact into a
  channel you can read via open redirect / weak `targetOrigin`.
- **`response_type` downgrade/upgrade** — add `token`/`id_token` to a `code` flow (hybrid) to
  get a front-channel token to substitute; or downgrade to `code` where front-channel checks
  are stronger.

---

## 9. PKCE downgrade / stripping

PKCE binds the code to the client via `code_verifier`. Attacks:
- **Strip the challenge** — remove `code_challenge` on `/authorize`; if the AS then issues a
  code redeemable *without* a verifier, a stolen/injected code works again (downgrade).
- **`plain` method** — force `code_challenge_method=plain` so `verifier == challenge` (no
  hash) → if you can read the challenge you know the verifier.
- **Server ignores PKCE** — AS issues a challenge but the token endpoint accepts a redemption
  with a missing/wrong `code_verifier` → PKCE provides no protection (test explicitly).
- **Pre-computed challenge injection** — in a code-injection/linking chain, supply your own
  `code_challenge` so you hold the matching verifier.

---

## 10. Refresh-token issues

- **No rotation** — same refresh token reusable forever; theft = persistent access.
- **No revocation on logout / password change** — stolen refresh survives.
- **Not client-bound** — a public client's refresh token usable by anyone who steals it.
- **Over-long lifetime / over-broad scope**; refresh tokens in `localStorage` (XSS-stealable).

---

## 11. Device-code phishing

Attacker calls the device-authorization endpoint for a well-known `client_id`, gets a
`user_code`, and phishes the victim to the real verification URL to approve it. The victim
authenticates (even with MFA) and approves — the **attacker's** polling device receives the
victim's tokens. No credentials are phished, so phishing-resistant MFA doesn't stop it; only
blocking the device flow / conditional access does
([Okta](https://www.okta.com/blog/threat-intelligence/device-code-phishing--it-s-phishing-with-dynamite/)).
In an authorized test: demonstrate with your own two accounts and a short-lived `client_id`.

---

## 12. SSRF via OAuth/OIDC server-side fetches

Any field the AS/client fetches server-side is SSRF: OIDC `request_uri`, `jwks_uri`/`jku`,
dynamic-registration `jwks_uri`/`sector_identifier_uri`/`logo_uri`, SAML metadata URL. Covered
in `04` (OIDC) and `05` (SAML); route to a collaborator, then try internal/metadata URLs.

> Pick the cheapest lever that works: a `redirect_uri` bend or a missing `state` beats any
> cryptographic attack. Prove it with your own accounts, then escalate via `06`/`07`.
