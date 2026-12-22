# OAuth 2.0 / OIDC Fundamentals — Actors, Flows & Attackable Parameters

You cannot attack a flow you can't read. This file maps the actors, every grant type, the
endpoints, the token types, and — most importantly — **every parameter you control and why
it matters**. Foundation: [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749),
[RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750),
[OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html), and the threat model in
[RFC 9700 (OAuth 2.0 Security BCP)](https://www.rfc-editor.org/rfc/rfc9700).
Legend: `‹…›` placeholder · `▸` item · `⚑` gotcha · `★` high-signal.

---

## §1 — Actors (learn the vocabulary; writeups mix OAuth/OIDC/SAML terms)

| OAuth / OIDC | SAML | Role |
|---|---|---|
| **Resource owner** | Principal / Subject | the human logging in (your victim) |
| **Client** / **Relying Party (RP)** | **Service Provider (SP)** | the app you are testing; consumes the artifact |
| **Authorization Server (AS)** / **OpenID Provider (OP)** | **Identity Provider (IdP)** | issues codes/tokens/assertions |
| **Resource server** | (the SP's backend) | accepts the access token |
| **User-agent** | User-agent | the browser that shuttles redirects |

⚑ In most SSO bugs the vulnerable party is the **client/SP/RP** (it trusts the artifact),
not the AS/IdP. Point your tests at the consumer's validation logic.

---

## §2 — Grant types / flows (every variant, and why each is attackable)

**▸ Authorization Code** — `response_type=code`. Browser gets a short-lived `code` at the
`redirect_uri`; client swaps it (back-channel, with `client_secret`) at the token endpoint
for tokens. The code transits the browser → **code leakage/theft/injection** is the whole
attack surface.

**▸ Authorization Code + PKCE** — adds `code_challenge`(+`_method=S256`) on `/authorize` and
`code_verifier` on token exchange. Binds the code to the client instance so a stolen code is
useless without the verifier. Attacks: **PKCE downgrade/stripping**, `plain` method, and
servers that accept a code-exchange **without** the verifier they issued a challenge for.
Mandatory in **OAuth 2.1**.

**▸ Implicit** — `response_type=token` (or `id_token token`). AS returns the `access_token`
in the URL **fragment** directly, no code exchange. Legacy, **deprecated by RFC 9700**.
Attacks: **token leakage** (fragment in history/Referer/open redirect), **token substitution/
replay**, no `state` ⇒ CSRF. Treat any surviving implicit flow as high-value.

**▸ Hybrid** — `response_type=code id_token` / `code token` / `code id_token token`. Returns
a code *and* a front-channel token/`id_token` together. Attacks: front-channel `id_token`
used without `c_hash`/`at_hash` binding checks → **code/token substitution**.

**▸ Client Credentials** — `grant_type=client_credentials`, no user. Machine-to-machine.
Attacks: leaked `client_secret`, over-broad scopes, `client_id`/secret in client-side code.

**▸ Resource Owner Password Credentials (ROPC)** — `grant_type=password`, client collects
the raw username/password. **Deprecated.** Attacks: credential stuffing surface, MFA bypass,
scope over-grant; its mere presence is often a finding.

**▸ Device Authorization (Device Code)** — [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628).
Input-constrained device shows a `user_code`; user approves at a verification URL; device
polls for tokens. Attacks: **device-code phishing** — attacker starts the flow and
social-engineers the victim into entering the attacker's `user_code`, yielding the
attacker a token for the victim. MFA-resistant because no password is phished
([Okta](https://www.okta.com/blog/threat-intelligence/device-code-phishing--it-s-phishing-with-dynamite/),
[Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)).

**▸ Refresh Token** — `grant_type=refresh_token`. Long-lived; mints new access tokens.
Attacks: no rotation, no revocation on logout, refresh token not bound to client, over-long
lifetime, theft from storage.

**▸ Token Exchange** ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)) /
**JWT-bearer / SAML-bearer assertion grants** — swap one token for another or an
assertion for a token. Attacks: audience confusion, delegation/impersonation scope,
accepting a token minted for a different audience.

---

## §3 — Endpoints & discovery

- **Authorization endpoint** (`/authorize`, `/auth`, `/oauth2/authorize`) — front-channel,
  browser hits it; this is where most attackable params live.
- **Token endpoint** (`/token`) — back-channel code→token exchange; PKCE verifier, client auth.
- **Redirection endpoint** (`redirect_uri` / callback on the **client**) — where artifacts land.
- **UserInfo** (OIDC `/userinfo`) — returns claims for an access token.
- **JWKS** (`jwks_uri`) — the OP's signing public keys (see `../jwt`, and `jku` SSRF in `04`).
- **Discovery** — OIDC `/.well-known/openid-configuration`, OAuth `/.well-known/oauth-authorization-server`.
  ★ Always pull this first: it lists every endpoint, supported `response_types`,
  `scopes_supported`, `grant_types`, `id_token_signing_alg_values_supported` (look for
  `none`/`HS256`!), and whether PKCE/dynamic-registration are enabled.
- **Dynamic Client Registration** ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591))
  — `/register`; attacker-supplied `redirect_uris`, `jwks_uri`, `logo_uri`, `sector_identifier_uri`
  → SSRF & redirect poisoning (`04`).

---

## §4 — Token / artifact types

- **Authorization code** — opaque, single-use, short-lived, redeemable once. Leakage/replay/injection.
- **Access token** — bearer (`Authorization: Bearer`); may be opaque or JWT. Scope-bounded.
- **ID token** (OIDC) — a **JWT** asserting *who the user is* (`iss`, `sub`, `aud`, `exp`,
  `iat`, `nonce`, `email`, `email_verified`, `azp`). The RP's identity decision rides on it
  → signature/claim validation is the OIDC battleground (`04`, `../jwt`).
- **Refresh token** — long-lived renewal credential.
- **SAML assertion** — signed XML statement of identity (see `05`).

---

## §5 — The attack-relevant parameters (memorize these)

| Parameter | Where | What it does | Why you attack it |
|---|---|---|---|
| `redirect_uri` | `/authorize` | where the code/token is delivered | #1 bug class: bend it to steal the artifact (`02`, `03` §A) |
| `state` | `/authorize`→callback | CSRF token + client-side round-trip data | missing/static/unverified → login CSRF, forced account linking (`03` §C) |
| `scope` | `/authorize`, `/token` | requested permissions | escalate; or notice over-broad grants; downgrade for consent-less (`03` §D) |
| `response_type` | `/authorize` | code / token / id_token / hybrid | switch to leak tokens front-channel; downgrade (`03` §D) |
| `response_mode` | `/authorize` | `query` / `fragment` / `form_post` / `web_message` | flip to move artifact into a leakier channel (`03` §D) |
| `nonce` | OIDC `/authorize`→`id_token` | replay-binding of `id_token` to the session | missing/unverified → `id_token` replay/injection (`04`) |
| `code_challenge`/`_method` | PKCE | binds code to client instance | strip/downgrade to `plain`; server ignores it (`03` §D) |
| `prompt` | OIDC `/authorize` | `none`/`login`/`consent`/`select_account` | `prompt=none` for silent token issuance; skip consent (`03` §D) |
| `request` / `request_uri` | OIDC JAR | request params as a (signed) JWT / by reference | `request_uri` SSRF; unsigned-request acceptance (`04`) |
| `client_id` | everywhere | identifies the client | swap in mix-up/substitution; enumerate other clients (`02`) |
| `max_age` / `id_token_hint` / `login_hint` | OIDC | session freshness / user hints | force/skip re-auth; user enumeration |
| `resource` / `audience` | token/exchange | intended resource server | audience confusion in token exchange (`02`) |

---

## §6 — A normal authorization-code+PKCE + OIDC round-trip (annotated)

```http
GET /authorize?response_type=code
  &client_id=‹CLIENT›
  &redirect_uri=https://client.example/callback     ← delivery target (attack #1)
  &scope=openid%20email%20profile                    ← permissions (attack: escalate)
  &state=‹CSRF-TOKEN›                                ← must be bound to the session (attack: missing)
  &nonce=‹NONCE›                                      ← must be echoed in id_token (attack: missing)
  &code_challenge=‹S256(verifier)›&code_challenge_method=S256
Host: as.example
```
AS authenticates the user, then:
```http
HTTP/1.1 302 Found
Location: https://client.example/callback?code=‹CODE›&state=‹CSRF-TOKEN›   ← front-channel; verify state!
```
Client back-channel exchange:
```http
POST /token HTTP/1.1
Host: as.example
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=‹CODE›
&redirect_uri=https://client.example/callback        ← must match /authorize (attack: mismatch accepted?)
&client_id=‹CLIENT›&code_verifier=‹VERIFIER›          ← PKCE proof (attack: omitted/ignored?)
```
Response carries `access_token`, `refresh_token`, and (OIDC) a signed `id_token` JWT. The
client **must** validate: `id_token` signature, `iss`, `aud`==its `client_id`, `exp`,
`nonce`==what it sent. Each missing check is a bug (`04`).

> Capture this exact round-trip for your target first. Every subsequent attack is "what
> happens when I change one of these fields?" — see `02` and the catalog in `03`.
