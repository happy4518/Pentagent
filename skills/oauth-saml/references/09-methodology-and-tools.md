# Methodology & Tooling

A repeatable end-to-end workflow for hunting OAuth/OIDC/SAML SSO bugs, plus the tools that
make each step fast. Legend: `‹…›` placeholder · `⚑` gotcha.

---

## End-to-end workflow

### 1. Map the SSO surface
- Proxy everything through **Burp** (or Caido/ZAP). Walk every login/link/logout path logged
  in and out; let proxy history build the full `/authorize → callback → /token` round-trip
  and every `SAMLRequest`/`SAMLResponse` POST.
- **Identify the protocol(s):** `code=`/`access_token=`/`id_token=` + an `/authorize` endpoint
  → OAuth/OIDC; base64 `SAMLResponse` to an ACS → SAML. Note if the app offers **multiple**
  IdPs (mix-up / provider-confusion surface) and both local + social login on the same email.
- **Pull discovery/metadata:** OIDC `/.well-known/openid-configuration` &
  `/.well-known/oauth-authorization-server`; SAML SP/IdP metadata XML. Record endpoints,
  supported `response_types`/`grant_types`/`scopes`, signing algs (`none`/`HS256`?),
  dynamic-registration availability, IdP signing certs.
- **Inventory every controllable parameter/element** (`01` §5): `redirect_uri`, `state`,
  `scope`, `response_type`/`_mode`, `nonce`, `code_challenge`, `prompt`, `request`/
  `request_uri`, `client_id`; SAML `NameID`, `Issuer`, `Destination`, `Recipient`,
  `Conditions`, `RelayState`, `<ds:Signature>`.

### 2. Attack delivery first (`03` §A/§B, `02`)
- Spray the `redirect_uri` bypass list (`08`) at `/authorize`; also test the client's own
  callback `returnTo`/`next` and any open redirect on an allowed host.
- Check `state`/`nonce` binding with the replay tests in `08`.

### 3. Attack integrity (`03` §E/§F, `04`, `05`)
- **OIDC:** decode the `id_token`; try `alg:none`, HS/RS confusion, garbage-sig, `jku`/`kid`
  (→`../jwt`); test `iss`/`aud`/`azp`/`nonce`/`exp`/`at_hash`.
- **SAML:** signature exclusion → unsigned → comment injection → XSW1–8 → key confusion → XXE
  → logic (Recipient/Audience/time/InResponseTo/replay).

### 4. Attack identity-mapping (`06`)
- Determine how the RP maps token→account (email vs `iss`+`sub`; `email_verified`; auto-link
  vs prompt; re-auth on link). Run the matching ATO chain with your two test accounts.

### 5. Probe server-side fetches for SSRF
- `jku`/`jwks_uri`/`request_uri`/`sector_identifier_uri`/`logo_uri`, SAML metadata URL →
  collaborator first, then internal/metadata (`04`/`05`).

### 6. Weaponize + escalate + document
- Hold a session as your own second identity, show persistence, state highest impact (`07`).

---

## Tools

### Proxies / manual
- **Burp Suite** — the hub. Repeater for replaying `/authorize`/`/token` and `SAMLResponse`
  POSTs; Intruder/Turbo Intruder for `redirect_uri` fuzzing and code-race; Collaborator for
  SSRF/OAST; match/replace to inject params; Logger to spot codes/tokens in history.
- **Caido / ZAP** — alternatives; ZAP has a SAML add-on.

### SSO-specific extensions
- **SAML Raider** (Burp BApp) — the SAML workhorse: decode/edit `SAMLResponse`, **Remove
  Signatures** (exclusion), auto-generate **XSW1–XSW8**, manage/self-sign certs, re-sign.
  ([PortSwigger BApp](https://portswigger.net/bappstore/c61cfa893bb14db4b01775554f7b802e),
  [RedFox guide](https://www.redfoxsec.com/blog/saml-raider-exploiting-and-securing-saml-authentication).)
- **EsPReSSO** (Extension for Processing and Recognition of Single Sign-On) — Burp extension
  that auto-detects and decodes OAuth/OIDC/SAML/WS-Fed messages in traffic, visualizes JWTs
  and SAML, and helps edit/replay them. Great for *finding* SSO flows in a big scope.
- **JWT Editor** / **JOSEPH** (Burp) — forge/sign `id_token`s: `alg:none`, HS/RS confusion,
  `kid`/`jwk`/`jku` injection, embedded JWK. Mechanics & recipes in the adjacent **`../jwt`**.
- **SAML Message Decoder** / browser devtools SAML extensions for quick reads.

### CLI / libraries
- `xmllint` / `xmlsec1` — format, validate, and (re)sign SAML XML from the shell (`08`).
- `jwt_tool` / `python-jose` / `pyjwt` — scriptable `id_token` forging & validation testing.
- `openssl` — generate self-signed certs for SAML key-confusion; extract OP public keys.
- `oauthlib` / a tiny self-hosted OIDC provider (e.g. a mock OP) — mint arbitrary `id_token`s
  (`email_verified` true/false) to test the RP's trust (`06`).
- `nuclei` — templated checks for exposed discovery docs, `alg:none`, open redirect patterns.
- `curl` — drive the device-code flow and token endpoint directly (`08`).

### Recon / discovery
- `katana`/`hakrawler`/`gau` to find login, `/oauth`, `/saml`, `/sso`, `/callback`,
  `/.well-known/*`, `/connect/‹provider›` endpoints across a wide scope.
- Grep JS for `client_id`, `redirect_uri`, `authorize`, `response_type`, provider SDK config.

---

## OAuth/OIDC testing recipe (single app)

```
1. Capture /authorize and /token in Repeater.
2. redirect_uri: run the bypass list (08); note which match style the AS uses.
3. state/nonce: run the replay/omit tests (08).
4. Flow abuse: prompt=none, response_type/mode flips, scope bump, PKCE strip (03 §D).
5. id_token: decode → alg:none/confusion/jku/claims (04, ../jwt).
6. Mapping: mint id_tokens (verified/unverified email) at your mock OP → how does RP link? (06)
7. SSRF: jku/request_uri/registration → collaborator (04).
8. Chain to ATO with your 2nd test account; document (07).
```

## SAML testing recipe (single app)

```
1. Intercept the SAMLResponse POST to the ACS; decode with SAML Raider / xmllint.
2. Note what's signed (Response/Assertion/nothing) and what carries identity (NameID).
3. Remove Signatures → edit NameID → resend  (exclusion).
4. If signed: comment injection → XSW1–8 (SAML Raider) → key confusion (self-sign).
5. XXE/DTD (../xxe).
6. Logic: strip/alter Recipient, Audience, NotBefore/NotOnOrAfter, InResponseTo; replay twice.
7. IdP-initiated: POST an unsolicited crafted response; issuer/entityID spoof; metadata SSRF.
8. Chain to ATO as your 2nd test user; document (07).
```

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl for /oauth,/saml,/sso,/callback,/connect,/.well-known
   → EsPReSSO to auto-detect SSO flows in proxy history
   → pull every discovery doc / SP metadata (flag none/HS256 algs, open registration)
   → spray redirect_uri + state/nonce tests per /authorize
   → SAML Raider XSW + exclusion per SAMLResponse
   → mock-OP id_token mapping test per RP that offers social login
   → manual confirm + ATO chain on anything interesting
```

> ⚑ A scanner "hit" or a 302 to your host is not a finding until you demonstrate a **session**
> as the forged/victim identity (your own second account). Keep all activity within the
> authorized scope, use your own IdP/collaborator host, and respect rate limits and
> out-of-scope lists.
