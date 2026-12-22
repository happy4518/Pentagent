# Auth, Origin & Transport

The handshake is where identity is established and (should be) where cross-site abuse is
blocked. This file is the depth behind catalog §B (origin bypass), §D (auth/authz), and §E
(transport). The through-line: **auth is pinned once at the handshake; authorization is
rarely re-checked per message; and the transport/handshake layer leaks or can be spoofed.**

---

## 1. Origin validation — the primary cross-site control

Because SOP/CORS don't gate WS (`01` §4), the server's `Origin` check is the only thing
standing between a victim's cookies and an attacker's page. Test it by replaying the
handshake with a forged/removed origin (Burp WS handshake wizard → *clone/reconnect*, edit,
*Connect*). A non-browser client (`websocat`) sets any origin you like.

**▸ Missing check** — server reads nothing; any origin connects. Real-world: Go/Gorilla
`CheckOrigin` returning `true` unconditionally (Nginx-UI < 2.3.5), Mailpit < 1.28.2 accepting
any origin, `ws` with no `upgrade`-event validation.

**▸ Null origin** — allowlist/logic treats `Origin: null` as trusted. Produce it from a
sandboxed iframe (no `allow-same-origin`), a `data:`/`blob:` document, or a cross-site
redirect:
```html
<iframe sandbox="allow-scripts" src="//‹YOUR-HOST›/cswsh.html"></iframe>
```

**▸ Reflected origin** — server trusts whatever `Origin` it receives (echoes request origin
into its "allowed" set). Any origin connects.

**▸ Substring / `includes`** — `origin.includes("target.com")`:
`https://target.com.attacker.net`, `https://attacker-target.com`.

**▸ Suffix / `endsWith`** — `https://eviltarget.com`, `https://nottarget.com`.

**▸ Prefix / `startsWith`** — `https://target.com.attacker.net`, `https://target.com@evil.net`.

**▸ Unanchored / unescaped regex** — `/target\.com/` without `^…$`, or `/target.com/` where
`.` matches any char (`target-com.evil.net`).

**▸ Scheme/port confusion** — allowlist omits scheme or port; `http://` accepted alongside
`https://`, `:8443` vs `:443` not distinguished.

**▸ Trusted-subdomain XSS** — an XSS on any origin the WS server trusts runs your PoC from a
*legitimately* trusted origin; the check passes. Chain `*.target.com` XSS.

**▸ Dev-mode / allowlist bypass** — dev builds handle origins more laxly. *Next.js
CVE-2026-27977*: internal WS endpoints treated `Origin: null` as a bypass even with
`allowedDevOrigins` set (fixed 16.1.7). Test staging/dev and `localhost`-style origins.

**▸ Trusted-proxy / forwarded spoof** — server derives origin/identity from
`X-Forwarded-*`/proxy headers. *OpenClaw CVE-2026-32302*: origin check bypassed in
trusted-proxy mode. Forge the header the edge would set:
```
X-Forwarded-For: 127.0.0.1    X-Forwarded-Host: target.com
```

> Correct check = **exact-match allowlist**, scheme+host+port, `null`/missing untrusted, no
> substring/regex. Cross-reference `../cors` §4 (the same bypass families apply to origin
> allowlists) and `../csrf` (CSWSH *is* a handshake CSRF).

---

## 2. Authentication models & their leaks (`01` §5 recap + attacks)

**▸ Cookie at handshake** → CSWSH if origin/CSRF-token weak (`02`). Confirm the cookie rides
the *cross-site* handshake (`SameSite` matters — `None`/absent is exploitable, `Lax`/`Strict`
usually isn't).

**▸ Token in URL (`?token=…`) leakage ★** — the query string lands in:
- server/proxy/CDN **access logs**,
- the **`Referer`** header of any sub-resource the page loads (leaks the token to third
  parties),
- **browser history** and bookmarks,
- error pages / monitoring.
Harvest from any of these, then **replay the token** to open an authenticated socket. Report
it as token leakage even without a second finding.

**▸ Token in first message** — socket opens unauthenticated; attacks:
- **Pre-auth action**: send a privileged message *before* the auth message; server may act
  on it (`03`/D2).
- **Token logged**: the auth message body often lands in app logs.
- **No per-message re-check**: once auth'd, authz never re-evaluated (§3).

**▸ JWT as the WS token** — `alg:none`, weak HMAC secret, unverified signature, `kid`
injection → forge/elevate claims (`03`/D5; full detail in `../jwt`). The token may sit in the
URL, first message, or `Sec-WebSocket-Protocol`.

**▸ Subprotocol-as-bearer** — some apps stuff the token into `Sec-WebSocket-Protocol`
(because browsers can't set a custom handshake header). It's still logged and still
cookie-ambient if also cookie-gated.

---

## 3. Authorization: handshake-only vs per-message ★

The highest-value structural WS bug after CSWSH. Identity/role is captured at the handshake
and cached for the socket's life; the server then trusts every subsequent message without
re-checking **authorization**.

**Test it:**
1. Authenticate as a **low-privilege** user and open a socket.
2. Send a **privileged action** message (`deleteUser`, `adminBroadcast`, `setRole`).
3. Send a message naming **another user's/tenant's object id** (IDOR, `04` §10).
4. **Subscribe** to a channel/room/topic you shouldn't (`03`/D3):
   ```
   {"type":"subscribe","channel":"admin:events"}
   SUBSCRIBE\ndestination:/topic/other-tenant\n\n\x00        (STOMP)
   ```
If any succeeds, authorization is enforced only at the handshake = privilege escalation /
cross-tenant access. (Cross-reference `../access-control`, `../idor`.)

---

## 4. Session lifecycle flaws

**▸ Session fixation** — the socket binds to a session id you can pre-set, or the session
isn't rotated on privilege change; fix a known session and ride it.

**▸ No revocation / expiry on live sockets ★** — the socket outlives **logout**, **password
change**, and **token expiry**, continuing to act with cached privileges. Test: open a
socket, log out / change password in another tab, confirm the socket still works. A socket
that should be killed on `1008` but isn't is a real finding.

**▸ Privilege caching across downgrade** — role captured at handshake; after the account is
demoted/suspended mid-session, the open socket keeps the old role until reconnect.

**▸ Periodic re-validation missing** — long-lived sockets should re-check the session (~every
30 min) and close expired ones with code `1008`.

---

## 5. Transport: `ws://`, downgrade & MITM

**▸ Cleartext `ws://` ★** — tokens, messages, and session data in the clear → sniff/modify on
any shared path. Flag any production `ws://`.

**▸ Downgrade** — can you force the client onto `ws://` (strip `s`, mixed-content gap, HSTS
not covering the WS host)? An HTTPS page can't open `ws://` (mixed-content block), so a site
relying on `ws://` either serves over HTTP or has a broken fallback worth flagging.

**▸ MITM on `ws://`** — on an authorized network test, a proxy can read/rewrite frames live
(tokens, actions) — same impact as any cleartext protocol.

---

## 6. Handshake & protocol abuse

**▸ Handshake header trust for security decisions** — server bases authn/authz on a spoofable
header (`X-Forwarded-For` = internal ⇒ admin; custom header ⇒ trusted). Set it from a
non-browser client:
```
websocat -H='X-Forwarded-For: 127.0.0.1' -H='Cookie: session=‹s›' wss://‹target›/ws
```

**▸ Subprotocol abuse** — negotiate a more-permissive/legacy subprotocol, or smuggle a value
through `Sec-WebSocket-Protocol` the server trusts (`admin`, a token, a version selector).

**▸ Version / extension downgrade** — request a legacy draft (`Sec-WebSocket-Version: 8`) or
force `permessage-deflate` the server mishandles.

**▸ `permessage-deflate` compression oracle** — compression + a reflected secret in frames →
CRIME/BREACH-style length side-channel leaks the secret char-by-char. Also the decompression-
bomb DoS vector (`06`).

---

## 7. Smuggling & upgrade quirks

**▸ Request smuggling via the Upgrade** — a proxy that mishandles `Upgrade: websocket` with
`Content-Length`/`Transfer-Encoding`, or the HTTP/2→WS extended-CONNECT path (RFC 8441), can
be desynced to smuggle a request behind the handshake. (Full detail: `../request-smuggling`
§ h2/upgrade.)

**▸ H2C / Connection-header tunneling** — abuse `Connection`/`Upgrade` handling to tunnel to a
backend WS route not meant to be exposed.

**▸ Tunneled-service abuse ★** — WS fronting VNC/SSH/FTP/DB (websockify, Guacamole): an XSS or
CSWSH reaching that socket drives the backend service from the victim's browser. Call out the
reachable backend explicitly — it drives severity.

---

## 8. Quick reference — what makes each class work

| Class | Needs | Breaks with |
|-------|-------|-------------|
| CSWSH | cookie-auth + weak origin + no CSRF token | exact origin allowlist + handshake token + `SameSite` |
| Origin bypass | loose check (null/substring/regex/dev/proxy) | exact scheme+host+port allowlist |
| Handshake-only authz | per-message authz not re-checked | per-action permission checks |
| Token-in-URL | token in query string | token in body/first-message over WSS, not logged |
| `ws://` MITM | cleartext transport | `wss://` + HSTS |
| Session persistence | socket not killed on logout/expiry | re-validate + close `1008` on revoke |
