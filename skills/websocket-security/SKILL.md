---
name: websocket-security
description: >-
  Deep reference for finding and exploiting WebSocket (ws://, wss://)
  vulnerabilities in web apps during authorized testing. Covers Cross-Site
  WebSocket Hijacking (CSWSH) and every origin-validation bypass (missing,
  null, reflected, substring/suffix, regex, non-browser, trusted-proxy),
  message-borne injection (XSS into DOM sinks, SQLi/NoSQLi/command injection/
  XXE/SSTI/SSRF/path-traversal/deserialization carried in frames, IDOR via
  message ids, business-logic tampering), auth/authz flaws (handshake-only auth
  with no per-message authz, token-in-URL leakage, session fixation/revocation),
  transport issues (ws:// downgrade/MITM, subprotocol abuse, smuggling/upgrade
  quirks, compression oracles), a catalog of 65+ techniques, DoS, exploitation
  and impact escalation (data theft, ATO, RCE), copy-paste PoC HTML/payload
  library, and tooling (Burp WS repeater/intercept, wsrepl, ws-harness,
  websocat, socketsleuth, websocket-turbo-intruder). Use for WebSocket hunting,
  CSWSH PoC crafting, message fuzzing, triage, and writeups on in-scope / lab /
  CTF targets.
---

# WebSocket Security

> **Authorization first.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug bounty program, deliberately
> vulnerable lab, CTF). Open sockets only to in-scope hosts; use your own
> collaborator/exfil host and your own test accounts.

WebSockets give a page a long-lived, full-duplex, asynchronous channel to a server. They
start as an HTTP request that asks to *upgrade* the connection, then switch to a framed
binary/text protocol (RFC 6455). Two properties make them a rich attack surface:

1. **The Same-Origin Policy does not protect WebSockets.** A `fetch`/XHR to another
   origin is blocked (or CORS-gated); a cross-origin `new WebSocket()` **connects
   anyway**, and the browser attaches the target's **cookies** to the handshake. A
   missing/weak `Origin` check ⇒ **Cross-Site WebSocket Hijacking (CSWSH)** — a CSRF on
   the handshake that, unlike classic CSRF, is **two-way** (read *and* write).
2. **Every message is attacker-controllable input** reaching a server (and often other
   users') sink. Any injection you'd test over HTTP — XSS, SQLi, NoSQLi, command
   injection, XXE, SSTI, SSRF, path traversal, deserialization, IDOR, logic — can ride a
   WS frame, and WS traffic is frequently **behind the WAF's blind spot** and under-tested.

## The one mental model

```
HANDSHAKE  GET /chat  Upgrade: websocket   ← cookies sent cross-site (no SOP, no CORS gate)
           Origin: ‹attacker›   Sec-WebSocket-Key   Sec-WebSocket-Protocol
   │  server MUST check Origin + a CSRF token itself → else CSWSH
   ▼
101 Switching Protocols   Sec-WebSocket-Accept
   │  auth context is fixed at handshake (cookie/session/token)
   ▼
FRAMES  (opcode: text/binary/ping/pong/close)  ← each frame = untrusted input
   │  client→server reaches SERVER sinks (SQL, shell, template, deserializer, authz)
   │  server→client reaches CLIENT sinks (innerHTML, eval) + other users (broadcast)
   ▼
SINK / BROADCAST
```

Two questions decide everything: **(1) Can an attacker's page open an authenticated
socket?** (origin + handshake CSRF) and **(2) What does a message reach on each end, and
is it re-validated per-message?** (injection + per-message authz).

## When to use this skill

- The app uses `ws://`/`wss://`, Socket.IO, SignalR, STOMP, GraphQL subscriptions, or any
  live/chat/notification/collab feature.
- You need to test the **handshake** for CSWSH and origin bypass.
- You need to fuzz **messages** for server-side injection or client-side (DOM) XSS.
- You need to check whether **authz is enforced per-message** or only at the handshake.
- You need a **copy-paste CSWSH PoC** or a payload library.
- You need to turn a finding into real **impact** (data theft, ATO, RCE) for a report.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | Handshake (Upgrade, `Sec-WebSocket-Key/Accept`), opcodes/frames, subprotocols, why SOP/CORS don't protect WS, `ws://` vs `wss://`, how WS auth is actually done, HTTP-vs-WS testing differences |
| `references/02-cswsh.md` | Cross-Site WebSocket Hijacking end-to-end: detection, when it works, read/write/full PoC, Socket.IO variant, impact |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-message-injection.md` | XSS (WS→DOM), SQLi/NoSQLi/cmd/XXE/SSTI/SSRF/traversal/deserialization via message content, IDOR via message ids, authz/business-logic over WS |
| `references/05-auth-origin-and-transport.md` | Origin-check bypasses, handshake-only auth vs per-message authz, token-in-URL leakage, session fixation/revocation, `ws://` downgrade/MITM, subprotocol abuse, smuggling/upgrade quirks |
| `references/06-exploitation-and-impact.md` | CSWSH→data theft/ATO/actions, injection→XSS/SQLi/RCE, DoS, and the reporting checklist |
| `references/07-payloads-and-poc.md` | Copy-paste CSWSH PoC HTML, message-tamper payloads, per-injection strings |
| `references/08-methodology-and-tools.md` | Burp (WS history/repeater/intercept), wsrepl, ws-harness, websocat, socketsleuth, turbo-intruder, end-to-end workflow |

## Fast triage decision tree

1. **Find the handshake.** In Burp's WebSockets history (or DevTools → Network → WS), grab
   the `GET … Upgrade: websocket` request. Note what authenticates it: **cookie only?**
   token in **URL**? token in the **first message**? a **CSRF token / nonce** in the
   handshake?
2. **Cookie-auth + no CSRF token on the handshake → test CSWSH** (`02`). Does the server
   check `Origin`? Replay the handshake with a forged/removed/`null` Origin (`05` origin
   bypasses). Connects ⇒ open an authenticated socket from your page.
3. **Can you read or write sensitive things once connected?** Listen for pushed data
   (balances, PII, tokens); send privileged action messages. Two-way = higher than CSRF.
4. **Fuzz every message field** (`04`). Pick the context (JSON string? id? XML? binary?)
   and fire the matching injection canary; watch server replies, other users' views, and
   your OOB collaborator for blind hits.
5. **Check per-message authz** (`05`). Authenticate as a low-priv user, then send a
   high-priv action / another user's object id. Enforced only at handshake = broken.
6. **Escalate + document** (`06`): highest demonstrated impact, minimal reproducible PoC.

## Core principles that save requests

- **Read the raw handshake, not the rendered chat.** The auth model (cookie vs token vs
  first-message) and the presence/absence of an `Origin` check live there.
- **CSWSH ≠ CSRF.** Always test the read channel — pushed data over the socket is the
  payoff classic CSRF can't reach. State it explicitly in reports.
- **A non-browser client ignores SOP and sends no `Origin`.** `websocat`/`wsrepl` with a
  stolen/forged cookie reaches server-side injection surface even when a browser PoC is
  origin-blocked — but that path is *not* CSWSH (no victim browser); keep the two impacts
  separate.
- **Auth is pinned at the handshake; authz usually isn't re-checked per message.** That gap
  is the most common, highest-value WS bug after CSWSH.
- **WS is a WAF blind spot.** Payloads that are blocked on the HTTP path often sail through
  inside a frame. Re-test blocked injections over the socket.
- **Treat both directions as untrusted.** Server→client frames hit DOM sinks (`innerHTML`)
  and get broadcast to other users — stored/relayed XSS lives here.

## Impact ladder (what to aim for in a report)

```
open a cross-site socket (CSWSH)  →  read pushed sensitive data (PII, balances, chat, tokens)
  →  send privileged actions as the victim (transfer, change email, add user)  →  ACCOUNT TAKEOVER
message injection:  reflected/broadcast XSS  →  SQLi/NoSQLi (data dump, auth bypass)
  →  command injection / deserialization  →  RCE
authz gap:  act as any user / any tenant (IDOR + no per-message authz)  →  privilege escalation
```

Always report the **highest demonstrated** rung with a minimal PoC on your own
accounts/infra. Legend used throughout: `‹…›` placeholder · `▸` technique · `⚑` gotcha ·
`★` high-signal.
