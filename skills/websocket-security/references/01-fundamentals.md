# WebSocket Fundamentals (for testing)

You cannot test WebSockets well without knowing how the handshake authenticates, how
frames carry data, and *why the Same-Origin Policy does not save the server*. This file is
the model the rest of the skill builds on. Foundation: RFC 6455, PortSwigger WebSockets,
OWASP WebSocket Security Cheat Sheet.

---

## 1. The handshake (an HTTP Upgrade)

A WebSocket starts life as a normal HTTP/1.1 `GET` that asks the server to switch
protocols. This is the only part of the lifecycle that is HTTP, and it is where cookies,
tokens, and the `Origin` header all appear — so it is where most auth bugs live.

**Client request:**
```http
GET /chat HTTP/1.1
Host: vulnerable.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
Origin: https://vulnerable.example.com
Sec-WebSocket-Protocol: json, chat            (optional, app-defined subprotocols)
Cookie: session=‹victim-session›              ← browser attaches this cross-site
```

**Server response (acceptance):**
```http
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Protocol: json
```

- **`Sec-WebSocket-Key` / `Sec-WebSocket-Accept`** are **not security**. The client sends a
  random 16-byte base64 key; the server returns `base64(SHA1(key + "258EAFA5-E914-47DA-
  95CA-C5AB0DC85B11"))`. Its only purpose is to stop caching proxies and non-WS servers
  from mistakenly completing the handshake. It authenticates nothing — do not treat it as a
  CSRF token. (`⚑` A server that "validates" only this is wide open.)
- **`Upgrade: websocket` + `Connection: Upgrade`** are mandatory. HTTP/2 uses the extended
  CONNECT method (`:protocol = websocket`, RFC 8441) instead.
- **`Origin`** is set by the browser and **cannot be overridden by page JS**. It is the
  server's *only* built-in signal of who initiated a cross-site connection — but the server
  must check it itself (see §4). Non-browser clients (curl, `websocat`, a script) can omit
  or forge it freely.
- **`Sec-WebSocket-Version: 13`** is the current (RFC 6455) version. Legacy drafts
  (Hixie-76, hybi-00) should be refused.

After `101`, the TCP connection is reused as a bidirectional frame pipe. No more HTTP
semantics, no per-message cookies, no per-message CORS.

---

## 2. Frames & opcodes (RFC 6455)

Data travels in frames, each with an **opcode**:

| Opcode | Meaning |
|--------|---------|
| `0x0` | Continuation (fragmented message) |
| `0x1` | **Text** (UTF-8) — most app data; usually JSON |
| `0x2` | **Binary** — protobuf, MessagePack, custom (deserialization surface) |
| `0x8` | Close (carries a 2-byte status code, e.g. `1000` normal, `1008` policy, `1009` too big) |
| `0x9` / `0xA` | Ping / Pong (keepalive) |

- **Client→server frames are masked** with a 4-byte key (anti-cache-poisoning, not
  security); server→client frames are not. Tools handle masking for you.
- **Fragmentation**: a logical message can span a first frame + continuation frames. Some
  parsers mishandle fragmented or interleaved control frames — a DoS/desync surface.
- Payloads can be up to 2^63 bytes in principle; absent a server `maxPayload`, a single
  large frame is a memory-exhaustion vector (`06` DoS).

For testing, Burp/DevTools show you decoded text; you rarely touch raw framing unless
fuzzing the protocol itself.

---

## 3. Subprotocols & higher-level layers

- **`Sec-WebSocket-Protocol`** negotiates an app-level subprotocol (`chat`, `json`,
  `graphql-ws`, `v12.stomp`, `soap`). The browser API sets it via the second arg:
  `new WebSocket(url, ['json'])`. Some servers *gate acceptance* on it — relevant for CSWSH
  (you may need to echo the right subprotocol for the socket to open) and for abuse (§5).
- **Socket.IO / Engine.IO**: a popular abstraction that first does an HTTP *polling*
  handshake (`/socket.io/?EIO=4&transport=polling`) returning a session id (`sid`), then
  upgrades to WS. CSWSH against Socket.IO often targets the polling handshake; auth/origin
  bugs apply the same way (`02`).
- **STOMP / SignalR / MQTT-over-WS / graphql-ws / graphql-transport-ws**: message framing
  on top of WS. The injection and authz tests are identical; just learn the message grammar
  (e.g. graphql-ws `connection_init` carries the auth token in its `payload`).

---

## 4. Why SOP/CORS do NOT protect WebSockets ★

This is the single most important testing fact.

- A cross-origin `fetch()`/XHR is **blocked or gated by CORS** — the browser refuses to
  expose the response without `Access-Control-Allow-Origin`.
- A cross-origin **`new WebSocket('wss://target/...')` connects regardless.** There is **no
  CORS preflight, no `Access-Control-Allow-Origin` requirement**, and the browser attaches
  the target's **cookies** to the handshake. The response's absence of CORS headers does
  **not** stop the connection.
- The only cross-site brake is the server **voluntarily reading and validating the
  `Origin` header**. If it doesn't (or validates it loosely), any attacker page opens an
  **authenticated** socket under the victim's session ⇒ **CSWSH** (`02`).

So: WS inherits ambient cookie authentication but **not** SOP's protection of the response.
That asymmetry is the whole game.

---

## 5. How WebSocket auth is usually done (and where it breaks)

| Scheme | How | Typical weakness |
|--------|-----|------------------|
| **Cookie at handshake** | Browser auto-sends `session` cookie on the Upgrade GET | CSWSH if no origin check + no CSRF token; `SameSite=None`/absent makes it worse |
| **Token in URL** | `wss://host/ws?token=‹jwt›` | Leaks via proxy/access logs, `Referer`, browser history, `Origin` of sub-resources; see `05` |
| **Token in first message** | Socket opens unauth, client sends `{"auth":"‹token›"}` first | Server may act on messages *before* auth completes; token logged; no per-message re-check |
| **Subprotocol header token** | `Sec-WebSocket-Protocol: ‹token›` (abused as a bearer slot) | Logged; still cookie-ambient if also cookie-gated |
| **Handshake Authorization header** | `Authorization: Bearer …` on Upgrade | Browsers can't set custom handshake headers via the WS API ⇒ pure-API clients only; CSWSH generally doesn't apply (good), but non-browser injection still does |

**The recurring structural bug:** auth is evaluated **once, at the handshake**, and the
resulting identity/role is cached for the life of the socket. Per-message **authorization**
(is this user allowed *this* action / *this* object?) is frequently never re-checked
(`05`). Logout/expiry often don't close live sockets either.

---

## 6. `ws://` vs `wss://`

- **`ws://`** = cleartext over TCP (default :80-ish). Sniffable and tamperable on any shared
  path: tokens, messages, and session data are in the clear → MITM, downgrade (`05`).
- **`wss://`** = WebSocket over TLS (default :443). Required in production. A page loaded
  over HTTPS **cannot** open a `ws://` socket (mixed-content block) — so a site forcing
  `ws://` either runs over HTTP or has a mixed-content gap worth flagging.

---

## 7. What differs from HTTP testing

- **No request/response pairing.** Messages are asynchronous and the server can push
  unsolicited frames. A "blind" send may surface a reply on *another* frame or to *another*
  user. Watch the whole stream, not just the "next" message.
- **One long connection, many messages.** Scanner/Repeater semantics differ: you tamper
  individual frames on a live socket (Burp WS Repeater) rather than resend whole requests.
- **Auth state is sticky.** You authenticate once; subsequent tampering happens in-session.
  To change auth you must re-handshake (Burp's handshake wizard: *clone/reconnect*).
- **WAFs often inspect only the handshake**, not frames. Re-test anything blocked on HTTP.
- **State matters.** Message N may only be valid after message N−1 (e.g. must `join` a room
  before `send`). Reproduce the sequence, then inject.
- **SOP is off** (§4). Cross-origin interaction is the default, not the exception.
