# Methodology & Tooling

A repeatable end-to-end workflow for finding and exploiting WebSocket bugs, plus the tools
that make each step fast. Works for a single app or a wide bug-bounty scope.

---

## End-to-end workflow

### 1. Discover WebSocket surface
- Proxy the app through **Burp** (or Caido/ZAP) and use every live/real-time feature (chat,
  notifications, presence, collab, dashboards, streaming prices). Watch the **WebSockets
  history** populate.
- In **DevTools → Network → WS** see the handshake and frames per connection.
- Grep JS for endpoints and libraries: `new WebSocket(`, `io(` (Socket.IO), `SockJS`,
  `@microsoft/signalr`, `graphql-ws`/`subscriptions-transport-ws`, `stompjs`, `/ws`,
  `wss://`. Pull and beautify JS (`subjs`/`getJS` + `js-beautify`).
- Note for each socket: URL, `wss` vs `ws`, subprotocol, and **what authenticates the
  handshake** (cookie / URL token / first-message token / CSRF nonce).

### 2. Test the handshake (CSWSH + origin)
- Identify cookie-auth handshakes with **no CSRF token** (`02`). The `Sec-WebSocket-Key` is
  not a token.
- Replay the handshake with forged/removed/`null`/substring/suffix/regex origins (Burp WS
  handshake wizard → *clone/reconnect*, or `websocat -H='Origin: …'`) — see `05` §1.
- If it still connects authenticated, **confirm from a real browser** with the hosted PoC
  (`07` §1) and a capture at your exfil host. Check the session cookie's `SameSite`.

### 3. Map messages & auth model
- Catalogue the message grammar (JSON/XML/binary/STOMP/Socket.IO event) and each field's
  role. Reproduce any required **sequence** (join→send, init→subscribe).
- Determine where auth lives (cookie / URL / first message) and whether tokens leak (URL →
  logs/`Referer`/history, `05` §2).

### 4. Fuzz messages (injection)
- Per field, send a canary and watch the reply, other users' views, later renders, and your
  OAST host (async — the hit may land elsewhere/later).
- Fire the injection matching the context (`04`): XSS→DOM, SQLi/NoSQLi, cmd, XXE, SSTI,
  SSRF, traversal, deserialization, IDOR. Re-test anything blocked on the HTTP path — WS is
  often a WAF blind spot.
- Automate with `ws-harness`+sqlmap/ffuf or `websocket-turbo-intruder` (`07`).

### 5. Test authorization per message
- Low-priv socket → privileged action / other user's id / unauthorized channel (`05` §3).
- Session lifecycle: does the socket survive logout / password change / expiry? (`05` §4)

### 6. Transport & protocol
- Flag `ws://`, downgrade/mixed-content gaps, subprotocol abuse, tunneled backends, and
  upgrade/smuggling quirks (`05` §5–7).

### 7. Escalate + document
- Highest demonstrated impact (`06`), minimal reproducible PoC, reporting checklist.

---

## Tools

### Proxies / manual (primary)
- **Burp Suite** — the core WS toolkit:
  - **WebSockets history** (proxy tab) — every message, both directions, per connection.
  - **Intercept** — turn on, edit/forward individual frames; set client↔server interception
    rules.
  - **WS Repeater** — "Send to Repeater", edit a frame, resend on the live socket; History
    panel shows both your and the browser/server frames on the same connection; "Edit and
    resend" from history.
  - **Handshake wizard** (pencil icon by the WS URL) — *attach* to a live socket, *clone* a
    connected one, or *reconnect* a dropped one; edit the full handshake (cookies, `Origin`,
    tokens, subprotocol) before Connect → reach more surface, replace a dropped connection,
    refresh stale tokens, **test origin/CSRF**.
  - **Collaborator** — OOB for blind SQLi/XXE/cmd/SSRF over WS.
- **socketsleuth** (Snyk) — Burp extension dedicated to WS: auto-tamper rules, message diff,
  intruder-style field fuzzing.
- **websocket-turbo-intruder** (PortSwigger) — Burp extension, custom Python to fuzz frames
  fast (char-walk blind extraction, auth-message brute, race conditions).
- **Caido / ZAP** — alternatives; ZAP has WS support and a fuzzer.

### CLI clients & harnesses
- **websocat** — scriptable WS client; forge any header (`-H`), pipe payloads, no SOP.
  Reaches server-side injection a browser can't (not CSWSH — keep impacts separate).
- **wscat** — simple interactive client (`-c`, `-H`).
- **wsrepl** (Doyensec) — interactive REPL + plugin system (`init`/`on_message_sent`/
  `on_message_received`); reuses a handshake copied from Burp, shows opcodes, auto-reconnects.
  Great for stateful fuzzing with session upkeep (`07` §5).
- **ws-harness.py** (Michael Fowl) — turns a WS endpoint into a local HTTP proxy with a
  `[FUZZ]` template so sqlmap/ffuf/any HTTP tool can fuzz frames (`07` §6).
- **curl -i -N** — raw handshake inspection (headers, 101) (`07` §4).

### Recon / discovery
- `katana`, `hakrawler`, `gospider` (crawl, capture WS endpoints); `gau`/`waybackurls` for
  historical URLs; `subjs`/`getJS` + `js-beautify` to mine JS for `new WebSocket`/`io(`
  endpoints and token-in-URL patterns.

### DoS / load (authorized only)
- A `websocat`/script loop for connection/message flood; measure against observed caps,
  `maxPayload`, idle timeouts, rate limits — prefer proving the *missing control* over
  taking the service down (`06` §8).

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + JS mining → find WS endpoints (new WebSocket / io( / /ws / wss://)
   → for each: grab handshake, note auth model + SameSite
   → CSWSH/origin test (forge Origin, confirm in browser) on cookie-auth + no-token handshakes
   → map message grammar → canary each field → bucket by reflection (self/broadcast/blind/OAST)
   → fire context-matched injections (re-test HTTP-blocked payloads — WS WAF blind spot)
   → per-message authz test (low-priv → privileged action / other id / other channel)
   → session-lifecycle + ws:// transport checks
   → manual confirm + escalate anything interesting
```

**Blind everywhere:** plant OAST/blind-XSS beacons in free-text message fields that reach
internal consoles; unique marker per field/endpoint so a fire pinpoints the source.

> ⚑ A scanner hit, a canary reflection, or a socket that *connects* is not yet an exploit.
> Confirm execution/read/write impact manually, keep all activity within the authorized
> scope, open sockets only to in-scope hosts, use your own collaborator/exfil host and test
> accounts, and respect program rate limits / out-of-scope lists. DoS only with explicit
> written permission, off production.
