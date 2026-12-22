# Detection: Safe, Timing-First Confirmation

Request smuggling is the one web bug where a careless *probe* can break a stranger's
request or poison a cache. So detection has a strict order: **timing-based discrepancy
first (harmless), then differential-response confirmation on a connection you control,
then weaponize.** Never lead with a capture/poison payload on a live target. Reference:
PortSwigger's [finding request smuggling vulnerabilities](https://portswigger.net/web-security/request-smuggling/finding)
and HTTP Request Smuggler's timing/permutation engine.

---

## 1. Why timing is the safe primitive

A timing probe deliberately makes **your own** request hang (the back-end waits for bytes
that never come, until it times out). It injects nothing into the shared queue and
corrupts no one else's traffic. A reproducible delay on the vulnerable permutation — and
*not* on the control — is strong evidence of a discrepancy. Always start here.

### CL.TE timing probe (front-end=CL, back-end=TE)
```
POST / HTTP/1.1\r\n
Host: ‹TARGET›\r\n
Content-Length: 4\r\n
Transfer-Encoding: chunked\r\n
\r\n
1\r\n
A\r\n
X
```
If **CL.TE**: FE forwards 4 body bytes (`1\r\nA\r\n` is more than 4 — adjust CL to stop
mid-chunk). The BE honors TE, reads chunk `1`+data, then **waits for the next chunk size**
that never arrives → hangs until timeout. ⚑ The canonical PortSwigger form:
```
POST / HTTP/1.1
Host: ‹TARGET›
Transfer-Encoding: chunked
Content-Length: 6

0

X
```
with the FE using CL=6 (forwards `0\r\n\r\nX`), BE using TE sees end at `0\r\n\r\n` → no
hang here (that's the *functional* CL.TE form). For a **timing** signal you want the BE
left waiting: send a request whose TE body is incomplete so whichever server reads TE
blocks.

### TE.CL timing probe (front-end=TE, back-end=CL)
```
POST / HTTP/1.1\r\n
Host: ‹TARGET›\r\n
Content-Length: 6\r\n
Transfer-Encoding: chunked\r\n
\r\n
0\r\n
\r\n
X
```
If **TE.CL**: FE honors TE → request ends at `0\r\n\r\n`, forwards that. BE honors CL=6 →
waits for 6 body bytes but only `X` (1 byte) arrives → **hangs**. A delay here with no
delay on a plain request ⇒ TE.CL.

⚑ **Interpreting the matrix:** run both probes plus a control (a normal request). The
permutation that hangs names the class. If *both* hang you may have a TE.TE needing
obfuscation, or a server that always buffers — fall back to differential response.

⚑ **Danger:** a TE.CL timing probe can, if the FE *doesn't* fully honor TE, leave a
dangling partial request on the socket. Keep probes on a **fresh, single connection** you
own and let it close; don't fire them in a loop against a prod pool.

---

## 2. Differential-response confirmation (prove it changes *your* next request)

Timing says "discrepancy exists"; differential response says "I can control the next
request's parsing." Do it with **two requests on one connection you own** (Burp: "Send
group in sequence — single connection"; or Turbo Intruder). The smuggled prefix must
attack *your own* follow-up, so nothing leaks to other users.

**CL.TE confirmation** — smuggle a prefix that makes *your* next request 404:
```
POST / HTTP/1.1            <- request #1 (the "attack")
Host: ‹TARGET›
Content-Length: 35
Transfer-Encoding: chunked

0

GET /404zqxj HTTP/1.1
X-Foo: 
```
Then send request #2 (a normal `GET / HTTP/1.1`) on the **same** connection. If the BE
mis-parses, request #2 gets prefixed and you get the 404/odd response for `/404zqxj`
instead of `/` → confirmed, and *you* absorbed the prefix. ⚑ Expect to retry: on a busy
pool another request may land between yours; single-connection send removes that race.

**Rule:** the response that proves the bug should be a response *to you* for a path *you*
chose. If you can only prove it by observing someone else's response, stop — that's the
unsafe territory you confirm only in a lab.

---

## 3. HTTP Request Smuggler (Burp) — the detection workhorse

PortSwigger's open-source extension (**v3.0**, from the 2025 research) automates all of
this. Key modes:
- **Smuggle probe / Smuggle attack (CL.TE & TE.CL)** — right-click a request → launches
  timing + differential probes with the standard permutations.
- **Parser-discrepancy / permutation engine** — mutates `Transfer-Encoding` (and other
  headers) through the obfuscation matrix (`07`) and reports **V-H (visible-hidden)** and
  **H-V (hidden-visible)** discrepancies: a header the FE sees but the BE doesn't (→ CL.0
  family), or vice versa (→ smuggle an extra header past the FE).
- **Connection-state probe** — detects first-request routing / first-request validation
  (`05`): servers that apply routing or auth decisions only to the first request on a
  connection.
- **High-risk parsing flags** — e.g. servers accepting a **bare LF** as a header
  terminator (permitted by RFC 9112 but a rich discrepancy source).

⚑ The scanner reports discrepancies, not proven exploits. Each hit still needs manual
differential confirmation and a safe PoC before you report it.

---

## 4. HTTP/2 detection notes (`04` for depth)

If the edge speaks HTTP/2 to you, test **downgrade** behavior: inject `Content-Length` /
`Transfer-Encoding` as *HTTP/2 header fields* and see whether the downgraded HTTP/1.1
request desyncs the back-end (**H2.CL / H2.TE / H2.0**). HTTP Request Smuggler has
dedicated HTTP/2 probes. Also test CRLF injection inside HTTP/2 header **values/names**
(`\r\n` smuggled through h2 → splits the downgraded request).

---

## 5. Client-side & 0.CL detection (`05` for depth)

- **CL.0 probe:** send a request with a body to an endpoint that ignores bodies (static
  file, redirect); follow with a normal request on the same connection and see if it's
  prefixed. A clean way to find desyncs that use *no* Transfer-Encoding (WAF-friendly).
- **0.CL probe:** send a victim-style request with a nested second request line in the
  header block; a **timeout** often indicates the 0.CL deadlock (FE waits for body, BE
  waits for CL body). Break the deadlock with an early-response gadget (`05`).
- **Client-side desync:** use Burp's browser or Turbo Intruder to confirm the *browser*
  can trigger it (CL.0-style with a body the browser can send via `fetch`).

---

## 6. False-positive discipline (triage-grade rigor)

Smuggling is notoriously noisy. Before you believe a positive:

1. **Reproduce the timing delta** several times, with a control request interleaved. A
   one-off hang is often just back-end latency, a slow upstream, or a dropped connection.
2. **Rule out mundane causes of delay:** connection throttling, `keep-alive` timeout,
   load-balancer idle reaping, antivirus/WAF buffering, your own TLS renegotiation.
3. **Confirm the discrepancy changes request parsing**, not just status codes — a 500
   from a malformed header is not a desync.
4. **Prove it on a connection you own** (differential response) before claiming impact.
5. **Watch for "collateral" confirmation:** if a *normal* unrelated request on the pool
   starts failing after your probe, you have likely desynced a **shared** connection —
   stop, let it drain, and switch to single-connection, lab-safe confirmation.
6. **Request tunnelling looks like a false positive** on purpose (PortSwigger's HTTP/2
   research): a response that seems like noise may be a tunnelled second response. Re-test
   with a distinguishable nested request before dismissing.

> ⚑ Golden rule: **the only fully safe confirmation on a live target is a timing
> discrepancy plus a differential response you absorb yourself.** Anything that requires a
> victim's request to prove it is a lab/PoC-account activity.

> Next: `03-techniques-catalog.md` for the enumerated classes and obfuscations.
