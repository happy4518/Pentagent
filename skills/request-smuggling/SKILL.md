---
name: request-smuggling
description: >-
  Deep reference for finding and exploiting HTTP request smuggling / desync in
  web apps during authorized testing. Covers every length-parsing class (CL.TE,
  TE.CL, TE.TE, CL.0, 0.CL, TE.0, CL.CL/duplicate, H2.CL, H2.TE, H2.0), every
  desync surface (front-end/back-end, client-side/browser-powered, pause-based,
  connection-state/first-request routing, request tunnelling, response queue
  poisoning, Expect-based, double-desync), a catalog of 50+ techniques with raw
  requests, Transfer-Encoding/Content-Length obfuscation matrices, HTTP/2
  downgrade + CRLF/pseudo-header injection + request splitting, h2c smuggling,
  timing-based safe detection, WAF evasion, a copy-paste payload library, and
  impact escalation (control bypass, credential/request capture, cache
  poisoning, ATO). Use for desync hunting, detection, PoC crafting, triage, and
  writeups on in-scope / lab / CTF targets. Smuggling can disrupt production:
  test only with permission, prefer timing-based detection, never poison shared
  caches on live targets.
---

# HTTP Request Smuggling / Desync

> **Authorization note.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug-bounty program, deliberately vulnerable lab, CTF).
> Request smuggling is uniquely disruptive — a mis-fired probe can poison a shared
> connection and break *another user's* request, or poison a shared cache and serve
> your payload to real visitors. **Test only with permission, prefer timing-based
> detection, and never poison a shared cache on a live target.**

Request smuggling is the execution of an attacker-controlled request *boundary* that
the front-end and back-end disagree on. The bug is always the same shape: **two HTTP
processors on the same connection parse the length of a request differently, so bytes
the front-end thinks are the body become the start of the *next* request to the
back-end.** That smuggled prefix attaches to a request the front-end forwards next —
yours, or a victim's. Master it by understanding *where one request ends* under four
competing length signals: `Content-Length` (CL), `Transfer-Encoding` (TE), implicit
zero (`0`), and HTTP/2's intrinsic length (`H2`).

## When to use this skill

Reach for it on an authorized target when you need to:
- find CL.TE / TE.CL / TE.TE / CL.0 / 0.CL / TE.0 / H2.* desync,
- confirm a desync **safely** with timing before any disruptive proof,
- obfuscate `Transfer-Encoding`/`Content-Length` past a front-end or WAF,
- weaponize HTTP/2 **downgrade**, CRLF/pseudo-header injection, or request splitting,
- turn a desync into **front-end control bypass, request/credential capture, cache
  poisoning, or ATO** for a report.

## The one mental model

```
         ┌─────────────┐        reused TCP/TLS connection        ┌────────────┐
CLIENT ─▶│  FRONT-END  │ ─────────────────────────────────────▶ │  BACK-END  │
         │ (CDN/LB/    │   len(req) per  FE's  parser            │ (origin /  │
         │  proxy/WAF) │                                         │  app srv)  │
         └─────────────┘   len(req) per  BE's  parser            └────────────┘
              ▲  disagree on where request #1 ends  ▲
              └─── leftover bytes  =  PREFIX of request #2 ───┘
```

A desync needs: (1) a front-end that forwards to a back-end over a **reused** connection,
and (2) a **parsing discrepancy** on request length. Name the class by *who honors what*:
the header the FE uses `.` the header the BE uses — **CL.TE** = FE uses Content-Length,
BE uses Transfer-Encoding. **The smuggled prefix is the whole exploit**; everything else
is choosing the goal (bypass, capture, poison) and keeping the proof safe.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | The desync model, CL vs TE, chunked parsing, CL.TE/TE.CL/TE.TE, connection reuse — the mechanics everything rests on |
| `references/02-detection.md` | **Timing-based detection (safe), differential-response confirmation, HTTP Request Smuggler, false-positive discipline** |
| `references/03-techniques-catalog.md` | **The enumerated 56-technique catalog** — the core of this skill |
| `references/04-http2-and-downgrade.md` | H2.CL/H2.TE, downgrade desync, H2 CRLF/header injection, pseudo-header abuse, request splitting, h2c |
| `references/05-advanced-desync.md` | Client-side/browser-powered, pause-based, CL.0/0.CL/double-desync, request tunnelling, response queue poisoning, connection-state, Expect-based |
| `references/06-exploitation.md` | Control bypass, capturing victims' requests, RQP, cache poisoning, host routing, XSS-via-smuggling, reporting checklist |
| `references/07-waf-and-obfuscation.md` | TE obfuscation matrix, CL obfuscation, header ordering, line folding, duplicate headers, bare-LF |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste raw requests per class |
| `references/09-methodology-and-tools.md` | HTTP Request Smuggler, Turbo Intruder single-connection, h2csmuggler, smuggler.py, end-to-end workflow |

## Fast triage decision tree

1. **Is there a front-end + reused back-end connection?** CDN/LB/reverse proxy in front
   of an origin, keep-alive on. No reuse → no classic desync (but client-side desync and
   tunnelling may still apply, `05`).
2. **Downgrade or native?** If the edge speaks HTTP/2 to you, test **H2.CL / H2.TE /
   H2.0 / downgrade** first (`04`) — H2's length rules make discrepancies easy to force.
   HTTP/1.1 front-end → test CL/TE/0 classes (`01`, `03`).
3. **Probe safely with timing, not disruption.** Send the CL.TE and TE.CL *timing*
   probes (`02`). A consistent hang on the vulnerable permutation (and not the control)
   is your first signal — it never corrupts another user's request.
4. **Confirm with a differential response** against *your own* follow-up request on the
   same connection (`02`). Only then weaponize toward a goal (`06`).
5. **Pick the class + obfuscation** from the catalog (`03`) that the front-end accepts
   but the back-end parses differently; iterate the TE/CL matrix (`07`).

## Core principles that keep you safe and save requests

- **Timing first, always.** The CL.TE/TE.CL timing probes (`02`) confirm a discrepancy
  without smuggling anything into a shared queue. Never lead with a request-capture or
  cache-poison payload on a live target.
- **One connection, controlled.** Use Burp Repeater's "Send group in sequence (single
  connection)" or Turbo Intruder so *your* follow-up request absorbs the prefix — not a
  stranger's. This is the single most important safety control.
- **`Connection: keep-alive` and disable auto-updates.** Turn off Burp's "Update
  Content-Length" and normalize line endings manually (`\r\n`), or your payload won't be
  byte-exact.
- **The back-end's queue is shared.** A poisoned prefix with no trailing follow-up *you*
  control will hit whoever's request comes next. Keep the socket in your hands.
- **Avoid shared caches on live targets.** Cache poisoning via desync is high-impact and
  high-collateral; demo it in a lab or a scoped/keyed path, and tell the program.
- **HTTP/1.1 is the root cause.** Upstream HTTP/2 removes the ambiguity; downgrades
  reintroduce it. Know whether the edge downgrades (`04`).

## Impact ladder (what to aim for in a report)

`timing discrepancy` → differential-response confirmation → **bypass front-end controls**
(reach `/admin`, internal paths, auth-only routes) → **capture another user's request**
(session cookies, CSRF tokens, credentials) → **response queue poisoning** (serve victims
your response) → **web-cache poisoning** (persistent, mass impact) → **account takeover /
mass 0-click ATO**. Always report the *highest demonstrated* impact with a safe,
single-connection PoC.

## Legend of symbols

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹TARGET›`, `‹CANARY›`).
- `▸` — a distinct technique entry in the catalog.
- `⚑` — "gotcha" / parser-quirk / safety note.
- `★` — high-signal / frequently-works-in-the-wild.
- In raw requests, `\r\n` is shown where a line ending is load-bearing; a blank line is
  CRLFCRLF. `[CRLF]`, `[LF]`, `[SP]`, `[TAB]`, `[VT]`, `[FF]` mark bytes that must be
  exact. Hex like `0` is a chunk size line.
