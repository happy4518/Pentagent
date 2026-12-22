# Synchronization: Single-Packet Attack & Last-Byte Sync

The attacks in `03`/`04` all need ≥2 requests to land inside a ~1ms window. This file is
*how you make that happen* reliably. Foundation:
[Smashing the state machine](https://portswigger.net/research/smashing-the-state-machine)
(Kettle, 2023) and the
[new techniques & tools blog](https://portswigger.net/blog/new-techniques-and-tools-for-web-race-conditions).
Legend: `‹…›` placeholder · `▸` · `⚑` · `★`.

---

## 1. The problem: network jitter

Two requests sent "at the same time" from your machine do **not** arrive together —
internet latency varies request-to-request (jitter), spreading arrivals by several ms.
The race window is ~1ms, so jitter alone makes naïve parallel sending unreliable. The
two synchronization techniques below both aim to collapse the **arrival spread** to
inside the window.

Kettle's benchmark (20 requests, Melbourne→Dublin, ~17,000 km):

| Technique | Median spread | Std dev | HTTP |
|-----------|---------------|---------|------|
| Last-byte synchronization | ~4 ms | ~3 ms | HTTP/1.1 |
| **Single-packet attack** | **~1 ms** | **~0.3 ms** | HTTP/2+ |

→ single-packet is **4–10× more effective**; on one target it won in ~30s vs 2+ hours.

---

## 2. Single-packet attack (HTTP/2) ★

**Idea:** place the *completing* frame of many requests into **one TCP packet**, so the
server receives all of them with zero inter-request network jitter — the only remaining
spread is the server's own processing. Builds on the USENIX 2020
*Timeless Timing Attacks* result that HTTP/2 lets multiple requests share one packet.

**Capacity:** ~**20–30 requests per packet** (bounded by TCP max segment size). You
cannot combine it with any client-side per-request delay (§A8).

**Mechanism (what Turbo Intruder / Burp do for you):**
1. **Pre-send** each request's headers and body **but withhold the final frame** — for a
   request with a body, hold back the last byte of the DATA frame; for a bodyless
   request, hold back an empty `END_STREAM` DATA frame.
2. **Wait ~100ms** so all the initial frames are sent and buffered at the server.
3. **Disable `TCP_NODELAY`** so Nagle's algorithm batches the withheld final frames.
4. **Send a PING** to warm the connection so the first final frame isn't split into its
   own packet.
5. **Release all withheld frames together** → they coalesce into one packet.

⚑ **Don't send the full body without `END_STREAM`** as a shortcut — servers that detect
message completion via `Content-Length` will process early and you lose the sync.

⚑ **Static files don't race** (the server answers from cache/disk before the frame
completes). Turbo Intruder shows a **negative timestamp** for such responses — a handy
signal that you're hitting a static/early-return path, not the dynamic sub-state.

**You rarely implement this by hand** — use Burp Repeater *send group in parallel* or
Turbo Intruder's `Engine.BURP2` (both do steps 1–5 internally). Verify with **Wireshark**
that the burst really left as one packet when precision matters.

---

## 3. Last-byte synchronization (HTTP/1.1)

When the target is **HTTP/1-only** (single-packet is HTTP/2+):

**Mechanism:** open one connection (or several), send each request **up to but not
including its final byte**, let them buffer server-side, then **flush all the final
bytes together**. The server completes parsing all requests in a tight cluster.

- Burp *send group in parallel* auto-uses this when the server is HTTP/1.
- Turbo Intruder: `Engine.THREADED` / `Engine.BURP` with the gate pattern (`07`).
- Residual jitter (~4ms spread) means more retries than single-packet; widen the burst
  and automate retries (§A12).

⚑ Last-byte sync over multiple connections reintroduces per-connection setup jitter;
**warm the connections first** (§A6) and prefer a single connection where the server
allows pipelining.

---

## 4. Burp Repeater "send group in parallel" ★ (fastest manual path)

1. Send each variant of the request to Repeater (e.g. 2–20 copies, or copies with
   different bodies for an OTP sweep).
2. Select the tabs → right-click → **Add tabs to group** (or the group dropdown).
3. Group dropdown → **Send group in parallel.** Burp picks single-packet (HTTP/2) or
   last-byte sync (HTTP/1) automatically.
4. First benchmark with **Send group in sequence (separate connections)**; warm with
   **Send group in sequence (single connection)** if alignment is flaky (`02`).

Burp Pro also exposes a **"Trigger race conditions"** custom action (bambda) for
one-click parallel send over a selection.

---

## 5. Turbo Intruder — the single-packet race template ★

For retries, large volume, per-request variation, or staggering. Canonical template
(ships as `race-single-packet-attack.py`):

```python
def queueRequests(target, wordlists):
    # HTTP/2 target → Engine.BURP2 triggers the single-packet attack.
    # HTTP/1-only  → use Engine.THREADED or Engine.BURP (last-byte sync).
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)

    # Queue the requests, gated. The 'gate' withholds the final frame of each
    # request until openGate() releases them together (one packet).
    for i in range(20):
        engine.queue(target.req, gate='race1')

    # Release every gated request simultaneously.
    engine.openGate('race1')


def handleResponse(req, interesting):
    # A negative timestamp here = server answered before the request finished
    # sending (static/early-return path — not a live sub-state).
    table.add(req)
```

Key knobs: `concurrentConnections=1` (one connection for the packet),
`engine=Engine.BURP2` (HTTP/2 single-packet). More templates (OTP sweep, per-request
session, retry loop, email-link extraction) in `07`.

---

## 6. Dealing with jitter, latency & server-side timing

- **Prefer single-packet whenever HTTP/2 is offered** — it removes network jitter by
  construction; last-byte only shrinks it.
- **Warm the connection** (§A6) so the first request isn't penalized by TLS/routing.
- **Align misaligned windows** (multi-endpoint): abuse a leaky-bucket rate limit or a
  slow endpoint to push one request's processing later *inside the server* (§A7), since
  you can't add client-side delay to a single-packet burst.
- **Reduce distance where you legitimately can** — a VPS geographically near the target
  shortens RTT and tightens both techniques (keep it within program/engagement rules).
- **Retry.** Races are probabilistic; automate many attempts and measure the success
  rate (Turbo Intruder retry loop, `07`).
- **Watch processing-time signals** (§A10): abnormally short = thread hand-off (good,
  sub-state is live); abnormally long = a lock engaged (may still yield with alignment).
- **Verify the packet** with Wireshark when a "should-work" attack won't land — confirm
  the final frames actually coalesced into one segment.

---

## 7. Quick chooser

| Situation | Use |
|-----------|-----|
| Target speaks HTTP/2 | **Single-packet** (Burp parallel / Turbo `BURP2`) |
| HTTP/1-only | **Last-byte sync** (Burp parallel / Turbo `THREADED`) |
| 2–20 identical requests, quick confirm | Burp Repeater **send group in parallel** |
| Different body per request (OTP sweep), retries, volume | **Turbo Intruder** (`07`) |
| Windows don't align (multi-endpoint) | warm (§A6) + rate-limit stagger (§A7) |
| Looks serialized on PHP auth flow | distinct session per request (§A9, `07`) |
