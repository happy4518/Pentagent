# Rate-Limit & Defense Bypass

Brute force, OTP guessing, spraying, and stuffing are only "infeasible" when the limiter
actually holds. In practice the limiter is almost always keyed on something the attacker
controls, or resets on an event the attacker can trigger, or can be sidestepped entirely by
sending requests in parallel. This file is the ladder you climb when an otherwise-working
attack returns `429`/lockout. Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★`
high-signal.

> Prove the bypass, then demonstrate practical impact with a **small, documented burst** —
> do not run a full keyspace on production unless the program explicitly allows it, and
> stop the moment availability degrades. *(owner's checklist §0, §6 intro)*

---

## 0. First, characterize the limiter

Before bypassing, learn what it keys on and when it resets (one controlled burst tells you):
- **Key:** per-IP? per-account/identifier? per-session/cookie? per-device? per-endpoint?
  global? (Each key has its own bypass below.)
- **Threshold & window:** N attempts per T; fixed or sliding; is there a `Retry-After`?
- **Reset triggers:** new OTP/reset request, logout/login, new session, waiting, successful
  request. *(owner's checklist §6.7–6.8)*
- **Scope mismatch:** does *verify* limit but *send* doesn't (or vice-versa)? Does the limit
  exist on web but not mobile/legacy/API? *(§6.6, §8.34–8.42)*

---

## 1. IP-based limits → rotate the apparent source

**▸ Forwarded-IP header rotation ★.** The app/proxy derives the client IP from a header you
can set. Send a fresh value per request/batch.
```http
X-Forwarded-For: ‹rotating IP›
X-Real-IP: ‹rotating IP›
X-Originating-IP: 127.0.0.1
True-Client-IP: 127.0.0.1
CF-Connecting-IP: 127.0.0.1
Fastly-Client-IP: 127.0.0.1
X-Client-IP / X-Remote-IP / X-Remote-Addr / X-ProxyUser-Ip / Via / Forwarded: for=…
```
*(owner's checklist §6.9 — full header list in `10`)*

**▸ XFF value tricks.** Multiple values (`1.2.3.4, 127.0.0.1` — some proxies trust the
first, some the last), IPv6 (`::1`), private ranges, `localhost`, empty value, or appending
a trusted internal IP. *(§6.10)*

**▸ Header casing / duplication.** `x-forwarded-for` vs `X-Forwarded-For`; send the header
twice; some stacks key on the raw string and treat variants as different clients. *(§6.11)*

**▸ Real IP rotation.** When headers are ignored, rotate egress: cloud functions, a proxy
pool, IPv6 /64 rotation (target often limits IPv4 only), CGNAT/mobile. Respect program
rules and avoid third-party relays that leak the target or your identity. *(§6.45–6.47)*

---

## 2. Identifier / account / session limits → rotate the key

**▸ New-session / cookie rotation ★.** Per-session limit → drop the cookie and get a fresh
session each batch. *(owner's checklist §6.4, §6.23)*

**▸ Identifier-bucket rotation.** The limiter keys on the exact identifier string; vary it
so it still resolves to the same account but lands in a new bucket:
```
email case:        Victim@example.com   vs   victim@example.com
plus-addressing:   victim+1@example.com (same inbox, new bucket)
trailing/space:    victim@example.com%20   victim@example.com.    victim@example.com%00
phone formatting:  +15551234567  001555…  (555) 123-4567
identifier type:   username vs email vs phone vs user-id (often different buckets)
```
*(owner's checklist §6.26–6.30)*

**▸ Device/fingerprint rotation.** Spoof/rotate `device_id`, `X-Device-Id`, UA, and any
client fingerprint the limiter uses. *(§6.5, §6.24, §6.39)*

**▸ Resource-ID rotation.** Where the limit is per `request_id`/`otp_id`/`transaction_id`,
request a new resource each round (resend) and keep attacking.

---

## 3. Endpoint / path / method → dodge the keyed route

**▸ Path normalization variants ★.** The limiter/WAF keys on the exact path; the app
normalizes a variant to the same handler.
```
/api/verify   /api/verify/   //api/verify   /api/./verify   /api/verify?
/api/verify%20   /api/verify%00   /api/verify..;/   /api//verify   /API/VERIFY   /%61pi/verify
```
*(owner's checklist §6.12–6.14)*

**▸ Method / content-type switch.** `POST`→`PUT`/`PATCH`/`GET`; JSON↔form↔multipart — a
route may validate/limit on one but not the others. *(§6.15–6.16)*

**▸ API-version / surface downgrade ★.** `/v3/verify`→`/v2/`→`/v1/`→`/beta/`→`/internal/`,
or the mobile/partner endpoint with weaker (or no) limits. *(§6.17–6.18)*

**▸ Cache/limit-key perturbation.** Append a junk query param (`?x=‹rand›`) to change a
cache/limit key that includes the query string. *(§6.25)*

---

## 4. Parallelism → beat the counter instead of the key

**▸ Single-packet race ★.** The limiter increments a counter with a check-then-act window;
fire many requests so they're all "under the limit" at check time. Kettle's single-packet
attack completes 20–30 HTTP/2 requests in one TCP packet, eliminating jitter so they land
together.
```
PortSwigger lab "bypassing rate limits via race conditions": 20 login/OTP attempts land
before the 11th would 429; all succeed.
```
Template and detail in `11`. [PortSwigger — single-packet attack](https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local),
[Smashing the state machine](https://portswigger.net/research/smashing-the-state-machine).

**▸ GraphQL batching / aliases ★.** Many verify attempts in **one** HTTP request slip past
per-request limits.
```graphql
mutation { a:verifyOtp(code:"000000"){ok} b:verifyOtp(code:"000001"){ok} … z:… }
```
*(owner's checklist §4.25, §6.19)*

**▸ HTTP/2 multiplexing / keep-alive.** Many requests over one connection avoid
per-connection throttles; combine with the single-packet template. *(§6.20–6.22)*

**▸ WebSocket.** Per-message limits are often absent; drive the verify over the socket.
*(§6.20)*

---

## 5. On-top defenses (CAPTCHA / PoW / 429)

**▸ CAPTCHA bypass.** Remove the `captcha`/`g-recaptcha-response` param (often optional
server-side), reuse a single valid token across requests, solve once then replay, or hit a
path (mobile/API) that doesn't require it. *(owner's checklist §6.38)*

**▸ Proof-of-work bypass.** Reuse a nonce/solution, omit the PoW header, or find an endpoint
that doesn't verify it. *(§6.40)*

**▸ 429 / `Retry-After` handling.** Detect the block, respect the window just enough to
stay allowed, and rotate the key (above) so you never hit it again. Confirm whether the
limit is **client-side only** (a JS timer) — if so, just send directly. *(§6.43, §6.42)*

**▸ WAF bypass to origin.** Encoding, case, chunked body, HTTP/2, or reaching the origin IP
directly (if the edge WAF holds the limit) — cross-ref `recon-info-disclosure` / request
smuggling. *(§6.41, §15.1, §15.10)*

---

## 6. IP-rotation & tooling infrastructure

When you genuinely need many distinct sources (and the program allows it):
- **Burp Intruder + extensions** — rotate `X-Forwarded-For` via a payload position; or
  per-request header lists.
- **Turbo Intruder** — high-rate + single-packet race template (`11`).
- **ffuf `-rate` / `-p` delay** with a header wordlist for the forwarded-IP value.
- **Proxy pools / cloud egress** — only within scope; never route a target's data through a
  relay that leaks the user's identity.
- **IPv6 /64 rotation** — a single allocation yields effectively unlimited source
  addresses for IPv4-only limiters. *(owner's checklist §6.45)*

---

## Rate-limit-bypass triage checklist

- [ ] Characterized the limiter's key + window + reset triggers with one controlled burst.
- [ ] Identified which bypass class works (source / key / endpoint / parallelism / on-top).
- [ ] Demonstrated the bypass with a small burst **and** tied it to real impact (an actual
      OTP/password found, or the practical keyspace shown reachable) — a bare bypass with no
      downstream ATO is usually medium. *(owner's checklist §18.1)*
- [ ] Respected program rules; stopped at the proof ceiling; no availability impact.
- [ ] Remediation: limit on a server-trusted client identity (not a client header), key on
      account+endpoint, make the limiter atomic (no check-then-act race), enforce on *all*
      surfaces (mobile/legacy/API/GraphQL/WebSocket), and don't reset counters on resend.

Sources: [PortSwigger — bypassing rate limits via race conditions](https://portswigger.net/web-security/race-conditions/lab-race-conditions-bypassing-rate-limits),
[PortSwigger — single-packet attack](https://portswigger.net/research/the-single-packet-attack-making-remote-race-conditions-local),
[PortSwigger — new techniques for web race conditions](https://portswigger.net/research/smashing-the-state-machine),
[OWASP WSTG — Weak Lock-Out Mechanism](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism),
plus the owner's OTP-Bypass Master Checklist (§6).
