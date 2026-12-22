---
name: host-header-attacks
description: >-
  Deep reference for finding and exploiting HTTP Host header attacks in web
  apps during authorized testing. Covers every variant (password-reset
  poisoning, routing-based SSRF, authentication/ACL bypass via Host, web-cache
  poisoning and deception via Host, absolute-URL/link-generation and open-redirect
  abuse, OAuth/SAML callback poisoning, Host-based business-logic flaws), every
  injection vector (Host override, X-Forwarded-Host, X-Host, X-Forwarded-Server,
  X-HTTP-Host-Override, Forwarded, absolute-URI request line, duplicate/indented/
  line-wrapped Host, port injection, supplied-via-param), a catalog of 55+
  techniques, validation/WAF bypasses, exploitation and impact escalation (ATO,
  cache poisoning, SSRF to internal admin, auth bypass), plus detection
  methodology and tooling (Burp Param Miner, nuclei, collaborator/OAST). Use for
  Host header hunting, reset-link poisoning, routing SSRF, cache poisoning,
  triage, and writeups on in-scope / lab / CTF targets.
---

# HTTP Host Header Attacks

> **Authorization first.** Only against systems you own or are explicitly authorized to
> test (signed engagement, in-scope bug bounty, deliberately vulnerable lab, CTF). Use
> your own callback/collaborator infrastructure; never pivot to out-of-scope hosts.

The Host header (and its forwarding-header cousins) is the one request field that tells
a server *which site you think you are talking to*. When any server, proxy, framework,
or application re-uses that attacker-controlled value — to build an absolute URL, pick a
back-end to route to, key a cache entry, decide trust, or populate a link in an email —
you control something you should not. The bug is always the same shape: **an
attacker-supplied Host (or `X-Forwarded-Host`/`Forwarded`/etc.) value reaches a sink
that assumes it is trustworthy.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- poison a **password-reset** (or any emailed/generated) link to steal a token → ATO,
- reach an **internal** host / admin panel via **routing-based SSRF** through a proxy,
- bypass an **authentication or access-control** check keyed on `Host == localhost`,
- **poison a web cache** (or force **cache deception**) via an unkeyed Host/forwarding header,
- turn Host-reflected absolute URLs into **open redirect / XSS / link hijack**,
- poison an **OAuth/SAML** `redirect_uri`/`ACS`/callback that is derived from Host,
- figure out *which* of the many Host-ish vectors the stack actually honors, and
- escalate a reflected Host into real, reportable impact.

## The one mental model

```
REQUEST   →  Host: / X-Forwarded-Host: / Forwarded: / absolute-URI request line
          →  [edge: CDN / WAF / cache]      (does it key on Host? forward it? rewrite it?)
          →  [proxy / LB]                    (does it ROUTE on Host? to where?)
          →  [framework]                     (url_for / request.host / absolute links)
          →  SINK: email link | HTTP redirect | cache key | routing target
                 | auth/trust decision | OAuth/SAML callback | reflected HTML/JS
```

Two questions decide everything:
1. **Who consumes the Host value — the *infrastructure* (route/cache) or the
   *application* (link/logic)?** That splits **routing-based** from **app-logic-based**
   attacks and dictates the whole approach (see `01`).
2. **Which header does the stack actually trust?** The visible `Host` is only one lever;
   edges and frameworks often prefer `X-Forwarded-Host`, `Forwarded`, or an absolute URI
   in the request line. You must *enumerate* this, not assume it (`06`, `09`).

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | How servers use Host, virtual hosting, absolute-URL generation, routing-based vs app-logic-based, every forwarding header, when it is exploitable |
| `references/02-injection-points.md` | Every sink the Host value reaches: reset links, emails, cache keys, routing layers, OAuth/SAML callbacks, auth checks, redirects, link generation |
| `references/03-techniques-catalog.md` | **The enumerated 55+ technique catalog** — the core of this skill |
| `references/04-password-reset-poisoning.md` | Classic Host poisoning, `X-Forwarded-Host`, dangling-markup, dual Host, port injection, absolute-URI request line, middleware variant |
| `references/05-routing-ssrf-and-auth-bypass.md` | Routing-based SSRF to internal vhosts/admin, `Host: localhost` auth bypass, connection-state/first-request routing, cross-references to smuggling & cache |
| `references/06-bypass-techniques.md` | Absolute URI in request line, duplicate/indented/wrapped Host, port in Host, injected forwarding headers, the full Host-override matrix, line folding, supplied-via-param |
| `references/07-exploitation-and-impact.md` | ATO via reset poisoning, cache poisoning, SSRF, auth bypass, cache deception, reporting checklist + severity framing |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste request library for every vector |
| `references/09-methodology-and-tools.md` | Detection workflow, Burp (Param Miner), nuclei, wide-scope automation |

## Fast triage decision tree

1. **Can I change the value the server echoes/uses?** Send a unique Host (or
   `X-Forwarded-Host`) canary (`‹CANARY›.oast.site`). Grep the response body, headers
   (`Location`, `Set-Cookie` domain, `Link`), any generated email, and your OOB logs.
   - Reflected in body/`Location`/absolute links → **app-logic** candidate (`02`, `04`, `06`).
   - Causes a DNS/HTTP hit to your collaborator with no reflection → **routing-based
     SSRF** candidate (`05`).
   - Changes a cached response seen by others → **cache poisoning** candidate (`07`, →`../web-cache`).
   - Nothing visible, but it lands in an email/ticket/internal view → plant it in the
     reset flow and watch the link (`04`).
2. **Which header is honored?** If raw `Host` is validated, climb the override matrix:
   `X-Forwarded-Host` → `Forwarded` → `X-Host` → `X-Forwarded-Server` →
   `X-HTTP-Host-Override` → absolute-URI request line → duplicate/indented Host (`06`,
   use Burp **Param Miner → Guess headers**).
3. **Who consumes it?** Routing/cache (infra) vs link/logic (app) — pick `05` or `04`.
4. **Minimal breakout, then weaponize.** Prove the value lands somewhere dangerous with
   one safe canary; only then build the ATO / SSRF / cache-poison exploit and escalate (`07`).

## Core principles that save requests

- **One canary, many sinks.** A single `X-Forwarded-Host: ‹CANARY›.oast.site` tells you
  at once whether the value is reflected, redirected to, used in a link, *and* whether
  the back-end calls out (routing SSRF) — watch body **and** OOB logs together.
- **Don't trust that `Host` is the lever.** Mature stacks validate `Host` but blindly
  trust `X-Forwarded-Host`/`Forwarded`. Enumerate the override matrix every time (`06`).
- **Read the raw response**, not the rendered page — the poisoned value hides in
  `Location`, `<link rel=canonical>`, `<base href>`, `<meta>`, `og:url`, and inline JS
  config, not just visible text.
- **Caches turn self-impact into mass-impact.** A Host reflection that is also *cached*
  stops being a you-only curiosity and becomes stored XSS / redirect for every visitor
  (→ `../web-cache`).
- **Blind ≠ dead.** No reflection? The value may still route (SSRF) or land in an email;
  route it to a collaborator and check the generated link.

## Impact ladder (what to aim for in a report)

Reflected Host canary → poisoned absolute link / `Location` → **password-reset-token
theft → account takeover** · or → **web-cache poisoning** (redirect/XSS/DoS to all
users) · or → **routing-based SSRF** to an internal admin panel / cloud metadata →
internal data / RCE-adjacent admin features · or → **authentication/ACL bypass**
(`Host: localhost` unlocks admin). Always state the *highest demonstrated* impact with a
minimal, safe PoC.

## Legend of symbols

- `‹…›` — placeholder you replace (`‹TARGET›`, `‹YOUR-HOST›`, `‹CANARY›`, `‹TOKEN›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.

## Related skills (reference, don't duplicate)

- **`../auth`** (`04-password-reset-flaws.md`) — the broader password-reset / token flow;
  Host poisoning is one delivery vector into it.
- **`../web-cache`** — cache **poisoning** (unkeyed Host/forwarding headers) and
  **deception**; this skill shows the Host-specific injection, that skill the cache mechanics.
- **`../ssrf`** — SSRF generally; **routing-based** SSRF via Host is covered here and in
  `../ssrf/06-protocol-smuggling.md` / `02-injection-points.md`.
- **`../request-smuggling`** — connection-state / first-request routing and desync that
  make Host-based routing attacks reach further.
- **`../open-redirect`** and **`../oauth-saml`** — downstream sinks when the Host feeds a
  redirect or an OAuth/SAML callback.
