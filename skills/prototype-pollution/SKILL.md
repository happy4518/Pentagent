---
name: prototype-pollution
description: >-
  Deep reference for finding and exploiting Prototype Pollution in JavaScript
  apps during authorized testing — both client-side and server-side. Covers how
  pollution happens (recursive merge/extend, deep clone, property-path set,
  query-string/JSON/URL parsing), the full syntax matrix (__proto__ vs
  constructor.prototype; bracket/dot/nested notations; query, hash, JSON, and
  dotted-key vectors), every source→pollution→gadget→sink path, client-side
  gadgets per library (jQuery $.extend/$.get/$.getScript, lodash, Vue,
  AngularJS, Knockout, Closure, DOMPurify/sanitize-html/js-xss config, GTM/GA,
  Popper, browser APIs fetch/Object.defineProperty) that reach DOM XSS and CSP
  bypass, and server-side gadgets in Node.js core and npm (child_process
  spawn/fork/exec options: shell, env NODE_OPTIONS, argv0, execArgv, --require;
  require main; http/https/fetch SSRF; EJS/Pug/Handlebars/lodash.template SSTI;
  authz/flag pollution; DoS). Includes a 60+ technique catalog, SSPP black-box
  detection (property reflection, json spaces, status, charset/UTF-7, qs opts,
  OAST NODE_OPTIONS probe), DOM Invader / ppmap / Burp SSPP-scanner tooling,
  the Silent Spring universal gadgets, library CVEs, filter/--disable-proto
  bypass, a copy-paste payload library, and impact escalation with a reporting
  checklist. Use for prototype-pollution hunting, gadget selection, payload
  crafting, blind SSPP confirmation, triage, and writeups on in-scope / lab /
  CTF targets.
---

# Prototype Pollution

Prototype pollution is the injection of properties into a JavaScript object's
**prototype** — almost always the shared `Object.prototype` — so that *every*
object in the runtime inherits the attacker's property. The bug is always the
same shape: **untrusted input controls a property *key* (a path) in an unsafe
object operation (recursive merge, deep clone, or path-based set), and that key
is `__proto__` / `constructor.prototype`, which walks up to the prototype
instead of staying on the target object.** Pollution alone is inert; the payoff
comes from a **gadget** — existing code that later reads an
attacker-controllable property it never set — whose value flows to a dangerous
**sink** (a DOM HTML/JS sink in the browser → **XSS/CSP bypass**, or a
command/require/HTTP sink on the server → **RCE/SSRF/authz bypass**).

> **Authorization first.** Everything here is for systems you own or are
> explicitly authorized to test (signed engagement, in-scope bug-bounty program,
> deliberately vulnerable lab, CTF). Pollution is *global and persistent* for the
> page/process lifetime and can break app functionality or crash the server —
> scope it tightly, prefer non-destructive detection, reset the prototype after
> client tests, and route every OAST/RCE proof to **your own** collaborator host.

## When to use this skill

Reach for it on an authorized target when you need to:
- find a **pollutable** operation (merge/clone/path-set/query-parse) reachable
  from a source you control (query string, URL fragment, JSON body, `postMessage`),
- fingerprint the **pollution syntax** that lands (`__proto__[x]` vs `__proto__.x`
  vs `constructor[prototype][x]`) and prove `Object.prototype` is polluted,
- find a **client-side gadget** that turns pollution into **DOM XSS** or a **CSP
  bypass** (see `../xss` for the DOM-XSS gadget payoff),
- detect **server-side** prototype pollution (SSPP) *blind* — no reflection, no
  error — and chain a gadget to **RCE / SSRF / authz bypass / DoS** (see
  `../command-injection` and `../deserialization` for the server-side RCE sinks),
- bypass a weak defense (`__proto__` key-stripping, `--disable-proto`),
- escalate a "`Object.prototype.polluted===true`" PoC into report-grade impact.

## The one mental model

```
SOURCE                         POLLUTION                      GADGET            SINK
query ?__proto__[x]=y     →   unsafe op walks the key   →   code reads an  →  HTML/JS sink   → XSS / CSP bypass (client)
#hash / JSON body /           (merge / clone /              inherited prop    cmd/require/    → RCE / SSRF / authz / DoS
postMessage / parsers         path-set) onto               it never set      HTTP/eval sink    (server, Node.js)
                              Object.prototype
```

Four questions, in order:
1. **Is there an unsafe operation** that writes an attacker-controlled *key*? (merge/clone/set/parse)
2. **Does a pollution syntax land?** Confirm `Object.prototype` changed.
3. **Is there a gadget** — code that reads a property it never set and passes it to a sink?
4. **Which sink** does it reach, and what's the ceiling (XSS / RCE / SSRF / authz)?

Pollution without a gadget is a low/informational finding; **the gadget and its
sink are everything.** Always hunt the gadget before writing the report.

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | Prototype chain, `__proto__` vs `constructor.prototype`, the three unsafe operations (recursive merge, deep clone, path-set) and parser sources, client vs server, impact overview |
| `references/02-client-side.md` | Client sources (hash/search, `document.referrer`, `postMessage`, JSON, qs/jQuery-param parsers), the URL/JSON syntax matrix, pollution→DOM XSS and →CSP bypass, finding with DOM Invader |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-server-side-nodejs.md` | SSPP detection (reflection, json-spaces, status, charset/UTF-7, qs opts, OAST) and gadgets → RCE (`child_process` shell/env `NODE_OPTIONS`/`argv0`/`execArgv`/`--require`), SSRF, authz; Express/Fastify/body-parser/qs/lodash CVEs |
| `references/05-gadgets.md` | The gadget catalog — client gadgets per library and server gadgets per API/package, each mapped **source→gadget→sink** |
| `references/06-exploitation-and-impact.md` | DOM XSS, CSP bypass, Node RCE, SSRF, authz/flag pollution, DoS, and the reporting checklist |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste: query/JSON/path payloads, detection probes, per-library gadget triggers |
| `references/08-methodology-and-tools.md` | DOM Invader (prototype-pollution mode), Burp SSPP scanner, ppmap/ppfuzz/pp-finder, manual probes, white-box dependency review |

## Fast triage decision tree

1. **Client or server first?** If a JS-heavy SPA consumes the URL/`postMessage`,
   test **client-side** (`02`). If a JSON API merges your body into config/objects,
   test **server-side** (`04`). Test both — many apps are vulnerable in both planes.
2. **Does a pollution syntax land?**
   - **Client:** load `…/?__proto__[zqxj]=polluted`, then in the console check
     `({}).zqxj === 'polluted'`. Try `?__proto__.zqxj=polluted` and
     `?constructor[prototype][zqxj]=polluted` if the first fails.
   - **Server (blind):** send `{"__proto__":{"zqxj":"polluted"}}` in a JSON body
     and look for a **differential** — a reflected property (`for..in`), changed
     JSON indentation (`json spaces`), a forced status code, a charset flip, or an
     OAST hit from a `NODE_OPTIONS` probe (`04`). Pick a non-destructive probe.
3. **Hunt the gadget.** Client: DOM Invader "Scan for gadgets" or the `defineProperty`
   getter trace (`02`/`08`); match against the per-library gadget catalog (`05`).
   Server: identify which sink runs after your injection — `child_process`, `require`,
   a template render, an HTTP client (`04`/`05`).
4. **Prove minimally, then weaponize** (`06`): a benign `Object.prototype` marker →
   gadget → `print()`/`document.domain` (client) or `id`/DNS-to-your-host (server).

## Core principles that save requests

- **Separate pollution from the gadget.** First prove the prototype is polluted
  (a benign marker), *then* find the sink. Conflating them wastes requests and
  makes triage reject "I polluted something but can't show impact".
- **Try all three syntaxes** before giving up: `__proto__[x]`, `__proto__.x`,
  `constructor[prototype][x]`. Different parsers accept different ones, and
  `constructor.prototype` survives naive `__proto__` key-stripping.
- **Blind SSPP is the norm.** Real property pollution on a server usually *breaks*
  something; lean on the non-destructive detection oracles (`04`) and reset state.
- **Pollution is global and sticky.** On the client it lasts until reload; on the
  server until the process restarts. Order matters (pollute, *then* trigger the
  gadget), and a stray polluted property can poison later tests — clean up.
- **A character/key filter is a lead, not a wall.** `__proto__` stripping falls to
  `constructor.prototype` or obfuscated keys (`__pro__proto__to__`); `--disable-proto`
  only blocks `__proto__`, not the constructor path (`03` §F, `04`).
- **The gadget library is huge and versioned** (`05`). Fingerprint library +
  version first — most public gadgets are version-bounded.

## Impact ladder (what to aim for in a report)

```
Object.prototype.polluted === true   (pollution proven; low on its own)
 → CLIENT: gadget → DOM XSS  → read DOM/secrets → session/CSRF-token theft → ACCOUNT TAKEOVER
          gadget → CSP bypass (relax script-src / inject base / nonce) → script execution under strict CSP
 → SERVER: gadget → authz/flag pollution (isAdmin, role) → privilege escalation / auth bypass
          gadget → SSRF (http/https/fetch host/path) → cloud metadata / internal pivot
          gadget → SSTI/eval/require (EJS/Pug/Handlebars/lodash.template, require main)
          gadget → child_process (shell + env NODE_OPTIONS / execArgv / GIT_SSH_COMMAND) → REMOTE CODE EXECUTION
          gadget → DoS (crash / segfault / bad status) — note potential, don't run on prod
```

Always report the **highest demonstrated** rung with a minimal, safe PoC, and
always name the concrete **gadget** (library + version or Node API) you used.

## Legend of symbols used in payload listings

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹CANARY›`, `‹ID›.oast.site`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
- `§` — a section within a reference file.
