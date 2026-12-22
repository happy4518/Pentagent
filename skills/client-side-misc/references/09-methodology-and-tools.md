# Methodology & Tooling

A repeatable workflow for hunting the non-XSS client-side bugs, plus the tools
that make each step fast. These bugs live in JavaScript and in encoding details,
so the method is **DOM review + careful context classification**, not payload
spraying.

Legend: `‹…›` · `⚑`.

---

## End-to-end workflow

### 1. Map the client-side attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and
  logged-out so the proxy history and JS bundles load.
- **Pull & beautify all JS** (`subjs`/`getJS` + `js-beautify`; source maps if
  present). This is where every sink lives.
- **Enumerate sources** reaching JS: URL params, `#hash`, path segments,
  `document.referrer`, cookies, `postMessage`, `window.name`, storage, `fetch`
  responses you influence.
- **Inventory non-script sinks** (grep the beautified JS):
  ```
  fetch(   XMLHttpRequest   .open(   new Request(   import(      # request-path → CSPT
  document.cookie                                                 # cookie manipulation
  localStorage  sessionStorage  indexedDB                         # storage manipulation
  window.name                                                     # name channel
  location  location.href  .assign(  .replace(  window.open(      # redirect / tabnabbing
  .href =  .action =  .formAction =                               # link/form hijack
  addEventListener('message'  onmessage                           # postMessage
  onhashchange  popstate                                          # hash/history flow
  <style>  style=  insertRule  .style.cssText                     # CSS injection
  target="_blank"  rel=                                           # tabnabbing audit
  ```

### 2. Classify what the sink is (script vs non-script)
- If the source reaches a **script** sink (`innerHTML` with live handlers, `eval`,
  template) → that's `../xss`; note it and move on.
- If it reaches a **non-script** sink (the list above) → stay here; identify which
  family (`01` map) and the exact effect.

### 3. Probe with a harmless canary
- Reflected markup: `zqx9j<b>x</b>"'<>` — does `<b>` render but handlers die?
  (scriptless HTML injection) or only text? (content spoofing).
- CSS: `}*{background:url(//‹host›/fire)}/*` — does `//‹host›` get hit?
- DOM sinks: put `#zqx-canary` in the source and watch the **Network tab** (CSPT:
  does the request path change?), **Application → Cookies/Storage** (did it land
  there?), and nav (did `location` change?).

### 4. Build the minimal PoC, then chain
- Prove the primitive with the smallest payload (`03`/`08`).
- Then escalate: dangling/CSS → token exfil; redirect → OAuth/token theft; CSPT →
  CSPT2CSRF; cookie → fixation; nonce → CSP bypass → XSS (`07`).

### 5. Document with honest severity (`07` checklist).

---

## DOM review technique (the core skill)

- **Taint tracing.** For each sink, backtrack: does an attacker-controllable
  source reach it unsanitized? Note any decode/normalize steps on the way (they
  decide whether `%2e%2e%2f` survives for CSPT, whether quotes survive for
  dangling markup).
- **Break on access.** DevTools → Sources → set conditional breakpoints or paste
  the monkeypatches from `08` to log writes to `fetch`/`cookie`/`storage`/`location`.
- **Watch the Network tab for CSPT.** Change the source, see if the request *path*
  moves. The Initiator column tells you which JS issued it.
- **Application panel** for cookie/storage sinks: watch the jar and storage change
  as you feed the source.
- **Render surface, not echo, for second-order** (storage/stored-profile): the
  dangerous read is a *different* page load — revisit/reload and watch then.

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater/Intruder, **DOM Invader** (embedded browser:
  auto source→sink, postMessage, prototype-pollution — watch its flows into
  `fetch`/`cookie`/`location`, not only `innerHTML`), Collaborator (HTTPS/DNS
  callbacks for exfil), match/replace.
- **Caido** — fast modern proxy; good for JS review workflows.
- **ZAP** — free; DOM XSS scanner (also surfaces some DOM sinks).

### Client-side-specific
- **DOM Invader** — best single tool for source→sink flows incl. postMessage.
- **Doyensec `CSPTBurpExtension`** + **CSPT playground** — discover and verify
  client-side path traversal / CSPT2CSRF ([Doyensec research](https://blog.doyensec.com/2024/07/02/cspt2csrf.html)).
  There is also a passive **CSPT BApp** that flags query params reflected into other
  request paths (run its canary feature for DOM/stored CSPT).
- **PortSwigger passive checks** — DOM-based open redirection, cookie
  manipulation, link manipulation, local file-path manipulation are flagged by
  Burp's scanner; verify each manually.

### CSS-exfil tooling
- **Host your own stage server** for `@import` recursion (a few lines of
  Python/Node that serve the next round per leaked char — see `08`).
- **Reference PoCs:** cgvwzq `css-scrollbar-attack` (scrollbar/ligature oracle),
  Fontleak (font-based text exfil), xsleaks.dev CSS-injection recipes, Securitum /
  Huli (aszx87410) write-ups.
- **Collaborator / interactsh** for the leak callback (HTTPS to avoid
  mixed-content blocking; DNS as a fallback channel).

### Recon / param discovery (to find sources at scale)
- `katana`, `hakrawler`, `gospider` (crawl), `gau`/`waybackurls` (historical URLs),
  `paramspider`/`arjun`/`x8` (param discovery), `unfurl`/`qsreplace` (manipulate).
- `gf` patterns (`redirect`, `ssrf`) to shortlist redirect/path params; then manual
  DOM review on each.

### Payload / reference sources
- PortSwigger Web Security Academy (DOM-based: open redirection, cookie
  manipulation, link manipulation, local file-path manipulation; dangling markup).
- HackTricks (CSS injection, dangling markup / scriptless injection).
- PayloadsAllTheThings (CSS Injection, Client Side Path Traversal, Open Redirect).
- xsleaks.dev (CSS injection and XS-Leaks oracles), OWASP WSTG (reverse tabnabbing,
  client-side testing), OWASP Reflected File Download.

---

## Scaling across a wide scope

```
subdomains → live hosts → crawl + historical URLs → collect JS bundles
  → grep bundles for the non-script sink list (fetch-path / cookie / storage / location / name / message / CSS)
  → shortlist: params/hashes that reach those sinks
  → DOM Invader + CSPT extension pass on JS-heavy apps
  → manual taint-trace + minimal PoC on each hit
  → chain (exfil / redirect / CSPT2CSRF / fixation) and frame honest severity
```

⚑ Automated hits are leads, not findings. A reflected `}` or a param that *looks*
like a redirect still needs manual context classification and a working PoC before
you report it. Keep all activity within the authorized scope, respect rate limits
and out-of-scope lists, and exfiltrate only to **your own** host with a single safe
callback.
