# Methodology & Tooling

A repeatable workflow for hunting prototype pollution — client and server — plus the
tools that make each step fast. Works for a single app or a wide bug-bounty scope.
Legend: `‹…›` · `▸` · `⚑` · `★`.

---

## End-to-end workflow

### 1. Map the attack surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse the app logged-in and out.
- **Client sources:** every place the app reads `location.search`/`hash`,
  `document.referrer`, `postMessage`, `localStorage`, `window.name`, or a JSON
  response and then *merges/clones/path-sets* it. Pull and beautify JS bundles
  (`subjs`, `getJS`, source maps); grep for `extend(`, `merge(`, `cloneDeep`, `.set(`,
  `for..in`, `Object.assign`, query-parse libs.
- **Server sources:** every `POST`/`PUT`/`PATCH` that takes JSON/form and updates a
  settings/profile/config object; query strings parsed with `allowDots`/`[]`.
- **Inventory libraries + versions** (client: script URLs / bundle fingerprints;
  server white-box: `package.json`/`package-lock.json`/`node_modules`) and match the
  gadget catalog (`05`).

### 2. Confirm a pollution source
- **Client:** load each syntax (`03` §B) and check `({}).‹CANARY›` in the console.
- **Server (blind):** send `{"__proto__":{"‹CANARY›":"x"}}` and look for a differential
  via an oracle (`04`): reflection, `json spaces`, `status`, charset, qs opts, or the
  OAST `NODE_OPTIONS` probe. Reset state after each.

### 3. Hunt the gadget
- **Client:** DOM Invader "Scan for gadgets", or the `defineProperty` getter trace
  (`02`/`07`), or match a loaded library in `05`.
- **Server:** identify which code runs *after* your injection and reaches a sink —
  `child_process`, `require`/`import`, a template render, an HTTP client, an auth
  check. White-box: grep for reads of options the caller leaves unset.

### 4. Weaponize + escalate
- Pollute the gadget's property, trigger the gadget, confirm the sink fired, then
  escalate per `06` (DOM XSS→ATO; SSPP→authz/SSRF/RCE). Prove the OAST spawn-sink
  *before* firing a real RCE gadget.

### 5. Document
- Separate pollution-proof from gadget-proof; name the gadget; minimal PoC; highest
  demonstrated impact; remediation (`06` checklist).

---

## Tools

### Client-side

**▸ Burp DOM Invader — prototype-pollution mode ★** (the fastest client path).
1. Open **Burp's embedded browser**, open DevTools → **DOM Invader** tab → settings.
2. Under **Attack types**, enable **prototype pollution** (off by default). **Reload**.
3. DOM Invader checks the URL and web-message (`postMessage`) sources automatically;
   detected sources show in the **DOM** view.
4. Click **Test** by a source → it opens a tab, pollutes `Object.prototype`, and you
   confirm in console: `let o={}; o.testproperty` returns `'DOM_INVADER_PP_POC'`.
5. Click **Scan for gadgets** by a source → it opens a tab and lists reachable sinks.
6. Click **Exploit** by a sink → opens a window that calls `alert()`, confirming XSS.
([DOM Invader PP docs](https://portswigger.net/burp/documentation/desktop/tools/dom-invader/prototype-pollution.html).)

**▸ ppmap** — client-side PP scanner/exploiter; crawls and tests known gadgets.
**▸ PPScan (msrkp/PPScan)** — browser-extension client-side source scanner.
**▸ ppfuzz** — fast Rust client-side PP fuzzer.
**▸ Manual getter trace** — `Object.defineProperty(Object.prototype,'x',{get(){console.trace();return 'polluted'}})`
then `debugger`/reload to find where a property is read into a sink.
**▸ BlackFan/client-side-prototype-pollution** — the gadget corpus + per-library PoCs.

### Server-side

**▸ Server-Side Prototype Pollution Scanner (Burp extension) ★** — BApp Store; install,
map target with Burp's browser, select in-scope HTTP history, right-click →
Extensions → SSPP → choose a technique (reflection / json-spaces / status / charset /
OAST) or **Full scan**. Pro shows issues in the Dashboard; Community in the Output tab.
**▸ yuske/server-side-prototype-pollution** — gadget list + PoCs for Node core and npm.
**▸ yuske/silent-spring** / the paper's artifacts — universal-gadget research + CodeQL
queries for finding sinks white-box.
**▸ yeswehack/pp-finder** — instruments code to find which polluted properties are read
(gadget discovery) at runtime.
**▸ Burp Collaborator / interactsh** — OAST for the `NODE_OPTIONS`/DNS spawn probe and
for SSRF confirmation.
**▸ Nuclei** — templates for known PP CVEs (ejs, lodash, specific apps).

### White-box / dependency review
- `npm ls`, `package-lock.json`, `npm audit`, `osv-scanner`, Snyk — flag vulnerable
  merge/clone/template libs by version (`04` CVE table).
- `grep` the source for the three unsafe ops (`merge`/`extend`/`defaultsDeep`,
  `_.set`/`setWith`/`zipObjectDeep`, `cloneDeep`) and for gadget property reads
  (`options.shell`, `opts.NODE_OPTIONS`, render options, `req.x ?? default`).
- **CodeQL** (Silent Spring queries) to connect injection sinks to attack sinks.

---

## Scaling across a wide scope (bug bounty)

```
subdomains → live hosts → crawl + historical URLs → extract params + JS bundles
   → fingerprint client libs (jQuery/lodash/Vue/tag-managers) → match gadget catalog (05)
   → DOM Invader PP pass on JS-heavy apps (per source)
   → for every JSON POST/PUT: send {"__proto__":{"canary":"x"}} + a blind oracle (04)
   → where a source confirms: hunt the gadget, then weaponize
```

Example client triage glue (find pages that reflect a hash-based canary into the DOM):
```bash
# feed candidate URLs; append a PP canary to the fragment and look for it on Object.prototype
# (do the actual confirmation in a real browser / DOM Invader — grep ≠ execution)
while read u; do echo "$u#__proto__[zqxj]=polluted"; done < urls.txt > pp-urls.txt
```

⚑ **Pollution ≠ impact.** A landed `__proto__[x]` with no gadget is low/informational.
Always find and name the gadget. And clean up: reset client prototypes (reload) and
never leave an `isAdmin`/`status` pollution live on a shared server.

> Keep all activity within the authorized scope, respect program rate limits and
> out-of-scope lists, and route every OAST/SSRF/RCE proof to **your own** collaborator.
