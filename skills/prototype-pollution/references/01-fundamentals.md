# Fundamentals — the prototype chain, how pollution happens, impact overview

Prototype pollution is a *property-injection* bug that exploits JavaScript's
inheritance model. To exploit it well you must understand (a) the chain, (b) the
two ways to reach a prototype from a key, and (c) the three unsafe operations
that let an attacker's *key* steer the write. Legend: `‹…›` placeholder · `▸`
technique · `⚑` gotcha · `★` high-signal.

---

## The prototype chain in 90 seconds

Every JS object has an internal `[[Prototype]]` link to another object it
*inherits* from. Property lookup walks the chain: `obj.x` returns `obj`'s own
`x` if present, else `obj`'s prototype's `x`, and so on up to `Object.prototype`
(whose prototype is `null`).

```js
let o = {};                 // o ---> Object.prototype ---> null
o.toString;                 // not own; inherited from Object.prototype
o.hasOwnProperty('toString')// false (inherited, not own)
```

Nearly every object literal, array, and function instance in the runtime shares
the **same** `Object.prototype`. **Write one property there and every object in
the program inherits it** — including objects created *before* the write:

```js
Object.prototype.polluted = 'x';
({}).polluted;              // 'x'   ← an object that never defined it
[].polluted;                // 'x'
let cfg = {};  cfg.polluted;// 'x'   ← the gadget reads a key it never set
```

⚑ Pollution does **not** overwrite an object's *own* properties — `{polluted:'safe'}.polluted`
is still `'safe'`. Gadgets are code paths that read a property **only when the
object doesn't already have it** (`opts.x ?? default`, `if (opts.x)`, `for..in`,
destructuring with no default). That "missing property" read is the gadget.

---

## Two ways to reach the prototype from a property key

An attacker who controls a property *key* in an object write needs the key to
resolve to a prototype rather than to an own property. Two accessors do this:

**▸ `__proto__`** — a (legacy, standardized) accessor on `Object.prototype` that
*gets/sets the object's prototype*. Assigning *through* it writes to the
prototype object:
```js
obj['__proto__']['x'] = 1;   // ≡ Object.getPrototypeOf(obj).x = 1  → pollutes Object.prototype
obj.__proto__.x = 1;         // same
```

**▸ `constructor.prototype`** — every object has a `constructor` (its creating
function); that function's `.prototype` is the very object used as the
prototype. So `obj.constructor.prototype` **is** `obj.__proto__`:
```js
obj.constructor.prototype.x = 1;        // same target as obj.__proto__.x = 1
obj['constructor']['prototype']['x']=1; // bracket form
```
★ `constructor.prototype` is the critical **fallback**: it survives naive
`__proto__`-key stripping and the `--disable-proto` Node flag (which only
neutralizes the `__proto__` accessor, not the constructor path). See `04`.

⚑ Keys arriving over HTTP/JSON are *strings*. `JSON.parse('{"__proto__":{}}')`
produces an **own** `__proto__` data property (harmless by itself) — the danger
is when code then *copies* that key with `obj[key]=…` / deep-merge, because the
assignment goes through the accessor and hits the prototype.

---

## The three unsafe operations (where the write happens)

Pollution needs code that assigns to `object[attackerKey]` (often nested). Three
patterns dominate; each is a *sink for the pollution*, distinct from the later
*gadget sink*.

**▸ 1. Recursive merge / extend / `defaults` ★.** Deep-copies a source object's
keys into a target, recursing on nested objects — so a nested `__proto__` key is
walked into the prototype.
```js
function merge(target, source){
  for (let k in source){
    if (typeof source[k] === 'object' && typeof target[k] === 'object')
      merge(target[k], source[k]);          // recurse into __proto__
    else target[k] = source[k];             // ← writes Object.prototype[...]
  }
}
merge({}, JSON.parse('{"__proto__":{"polluted":"x"}}'));
({}).polluted; // 'x'
```
Real-world: `jQuery.extend(true,…)` (CVE-2019-11358), lodash `merge`/`mergeWith`
(CVE-2018-16487), `defaultsDeep` (CVE-2019-10744), `$.extend`, `Object.assign`-style
deep clones, `deepmerge`, `hoek.applyToDefaults`, Angular `merge`, config loaders.

**▸ 2. Property-path set (`_.set` / `setWith` / `objectPath.set`) ★.** Takes a
dotted/array *path* string and assigns — if the path is attacker-controlled and
includes `__proto__`/`constructor.prototype`, it pollutes.
```js
_.set(obj, 'a.b.c', val);                   // safe path
_.set(obj, '__proto__.polluted', 'x');      // path from user → pollution
_.zipObjectDeep(['__proto__.polluted'],['x']); // CVE-2020-8203
```
Real-world: lodash `set`/`setWith`/`zipObjectDeep`/`update`, `object-path`,
`dot-prop`, `set-value`, `mongodb`/Mongoose dotted keys, form libs that expand
`a[b][c]`.

**▸ 3. Deep clone / deserialize into objects.** Clone/parse routines that rebuild
an object graph by key-assignment (`_.cloneDeep` of an attacker object, JSON→object
mappers, `node-serialize`, YAML/INI/CSV/XML→object). The pollution rides in the
reconstructed graph.

**Parser sources that feed these ops** (they turn a flat string into a nested
object, honoring `__proto__`):
- Query-string / form parsers: `qs`, `query-string`, `jQuery.param`/`deparam`,
  `backbone-query-parameters`, `purl`, `jquery-bbq`, `minimist` (CVE-2020-7598),
  Express/Connect body parsing.
- URL fragment (`location.hash`) parsers in SPAs/routers.
- JSON bodies merged into config/model objects.
- `postMessage` payloads deserialized then merged (`02`).

---

## Client vs server — same bug, different payoff

| | **Client-side (browser)** | **Server-side (Node.js / SSPP)** |
|---|---|---|
| Source | URL query/hash, `document.referrer`, `postMessage`, JSON, storage | JSON/form request body, query string, config files |
| Prototype scope | per-page `Object.prototype` (reset on reload) | per-process (sticky until restart) |
| Gadget sinks | `innerHTML`/`src`/`srcdoc`/`script.src`/`eval`, sanitizer config, template options | `child_process`, `require`/`import`, `http`/`fetch`, template render, auth checks |
| Top impact | **DOM XSS**, **CSP bypass** | **RCE**, **SSRF**, **authz bypass**, **DoS** |
| Detection | console check, DOM Invader | blind oracles (reflection, json-spaces, status, charset, OAST) |

The same app can be vulnerable in both planes (e.g. an isomorphic framework or a
shared util bundle). Test both.

---

## Impact overview (why it matters)

- **Client:** a single pollutable source + a gadget in a loaded library (jQuery,
  lodash, Vue, a tag manager, a sanitizer config) yields **DOM XSS with no server
  reflection at all** — and often bypasses the site's *own* client-side XSS
  defenses or a CSP (`02`, `05`, `06`). It is "gadget-driven XSS": you don't inject
  markup into a sink directly, you make a trusted script do it for you.
- **Server:** SSPP is one of the few web bugs with a clean path to **unauthenticated
  RCE** on Node.js via *universal gadgets* in the standard library
  (`child_process` + `NODE_OPTIONS`, `require`), proven end-to-end against NPM CLI,
  Parse Server, and Rocket.Chat in the **Silent Spring** research
  ([USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/shcherbakov)).
  Lesser rungs — SSRF, authentication/role flag pollution, DoS — are still
  high-value and far easier to demonstrate safely.

Origin of the class: Olivier Arteau's 2018 white paper *"Prototype pollution
attack in NodeJS"* (first end-to-end exploit, Ghost CMS); the client-side gadget
space was mapped by Gareth Heyes / PortSwigger Research and BlackFan, the
server-side RCE space by the Silent Spring authors.

> Read `02` (client) or `04` (server) next, then `03` for the enumerated catalog
> and `05` for the gadget library.
