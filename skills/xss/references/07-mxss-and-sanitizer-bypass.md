# Mutation XSS (mXSS) & Sanitizer Bypass

A sanitizer (DOMPurify, sanitize-html, Google Caja, bleach, OWASP Java HTML Sanitizer,
 Angular's sanitizer, etc.) inspects markup and removes "dangerous" bits. **Mutation
XSS** defeats this: markup that is *inert when the sanitizer parses it* becomes *live*
when the browser **re-serializes and re-parses** it (the classic `innerHTML` roundtrip,
or any second parse in a different context). The sanitizer and the final renderer
disagree about what the bytes mean.

> Sources: [Bypassing DOMPurify with mXSS (The Spanner)](https://thespanner.co.uk/bypassing-dompurify-with-mxss),
> [mXSS explained](https://www.xalgorix.com/blog/mutation-xss-mxss-html-sanitizer-bypass),
> [DOMPurify CVE-2025-26791](https://github.com/advisories/GHSA-vhxf-7vqr-mrjg),
> [mXSS via re-contextualization GHSA-h8r8-wccr-v5f2](https://aithreatalert.com/cve/GHSA-h8r8-wccr-v5f2).

---

## Why mutation happens (the root causes)

1. **Serialize→parse asymmetry.** `node.innerHTML = sanitizer(x)` : the sanitizer builds
   a DOM, serializes it to a string, then the browser parses that string *again*. The
   second parse can resurrect tags/attributes.
2. **Foreign-content namespace switches.** Inside `<svg>`/`<math>` (SVG/MathML),
   parsing rules differ from HTML (case sensitivity, self-closing, allowed children).
   A string that is harmless HTML can become executable when the parser transitions
   namespaces — or when `foreignObject`/`annotation-xml` flips back to HTML parsing.
3. **Implicit tag fixup.** The HTML parser auto-closes/reopens tags (`<p>`, `<table>`,
   `<li>`, `<form>`), moves nodes ("foster parenting" out of tables), and drops/creates
   elements, rearranging attacker markup into a live handler.
4. **Entity/comment re-interpretation.** `noscript`/`style`/`title`/`textarea` content
   model differs depending on whether scripting is enabled; comments opened
   "incorrectly" are reparsed differently.

---

## Classic mXSS vectors

**noscript content-model flip** (scripting on vs off changes parsing):
```html
<noscript><p title="</noscript><img src=x onerror=alert(1)>">
```

**SVG/MathML namespace confusion:**
```html
<svg></p><style><a id="</style><img src=x onerror=alert(1)>">
<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>
<svg><p><style><!--</style><img src=x onerror=alert(1)>
```

**foreignObject / annotation-xml re-entry to HTML:**
```html
<svg><foreignObject><p></foreignObject><img src=x onerror=alert(1)>
<math><annotation-xml encoding="text/html"><img src=x onerror=alert(1)></annotation-xml>
```

**Table foster-parenting** (nodes moved out of the table rearrange your markup):
```html
<table><td><img src=x onerror=alert(1)></td>
```

**Attribute backtick / malformed quoting** (some parsers treat `` ` `` as a quote):
```html
<img src=`x` onerror=alert(1)>
```

---

## DOMPurify-specific notes

DOMPurify is robust by default but has had real bypasses; always **fingerprint the
version** (look for `DOMPurify.version` in JS, or behavior-test) and check config:

- **Non-default configs are the weak point.** Bypasses frequently require
  `SAFE_FOR_TEMPLATES`, custom `ALLOWED_TAGS`/`ALLOWED_ATTR`, `WHOLE_DOCUMENT`, or a
  permissive `ADD_TAGS`. Check how the app calls `DOMPurify.sanitize(...)`.
- **CVE-2025-26791** (fixed 3.2.4): incorrect template-literal regex when
  `SAFE_FOR_TEMPLATES: true` → mXSS. Affects < 3.2.4.
- **GHSA-h8r8-wccr-v5f2** (fixed 3.3.2): mXSS via *re-contextualization* — a second
  parse in a different context reactivates dangerous tokens.
- **Namespace / foreign-content** payloads (`<svg>`, `<math>`, `mglyph`, `mtext`,
  `annotation-xml`, `foreignObject`, `style` inside foreign content) are the recurring
  theme across DOMPurify bypass history.
- **Config gadgets via prototype pollution:** if the app is pollutable, polluting
  `ALLOWED_ATTR`/`ALLOWED_TAGS`/`ADD_TAGS`/`RETURN_TRUSTED_TYPE` on
  `Object.prototype` can loosen the sanitizer at runtime.
- If sanitized output is **mutated after sanitization** (app does
  `x.innerHTML = DOMPurify.sanitize(y) + z`, or re-reads `.innerHTML`), you get a free
  reparse — hunt for that.

**Method:** fingerprint → read the exact call + config → if a known-vulnerable version/
config, use the matching public PoC → else fuzz foreign-content/namespace mutations and
watch whether a reparse (innerHTML roundtrip) resurrects a handler.

---

## Other sanitizers (quick pointers)

- **sanitize-html (Node):** allowlist gaps, `allowedAttributes` wildcards, `*` tags,
  nested-parsing issues; style/`href` scheme gaps.
- **OWASP Java HTML Sanitizer / Caja:** policy misconfig, CSS/url policy gaps.
- **bleach (Python):** historically CSS/`style` and link-protocol issues; check
  `strip=False` reflection and allowed protocols.
- **Angular `[innerHTML]` + DomSanitizer:** `bypassSecurityTrustHtml` misuse, or
  template contexts (`08`).
- **Server-side "remove `<script>`" regex:** trivially beaten by the `03` §D
  obfuscations and nested-strip regressions (`04`).

---

## Testing workflow for any sanitizer

1. **Fingerprint** name + version + exact config/options.
2. **Confirm the second parse:** does the app assign sanitized output via `innerHTML`/
   template, and does anything re-read/mutate it afterward?
3. **Spray foreign-content & fixup vectors** (above) and watch the resulting DOM in
   DevTools for a live `on*` handler or `javascript:` URL.
4. **Map to a known CVE/PoC** if the version is old; otherwise minimize your working
   mutation and document the exact byte sequence + parse path.
5. **Remediation to report:** upgrade to latest, sanitize *immediately before* the
   final sink with no post-mutation, enable Trusted Types, avoid `SAFE_FOR_TEMPLATES`
   unless needed, and never re-read sanitized `innerHTML`.
