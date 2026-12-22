# Filter & Defense Bypass — parser by parser

Defenses fail in predictable ways. This file covers the generic bypasses (encoding,
`%`-only, external-DTD relocation) and then a **parser-by-parser** map of defaults and
what each misconfiguration still lets you do. Knowing the *secure* config (from the
[OWASP XXE Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html))
tells you exactly what to probe when it's *not* applied.

> Fingerprint the parser first (error strings, stack traces, `Server`/framework
> headers, file paths in errors). The right bypass is parser-specific.

---

## Generic bypasses

**▸ "DOCTYPE is blocked."** If the block is a naive string filter:
- change case/whitespace: `<!dOcTyPe`, newline inside the declaration;
- re-encode the payload to **UTF-16/UTF-7** so the filter's UTF-8 regex misses it
  (`iconv -f UTF-8 -t UTF-16BE`);
- if DOCTYPE is genuinely rejected by the parser, pivot to **XInclude** (`05` §1) —
  it needs no DOCTYPE.

**▸ "External general entities are disabled" but DTD parsing is on.** Do everything
with **parameter entities** (`%`) and an external DTD (`04`). This is the single most
common "we fixed XXE" that isn't fixed.

**▸ "`file://` is blocked."** Move the `file://` into a **hosted external DTD** — the
scheme restriction is frequently applied only to the *submitted* document, not to a
DTD the parser fetches ([Intigriti](https://www.intigriti.com/researchers/blog/hacking-tools/exploiting-advanced-xxe-vulnerabilities)).
Also try scheme aliases: `netdoc:` (Java), `php://filter`, `PUBLIC` instead of
`SYSTEM`, uppercase `FILE:`.

**▸ "`&` is stripped."** Parameter entities use `%`, not `&`; the whole OOB/error-based
chain never needs a literal `&` in the body.

**▸ "Entity expansion is limited / secure-processing on."** Expansion limits stop DoS,
not file read. Secure processing (`FEATURE_SECURE_PROCESSING`) caps entity counts but
on many versions still allows a single external fetch — test a one-shot OOB ping.

**▸ "A WAF matches my payload."** Encoding (UTF-16/UTF-7), comments/newlines inside the
declaration, splitting the DTD across a two-stage fetch (`04` §7), and the
Content-Type switch (`02` §3) to reach a different, un-WAF'd code path.

**▸ "It's behind a URL-parser normalization."** Parser/URL-handler disagreements are
exploitable — e.g. **SharePoint CVE-2024-30043** abused URL-parsing confusion to get
XXE where it looked blocked ([ZDI](https://zerodayinitiative.com/blog/2024/5/29/cve-2024-30043-abusing-url-parsing-confusion-to-exploit-xxe-on-sharepoint-server-and-cloud)).

---

## Parser-by-parser map

For each: default posture, the flags that harden it, and — when those are missing —
what still works.

### Java — JAXP / Xerces (DOM, SAX, StAX) ⚑ most XXE-prone by default

- **Default:** external entities and DTDs **enabled**. If you see a Java stack
  (`org.xml.sax`, `com.sun.org.apache.xerces`, `java.io.FileNotFoundException`),
  assume full XXE until proven otherwise.
- **Hardened by:** `disallow-doctype-decl=true`, `FEATURE_SECURE_PROCESSING=true`,
  `external-general-entities=false`, `external-parameter-entities=false`,
  `load-external-dtd=false`; for StAX `XMLInputFactory.SUPPORT_DTD=false` and
  `IS_SUPPORTING_EXTERNAL_ENTITIES=false`; for `TransformerFactory`/`SchemaFactory`
  `ACCESS_EXTERNAL_DTD=""` / `ACCESS_EXTERNAL_SCHEMA=""`.
- **If only one of general/parameter is disabled** → the other still works (disabling
  one has no effect on the other — Black Hat 2015 "FileCry").
- **StAX has no `FEATURE_SECURE_PROCESSING`** and DTD defaults on → classic target.
- **Protocols:** `file`, `http`, `https`, `ftp`, `jar`, `netdoc` supported → use
  `jar:` staging (`03` I3), `netdoc:` to dodge `file:` filters, FTP exfil.
- **`Unmarshaller`/`XPath`/`Validator`** often parse without exposing the flags →
  XXE even when the "main" parser is hardened.

### .NET — `XmlReader` / `XmlDocument` / `XmlTextReader`

- **Default (modern):** `XmlReader` is **safe** since .NET 4.0 (`DtdProcessing =
  Prohibit`); `XmlResolver` null since 4.5.2.
- **Still vulnerable when:** `DtdProcessing = DtdProcessing.Parse` **and** a non-null
  `XmlResolver` is set; `XmlTextReader` pre-4.0 (`ProhibitDtd=false` default);
  `XmlDocument` pre-4.5.2 without `XmlResolver=null`; ASP.NET without
  `httpRuntime targetFramework ≥4.5.2`.
- **Local-DTD gadgets** use the Windows WBEM DTDs (`05`).

### PHP — libxml (DOM/SimpleXML/XMLReader)

- **Default (libxml ≥2.9):** external entity loading **off**. XXE needs the app to opt
  in with `LIBXML_NOENT` (ironically-named: it *enables* entity substitution),
  `LIBXML_DTDLOAD`, or `LIBXML_DTDVALID`.
- **Still vulnerable when:** those flags are passed to `loadXML`/`DOMDocument::load`,
  or a custom `libxml_set_external_entity_loader` returns something non-null.
- **Wrappers (huge):** `php://filter` (base64 read), `expect://` (RCE), `data://`,
  `phar://` (deser), `zip://`/`compress.zlib://` — PHP's wrapper set is why PHP XXE is
  so productive (`03` §B).
- ⚑ Even where it looks impossible, parser-call quirks can re-enable loading — see the
  [PT Swarm "Impossible XXE in PHP"](https://swarm.ptsecurity.com/impossible-xxe-in-php/)
  research (a second `loadXML` with `LIBXML_DTDLOAD` can load the external DTD).

### Python — lxml / ElementTree / xml.*

- **lxml:** `etree.XMLParser()` default **does not** resolve external entities
  (`resolve_entities` behavior changed across versions) and `no_network=True` by
  default blocks remote DTDs — but a parser built with `resolve_entities=True` /
  `load_dtd=True` / `no_network=False` is fully vulnerable. Billion-laughs is capped by
  default (raises `XMLSyntaxError`).
- **xml.etree.ElementTree / xml.dom.minidom / xml.sax:** historically expat-backed;
  external entities generally not resolved, but DoS (billion laughs) and some entity
  handling issues exist — the stdlib docs explicitly point to **`defusedxml`**.
- **`defusedxml`** blocks DOCTYPE/entities/external access → if the app uses it, XXE is
  off; look elsewhere.

### libxml2 (C, underlies PHP/lxml/many)

- **≥2.9:** XXE **disabled by default**. Vulnerable only if `XML_PARSE_NOENT` and/or
  `XML_PARSE_DTDLOAD` are set in the parse options.
- Directory listing on `file:///dir/` is a libxml2 behavior worth remembering.

### Go — `encoding/xml`

- **Does not resolve external entities or DTDs at all** — `encoding/xml` has no DTD
  support, so classic XXE doesn't apply. Risk shifts to custom parsers, cgo bindings to
  libxml2, or XML-bomb-style DoS in hand-rolled handling. Don't waste payloads on a
  pure `encoding/xml` endpoint; confirm the backend first.

### Others

- **MSXML / older IE stack:** DTD/entity behavior varies by version and `ProhibitDTD`.
- **Ruby (Nokogiri):** safe by default since 1.5.4 unless `Nokogiri::XML::ParseOptions`
  enables `NOENT`/`DTDLOAD`.
- **Perl (XML::LibXML):** `expand_entities`/`load_ext_dtd` opt-in.

---

## Fingerprinting cheats

| Clue | Likely parser |
|---|---|
| `java.io.FileNotFoundException`, `com.sun.org.apache.xerces` | Java/Xerces |
| `System.Xml.XmlException`, `DTD is prohibited` | .NET |
| `DOMDocument::loadXML()`, `php://filter` works | PHP/libxml |
| `lxml.etree.XMLSyntaxError`, `XMLSyntaxError` | Python/lxml |
| `warning: failed to load external entity` | libxml2 (PHP/lxml) |
| No entity resolution, no DTD errors ever | Go `encoding/xml` (or hardened) |

> Match the bypass to the parser. A payload that walks through Java will do nothing to
> a hardened .NET `XmlReader`, and vice-versa — identify the engine before you grind
> through encodings.
