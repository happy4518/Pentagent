# XSLT Fundamentals & Detection

What XSLT is, how a transform is wired, the version differences that decide the whole
attack surface, where user input reaches a stylesheet, and how to detect + fingerprint
the processor. Read this before the catalog.

---

## 1. What XSLT is and how a transform runs

**XSLT** (Extensible Stylesheet Language Transformations) is a declarative,
Turing-complete language for transforming an input **XML document** (the *source tree*)
into an output document — HTML, plain text, PDF-FO, JSON (3.0), or other XML. A
**stylesheet** (`.xsl` / `.xslt`) is itself a well-formed XML document in the
`http://www.w3.org/1999/XSL/Transform` namespace (conventionally prefix `xsl:`).

```
 source.xml  ─┐
              ├─►  XSLT PROCESSOR  ─►  output (HTML / text / XML)
 style.xsl   ─┘        (+ xsl:param values)
```

Three ways the pairing is expressed:
- **Processing instruction** in the XML points at a stylesheet:
  `<?xml-stylesheet type="text/xsl" href="style.xsl"?>`
- **Server code** loads a stylesheet object and calls transform (PHP `XSLTProcessor`,
  Java `TransformerFactory`, .NET `XslCompiledTransform`, `xsltproc a.xsl b.xml`).
- **Inline / embedded** stylesheet inside the data document (`xsl:stylesheet` as a node).

A stylesheet is built from *templates* (`xsl:template match="…"`), instructions
(`xsl:value-of`, `xsl:copy-of`, `xsl:for-each`, `xsl:if`, `xsl:choose`), and
**functions/extensions** — the latter are where file/network/code capabilities live.

⚑ The transform runs **server-side** in XSLT-SSI. Any file read, SSRF, or code exec
happens with the **web server's** privileges — not the browser's.

## 2. The versions decide the attack surface

| Version | Spec | Typical engines | Attacker-relevant additions |
|---------|------|-----------------|-----------------------------|
| **1.0** (1999) | XPath 1.0 | libxslt, Xalan-J/C, .NET `XslCompiledTransform`, MSXML, Firefox/Transformiix | `document()`, EXSLT extensions, vendor extension functions (php:, java:, msxsl:script) |
| **2.0** (2007) | XPath 2.0 | **Saxon** (9.x, HE/PE/EE), Altova | `unparsed-text()`, `doc()`, `xsl:result-document` (file write), schema-awareness, `saxon:evaluate` (PE/EE), regex |
| **3.0** (2017) | XPath 3.1 | **Saxon** 9.8+/10/11/12, Exselt | `xsl:evaluate` (dynamic XPath), `transform()`, `json-to-xml`/`parse-json`, `unparsed-text-lines()`, higher-order functions, text value templates `{…}` |

⚑ **This is the single most important fact in the skill.** libxslt / Xalan / .NET /
MSXML are **1.0** — they have **no** `unparsed-text`, `doc()`, `result-document`, or
`xsl:evaluate`; you reach files/code through `document()`, EXSLT, or extension
functions instead. Saxon is **2.0/3.0** and has the richer standard surface but a far
stricter default sandbox. Fingerprint first (§5), then open the matching column in `04`.

## 3. The processor roster (who you will meet server-side)

- **libxslt** (GNOME, C) — the most deployed engine. Backs `xsltproc`, **PHP**
  (`ext/xsl` → `XSLTProcessor`), **Python** (`lxml`), **Perl** (`XML::LibXSLT`),
  **Ruby** (Nokogiri). XSLT **1.0** + EXSLT. `document()` enabled by default.
  ⚑ Effectively **unmaintained since 2025** (maintainer Nick Wellnhofer stepped down;
  unpatched CVE-2025-7424/-7425/-10911/-11731) — expect old, buggy deployments.
- **Xalan** (Apache) — **Xalan-J** (Java, `org.apache.xalan`) and **Xalan-C** (C++).
  XSLT **1.0**. Ships the `java:` extension namespace → **RCE** and the `redirect`
  extension → **file write**.
- **Saxon** (Saxonica, Java/.NET/JS) — the reference **2.0/3.0** engine. Editions gate
  capability: **HE** (Home, free, open-source) has *no* reflexive Java / `saxon:evaluate`;
  **PE** (Professional) / **EE** (Enterprise) add reflexive Java extension functions and
  `saxon:evaluate`/`saxon:parse`. All editions have `unparsed-text`, `doc()`,
  `xsl:result-document`, `xsl:evaluate` (3.0).
- **.NET `System.Xml.Xsl`** — `XslCompiledTransform` (modern) and legacy `XslTransform`.
  XSLT **1.0**. `msxsl:script` (inline C#/VB → **RCE**) and `document()` are **both OFF
  by default**; enabled only via `XsltSettings.TrustedXslt`. Script is **.NET Framework
  only** (not .NET Core/5+; `EnableScript` is obsolete `SYSLIB0062` from .NET 10).
- **MSXML** (Microsoft COM, `msxml3/4/6.dll`) — classic ASP/Windows. XSLT **1.0**.
  `msxsl:script` (JScript/VBScript). MSXML6 disables script + `document()` by default
  (`setProperty "AllowXsltScript"/"AllowDocumentFunction"`).
- **Client-side** (browsers, Transformiix/Firefox, Blink/Chrome, MSXML/IE) — XSLT 1.0,
  sandboxed; relevant for same-origin-policy abuse (`05`), not server RCE.

## 4. Where user input reaches a stylesheet (the vuln)

Full enumeration in `02`. The three root causes:
1. **User-supplied stylesheet** — the app lets the user upload/paste/reference an `.xsl`
   (report designer, "custom export template", themeable XML→HTML renderer, SOAP
   client that fetches a WSDL/stylesheet from a URL you control). *Full control.*
2. **User-controlled source XML steering a trusted stylesheet** — the stylesheet is
   fixed but copies attacker nodes verbatim (`xsl:copy-of`), uses
   `disable-output-escaping`, or evaluates attacker data as XPath (`xsl:evaluate`/
   `saxon:evaluate`/`dyn:evaluate`). You smuggle XSL/XPath through the data.
3. **Reflected into stylesheet text** — the server string-builds a stylesheet and
   concatenates user input into it (classic injection; break out of the XML context
   like any template injection).

## 5. Detection & fingerprinting

**Step 0 — does it even transform?** Send malformed XML/XSL; an XSLT/XML parser
error (line/column, `xsltParseStylesheet`, `TransformerException`, `Saxon`, `MSXSL`)
confirms a processor is in the loop. A benign value that round-trips unescaped into
HTML suggests a transform you can influence.

**Step 1 — confirm injection with a harmless computed value.** If your input lands in
stylesheet position, an *evaluated* expression proves it:
```xml
<xsl:value-of select="system-property('xsl:version')"/>   <!-- prints 1.0 / 2.0 / 3.0 -->
<xsl:value-of select="concat('xsl','ti','_ok')"/>          <!-- prints xslti_ok if evaluated -->
```
If `xslti_ok` or a version number appears in the output, XSL is being executed — not
echoed. That is the XSLT-injection confirmation.

**Step 2 — fingerprint the engine.** `system-property()` takes (1.0 standard)
`xsl:version`, `xsl:vendor`, `xsl:vendor-url`; (2.0+) also `xsl:product-name`,
`xsl:product-version`, `xsl:is-schema-aware`, `xsl:supports-serialization`,
`xsl:supports-backwards-compatibility`.
```xml
<xsl:value-of select="system-property('xsl:vendor')"/>
<xsl:value-of select="system-property('xsl:version')"/>
```

| `xsl:vendor` string (observed) | `xsl:version` | Engine | Notes |
|---|---|---|---|
| `libxslt` | `1.0` | **libxslt** family | xsltproc / PHP / lxml / Perl / Nokogiri all report this |
| `Apache Software Foundation` | `1.0` | **Xalan-J** (or C) | vendor-url `http://xml.apache.org/xalan-j` |
| `Saxonica` | `2.0` or `3.0` | **Saxon** | `product-name`/`product-version` give edition hints; `SAXON 6.5.5 from Michael Kay` = ancient Saxon-B 1.0 |
| `Microsoft` | `1.0` | **.NET** / **MSXML** | `product-version` present on newer .NET |
| `Transformiix` | `1.0` | **Firefox** (client) | sandboxed |

**Step 3 — probe capability, not just identity.** Before firing a heavy/noisy payload:
```xml
<xsl:value-of select="function-available('php:function')"/>     <!-- libxslt+PHP: true? -->
<xsl:value-of select="function-available('unparsed-text')"/>    <!-- Saxon 2.0: true -->
<xsl:value-of select="element-available('redirect:write')"/>    <!-- Xalan write ext -->
<xsl:value-of select="function-available('saxon:evaluate')"/>   <!-- Saxon PE/EE -->
```
`true`/`false` tells you whether the capability is compiled in **and** enabled —
far cheaper than a failed RCE attempt. Full matrix in `04`; catalog in `03`.

**Step 4 — leak the current path (where files live).** `unparsed-entity-uri()` with a
DTD-declared unparsed entity discloses the stylesheet's absolute path on **Xalan-J,
Saxon, PHP** (not xsltproc/Xalan-C/Python/Perl/Ruby). Useful for later file write/read.
```xml
<!-- in the XML: -->
<!DOCTYPE catalog [ <!NOTATION x SYSTEM "urn:x">
  <!ENTITY cur SYSTEM "style.xsl" NDATA x> ]>
<!-- in the XSL: -->
<xsl:value-of select="unparsed-entity-uri('cur')"/>
```

> Sources: IOActive, *Abusing XSLT for Practical Attacks* (Arnaboldi, Black Hat US-15) —
> processor/version/vendor and `document()`/`unparsed-entity-uri` capability matrices;
> Microsoft Learn, *XSLT Security Considerations*; Saxonica extensibility docs; LWN /
> Debian / FreeBSD-VuXML on libxslt's 2025 maintenance status.
