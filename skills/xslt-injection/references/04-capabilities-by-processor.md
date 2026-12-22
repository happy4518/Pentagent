# Capabilities by Processor

XSLT exploitation is capability-driven: the engine + version + configuration decide
which catalog entries fire. Fingerprint (`01` §5, `03` §A), then read that engine's
section and the matrix. ⚑ A `true` from `function-available()`/`element-available()`
(`03` §A6/A7) beats any assumption here — defaults vary by distro, binding, and config.

---

## Capability matrix (at a glance)

| Capability → / Engine ↓ | Ver | File read | SSRF `document/doc` | `unparsed-text` | EXSLT | **RCE** | File write | XXE in DTD |
|---|---|---|---|---|---|---|---|---|
| **libxslt** (xsltproc/PHP/lxml/Perl/Nokogiri) | 1.0 | ✅ `document()` (err/XML) | ✅ default | ❌ (1.0) | ✅ | ✅ **only PHP** `php:function`† | ✅ `exsl:document`, PHP | ✅ (if entities on) |
| **Xalan-J** (Apache, Java) | 1.0 | ✅ `java:` FileReader | ✅ `java:` URL | ❌ | ✅ | ✅ `java:` Runtime† | ✅ `redirect:write`,`exsl:` | ✅ |
| **Xalan-C** (Apache, C++) | 1.0 | ⚠ limited | ⚠ | ❌ | ✅ | ❌ (no Java bridge) | ✅ EXSLT | ✅ |
| **Saxon-HE** (free) | 2.0/3.0 | ✅ `unparsed-text`,`doc` | ✅ default-on† | ✅ | partial | ❌ (no reflexive Java) | ✅ `result-document`† | ✅ |
| **Saxon-PE/EE** | 2.0/3.0 | ✅ + reflexive Java | ✅ | ✅ | ✅ | ✅ reflexive `java:`, `saxon:evaluate`† | ✅ `result-document`,Java | ✅ |
| **.NET** `XslCompiledTransform` | 1.0 | ⚠ `document()` **off**† | ⚠ **off** by default† | ❌ | ❌ | ✅ `msxsl:script` **off**†,‡ | ⚠ via script | ⚠ resolver-gated |
| **MSXML** (3/4/6) | 1.0 | ⚠ `document()` | ⚠ | ❌ | ❌ | ✅ `msxsl:script`† (6: off) | ⚠ via script | ⚠ |

✅ available · ⚠ config/version-gated · ❌ not supported · † see gate note below ·
‡ .NET Framework only (not Core/5+). "RCE only PHP" = libxslt has **no** code-exec of
its own; exec exists solely through the **PHP** binding's `php:function`.

---

## libxslt (xsltproc, PHP, Python/lxml, Perl, Ruby/Nokogiri)

- **Version:** 1.0 only (+ EXSLT). No `unparsed-text`/`doc`/`result-document`/`evaluate`.
- **Vendor string:** `libxslt`, `xsl:version` `1.0`. ⚑ *All five bindings report the
  same vendor* — distinguish by behavior (below) or server banner.
- **File read:** `document()` (error-based first line for non-XML; full for XML),
  `xsl:import`/`xsl:include`. Per IOActive: **xsltproc, PHP, Perl** read via `document()`;
  **Ruby/Nokogiri** reads via `import`/`include` but not `document()`; **Python/lxml**
  blocks all three by default (`no_network`, no file access unless a custom resolver).
- **SSRF:** `document('http://…')`/`ftp://` enabled by default (except lxml default).
- **RCE:** **only the PHP binding**, via `php:function` / `php:functionString` —
  **gate:** PHP code must call `$proc->registerPHPFunctions()` (no-arg = all functions;
  array-arg = allowlist). No registration ⇒ no PHP exec. `assert()`-string eval needs
  **PHP < 8.0**.
- **File write:** EXSLT `exsl:document`; PHP `file_put_contents`.
- **EXSLT surface:** `exsl:`(common/document), `math:`(incl. weak `random`), `str:`,
  `date:`, `dyn:evaluate`(dynamic XPath), `func:`, `set:`.
- **lxml note (Python):** safest default — `etree.XSLT` runs with network/file access off;
  `document()`, external entities, and extensions disabled unless `access_control` /
  `resolvers` / `XSLTExtension` are explicitly enabled. Check for those before assuming blocked.
- ⚑ **Maintenance:** effectively unmaintained since 2025 (maintainer stepped down;
  CVE-2025-7424 type confusion, -7425 heap corruption, -10911 UAF, -11731 EXSLT bug
  outstanding). Memory-corruption bugs on top of the logical surface.

## Xalan (Apache — Xalan-J Java / Xalan-C C++)

- **Version:** 1.0. **Vendor:** `Apache Software Foundation`, url `http://xml.apache.org/xalan-j`.
- **RCE (Xalan-J) ★:** the `java:` extension namespace exposes arbitrary Java —
  `java:java.lang.Runtime` → `getRuntime().exec()`, `ProcessBuilder`, `ScriptEngine`,
  `java.io.*` for read/write. **Gate:** extension functions enabled (default on older
  Xalan) and **no** `SecurityManager` / `FEATURE_SECURE_PROCESSING`. Setting
  `TransformerFactory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)` disables
  the `java:` bridge.
- **File write:** `redirect:write`/`redirect:open` (`http://xml.apache.org/xalan/redirect`),
  EXSLT `exsl:document`.
- **Xalan-C:** C++, **no Java bridge** ⇒ no `java:` RCE; EXSLT read/write/math only.
- ⚑ Xalan-J is the engine behind many Java apps that *don't* enable secure processing;
  it is also bundled/shaded in products — fingerprint the *vendor*, not the app.

## Saxon (Saxonica — HE / PE / EE)

- **Version:** 2.0 and 3.0 (9.8+). **Vendor:** `Saxonica`; `product-version` reveals
  edition (`HE`/`PE`/`EE` + number). Ancient `SAXON 6.5.5 from Michael Kay` = Saxon-B 1.0.
- **Standard-surface (all editions):** `unparsed-text()`/`unparsed-text-lines()` (text
  file read + http), `doc()`/`document()` (XML read + SSRF), `collection()` (dir list),
  `xsl:result-document` (**file write**), `xsl:evaluate` (3.0 dynamic XPath).
  **Gate:** these honor the configured `URIResolver`/`OutputURIResolver` and are blocked
  when `FEATURE_SECURE_PROCESSING` / `-dtd:off` / disabled external access is set.
- **RCE (PE/EE only) ★:** **reflexive** Java extension functions (`java:java.lang.Runtime`)
  and `saxon:evaluate()`/`saxon:parse()`. **Gate:** `ALLOW_EXTERNAL_FUNCTIONS` /
  `allowExternalFunctions` must be true, and reflexive functions are **compiled out of
  Home Edition** — HE *cannot* reach arbitrary Java no matter the config. EE adds
  schema-awareness (`is-schema-aware=yes`).
- ⚑ Saxon's default sandbox is far stricter than libxslt/old-Xalan: expect to need PE/EE
  *and* a permissive config for RCE. File read/SSRF/write via the standard functions are
  the realistic wins against a default Saxon.

## .NET `System.Xml.Xsl` (XslCompiledTransform / legacy XslTransform)

- **Version:** 1.0. **Vendor:** `Microsoft`.
- **RCE:** `msxsl:script` (`urn:schemas-microsoft-com:xslt`) runs inline **C#/VB/JScript**
  → `System.Diagnostics.Process`, reflection, assembly load. **Gate:** OFF by default;
  enabled only with `XsltSettings{ EnableScript=true }` or the preset
  `XsltSettings.TrustedXslt` passed to `Load()`. **Script runs on .NET Framework only** —
  not .NET Core / .NET 5+; `EnableScript` is marked obsolete `SYSLIB0062` from .NET 10.
- **File read / SSRF:** `document()` — also OFF by default; `EnableDocumentFunction=true`
  (or `TrustedXslt`) + a non-null `XmlResolver` required. Default `XslCompiledTransform`
  uses a null resolver / `XmlSecureResolver`.
- **Analyzer:** Roslyn **CA3076** flags the insecure `XsltSettings`+`XmlResolver` combo.
- ⚑ Legacy `XslTransform` (pre-2.0) was permissive by default — much easier if the app
  still uses it. Modern `XslCompiledTransform` is secure-by-default; look for explicit
  `TrustedXslt`/`EnableScript`/`EnableDocumentFunction` in the app before expecting a win.

## MSXML (msxml3/4/6.dll — classic ASP / COM)

- **Version:** 1.0. **Vendor:** `Microsoft`.
- **RCE:** `msxsl:script` with `language="JScript"`/`"VBScript"` → `WScript.Shell.Run`,
  `ActiveXObject`. **Gate:** MSXML3/4 historically allowed it; **MSXML6** disables script
  **and** `document()` by default — requires
  `xslproc.setProperty("AllowXsltScript", true)` / `"AllowDocumentFunction"`.
- **File read/SSRF:** `document()` (MSXML6 off by default).
- ⚑ Found on legacy Windows/classic-ASP stacks; often MSXML3 with script enabled.

---

## Function-availability cheat (probe these with `03` §A6/A7)

| Function / element | Engine it proves | Capability it unlocks |
|---|---|---|
| `php:function` | libxslt + **PHP** | RCE / file read-write (§D1-5,B7,E4) |
| `unparsed-text` | **Saxon** 2.0 | text file read + http SSRF (§B3,C2) |
| `doc` | Saxon / 2.0 | XML read + SSRF (§B2,C2) |
| `saxon:evaluate` | **Saxon PE/EE** | dynamic XPath → Java RCE (§D13) |
| `xsl:evaluate` (element) | Saxon **3.0** | dynamic XPath sink (§D15) |
| `redirect:write` (element) | **Xalan-J** | file write (§E2) |
| `exsl:document` (element) | libxslt / Xalan EXSLT | file write (§E1) |
| `xsl:result-document` (element) | Saxon 2.0 | file write (§E3) |
| `dyn:evaluate` | libxslt EXSLT | dynamic XPath (§G3) |
| `document` | all (but **.NET/MSXML off**) | read/SSRF (§B,C) |

> Sources: IOActive Black Hat US-15 (per-processor `document()`/path-disclosure/precision
> matrices); PayloadsAllTheThings (XSLT) & HackTricks (XSLT-SSI) per-processor payloads;
> Microsoft Learn *XSLT Security Considerations* + CA3076; Saxonica extensibility &
> configuration docs; PHP `XSLTProcessor::registerPHPFunctions` manual; lxml XSLT docs;
> LWN/Debian/FreeBSD on libxslt maintenance + 2025 CVEs.
