# Methodology & Tooling

A repeatable fingerprint→capability→exploit workflow for XSLT-SSI, plus the tooling and
local harnesses that make each step fast and safe.

---

## End-to-end workflow

### 1. Find the transform surface
- Proxy everything through **Burp/Caido/ZAP**. Hunt for the surfaces in `02`: uploaded/
  referenced `.xsl`, report/template designers, source-XML endpoints, `xsl:param`,
  SOAP/RSS/sitemap/SVG renderers, export/format features.
- Grep traffic for `text/xsl`, `application/xslt+xml`, params named
  `xsl|xslt|stylesheet|template|transform|style|theme|report|format`, and output that is
  clearly XML→HTML transformed.
- Trigger a **parse error** (malformed XML/XSL) to confirm a processor is in the loop and
  to read its error dialect.

### 2. Confirm injection (computed value, not echo)
- Land `system-property('xsl:version')` or `concat('x','slti','_ok')` in stylesheet/
  expression position. If it is **computed** in the output, XSL is executing (`01` §5).
- Classify the injection context (`02`): full stylesheet / source-XML-steered / reflected
  text / param. This decides whether you have arbitrary XSL or must break out.

### 3. Fingerprint the engine + version + edition
- `system-property('xsl:vendor')` + `'xsl:version'` + `'xsl:product-version'` (`03` §A).
- Map to engine via the `01` §5 table. Note edition for Saxon (HE vs PE/EE gates RCE).
- Leak the current path with `unparsed-entity-uri()` (`03` §A9) for later write/read.

### 4. Probe capabilities before firing heavy payloads
- `function-available('php:function' | 'unparsed-text' | 'saxon:evaluate' | 'document')`
  and `element-available('redirect:write' | 'exsl:document' | 'xsl:result-document')`
  (`03` §A6/A7). A `true` tells you the gate is open — cheaper than a failed RCE attempt.
- Cross-check the engine's column in `04`.

### 5. Exploit along the engine's column
- Read → SSRF → write → RCE, picking from `03`/`06` for that engine. Start least-invasive.
- Blocked by a filter? Climb `03` §F (namespace aliasing F1 + concat F4 first).
- XXE adjacency? Pivot to `../xxe`. SSRF reachable? Pivot to `../ssrf`.

### 6. Document
- Minimal reproducible PoC, raw request/response showing the computed value / read bytes
  / OAST hit / `id` output, processor+version, capability gate, impact, remediation
  (`05` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater for payload iteration, Intruder for fingerprint/function-
  availability sweeps, **Collaborator** for blind SSRF/XXE/DNS callbacks, match/replace to
  inject into XML bodies and `Content-Type: text/xml`.
- **Caido / ZAP** — alternatives; ZAP has XML-aware fuzzing.

### XSLT processors (local test harnesses — reproduce safely before you report)
- **libxslt:** `xsltproc style.xsl data.xml` (and `--nonet`/`--novalid` to compare gated
  vs ungated behavior).
- **PHP:** `php -r '$x=new XSLTProcessor();$x->registerPHPFunctions();...'` to reproduce
  the `php:function` gate.
- **Python/lxml:** `lxml.etree.XSLT` with/without `access_control`, resolvers, extensions.
- **Java/Xalan:** `java org.apache.xalan.xslt.Process -IN data.xml -XSL style.xsl`
  (toggle `FEATURE_SECURE_PROCESSING`).
- **Saxon:** `java -jar saxon-he.jar -s:data.xml -xsl:style.xsl` (HE) vs PE/EE jar to
  confirm the reflexive-Java / `saxon:evaluate` gate.
- **.NET:** a small `XslCompiledTransform.Load(..., XsltSettings.TrustedXslt, resolver)`
  harness to reproduce `msxsl:script`/`document()` behavior (Framework vs Core).
- **xsltproc/Saxon/Xalan in Docker** — spin a disposable container to fire ⚑lab-only
  RCE/write safely.

### Scanners / templates
- **Nuclei** — templated checks for known XSLT-SSI reflections and specific CVEs.
- **Burp scanner / active checks** flag some XML/XSLT injection; always verify manually.
- Custom Intruder/`ffuf` lists of `system-property()` + `function-available()` probes
  across every candidate parameter/field.

### OAST / callback
- **Burp Collaborator**, **interactsh**, or your own logging endpoint for blind SSRF
  (`document('http://‹OAST›/')`), XXE OOB, and RCE DNS proof (`nslookup ‹OAST›`).
- **Responder** / **impacket-smbserver** to catch NTLM from UNC `document()` (`03` §C7).

### References / payload sources
- IOActive, *Abusing XSLT for Practical Attacks* (Arnaboldi, Black Hat US-15) — the
  processor/version/capability matrices this skill is built on.
- PayloadsAllTheThings → *XSLT Injection*; HackTricks → *XSLT Server Side Injection*
  (substitute a mirror if 402). PortSwigger/OWASP XSLT guidance; GitLab DAST check 74.1.
- Nicolas Grégoire's XSLT research (XSLT→Meterpreter) for PHP/libxslt chains.
- Processor docs: libxslt/EXSLT, Xalan-J extensions, Saxonica extensibility &
  configuration, Microsoft Learn *XSLT Security Considerations* (+ CA3076), PHP
  `XSLTProcessor` manual, MSXML `AllowXsltScript`/`AllowDocumentFunction`.

---

## Fingerprint → capability quick glue

```
inject system-property('xsl:vendor'/'xsl:version')     → identify engine
   ↓
Intruder-sweep function-available('php:function','unparsed-text','document',
   'saxon:evaluate') + element-available('redirect:write','exsl:document',
   'xsl:result-document')                               → map open gates
   ↓
open the engine's column in 04 → pick read/SSRF/write/RCE from 03/06
   ↓
reproduce locally in the matching processor (Docker) → scope PoC → report
```

> ⚑ A scanner/`function-available` "true" still needs an execution/read proof before you
> report. Reproduce in a local copy of the exact engine+version where possible. Keep all
> activity in authorized scope; fire RCE/write only against infrastructure you may
> compromise, with `id`/benign-file PoCs and your own OAST host.
