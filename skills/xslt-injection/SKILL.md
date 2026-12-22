---
name: xslt-injection
description: >-
  Deep reference for finding and exploiting XSLT (Extensible Stylesheet Language
  Transformations) injection — a.k.a. XSLT Server-Side Injection / XSLT-SSI — in
  web apps, APIs, reporting/export pipelines, and document generators during
  authorized testing. Covers every variant (user-controlled stylesheet,
  user-controlled source XML that steers a trusted stylesheet, injected
  parameters, server-side transform endpoints) across XSLT 1.0 / 2.0 / 3.0 and
  the per-processor capability gulf between libxslt (xsltproc, PHP, Python/lxml,
  Perl, Ruby/Nokogiri), Xalan-J/C (Apache), Saxon (Saxonica HE/PE/EE),
  .NET System.Xml.Xsl (XslCompiledTransform/XslTransform), and MSXML. A catalog
  of 50+ techniques: processor fingerprinting (system-property, function/element
  -available, error oracles, unparsed-entity-uri path leak), local file read
  (document(), unparsed-text(), import/include error-based, XXE), SSRF
  (document()/doc(), UNC/SMB NTLM leak), RCE (PHP php:function, Xalan java:
  Runtime.exec, .NET msxsl:script C#/VB, Saxon reflexive Java / saxon:evaluate,
  XSLT 3.0 xsl:evaluate, MSXML script), arbitrary file write (EXSLT exsl:document,
  Xalan redirect:write, Saxon xsl:result-document), XXE-via-XSLT, WAF/filter
  bypass, impact escalation, payload library, and methodology/tooling. Use for
  XSLT-SSI hunting, processor fingerprinting, capability-driven exploitation,
  filter bypass, triage, and writeups on in-scope / lab / CTF targets.
---

# XSLT Injection (XSLT Server-Side Injection, XSLT-SSI)

> **Authorized testing only.** Everything here is for systems you own or are
> explicitly authorized to test (signed engagement, in-scope bug-bounty program,
> deliberately vulnerable lab, CTF). RCE/file-write payloads are marked ⚑**lab-only**;
> fire them only against infrastructure you are permitted to compromise.

XSLT is a Turing-complete language for transforming XML into HTML, text, or other
XML. An **XSLT processor** compiles a *stylesheet* and applies it to a *source XML*
document. The bug is always the same shape: **attacker input reaches the stylesheet
(or reaches the source XML in a way that lets you add XSL elements the processor will
execute) without being treated as untrusted.** Once you control stylesheet logic you
are no longer injecting markup — you are running code inside the processor, with
whatever file, network, and extension capabilities that processor grants.

Mastering it is 20% payloads and 80% **fingerprinting the processor and its version**,
because the *same* payload that yields RCE on PHP/libxslt does nothing on Saxon-HE, and
the file-read that works on Saxon (`unparsed-text`) does not exist in libxslt (1.0-only).
**Identify the engine first; then pick from its capability column.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find XSLT injection where **user input reaches a stylesheet** or the **source XML**,
- **fingerprint** the processor + version to know what is exploitable,
- read local files / SSRF via `document()`, `doc()`, `unparsed-text()`, XXE,
- achieve **RCE** via `php:function`, Xalan `java:`, .NET `msxsl:script`, Saxon Java,
- **write files** (`exsl:document`, `redirect:write`, `xsl:result-document`),
- survive a **filter/WAF** on `<`, `xsl:`, function names, or namespace URIs,
- turn a `system-property()` echo into a real **impact** rung for a report.

## The one mental model

```
INPUT  →  [transport: stylesheet body | source XML | xsl:param | transform endpoint]
       →  XSLT PROCESSOR  (libxslt | Xalan | Saxon | .NET | MSXML)   ← version & config decide EVERYTHING
       →  CAPABILITY SURFACE  (document() | unparsed-text() | EXSLT | php:function
                               | java: ext | msxsl:script | result-document | XXE)
       →  IMPACT  (info leak | file read | SSRF | file write | RCE)
```

Your job at each stage: *which processor is this, what version/config, and which
capabilities are compiled in and enabled?* A stylesheet that is inert on Saxon-HE is
RCE on Saxon-PE; `document()` is on-by-default in libxslt but **off by default** in
.NET. **Capability is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals.md` | What XSLT/XSL-T is, 1.0 vs 2.0 vs 3.0, where input reaches a stylesheet or the source XML, processor roster, detection via `system-property()` |
| `references/02-injection-points.md` | Every surface: user-supplied stylesheet, controllable source XML, `xsl:param`, SOAP/report/export/transform endpoints; how to confirm each |
| `references/03-techniques-catalog.md` | **The enumerated 50+ technique catalog** — the core of this skill |
| `references/04-capabilities-by-processor.md` | libxslt / Xalan / Saxon / .NET / MSXML capability & function-availability matrix; version/config gates |
| `references/05-exploitation-and-impact.md` | Info/version disclosure, file read, SSRF, RCE, file write, XXE-via-XSLT, impact ladder + reporting checklist |
| `references/06-payloads-and-cheatsheet.md` | Copy-paste payloads per processor and per goal |
| `references/07-methodology-and-tools.md` | Fingerprint→capability workflow, Burp, tooling, manual harness |

## Fast triage decision tree

1. **Can I influence a stylesheet or the source XML?** (See `02`.)
   - You submit/upload an `.xsl`/`.xslt` or it is fetched from a URL you control →
     *full stylesheet control* (strongest).
   - You control the **source XML** that a fixed stylesheet reads, and that stylesheet
     copies nodes / uses `disable-output-escaping` / evaluates dynamic XPath → you can
     often smuggle XSL or steer it.
   - You control an `xsl:param` / transform parameter → limited, but chainable.
2. **Fingerprint the engine.** Inject `system-property('xsl:vendor')` +
   `system-property('xsl:version')` (`01`, `03` §A). Version `1` ⇒ libxslt/Xalan/.NET/
   MSXML; version `2`/`3` ⇒ Saxon (or other 2.0/3.0 engine). Vendor string nails it.
3. **Map capabilities for that engine** (`04`). Probe with `function-available()` /
   `element-available()` before firing a heavy payload.
4. **Pick the minimal capability PoC** → escalate along that engine's column (`05`).

## Core principles that save requests

- **Fingerprint before you fire.** `system-property('xsl:vendor')` is one benign
  `value-of` and tells you which half of the catalog even applies.
- **Version gates the whole class.** `unparsed-text`, `doc()`, `xsl:result-document`,
  `xsl:evaluate` are **2.0/3.0 only** (Saxon). libxslt/Xalan/.NET/MSXML are **1.0**;
  on them you need `document()`, EXSLT, or extension functions instead.
- **Extensions are off until registered.** `php:function` needs PHP's
  `registerPHPFunctions()`; .NET script/`document()` need `XsltSettings.TrustedXslt`;
  Saxon reflexive Java needs PE/EE + external functions allowed. Probe, don't assume.
- **Error messages are a channel.** A non-XML file fed to `document()`/`import` leaks
  its first line in the parse error — file read with *no* extension at all.
- **`copy-of` beats `value-of`** when you want a whole node/file, not a flattened string.

## Impact ladder (what to aim for in a report)

`system-property()` echo (proves injection) → local file read (`/etc/passwd`, app
config, secrets) → SSRF (internal services, cloud metadata → see `../ssrf`) → XXE-via
-stylesheet (→ see `../xxe`) → arbitrary file **write** (drop a webshell / cron / authorized_key)
→ **RCE** (php:function / Xalan java: / .NET msxsl:script / Saxon Java) → host/tenant
compromise. Always state the *highest demonstrated* rung with a minimal, scoped PoC.

> Keep payloads scoped: use `‹YOUR-HOST›` / `‹OAST-ID›` collaborator callbacks you own,
> read a benign marker file before `/etc/shadow`, and demonstrate RCE with `id`/a DNS
> ping to your own host rather than a destructive command. Mark anything that executes
> or writes as ⚑**lab-only** in client work.

## Legend of symbols

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹OAST-ID›`, `‹CMD›`).
- `▸` — a distinct technique entry in the catalog.
- `⚑` — "gotcha" / parser-or-config quirk, or **lab-only** marker for destructive PoCs.
- `★` — high-signal / frequently-works-in-the-wild.
