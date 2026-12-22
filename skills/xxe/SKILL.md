---
name: xxe
description: >-
  Deep reference for finding and exploiting XML External Entity (XXE) injection
  in web apps, APIs, and file-processing pipelines during authorized testing.
  Covers every variant (in-band/classic file read, blind out-of-band, error-based,
  XInclude, parameter-entity based, file-upload XXE, SSRF-only XXE, DoS), every
  injection surface (raw XML, SOAP/WSDL, REST with Content-Type switch, SVG,
  OOXML DOCX/XLSX/PPTX, ODF, PDF/XMP, SAML, RSS/Atom, XML-RPC, GPX/KML, plists,
  JSON→XML coercion, XPath/XSLT adjacency), a catalog of 70+ techniques, external
  DTD hosting and nested-parameter-entity exfil (HTTP/FTP/DNS), error-based and
  local-DTD-gadget exfil with no OOB channel, protocol wrappers (php://filter,
  expect://, data://, jar://, netdoc://), filter/parser-quirk bypasses
  (libxml2/Xerces/.NET/lxml/Go), impact escalation (file read, SSRF to cloud
  metadata, RCE, SAML auth bypass, DoS), payload libraries, and reporting. Use for
  XXE hunting, payload crafting, blind/OOB exfil, filter bypass, triage, and
  writeups on in-scope / lab / CTF targets.
---

# XML External Entity Injection (XXE)

XXE is the abuse of an XML parser that resolves **external entities** (or XInclude,
or external DTDs) declared in attacker-controlled XML. The bug is always the same
shape: **untrusted XML reaches a parser configured to resolve external
references**, so the parser will fetch a file (`file://`), hit a URL (`http://`,
SSRF), or expand entities until it dies (DoS) — and hand the result back to the
application, or leak it out-of-band. Mastering it is 20% payloads and 80%
understanding *which parser* is on the other end, *what it still resolves*, and
*where the resolved value surfaces* (in a response, in an error, or only on the
wire).

> **Authorization first.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Point every OOB callback at infrastructure you control, keep
> file reads to proof files (`/etc/hostname`, a canary path), and never run DoS or
> `expect://` RCE outside a lab or an explicitly permitted scope.

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find XXE in any endpoint that **accepts, parses, or imports XML** — including ones
  that look like JSON or a file upload,
- turn a parser that **doesn't echo anything back** into blind OOB or error-based
  data exfiltration,
- read local files, source, and cloud credentials; pivot to **SSRF / cloud
  metadata**; or escalate to **RCE** where a wrapper allows it,
- defeat a parser that blocks `DOCTYPE`, external entities, or `file://`,
- exploit XXE buried in **SVG / DOCX / SAML / SOAP / plist** and other XML-backed
  formats,
- escalate a bare `file:///etc/passwd` read into something that scores in a report.

## The one mental model

```
XML INPUT  →  [transport: body / upload / SAML param / SOAP / imported doc]
           →  XML PARSER   (libxml2 | Xerces/JAXP | .NET | expat/lxml | Go | MSXML)
                └ resolves?  DOCTYPE → external general entity (&x;)
                             DOCTYPE → external PARAMETER entity (%x;)
                             XInclude (<xi:include>)
                             external DTD (SYSTEM "http://…/x.dtd")
           →  the resolved bytes surface via:
                A) the HTTP RESPONSE      → in-band / classic
                B) a PARSER ERROR message → error-based
                C) only an OUTBOUND request → blind out-of-band (OOB)
                D) nothing, but it fetched a URL → SSRF-only
```

Your job at each stage: *what does this parser still resolve, and where does the
resolved value come out?* The same `file:///etc/passwd` entity is a one-line win in
case **A**, needs a crafted error path in **B**, needs a hosted DTD + parameter
entities in **C**, and is useless-but-pivotable in **D**. **The parser and the
output channel decide the technique.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Classic/in-band, blind OOB, error-based, XInclude, parameter-entity, file-upload, SSRF-only, DoS — how each works, how to detect, how it differs |
| `references/02-injection-surfaces.md` | Every place XML is parsed: raw bodies, SOAP/WSDL, REST Content-Type switch, SVG, OOXML, ODF, PDF/XMP, SAML, RSS/Atom, XML-RPC, GPX/KML, plists, JSON→XML, XPath/XSLT |
| `references/03-techniques-catalog.md` | **The enumerated 70+ technique catalog** — the core of this skill |
| `references/04-blind-oob-exfil.md` | External DTD hosting, parameter-entity nesting, HTTP/FTP/DNS exfil channels, php filter staging, two-stage DTDs |
| `references/05-restricted-and-local-dtd.md` | When DOCTYPE/external access is blocked: XInclude, local-DTD gadgets, encoding bypass, CDATA, well-formedness workarounds |
| `references/06-filter-and-defense-bypass.md` | Beating "no DOCTYPE"/entity limits/secure-processing; encoding tricks; **parser-by-parser** quirks and defaults |
| `references/07-exploitation-and-impact.md` | File read → SSRF/cloud metadata → RCE → SAML auth bypass → DoS; the impact ladder; reporting checklist |
| `references/08-payloads-and-cheatsheet.md` | Copy-paste payload library (classic, OOB DTD pair, error-based, XInclude, SVG, DOCX, php filter, local-DTD gadgets) |
| `references/09-methodology-and-tools.md` | Detection workflow, testing uploads/SOAP/SAML, tools (XXEinjector, Burp, oxml_xxe, docem), hosting DTDs on Collaborator/interactsh |

## Fast triage decision tree

1. **Is XML parsed at all?** Find the surface (`02-injection-surfaces.md`). If an
   endpoint takes JSON, try switching `Content-Type: application/xml` and sending an
   XML body — many stacks parse both. Any upload of SVG/DOCX/XLSX/PPTX/SAML is XML.
2. **Does a plain entity reflect?** Inject
   `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]>` and reference `&x;` in a
   field you can see in the response.
   - Value appears in the response → **in-band / classic** (`01` §1). Jackpot: read
     files directly.
   - Nothing reflects, but you can trigger a visible **parser error** → go
     **error-based** (`04` error section).
   - Nothing at all → prove the parser reaches out: point an entity at your
     Collaborator/interactsh host and watch for a hit → **blind OOB** (`04`).
3. **Is `DOCTYPE` / external entity blocked?** → `05-restricted-and-local-dtd.md`
   (XInclude, local-DTD gadget, encoding bypass).
4. **Which parser?** Fingerprint from error strings / stack / `Server` header
   (`06`). It tells you which wrappers (`php://filter`, `expect://`, `jar:`) and which
   bypasses are live.
5. **Pick the minimal proof** (`/etc/hostname` read or a single OOB ping) → then
   weaponize + escalate (`07`).

## Core principles that save requests

- **Reflection is a luxury.** Most real XXE is blind. Have the OOB external-DTD +
  parameter-entity pattern (`04`) ready *before* you start; don't give up when
  `&x;` doesn't echo.
- **`file://` with newlines breaks naive HTTP exfil.** `/etc/passwd` has newlines
  that many parsers reject inside a `SYSTEM` URL. Prove with `/etc/hostname` first,
  then switch to **FTP exfil** or **`php://filter` base64** for multi-line/binary
  files (`04`).
- **Parameter entities (`%`) do what general entities can't.** They can be declared
  and referenced *inside the DTD*, which is the only way to build dynamic exfil
  entities — and they often survive filters that strip `&`.
- **No echo + no OOB is still exploitable.** Error-based exfil via a nonexistent path
  works offline; the **local-DTD gadget** does it with zero outbound traffic (`05`).
- **The parser's defaults are your map.** libxml2 ≥2.9 and .NET ≥4.5.2 ship secure by
  default; Java/Xerces and older PHP/libxml do not. Fingerprint first (`06`).
- **Upload formats are XML in a trenchcoat.** SVG, DOCX, XLSX, PPTX, ODT, and SAML are
  all XML — repack `word/document.xml` or edit the SVG and the same entities fire
  (`02`).

## Impact ladder (what to aim for in a report)

```
parser resolves external entity (OOB ping)
 → arbitrary FILE READ (/etc/passwd, app source via php://filter, SSH keys)
 → read SECRETS / config / cloud creds (.env, settings, service-account JSON)
 → SSRF: internal services + port scan + CLOUD METADATA (IAM creds)
 → auth bypass (XXE in a SAML response parsed before signature check)
 → RCE (expect:// / PHP phar / jar: staging + an upload gadget)
 → DoS (billion laughs / parameter blowup) — note potential, don't fire in prod
```

Always report the **highest demonstrated** rung with a minimal, safe PoC — a single
`/etc/hostname` read plus the credential/SSRF reach you *could* get, not a live DoS or
a dump of another tenant's data.

## Legend of symbols

- `‹…›` — placeholder you replace with a real value (`‹YOUR-HOST›`, `‹CANARY›`,
  `‹FILE›`).
- `▸` — a distinct technique entry in a catalog.
- `⚑` — "gotcha" / parser-quirk note.
- `★` — high-signal / frequently-works-in-the-wild.
