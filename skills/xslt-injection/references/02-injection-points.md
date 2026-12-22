# Injection Points & Surfaces

Where attacker input reaches XSLT execution, how to recognize each, and how to confirm
it. XSLT-SSI is under-tested because the surface is indirect — the vulnerable input is
often a *file*, a *template*, or an XML *node*, not an obvious `?q=` parameter.

---

## The three root causes (recap from `01`)

1. **You control the stylesheet** (strongest — arbitrary XSL).
2. **You control the source XML** that a fixed, trusted stylesheet reads (you smuggle
   XSL/XPath through data the stylesheet trusts).
3. **Your input is concatenated into stylesheet text** server-side (classic injection;
   break out of the surrounding XML/attribute like any template injection).

---

## §A — User-supplied / user-referenced stylesheet

The app accepts the stylesheet itself. Full `xsl:*` control ⇒ go straight to
fingerprint → capability → impact.

**▸ Report / document designers & "custom templates."** BI tools, invoice/label/PDF
generators, "export to HTML/CSV via your own XSL" features. The template *is* a
stylesheet; paste `system-property('xsl:vendor')` into any output field.

**▸ File-upload of `.xsl`/`.xslt`.** Themeing engines, XML→HTML renderers, data-import
mappers that accept an uploaded transform. (Cross-ref `../file-upload` for getting the
file served/processed.)

**▸ URL-referenced stylesheet.** A SOAP/REST client, feed reader, or sitemap/RSS
renderer fetches a stylesheet from a URL in the request (`?xsl=`, a WSDL, an
`<?xml-stylesheet href=…?>` PI it honors). Host your malicious `.xsl` on `‹YOUR-HOST›`.

**▸ `xsl:import`/`xsl:include` href you influence.** Even if the *main* stylesheet is
fixed, an attacker-controlled import/include URL pulls in your XSL.

**Confirm:** submit a stylesheet whose only job is
`<xsl:value-of select="concat(system-property('xsl:vendor'),'|',system-property('xsl:version'))"/>`
and read it back from the output.

---

## §B — User-controlled source XML steering a trusted stylesheet

The stylesheet is fixed and not directly editable, but it processes attacker XML. You
do **not** get arbitrary XSL — you exploit how the stylesheet *handles* your nodes.

**▸ `xsl:copy-of` / `copy` of attacker nodes.** If the stylesheet copies your XML
subtree into the output (common in "pass-through" transforms), you can inject output
markup (stored XSS in generated HTML — cross-ref `../xss`) and sometimes active content.

**▸ `disable-output-escaping="yes"`.** Any `value-of`/`text` with d-o-e emits your data
raw → markup/script injection into the HTML result.

**▸ Dynamic XPath over attacker data.** The stylesheet evaluates a value *you* supply as
an XPath/XSLT expression:
```xml
<xsl:evaluate xpath="$userExpr"/>          <!-- XSLT 3.0 (Saxon) -->
<xsl:value-of select="saxon:evaluate($userExpr)"/>   <!-- Saxon PE/EE -->
<xsl:value-of select="dyn:evaluate($userExpr)"/>     <!-- EXSLT (libxslt) -->
```
If `$userExpr` is attacker-controlled, you own an XPath/XSLT evaluation context — this
is the bridge from "source XML control" to full technique catalog. Probe by supplying
`system-property('xsl:vendor')` as the expression.

**▸ Attacker XML + `document($self)`-style self-reference.** Stylesheets that re-read
their own input document can be steered via crafted nodes/attributes that select into
dangerous functions.

**Confirm:** put a node whose value is a benign evaluated expression and see whether it
is *computed* (injection) vs *printed literally* (safe).

---

## §C — Input concatenated into stylesheet text (reflected XSLT injection)

Server code string-builds a stylesheet: `"<xsl:value-of select='"+userdata+"'/>"` or
templates user data into an XSL attribute/element. Treat like template injection —
break out of the current XML context.

**▸ XPath string-literal breakout.** Your input lands inside a `select="'…HERE…'"`:
```
'] | //* ['            →  escape the string, inject an expression
', system-property('xsl:vendor'), '
```

**▸ Attribute-value-template breakout `{…}`.** Input inside an attribute that the
stylesheet emits; `{expr}` is evaluated (AVT). `{system-property('xsl:vendor')}`.

**▸ Element/tag breakout.** Input between elements; close the current element and open an
`xsl:*` instruction (needs `<`/`>` to survive):
```xml
</xsl:value-of><xsl:value-of select="document('/etc/passwd')"/>
```

**Confirm:** inject `']|['` or `{1+1}` style probes and watch for parse errors (you are
in an expression) vs literal output (you are in text, need `<` to break out).

---

## §D — Transform parameters (`xsl:param`)

The caller passes named parameters into the transform (`transformer.setParameter`,
`$proc->setParameter`, `<xsl:with-param>`). If a param value is later used in a sink
(`document($p)`, `unparsed-text($p)`, an AVT, or an `evaluate`) and you control it, you
inject without touching the stylesheet body.

**▸ Param → `document()`/`doc()` sink** ⇒ file read / SSRF through a parameter.
**▸ Param → `evaluate()` sink** ⇒ full expression injection.
**▸ Param reflected into output** ⇒ output-markup injection (XSS in generated HTML).

---

## §E — XML surfaces that ride into an XSLT pipeline

XSLT frequently sits *downstream* of an XML parser, so XML-injection surfaces reach it.
Cross-reference `../xxe` — a stylesheet or its source doc is parsed as XML first, so
**XXE in the DTD is available in addition to XSLT tricks** (see `05` / `03` §B6/§C4).

- **SOAP / WSDL** request bodies rendered via XSLT.
- **RSS/Atom/sitemap** feeds transformed to HTML.
- **SVG** (an XML dialect) processed/normalized via XSLT.
- **Office OpenXML / ODF** pipelines (DOCX/XLSX internally use XML + transforms).
- **Config/report XML** uploaded then transformed to a dashboard.
- **XML-RPC**, GPX/KML, plists that a server renders.

---

## Recognizing XSLT-SSI in traffic (what to grep for)

- Request/response Content-Types: `text/xsl`, `application/xslt+xml`, `text/xml`.
- Parameters/fields named `xsl`, `xslt`, `stylesheet`, `template`, `transform`,
  `style`, `theme`, `report`, `format`, `skin`.
- Output that is clearly XML→HTML transformed (tables/lists generated from data).
- Error strings: `xsltParseStylesheet`, `XSLTProcessor`, `TransformerFactory`,
  `TransformerException`, `net.sf.saxon`, `Saxon-`, `System.Xml.Xsl`, `MSXML`,
  `compilation error`, `Undefined namespace prefix`, `XPTY`/`XPST`/`XTDE` (Saxon codes),
  `runtime error: element … `.

> **Confirmation payload (context-agnostic, benign):** get
> `system-property('xsl:vendor')` + `system-property('xsl:version')` to appear in the
> output. If they do, you have XSLT execution — proceed to `04`/`03`.
