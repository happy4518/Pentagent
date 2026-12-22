# Injection Points

Traversal/LFI lives anywhere a path, filename, or stream URI is built from input. Map
*every* candidate before firing payloads — the same bug hides in obvious `?file=`
params and in non-obvious locale codes, PDF generators, and archive uploads. For each
point, note whether the sink **reads** or **executes**, and what the app **prepends/
appends** (base dir, extension).

Legend: `‹…›` placeholder · `▸` injection point · `⚑` gotcha · `★` high-signal.

---

## §A — Classic file/path parameters

**▸ A1. `file` / `filename` / `path` / `page` / `document` / `doc` ★.** The archetype.
```
?page=about        ?file=report.pdf        ?path=/static/logo.png        ?doc=terms
```
Swap for a known-good value, then probe traversal. `page=` in PHP is almost always an
`include()` (execute sink); `file=`/`download=` is usually a read sink.

**▸ A2. `include` / `template` / `tpl` / `view` / `theme` / `layout` / `skin` ★.**
Template/partial selectors are routinely fed to `include`/`render` — prime LFI→RCE.
```
?template=default      ?view=../../../../etc/passwd      ?skin=‹traversal›
```

**▸ A3. `lang` / `locale` / `language` / `country` / `region` ★.** i18n loaders build
`lang/‹value›.php` or `.ini`. Attacker-controlled, often with a forced `.php` suffix
(defeat via `04`). Classic in older CMS/forum code.
```
?lang=en        ?lang=../../../../etc/passwd%00        ?locale=../../proc/self/environ
```

**▸ A4. `module` / `action` / `controller` / `cmd` / `do` / `function`.** Front-
controller dispatchers that `include "modules/$module.php"`.

**▸ A5. `config` / `conf` / `settings` / `profile` / `env`.** Config selectors that
open or include a named config — read sink to secrets, sometimes execute.

## §B — Download / export / attachment endpoints

**▸ B1. `/download?file=` / `/export?name=` / `/attachment?id=` ★.** Purpose-built file
streamers; trust in the path is common. Read sink, high impact (any readable file).

**▸ B2. `/getImage`, `/loadImage`, `/thumb`, `/avatar`, `/media`, `/assets/‹path›`.**
Image/media servers. Often validate extension → use `04` extension-defeat; many strip
`../` naively → use nested strip / encoding.

**▸ B3. Report / invoice / statement generators.** `?report=2024-Q1` maps to a file;
output may be the file itself or an embedded render (second-order via stored names).

**▸ B4. `path`/`key`/`object` in an S3-like proxy.** A server-side fetcher mapping a
"key" to a local cache path — traversal reads the local FS behind the proxy.

## §C — Loaders that parse a file (indirect sinks)

**▸ C1. Image/thumbnail libraries (ImageMagick/GD) ★.** `?img=‹path›` handed to an
image parser. Traversal to read; and if the value reaches a wrapper
(`php://filter`/`phar://`) or ImageMagick's own coders, chain further. `getimagesize()`
checks are bypassable with `wrapwrap`/polyglots (`05`).

**▸ C2. PDF generators (wkhtmltopdf, DOMPDF, TCPDF) ★.** HTML-to-PDF that resolves
`<img src=>`, `<link href=>`, or CSS `url()` — point at `file:///etc/passwd` to embed a
local file in the PDF (SSRF/LFI overlap). DOMPDF also had a `phar://`/remote-font RCE.
```html
<img src="file:///etc/passwd">        <iframe src="file:///C:/Windows/win.ini">
```

**▸ C3. Font loaders / `@font-face` / icon packs.** A `font=`/`family=` param mapped to
a file path; DOMPDF's `@font-face src:url()` was a notable RCE font-cache primitive.

**▸ C4. XML/XSLT/CSV/spreadsheet importers.** File-path attributes inside parsed docs
(overlaps `xxe`); XSLT `document()`/`unparsed-text()` reads local files.

**▸ C5. Markdown / wiki `!include`, SSI `<!--#include file="..."-->`, ERB/EJS
partials.** Server-side include directives that take a path.

## §D — Log / report / "view file" viewers

**▸ D1. Admin "view log" / "tail" features ★.** `?log=access.log` concatenated into a
logs dir — traverse out, and (crucially) these can be *poisoned* then read for RCE
(`05`). Frequently in appliances/routers/NAS admin panels.

**▸ D2. Backup / snapshot browsers.** `?backup=‹name›` streaming from a backups dir.

**▸ D3. Support/diagnostic bundle viewers.** Read arbitrary host files under the guise
of diagnostics.

## §E — Transport channels beyond query params

**▸ E1. POST body & JSON fields.** `{"file":"../../etc/passwd"}`,
`{"template":"…"}`. Same sinks, different transport; JSON escapes `\\` differently.

**▸ E2. `multipart/form-data` *filename* ★.** The `filename="..."` in a file-upload
part is often used to build the save path → **zip-slip-style write** or read. Web
servers may not strip `../` from it even when they strip it from the URL path (`04`).

**▸ E3. HTTP headers → log/sink.** `User-Agent`, `Referer`, `X-Forwarded-For` land in
logs you later include (log poisoning, `05`); `X-Original-URL`/`X-Rewrite-URL` and
`Destination:`/`X-Sendfile`/`X-Accel-Redirect` can steer file-serving paths.

**▸ E4. Cookies & path segments.** A `theme`/`lang` cookie fed to a loader; a RESTful
path segment (`/files/‹segment›`) where segment-decoding differs from query decoding.

**▸ E5. SOAP/GraphQL/RPC arguments.** Any `path`/`uri`/`resource` argument.

## §F — URL-include (RFI / SSRF overlap)

**▸ F1. `url` / `uri` / `src` / `source` / `load` / `fetch` / `proxy` / `callback` ★.**
Params that fetch a resource. If the fetched content is *executed/included* → RFI
(`06`); if merely fetched/returned → SSRF (`ssrf` skill). Both worth testing with a
callback to your own host.
```
?url=http://‹YOUR-HOST›/probe        ?src=file:///etc/passwd        ?load=\\‹YOUR-HOST›\s\x
```

**▸ F2. Webhook / avatar-from-URL / "import from link" features.** Server fetches a
URL you give → SSRF primarily; RFI if the result is interpreted.

## §G — Archive extraction (zip-slip write primitive)

**▸ G1. Upload-and-extract (zip/tar/jar/war/apk/7z) ★.** Any feature that *extracts* an
uploaded or fetched archive server-side. Craft entry names with `../` (or absolute
paths, or symlinks) so extraction writes outside the target dir — overwrite a web-root
file, cron, `.ssh/authorized_keys`, or an auto-loaded script → RCE. See `08` and
[Snyk: Zip Slip](https://security.snyk.io/research/zip-slip-vulnerability).

**▸ G2. Plugin/theme/firmware installers.** Same mechanism, higher privilege.

**▸ G3. Container/CI artifact unpackers, backup restores, document unzippers
(`.docx`/`.xlsx`/`.epub` are zips).** Often overlooked extract sinks.

---

## Probing checklist per point

1. **Confirm it's a path sink:** valid name → content; bogus name → a *file* error
   (not a generic 400). `include()` warnings leak the concatenation (base dir + suffix).
2. **Learn the template:** does the error reveal a prepended dir or appended extension?
   (`Warning: include(pages/‹you›.php)` tells you both.)
3. **Read vs execute:** does a `.php` target print or run?
4. **Transport quirks:** if the URL path is sanitized, retry the identical payload in a
   JSON field, a multipart `filename`, or a header.
5. **Map prepend/append → pick the matching bypass** in `04`.

> Next: `03-techniques-catalog.md` for the enumerated techniques, then
> `04-traversal-encoding-bypass.md` for defeating each obstacle.
