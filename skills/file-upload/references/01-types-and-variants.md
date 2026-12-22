# Types & Variants

Every distinct *shape* of file-upload bug, how it works, how to detect it, and how it
differs from its neighbours. Pick the variant that matches what the server does with the
file, then jump to the catalog (`03`) and the deep-dive reference for that class.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha/quirk · `★` high-signal.

---

## 1. Remote code execution via uploaded code (webshell)

**What:** You upload a file the web server will **execute** as server-side code (PHP,
ASP/ASPX, JSP, CGI/Perl, etc.) because it lands in an executable directory with an
extension/handler the server runs.
**Detect:** Upload a harmless script that prints a constant (`<?php echo 7*7; ?>`),
request its stored URL, and look for `49`. If you get the source back verbatim or a
download, the dir isn't executing that type (pivot to `02`/`04`).
**Differs from:** everything else here is non-RCE unless it chains into code execution.
This is the jackpot. Full detail: `04-webshell-and-rce.md`.

## 2. Client-side-only validation

**What:** All validation is JavaScript in the page (extension/size/dimension checks
before the POST). The server trusts whatever arrives.
**Detect:** Intercept the upload in Burp and change the filename/content *after* the JS
ran, or replay the raw multipart request with a `.php` body. If it stores, the checks
were cosmetic.
**⚑** Also look for checks done only on the *original* `filename` while a second field
(`filename*`, a JSON `name`, an S3 key) actually decides storage.

## 3. Content-Type / MIME spoofing

**What:** The server trusts the `Content-Type` of the multipart part (or the top-level
request) to decide if the file is an allowed type.
**Detect:** Upload a `.php` but set the part header to `Content-Type: image/jpeg`. If a
blocklist on MIME is the only gate, it passes. Conversely some servers require a
*correct* image MIME — spoof that onto your script. Detail: `02` §MIME.

## 4. Extension bypass (blocklist evasion)

**What:** A blocklist of dangerous extensions is incomplete or beatable by case,
alternate extensions, double extensions, null bytes, trailing characters, encoding, or
parser quirks.
**Detect:** Enumerate `.php .php3 .php4 .php5 .php7 .pht .phtml .phar .phps .pgif .inc`
and friends (`02`/`09`); try `shell.pHp`, `shell.php.jpg`, `shell.php%00.jpg`,
`shell.php.`, `shell.php::$DATA`. Watch which one both stores *and* executes.
**Differs from #3:** this attacks the *name*, not the declared type. Detail: `02` §Extension.

## 5. Path traversal in filename

**What:** The server builds the save path from the client filename without sanitizing
`../`, letting you write **outside the upload directory** (into the webroot, a config
dir, another user's folder).
**Detect:** `filename="../../shell.php"`, `..%2f..%2fshell.php`, absolute
`/var/www/html/shell.php`. Find where it landed by requesting likely paths. Detail: `06`.

## 6. File overwrite

**What:** Traversal/absolute path (or a predictable key) lets you **overwrite an existing
file** — a config, a cron entry, `~/.ssh/authorized_keys`, a served JS/HTML asset, or
another user's upload.
**Detect:** Upload with the name/path of a known file and check for behaviour change.
High-value overwrite targets and the RCE paths they give: `06`.

## 7. Stored XSS via upload (SVG / HTML / XML)

**What:** The app serves an uploaded **SVG**, **HTML/XHTML**, or XML file **inline** and
**same-origin** with an HTML-ish content-type, so its embedded script runs in the app's
origin.
**Detect:** Upload an SVG with `onload=alert(document.domain)`, open its URL, check the
`Content-Type` and `Content-Disposition`. `image/svg+xml` served inline = XSS. A
filename reflected unencoded into a listing page is also XSS. Detail: `05`.

## 8. Polyglot files

**What:** One file that is **simultaneously valid** as two formats — e.g. a GIF/JPEG that
also parses as PHP, or a JPEG that is also a valid PHAR. Satisfies a content/magic-byte
check while still being executable/parseable as the dangerous type.
**Detect:** Content check passes (`getimagesize`/`finfo` says image) but the file still
executes/deserializes when reached as code. Generators: `09`. phar-in-jpeg: `04`.

## 9. Archive upload — zip-slip & friends

**What:** The app **extracts** an uploaded `.zip/.tar/.jar/.war/.apk/.7z`. A crafted
entry name with `../` writes outside the extract root (**zip-slip**); a **symlink**
entry plus a follow-up entry writes through the link; a nested/huge archive is a DoS.
**Detect:** Upload an archive containing an entry named `../../../../tmp/zs_‹CANARY›`
and look for it outside the target dir. Detail: `06`. DoS angle: `08`.

## 10. Image / media parser RCE

**What:** The server runs your file through an image/media library or converter
(ImageMagick, GraphicsMagick, Ghostscript, exiftool, ffmpeg, libraw) whose parser has a
code-exec, file-read, or SSRF flaw.
**Detect:** Thumbnailing, format conversion, EXIF display, PDF/preview generation, or
"optimize image" features. Upload a format-specific exploit (MVG/MSL, crafted PNG,
DjVu+ANT, HLS AVI) and watch for a collaborator hit or a delayed response. Detail: `07`.

## 11. SSRF via upload ("import from URL")

**What:** The feature fetches a file from a **user-supplied URL** ("upload by URL",
avatar-from-link, webhook/import), or a parser (SVG/ImageMagick/ffmpeg/XXE) dereferences
a URL inside the file. The server-side fetch is SSRF.
**Detect:** Give it `http://‹COLLAB›/`, then internal targets (`http://169.254.169.254/`,
`http://localhost:‹port›/`). Also SVG `<image href="http://…">`, ImageMagick `url()`,
ffmpeg HLS. Detail: `07`/`08`.

## 12. Denial of service via upload

**What:** A small upload consumes huge resources on processing: **decompression bomb**
(nested/ratio zip, PNG zlib bomb), **pixel flood** (tiny file declaring enormous
dimensions → the resizer allocates gigapixels), **billion-laughs** XML in SVG/office,
or AV/parser hangs.
**Detect:** A thumbnailer/extractor/validator that chews CPU/RAM on a crafted file.
Measure response time / error. **Keep these low-rate and off shared infra** — demo the
mechanism, don't sustain an outage. Detail: `08`.

---

## How the variants chain

- **Extension/MIME bypass → webshell** is the classic RCE line (`04`).
- **Config-file upload** (`.htaccess`/`.user.ini`/`web.config`) *re-enables* execution of
  an otherwise-inert extension — an extension-bypass multiplier (`04`).
- **EXIF/polyglot image + LFI** = store benign-looking image, trigger via a separate file
  inclusion bug → RCE without the upload dir executing anything (`04`/`07`).
- **Traversal/zip-slip → overwrite** of a served/executed/trusted file = RCE or defacement
  (`06`).
- **SVG** is a multi-tool: stored XSS, XXE, and SSRF in one format (`05`/`07`).
- **URL-fetch upload** is SSRF first, then often internal file read or metadata theft (`08`).

> ⚑ Always separate *"the file was stored"* from *"the file is dangerous"*. Many programs
> treat a bare "I uploaded a .php" as informational. You need the stored file to reach a
> consumer (executed, served inline, parsed, extracted) — that reach is the finding.
