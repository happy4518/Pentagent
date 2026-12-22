---
name: file-upload
description: >-
  Deep reference for finding and exploiting insecure/malicious file upload in
  web apps during authorized testing. Covers every variant (webshell/RCE upload,
  client-side-only validation bypass, content-type/MIME spoof, extension-blocklist
  evasion, path traversal in filename, file overwrite, stored XSS via SVG/HTML/XML,
  polyglots, archive/zip-slip, image & media parser RCE, SSRF-via-upload, upload
  DoS), every validation layer and how to beat each (extension, MIME, magic-byte/
  signature, image re-encoding, size/name, allowlist vs blocklist, server parsing
  quirks for Apache/Nginx/IIS), a catalog of 80+ techniques, webshell & config-file
  (.htaccess/.user.ini/web.config) handler hijacks, phar deserialization, CVE-grade
  parser exploits (ImageMagick/ImageTragick, exiftool CVE-2021-22204, Ghostscript,
  ffmpeg), a copy-paste payload library (shells, bypass-filename matrix, magic bytes,
  SVG/polyglots), and impact escalation (RCE, stored XSS, SSRF, internal file read,
  DoS) with a reporting checklist. Use for upload-feature hunting, extension/MIME
  fuzzing, filter bypass, triage, and writeups on in-scope / lab / CTF targets.
---

# Malicious File Upload

> **Authorization first.** For systems you own or are explicitly authorized to test
> (signed engagement, in-scope bug bounty, deliberately vulnerable lab, CTF). Webshells
> and reverse shells in this skill are marked **lab/authorized-use** — never drop one on
> a target you are not contracted to compromise.

A file-upload bug is always the same shape: **the server stores attacker-controlled
bytes under an attacker-influenceable name/location/content-type, then something later
treats those bytes as code, markup, a path, or a parser input.** The upload itself is
rarely the vuln — the vuln is what the *server, a downstream parser, or a victim's
browser* does with the file afterwards. Mastering it is 20% crafting the file and 80%
understanding **where it lands, who serves it, with what content-type, and what parses it.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- turn an upload form into **RCE** (webshell, config-handler hijack, parser exploit),
- get a **stored XSS** out of an SVG/HTML/image/PDF upload,
- bypass a **client-side / MIME / extension / magic-byte / re-encoding** check,
- abuse an **"import from URL"** feature for **SSRF** or internal file read,
- weaponize **path traversal / overwrite / zip-slip** in the filename or an archive,
- knock a service over with a **decompression bomb / pixel flood**,
- turn a stored file into real **impact** for a report.

## The one mental model

```
FILE  →  [transport: multipart / raw body / PUT / base64 JSON / URL-fetch]
      →  [VALIDATION: client JS | extension | Content-Type | magic bytes | re-encode | AV | size]
      →  STORED  (name? dir? permissions? inside webroot? served how?)
      →  CONSUMER  (web server executes it | browser renders it | a parser opens it | archive extractor | antivirus)
```

Your job at each stage: *which checks run, in what order, and does the stored artifact
reach a consumer that gives you code/markup/path/parser control?* A `.php` blocked by an
extension blocklist is dead — unless the server also honors a `.htaccess` you upload, or
a double extension its Apache mis-parses, or a polyglot that satisfies the image check
but still executes. **Where it lands and who serves it is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Every upload-bug variant — RCE, client-only validation, MIME/extension/traversal/overwrite, stored XSS, polyglot, archive, parser-RCE, SSRF, DoS — how each works and how to detect it |
| `references/02-validation-layers-and-bypasses.md` | Every validation layer (extension, MIME, magic byte, re-encode, size/name, allowlist) and the exact bypass for each + Apache/Nginx/IIS parsing quirks |
| `references/03-techniques-catalog.md` | **The enumerated 80+ technique catalog** — the core of this skill |
| `references/04-webshell-and-rce.md` | PHP/JSP/WAR/ASPX shells, `.htaccess`/`.user.ini`/`web.config` handler hijack, polyglots, EXIF+LFI, phar deserialization, writable-webroot & Tomcat/IIS paths |
| `references/05-stored-xss-and-client.md` | SVG/HTML/XML stored XSS, filename XSS, PDF JS, content-sniffing, inline-vs-attachment, CSV injection |
| `references/06-path-and-overwrite.md` | Traversal in filename and in archive entries (zip-slip), overwrite of `authorized_keys`/cron/config, symlink archives, upload races |
| `references/07-image-media-rce.md` | ImageMagick (ImageTragick / CVE-2022-44268), Ghostscript `-dSAFER` escapes, exiftool CVE-2021-22204, ffmpeg HLS/SSRF, SVG→PDF, office XXE |
| `references/08-exploitation-and-impact.md` | Turning an upload into RCE / stored XSS / SSRF / file read / DoS + the reporting checklist |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste shells, bypass-filename matrix, magic-byte table, SVG & polyglot generators |
| `references/10-methodology-and-tools.md` | End-to-end workflow + tooling (Burp Upload Scanner, ffuf, fuzzdb/SecLists, exiftool, ImageMagick, phpggc) |

## Fast triage decision tree

1. **Where does the file go, and is it reachable?** Upload a benign marker image, then
   find its URL in the response / page / proxy history. Can you request it back? Is it
   same-origin? In a dir the web server will execute? (See `01` + `02`.)
2. **What does the server keep from my input?** Vary filename, extension, and
   `Content-Type` independently and observe which survive into the stored object's URL
   and response headers. That tells you which layer to attack (`02`).
3. **Which validation actually runs?** Blocklist or allowlist on extension? MIME trusted
   from the request? Magic bytes checked? Image **re-encoded**? Probe one layer at a
   time (`02` probing table).
4. **Pick the lightest win for the sink:**
   - Executes code (PHP/ASP/JSP) → webshell or config-handler hijack (`04`).
   - Served inline to other users → stored XSS (SVG/HTML) (`05`).
   - Passed to a converter/thumbnailer → parser RCE/SSRF/file-read (`07`).
   - Extracted from an archive, or name reflected into a path → traversal/overwrite (`06`).
   - "From URL" → SSRF (`08`).
5. **Prove the minimum, then escalate impact** (`08`) and document (`08` checklist).

## Core principles that save requests

- **The extension the *server* sees is what matters**, not what the browser or the form
  intended. Decouple filename, declared `Content-Type`, and real bytes and test each.
- **Validation order is a vulnerability.** If the file touches disk *before* an async AV
  or re-encode step, a race may let you fetch+execute it first (`06`).
- **An allowlist that re-encodes images kills most image polyglots** — pivot to SVG/XSS,
  config files, parser CVEs, or chunk-surviving payloads (`02`/`07`).
- **"It's only an image host" is not a defense** — SVG is XSS, any uploaded HTML served
  same-origin is XSS, and a converter behind the thumbnail is a parser you can attack.
- **Blind ≠ dead.** An upload that feeds an admin tool, PDF generator, or AV engine you
  never see is a blind parser-RCE/SSRF surface — route it to a collaborator (`08`).

## Impact ladder (what to aim for in a report)

`file stored` → read it back / confirm it's served → **stored XSS** (SVG/HTML inline) →
**SSRF / internal file read** (URL-fetch or parser) → **RCE** (webshell, `.htaccess`/
`web.config` handler, polyglot, phar, ImageMagick/Ghostscript/exiftool) → from RCE on the
web/app server pivot to **the host, secrets, and other tenants**. Overwrite primitives
(traversal/zip-slip over `authorized_keys`/cron/config) are their own RCE path. Always
state the *highest demonstrated* impact.

> Keep uploads scoped and reversible: use benign markers and `‹CANARY›` names first,
> point SSRF/parser callbacks at **your own** collaborator, prefer `id`/`whoami`/
> `phpinfo()` over a persistent shell to prove RCE, and delete artifacts you plant.
> Mark any real shell as lab/authorized-use.
