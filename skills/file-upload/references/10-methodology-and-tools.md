# Methodology & Tooling

A repeatable end-to-end workflow for hunting file-upload bugs, plus the tools that make
each step fast. Works for a single form or a wide bug-bounty scope.

Legend: `‹…›` placeholder · `⚑` quirk · `★` high-signal.

---

## End-to-end workflow

### 1. Find every upload surface
- Proxy everything through **Burp** (or Caido/ZAP). Browse logged-in and logged-out; let
  history build.
- Enumerate upload entry points beyond the obvious form: avatar/profile photo, document/
  attachment, import (CSV/XML/vCard/ICS), "from URL" fetchers, logo/theme/branding,
  signature images, bulk import, API `multipart` endpoints, GraphQL file uploads, chunked/
  resumable uploaders (tus, S3 multipart), and direct-to-storage presigned PUTs.
- Check for **PUT/WebDAV**: `OPTIONS` each dir, look for `PUT`/`MOVE`/`PROPFIND` in `Allow`.
- Note the **transport**: `multipart/form-data`, raw body, base64-in-JSON, XML, or a URL
  parameter. Each has its own tamper points.

### 2. Map what the server keeps
For each upload, vary **filename / extension / Content-Type / first-bytes / body**
independently (`02` probe table) and record:
- the **stored URL** (is it returned? guessable? same-origin? in a served dir?),
- the **response headers** on fetch-back (`Content-Type`, `Content-Disposition`,
  `X-Content-Type-Options`),
- whether the name is **kept or randomized**, and whether the dir **executes** code.

### 3. Identify the validation layers (one at a time)
Blocklist vs allowlist on extension? MIME trusted from request? Magic bytes/`finfo`
checked? Image **re-encoded**? Size/pixel/name limits? AV? → `02` tells you the bypass for
whichever is running. Don't burn full payloads guessing — flip one knob per request.

### 4. Pick the exploit for the sink
- Dir executes → webshell / config hijack (`04`).
- Served inline same-origin → stored XSS (SVG/HTML) (`05`).
- Parsed/converted/thumbnailed → parser RCE/SSRF/read (`07`).
- Extracted / name→path → traversal, overwrite, zip-slip (`06`).
- "From URL" → SSRF (`08`).

### 5. Prove minimally, then escalate
`7*7`/`phpinfo()`/`id`, `alert(document.domain)`, a collaborator hit, leaked bytes, or a
`‹CANARY›` write outside the root — then climb the impact ladder (`08`).

### 6. Document
Raw request, stored URL, proof response, layer bypassed, highest impact, remediation
(`08` checklist).

---

## Tools

### Proxies / manual
- **Burp Suite** — Repeater (tamper multipart by hand), Intruder (fuzz extension/MIME/
  magic), **Collaborator** (blind parser-RCE/SSRF/XXE OAST), match/replace. The go-to.
- **Burp Upload Scanner** extension ★ — purpose-built: fuzzes extensions, content-types,
  magic bytes, builds polyglots/EICAR/SVG/XXE/ImageTragick/`.htaccess`/zip payloads and
  checks for stored XSS, SSRF, XXE, RCE. Start here on any upload form.
- **Caido** / **ZAP** — alternatives; ZAP has an upload fuzzer.

### Crafting files
- **exiftool** — embed EXIF/metadata payloads; also the CVE-2021-22204 target (`07`).
- **ImageMagick / GraphicsMagick** (`convert`, `identify`) — build MVG/MSL, test
  ImageTragick/CVE-2022-44268 locally.
- **Ghostscript** (`gs`) — test `-dSAFER` payloads locally.
- **phpggc** ★ — generate phar/deserialization gadget chains (`--phar`) for `04` §3.
- **fcrackzip / python zipfile / tar** — craft zip-slip and symlink archives (`06`).
- PayloadsAllTheThings generators: `createPNGwithPLTE.php`, `createBulletproofJPG.py`,
  `createGIFwithGlobalColorTable.php`; `gen_xbin_avi.py` for ffmpeg (`07`/`09`).

### Fuzzing extensions / content-types
- **ffuf / wfuzz / Intruder** over the bypass-filename matrix (`09`) and MIME list.
- Wordlists: **SecLists** (`Discovery/Web-Content/`, `Fuzzing/`), **fuzzdb**
  (`attack/file-upload/`), and the HackTricks/PayloadsAllTheThings extension lists.
```bash
# ffuf example: fuzz the extension on a PUT-able dir (authorized only)
ffuf -w exts.txt:EXT -u https://‹target›/uploads/shell.EXT -X PUT \
     -H 'Content-Type: application/octet-stream' -d '<?php echo 7*7; ?>' -mc 200,201,204
```

### Discovery / recon (wide scope)
- `katana`/`hakrawler`/`gospider` (crawl for forms), `gau`/`waybackurls` (historical
  upload endpoints), `arjun`/`x8` (find hidden file params), `nuclei` (templated checks
  for known upload CVEs and exposed webshells).
- Grep JS for `multipart`, `FormData`, `presigned`, `upload`, S3/GCS SDK calls to find
  direct-to-storage flows and their validation (or lack of it).

### Blind / OOB
- **Burp Collaborator** / **interactsh** / **XSS Hunter** — catch parser SSRF/RCE, XXE,
  and blind stored XSS from uploads that feed admin/worker surfaces (`07`/`08`).

---

## Scaling across a wide scope

```
find upload surfaces (crawl + JS review + OPTIONS for PUT)
  → for each: probe layers (ext/MIME/magic/re-encode) with one-knob requests
  → bucket by sink (executes / served-inline / parsed / extracted / url-fetch)
  → Burp Upload Scanner pass on each form (+ Collaborator for blind)
  → manual exploit on promising buckets (04/05/06/07)
  → escalate + document (08)
```
**Blind everywhere:** plant a collaborator-laced SVG/ImageMagick/XXE payload and a
blind-XSS filename on every upload path and let it marinate — admin/worker consumers fire
later.

---

## Key gotchas

- ⚑ A grep/scanner "stored my .php" ≠ exploitable. You must show it **reached a consumer**
  (executed, rendered, parsed, extracted, fetched).
- ⚑ Re-encoding defeats most polyglots — pivot to config files, SVG, or the re-encoder's
  own CVEs (`07`).
- ⚑ Same file, different impact: an SVG is XSS *and* XXE *and* SSRF; a docx is XXE; a URL
  fetch is SSRF — test all angles before moving on.
- ⚑ Async processing means **blind** — give it minutes and watch your collaborator.
- ⚑ Separate sandboxed `usercontent` origin neutralizes upload XSS against the session;
  note it as the control and pivot server-side.

> Stay inside the authorized scope, respect rate limits and out-of-scope lists, keep DoS
> PoCs low-rate and off shared infra, point every callback at your own collaborator, and
> delete the files you plant. A scanner hit is a lead, not a report.
