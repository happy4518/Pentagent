---
name: lfi-path-traversal
description: >-
  Deep reference for finding and exploiting Path Traversal and Local/Remote File
  Inclusion (LFI/RFI) in web apps and APIs during authorized testing. Covers every
  variant (directory/path traversal, arbitrary file read, source disclosure, LFI,
  RFI, LFI→RCE, second-order, archive-extraction/zip-slip), every injection point
  (file/path/template/include/download params, image/pdf/font/avatar loaders,
  locale/language/theme params, log/report viewers, SSRF-overlapping url-include),
  a catalog of 65+ techniques, traversal + encoding + filter-strip bypasses
  (../, ..\, %2e/%2f, double-encode, overlong UTF-8 %c0%ae, 16-bit unicode, null
  byte %00, path truncation, nested ....// and ..././, absolute paths, forced-base
  prefix, non-recursive strip, Windows 8.3/trailing-dot/::$DATA), the full PHP
  wrapper arsenal (php://filter base64 + convert-chains, php://input, data://,
  expect://, zip://, phar:// deserialization, compress.*, glob://), LFI→RCE
  (filter-chain-to-RCE / CVE-2024-2961 iconv glibc, log poisoning, /proc/self/environ
  + /proc/self/fd, PHP session poisoning, PHP_SESSION_UPLOAD_PROGRESS, phpinfo race),
  blind file read via error-based filter-chain oracle (wrapwrap/lightyear), RFI +
  remote wrappers + SMB/UNC, interesting Linux/Windows target files, payload
  libraries, and tooling (ffuf, Burp, LFISuite, SecLists, php_filter_chain_generator).
  Use for traversal/LFI/RFI hunting, payload crafting, filter bypass, LFI-to-RCE,
  blind extraction, triage, and writeups on in-scope / lab / CTF targets.
---

# Path Traversal & Local/Remote File Inclusion (LFI/RFI)

Path traversal and file inclusion are the same root bug seen through two lenses:
**untrusted input reaches a filesystem/stream API (open/read/`include`) as part of a
path, without being confined to an intended directory or set of files.** Traversal
*reads* a file outside the base dir; inclusion *executes* whatever the path resolves
to. The dividing line between "read a secret" and "remote code execution" is often a
single `include()` vs `readfile()`, or a reachable PHP wrapper. Mastering this class is
20% `../../../etc/passwd` and 80% understanding **how the target normalizes, decodes,
and consumes the path, and which stream wrappers the runtime exposes.**

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- read an arbitrary file / disclose source code via a path or filename parameter,
- turn a blocked `../` into a working traversal through **encoding or strip bypass**,
- defeat a **base-folder prefix**, a **forced extension**, or a **null-byte**-era filter,
- read files via **PHP wrappers** (`php://filter` base64, convert chains),
- escalate **LFI → RCE** (filter-chain/CVE-2024-2961, log poisoning, session, `/proc`, phar),
- include a **remote** payload (RFI) or abuse a **url-include** that doubles as SSRF,
- read a file **blind** (no reflection) via the error-based filter-chain oracle,
- exploit **archive extraction** (zip-slip) or a language/framework-specific variant.

## The one mental model

```
INPUT  →  [transport: URL param / path segment / POST / JSON / header / cookie / filename]
       →  [decode + normalize: URL-decode (maybe twice), unicode, strip ../, add prefix/suffix]
       →  PATH / STREAM URI  (filesystem path | php:// | data:// | http:// | phar:// | zip://)
       →  SINK  (readfile/fopen/file_get_contents  →  READ   |   include/require → EXECUTE)
```

At each stage ask: *what decoding/normalization runs, in what order, and does the sink
read or execute?* A payload that a web server rejects in the URL path may sail through
in a `multipart/form-data` filename; a value stripped once (`../`) survives if you
pre-double it (`....//`); a read-only sink becomes RCE the moment a `php://filter`
convert-chain or a poisonable log is in reach. **Decoding order and the sink's verb are
everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-types-and-variants.md` | Traversal vs LFI vs RFI vs LFI→RCE vs source disclosure vs second-order; null-byte-era vs modern; read-sink vs execute-sink |
| `references/02-injection-points.md` | Every parameter/sink class that takes a path: file/download/template/locale/image/pdf/font loaders, log viewers, archive extraction, url-include |
| `references/03-techniques-catalog.md` | **The enumerated 65+ technique catalog** — the core of this skill |
| `references/04-traversal-encoding-bypass.md` | `../`/`..\`, URL/double/overlong/16-bit encoding, null byte, truncation, nested strip, Windows quirks, prefix/extension defeat |
| `references/05-php-wrappers-and-lfi-to-rce.md` | `php://filter` (base64 + convert chains), filter-chain→RCE / CVE-2024-2961, `php://input`, `data://`, `expect://`, `zip://`, `phar://`, log poisoning, `/proc`, session poisoning, phpinfo race |
| `references/06-rfi-and-remote-wrappers.md` | `allow_url_include`, `http(s)`/`ftp`/`data` wrappers, SMB/UNC on Windows, `ssh2://`, when RFI is actually possible |
| `references/07-interesting-files.md` | Linux + Windows target-file catalog (creds, keys, configs, cloud/env, source, logs) with why each matters |
| `references/08-exploitation-and-impact.md` | Secret/source read → RCE paths, SSRF-via-wrappers, blind oracle, impact ladder, reporting checklist |
| `references/09-payloads-and-cheatsheet.md` | Copy-paste payload library (traversal, encodings, wrappers, wordlist one-liners) |
| `references/10-methodology-and-tools.md` | End-to-end workflow + tooling (ffuf, Burp, LFISuite, wordlists, `php_filter_chain_generator`, oracle/lightyear) |

## Fast triage decision tree

1. **Does the parameter touch the filesystem?** Send a benign marker that names a file
   you know exists (`?file=` the app's own CSS/JS, or an image id). If swapping it
   changes the body and a bogus value yields a *file-not-found* / `fopen` /
   `include()` warning → filesystem sink confirmed.
2. **Can I leave the base directory?** Try `../` (and `..\` for Windows) climbing to a
   canonical oracle: `/etc/passwd` (Linux) or `C:\Windows\win.ini` (Windows). No
   change? → the input is probably used as *relative*; try an **absolute path**
   (`/etc/passwd`) and the wrappers.
3. **What's the sink's verb — read or execute?**
   - Content comes back verbatim → **read / source disclosure** (reach for
     `php://filter` to base64 non-text source, see `05`).
   - The file is *interpreted* (`.php` gets executed, templates render) → **inclusion**;
     an execute-sink is a direct **RCE** runway (`05` §LFI→RCE).
   - Nothing comes back but behaviour/time differs → **blind**; use the error-based
     filter-chain oracle (`05`/`08`).
4. **What got filtered?** Probe one obstacle at a time (strip of `../`, forced prefix,
   forced extension, allowed schemes). Map it to a bypass in `04`.
5. **Pick the minimal bypass** → prove the read → then escalate to RCE/impact (`08`).

## Core principles that save requests

- **Read the raw bytes, not the rendered page.** A traversal that returns binary or
  base64 (via `php://filter`) looks like garbage in a browser but is a clean file read.
- **Decode-order is the whole game.** If a WAF/web server decodes once and the app
  decodes again, **double-encode** (`%252e`). If the app strips `../` *once* and
  non-recursively, **pre-nest** it (`....//`). (`04`)
- **Forced extension ≠ dead.** Null byte (legacy), path truncation, a wrapper that
  terminates the path, or a `?`/`#` cut can all shed an appended `.php`/`.jpg`. (`04`)
- **Read sink? Think `php://filter`.** It base64-encodes source so `<?php ...` is
  returned instead of executed — the standard way to steal `config.php`, and the
  launch pad for filter-chain-to-RCE. (`05`)
- **LFI is RCE in waiting.** Logs, `/proc/self/environ`, session files, uploads,
  `data://`/`expect://`, phar deserialization, or a filter chain each convert a read
  into code execution. Enumerate which are reachable. (`05`)
- **Blind ≠ unexploitable.** The error-based filter-chain oracle extracts file
  contents with zero reflection (`08`); route it through your own tooling.
- **url-include is two bugs.** A param that fetches remote URLs may be RFI *and* SSRF —
  report the stronger one and cross-check the `ssrf` skill.

## Impact ladder (what to aim for in a report)

`../../../etc/passwd` read → disclose **app source / secrets** (DB creds, API keys,
`APP_KEY`, cloud tokens via env) → read **private keys / session stores / `/proc`** →
**RCE** (filter-chain/CVE-2024-2961, log/session poisoning, phar, `data://`/`expect://`,
RFI) → **lateral movement / full host compromise** (read other users' data, pivot with
leaked creds, persistence). On Windows, aim for `web.config`, source, and NTLM-hash
theft via UNC. Always report the **highest demonstrated** rung with a minimal, scoped PoC.

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test (signed engagement, in-scope bug-bounty program, deliberately
> vulnerable lab, CTF). Active probing of a target you are not authorized to test is
> out of bounds. Keep file reads to non-destructive proof (`/etc/hostname`,
> `win.ini`, the app's own source), use your own infrastructure for RFI/OOB callbacks,
> never exfiltrate other users' real data beyond a single scoped proof, and respect
> program rate limits and out-of-scope lists.
