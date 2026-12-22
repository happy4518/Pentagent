# Fundamentals & Variants

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha/quirk · `★` high-signal.

> **Authorization note.** Everything here is for systems you own or are explicitly
> authorized to test. DDE/command-exec and server-side-RCE payloads execute on a real
> workstation or the target's servers when the export is opened/rendered — treat them as
> **lab/authorized-only**.

---

## What formula injection is

**Formula / CSV injection** (OWASP "CSV Injection"; MITRE **CWE-1236: Improper
Neutralization of Formula Elements in a CSV File**) is a flaw in how an application
**generates** data files, not in the spreadsheet software. The app takes untrusted input
and writes it into a cell of a CSV/TSV/XLSX export. When *any* spreadsheet engine later
opens that file, it parses a cell whose first character is a **formula trigger** as a
live formula and evaluates it — in the security and OS context of whoever opened it.

So there are two parties:
- **The vulnerable party** = the server/app that exported unneutralized data.
- **The executing party** = the spreadsheet engine on the victim's workstation (client-
  side) *or* a headless engine on the target's own servers (server-side rendering).

This split is why severity is nuanced (see below) and why the *same* stored value can be
inert in one viewer and a live callout/command in another.

---

## Trigger characters (when a cell becomes a formula)

A cell is parsed as a formula when its **first character** is one of:

| Char | Name | Notes |
|------|------|-------|
| `=` | equals | the canonical formula lead; every engine |
| `+` | plus | formula lead in Excel/Calc (`+1+1`→`2`); also used so the cell still "looks like data" |
| `-` | minus | formula lead; `-1+1`→`0`. ⚑ A lone negative number is legitimate data, so blocklists that drop `-` break real data |
| `@` | at | Excel: introduces a function/name reference (`@SUM(...)`), and lets you reach `cmd` in DDE strings; LibreOffice tolerates it |
| `TAB` (0x09) | tab | leading tab is stripped by the engine, then the *next* char is evaluated — a classic blocklist bypass |
| `CR` (0x0D) | carriage return | same idea; leading CR/LF stripped, remainder parsed |
| `LF` (0x0A) | line feed | within a quoted field, leading newline then `=` |

⚑ **Full-width / locale variants.** OWASP notes that in some locales (e.g. Japanese)
the full-width characters `＝ ＋ － ＠` (U+FF1D, U+FF0B, U+FF0D, U+FF20) are normalized to
their ASCII equivalents and trigger formula parsing — a bypass when the sanitizer only
blocks ASCII leads (`05`).

⚑ **Field separators as a second lead.** `,` `;` `\t` end a cell and start the next, and
`"` toggles quoting. If you can inject a separator you can *start a new cell* and place a
trigger char at the start of it — relevant when your value is concatenated mid-row
(`02`, `05`).

---

## The variants (what you can make the formula do)

Each is a full technique family; detailed payloads in `03`/`04`.

**▸ 1. Data exfiltration.** The formula reads other cells (often *other users'* data in
the same export) and ships them to your host via a request-issuing function
(`HYPERLINK` on click, `WEBSERVICE`, Google Sheets `IMPORT*`/`IMAGE`). Lowest-friction
real impact. Live **re-exfiltration on recalc**: the formula re-fires whenever a
dependent cell changes, streaming edits to you (Bishop Fox).

**▸ 2. DDE / command execution.** Dynamic Data Exchange lets a cell launch an external
program (`cmd`, `powershell`, `rundll32`, `MSEXCEL`, or any binary on `PATH`). This is the
RCE path on the victim's workstation — gated behind one or more trust prompts on modern
Excel/Calc.

**▸ 3. Local file read.** LibreOffice `WEBSERVICE("file:///…")` (and Excel link/`RTD`/
Power Query vectors) read a local file and can concatenate it into an outbound request —
file disclosure from the victim's or server's disk.

**▸ 4. SSRF.** Google Sheets `IMPORTXML/IMPORTDATA/IMPORTHTML/IMPORTFEED/IMPORTRANGE` and
`IMAGE` fetch attacker-named URLs server-side from **Google's** infrastructure (external
SSRF / blind request), and — crucially — in a **server-side spreadsheet renderer** these
fetch from the *target's* network (internal SSRF → cloud metadata).

**▸ 5. Hyperlink phishing.** `=HYPERLINK("http://‹evil›","Update your password")` renders
a clickable link, with full control of the display text, inside a document the victim
trusts. No prompt in most engines; needs a click. Social-engineering / credential-harvest
impact.

---

## Engines & their differences (this decides everything)

**Microsoft Excel (Windows/Mac)** — the highest-value target because of **DDE**.
- Formula leads `= + - @`. Supports `HYPERLINK`. `WEBSERVICE`/`FILTERXML` existed
  (Excel 2013+) but Microsoft has restricted/removed web-callout behavior in modern builds.
- **DDE** can launch programs (`=cmd|'/c calc'!A1`). ⚑ Disabled by default since the 2017
  DDE advisory; requires "Dynamic Data Exchange Server Launch" enabled, or an old build,
  or social engineering through the prompts. Alternate DDE service `MSEXCEL` yields a
  friendlier dialog.
- **Protected View** opens internet-downloaded files read-only; the user must click
  "Enable Editing", then "Enable Content" for DDE — multiple clicks. `HYPERLINK` still
  works after enabling editing; a click fires the request.
- **Power Query / RTD** are additional (older) remote-DDE delivery vectors (Mimecast
  research): a small file pulls the real DDE payload from a remote source.

**LibreOffice / OpenOffice Calc** — the best target for **local file read + SSRF without
Windows**.
- Formula leads `= + - @`. `HYPERLINK` works.
- **`WEBSERVICE("http://…")`** performs an HTTP GET (exfil/SSRF) and
  **`WEBSERVICE("file:///etc/passwd")`** reads a local file (then wrap in another
  `WEBSERVICE`/`ENCODEURL` to exfiltrate). ⚑ Prompts to allow external/updated links, but
  the "update links" dialog is easy to click through.
- **`DDE("service";"topic";"item")`** function form; `com.sun.star`/Basic macro surface
  exists but needs macro-security relaxation.

**Google Sheets** — cloud; the home of **IMPORT\*/IMAGE SSRF + exfil**.
- Formula leads `= + - @`. No DDE/local-file/`WEBSERVICE`.
- **`IMPORTXML/IMPORTDATA/IMPORTHTML/IMPORTFEED/IMPORTRANGE`** and **`IMAGE`** fetch URLs
  from Google's servers — external SSRF + data exfil (append cell data to the URL). ⚑
  Google shows an "Allow access"/external-data warning the first time a formula contacts
  an external resource; once authorized it recalcs (and re-exfils) silently.
- ⚑ Google's **Forms** response pipeline auto-prefixes `'` to formula-leading answers; but
  **CSV import** into a sheet bypasses that path — import a crafted CSV and the formulas
  are live (Bishop Fox / NotSoSecure).

**Apple Numbers (macOS/iOS)** — opens CSV; formula leads `= + - @`; supports `HYPERLINK`.
No DDE and no `WEBSERVICE`/`IMPORT*`; it prompts before fetching remote content for
functions that do. Lower impact ceiling — mostly phishing/`HYPERLINK` and local formula
mischief; include it for completeness and because many victims open CSVs here.

**Headless / server-side engines** (LibreOffice `--headhless`, Excel automation,
Aspose/EPPlus/PhpSpreadsheet-with-calc, Google Sheets API, conversion/preview microservices)
— if the target **re-opens and evaluates** your uploaded/stored data to render a preview,
thumbnail, or PDF, the formula runs on **their** box with **no human and no prompt** →
SSRF to internal/cloud-metadata and, via DDE/macros, RCE (`06`).

---

## Why severity is nuanced (the click-through prompts)

This is the honest framing triagers expect, and the reason some programs rate CSV
injection low/informational while others pay well:

- **Requires a victim to open the file** (client-side). You usually cannot force this; it
  depends on a human downloading and opening an export in a capable engine.
- **Requires clicking through warnings** for the high-impact variants. Modern Excel shows
  Protected View + "enable content", and DDE shows explicit "start application?" prompts;
  Google Sheets prompts before external fetches; LibreOffice prompts before updating
  links. Microsoft's stated position is that DDE exploitation needs the victim to be
  **socially engineered through multiple prompts**.
- **Engine-dependent.** The payload that is devastating in LibreOffice may be inert in a
  patched Excel or in Numbers.

What **raises** severity (lead with these): the field lands in an **admin/finance**
export (privileged viewer); exfiltration fires with **one click or none** (`HYPERLINK`,
`IMAGE`, recalc); the export is opened by a **server-side** engine (no victim/prompt at
all); or the program explicitly accepts CSV injection in scope. See `06` for the full
severity rubric and reporting language.
