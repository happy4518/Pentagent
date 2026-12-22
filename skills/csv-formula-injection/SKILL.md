---
name: csv-formula-injection
description: >-
  Deep reference for finding and exploiting CSV / Formula Injection (a.k.a.
  spreadsheet formula injection, CWE-1236) during authorized testing. Covers
  every variant (data exfiltration, DDE/command execution, local-file read,
  SSRF via Google Sheets import functions, hyperlink phishing, server-side
  spreadsheet injection to RCE), every injection point (any user-controlled
  field later exported to CSV/XLSX/TSV, second-order stored-then-exported,
  import round-trips), every engine (Excel, LibreOffice/OpenOffice Calc, Google
  Sheets, Apple Numbers), a catalog of 60+ techniques, naive-neutralization /
  sanitizer bypass, realistic (nuanced) severity framing because exploitation
  needs a victim to open the file and click through warnings, a payload
  library, and a detection + tooling methodology. Use for CSV/formula-injection
  hunting on export features, payload crafting, sanitizer-bypass, triage, and
  writeups on in-scope / lab / CTF targets. AUTHORIZED testing only — DDE and
  command-exec payloads run on the victim's workstation when they open the
  export; keep them lab/authorized-only.
---

# CSV / Formula Injection

Formula injection is the execution of an attacker-controlled **spreadsheet formula** in
the context of a user who opens an exported data file. The bug is always the same
shape: **untrusted input is written verbatim into a CSV/TSV/XLSX cell, and when a
spreadsheet engine opens that file it interprets a cell beginning with a trigger
character (`= + - @` TAB CR) as a formula instead of text.** The server that generates
the export is vulnerable; the code that *executes* is the victim's spreadsheet client
(Excel, LibreOffice Calc, Google Sheets, Numbers) — or, for server-side rendering, a
headless spreadsheet engine on the target's own infrastructure.

Mastering it is 20% payloads and 80% understanding *which engine opens the file, what
that engine will auto-run vs. prompt for, and whether a victim or a server triggers it.*

## When to use this skill

Reach for it when you are testing an authorized target and you need to:
- find formula injection in any **CSV/XLSX/TSV export** of user-supplied data,
- turn a benign `=1+1` proof into **data exfiltration**, **SSRF**, **local file read**,
  **phishing**, or **DDE/command execution**,
- craft a payload that survives a **naive neutralizer** (single-quote prefix, leading-char
  blocklist, quote-wrapping) or the **save-and-reopen** cycle that re-activates formulas,
- attack a **server-side** spreadsheet renderer/converter that evaluates formulas,
- frame **realistic severity** honestly for a report (it usually requires a victim to open
  the file *and* click through security prompts).

## The one mental model

```
INPUT  →  [stored or reflected in a user-controlled field]
       →  [server EXPORTS it to CSV / TSV / XLSX without neutralizing lead chars]
       →  FILE delivered to / opened by:
            • a human in Excel / LibreOffice / Numbers / Google Sheets  (client-side)
            • a headless engine on the target's servers (convert/preview)  (server-side)
       →  ENGINE PARSER: cell starts with = + - @ TAB CR  ⇒  treated as FORMULA
       →  FORMULA EVALUATES  (exfil | SSRF | file read | DDE→cmd | phishing link)
```

Your job at each stage: *does the export neutralize the leading character, which engine
opens it, and what will that engine do silently vs. behind a warning dialog?* A value
that is inert text in one engine is a live callout in another; a payload that a sanitizer
strips on export may be **restored by Excel when the file is saved and reopened**.
**Engine + trigger + delivery is everything.**

## Reference map (read in this order while hunting)

| File | What it gives you |
|------|-------------------|
| `references/01-fundamentals-and-types.md` | What formula injection is, the trigger characters, where exports land, per-engine behaviour differences, and why the click-through prompts make severity nuanced |
| `references/02-injection-points.md` | Every user-controlled field that reaches an export; second-order (stored→admin-export); import round-trips; how to find export features |
| `references/03-techniques-catalog.md` | **The enumerated 60+ technique catalog** — the core of this skill |
| `references/04-payloads-by-engine-and-impact.md` | Excel (DDE/HYPERLINK/WEBSERVICE), LibreOffice (WEBSERVICE/DDE/COM/file read), Google Sheets (IMPORT*/IMAGE SSRF+exfil), Numbers, cross-engine, adjacent-cell exfil |
| `references/05-sanitizer-bypass.md` | Defeating naive neutralization: leading `+ - @`, TAB/CR prefix, leading-space/quote strip, formula-after-quote, number-then-formula, Unicode full-width, save-and-reopen reactivation |
| `references/06-exploitation-and-impact.md` | Exfil to attacker host, DDE RCE, cell/credential theft, SSRF, phishing, server-side RCE, reporting checklist + **honest severity** |
| `references/07-payloads-and-cheatsheet.md` | Copy-paste payload library grouped by impact + engine |
| `references/08-methodology-and-tools.md` | Detection, generating test exports, round-trip testing, tooling |

## Fast triage decision tree

1. **Is there an export?** Any feature that produces a `.csv`, `.tsv`, `.xls(x)`, or a
   "download as spreadsheet" / "export to Excel" / report / audit-log button. No export
   today? Note stored fields for a possible **second-order** admin export (`02`).
2. **Plant a benign probe** in a user-controlled field: `=1+1` (expect `2` when opened),
   or the self-identifying `=1+1` → observe. Use a **unique marker per field**
   (`=1+1+csvinj_<field>`) so a rendered `2` + marker tells you exactly which column is
   live (`08`).
3. **Download and open the export** in the engine(s) your victim would use. Does the cell
   show `2` (formula ran) or the literal `=1+1` (neutralized/text)? Read the **raw bytes**
   too — see whether the exporter prefixed a `'`, a space, or wrapped in quotes (`05`).
4. **Pick impact by engine + what fires silently** (`01`/`04`): Google Sheets →
   `IMPORT*`/`IMAGE` SSRF+exfil; Excel/LibreOffice → `HYPERLINK` (no prompt, needs click),
   `WEBSERVICE` (LibreOffice/legacy Excel), `DDE` → command exec (behind prompts).
5. **If a neutralizer is present**, climb the bypass ladder (`05`) — especially the
   **save-and-reopen** regression, which re-activates many "escaped" formulas.
6. **Weaponize minimally, then frame severity honestly** (`06`).

## Core principles that save requests

- **Test the real delivery path.** A `2` in *your* Excel means little if the victim uses
  Google Sheets (prompts) or the exporter neutralizes on a different code path. Open the
  actual downloaded artifact.
- **Different engines, different ceilings.** `HYPERLINK` works everywhere but needs a
  click; `WEBSERVICE` is LibreOffice + legacy Excel; `IMPORT*`/`IMAGE` are Google-Sheets-
  only; `DDE` command-exec is Excel/LibreOffice + many prompts. Match payload to engine.
- **The warning dialogs are the whole severity story.** Modern Excel/Sheets prompt before
  external data, DDE, and (sometimes) links. Exfil-on-recalc and `HYPERLINK` are the
  lowest-friction; DDE RCE is highest-friction. State exactly which prompts stand between
  the payload and execution (`06`).
- **Save-and-reopen is the sanitizer killer.** Excel strips the exporter's quotes/escapes
  on resave, re-activating formulas a one-shot test called "safe" (`05`).
- **Second-order is where the money is.** A field *you* control, rendered into an
  **admin's** audit-log/user-list export, fires in a privileged context (`02`).
- **Server-side evaluation changes everything.** If a convert/preview service runs
  formulas on the target's own box, there is **no victim and no prompt** — straight to
  SSRF/cloud-metadata/RCE (`06` §server-side).

## Impact ladder (what to aim for in a report)

`=1+1` renders `2` (injection proven) → `HYPERLINK`/`IMAGE` **exfiltrate adjacent cells**
(other users' PII in the same export) → **SSRF** via Sheets `IMPORT*` (hit internal/cloud
metadata) → **local file read** (LibreOffice/Excel) → **command execution** via DDE on the
victim's workstation → if the export opens in an **admin/finance** workstation, pivot to
their session/files → if a **server-side** engine evaluates it, **SSRF→cloud-metadata→RCE**
on the target's infrastructure (no victim, no prompt). Always state the *highest
demonstrated* impact **and** the preconditions (engine, settings, prompts clicked).

> Keep payloads scoped to the engagement. Use your **own** collaborator/callback host and
> your **own** test accounts, exfiltrate only your own planted canary cells, and mark every
> DDE/command-exec and server-side-RCE payload **lab/authorized-only** — they execute on a
> real person's machine or the target's servers the moment the file is opened/rendered.
