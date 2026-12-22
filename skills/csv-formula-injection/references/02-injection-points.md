# Injection Points

Formula injection needs two things: a field you can write, and an **export path** that
serializes that field into a spreadsheet file without neutralizing the leading character.
The hunt is really a hunt for *export features* and the fields that feed them.

Legend: `‹…›` placeholder · `▸` technique · `⚑` gotcha · `★` high-signal.

---

## The core question

> *"Where does any string I control eventually get written into a `.csv` / `.tsv` /
> `.xls(x)` that a human or a server later opens?"*

Any field that answers that is an injection point. The field may be far (in time and in
UI) from the export — most real CSV-injection bugs are **second-order**.

---

## Direct (first-order) injection points

Any user-controlled value that is reflected into an export you can trigger yourself:

- **Profile / account fields** ★ — name, display name, company, address, city, bio, job
  title, phone (as text), website. These are exported in "download my data"/GDPR exports,
  user lists, member directories.
- **Transactional data** — order notes, shipping address, product names (marketplace
  sellers control these), invoice line items, cart/coupon/referral/promo codes, gift
  messages, SKU/description fields → **order exports, invoices, sales reports**.
- **Support / messaging** — ticket subject/body, chat messages, contact-form messages,
  feedback, reviews, comments → **ticket exports, moderation CSVs**.
- **Collaboration objects** — task/issue titles and descriptions, calendar event
  titles/locations, filenames, tag names, project names → **board/issue exports**.
- **Survey / form answers** — free-text answers exported to CSV for analysts. ⚑ Google
  Forms auto-prefixes `'`; most other form builders do **not**.
- **Financial/HR** — expense descriptions, timesheet notes, employee fields → **finance/HR
  exports** (high-value: opened by finance staff on their workstations).

For each, confirm the export exists and that you can reach it (yourself or via an admin).

---

## Second-order (stored → exported by someone else) ★

The highest-impact class: **you write the field, a different (often privileged) user
exports and opens it.** Neither of you sees the formula as suspicious until it fires.

- **Audit / activity logs.** Your username, User-Agent, email, or any attribute logged on
  your actions is dumped into an **admin audit-log CSV**. Set your name/UA to a payload;
  it fires in the admin's Excel.
- **User-management exports.** An admin "Export all users" / "Export members" includes
  your profile fields → fires on the admin workstation (privileged viewer).
- **Analytics / reporting.** Referrer, UTM, search query, form answers aggregated into a
  report an analyst downloads.
- **Moderation queues.** Reported content, flagged reviews, abuse reports exported for a
  moderator.
- **Billing/finance reconciliation.** Your order/customer fields pulled into a finance
  export opened by accounting.
- **CRM sync.** Lead/contact fields you submit (contact forms, signups) land in a CRM a
  sales rep exports.

⚑ **Blind by nature.** You may never see the export. Plant a payload whose impact is
**out-of-band** — `HYPERLINK`/`WEBSERVICE`/`IMPORT*` to a unique callback URL per field —
and watch your collaborator (`06`, `08`). A hit tells you which field reached which
privileged export.

---

## Import round-trips (the sanitizer bypass path) ★

Many apps **sanitize on export** but then **import** user-provided spreadsheets without
re-checking, or round-trip data through a file:

- **Bulk import/upload** (CSV/XLSX import of users, products, contacts). The app parses
  your file as data, stores it, then later **re-exports** it — if its export neutralizer
  and import parser disagree, your formula survives. Google Sheets: a CSV *import* skips
  the Forms `'`-prefixing path, so imported formulas are live (Bishop Fox / NotSoSecure).
- **Export → re-import.** Some workflows export, let the user edit in Excel, and re-import.
  Excel's **save-and-reopen strips the exporter's escaping** (`05`), so a round-trip can
  re-activate a neutralized formula.
- **Template/mail-merge.** User fields merged into a generated spreadsheet template.

---

## Server-side evaluation sinks (no victim needed) ★

If the target itself **opens and evaluates** a spreadsheet you supply or that contains
your stored data, the formula runs on their infrastructure:

- **"Preview"/thumbnail generation** of uploaded spreadsheets (headless LibreOffice/Excel).
- **CSV/XLSX → PDF or → image conversion** services.
- **Spreadsheet → data ingestion** pipelines that compute cells (Aspose/EPPlus/
  PhpSpreadsheet with calc enabled, Google Sheets API that evaluates formulas).
- **Reporting/BI** backends that render user data through a spreadsheet engine.

Detection: inject `=1+1` / `=NOW()` / `=SUM(1,2)` and see if a **computed** value (`2`,
a timestamp, `3`) appears in the rendered output instead of the literal text — proof of
server-side evaluation → go to SSRF/metadata/RCE (`06`).

---

## Mid-row / separator injection

When your value is concatenated **into the middle of a row** rather than its own cell, you
may still start a formula by first **breaking out of the current cell**:

- Inject a field separator (`,` `;` or TAB) to terminate the current cell, then begin the
  next cell with a trigger char: `‹benign›,=cmd|'/c calc'!A1`.
- Inject `"` to close/open quoting if the exporter quotes fields, then place your formula.
- ⚑ This mirrors classic injection breakouts — see `05` for how it interacts with
  quote-wrapping neutralizers.

---

## Finding export features fast

- Crawl for buttons/links/endpoints containing: `export`, `download`, `csv`, `xls`,
  `xlsx`, `tsv`, `report`, `audit`, `extract`, `format=csv`, `output=excel`,
  `Content-Disposition: attachment`.
- Watch responses for `Content-Type: text/csv`, `application/vnd.ms-excel`,
  `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet`.
- Note **admin-only** exports you can *influence* but not trigger → second-order.
- Map each export back to the **fields** it contains, then plant a per-field marker
  (`08`).

> Keep activity in scope: plant canaries only in your own accounts/records, and route
> out-of-band callbacks to your own host.
