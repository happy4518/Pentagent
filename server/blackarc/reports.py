"""Reports: findings written up the way a triager wants to read them — by hand, by AI, or fully on their own.

* Templates — the same finding rendered for the platform it goes to: ``hackerone``, ``bugcrowd``, ``intigriti`` or
  ``standard`` (a pentest-style report with CVSS). A task picks its template when it is started.
* ``finding_markdown`` / ``combined_markdown`` — one finding, or an assessment (summary, overview, every finding).
* ``to_html`` (printable: Print → Save as PDF; screenshots embedded) and ``bundle`` (a ZIP: report.md + report.html
  + one ready-to-paste file per finding + the screenshots).
* "Draft with AI" — ``draft_prompt`` / ``apply_draft``: an agent re-checks the finding, takes screenshots and ends its
  reply with the report in a fixed format, which is read back into the finding. Works for every engine, including
  the coding programs (Claude Code, Codex …) that cannot call BlackArc's own tools.
* Autonomous reporting — ``after_task_run``: when a task's run completes, every finding still missing its PoC,
  steps or screenshots is drafted (one at a time), then the final report is written into the task's files
  (folder ``blackarc-report/``). Progress is kept on the task (report_state / report_info).
"""
from __future__ import annotations

import datetime as _dt
import html
import io
import logging
import os
import re
import shutil
import threading
import time
import zipfile
from typing import Iterable, Optional

from sqlmodel import select

from . import config
from .db import Finding, Run, Task, session
from .findings import REPORT_FIELDS, SEVERITIES, clean_vector, severity as norm_severity

log = logging.getLogger("blackarc.reports")

REPORT_START, REPORT_END = "=== REPORT START ===", "=== REPORT END ==="
DISMISSED = ("false_positive", "duplicate")
TEMPLATES = {"hackerone": "HackerOne", "bugcrowd": "Bugcrowd", "intigriti": "Intigriti", "standard": "Standard (pentest)"}
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}   # Bugcrowd VRT priority
OUT_DIR = "blackarc-report"   # inside the task's working folder; only this folder is ever replaced


def template_of(name: Optional[str]) -> str:
    name = (name or "").strip().lower()
    return name if name in TEMPLATES else "standard"


def cvss(vector: str | None) -> Optional[dict]:
    """{vector, score, severity} for a valid CVSS 3.x vector, else None."""
    if not vector:
        return None
    from .hunt_tools import cvss_score
    try:
        return cvss_score(vector)
    except ValueError:
        return None


def _date(ts: float | None) -> str:
    return _dt.datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts else "—"


def fence(text: str, lang: str = "") -> str:
    """A fenced code block that survives backticks inside the text (the fence is longer than any run in it)."""
    longest = max((len(m) for m in re.findall(r"`{3,}", text)), default=0)
    bar = "`" * max(3, longest + 1)
    return f"{bar}{lang}\n{text.rstrip()}\n{bar}"


def _code(text: str) -> str:
    """Show raw output (a request, a response, a command) as code, unless it is already Markdown with code blocks."""
    s = (text or "").strip()
    if not s:
        return ""
    if re.search(r"^\s*(```|~~~)", s, re.M):
        return s
    first = s.splitlines()[0]
    lang = ("http" if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) \S+( HTTP/[\d.]+)?$", first)
            else "bash" if re.match(r"^\$?\s*(curl|wget|http|python3?|node|nc|ffuf|sqlmap|nuclei)\b", first) else "")
    return fence(s, lang)


def _cell(text: str) -> str:
    return " ".join((text or "").split()).replace("|", "\\|")


def _plain(text: str) -> str:
    """Caption text safe inside Markdown image alt text / emphasis."""
    return re.sub(r"[\[\]()*_`<>]", "", " ".join((text or "").split()))[:200]


def _host(url: str) -> str:
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#]+)", (url or "").strip(), re.I)
    return m.group(1) if m else (url or "").strip()


def _list(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return "\n".join(ln if re.match(r"^([-*+]|\d+[.)])\s", ln) else f"- {ln}" for ln in lines)


def severity_line(f: Finding) -> str:
    sev = (f.severity or "info").capitalize()
    sc = cvss(f.cvss_vector)
    if sc:
        return f"{sev} — CVSS 3.1 {sc['score']} (`{sc['vector']}`)"
    return sev + (f" — `{f.cvss_vector}`" if f.cvss_vector else "")


def screenshots_md(f: Finding, prefix: str = "screenshots/") -> str:
    out = []
    for i, a in enumerate(f.attachments or [], 1):
        cap = _plain(a.get("caption", "")) or f"Screenshot {i}"
        out += [f"![{cap}]({prefix}{a['file']})", f"*Figure {i}: {cap}*", ""]
    return "\n".join(out).strip()


def _meta(f: Finding, template: str, internal: bool) -> list[tuple[str, str]]:
    sc = cvss(f.cvss_vector)
    if template == "hackerone":
        rows = [("Asset", f.asset), ("Weakness", f.weakness), ("Severity", severity_line(f))]
    elif template == "bugcrowd":
        rows = [("Target", _host(f.asset)), ("URL / Location", f.asset), ("Vulnerability type (VRT)", f.weakness),
                ("Priority", f"{PRIORITY.get(f.severity, 'P5')} ({(f.severity or 'info').capitalize()})"),
                ("CVSS", f"{sc['score']} (`{sc['vector']}`)" if sc else "")]
    elif template == "intigriti":
        rows = [("Domain / asset", _host(f.asset)), ("Endpoint", f.asset), ("Vulnerability type", f.weakness),
                ("Severity", severity_line(f))]
    else:
        rows = [("Severity", severity_line(f)), ("Asset", f.asset), ("Weakness", f.weakness)]
    if internal:
        rows.append(("Validation", (f.status or "new").replace("_", " ")))
    rows.append(("Reported", _date(f.created_at) + (f" · {f.source}" if f.source and internal else "")))
    return [(k, v) for k, v in rows if v]


def _join(*parts: tuple[str, str]) -> str:
    """Labelled blocks inside one section, e.g. the request and the response under "Proof of Concept"."""
    return "\n\n".join(f"**{label}**\n\n{body}" if label else body for label, body in parts if body and body.strip())


def _sections(f: Finding, template: str, prefix: str, internal: bool) -> list[tuple[str, str]]:
    poc, ev, shots, refs = _code(f.poc), _code(f.evidence), screenshots_md(f, prefix), _list(f.refs)
    if template == "hackerone":   # HackerOne's own report template, plus Impact (its own field) and a fix
        out = [("Summary:", f.detail),
               ("Steps To Reproduce:", _join(("", f.steps), ("Request:", poc))),
               ("Supporting Material/References:", _join(("Response / output:", ev), ("Screenshots:", shots), ("References:", refs))),
               ("Impact", f.impact), ("Remediation", f.remediation)]
    elif template == "bugcrowd":
        out = [("Overview", f.detail), ("Business Impact", f.impact), ("Steps to Reproduce", f.steps),
               ("Proof of Concept", _join(("Request:", poc), ("Response / output:", ev), ("Screenshots:", shots))),
               ("Remediation", f.remediation), ("References", refs)]
    elif template == "intigriti":
        out = [("Description", f.detail), ("Steps to Reproduce", f.steps),
               ("Proof of Concept", _join(("Request:", poc), ("Response / output:", ev), ("Screenshots:", shots))),
               ("Impact", f.impact), ("Recommendation", f.remediation), ("References", refs)]
    else:
        out = [("Summary", f.detail), ("Steps to Reproduce", f.steps), ("Proof of Concept", poc), ("Evidence", ev),
               ("Screenshots", shots), ("Impact", f.impact), ("Remediation", f.remediation), ("References", refs)]
    if internal and f.note:
        out.append(("Validation notes", f.note))
    return out


def finding_markdown(f: Finding, level: int = 1, number: Optional[int] = None, internal: bool = False,
                     template: str = "standard", prefix: str = "screenshots/") -> str:
    """One finding as a full report in a platform's format. ``level``: heading level of its title (3 inside an
    assessment). ``internal``: also show the validation status/note (left out of a report meant for submission).
    ``prefix``: where the screenshots are, relative to this file."""
    template = template_of(template)
    h, h2 = "#" * level, "#" * (level + 1)
    L = [f"{h} {f'{number}. ' if number else ''}{f.title}", "", "| Field | Value |", "|---|---|"]
    L += [f"| **{k}** | {_cell(v)} |" for k, v in _meta(f, template, internal)]
    for name, body in _sections(f, template, prefix, internal):
        if body and body.strip():
            L += ["", f"{h2} {name}", "", body.strip()]
    return "\n".join(L)


def completeness(f: Finding) -> dict:
    """Which parts of a submission-ready report are written — the Reports page shows this as a checklist."""
    have = {"summary": f.detail, "asset": f.asset, "steps": f.steps, "poc": f.poc, "evidence": f.evidence,
            "impact": f.impact, "remediation": f.remediation, "cvss": cvss(f.cvss_vector), "screenshot": f.attachments}
    done = [k for k, v in have.items() if v and (not isinstance(v, str) or v.strip())]
    return {"done": done, "missing": [k for k in have if k not in done], "score": round(100 * len(done) / len(have))}


def _order(f: Finding):
    sc = cvss(f.cvss_vector)
    return (SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9, -(sc["score"] if sc else 0), f.created_at)


def combined_markdown(rows: Iterable[Finding], title: str, task: Optional[Task] = None, template: str = "standard",
                      prefix: str = "screenshots/") -> str:
    template = template_of(template)
    rows = sorted(rows, key=_order)
    counts = {s: sum(1 for f in rows if f.severity == s) for s in SEVERITIES}
    confirmed = sum(1 for f in rows if f.status == "confirmed")
    L = [f"# {title}", "", f"_Generated by BlackArc on {_date(time.time())} · {len(rows)} finding{'s' * (len(rows) != 1)}"
                           f" · {TEMPLATES[template]} format_", ""]
    if task is not None:
        L += ["## Scope", ""]
        if task.urls:
            L += [f"- `{u}`" for u in task.urls] + [""]
        if task.description:
            L += [task.description.strip()[:3000], ""]
    worst = next((s for s in SEVERITIES if counts[s]), None)
    summary = (f"The assessment identified **{len(rows)}** issue{'s' * (len(rows) != 1)}"
               + (f", the most severe rated **{worst}**" if worst and worst != "info" else "")
               + f". {confirmed} {'was' if confirmed == 1 else 'were'} independently confirmed by validation.")
    L += ["## Executive summary", "", summary, "", "| Severity | Count |", "|---|---|"]
    L += [f"| {s.capitalize()}{f' ({PRIORITY[s]})' if template == 'bugcrowd' else ''} | {counts[s]} |" for s in SEVERITIES]
    if rows:
        L += ["", "## Findings overview", "", "| # | Title | Severity | CVSS | Asset | Status |", "|---|---|---|---|---|---|"]
        for i, f in enumerate(rows, 1):
            sc = cvss(f.cvss_vector)
            sev = f.severity.capitalize() + (f" ({PRIORITY.get(f.severity, 'P5')})" if template == "bugcrowd" else "")
            L.append(f"| {i} | {_cell(f.title)} | {sev} | {sc['score'] if sc else '—'} | "
                     f"{_cell(f.asset) or '—'} | {_cell((f.status or 'new').replace('_', ' '))} |")
        L += ["", "## Detailed findings"]
        for i, f in enumerate(rows, 1):
            L += ["", "---", "", finding_markdown(f, level=3, number=i, internal=True, template=template, prefix=prefix)]
    return "\n".join(L) + "\n"


_CSS = """
:root { color-scheme: light; }
body { font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1b1b1b; max-width: 920px;
       margin: 32px auto; padding: 0 24px; }
h1 { font-size: 26px; border-bottom: 3px solid #dc2626; padding-bottom: 8px; }
h2 { font-size: 19px; margin-top: 28px; } h3 { font-size: 16px; margin-top: 24px; } h4 { font-size: 14px; color: #444; }
table { border-collapse: collapse; margin: 10px 0; } th, td { border: 1px solid #d6d6d6; padding: 5px 10px; text-align: left; vertical-align: top; }
th { background: #f4f4f4; } td:first-child { white-space: nowrap; }
code { font: 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #f3f3f3; padding: 0 4px; border-radius: 4px; }
pre { background: #f6f6f6; border: 1px solid #e2e2e2; border-radius: 8px; padding: 10px 12px; white-space: pre-wrap; word-break: break-all; }
pre code { background: none; padding: 0; }
img { max-width: 100%; border: 1px solid #d6d6d6; border-radius: 6px; margin: 6px 0 2px; }
hr { border: 0; border-top: 1px solid #ddd; margin: 26px 0; }
.bar { font-size: 12px; color: #666; margin-bottom: 18px; }
@media print { .bar { display: none; } body { margin: 0; max-width: none; } hr { break-after: page; border: 0; margin: 0; }
               pre, table, img { break-inside: avoid; } }
"""


def to_html(markdown: str, title: str, images: Optional[dict[str, str]] = None) -> str:
    """A standalone page. Raw HTML in the text is NOT rendered (html=False) — finding text often quotes attacker
    payloads. ``images``: {relative path used in the Markdown: data: URI}, so the page carries its screenshots."""
    from markdown_it import MarkdownIt
    body = MarkdownIt("commonmark", {"html": False}).enable("table").render(markdown)
    for rel, uri in (images or {}).items():
        body = body.replace(f'src="{html.escape(rel)}"', f'src="{uri}"')
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
            "<meta name=\"robots\" content=\"noindex\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>{html.escape(title)}</title><style>{_CSS}</style></head><body>"
            "<div class=\"bar\">Print this page (Ctrl/⌘ + P → Save as PDF) to get a PDF.</div>"
            f"{body}</body></html>")


def image_map(rows: Iterable[Finding], prefix: str = "screenshots/") -> dict[str, str]:
    from . import evidence
    out = {}
    for f in rows:
        for a in f.attachments or []:
            uri = evidence.data_uri(f.id, a.get("file", ""))
            if uri:
                out[prefix + a["file"]] = uri
    return out


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "report").lower()).strip("-")[:60] or "report"


_README = """BlackArc report bundle — {template} format

report.md        the whole assessment (summary, overview, every finding)
report.html      the same, with the screenshots inside: open it and Print -> Save as PDF
findings/        one file per finding, ready to paste into the {template} submission form
screenshots/     the evidence images: upload them with the submission they belong to
"""


def _files(rows: list[Finding], title: str, task: Optional[Task], template: str) -> dict[str, bytes]:
    """Every file of a report bundle, by its path in the bundle."""
    from . import evidence
    rows = sorted(rows, key=_order)
    md = combined_markdown(rows, title, task, template)
    out = {"README.txt": _README.format(template=TEMPLATES[template]).encode(), "report.md": md.encode(),
           "report.html": to_html(md, title, image_map(rows)).encode()}
    for i, f in enumerate(rows, 1):
        out[f"findings/{i:02d}-{slug(f.title)}.md"] = finding_markdown(f, template=template, prefix="../screenshots/").encode()
        for a in f.attachments or []:
            p = evidence.path_of(f.id, a.get("file", ""))
            if p is not None:
                out[f"screenshots/{a['file']}"] = p.read_bytes()
    return out


def bundle(rows: list[Finding], title: str, task: Optional[Task] = None, template: str = "standard") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in _files(rows, title, task, template_of(template)).items():
            z.writestr(path, data)
    return buf.getvalue()


def task_rows(task_id: str, include_dismissed: bool = False) -> list[Finding]:
    with session() as s:
        rows = s.exec(select(Finding).where(Finding.task_id == task_id)).all()
    return [f for f in rows if include_dismissed or f.status not in DISMISSED]


def task_title(task: Task) -> str:
    return f"Security assessment — {task.title}" if task.title else "Security assessment report"


def write_task_reports(task: Task) -> list[str]:
    """Write the task's report into its working folder (blackarc-report/), so it sits with the task's other files."""
    if not task.conversation_id:
        return []
    template = template_of(task.report_template)
    folder = config.WORKSPACES / task.conversation_id / OUT_DIR
    shutil.rmtree(folder, ignore_errors=True)
    files = _files(task_rows(task.id), task_title(task), task, template)
    for rel, data in files.items():
        p = folder / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (folder / f"report-{template}.zip").write_bytes(bundle(task_rows(task.id), task_title(task), task, template))
    return [f"{OUT_DIR}/{rel}" for rel in files] + [f"{OUT_DIR}/report-{template}.zip"]


# ---------------------------------------------------------------- Draft with AI

def draft_prompt(f: Finding, task: Optional[Task]) -> str:
    def part(label: str, value: str, limit: int = 3000) -> str:
        return f"{label}: {value.strip()[:limit]}\n" if value and value.strip() else ""
    scope = ""
    if task is not None:
        scope = ("\nSCOPE AND PROGRAM RULES (from the task — out of scope always wins):\n"
                 + part("In-scope URLs", ", ".join(task.urls or []), 1500) + part("Task", task.description, 2500))
    shots = len(f.attachments or [])
    return f"""Write a complete, submission-ready bug bounty report for the finding below.

FINDING (id {f.id})
{part("Title", f.title)}{part("Severity", severity_line(f))}{part("Asset", f.asset)}{part("Weakness", f.weakness)}{part("What was recorded", f.detail)}{part("Evidence recorded", f.evidence)}{part("Steps written so far", f.steps)}{part("PoC written so far", f.poc)}{part("Validator note", f.note)}{f"Screenshots already attached: {shots}" + chr(10) if shots else ""}{scope}
What to do:
1. Re-check the finding with the fewest requests needed to show it still reproduces — only against in-scope assets, nothing destructive, no changes to other users' data, modest request rates. If it cannot be reached or does not reproduce, say so in the Verification section and keep the report honest. Never invent requests or output you did not actually observe.
2. Capture a minimal, copy-pasteable proof of concept: the exact raw HTTP request(s) or a curl command, and the part of the response that proves the issue. Replace real session cookies/tokens with <REDACTED> unless they belong to a throwaway test account.
3. Take at least one screenshot that shows the proof (the vulnerable page, the leaked data, the alert, the response). If you have the attach_screenshot tool, open the page in the shared browser and call it with finding_id {f.id}. Otherwise save PNG screenshots in your working folder — for example `chromium --headless --screenshot=evidence/proof.png --window-size=1280,900 <url>` — and list every one under "## Screenshots".
4. Score it with a CVSS 3.1 vector that matches the impact you DEMONSTRATED, not the theoretical worst case.
5. Do not call report_finding — this finding is already on record.

End your reply with the report in EXACTLY this format, between the two marker lines (keep every heading):

{REPORT_START}
# <one-line title: the vulnerability, where it is, and its impact>
## Severity
<critical|high|medium|low|info> — CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_
## Asset
<the affected URL / endpoint>
## Weakness
<CWE-ID: name>
## Summary
<2–4 sentences: what is wrong and why it matters>
## Steps to Reproduce
1. ...
## Proof of Concept
```http
<raw request(s) or a curl command>
```
## Evidence
```
<the part of the response / output that proves it>
```
## Screenshots
- evidence/<file>.png — <what it shows>
## Impact
<what a real attacker gains in this application>
## Remediation
<a specific fix>
## References
- <CWE / OWASP / vendor links>
## Verification
<"Reproduced on <date>: …" or "Could not reproduce: …">
{REPORT_END}"""


# heading keyword → field; checked in order, so "proof of concept" wins over "proof"
_HEADINGS = [("title", r"title"), ("screenshots", r"screenshot|image|attachment|figure"),
             ("poc", r"proof of concept|\bpoc\b|exploit"), ("severity", r"severity|cvss|rating"),
             ("asset", r"asset|affected|endpoint|target|\burl\b"), ("weakness", r"weakness|cwe|vulnerability (type|class)"),
             ("steps", r"steps|reproduc"), ("note", r"verification|validation|reproduced|retest"),
             ("evidence", r"evidence|proof|observed|response|output"), ("impact", r"impact"),
             ("remediation", r"remediation|fix|recommend|mitigation"), ("refs", r"reference"),
             ("detail", r"summary|description|overview|details?")]
_EMPTY = re.compile(r"^(n/?a|none|nil|-+|tbd|unknown|<.*>)\.?$", re.I)
_SHOT = re.compile(r"^\s*(?:[-*+]|\d+[.)])?\s*`?(?P<path>[^\s`<>]+?\.(?:png|jpe?g|gif|webp))`?\s*(?:[—–:-]+\s*(?P<cap>.*))?$", re.I)


def parse_draft(text: str) -> dict:
    """The report block at the end of a draft run's reply, as finding fields (plus ``screenshots``: [(path, caption)]).
    Code fences are respected, so a '## ' line inside a PoC does not start a new section."""
    text = text or ""
    start = text.rfind(REPORT_START)
    if start != -1:
        end = text.find(REPORT_END, start)
        block = text[start + len(REPORT_START): end if end != -1 else None]
    else:
        block = text
    sections: list[tuple[str, list[str]]] = []
    title = ""
    fence_bar: Optional[str] = None
    for line in block.splitlines():
        m = re.match(r"^\s*(`{3,}|~{3,})", line)
        if m:
            bar = m.group(1)
            if fence_bar is None:
                fence_bar = bar
            elif bar[0] == fence_bar[0] and len(bar) >= len(fence_bar) and not line.strip()[len(bar):].strip():
                fence_bar = None
        if fence_bar is None and not m:
            h1 = re.match(r"^#\s+(.+?)\s*#*\s*$", line)
            h2 = re.match(r"^#{2,3}\s+(.+?)\s*#*\s*$", line)
            if h1 and not sections and not title:
                title = h1.group(1).strip()
                continue
            if h2:
                sections.append((h2.group(1).strip(), []))
                continue
        if sections:
            sections[-1][1].append(line)
    out: dict = {}
    if title and len(title) >= 8 and not re.match(r"^<.*>$", title):
        out["title"] = title[:200]
    for heading, lines in sections:
        body = "\n".join(lines).strip()
        if not body or _EMPTY.match(body):
            continue
        field = next((f for f, rx in _HEADINGS if re.search(rx, heading, re.I)), None)
        if field is None or field in out:
            continue
        if field == "severity":
            vec = re.search(r"CVSS:3\.[01]/[A-Za-z:/]+", body)
            if vec:
                try:
                    out["cvss_vector"] = clean_vector(vec.group(0))
                except ValueError:
                    pass
            word = re.search(r"\b(critical|high|medium|moderate|low|info|informational)\b", body, re.I)
            if word:
                out["severity"] = norm_severity(word.group(1))
            continue
        if field == "screenshots":
            shots = [(m.group("path"), (m.group("cap") or "").strip()) for ln in lines if (m := _SHOT.match(ln))]
            if shots:
                out["screenshots"] = shots[:12]
            continue
        if field == "title":
            out["title"] = body.splitlines()[0].strip("# ")[:200]
            continue
        out[field] = body[:REPORT_FIELDS.get(field, 6000)]
    return out


def apply_draft(finding_id: str, run_id: str, output: str) -> dict:
    """Read the report block of a finished "Draft with AI" run into its finding. Only fields it actually wrote change;
    screenshots it listed are taken from its working folder."""
    from . import evidence
    fields = parse_draft(output)
    shots = fields.pop("screenshots", [])
    if not fields and not shots:
        return {"updated": False, "reason": "The reply had no report in the expected format"}
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return {"updated": False, "reason": "The finding was deleted"}
        for k, v in fields.items():
            if k == "note":
                v = f"AI draft ({_date(time.time())}): {v}"[:4000]
            setattr(f, k, v)
        f.report_by = run_id
        f.updated_at = time.time()
        s.add(f)
        s.commit()
    attached, problems = 0, []
    if shots:
        folder = evidence.workspace_of(run_id)
        for path, caption in shots:
            r = evidence.from_workspace(finding_id, folder, path, caption)
            if r.get("attached"):
                attached += 1
            else:
                problems.append(f"{path}: {r.get('error')}")
    return {"updated": True, "fields": sorted(fields), "screenshots": attached, "screenshot_problems": problems}


# ---------------------------------------------------------------- autonomous reporting

AUTO_ENABLED = os.environ.get("BLACKARC_AUTO_REPORT", "1") != "0"   # the master switch (tests turn it off)
AUTO_DELAY = float(os.environ.get("BLACKARC_REPORT_DELAY", "2"))   # let the task row be saved / findings settle
MAX_AUTO_DRAFTS = int(os.environ.get("BLACKARC_REPORT_MAX_DRAFTS", "15"))
DRAFT_TIMEOUT = 45 * 60
POLL = 2.0
_running: set[str] = set()
_lock = threading.Lock()


def needs_draft(f: Finding, task: Task, redraft: bool = False) -> bool:
    """Worth an AI draft: a real (not info, not dismissed) finding that is missing its PoC, steps or a screenshot.
    One that a draft run already wrote up is left alone unless ``redraft``."""
    if f.status in DISMISSED or f.severity == "info":
        return False
    if f.report_by and f.report_by != task.run_id and not redraft:
        return False
    return not ((f.poc or "").strip() and (f.steps or "").strip() and f.attachments)


def _state(task_id: str, state: str, info: str = "") -> None:
    with session() as s:
        t = s.get(Task, task_id)
        if t is None:
            return
        t.report_state, t.report_info, t.report_updated = state, info[:300], time.time()
        s.add(t)
        s.commit()


def _wait(run_id: str) -> bool:
    from .runtime import FINAL
    end = time.time() + DRAFT_TIMEOUT
    while time.time() < end:
        with session() as s:
            r = s.get(Run, run_id)
        if r is None:
            return False
        if r.status in FINAL:
            return r.status == "completed"
        time.sleep(POLL)
    return False


def is_running(task_id: str) -> bool:
    with _lock:
        return task_id in _running


def run_pipeline(task_id: str, redraft: bool = False, draft: bool = True) -> None:
    """Draft every finding that needs it (one at a time — each is an agent run), then write the final report."""
    with _lock:
        if task_id in _running:
            return
        _running.add(task_id)
    try:
        with session() as s:
            task = s.get(Task, task_id)
        if task is None:
            return
        todo = sorted((f for f in task_rows(task_id) if needs_draft(f, task, redraft)), key=_order)[:MAX_AUTO_DRAFTS] if draft else []
        drafted = 0
        if todo:
            from .api import start_report_draft   # api is loaded by now; imported here to avoid a cycle
            for i, f in enumerate(todo, 1):
                _state(task_id, "drafting", f"Re-checking and writing up {i}/{len(todo)}: {f.title}")
                try:
                    started = start_report_draft(f.id)
                except Exception as exc:   # e.g. already being drafted, or no agent left to do it
                    log.warning("Could not start a report draft for %s: %s", f.id, getattr(exc, "detail", exc))
                    continue
                drafted += _wait(started["run_id"])
        _state(task_id, "drafting", "Writing the final report…")
        with session() as s:
            task = s.get(Task, task_id)
        if task is None:   # the task was deleted while its findings were being drafted
            _state(task_id, "failed", "The task was deleted before its report could be written.")
            return
        files = write_task_reports(task)
        n = len(task_rows(task_id))
        _state(task_id, "ready", f"{TEMPLATES[template_of(task.report_template)]} report · {n} finding{'s' * (n != 1)}"
                                 + (f" · {drafted} written up by AI" if todo else "") + ("" if files else " · no working folder"))
    except Exception as exc:
        log.warning("Automatic report for task %s failed", task_id, exc_info=True)
        _state(task_id, "failed", f"{type(exc).__name__}: {exc}")
    finally:
        with _lock:
            _running.discard(task_id)


def start(task_id: str, redraft: bool = False, draft: bool = True, delay: float = 0) -> bool:
    """Run the pipeline in the background. False if it is already running for this task."""
    if is_running(task_id):
        return False
    _state(task_id, "drafting", "Starting…")

    def go():
        time.sleep(delay)
        run_pipeline(task_id, redraft, draft)
    threading.Thread(target=go, daemon=True, name=f"report-{task_id}").start()
    return True


def after_task_run(run_id: str) -> None:
    """Called when a task's top-level run has COMPLETED: write its reports up if the task asked for that. Runs in its
    own thread (never in the run pool, which the drafting runs need)."""
    if not AUTO_ENABLED:
        return

    def go():
        time.sleep(AUTO_DELAY)
        with session() as s:
            task = s.exec(select(Task).where(Task.run_id == run_id)).first()
        if task is not None and task.auto_report:
            if not is_running(task.id):
                _state(task.id, "drafting", "Starting…")
                run_pipeline(task.id)
    threading.Thread(target=go, daemon=True, name=f"report-after-{run_id}").start()


def reconcile() -> int:
    """At server start: a report cut off by a restart is marked failed, so it does not show as writing forever."""
    with session() as s:
        stuck = s.exec(select(Task).where(Task.report_state == "drafting")).all()
        for t in stuck:
            t.report_state, t.report_info = "failed", "The server restarted while the report was being written. Press Regenerate."
            s.add(t)
        s.commit()
    return len(stuck)
