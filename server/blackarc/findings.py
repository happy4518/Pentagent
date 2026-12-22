"""Findings: the notable things a run turned up, kept as their own records so they can be read across tasks.

An agent records one with the `report_finding` tool while it works. For an unattended task whose agent recorded
none (a coding program has no such tool), the "Findings" section of its final report is read instead.
"""
from __future__ import annotations

import re
import time
from typing import Optional

from sqlalchemy import func
from sqlmodel import select

from .db import Finding, Run, Task, session

SEVERITIES = ("critical", "high", "medium", "low", "info")
_ALIASES = {"crit": "critical", "severe": "critical", "important": "high", "major": "high", "med": "medium", "moderate": "medium",
            "minor": "low", "informational": "info", "note": "info", "information": "info"}


def severity(value: str | None) -> str:
    v = (value or "info").strip().lower()
    return v if v in SEVERITIES else _ALIASES.get(v, "info")


def _top(s, run_id: str) -> Optional[Run]:
    # Climb to the true top-level run so a finding from a deeply nested sub-run still binds to the task/chat. Bounded
    # at 32 with a cycle guard, matching runtime._ancestors (a 6-level cap misattributed findings below deep teams).
    run = s.get(Run, run_id)
    seen: set[str] = set()
    for _ in range(32):
        if run is None or not run.parent_run_id or run.parent_run_id in seen:
            break
        seen.add(run.parent_run_id)
        run = s.get(Run, run.parent_run_id)
    return run


# The write-up fields of a finding and how long each may be (Reports page, report_finding, write_report).
REPORT_FIELDS = {"asset": 1000, "weakness": 300, "steps": 12000, "poc": 20000, "impact": 6000, "remediation": 6000, "refs": 3000}
REPORT_STATUSES = ("draft", "ready", "submitted")


def clean_vector(vector: str) -> str:
    """A CVSS 3.x base vector in its normal form, or ValueError if it is not one."""
    from .hunt_tools import cvss_score
    return cvss_score(vector)["vector"]


def record(run_id: str | None, title: str, level: str = "info", detail: str = "", evidence: str = "", **report) -> dict:
    """Save a finding for the task or chat the run belongs to. ``report``: any of REPORT_FIELDS, plus cvss_vector."""
    title = (title or "").strip()
    if not title:
        return {"error": "A finding needs a title"}
    extra = {k: str(v).strip()[:REPORT_FIELDS[k]] for k, v in report.items() if k in REPORT_FIELDS and v}
    if report.get("cvss_vector"):
        try:
            extra["cvss_vector"] = clean_vector(report["cvss_vector"])
        except ValueError as exc:
            return {"error": f"cvss_vector: {exc}"}
    with session() as s:
        top = _top(s, run_id) if run_id else None
        if top is None:
            return {"error": "Findings can only be recorded from inside a run"}
        source = s.get(Run, run_id)
        task = s.exec(select(Task).where(Task.run_id == top.id)).first()
        same = s.exec(select(Finding).where(Finding.run_id == top.id, Finding.title == title[:200])).first()
        if same:
            return {"recorded": True, "id": same.id, "note": "Already recorded. Use write_report to add a PoC or steps to it."}
        row = Finding(task_id=task.id if task else None, run_id=top.id, conversation_id=top.conversation_id, title=title[:200],
                      severity=severity(level), detail=(detail or "").strip()[:6000], evidence=(evidence or "").strip()[:6000],
                      source=(source.agent_name if source else "") or "", **extra)
        s.add(row)
        s.commit()
        return {"recorded": True, "id": row.id}


def may_write(top: Optional[Run], run_id: str, f: Finding) -> bool:
    """A run may change the write-up of a finding from its own task/chat, or of the one finding it was started to
    write up (the Reports page's "Draft with AI": its run carries ``report_finding_id``)."""
    return top is not None and (f.run_id in (top.id, run_id) or (top.overrides or {}).get("report_finding_id") == f.id)


def check_access(run_id: str | None, finding_id: str) -> Optional[str]:
    """None if this run may add to the finding (e.g. attach a screenshot), else the reason it may not."""
    if not run_id:
        return "This tool only works inside a run"
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return f"No finding with id {finding_id}. Use list_findings to see the ids."
        if not may_write(_top(s, run_id), run_id, f):
            return "That finding belongs to a different run."
    return None


def write_report(run_id: str | None, finding_id: str, **fields) -> dict:
    """Add to or improve the write-up of a finding: the asset, weakness, steps, PoC, impact, remediation, references,
    and optionally a better title, summary (detail), evidence, severity or CVSS vector. Only fields given are changed.

    A run may write the report of a finding from its own task/chat, or of the one finding it was started to write up
    (the Reports page's "Draft with AI": its run carries ``report_finding_id``)."""
    if not run_id:
        return {"error": "This tool only works inside a run"}
    changes: dict = {}
    for k, limit in {**REPORT_FIELDS, "title": 200, "detail": 6000, "evidence": 6000}.items():
        v = fields.get(k)
        if v is not None and str(v).strip():
            changes[k] = str(v).strip()[:limit]
    if fields.get("severity"):
        changes["severity"] = severity(fields["severity"])
    if fields.get("cvss_vector"):
        try:
            changes["cvss_vector"] = clean_vector(fields["cvss_vector"])
        except ValueError as exc:
            return {"error": f"cvss_vector: {exc}"}
    if not changes:
        return {"error": "Nothing to write: give at least one field, e.g. poc or steps"}
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return {"error": f"No finding with id {finding_id}. Use list_findings to see the ids."}
        top = _top(s, run_id)
        if not may_write(top, run_id, f):
            return {"error": "That finding belongs to a different run."}
        for k, v in changes.items():
            setattr(f, k, v)
        f.report_by = top.id
        f.updated_at = time.time()
        s.add(f)
        s.commit()
        return {"updated": True, "id": f.id, "fields": sorted(changes)}


def count_for(run_id: str, own: bool = False) -> int:
    """How many findings are on record for the task or chat this run belongs to.

    ``own``: only the ones this run's agent recorded, so in a team or Cross task every member is asked for
    its own findings, not just whichever one happens to finish first."""
    with session() as s:
        top = _top(s, run_id)
        if not top:
            return 0
        query = select(func.count()).select_from(Finding).where(Finding.run_id == top.id)
        if own and top.id != run_id:
            me = s.get(Run, run_id)
            query = query.where(Finding.source == ((me.agent_name if me else "") or ""))
        return s.exec(query).one()


def list_for_run(run_id: str | None) -> dict:
    """Every finding on record for the task or chat this run belongs to, for the Validator to work through."""
    if not run_id:
        return {"error": "This tool only works inside a run"}
    with session() as s:
        top = _top(s, run_id)
        if top is None:
            return {"error": "No run to list findings for"}
        rows = s.exec(select(Finding).where(Finding.run_id == top.id).order_by(Finding.created_at)).all()
        order = {sv: i for i, sv in enumerate(SEVERITIES)}
        items = [{"id": f.id, "title": f.title, "severity": f.severity, "status": f.status,
                  "source": f.source, "cvss_vector": f.cvss_vector, "asset": f.asset,
                  "has_poc": bool((f.poc or "").strip()), "has_steps": bool((f.steps or "").strip()),
                  "detail": (f.detail or "")[:400], "evidence": (f.evidence or "")[:400]} for f in rows]
        items.sort(key=lambda x: (order.get(x["severity"], 9), x["status"] != "new"))
        return {"count": len(items), "findings": items}


def set_status(finding_id: str, status: str, note: str = "", level: str = "", cvss_vector: str = "",
               by_run: str | None = None) -> dict:
    """The Validator marks a finding confirmed / false_positive / needs_info / duplicate, with a note and, if it was
    wrong, a corrected severity or CVSS vector."""
    allowed = ("confirmed", "false_positive", "needs_info", "duplicate", "new")
    status = (status or "").strip().lower()
    if status not in allowed:
        return {"error": f"status must be one of: {', '.join(allowed)}"}
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return {"error": f"No finding with id {finding_id}. Use list_findings to see the ids."}
        if by_run is not None:   # the validator must be working on the same task/chat as the finding
            top = _top(s, by_run)
            if top is not None and f.run_id not in (top.id, by_run):
                return {"error": "That finding belongs to a different run."}
        f.status = status
        if note:
            f.note = note.strip()[:4000]
        if level:
            f.severity = severity(level)
        if cvss_vector:
            f.cvss_vector = cvss_vector.strip()[:120]
        s.add(f)
        s.commit()
        return {"updated": True, "id": f.id, "status": f.status, "severity": f.severity}


def parse_report(text: str) -> list[dict]:
    """Findings listed under a "Findings" heading in a final report: `- [high] Title — detail`."""
    m = re.search(r"^\s{0,3}(?:#{1,6}\s*|\*\*)(?:key\s+)?findings?(?:\*\*)?[ \t]*(?:[:(·\-–—][^\n]*)?\n(.*?)(?=^\s{0,3}(?:#{1,6}\s|\*\*[A-Z][^\n]*\*\*\s*$)|\Z)",
                  text or "", re.I | re.M | re.S)
    if not m:
        return []
    found = []
    for raw in re.findall(r"^\s*(?:[-*+]|\d+[.)])\s+(.+(?:\n(?!\s*(?:[-*+]|\d+[.)])\s)\s+\S.*)*)", m.group(1), re.M):
        line = " ".join(raw.split())
        # "[high] Title — detail", "**High**: Title - detail" or just "Title: detail"
        level = re.match(r"^\**[\[(]\s*(\w+)\s*[\])]\**\s*[:\-–—]?\s*|^\**(critical|high|medium|low|info)\**\s*[:\-–—]\s*", line, re.I)
        body = line[level.end():] if level else line
        parts = re.split(r"\s+[—–-]\s+|:\s+", body, maxsplit=1)
        title = parts[0].strip(" *`")
        # "None", "Nothing found", "N/A": an empty section. "None of the endpoints need a login" is a finding.
        if len(title) < 3 or re.match(r"^(none|no findings?|nothing|n/?a)(\s+(found|recorded|to report|notable|so far))*[.!]?$", title, re.I):
            continue
        found.append({"title": title, "severity": severity((level.group(1) or level.group(2)) if level else None),
                      "detail": parts[1].strip() if len(parts) > 1 else ""})
    return found[:50]


def harvest(run: Run) -> None:
    """After an unattended run: if nothing was recorded with the tool, take the findings from the final report."""
    with session() as s:
        if s.exec(select(Finding).where(Finding.run_id == run.id)).first():
            return
    for f in parse_report(run.output or ""):
        record(run.id, f["title"], f["severity"], f["detail"])
