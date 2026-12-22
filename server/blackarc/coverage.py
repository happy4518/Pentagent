"""Mechanical technique-coverage for methodology (bug-hunting) runs.

The arsenal skills in /home/ram/skills itemize their techniques with a
``▸ <id>. <title>`` marker (e.g. ``▸ A1. Single-quote fault probe.``) — 60-200 per
skill. The operator's main rule is that a methodology run must WORK EVERY technique,
not skim the top. This module turns that rule into something DETERMINISTIC, so the
run loop can gate on real coverage instead of a model saying "I'm done":

  * ``parse_techniques`` derives the checklist straight from the skill text.
  * a per-run ``CoverageController`` holds the checklist and the marks the agent makes.
  * the agent marks each technique with the ``mark_technique`` tool as tested/found/na;
    prose ("I covered everything") never counts — only marks do.
  * runtime's coverage gate loops, re-prompting with the still-missing ids, until
    ``report()["complete"]`` or a bounded round cap.

Everything here is pure and bounded; nothing calls a model.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Optional

# "▸ A1. Title." — optionally wrapped in ** **; id like A1 / B7 / H10, or a bare number.
_TECH_RE = re.compile(r"^[*_>\s]*▸[*_\s]*([A-Za-z]{0,3}\d+[A-Za-z]?)[.:]\s*(.+)")

# Normalise the outcome word the model passes to one of three canonical states.
_OUTCOMES = {
    "tested": "tested", "test": "tested", "done": "tested", "covered": "tested",
    "found": "found", "finding": "found", "vuln": "found",
    "na": "na", "n/a": "na", "not_applicable": "na", "not-applicable": "na",
    "notapplicable": "na", "skip": "na", "inapplicable": "na",
}


@dataclass(frozen=True)
class Technique:
    id: str       # "<skill>:<tid>" — globally unique across the injected skills
    skill: str
    tid: str      # per-skill id, e.g. "A1"
    title: str


def _title(raw: str) -> str:
    """A short, clean title from the rest of the marker line."""
    t = re.sub(r"\*+", "", raw).strip()
    t = t.split("  ")[0].strip()                 # drop trailing padding/second clause
    m = re.match(r"(.{0,90}?[.)\]])(\s|$)", t)    # cut at the first short sentence end
    if m:
        t = m.group(1)
    return (t.strip(" .").strip()[:90]) or "technique"


def parse_techniques(skill: str, text: str) -> list[Technique]:
    """Every ``▸ <id>. <title>`` technique in a skill's full markdown — deterministic,
    de-duplicated by per-skill id (the catalog numbers each technique once; later
    references to the same id are not double-counted)."""
    out: list[Technique] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        m = _TECH_RE.match(line)
        if not m:
            continue
        tid = m.group(1).upper()
        if tid in seen:
            continue
        seen.add(tid)
        out.append(Technique(id=f"{skill}:{tid}", skill=skill, tid=tid, title=_title(m.group(2))))
    return out


@dataclass
class CoverageController:
    techniques: list[Technique]
    marks: dict[str, tuple[str, str]] = field(default_factory=dict)   # id -> (outcome, note)
    _by_id: dict[str, Technique] = field(default_factory=dict)
    _by_tid: dict[str, list[str]] = field(default_factory=dict)       # bare tid -> [full ids]

    def __post_init__(self) -> None:
        self._by_id = {t.id: t for t in self.techniques}
        for t in self.techniques:
            self._by_tid.setdefault(t.tid.upper(), []).append(t.id)

    def _resolve(self, token: str) -> list[str]:
        """Map a user-supplied id to full id(s). Accepts 'sqli:A1' or a bare 'A1'
        (case-insensitive); a bare id shared by several skills marks all of them."""
        tok = token.strip().upper()
        if not tok:
            return []
        for fid in self._by_id:                  # exact full id
            if fid.upper() == tok:
                return [fid]
        return list(self._by_tid.get(tok, []))   # bare per-skill id

    # Minimum evidence so a technique can't be waved off with an empty/boilerplate mark.
    _MIN_NOTE = {"tested": 15, "found": 15, "na": 6}

    def mark(self, ids: str, outcome: str, note: str = "") -> dict:
        oc = _OUTCOMES.get(re.sub(r"[^a-z/]", "", (outcome or "").lower()))
        if oc is None:
            return {"error": "outcome must be one of: tested, found, na"}
        note = (note or "").strip()
        ids_list = [t for t in re.split(r"[,\s]+", ids or "") if t]
        # Evidence gate. A 'tested'/'found' mark must carry specific evidence of what you actually ran; 'na' must
        # carry a reason. One shared note may cover a BATCH of na'd ids, but tested/found evidence must be concrete.
        if len(note) < self._MIN_NOTE[oc]:
            need = ("what you sent and what came back" if oc in ("tested", "found") else "a one-line reason it cannot apply")
            return {"error": f"'{oc}' needs a note with {need} (at least {self._MIN_NOTE[oc]} chars). "
                             "Give each technique its own evidence — a copy-pasted note does not show you ran it."}
        # Reusing ONE evidence note across many tested/found techniques at once is boilerplate, not evidence.
        if oc in ("tested", "found") and len(ids_list) > 2:
            return {"error": f"Mark tested/found techniques individually (or at most 2 with one note) so each has its "
                             f"own evidence; you passed {len(ids_list)} ids. Batch only 'na' with a shared reason."}
        marked: list[str] = []
        unknown: list[str] = []
        for tok in ids_list:
            fids = self._resolve(tok)
            if not fids:
                unknown.append(tok)
                continue
            for fid in fids:
                self.marks[fid] = (oc, note)
                marked.append(fid)
        rep = self.report()
        res: dict = {"marked": marked, "remaining": rep["remaining_count"], "complete": rep["complete"],
                     "quality": rep["quality"]}
        if unknown:
            res["unknown_ids"] = unknown
        return res

    def unaddressed(self) -> list[Technique]:
        return [t for t in self.techniques if t.id not in self.marks]

    def report(self) -> dict:
        tested = sum(1 for o, _ in self.marks.values() if o == "tested")
        found = sum(1 for o, _ in self.marks.values() if o == "found")
        na = sum(1 for o, _ in self.marks.values() if o == "na")
        missing = self.unaddressed()
        total = len(self.techniques)
        # Quality: how much of the coverage is backed by distinct evidence vs waved off / boilerplate.
        active = [(o, n) for o, n in self.marks.values() if o in ("tested", "found")]
        distinct_notes = len({n for _, n in active})
        quality = {
            "na_ratio": round(na / total, 2) if total else 0.0,
            "tested_found_ratio": round(len(active) / total, 2) if total else 0.0,
            # distinct evidence per tested/found mark (1.0 = every one has its own note; low = boilerplate reuse)
            "distinct_note_ratio": round(distinct_notes / len(active), 2) if active else 0.0,
        }
        return {
            "total": total,
            "tested": tested, "found": found, "na": na,
            "remaining_count": len(missing),
            "still_missing": [t.id for t in missing],
            "complete": not missing,
            "quality": quality,
        }


# --------------------------------------------------------------------------- #
# Per-run registry (runs execute on a thread pool; keep it under one lock)
# --------------------------------------------------------------------------- #

_lock = threading.Lock()
_controllers: dict[str, CoverageController] = {}
_reports: dict[str, dict] = {}          # run_id -> final report snapshot, kept after the controller is discarded
_REPORTS_CAP = 200                       # bound the snapshot history (benchmarking / the coverage API read it)


def make_controller(skills: list[tuple[str, str]]) -> Optional[CoverageController]:
    """A controller from (skill_slug, full_markdown) pairs, WITHOUT registering it — used for a run-time
    prompt preview. Returns None if the skills contain no parseable techniques."""
    techs: list[Technique] = []
    for slug, text in skills:
        techs.extend(parse_techniques(slug, text))
    return CoverageController(techniques=techs) if techs else None


def build(run_id: str, skills: list[tuple[str, str]]) -> Optional[CoverageController]:
    """Build and register a controller for a run. Returns None (and registers nothing) if the skills
    contain no parseable techniques, so a non-itemized skill never forces the gate on."""
    ctrl = make_controller(skills)
    if ctrl is None:
        return None
    with _lock:
        _controllers[run_id] = ctrl
    return ctrl


def get(run_id: Optional[str]) -> Optional[CoverageController]:
    if not run_id:
        return None
    with _lock:
        return _controllers.get(run_id)


def discard(run_id: str) -> None:
    """Drop the live controller, but first snapshot its final report so a finished run's coverage
    stays readable (for the coverage API and benchmarking). The snapshot history is bounded."""
    with _lock:
        ctrl = _controllers.pop(run_id, None)
        if ctrl is not None:
            if len(_reports) >= _REPORTS_CAP:
                _reports.pop(next(iter(_reports)), None)
            rep = ctrl.report()
            rep["per_technique"] = {t.id: {"outcome": o, "note": n}
                                    for t in ctrl.techniques
                                    for (o, n) in [ctrl.marks.get(t.id, ("", ""))]}
            _reports[run_id] = rep


def last_report(run_id: Optional[str]) -> Optional[dict]:
    """The final coverage report for a finished run, or the live one if it is still running."""
    if not run_id:
        return None
    with _lock:
        ctrl = _controllers.get(run_id)
        if ctrl is not None:
            return ctrl.report()
        return _reports.get(run_id)


# ---- tool-facing helpers (called from toolkit) ---- #

def mark_technique(run_id: Optional[str], ids: str, outcome: str, note: str = "") -> dict:
    ctrl = get(run_id)
    if ctrl is None:
        return {"error": "No technique checklist is active for this run."}
    return ctrl.mark(ids, outcome, note)


def remaining(run_id: Optional[str], limit: int = 60) -> dict:
    ctrl = get(run_id)
    if ctrl is None:
        return {"error": "No technique checklist is active for this run."}
    miss = ctrl.unaddressed()
    rep = ctrl.report()
    limit = max(1, min(int(limit or 60), 300))
    return {
        "total": rep["total"], "remaining_count": rep["remaining_count"], "complete": rep["complete"],
        "remaining": [{"id": t.id, "title": t.title} for t in miss[:limit]],
        "note": (f"showing {min(limit, len(miss))} of {len(miss)} remaining"
                 if len(miss) > limit else "all remaining shown"),
    }


# ---- prompt text ---- #

def checklist_prompt(ctrl: CoverageController, inline_cap: int = 160) -> str:
    """The checklist block injected into a methodology run's system prompt."""
    by_skill: dict[str, list[Technique]] = {}
    for t in ctrl.techniques:
        by_skill.setdefault(t.skill, []).append(t)
    lines = [
        f"# Technique checklist — {len(ctrl.techniques)} techniques you MUST work (this is the main rule)",
        "This task is methodology-driven. Your skill(s) itemize every technique below. You must address EVERY one.",
        'For each, call mark_technique(ids="A1", outcome="tested|found|na", note="..."):',
        "- tested — you actually ran it; the note MUST say what you sent and what came back (its own evidence),",
        "- found — it produced an issue you recorded with report_finding; note what confirmed it,",
        '- na — it genuinely cannot apply here; note a concrete reason. You may na several at once: ids="C1, C2, C3".',
        "Rules: mark tested/found ONE technique at a time (each needs its own evidence note — a copy-pasted note "
        "reused across techniques is rejected); only 'na' may be batched with a shared reason. One confirmed bug can "
        "satisfy several related techniques, but still give each its own line of what you ran. Prose never counts — "
        "only mark_technique calls do. Call coverage_remaining() any time for your worklist.",
        "The task is NOT complete until every technique is marked.",
        "",
    ]
    shown = 0
    for skill, ts in by_skill.items():
        lines.append(f"## {skill} ({len(ts)})")
        for t in ts:
            if shown >= inline_cap:
                lines.append(f"…(+{len(ctrl.techniques) - inline_cap} more — call coverage_remaining() for the rest)")
                return "\n".join(lines)
            lines.append(f"- {t.tid}: {t.title}")
            shown += 1
    return "\n".join(lines)
