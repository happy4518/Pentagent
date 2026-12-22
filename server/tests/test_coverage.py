"""Mechanical technique-coverage: the checklist is document-derived, only mark_technique counts,
batch + bare-id marking works, and completion is deterministic."""
from blackarc import coverage as C


SKILL = """# Demo skill
## §A — primitives
**▸ A1. First technique.** do a thing
**▸ A2. Second technique.** do another
## §B — more
**▸ B1. Third technique.** and another
▸ B2. Bare marker, no bold.
"""


def test_parse_is_document_derived_and_deduped():
    techs = C.parse_techniques("demo", SKILL + "\nlater prose mentions **▸ A1. First technique.** again\n")
    ids = [t.tid for t in techs]
    assert ids == ["A1", "A2", "B1", "B2"]          # order preserved, A1 not double-counted
    assert techs[0].id == "demo:A1" and techs[0].title == "First technique"


def test_no_techniques_builds_no_controller():
    assert C.build("r0", [("empty", "# just headings\n## no techniques here\n")]) is None
    assert C.get("r0") is None


def test_mark_and_completion_with_evidence():
    ctrl = C.build("r1", [("demo", SKILL)])
    assert ctrl is not None and ctrl.report()["total"] == 4
    assert not ctrl.report()["complete"]

    # tested/found marked individually, each with its own substantive evidence note
    assert ctrl.mark("A1", "tested", "sent q=' -> 500 error, clear SQL fault")["remaining"] == 3
    assert ctrl.mark("A2", "tested", 'sent q=" -> 200 with 17 rows, differs from baseline')["remaining"] == 2
    r = ctrl.mark("B1", "na", "no ORDER BY sink reachable on this target")
    assert r["remaining"] == 1

    r = ctrl.mark("ZZ9", "na", "unknown id should surface")          # unknown id surfaced, not silently dropped
    assert r.get("unknown_ids") == ["ZZ9"] and r["remaining"] == 1

    r = ctrl.mark("B2", "na", "bare marker technique, not reachable here")   # last one -> complete
    assert r["complete"] and r["remaining"] == 0
    rep = ctrl.report()
    assert rep["tested"] == 2 and rep["na"] == 2 and rep["still_missing"] == []
    C.discard("r1")
    assert C.get("r1") is None


def test_evidence_gate_rejects_boilerplate_and_batched_tested():
    ctrl = C.build("r2", [("demo", SKILL)])
    assert "error" in ctrl.mark("A1", "tested", "ran")              # note too short
    assert "error" in ctrl.mark("A1", "na", "")                     # na needs a reason
    # cannot batch tested/found across >2 ids (would reuse one note as fake evidence)
    assert "error" in ctrl.mark("A1, A2, B1", "tested", "a long enough note but shared")
    assert ctrl.report()["remaining_count"] == 4                     # nothing marked by the rejected calls
    # na may be batched with a shared reason
    assert ctrl.mark("A1, A2, B1, B2", "na", "none apply to a static page")["complete"]
    C.discard("r2")


def test_outcome_normalisation_and_quality_metric():
    ctrl = C.build("r3", [("demo", SKILL)])
    assert ctrl.mark("A1", "n/a", "not reachable on this endpoint")["marked"] == ["demo:A1"]   # n/a -> na
    assert ctrl.mark("A2", "FOUND", "confirmed via boolean diff 3 vs 0 rows")["marked"] == ["demo:A2"]  # case-insensitive
    assert "error" in ctrl.mark("B1", "banana", "whatever note here")           # unknown outcome rejected
    # distinct_note_ratio = 1.0 (A2 is the only tested/found, unique note); na_ratio reflects A1
    q = ctrl.report()["quality"]
    assert q["distinct_note_ratio"] == 1.0 and q["na_ratio"] == round(1 / 4, 2)
    C.discard("r3")


def test_tool_helpers_report_missing_run():
    assert "error" in C.mark_technique("ghost", "A1", "tested", "note long enough to pass")
    assert "error" in C.remaining("ghost")
