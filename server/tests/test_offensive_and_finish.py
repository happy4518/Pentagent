"""Regression tests for the deep-scan fixes:
- runtime._finish is an atomic, idempotent claim (a late second finish can't overwrite a finished run or re-run
  side-effects) — guards against the cancel-at-completion double-finish race.
- Offensive / CTF mode toggle (db + API) and that it does NOT prune the pause flag of a run with a live descendant.
"""
from blackarc import runtime
from blackarc.db import Run, ctf_mode, session, set_ctf_mode


def _new_run(**kw) -> str:
    with session() as s:
        r = Run(agent_name="t", input="x", status="running", **kw)
        s.add(r)
        s.commit()
        return r.id


def test_finish_is_idempotent_and_atomic(client):
    rid = _new_run()
    first = runtime._finish(rid, "completed", output="done")
    assert first.status == "completed" and first.output == "done"
    # A late failure/cancel must NOT turn a finished run into a failed one, and must not change its output.
    second = runtime._finish(rid, "failed", error="too late")
    with session() as s:
        row = s.get(Run, rid)
    assert row.status == "completed" and row.output == "done" and row.error is None
    assert second.status == "completed"


def test_finish_missing_run_is_safe(client):
    assert runtime._finish("does-not-exist", "completed") is None


def test_ctf_mode_toggle_db_and_api(client):
    assert set_ctf_mode(True) is True
    assert ctf_mode() is True
    assert client.get("/api/ctf").json()["on"] is True
    assert client.put("/api/ctf", json={"on": False}).json()["on"] is False
    assert ctf_mode() is False


def test_finish_does_not_strand_a_paused_descendant(client):
    # A parent paused + finished (the close_open fallback) must leave the child's pause signal intact: the child is
    # detected as paused via the ancestor chain, and _finish must NOT discard the parent's flag (only the orchestrator
    # / the run's own finally does, once the subtree is joined).
    parent = _new_run()
    child = _new_run(parent_run_id=parent)
    runtime.pause(parent)
    assert runtime.is_paused(child)            # child paused via ancestor
    runtime._finish(parent, "paused")          # close_open-style fallback finish of the parent
    assert runtime.is_paused(child)            # still paused — the flag was not pruned out from under the child
    runtime._paused.discard(parent)            # cleanup for the test
