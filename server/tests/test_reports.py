"""Reports: finding write-ups (edit, export, combined report), "Draft with AI", and the write_report tool."""
import fake_llm
from test_api import make_agent, wait


def _finding(**kw):
    from blackarc.db import Finding, session
    with session() as s:
        f = Finding(**{"title": "Open admin page", "severity": "high", "detail": "reachable without login",
                       "evidence": "GET /admin -> 200", **kw})
        s.add(f); s.commit()
        return f.id


def _task(client, llm_url, title):
    agent = make_agent(client, llm_url, f"rep-{title}")
    from blackarc.db import Task, session
    with session() as s:
        t = Task(title=title, description="Program rules: no DoS.", urls=["https://app.example.com"], agent_id=agent["id"])
        s.add(t); s.commit()
        return t.id


def test_finding_write_up_can_be_edited_and_exported(client):
    fid = _finding(detail="XSS payload <script>alert(1)</script> reflected")
    r = client.patch(f"/api/findings/{fid}", json={
        "asset": "https://app.example.com/admin", "weakness": "CWE-284: Improper Access Control",
        "steps": "1. Open /admin\n2. See the panel", "poc": "curl -s https://app.example.com/admin -d 'note=```'",
        "impact": "Anyone can change settings", "remediation": "Require auth", "refs": "https://cwe.mitre.org/data/definitions/284.html",
        "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "report_status": "ready"})
    assert r.status_code == 200, r.text
    f = r.json()
    assert f["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" and f["cvss_score"] == 9.1
    assert f["report_status"] == "ready" and f["report"]["missing"] == ["screenshot"] and f["updated_at"] > f["created_at"] - 1
    # bad input is refused, in words
    assert client.patch(f"/api/findings/{fid}", json={"severity": "huge"}).status_code == 422
    assert "CVSS" in client.patch(f"/api/findings/{fid}", json={"cvss_vector": "AV:N"}).json()["detail"]
    assert client.patch(f"/api/findings/{fid}", json={"report_status": "sent"}).status_code == 422
    assert client.patch(f"/api/findings/{fid}", json={"title": "  "}).status_code == 422
    assert client.patch("/api/findings/nope", json={"asset": "x"}).status_code == 404

    md = client.get(f"/api/findings/{fid}/report").text
    for part in ("# Open admin page", "| **Severity** | High — CVSS 3.1 9.1", "| **Asset** | https://app.example.com/admin |",
                 "## Steps to Reproduce", "## Proof of Concept", "## Evidence", "## Impact", "## Remediation", "## References"):
        assert part in md, part
    assert "````bash\ncurl -s" in md            # a fence longer than the backticks inside the PoC
    assert "Validation" not in md                # internal notes stay out of a report meant for submission

    page = client.get(f"/api/findings/{fid}/report?format=html")
    assert page.headers["content-type"].startswith("text/html") and "default-src 'none'" in page.headers["content-security-policy"]
    assert "<script>alert" not in page.text and "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text   # payloads never run
    assert "attachment" not in page.headers.get("content-disposition", "")   # opens in the browser, to print as PDF
    assert "attachment" in client.get(f"/api/findings/{fid}/report?format=html&download=true").headers["content-disposition"]
    assert client.get(f"/api/findings/{fid}/report?format=json").json()["asset"] == "https://app.example.com/admin"
    assert client.get(f"/api/findings/{fid}/report?format=pdf").status_code == 422
    one = client.get(f"/api/findings/{fid}").json()
    assert one["poc"].startswith("curl") and "cvss_score" in one


def test_combined_report_ranks_findings_and_leaves_out_dismissed(client, llm_url):
    tid = _task(client, llm_url, "Combined")
    low = _finding(task_id=tid, title="Old jQuery", severity="low")
    crit = _finding(task_id=tid, title="SQL injection in search", severity="critical", status="confirmed",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", asset="https://app.example.com/search")
    _finding(task_id=tid, title="Not a bug", severity="high", status="false_positive")
    md = client.get(f"/api/reports?task_id={tid}").text
    assert md.startswith("# Security assessment — Combined")
    assert "`https://app.example.com`" in md and "Program rules: no DoS." in md            # the scope comes from the task
    assert "| Critical | 1 |" in md and "| Low | 1 |" in md and "| High | 0 |" in md
    assert "Not a bug" not in md                                                            # false positives are left out
    assert md.index("SQL injection in search") < md.index("Old jQuery")                    # worst first
    assert "### 1. SQL injection in search" in md and "| **Validation** | confirmed |" in md
    assert "1 was independently confirmed" in md
    assert "Not a bug" in client.get(f"/api/reports?task_id={tid}&include_dismissed=true").text
    only = client.get(f"/api/reports?ids={low},{crit}&title=Two picked").text
    assert only.startswith("# Two picked") and "Old jQuery" in only and "SQL injection" in only
    assert client.get(f"/api/reports?task_id={tid}&format=html").headers["content-type"].startswith("text/html")
    assert len(client.get(f"/api/reports?task_id={tid}&format=json").json()["findings"]) == 2
    assert client.get("/api/reports?task_id=missing").status_code == 404
    assert client.get(f"/api/reports?task_id={tid}&format=doc").status_code == 422


def test_draft_with_ai_rechecks_and_fills_the_report(client, llm_url):
    from blackarc.db import Conversation, session
    agent = make_agent(client, llm_url, "report-writer", toolsets=["toolkit"])
    with session() as s:
        conv = Conversation(agent_id=agent["id"], title="hunt")
        s.add(conv); s.commit()
        cid = conv.id
    fid = _finding(title="Orders readable by others", severity="medium", conversation_id=cid,
                   detail="order ids are sequential", evidence="GET /api/orders/1002 -> 200")
    fake_llm.Handler.requests.clear()
    out = client.post(f"/api/findings/{fid}/draft-report").json()
    assert out["agent"] == "report-writer"                       # the agent that found it writes it up
    run = wait(client, out["run_id"])
    assert run["status"] == "completed", run.get("error")
    assert run["overrides"]["report_finding_id"] == fid
    assert "Orders readable by others" in run["input"] and "Do not call report_finding" in run["input"]
    offered = {t["function"]["name"] for q in fake_llm.Handler.requests for t in q.get("tools", [])}
    assert "write_report" in offered and "report_finding" in offered   # the reporting tools come along
    f = client.get(f"/api/findings/{fid}").json()
    assert f["title"] == "IDOR in /api/orders/{id} exposes other customers' orders"
    assert (f["severity"], f["cvss_vector"]) == ("high", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    assert f["asset"] == "https://app.example.com/api/orders/{id}" and f["weakness"].startswith("CWE-639")
    assert f["steps"].startswith("1. Log in as user A.") and f["detail"].startswith("Any logged-in user")
    assert "## this line is inside the code block" in f["poc"] and f["poc"].startswith("```http")   # fences respected
    assert "HTTP/1.1 200 OK" in f["evidence"] and f["impact"].startswith("Full read") and f["remediation"].startswith("Check")
    assert f["refs"].startswith("- https://cwe.mitre.org") and f["note"].startswith("AI draft") and f["report_by"] == run["id"]
    assert f["report"]["missing"] == ["screenshot"]   # the draft listed a screenshot it never saved: nothing invented
    assert client.get(f"/api/conversations/{out['conversation_id']}").json()["title"].startswith("Report:")
    assert client.post("/api/findings/missing/draft-report").status_code == 404


def test_write_report_tool_only_touches_findings_it_may(client, llm_url):
    from blackarc import findings
    agent = make_agent(client, llm_url, "reporter-tool")
    other = _finding(title="Someone else's finding")
    # a chat run may not write the report of another run's finding
    run = wait(client, client.post("/api/runs", json={"agent_id": agent["id"], "input": f"WRITEREPORT:{other}",
                                                      "toolsets": ["reporting"]}).json()["id"])
    assert run["status"] == "completed" and "different run" in run["output"]
    assert client.get(f"/api/findings/{other}").json()["poc"] == ""
    # ...but the run started to write up that one finding may
    run = wait(client, client.post("/api/runs", json={"agent_id": agent["id"], "input": f"WRITEREPORT:{other}",
                                                      "toolsets": ["reporting"], "report_finding_id": other}).json()["id"])
    f = client.get(f"/api/findings/{other}").json()
    assert f["poc"].startswith("curl -s") and f["steps"].startswith("1. Log in") and f["cvss_vector"].startswith("CVSS:3.1/")
    assert f["report_by"] == run["id"]
    assert "only works inside a run" in findings.write_report(None, other, poc="x")["error"]
    assert "Nothing to write" in findings.write_report(run["id"], other)["error"]
    assert "cvss_vector" in findings.write_report(run["id"], other, cvss_vector="nonsense")["error"]


def test_report_finding_takes_the_poc_fields(client, llm_url):
    from blackarc import findings
    from blackarc.db import Run, session
    with session() as s:
        r = Run(agent_name="x", input="y")
        s.add(r); s.commit()
        rid = r.id
    assert "cvss_vector" in findings.record(rid, "Bad vector", "high", cvss_vector="AV:Q")["error"]
    out = findings.record(rid, "Stored XSS in bio", "high", "detail", "evidence", poc="POST /profile HTTP/1.1",
                          asset="https://app.example.com/profile", steps="1. x", cvss_vector="AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
    f = client.get(f"/api/findings/{out['id']}").json()
    assert (f["poc"], f["asset"], f["cvss_vector"]) == ("POST /profile HTTP/1.1", "https://app.example.com/profile",
                                                        "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N")
    assert "write_report" in findings.record(rid, "Stored XSS in bio")["note"]   # a repeat points at write_report


def test_parse_draft_reads_only_what_was_written():
    from blackarc.reports import parse_draft
    assert parse_draft("") == {} and parse_draft("just chatter, no report") == {}
    got = parse_draft("=== REPORT START ===\n# <one-line title>\n## Severity\nModerate\n## PoC\ncurl x\n## Impact\nN/A\n"
                      "## Remediation\n<a specific fix>\n=== REPORT END ===")
    assert got == {"severity": "medium", "poc": "curl x"}   # placeholders and N/A are not copied in
    # the LAST report block wins (an agent may quote the format before writing its own)
    two = "=== REPORT START ===\n## Impact\nfirst\n=== REPORT END ===\n...\n=== REPORT START ===\n## Impact\nsecond\n=== REPORT END ==="
    assert parse_draft(two) == {"impact": "second"}


PNG = (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"
       b"\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82")


def test_templates_render_each_platforms_format(client):
    fid = _finding(title="SQLi in search", severity="high", asset="https://app.example.com/search?q=1", weakness="CWE-89: SQL Injection",
                   steps="1. Send the request", poc="GET /search?q=1' HTTP/1.1", impact="Database read", remediation="Parameterise",
                   refs="https://cwe.mitre.org/data/definitions/89.html", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    h1 = client.get(f"/api/findings/{fid}/report?template=hackerone").text
    for part in ("## Summary:", "## Steps To Reproduce:", "**Request:**", "## Supporting Material/References:", "## Impact",
                 "| **Asset** | https://app.example.com/search?q=1 |", "| **Weakness** | CWE-89: SQL Injection |"):
        assert part in h1, part
    bc = client.get(f"/api/findings/{fid}/report?template=bugcrowd").text
    for part in ("| **Target** | app.example.com |", "| **Priority** | P2 (High) |", "## Overview", "## Business Impact", "## Proof of Concept"):
        assert part in bc, part
    it = client.get(f"/api/findings/{fid}/report?template=intigriti").text
    assert "| **Domain / asset** | app.example.com |" in it and "## Recommendation" in it and "## Description" in it
    std = client.get(f"/api/findings/{fid}/report").text
    assert "## Summary\n" in std and "## Proof of Concept" in std
    assert client.get(f"/api/findings/{fid}/report?template=nope").status_code == 422
    assert "P1" in client.get(f"/api/reports?ids={fid}&template=bugcrowd").text   # the severity table shows priorities


def test_screenshots_upload_serve_and_land_in_every_export(client):
    import base64, io, zipfile
    fid = _finding(title="Exposed admin", asset="https://app.example.com/admin")
    up = client.post(f"/api/findings/{fid}/attachments", json={"data_b64": base64.b64encode(PNG).decode(), "caption": "The [admin] panel, no login"})
    assert up.status_code == 200, up.text
    shot = up.json()["attachments"][0]
    assert shot["file"].endswith("-1.png") and shot["caption"] == "The [admin] panel, no login" and up.json()["report"]["done"][-1] == "screenshot"
    # anything that is not an image is refused, whatever it is called
    bad = client.post(f"/api/findings/{fid}/attachments", json={"data_b64": base64.b64encode(b"<svg onload=alert(1)>").decode()})
    assert bad.status_code == 422 and "Not an image" in bad.json()["detail"]
    got = client.get(f"/api/findings/{fid}/attachments/{shot['file']}")
    assert got.status_code == 200 and got.content == PNG and got.headers["content-type"] == "image/png"
    assert client.get(f"/api/findings/{fid}/attachments/..%2F..%2Fblackarc.db").status_code == 404
    md = client.get(f"/api/findings/{fid}/report").text
    assert f"![The admin panel, no login](screenshots/{shot['file']})" in md       # brackets cannot break the image link
    page = client.get(f"/api/findings/{fid}/report?format=html").text
    assert 'src="data:image/png;base64,' in page                                    # the printable page carries the image
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/api/findings/{fid}/report?format=zip&template=hackerone").content))
    assert {"report.md", "report.html", "README.txt", f"screenshots/{shot['file']}"} <= set(z.namelist())
    assert any(n.startswith("findings/01-exposed-admin") for n in z.namelist())
    assert f"](../screenshots/{shot['file']})" in z.read(next(n for n in z.namelist() if n.startswith("findings/"))).decode()
    assert client.delete(f"/api/findings/{fid}/attachments/{shot['file']}").json()["attachments"] == []
    assert client.get(f"/api/findings/{fid}/attachments/{shot['file']}").status_code == 404


def test_agents_attach_screenshots_from_their_folder_only_to_their_findings(client, llm_url):
    from blackarc import config, evidence, reports
    from blackarc.db import Conversation, Run, session
    agent = make_agent(client, llm_url, "shooter")
    fid = _finding(title="Shot me")
    # an AI draft lists the screenshots it saved; they are taken from ITS working folder
    with session() as s:
        conv = Conversation(agent_id=agent["id"], title="draft"); s.add(conv); s.commit()
        run = Run(conversation_id=conv.id, agent_name="shooter", input="x", overrides={"report_finding_id": fid}); s.add(run); s.commit()
        cid, rid = conv.id, run.id
    (config.WORKSPACES / cid / "evidence").mkdir(parents=True, exist_ok=True)
    (config.WORKSPACES / cid / "evidence" / "proof.png").write_bytes(PNG)
    (config.WORKSPACES / cid / "evidence" / "fake.png").write_bytes(b"not really a png")
    out = reports.apply_draft(fid, rid, "=== REPORT START ===\n## Screenshots\n- evidence/proof.png — the proof\n"
                                        "- `evidence/fake.png` - lies\n- ../../etc/passwd.png — escape\n=== REPORT END ===")
    assert out["screenshots"] == 1 and len(out["screenshot_problems"]) == 2
    f = client.get(f"/api/findings/{fid}").json()
    assert [a["caption"] for a in f["attachments"]] == ["the proof"]
    assert "No file" in evidence.from_workspace(fid, config.WORKSPACES / cid, "../" + cid + "/evidence/proof.png/..")["error"]
    # the attach_file tool: allowed for the finding the run writes up, refused for any other
    other = _finding(title="Not yours")
    run = wait(client, client.post("/api/runs", json={"agent_id": agent["id"], "input": f"ATTACHFILE:{other}:evidence/x.png",
                                                      "toolsets": ["reporting"]}).json()["id"])
    assert "different run" in run["output"]
    assert "only works inside a run" in client.post("/api/tools/attach_screenshot/run", json={"args": {"finding_id": fid, "caption": "x"}}).json()["result"]["error"]


def test_finished_task_writes_its_reports_up_on_its_own(client, llm_url, monkeypatch):
    from blackarc import config, reports
    monkeypatch.setattr(reports, "AUTO_ENABLED", True)
    monkeypatch.setattr(reports, "AUTO_DELAY", 0.2)
    monkeypatch.setattr(reports, "POLL", 0.1)
    agent = make_agent(client, llm_url, "auto-hunter", toolsets=["toolkit"])
    bad = client.post("/api/tasks", json={"description": "FINDTOOL:x", "agent_id": agent["id"], "report_template": "jira"})
    assert bad.status_code == 422
    task = client.post("/api/tasks", json={"title": "Auto", "description": "FINDTOOL:Orders readable by anyone", "mode": "single",
                                           "agent_id": agent["id"], "report_template": "hackerone"}).json()
    assert task["report_template"] == "hackerone" and task["auto_report"] is True
    run = wait(client, task["run_id"])
    assert "HackerOne report is written from what you record" in run["input"] and "attach_screenshot" in run["input"]
    import time
    end = time.time() + 60
    while time.time() < end:
        row = next(t for t in client.get("/api/tasks").json() if t["id"] == task["id"])
        if row["report_state"] in ("ready", "failed"):
            break
        time.sleep(0.2)
    assert row["report_state"] == "ready", row["report_info"]
    assert "HackerOne report · 1 finding · 1 written up by AI" == row["report_info"]
    f = client.get(f"/api/findings?task_id={task['id']}").json()[0]
    assert f["poc"].startswith("```http") and f["report_by"] and f["report_by"] != task["run_id"]   # drafted by its own run
    folder = config.WORKSPACES / task["conversation_id"] / "blackarc-report"
    names = {str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()}
    assert {"report.md", "report.html", "README.txt", "report-hackerone.zip"} <= names and any(n.startswith("findings/01-") for n in names)
    assert "## Steps To Reproduce:" in (folder / "report.md").read_text()
    files = [x["path"] for x in client.get(f"/api/conversations/{task['conversation_id']}/files").json()]
    assert "blackarc-report/report.html" in files                                      # it shows with the task's files

    # regenerate in another template, without new drafts
    assert client.post(f"/api/tasks/{task['id']}/report", json={"template": "bugcrowd", "draft": False}).json() == {"started": True}
    end = time.time() + 30
    while time.time() < end and not (folder / "report-bugcrowd.zip").exists():
        time.sleep(0.1)
    while time.time() < end and next(t for t in client.get("/api/tasks").json() if t["id"] == task["id"])["report_state"] != "ready":
        time.sleep(0.1)
    assert (folder / "report-bugcrowd.zip").exists() and not (folder / "report-hackerone.zip").exists()
    assert "| **Priority** | P2 (High) |" in (folder / "report.md").read_text()
    assert client.post(f"/api/tasks/{task['id']}/report", json={"template": "word"}).status_code == 422

    # a task started with automatic reports off gets none
    quiet = client.post("/api/tasks", json={"description": "FINDTOOL:Quiet one", "agent_id": agent["id"], "auto_report": False}).json()
    wait(client, quiet["run_id"])
    time.sleep(0.8)
    q = next(t for t in client.get("/api/tasks").json() if t["id"] == quiet["id"])
    assert q["report_state"] == "" and "report is written from what you record" not in wait(client, quiet["run_id"])["input"]


def test_a_report_cut_off_by_a_restart_is_marked_failed(client, llm_url):
    from blackarc import reports
    from blackarc.db import Task, session
    with session() as s:
        t = Task(title="stuck", report_state="drafting"); s.add(t); s.commit(); tid = t.id
    assert reports.reconcile() >= 1
    with session() as s:
        assert s.get(Task, tid).report_state == "failed"


def test_auto_report_embeds_a_screenshot_the_draft_saved(client, llm_url):
    """The full autonomous chain for a screenshot: a draft run saves a PNG in its workspace and lists it, apply_draft
    attaches it to the finding, and the task's generated report.html carries it embedded."""
    from blackarc import config, reports
    from blackarc.db import Conversation, Finding, Run, Task, session
    agent = make_agent(client, llm_url, "auto-shots")
    with session() as s:
        conv = Conversation(agent_id=agent["id"], title="t"); s.add(conv); s.commit()
        task = Task(title="Shots task", conversation_id=conv.id, report_template="hackerone", auto_report=True)
        s.add(task); s.commit()
        f = Finding(task_id=task.id, conversation_id=conv.id, title="IDOR on orders", severity="high",
                    detail="Any user reads any order", asset="https://app.example.com/api/orders/1")
        s.add(f); s.commit(); fid, tid = f.id, task.id
        # the drafting run is a fresh conversation, exactly as reports.run_pipeline -> start_report_draft makes it
        dconv = Conversation(agent_id=agent["id"], title="draft"); s.add(dconv); s.commit()
        drun = Run(conversation_id=dconv.id, agent_name="auto-shots", input="x", overrides={"report_finding_id": fid})
        s.add(drun); s.commit(); dcid, drid = dconv.id, drun.id
    assert reports.needs_draft(f, task)   # no poc/steps/screenshot yet -> the pipeline would draft it
    (config.WORKSPACES / dcid / "evidence").mkdir(parents=True, exist_ok=True)
    (config.WORKSPACES / dcid / "evidence" / "proof.png").write_bytes(PNG)
    out = reports.apply_draft(fid, drid, "=== REPORT START ===\n## Steps to Reproduce\n1. Request /api/orders/2\n"
                              "## Proof of Concept\n```http\nGET /api/orders/2 HTTP/1.1\n```\n"
                              "## Screenshots\n- evidence/proof.png — other user's order\n=== REPORT END ===")
    assert out["updated"] and out["screenshots"] == 1 and not out["screenshot_problems"]
    with session() as s:
        task = s.get(Task, tid)
    files = reports.write_task_reports(task)   # what run_pipeline does after the drafts finish
    folder = config.WORKSPACES / task.conversation_id / "blackarc-report"
    assert 'src="data:image/png;base64,' in (folder / "report.html").read_text()   # embedded, not a broken link
    assert any((folder / "screenshots").iterdir()) and any("screenshots/" in p for p in files)
    assert "GET /api/orders/2" in (folder / "report.md").read_text()
