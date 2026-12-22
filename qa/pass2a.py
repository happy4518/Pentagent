import asyncio, json, httpx
from cdp import Page, OUT
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=60)
out = []
def note(ok, what, detail=""):
    out.append((("PASS" if ok else "FAIL"), what, detail)); print(("PASS" if ok else "FAIL"), what, str(detail)[:200], flush=True)

async def main():
    p = Page(); await p.start()
    # ---------- Agents ----------
    for a in api.get("/agents").json():
        if a["name"].startswith("qa-"): api.delete(f"/agents/{a['id']}")
    for t in api.get("/teams").json():
        if t["name"].startswith("qa-"): api.delete(f"/teams/{t['id']}")
    await p.goto(WEB + "/agents")
    note(await p.js("document.querySelector('form button').disabled"), "agents: Create is disabled with an empty name")
    await p.fill("form select", "coder"); await p.fill("form input", "qa-agent")
    await p.click("Create agent", wait=2.5)
    url = await p.js("location.pathname")
    note(url.startswith("/agents/") and url != "/agents", "agents: create opens the editor", url)
    aid = url.split("/")[-1]
    a = api.get(f"/agents/{aid}").json()
    note(bool(a.get("toolsets")), "agents: template gave it tools", a.get("toolsets"))
    note(bool(a.get("model")), "agents: a new agent starts with a usable model", f"provider={a.get('provider_id')} model={a.get('model')!r}")
    # duplicate name
    await p.goto(WEB + "/agents"); await p.fill("form input", "qa-agent"); await p.click("Create agent", wait=1.5)
    note(await p.js("!!document.querySelector('.err')") or (await p.js("location.pathname")) != "/agents", "agents: creating a duplicate name is handled", await p.js("document.querySelector('.err')?.innerText || location.pathname"))
    for x in api.get("/agents").json():
        if x["name"].startswith("qa-") and x["id"] != aid: api.delete(f"/agents/{x['id']}")
    # editor
    await p.goto(WEB + f"/agents/{aid}", wait=2.5)
    note(await p.has("Saved", ".head"), "agent editor: starts as Saved")
    await p.fill(".edit input", "A QA description", nth=1)
    note(await p.has("Save changes", ".head"), "agent editor: editing enables Save changes")
    nv = next(x for x in api.get("/providers").json() if x["kind"] == "nvidia")
    await p.fill(".edit select", nv["id"], nth=0, wait=1.5)
    await p.fill(".edit input[list=models]", "minimaxai/minimax-m3.1-flash")
    await p.click("Save changes", wait=1.5)
    a = api.get(f"/agents/{aid}").json()
    note(a["description"] == "A QA description" and a["model"] == "minimaxai/minimax-m3.1-flash" and a["version"] == 2, "agent editor: save persists and bumps the version", (a["description"], a["model"], a["version"]))
    note(await p.has("Version 2", ".head"), "agent editor: header shows the new version")
    rows = await p.js("document.querySelectorAll('.edit table tr').length")
    note(rows == 2, "agent editor: version history lists both versions", rows)
    # empty name cannot be saved
    await p.fill(".edit input", "", nth=0)
    note(await p.js("[...document.querySelectorAll('.head button')].pop().disabled"), "agent editor: empty name disables save")
    await p.fill(".edit input", "qa-agent", nth=0)
    # toggle a tool and restore the first version
    await p.click(sel=".toolgrid label", text="todo")
    await p.click("Save changes", wait=1.2)
    await p.click("Restore", wait=1.5)
    a2 = api.get(f"/agents/{aid}").json()
    note(a2["version"] == 4, "agent editor: restore creates a new version", a2["version"])
    # try the agent in the side chat
    api.patch(f"/agents/{aid}", json={"provider_id": nv["id"], "model": "minimaxai/minimax-m3.1-flash", "toolsets": []})
    await p.goto(WEB + f"/agents/{aid}", wait=2.5)
    await p.fill(".chatcol textarea", "Reply with exactly the single word PONG and nothing else.")
    await p.click("Send", sel=".chatcol button", wait=1.0)
    got = await p.wait_for("[...document.querySelectorAll('.chatcol .tag')].some(e => /completed|failed/.test(e.innerText))", timeout=90)
    txt = await p.text(".chatcol")
    note(bool(got) and "PONG" in txt, "agent editor: side chat answers", txt[-200:].replace("\n", " | "))
    await p.shot("p2-agent-chat.png")
    note(not await p.overflow(), "agent editor: nothing overflows after a chat", await p.overflow())
    # ---------- Teams ----------
    await p.goto(WEB + "/teams", wait=2)
    await p.click("New team")
    note(await p.js("[...document.querySelectorAll('.panel button')].pop().disabled"), "teams: Create is disabled until name and lead are set")
    await p.fill(".panel input", "qa-team", nth=0)
    await p.fill(".panel select", aid)
    members = await p.js("[...document.querySelectorAll('.panel .toolgrid label b')].map(e => e.innerText)")
    note("qa-agent" not in members, "teams: the lead is not offered as its own member", members)
    await p.click(sel=".panel .toolgrid label", text="Researcher")
    await p.click("Create team", wait=1.5)
    team = next((t for t in api.get("/teams").json() if t["name"] == "qa-team"), None)
    note(bool(team) and len(team["member_agent_ids"]) == 1, "teams: create saves lead and member", team and (team["lead_agent_id"] == aid, len(team["member_agent_ids"])))
    note(await p.has("Run qa-team", ".chatcol"), "teams: the new team opens for running")
    await p.fill(".panel input", "QA team description", nth=1); await p.click("Save team", wait=1.2)
    note(api.get("/teams").json() and next(t for t in api.get("/teams").json() if t["name"] == "qa-team")["description"] == "QA team description", "teams: edit saves")
    await p.shot("p2-team-edit.png")
    # delete the lead agent while the team still uses it
    r = api.delete(f"/agents/{aid}")
    await p.goto(WEB + "/teams", wait=2)
    note(await p.has("deleted agent") or r.status_code >= 400, "teams: a team whose lead was deleted is shown clearly", (r.status_code, r.text[:120]))
    await p.click(sel="a.card", text="qa-team")
    run = api.post("/runs", json={"team_id": team["id"], "input": "hello"})
    note(run.status_code in (200, 400, 409), "teams: running a team with a deleted lead gives a clean answer", (run.status_code, run.text[:160]))
    if run.status_code == 200:
        import time
        for _ in range(40):
            rr = api.get(f"/runs/{run.json()['id']}").json()
            if rr["status"] in ("completed", "failed", "cancelled"): break
            time.sleep(0.5)
        note(rr["status"] == "failed" and "lead" in (rr["error"] or ""), "teams: that run fails with a clear reason", (rr["status"], rr["error"]))
    p.dialogs.clear()
    await p.click("Delete", sel=".panel button", wait=1.2)
    note(len(p.dialogs) == 1 and not any(t["name"] == "qa-team" for t in api.get("/teams").json()), "teams: delete asks first and removes it", p.dialogs)
    for x in api.get("/agents").json():
        if x["name"].startswith("qa-"): api.delete(f"/agents/{x['id']}")
    probs = [x for x in p.take_problems() if "favicon" not in x[1]]
    note(not probs, "agents+teams: no console errors or failed requests", probs)
    await p.close()
    json.dump(out, open(f"{OUT}/pass2a.json", "w"))
asyncio.run(main())
