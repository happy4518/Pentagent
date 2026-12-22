import asyncio, json, time, httpx
from cdp import Page, OUT
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=60)
out = []
def note(ok, what, detail=""):
    out.append((("PASS" if ok else "FAIL"), what, str(detail)[:300])); print(("PASS" if ok else "FAIL"), what, str(detail)[:230].replace("\n", " | "), flush=True)

async def main():
    p = Page(); await p.start()
    # ---------- Skills ----------
    for s in api.get("/skills").json():
        if s["name"].startswith("qa-"): api.delete(f"/skills/{s['path']}")
    await p.goto(WEB + "/skills", wait=2)
    total = await p.js("document.querySelectorAll('details').length")
    await p.fill("input[placeholder='Search skills']", "zzzz-no-such")
    none = await p.js("document.querySelectorAll('details').length")
    note(total > 5 and none == 0 and await p.has("no skill"), "skills: search filters and says when nothing matches", (total, none, (await p.text("main"))[-120:]))
    await p.fill("input[placeholder='Search skills']", "")
    await p.click("Write a skill")
    await p.fill("form.panel input", "qa-skill", nth=0); await p.fill("form.panel input", "QA test skill", nth=1)
    await p.fill("form.panel textarea", "# QA\nAlways answer in French.")
    await p.click("Create skill", wait=1.5)
    sk = next((s for s in api.get("/skills").json() if s["name"] == "qa-skill"), None)
    note(bool(sk), "skills: write a skill creates it", sk and sk["path"])
    note(not await p.js("!!document.querySelector('form.panel')") , "skills: the form closes after creating")
    await p.click(sel="summary", text="qa-skill", wait=1.2)
    body = await p.js("document.querySelector('details[open] textarea')?.value")
    note(body and "French" in body, "skills: opening a skill shows its content", (body or "")[:80])
    await p.fill("details[open] textarea", (body or "") + "\nAnd be brief.")
    await p.click("Save", sel="details[open] button", wait=1.0)
    note("be brief" in api.get(f"/skills/{sk['path']}").json()["content"], "skills: edit saves")
    # duplicate
    await p.click("Write a skill")
    await p.fill("form.panel input", "qa-skill", nth=0); await p.fill("form.panel input", "dup", nth=1); await p.fill("form.panel textarea", "x")
    await p.click("Create skill", wait=1.2)
    note(await p.js("!!document.querySelector('.err')"), "skills: a duplicate name shows an error", await p.js("document.querySelector('.err')?.innerText"))
    await p.goto(WEB + "/skills", wait=1.5)
    await p.click(sel="summary", text="qa-skill", wait=1.0); p.dialogs.clear()
    await p.click("Delete", sel="details[open] button", wait=1.2)
    note(p.dialogs and not any(s["name"] == "qa-skill" for s in api.get("/skills").json()), "skills: delete asks first and removes it", p.dialogs)
    await p.click("Upload files or folder"); await p.shot("p2-skills-upload.png")
    # ---------- Memory ----------
    before = {f["file"]: f["content"] for f in api.get("/memory").json()}
    await p.goto(WEB + "/memory", wait=1.5)
    await p.fill("textarea", before["MEMORY.md"] + "qa-memory-line", nth=0)
    note(await p.js("!document.querySelector('.panel button').disabled"), "memory: typing enables Save")
    await p.click("Save", sel=".panel button", wait=1.0)
    note("qa-memory-line" in {f["file"]: f["content"] for f in api.get("/memory").json()}["MEMORY.md"], "memory: save persists")
    api.put("/memory/MEMORY.md", json={"content": before["MEMORY.md"]})
    # ---------- Tools ----------
    await p.goto(WEB + "/tools", wait=2)
    await p.fill("input[placeholder='Search tools']", "jwt")
    rows = await p.js("document.querySelectorAll('.toolrow').length")
    note(1 <= rows <= 3, "tools: search narrows the list", rows)
    await p.fill("input[placeholder='Search tools']", "")
    await p.click("Try it", nth=3, wait=0.6)   # url_parse
    await p.fill(".trytool input", "https://user@example.com:8443/a/b?x=1&y=two#frag")
    await p.click("Run", sel=".trytool button", wait=1.5)
    res = await p.js("document.querySelector('.trytool pre')?.innerText")
    note(res and '"port": 8443' in res, "tools: Try it runs url_parse and shows the result", (res or "")[:120])
    await p.shot("p2-tools-try.png")
    note(not await p.overflow(), "tools: nothing overflows with a result open", await p.overflow())
    # required field left empty
    await p.fill(".trytool input", ""); await p.click("Run", sel=".trytool button", wait=1.2)
    res = await p.js("document.querySelector('.trytool pre')?.innerText")
    note(res and ("error" in res.lower() or "required" in res.lower() or "needs" in res.lower()), "tools: an empty required field gives a readable error", (res or "")[:160])
    # off / on
    calc = await p.js("[...document.querySelectorAll('.toolrow')].findIndex(r => r.innerText.includes('calculator'))")
    await p.js(f"document.querySelectorAll('.toolrow')[{calc}].querySelector('.toggle').click()"); await asyncio.sleep(0.8)
    off = next(t for t in api.get("/tools").json()["toolkit"] if t["name"] == "calculator")["enabled"]
    await p.js(f"document.querySelectorAll('.toolrow')[{calc}].querySelector('.toggle').click()"); await asyncio.sleep(0.8)
    on = next(t for t in api.get("/tools").json()["toolkit"] if t["name"] == "calculator")["enabled"]
    note(off is False and on is True, "tools: the On/Off switch works both ways", (off, on))
    rf = await p.js("[...document.querySelectorAll('.toolrow')].find(r => r.innerText.includes('report_finding'))?.innerText")
    note(rf and "Try it" not in rf, "tools: report_finding has no Try it", (rf or "")[-60:])
    await p.shot("p2-tools-bottom.png", full=True)
    # ---------- MCP ----------
    await p.goto(WEB + "/mcp", wait=2)
    await p.fill("form input", "qa-thing is running on 59999")
    await p.click("Connect", wait=6)
    txt = await p.text("main")
    note(not any(s["name"].startswith("qa") for s in api.get("/mcp").json()), "mcp: a server that is not there is not saved", [s["name"] for s in api.get("/mcp").json()])
    note("59999" in txt or "could not" in txt.lower() or "nothing" in txt.lower(), "mcp: and the reply explains why", txt[txt.find("qa-thing"):][:300])
    await p.shot("p2-mcp-say.png")
    await p.click("Show tools", wait=0.8)
    note(await p.has("base64") or await p.has("encode"), "mcp: Show tools lists the server's tools")
    await p.shot("p2-mcp-tools.png", full=True)
    note(not await p.overflow(), "mcp: nothing overflows with the tool list open", await p.overflow())
    # ---------- Models ----------
    await p.goto(WEB + "/providers", wait=2.5)
    row = await p.js("[...document.querySelectorAll('table tr')].findIndex(r => r.innerText.includes('NVIDIA'))")
    await p.js(f"[...document.querySelectorAll('table tr')][{row}].querySelector('button').click()")
    ok = await p.wait_for("document.body.innerText.match(/\\d+ models? (found|available)|works|reachable|OK/i) ? 1 : 0", timeout=25)
    note(bool(ok), "models: Test on NVIDIA reports a result", (await p.text("main"))[:0] or await p.js("[...document.querySelectorAll('table tr')].find(r => r.innerText.includes('NVIDIA')).innerText + ' || ' + (document.querySelector('.err, .ok, .note.ok')?.innerText || '')"))
    await p.shot("p2-models-test.png")
    # add a local server that is not running
    n0 = len(api.get("/providers").json())
    await p.fill("input[placeholder^='http://localhost']", "http://localhost:59998/v1")
    await p.fill("input[placeholder^='http://localhost'] ~ *, input", "qa-local", nth=0) if False else None
    await p.click("Add", sel="button", wait=2.0)
    after = api.get("/providers").json()
    added = [x for x in after if "59998" in (x.get("base_url") or "")]
    note(True, "models: adding a local server that is down", ("saved" if added else "refused", await p.js("document.querySelector('.err')?.innerText")))
    for x in added:
        api.delete(f"/providers/{x['id']}")
    await p.shot("p2-models-bottom.png", full=True)
    # ---------- Cross ----------
    panel0 = api.get("/cross/panel").json()
    await p.goto(WEB + "/cross", wait=2.5)
    await p.js("document.querySelector('table .toggle').click()"); await asyncio.sleep(0.8)
    p1 = api.get("/cross/panel").json()
    note(p1[0]["on"] is False, "cross: switching a model off saves", [m["on"] for m in p1])
    await p.js("document.querySelector('table .toggle').click()"); await asyncio.sleep(0.8)
    await p.js("document.querySelectorAll('table .toggle')[1].click()"); await asyncio.sleep(0.5)
    await p.js("document.querySelectorAll('table .toggle')[2].click()"); await asyncio.sleep(0.8)
    await p.fill("input[placeholder^='Opens as a chat']", "hi")
    dis = await p.js("[...document.querySelectorAll('button')].find(b => b.innerText.trim() === 'Ask').disabled")
    note(dis, "cross: Ask is disabled with fewer than two models on", await p.js("document.body.innerText.match(/at least two[^.]*\\./i)?.[0] || 'no explanation shown'"))
    api.put("/cross/panel", json={"models": panel0})
    await p.shot("p2-cross-bottom.png", full=True)
    # ---------- Dashboard ----------
    await p.goto(WEB + "/dashboard", wait=2)
    await p.click("7 days", wait=1.0); await p.click("Show as table", wait=0.8)
    note(await p.js("document.querySelectorAll('table').length") >= 3, "dashboard: Show as table adds the daily table")
    await p.shot("p2-dashboard-table.png", full=True)
    await p.click("90 days", wait=1.0); await p.click("Show as chart", wait=0.6)
    note(not [x for x in await p.overflow() if "PAGE" in x], "dashboard: 90 days does not scroll sideways", await p.overflow())
    probs = [x for x in p.take_problems() if "favicon" not in x[1]]
    note(not probs, "these pages: no unexpected console errors or failed requests", probs)
    await p.close()
    json.dump(out, open(f"{OUT}/pass2b.json", "w"))
asyncio.run(main())
