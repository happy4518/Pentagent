import asyncio, json, time, httpx
from cdp import Page, OUT
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=60)
out = []
def note(ok, what, detail=""):
    out.append((("PASS" if ok else "FAIL"), what, str(detail)[:300])); print(("PASS" if ok else "FAIL"), what, str(detail)[:230].replace("\n", " | "), flush=True)

async def main():
    p = Page(); await p.start()
    # ---------- Tasks ----------
    for t in api.get("/tasks").json():
        if t["title"].startswith("qa-"): api.delete(f"/tasks/{t['id']}")
    await p.goto(WEB + "/tasks?tab=new", wait=2.5)
    note(await p.js("[...document.querySelectorAll('form button')].pop().disabled"), "tasks: Start is disabled with no description")
    for label in ("Master + helpers", "Cross (several models)", "Single agent"):
        await p.click(label, wait=0.5)
        ov = await p.overflow()
        note(not ov, f"tasks: '{label}' mode lays out cleanly", ov[:3])
        await p.shot(f"p2-tasks-mode-{label.split()[0].lower()}.png")
    await p.fill("form textarea", "Use the calculator tool to compute 17*23 and reply with the number. Record the result as one finding.", nth=0)
    await p.fill("form input", "qa-task", nth=0)
    await p.click("Start task", wait=2.0)
    tab = await p.js("document.querySelector('.tabs button.on')?.innerText")
    note(tab and tab.startswith("Running"), "tasks: after Start the Running tab opens", tab)
    card = await p.wait_for("document.querySelector('.runcard')?.innerText", timeout=10)
    note(bool(card) and "qa-task" in card, "tasks: the running card appears", card)
    await asyncio.sleep(4); await p.shot("p2-tasks-running.png")
    seen = set(); t0 = time.time()
    while time.time() - t0 < 150:
        c = await p.js("document.querySelector('.runcard .now')?.innerText || ''")
        if c: seen.add(c)
        if not await p.js("!!document.querySelector('.runcard')"): break
        await asyncio.sleep(1.5)
    note(len(seen) >= 2, "tasks: the card's live status changes while it works", sorted(seen))
    note(not await p.js("!!document.querySelector('.runcard')"), "tasks: the card leaves Running when the task ends", f"{time.time()-t0:.0f}s")
    task = next(t for t in api.get("/tasks").json() if t["title"] == "qa-task")
    await p.click(sel=".tabs button", text="Results", wait=1.2)
    first = await p.js("document.querySelector('.panel.result')?.innerText")
    note(first and "qa-task" in first and "completed" in first, "tasks: it is first under Results, completed", first)
    await p.click(sel=".panel.result .row.top", wait=1.5)
    body = await p.js("document.querySelector('.resultbody')?.innerText")
    note(body and "391" in body, "tasks: the opened result shows the report", (body or "")[:200])
    note(task["findings"] >= 1 and body and "Findings" in body, "tasks: its finding is recorded and shown", (task["findings"], task["run"]["status"]))
    await p.shot("p2-tasks-result-open.png", full=True)
    note(not await p.overflow(), "tasks: opened result does not overflow", await p.overflow())
    await p.click(sel=".tabs button", text="Findings", wait=1.0)
    n_all = await p.js("document.querySelectorAll('.finding').length")
    await p.fill("input[placeholder='Search findings']", "zzzz-nothing")
    note(await p.js("document.querySelectorAll('.finding').length") == 0 and await p.has("No findings match"), "tasks: findings search filters and says when nothing matches")
    await p.fill("input[placeholder='Search findings']", "")
    await p.click(sel=".seg button", text="Critical", wait=0.4)
    note(await p.js("document.querySelectorAll('.finding').length") <= n_all, "tasks: severity filter applies")
    await p.click(sel=".seg button", text="All", wait=0.4)
    await p.click(sel=".finding summary", wait=0.5); await p.shot("p2-tasks-finding-open.png")
    # run again, then stop it
    await p.click(sel=".tabs button", text="Results", wait=1.0)
    await p.click(sel=".panel.result .row.top", wait=1.0)
    await p.click("Run again", wait=2.5)
    note((await p.js("document.querySelector('.tabs button.on')?.innerText") or "").startswith("Running"), "tasks: Run again starts it and shows Running")
    await asyncio.sleep(3)
    await p.click("Stop", sel=".runcard button", wait=3.0)
    again = [t for t in api.get("/tasks").json() if t["title"] == "qa-task"]
    st = sorted(t["run"]["status"] for t in again)
    for _ in range(20):
        if "cancelled" in st: break
        await asyncio.sleep(1); st = sorted(t["run"]["status"] for t in api.get("/tasks").json() if t["title"] == "qa-task")
    note("cancelled" in st, "tasks: Stop cancels the running task", st)
    await p.click(sel=".tabs button", text="Results", wait=1.5)
    txt = await p.js("document.querySelector('.panel.result')?.innerText")
    note(txt and "cancelled" in txt, "tasks: the stopped task shows as cancelled under Results", txt)
    p.dialogs.clear()
    await p.click(sel=".panel.result .row.top", wait=0.8); await p.click("Remove", sel=".panel.result button", wait=1.5)
    left = [t for t in api.get("/tasks").json() if t["title"] == "qa-task"]
    note(len(p.dialogs) == 1 and len(left) == 1, "tasks: Remove asks first and removes one task", (p.dialogs, len(left)))
    for t in left: api.delete(f"/tasks/{t['id']}")
    probs = [x for x in p.take_problems() if "favicon" not in x[1]]
    note(not probs, "tasks: no console errors or failed requests", probs)
    await p.close()
    json.dump(out, open(f"{OUT}/pass2c.json", "w"))
asyncio.run(main())
