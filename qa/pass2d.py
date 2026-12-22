import asyncio, json, time, httpx
from cdp import Page, OUT
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=60)
out = []
def note(ok, what, detail=""):
    out.append((("PASS" if ok else "FAIL"), what, str(detail)[:300])); print(("PASS" if ok else "FAIL"), what, str(detail)[:230].replace("\n", " | "), flush=True)

async def key(p, k, shift=False):
    for t in ("keyDown", "keyUp"):
        await p.send("Input.dispatchKeyEvent", type=t, key=k, code=k, windowsVirtualKeyCode=13 if k == "Enter" else 27, modifiers=8 if shift else 0, text="\r" if (k == "Enter" and t == "keyDown") else "")

async def main():
    p = Page(); await p.start()
    # ---------- Tasks: run again + stop ----------
    agent = next(a for a in api.get("/agents").json() if a["name"] == "BlackArc")
    t = api.post("/tasks", json={"title": "qa-long", "mode": "single", "agent_id": agent["id"], "mcp": [],
                                 "description": "Write a detailed 900-word essay about the history of the bicycle to essay.md, then read it back and count its words with the terminal."}).json()
    await p.goto(WEB + "/tasks?tab=running", wait=3)
    note(await p.has("qa-long", ".runcards"), "tasks: a task started elsewhere shows up under Running")
    await p.click("Stop", sel=".runcard button", wait=2.0)
    st = ""
    for _ in range(30):
        st = api.get(f"/runs/{t['run_id']}").json()["status"]
        if st == "cancelled": break
        await asyncio.sleep(1)
    note(st == "cancelled", "tasks: Stop cancels the running task", st)
    await p.click(sel=".tabs button", text="Results", wait=2.0)
    txt = await p.js("document.querySelector('.panel.result')?.innerText")
    note(txt and "qa-long" in txt and "cancelled" in txt, "tasks: the stopped task shows as cancelled under Results", txt)
    await p.click(sel=".panel.result .row.top", wait=1.0)
    await p.shot("p2-tasks-cancelled-open.png")
    await p.click("Run again", sel=".panel.result button", wait=2.5)
    note((await p.js("document.querySelector('.tabs button.on')?.innerText") or "").startswith("Running") and await p.has("qa-long", ".runcards"), "tasks: Run again starts a new run and shows Running")
    for x in api.get("/tasks").json():
        if x["title"] == "qa-long" and x["run"]["status"] in ("queued", "running"): api.post(f"/runs/{x['run_id']}/cancel")
    await asyncio.sleep(3)
    await p.click(sel=".tabs button", text="Results", wait=1.5)
    p.dialogs.clear()
    await p.click(sel=".panel.result .row.top", wait=0.8)
    await p.click("Remove", sel=".panel.result.open button", wait=1.5)
    left = [x for x in api.get("/tasks").json() if x["title"] == "qa-long"]
    note(len(p.dialogs) == 1 and len(left) == 1, "tasks: Remove asks first and removes just that task", (p.dialogs, len(left)))
    for x in left: api.delete(f"/tasks/{x['id']}")

    # ---------- Chat ----------
    await p.goto(WEB + "/chat", wait=2.5)
    await p.click(sel=".starters button", wait=0.4)
    v = await p.js("document.querySelector('textarea').value")
    note(bool(v), "chat: a starter fills the message box", v[:60])
    await p.fill("textarea", "")
    # popovers
    names = await p.js("[...document.querySelectorAll('details.pop > summary')].map(s => s.innerText)")
    note(len(names) >= 5, "chat: the controls row has its menus", names)
    for i, n in enumerate(names):
        await p.js(f"document.querySelectorAll('details.pop > summary')[{i}].click()"); await asyncio.sleep(0.4)
        box = await p.js(f"(function(){{ const b = document.querySelectorAll('details.pop')[{i}].querySelector('.popbody'); if(!b) return null; const r = b.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.right), Math.round(r.bottom), innerWidth, innerHeight]; }})()")
        inside = box and box[0] >= 0 and box[1] >= 0 and box[2] <= box[4] and box[3] <= box[5]
        note(bool(inside), f"chat: the '{n.split(':')[0]}' menu opens fully on screen", box)
        if i == 1: await p.shot("p2-chat-pop-cross.png")
        if i == 3: await p.shot("p2-chat-pop-tools.png")
    open_now = await p.js("document.querySelectorAll('details.pop[open]').length")
    note(open_now <= 1, "chat: opening one menu closes the others", f"{open_now} open at once")
    await p.send("Input.dispatchMouseEvent", type="mousePressed", x=900, y=300, button="left", clickCount=1)
    await p.send("Input.dispatchMouseEvent", type="mouseReleased", x=900, y=300, button="left", clickCount=1)
    await asyncio.sleep(0.4)
    note(await p.js("document.querySelectorAll('details.pop[open]').length") == 0, "chat: clicking outside closes the menus")
    await p.js("document.querySelectorAll('details.pop > summary')[0].click()"); await asyncio.sleep(0.3)
    await key(p, "Escape"); await asyncio.sleep(0.3)
    note(await p.js("document.querySelectorAll('details.pop[open]').length") == 0, "chat: Escape closes a menu")
    await p.js("document.querySelectorAll('details.pop[open]').forEach(d => d.open = false)")
    # send with Enter, Shift+Enter makes a new line
    await p.js("document.querySelector('textarea').focus()")
    await p.fill("textarea", "qa-chat: reply with exactly the single word PONG")
    await key(p, "Enter", shift=True); await asyncio.sleep(0.3)
    note(not await p.js("!!document.querySelector('.msg.user')"), "chat: Shift+Enter does not send")
    await p.fill("textarea", "qa-chat: reply with exactly the single word PONG")
    await key(p, "Enter"); await asyncio.sleep(1.0)
    note(await p.js("!!document.querySelector('.msg.user')"), "chat: Enter sends")
    note(await p.js("document.querySelector('textarea').value") == "", "chat: the box clears after sending")
    done = await p.wait_for("[...document.querySelectorAll('.acts .tag')].some(e => /completed|failed|cancelled/.test(e.innerText))", timeout=120)
    txt = await p.text(".chatmain, .chat")
    note(bool(done) and "PONG" in txt, "chat: the answer arrives", txt[-260:])
    url = await p.js("location.search")
    note("c=" in url, "chat: the address now points at this chat", url)
    cid = url.split("c=")[-1].split("&")[0]
    acts = await p.js("document.querySelector('.acts')?.innerText")
    note(all(x in (acts or "") for x in ("Copy answer", "Run again")) and "Cross" in (acts or ""), "chat: answer has Copy, Run again and a Cross button", acts)
    await p.shot("p2-chat-answer.png")
    note(not await p.overflow(), "chat: nothing overflows after an answer", (await p.overflow())[:4])
    # the list
    item = await p.js("document.querySelector('.conv.on, .conv .on, .convs .on')?.innerText || [...document.querySelectorAll('aside *, .side *, .convlist *')].find(e => e.innerText && e.innerText.startsWith('qa-chat'))?.innerText")
    note(item and "qa-chat" in item, "chat: the new chat is in the list with a title", item)
    await p.fill("input[placeholder='Search chats']", "qa-chat"); await asyncio.sleep(0.8)
    n = await p.js("[...document.querySelectorAll('button, a')].filter(e => (e.innerText||'').includes('qa-chat')).length")
    note(n >= 1, "chat: search finds it", n)
    await p.fill("input[placeholder='Search chats']", "zzzz-none"); await asyncio.sleep(0.8)
    note(await p.has("no chat") or await p.has("nothing"), "chat: search says when nothing matches", (await p.js("document.querySelector('input[placeholder=\"Search chats\"]').closest('div').parentElement.innerText"))[:120])
    await p.fill("input[placeholder='Search chats']", ""); await asyncio.sleep(0.6)
    # reload restores
    await p.goto(WEB + f"/chat?c={cid}", wait=3)
    note("PONG" in await p.text(".chatmain, .chat"), "chat: reloading the address restores the chat")
    # second message keeps context
    await p.fill("textarea", "What single word did you reply with just now? Answer with that word only.")
    await p.click("Send", wait=1.0)
    await p.wait_for("document.querySelectorAll('.acts').length >= 2", timeout=120)
    last = await p.js("[...document.querySelectorAll('.msg, .md')].pop()?.innerText")
    note(last and "PONG" in last.upper(), "chat: the agent remembers the earlier message", last)
    # stop a long one
    await p.fill("textarea", "Write a 1500-word essay about the history of bridges, slowly and in detail.")
    await p.click("Send", wait=4.0)
    note(await p.js("[...document.querySelectorAll('button')].some(b => b.innerText.trim() === 'Stop')"), "chat: a Stop button shows while it works")
    await p.click("Stop", wait=4.0)
    st = api.get(f"/conversations/{cid}").json()
    runs = st.get("runs") or []
    note(bool(runs) and runs[-1]["status"] == "cancelled", "chat: Stop cancels the run", [r["status"] for r in runs])
    await p.shot("p2-chat-stopped.png")
    # agent without a model
    nomodel = next((a for a in api.get("/agents").json() if not a["model"] and a["toolsets"]), None)
    if nomodel:
        await p.goto(WEB + "/chat", wait=2)
        await p.fill("select", nomodel["id"], nth=0, wait=0.8)
        await p.fill("textarea", "qa-chat: hello"); await p.click("Send", wait=3.0)
        t2 = await p.text(".chatmain, .chat")
        note("no model" in t2.lower() or "model" in (await p.js("document.querySelector('.err')?.innerText") or "").lower(), "chat: an agent with no model gives a clear message", (await p.js("document.querySelector('.err')?.innerText") or t2[-160:]))
        await p.shot("p2-chat-nomodel.png")
    # delete the qa chats
    p.dialogs.clear()
    await p.goto(WEB + f"/chat?c={cid}", wait=2.5)
    await p.click(sel="button[title='Delete chat']", wait=0) if False else None
    ok = await p.js("(function(){ const row = [...document.querySelectorAll('button[title=\"Delete chat\"]')].find(b => b.closest('div, li, a').innerText.includes('qa-chat')); if(!row) return false; row.click(); return true; })()")
    await asyncio.sleep(1.5)
    gone = api.get(f"/conversations/{cid}").status_code == 404
    note(ok and p.dialogs and gone, "chat: delete asks first and removes the chat", (ok, p.dialogs, gone))
    note(await p.js("!location.search.includes('" + cid + "')"), "chat: after deleting the open chat the page leaves it", await p.js("location.search"))
    for c in api.get("/conversations").json():
        if (c.get("title") or "").startswith("qa-chat") or (c.get("title") or "").startswith("qa-"): api.delete(f"/conversations/{c['id']}")
    probs = [x for x in p.take_problems() if "favicon" not in x[1]]
    note(not probs, "chat+tasks: no console errors or failed requests", probs)
    await p.close()
    json.dump(out, open(f"{OUT}/pass2d.json", "w"))
asyncio.run(main())
