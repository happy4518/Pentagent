"""Pass 3: the fixes from the December 2026 QA round, checked in a real browser.
Run with both servers up:  ../.venv/bin/python pass3.py   (items it creates are named qa-… and removed again)."""
import asyncio, httpx
from cdp import Page
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=30)
results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

INSIDE = """(function(sel){ const W = window.innerWidth; return [...document.querySelectorAll(sel)].filter(e => e.getClientRects().length)
  .map(e => e.getBoundingClientRect()).every(r => r.left >= -1 && r.right <= W + 1); })"""

async def main():
    p = Page(); await p.start()
    # ---- chat menus
    await p.goto(WEB + "/chat", wait=2.5)
    check("chat: page does not scroll sideways", not await p.js("document.querySelector('main').scrollWidth > document.querySelector('main').clientWidth + 1"))
    count = await p.js("document.querySelectorAll('.controls details.pop').length")
    check("chat: option menus are there", count >= 4, str(count))
    ok_one, ok_in = True, True
    for i in range(count):
        await p.js(f"document.querySelectorAll('.controls details.pop > summary')[{i}].click()")
        await asyncio.sleep(0.35)
        ok_one &= await p.js("document.querySelectorAll('.controls details.pop[open]').length") == 1
        ok_in &= bool(await p.js(INSIDE + "('.controls details.pop[open] .popbody')"))
    check("chat: only one menu is open at a time", ok_one)
    check("chat: every menu opens inside the window (1440)", ok_in)
    await p.shot("p3-chat-menu-1440.png")
    await p.send("Input.dispatchKeyEvent", type="keyDown", key="Escape", code="Escape", windowsVirtualKeyCode=27)
    await p.send("Input.dispatchKeyEvent", type="keyUp", key="Escape", code="Escape", windowsVirtualKeyCode=27)
    await asyncio.sleep(0.3)
    check("chat: Escape closes the menu", await p.js("document.querySelectorAll('.controls details.pop[open]').length") == 0)
    await p.js("document.querySelectorAll('.controls details.pop > summary')[0].click()"); await asyncio.sleep(0.3)
    await p.send("Input.dispatchMouseEvent", type="mousePressed", x=700, y=200, button="left", clickCount=1)
    await p.send("Input.dispatchMouseEvent", type="mouseReleased", x=700, y=200, button="left", clickCount=1)
    await asyncio.sleep(0.3)
    check("chat: a click elsewhere closes the menu", await p.js("document.querySelectorAll('.controls details.pop[open]').length") == 0)
    await p.fill(".work .list input", "zzzz-no-such-chat")
    check("chat: search with no match says so", await p.has("No chat matches"))
    await p.fill(".work .list input", "")
    check("chat: capability rows keep label and text side by side", await p.js(
        "[...document.querySelectorAll('.cando .can')].every(r => r.children[1].getBoundingClientRect().left > r.children[0].getBoundingClientRect().left + 40)"))

    # ---- chat with a long title: Rename stays reachable
    chats = api.get("/conversations?limit=300").json()
    long = max(chats, key=lambda c: len(c["title"])) if chats else None
    if long:
        for width in (1440, 1024):
            await p.size(width, 800)
            await p.goto(f"{WEB}/chat?c={long['id']}", wait=2.5)
            ok = await p.js("""(function(){ const b = [...document.querySelectorAll('.chathead .linkbtn')][0]; if (!b) return false;
              const r = b.getBoundingClientRect(), t = document.querySelector('.chat .title').getBoundingClientRect(); return r.width > 10 && r.right <= t.right + 1 && r.left >= t.left; })()""")
            check(f"chat: Rename is visible next to a long title ({width})", ok, long["title"][:40])
        await p.shot("p3-chat-long-title-1024.png")

    # ---- narrow chat: list is a drawer
    await p.size(760, 900)
    await p.goto(WEB + "/chat", wait=2.5)
    check("chat 760: the chat list is tucked away", not await p.js("!!document.querySelector('.work .list').getClientRects().length"))
    check("chat 760: nothing sticks out", not await p.overflow(), str(await p.overflow())[:200])
    ok_in = True
    for i in range(count):
        await p.js(f"document.querySelectorAll('.controls details.pop > summary')[{i}].click()")
        await asyncio.sleep(0.35)
        ok_in &= bool(await p.js(INSIDE + "('.controls details.pop[open] .popbody')"))
    check("chat 760: every menu opens inside the window", ok_in)
    await p.shot("p3-chat-menu-760.png")
    await p.js("document.querySelectorAll('.controls details.pop[open] > summary').forEach(s => s.click())")
    await p.click("Chats", sel=".mobilebar button")
    check("chat 760: the Chats button opens the list", await p.js("!!document.querySelector('.work .list').getClientRects().length"))
    await p.shot("p3-chat-drawer-760.png")

    # ---- tasks: "Who does it" stays in its column
    for width in (1280, 1024, 760):
        await p.size(width, 900)
        await p.goto(WEB + "/tasks?tab=new", wait=2)
        ok = await p.js("""(function(){ const s = document.querySelector('.seg'); const c = s.parentElement.getBoundingClientRect(), r = s.getBoundingClientRect(); return r.right <= c.right + 1; })()""")
        check(f"tasks: the mode buttons stay inside their column ({width})", ok)
    await p.shot("p3-tasks-new-760.png")

    # ---- dashboard chart
    await p.size(1440, 900)
    await p.goto(WEB + "/dashboard", wait=2.5)
    ok = await p.js("""[...document.querySelectorAll('.chart')].every(c => { const b = c.getBoundingClientRect();
      return [...c.querySelectorAll('.xaxis span')].every(s => { const r = s.getBoundingClientRect(); return r.left >= b.left && r.right <= b.right - 8; }); })""")
    check("dashboard: date labels stay inside the chart", ok)
    box = await p.js("(function(){ const cols = document.querySelectorAll('.chart')[1].querySelectorAll('.col'); const r = cols[cols.length-1].getBoundingClientRect(); return [r.left + r.width/2, r.top + r.height/2]; })()")
    await p.send("Input.dispatchMouseEvent", type="mouseMoved", x=box[0], y=box[1])
    await asyncio.sleep(0.4)
    ok = await p.js("""(function(){ const t = document.querySelector('.chart .tip'); if (!t) return false; const r = t.getBoundingClientRect(), b = t.closest('.chart').getBoundingClientRect(); return r.left >= b.left && r.right <= b.right; })()""")
    check("dashboard: the hover box of the last day stays inside the chart", ok)
    await p.shot("p3-dashboard-hover.png")
    check("dashboard: page does not scroll sideways while hovering", not await p.js("document.querySelector('main').scrollWidth > document.querySelector('main').clientWidth + 1"))

    # ---- agents: tags on one line; a new agent gets a working model
    await p.goto(WEB + "/agents", wait=2)
    check("agents: no tag wraps onto two lines", await p.js("[...document.querySelectorAll('.card .tag')].every(t => t.getBoundingClientRect().height < 26)"))
    for a in api.get("/agents").json():
        if a["name"] == "qa-new-agent": api.delete(f"/agents/{a['id']}")
    await p.fill("form.row input", "qa-new-agent")
    await p.click("Create agent")
    await p.wait_for("location.pathname.startsWith('/agents/') && location.pathname.length > 9", timeout=10)
    made = next((a for a in api.get("/agents").json() if a["name"] == "qa-new-agent"), None)
    check("agents: a new agent starts with a provider and a model", bool(made and made["provider_id"] and made["model"]), str(made and (made["provider_id"], made["model"])))
    await asyncio.sleep(1.5)
    check("agent editor: tools have plain names and whole descriptions", await p.has("Sub-agents") and not await p.has("delegat\n"))
    # unsaved changes: leaving asks first
    await p.fill("textarea", "qa unsaved edit")
    p.dialogs.clear()
    await p.click("Agents", sel="nav.side a")
    await asyncio.sleep(0.8)
    check("agent editor: leaving with unsaved changes asks first", any("unsaved" in str(d).lower() for d in p.dialogs), str(p.dialogs)[:120])
    if made: api.delete(f"/agents/{made['id']}")

    # ---- teams: the lead is not offered as a member
    await p.goto(WEB + "/teams", wait=2)
    await p.click("New team")
    lead = api.get("/agents").json()[0]
    await p.fill(".panel select", lead["id"])
    await asyncio.sleep(0.4)
    names = await p.js("[...document.querySelectorAll('.panel .toolgrid label b')].map(b => b.innerText)")
    check("teams: the lead is not listed among the members", lead["name"] not in names, f"{lead['name']} in {names}")

    # ---- empty search states
    await p.goto(WEB + "/tools", wait=2)
    await p.fill(".head input", "zzzz-no-such-tool")
    check("tools: search with no match says so", await p.has("No tool matches"))
    await p.goto(WEB + "/skills", wait=2)
    await p.fill(".head input", "zzzz-no-such-skill")
    check("skills: search with no match says so", await p.has("No skill matches"))

    # ---- narrow navigation
    await p.size(760, 900)
    await p.goto(WEB + "/agents", wait=2)
    check("760: the menu is a bar across the top", await p.js("document.querySelector('nav.side').getBoundingClientRect().width > 700 && document.querySelector('nav.side').getBoundingClientRect().height < 80"))
    await p.goto(WEB + "/providers", wait=2.5)
    check("models 760: nothing sticks out", not await p.overflow(), str(await p.overflow())[:200])
    await p.shot("p3-models-760.png")

    problems = [x for x in p.take_problems() if "409" not in str(x)]
    check("no console errors or failed requests during the pass", not problems, str(problems)[:300])
    await p.close()
    bad = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(bad)} of {len(results)} checks passed")
asyncio.run(main())
