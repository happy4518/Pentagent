"""Pass 4: one real chat message through the UI. Proves live output arrives whole, a double Enter sends once,
and a follow-up remembers the first message. It never deletes: the chat "qa-stream-check" stays until you remove it."""
import asyncio, httpx
from cdp import Page
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=30)


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))


async def enter(p):
    for kind in ("keyDown", "keyUp"):
        await p.send("Input.dispatchKeyEvent", type=kind, key="Enter", code="Enter", windowsVirtualKeyCode=13,
                     text="\r" if kind == "keyDown" else "")


IDLE = "!document.querySelector('.composer button.ghost')"   # the Stop button is gone


async def main():
    before = {c["id"] for c in api.get("/conversations?limit=300").json()}
    p = Page()
    await p.start()
    await p.goto(WEB + "/chat", wait=2.5)
    await p.fill(".composer textarea", "qa-stream-check (safe to delete): reply with exactly this line and nothing else: "
                                       "QA-STREAM-OK alpha beta gamma delta")
    await p.js("document.querySelector('.composer textarea').focus()")
    await enter(p)
    await enter(p)          # a double Enter
    await p.wait_for("new URLSearchParams(location.search).get('c')", timeout=20)
    await p.wait_for("document.querySelector('.chat .log').innerText.split('QA-STREAM-OK alpha beta gamma delta').length > 2 && " + IDLE,
                     timeout=120, every=0.5)
    new = [c for c in api.get("/conversations?limit=300").json() if c["id"] not in before]
    check("chat: a double Enter starts one chat, not two", len(new) == 1, str(len(new)))
    conv = api.get(f"/conversations/{new[0]['id']}").json() if new else {"runs": []}
    check("chat: and one run in it", len(conv["runs"]) == 1, str(len(conv["runs"])))
    run = conv["runs"][0] if conv["runs"] else {}
    check("chat: the run completed", run.get("status") == "completed", str(run.get("status")))
    shown = await p.text(".chat .log")
    answer = (run.get("output") or "").strip()
    check("chat: the answer on screen is the whole answer", answer != "" and answer in shown, repr(answer[:80]))
    check("chat: nothing is left showing as running", not await p.js("!!document.querySelector('.chat .log .dot')"))
    await p.fill(".composer textarea", "What was the second word after QA-STREAM-OK in your last reply? Answer with that word only.")
    await p.click("Send", sel=".composer button")
    await p.wait_for("document.querySelectorAll('.chat .log .msg.user').length >= 2 && " + IDLE, timeout=120, every=0.5)
    await asyncio.sleep(1)
    conv = api.get(f"/conversations/{new[0]['id']}").json() if new else {"runs": []}
    last = conv["runs"][-1] if conv["runs"] else {}
    check("chat: the follow-up remembers the first message", "beta" in (last.get("output") or "").lower(), repr((last.get("output") or "")[:80]))
    await p.shot("p4-chat-live.png")
    problems = p.take_problems()
    check("chat: no console errors or failed requests", not problems, str(problems)[:300])
    await p.close()


asyncio.run(main())
