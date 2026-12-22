"""Pass 5: read-only checks of wording and small states (creates and changes nothing)."""
import asyncio, re, httpx
from cdp import Page
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=30)


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))


async def main():
    p = Page()
    await p.start()
    await p.goto(WEB + "/tasks?tab=results", wait=2.5)
    text = await p.text("main")
    check("tasks: counts read '1 finding' / '1 file', never '1 findings'", not re.search(r"\b1\s+(findings|files)\b", text), text[:0])
    await p.goto(WEB + "/dashboard", wait=2.5)
    check("dashboard: recent runs have an Open link per row, dates are plain text",
          await p.js("document.querySelectorAll('a.linkbtn').length > 0 && ![...document.querySelectorAll('td a')].some(a => /\\d{1,2}:\\d{2}/.test(a.innerText))"))
    agents = api.get("/agents").json()
    providers = {x["id"]: x for x in api.get("/providers").json()}
    empty = next((a for a in agents if not a["model"] and providers.get(a["provider_id"], {}).get("kind") not in ("claude-code", "codex", "gemini-cli")), None)
    await p.goto(WEB + "/agents", wait=2)
    if empty:
        check("agents: an agent without a model is marked 'no model yet'", await p.has("no model yet"))
        await p.goto(f"{WEB}/agents/{empty['id']}", wait=2.5)
        check("agent editor: it says the agent cannot run without a model", await p.has("cannot run without one"))
    await p.goto(WEB + "/chat", wait=2.5)
    chats = api.get("/conversations?limit=300").json()
    live = {a["id"] for a in agents} | {t["id"] for t in api.get("/teams").json()}
    if any((c.get("team_id") or c.get("agent_id")) not in live for c in chats):
        check("chat list: a chat whose agent or team is gone says so", await p.has("deleted agent") or await p.has("deleted team"))
    await p.goto(WEB + "/memory", wait=2)
    check("memory: the page shows its files", await p.js("document.querySelectorAll('main textarea').length > 0"))
    await p.goto(WEB + "/mcp", wait=2)
    check("mcp: connected servers are listed with their buttons", await p.has("Check now"))
    await p.goto(WEB + "/cross", wait=2)
    check("cross: Add is disabled until a provider and model are chosen",
          await p.js("[...document.querySelectorAll('main button')].filter(b => b.innerText.trim() === 'Add').every(b => b.disabled)"))
    problems = p.take_problems()
    check("no console errors or failed requests", not problems, str(problems)[:300])
    await p.close()


asyncio.run(main())
