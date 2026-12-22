import asyncio, json, sys, httpx
from cdp import Page
WEB = "http://localhost:3717"
api = httpx.Client(base_url="http://127.0.0.1:8717/api", timeout=30)
agent = next(a for a in api.get("/agents").json() if a["name"] == "BlackArc")
PAGES = [("chat", "/chat"), ("tasks-running", "/tasks?tab=running"), ("tasks-results", "/tasks?tab=results"),
         ("tasks-findings", "/tasks?tab=findings"), ("tasks-new", "/tasks?tab=new"), ("dashboard", "/dashboard"), ("agents", "/agents"),
         ("agent-edit", f"/agents/{agent['id']}"), ("teams", "/teams"), ("cross", "/cross"), ("tools", "/tools"), ("skills", "/skills"),
         ("mcp", "/mcp"), ("memory", "/memory"), ("models", "/providers")]

async def main():
    p = Page(); await p.start()
    report = {}
    for width, height in ((1440, 900), (1024, 800), (760, 900)):
        await p.size(width, height)
        for name, path in PAGES:
            await p.goto(WEB + path, wait=2.2)
            await p.shot(f"p1-{name}-{width}.png")
            report[f"{name}@{width}"] = {"problems": p.take_problems(), "overflow": await p.overflow()}
    await p.close()
    for k, v in report.items():
        if v["problems"] or v["overflow"]:
            print("==", k)
            for x in v["problems"]: print("   PROBLEM", x)
            for x in v["overflow"][:4]: print("   LAYOUT ", x)
            if len(v["overflow"]) > 4: print("   ... and", len(v["overflow"]) - 4, "more")
    print("pages checked:", len(report))
asyncio.run(main())
