"""A few read-only screenshots of states that need a click first (nothing is created or changed)."""
import asyncio
from cdp import Page
WEB = "http://localhost:3717"
async def main():
    p = Page(); await p.start()
    await p.size(760, 900)
    await p.goto(WEB + "/chat", wait=2.5)
    await p.click("Chats", sel=".mobilebar button")
    await p.shot("look-chat-drawer-760.png")
    await p.size(1440, 900)
    await p.goto(WEB + "/chat", wait=2.5)
    n = await p.js("document.querySelectorAll('.controls details.pop').length")
    await p.js(f"document.querySelectorAll('.controls details.pop > summary')[{n - 1}].click()")
    await asyncio.sleep(0.4)
    await p.shot("look-chat-menu-1440.png")
    print("problems:", p.take_problems())
    await p.close()
asyncio.run(main())
