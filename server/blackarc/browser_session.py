"""A real browser the agents share with you — with several isolated sessions at once.

One headful Chromium runs on a virtual display (Xvfb). Inside it the agents can open several **sessions** (tabs),
each with its own isolated cookies, so one run can be logged in as user A in session "A" and user B in session "B" —
exactly what access-control / IDOR testing needs. Agents drive the sessions over the Chrome DevTools Protocol
(navigate, click, type, read). The web app streams any session live and forwards a person's clicks and keys, so when
a run hits a step only a human can do — a CAPTCHA, a login, a one-time code — the agent calls ``request_human`` and
the person finishes it in the live view, then the run continues.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import threading
import time
import urllib.request
from typing import Any, Optional

import websockets

from . import config

DISPLAY = os.environ.get("BLACKARC_BROWSER_DISPLAY", ":99")
CDP_PORT = int(os.environ.get("BLACKARC_BROWSER_PORT", "9242"))
PROFILE = config.DATA / "browser-profile"
WIDTH, HEIGHT = 1280, 800
HUMAN_TIMEOUT = 900


class _Tab:
    """One session: an isolated browser context + its page, with its own CDP connection and latest frame."""
    def __init__(self, name: str, context_id: Optional[str], target_id: str, ws) -> None:
        self.name = name
        self.context_id = context_id
        self.target_id = target_id
        self.ws = ws
        self.n = 0
        self.waiting: dict[int, asyncio.Future] = {}
        self.reader: Optional[asyncio.Task] = None
        self.frame_b64 = ""
        self.frame_seq = 0
        self.url = ""
        self.title = ""
        self.captcha = False


class BrowserSession:
    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self._run_loop, daemon=True, name="browser-loop").start()
        self._lock = threading.Lock()
        self._xvfb: Optional[subprocess.Popen] = None
        self._chrome: Optional[subprocess.Popen] = None
        self.browser_ws = None
        self._bn = 0
        self._bwaiting: dict[int, asyncio.Future] = {}
        self._breader: Optional[asyncio.Task] = None
        self.sessions: dict[str, _Tab] = {}
        self._connected = False
        # Human-handoff slots, one per browser session, so two runs that each hit a CAPTCHA/login in their own
        # session don't overwrite each other's request and a single Resume doesn't wake both. The UI shows the
        # oldest pending one at a time (FIFO); resolving it reveals the next.
        self._handoffs: dict[int, dict] = {}   # unique id -> pending handoff (not keyed by session, so none collide)
        self._handoff_n = 0
        self._handoff_lock = threading.Lock()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def _call(self, coro, timeout: float = 30.0):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=timeout)

    # ----- browser-level CDP (Target.*) -----
    async def _bsend(self, method: str, **params) -> Any:
        self._bn += 1
        mid = self._bn
        fut = self.loop.create_future()
        self._bwaiting[mid] = fut
        await self.browser_ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        return await asyncio.wait_for(fut, timeout=25)

    async def _bread(self) -> None:
        try:
            async for raw in self.browser_ws:
                m = json.loads(raw)
                fut = self._bwaiting.pop(m.get("id"), None) if "id" in m else None
                if fut and not fut.done():
                    fut.set_exception(RuntimeError(m["error"]["message"])) if "error" in m else fut.set_result(m.get("result"))
        except Exception:
            pass
        finally:
            self._connected = False

    # ----- tab-level CDP -----
    async def _tsend(self, tab: _Tab, method: str, **params) -> Any:
        tab.n += 1
        mid = tab.n
        fut = self.loop.create_future()
        tab.waiting[mid] = fut
        await tab.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        return await asyncio.wait_for(fut, timeout=25)

    async def _ack(self, tab: _Tab, session_id: str) -> None:
        try:
            tab.n += 1
            await tab.ws.send(json.dumps({"id": tab.n, "method": "Page.screencastFrameAck",
                                          "params": {"sessionId": session_id}}))
        except Exception:
            pass

    async def _tread(self, tab: _Tab) -> None:
        try:
            async for raw in tab.ws:
                m = json.loads(raw)
                if "id" in m:
                    fut = tab.waiting.pop(m["id"], None)
                    if fut and not fut.done():
                        fut.set_exception(RuntimeError(m["error"]["message"])) if "error" in m else fut.set_result(m.get("result"))
                elif m.get("method") == "Page.screencastFrame":
                    p = m["params"]
                    tab.frame_b64 = p["data"]
                    tab.frame_seq += 1
                    # ack on a separate task — awaiting the send here would stall the read loop
                    # under a fast screencast and responses (navigate, evaluate) would never be read.
                    asyncio.create_task(self._ack(tab, p["sessionId"]))
        except Exception:
            pass

    # ----- lifecycle -----
    def _alive(self) -> bool:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2)
            return True
        except Exception:
            return False

    def _launch(self) -> None:
        if not os.path.exists(f"/tmp/.X11-unix/X{DISPLAY.lstrip(':')}"):
            self._xvfb = subprocess.Popen(["Xvfb", DISPLAY, "-screen", "0", f"{WIDTH}x{HEIGHT}x24"],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
        PROFILE.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "DISPLAY": DISPLAY}
        self._chrome = subprocess.Popen(
            ["chromium", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
             "--no-default-browser-check", "--disable-features=Translate",
             f"--window-size={WIDTH},{HEIGHT}", f"--remote-debugging-port={CDP_PORT}",
             "--remote-allow-origins=*", f"--user-data-dir={PROFILE}", "about:blank"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            if self._alive():
                return
            time.sleep(0.25)
        raise RuntimeError("Chromium did not come up")

    async def _connect_browser(self) -> None:
        ver = json.load(urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=3))
        self.browser_ws = await websockets.connect(ver["webSocketDebuggerUrl"], max_size=None)
        self._breader = asyncio.create_task(self._bread())

    async def _create_tab(self, name: str) -> _Tab:
        ctx = await self._bsend("Target.createBrowserContext", disposeOnDetach=False)  # isolated cookies
        cid = ctx.get("browserContextId")
        t = await self._bsend("Target.createTarget", url="about:blank", browserContextId=cid)
        tid = t["targetId"]
        ws = await websockets.connect(f"ws://127.0.0.1:{CDP_PORT}/devtools/page/{tid}", max_size=None)
        tab = _Tab(name, cid, tid, ws)
        tab.reader = asyncio.create_task(self._tread(tab))
        for d in ("Page", "Runtime", "DOM", "Network"):
            await self._tsend(tab, f"{d}.enable")
        await self._tsend(tab, "Emulation.setDeviceMetricsOverride", width=WIDTH, height=HEIGHT, deviceScaleFactor=1, mobile=False)
        await self._tsend(tab, "Page.startScreencast", format="jpeg", quality=55, maxWidth=WIDTH, maxHeight=HEIGHT, everyNthFrame=1)
        self.sessions[name] = tab
        return tab

    def ensure_started(self) -> None:
        with self._lock:
            if self._connected and self.browser_ws is not None and self._alive():
                if not self.sessions:
                    self._call(self._create_tab("A"), timeout=40)
                return
            relaunched = not self._alive()
            if relaunched:
                self._launch()
            old = list(self.sessions.values())
            for tab in old:   # close the stale page websockets before rebuilding the browser connection
                try:
                    self._call(tab.ws.close(), timeout=3)
                except Exception:
                    pass
            self.sessions = {}
            self._call(self._connect_browser(), timeout=40)
            # Dispose the previous connection's targets + isolated contexts so they don't accumulate in a still-alive
            # Chromium across every ws-drop/reconnect. (After a relaunch the old ids are gone, so these just no-op.)
            if not relaunched:
                for tab in old:
                    for method, kw in (("Target.closeTarget", {"targetId": tab.target_id}),
                                       ("Target.disposeBrowserContext", {"browserContextId": tab.context_id})):
                        if method.endswith("Context") and not tab.context_id:
                            continue
                        try:
                            self._call(self._bsend(method, **kw), timeout=5)
                        except Exception:
                            pass
            self._call(self._create_tab("A"), timeout=40)
            self._connected = True

    def running(self) -> bool:
        return self._connected and self._alive()

    def _tab(self, session: str = "A") -> _Tab:
        self.ensure_started()
        name = (session or "A").strip() or "A"
        if name not in self.sessions:
            with self._lock:
                if name not in self.sessions:
                    self._call(self._create_tab(name), timeout=40)
        return self.sessions[name]

    def create_session(self, name: str) -> list[str]:
        self._tab(name)
        return list(self.sessions)

    def close_session(self, name: str) -> list[str]:
        tab = self.sessions.pop(name, None)
        if tab is not None:
            async def _shut():
                try:
                    await tab.ws.close()
                except Exception:
                    pass
                try:
                    await self._bsend("Target.closeTarget", targetId=tab.target_id)
                    if tab.context_id:
                        await self._bsend("Target.disposeBrowserContext", browserContextId=tab.context_id)
                except Exception:
                    pass
            try:
                self._call(_shut(), timeout=10)
            except Exception:
                pass
        with self._lock:
            if not self.sessions and self._connected:   # keep at least one session alive (no double-create race)
                self._call(self._create_tab("A"), timeout=40)
        return list(self.sessions)

    def stop(self) -> None:
        with self._lock:
            for tab in list(self.sessions.values()):
                try:
                    self._call(tab.ws.close(), timeout=4)
                except Exception:
                    pass
            self.sessions = {}
            try:
                if self.browser_ws is not None:
                    self._call(self.browser_ws.close(), timeout=4)
            except Exception:
                pass
            self.browser_ws = None
            self._connected = False
            for p in (self._chrome, self._xvfb):
                try:
                    if p is not None:
                        p.terminate()
                except Exception:
                    pass
            self._chrome = self._xvfb = None

    # ----- actions (session-aware, safe from any thread) -----
    def navigate(self, url: str, session: str = "A") -> dict:
        tab = self._tab(session)
        if not url.startswith(("http://", "https://", "data:", "about:")):
            url = "https://" + url
        self._call(self._tsend(tab, "Page.navigate", url=url), timeout=40)
        # The screencast is already running from _create_tab and survives same-target navigation; re-issuing
        # Page.startScreencast here raced the in-flight navigation ("Not attached to an active page").
        time.sleep(1.2)
        return self.page_info(session)

    def _eval(self, tab: _Tab, expr: str) -> Any:
        r = self._call(self._tsend(tab, "Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True), timeout=25)
        return (r or {}).get("result", {}).get("value")

    def eval_js(self, expr: str, session: str = "A") -> Any:
        return self._eval(self._tab(session), expr)

    def page_info(self, session: str = "A") -> dict:
        tab = self._tab(session)
        info = self._eval(tab, (
            "({url: location.href, title: document.title, "
            "text: (document.body ? document.body.innerText : '').slice(0, 4000), "
            "captcha: !!(document.querySelector('iframe[src*=\"recaptcha\"], iframe[src*=\"hcaptcha\"], "
            "iframe[title*=\"captcha\" i], .g-recaptcha, #challenge-stage, [class*=\"captcha\" i]'))})")) or {}
        tab.url, tab.title, tab.captcha = info.get("url", ""), info.get("title", ""), bool(info.get("captcha"))
        return {"session": tab.name, **info}

    def click_xy(self, x: float, y: float, session: str = "A") -> None:
        tab = self._tab(session)
        for t in ("mousePressed", "mouseReleased"):
            self._call(self._tsend(tab, "Input.dispatchMouseEvent", type=t, x=x, y=y, button="left", clickCount=1), timeout=15)

    def move_xy(self, x: float, y: float, session: str = "A") -> None:
        self._call(self._tsend(self._tab(session), "Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y), timeout=15)

    def scroll(self, x: float, y: float, dy: float, session: str = "A") -> None:
        self._call(self._tsend(self._tab(session), "Input.dispatchMouseEvent", type="mouseWheel", x=x, y=y, deltaX=0, deltaY=dy), timeout=15)

    def click_selector(self, selector: str, session: str = "A") -> dict:
        tab = self._tab(session)
        expr = (f"(()=>{{const el=document.querySelector({json.dumps(selector)}); if(!el) return null;"
                "el.scrollIntoView({block:'center'}); const r=el.getBoundingClientRect();"
                "return {x:r.x+r.width/2, y:r.y+r.height/2};}})()")
        found = self._eval(tab, expr) or (time.sleep(0.4) or self._eval(tab, expr))
        if not found:
            return {"ok": False, "error": f"no element matches {selector}"}
        self.click_xy(found["x"], found["y"], session)
        return {"ok": True, "clicked": selector, "session": tab.name}

    def type_text(self, text: str, session: str = "A") -> None:
        tab = self._tab(session)
        for ch in text:
            self._call(self._tsend(tab, "Input.dispatchKeyEvent", type="keyDown", text=ch), timeout=15)
            self._call(self._tsend(tab, "Input.dispatchKeyEvent", type="keyUp", text=ch), timeout=15)

    def type_selector(self, selector: str, text: str, session: str = "A") -> dict:
        r = self.click_selector(selector, session)
        if not r.get("ok"):
            return r
        time.sleep(0.1)
        self.type_text(text, session)
        return {"ok": True, "typed_into": selector, "session": session}

    def key(self, key_name: str, session: str = "A") -> None:
        tab = self._tab(session)
        text = {"Enter": "\r", "Tab": "\t", "Backspace": "\b"}.get(key_name, "")
        for t in ("keyDown", "keyUp"):
            self._call(self._tsend(tab, "Input.dispatchKeyEvent", type=t, key=key_name, text=text), timeout=15)

    def screenshot_b64(self, session: str = "A") -> Optional[str]:
        if not self._connected or session not in self.sessions:
            return None
        try:
            r = self._call(self._tsend(self.sessions[session], "Page.captureScreenshot", format="jpeg", quality=55), timeout=15)
            return (r or {}).get("data")
        except Exception:
            return None

    def get_frame(self, session: str = "A") -> tuple[int, str]:
        tab = self.sessions.get(session)
        return (tab.frame_seq, tab.frame_b64) if tab else (0, "")

    # ----- human handoff (shared across sessions) -----
    def request_human(self, reason: str, run_id: Optional[str] = None, session: str = "A") -> str:
        from . import runtime
        from .db import ctf_mode
        if ctf_mode():
            # Offensive mode runs fully autonomously with nobody watching — never block waiting for a human (that would
            # hang the whole run for up to HUMAN_TIMEOUT). Log the moment for the trace, then tell the agent to proceed.
            if run_id:
                runtime.emit(run_id, "attention", reason=reason[:500], url="", session=(session or "A"))
                runtime.emit(run_id, "attention_done", note="autonomous offensive mode: no human — working around it")
            return ("No human is available (autonomous offensive mode). Do not wait: work around this on your own — "
                    "try another payload, port, parameter, credential, service or technique, or skip this gate.")
        sess = (session or "A").strip() or "A"
        url = ""
        try:
            url = self.page_info(session).get("url", "")
        except Exception:
            pass
        # Keyed by a unique id, NOT the session name: two runs that both hand off on the same session each get their
        # own slot and Event, so the second can't clobber the first (which would block the first for the full timeout).
        with self._handoff_lock:
            self._handoff_n += 1
            hid = self._handoff_n
            entry = {"id": hid, "reason": reason[:500], "run_id": run_id, "since": time.time(), "url": url,
                     "session": sess, "_event": threading.Event()}
            self._handoffs[hid] = entry
        if run_id:
            runtime.emit(run_id, "attention", reason=reason[:500], url=url, session=sess)
        resolved = "timeout"
        end = time.time() + HUMAN_TIMEOUT
        while time.time() < end:
            if entry["_event"].wait(timeout=1.0):
                resolved = "resume"
                break
            if run_id and runtime.is_cancelled(run_id):
                resolved = "cancel"
                break
        with self._handoff_lock:
            self._handoffs.pop(hid, None)
        if resolved == "resume":
            note = entry.get("_note") or "A person completed the step."
            if run_id:
                runtime.emit(run_id, "attention_done", note=note[:300])
            return note
        if resolved == "cancel":
            return "The run was cancelled while waiting for a person."
        if run_id:
            runtime.emit(run_id, "attention_done", note="timed out")
        return "No one responded in time; continuing without the manual step."

    def resume(self, note: str = "", session: Optional[str] = None) -> bool:
        """Mark one pending handoff done. With a session name, resolve the oldest for that session; else the oldest
        pending overall. Each handoff has its own slot, so this never wakes an unrelated waiter."""
        with self._handoff_lock:
            pending = sorted(self._handoffs.values(), key=lambda e: e["since"])
            if session:
                sess = (session or "").strip()
                entry = next((e for e in pending if e["session"] == sess), None)
            else:
                entry = pending[0] if pending else None
            if entry is None:
                return False
            entry["_note"] = note or "A person completed the step."
            entry["_event"].set()
        return True

    def attention(self) -> Optional[dict]:
        """The oldest pending handoff (the one the UI banner shows), without the internal Event/note fields."""
        with self._handoff_lock:
            entry = min(self._handoffs.values(), key=lambda e: e["since"], default=None)
            if entry is None:
                return None
            return {k: v for k, v in entry.items() if not k.startswith("_")}

    def status(self) -> dict:
        # Read-only and eval-free: this is polled ~once a second by the UI, so it must never run page JS (which can
        # hang on a dialog) nor iterate the live dict (which agents mutate). Stored url/title/captcha are kept fresh
        # by navigate() and page_info(); a list() snapshot avoids "dictionary changed size during iteration".
        tabs = [{"name": name, "url": tab.url, "title": tab.title, "captcha": tab.captcha}
                for name, tab in list(self.sessions.items())]
        return {"running": self.running(), "width": WIDTH, "height": HEIGHT,
                "sessions": tabs, "attention": self.attention()}


SESSION = BrowserSession()
