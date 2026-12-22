"""Tiny Chrome DevTools driver for QA: load pages, click, type, screenshot, and collect errors."""
import asyncio, base64, json, os, shutil, subprocess, time, urllib.request
import websockets

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")   # screenshots and the throwaway browser profile; not kept in git
os.makedirs(OUT, exist_ok=True)


class Page:
    def __init__(self, port=9333):
        self.port, self.n, self.waiting, self.problems, self.proc = port, 0, {}, [], None
        self.requests = {}
        self.dialogs, self.accept_dialogs = [], True

    async def start(self, width=1440, height=900):
        profile = os.path.join(OUT, f"profile-{self.port}")
        shutil.rmtree(profile, ignore_errors=True)
        self.proc = subprocess.Popen(["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                                      f"--remote-debugging-port={self.port}", f"--user-data-dir={profile}", "about:blank"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json"))
                page = next(t for t in tabs if t["type"] == "page")
                break
            except Exception:
                await asyncio.sleep(0.25)
        self.ws = await websockets.connect(page["webSocketDebuggerUrl"], max_size=None)
        self.reader = asyncio.create_task(self._read())
        for d in ("Page", "Runtime", "Log", "Network"):
            await self.send(f"{d}.enable")
        await self.size(width, height)

    async def _read(self):
        async for raw in self.ws:
            m = json.loads(raw)
            if "id" in m:
                fut = self.waiting.pop(m["id"], None)
                if fut and not fut.done():
                    fut.set_result(m)
                continue
            p, method = m.get("params", {}), m.get("method")
            if method == "Runtime.exceptionThrown":
                d = p["exceptionDetails"]
                self.problems.append(("exception", (d.get("exception", {}).get("description") or d.get("text", ""))[:400]))
            elif method == "Runtime.consoleAPICalled" and p["type"] in ("error", "warning"):
                text = " ".join(str(a.get("value", a.get("description", ""))) for a in p["args"])[:400]
                self.problems.append((f"console.{p['type']}", text))
            elif method == "Log.entryAdded" and p["entry"]["level"] == "error":
                self.problems.append(("log", f"{p['entry'].get('text', '')[:300]} {p['entry'].get('url', '')}"))
            elif method == "Page.javascriptDialogOpening":
                self.dialogs.append(p.get("message", ""))
                asyncio.create_task(self.send("Page.handleJavaScriptDialog", accept=self.accept_dialogs))
            elif method == "Network.requestWillBeSent":
                self.requests[p["requestId"]] = (p["request"]["method"], p["request"]["url"])
            elif method == "Network.responseReceived" and p["response"]["status"] >= 400:
                meth, url = self.requests.get(p["requestId"], ("?", p["response"]["url"]))
                self.problems.append(("http", f"{p['response']['status']} {meth} {url}"))
            elif method == "Network.loadingFailed" and not p.get("canceled"):
                meth, url = self.requests.get(p["requestId"], ("?", "?"))
                self.problems.append(("netfail", f"{p.get('errorText')} {meth} {url}"))

    async def send(self, method, **params):
        self.n += 1
        fut = asyncio.get_event_loop().create_future()
        self.waiting[self.n] = fut
        await self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        m = await asyncio.wait_for(fut, 60)
        if "error" in m:
            raise RuntimeError(f"{method}: {m['error']}")
        return m["result"]

    async def size(self, width, height):
        self.w, self.h = width, height
        await self.send("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=False)

    async def goto(self, url, wait=1.6):
        await self.send("Page.navigate", url=url)
        await asyncio.sleep(wait)

    async def js(self, expr):
        r = await self.send("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", str(r["exceptionDetails"]))[:300])
        return r["result"].get("value")

    async def shot(self, name, full=False):
        params = {"format": "png"}
        if full:
            h = await self.js("Math.max(document.documentElement.scrollHeight, ...[...document.querySelectorAll('main, .chatmain, .scroll')].map(e => e.scrollHeight))")
            await self.send("Emulation.setDeviceMetricsOverride", width=self.w, height=min(int(h) + 40, 4000), deviceScaleFactor=1, mobile=False)
            await asyncio.sleep(0.3)
        data = (await self.send("Page.captureScreenshot", **params))["data"]
        path = os.path.join(OUT, name)
        open(path, "wb").write(base64.b64decode(data))
        if full:
            await self.size(self.w, self.h)
        return path

    FIND = """
    (function(sel, text, nth){
      let els = [...document.querySelectorAll(sel || 'button, a, summary, [role=button], label, .tabs button')];
      if (text) els = els.filter(e => (e.innerText || e.value || '').trim().replace(/\\s+/g,' ').toLowerCase().includes(text.toLowerCase()));
      els = els.filter(e => e.getClientRects().length);
      return els[nth || 0] || null;
    })"""

    async def click(self, text=None, sel=None, nth=0, wait=0.5):
        ok = await self.js(f"(function(){{ const e = {self.FIND}({json.dumps(sel)}, {json.dumps(text)}, {nth}); if(!e) return false; e.scrollIntoView({{block:'center'}}); e.click(); return true; }})()")
        await asyncio.sleep(wait)
        if not ok:
            self.problems.append(("missing", f"nothing to click: text={text!r} sel={sel!r}"))
        return ok

    async def fill(self, sel, value, nth=0, wait=0.15):
        ok = await self.js(f"""(function(){{
          const e = [...document.querySelectorAll({json.dumps(sel)})].filter(e => e.getClientRects().length)[{nth}];
          if(!e) return false;
          const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
          Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, {json.dumps(value)});
          e.dispatchEvent(new Event(e.tagName === 'SELECT' ? 'change' : 'input', {{bubbles:true}}));
          return true; }})()""")
        await asyncio.sleep(wait)
        if not ok:
            self.problems.append(("missing", f"nothing to fill: {sel!r}[{nth}]"))
        return ok

    async def text(self, sel="main"):
        return await self.js(f"(document.querySelector({json.dumps(sel)}) || document.body).innerText")

    async def overflow(self):
        """Things that stick out of the window or out of their own box."""
        return await self.js("""(function(){
          const out = [], W = window.innerWidth;
          if (document.documentElement.scrollWidth > W + 1) out.push('PAGE scrolls sideways: ' + document.documentElement.scrollWidth + ' > ' + W);
          for (const e of document.querySelectorAll('body *')) {
            const r = e.getBoundingClientRect();
            if (!r.width || !r.height) continue;
            if (e.closest('details:not([open])') && !e.closest('summary')) continue;   // inside a closed menu or fold: not on screen
            const cs = getComputedStyle(e);
            const label = e.tagName.toLowerCase() + (e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\\s+/).join('.') : '') + ' "' + (e.innerText || '').trim().slice(0, 40).replace(/\\n/g, ' ') + '"';
            if (r.right > W + 2 && r.left < W) {
              let p = e.parentElement, clipped = false;
              while (p) { const pc = getComputedStyle(p); if (pc.overflowX !== 'visible') { const pr = p.getBoundingClientRect(); if (pr.right <= W + 2) clipped = true; break; } p = p.parentElement; }
              if (!clipped) out.push('off-screen right: ' + label + ' right=' + Math.round(r.right));
            }
            if (cs.overflowX === 'visible' && e.scrollWidth > e.clientWidth + 3 && e.clientWidth > 0 && !['inline'].includes(cs.display) && e.children.length === 0)
              out.push('text spills its box: ' + label + ' ' + e.scrollWidth + '>' + e.clientWidth);
          }
          return [...new Set(out)].slice(0, 25);
        })()""")

    async def wait_for(self, expr, timeout=20, every=0.4):
        """Wait until a JS expression is truthy; returns its value or None."""
        t = time.time()
        while time.time() - t < timeout:
            v = await self.js(expr)
            if v:
                return v
            await asyncio.sleep(every)
        self.problems.append(("timeout", f"never true: {expr[:120]}"))
        return None

    async def has(self, text, sel="body"):
        return await self.js(f"(document.querySelector({json.dumps(sel)}) || document.body).innerText.toLowerCase().includes({json.dumps(text.lower())})")

    def take_problems(self):
        p, self.problems = self.problems, []
        return p

    async def close(self):
        try:
            await self.ws.close()
        finally:
            self.proc.terminate()
