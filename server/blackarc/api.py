"""HTTP API for the web app."""
import asyncio
import json
import logging
import re
import threading
import time
from contextlib import asynccontextmanager
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlmodel import select

from . import config, cross, findings, mcp_servers, reports, roster, runtime, teams, teamtalk, toolkit
from . import skills as skill_store
from .db import Agent, AgentVersion, Conversation, Finding, Knowledge, McpServer, Provider, RepeaterRequest, Setting, Run, RunEvent, Task, Team, TestAccount, ctf_mode, init_db, session, set_ctf_mode
from .providers import KINDS, cli_tools, detect_local, list_models
from .templates import TEMPLATES

@asynccontextmanager
async def _lifespan(_app):
    # Install the bundled skills into the data folder in the background; agents with the skills toolset read them.
    def _sync():
        try:
            from tools.skills_sync import sync_skills
            sync_skills(quiet=True)
        except Exception:
            logging.getLogger("blackarc").warning("Skill sync failed", exc_info=True)
    threading.Thread(target=_sync, daemon=True, name="blackarc-skill-sync").start()
    yield
    # Shutdown: stop the mitmdump child so it doesn't outlive the app and keep holding the proxy port (which would
    # make the next start fail to bind). It is spawned in its own process group, so nothing else reaps it.
    try:
        from . import proxy
        proxy.stop()
    except Exception:
        logging.getLogger("blackarc").warning("Proxy stop on shutdown failed", exc_info=True)


app = FastAPI(title="BlackArc", lifespan=_lifespan)
# The web app is served from another port on this machine, so any localhost origin may call the API.
def _add_toolkit() -> None:
    """Register BlackArc's own tools with the core, and give them once to the agents that already exist."""
    toolkit.register()
    teamtalk.register()
    mcp_servers.sync_config()   # also makes sure agents are given their tools directly, not behind a search step
    with session() as s:
        if s.get(Setting, "toolkit_seeded") is None:
            for agent in s.exec(select(Agent)).all():
                if agent.toolsets and toolkit.TOOLSET not in agent.toolsets:
                    agent.toolsets = [*agent.toolsets, toolkit.TOOLSET]
                    s.add(agent)
            s.add(Setting(key="toolkit_seeded", value=[1]))
            s.commit()


app.add_middleware(CORSMiddleware, allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
                   allow_methods=["*"], allow_headers=["*"])
init_db()
_add_toolkit()
roster.seed()         # the bug-hunting roster and team, created once on first start
roster.seed_v2()      # the V2 bug-hunting agents: a clustered squad (team) + a per-skill arsenal, built from the skills
roster.seed_general() # a general-purpose "General" assistant, so there is a normal everyday chat too
roster.seed_access()  # an "Access" steward that sets up & shares an authorised logged-in session (human-in-the-loop)
roster.seed_apex()    # the single Apex Bug Hunter: one standalone agent that runs the whole engagement end to end
roster.seed_omega()   # the single Omega Hunter: Apex's full-coverage successor — whole arsenal on the coverage gate
roster.refresh_omega_prompt()  # once per prompt change: bring the seeded Omega Hunter up to the current source prompt
roster.seed_fallbacks()  # a default backup model, so a failed or guardrail-blocked run fails over and continues
roster.refresh_roster_prompts()  # once: upgrade seeded agents to the checklist + full-coverage discipline
roster.map_roster_skills()       # once: write each specialist's arsenal skills into its skills field (auto-loaded each run)
roster.ensure_methodology_discipline()  # once: give the same discipline to hunting agents made in-app / imported
roster.set_roster_groups()       # once: tag existing Core/General/Access agents with their Agents-page group
roster.enforce_valid_findings()  # once: hunting agents record ONLY valid vulns with report_finding (no recon/info noise)
runtime.reconcile()   # runs a restart cut off are closed, so their chats and tasks are not stuck "running"
reports.reconcile()   # likewise a report that was being written when the server stopped


def _get(model, id: str):
    with session() as s:
        row = s.get(model, id)
    if row is None:
        raise HTTPException(404, f"{model.__name__} not found")
    return row


def _save(row):
    with session() as s:
        s.add(row)
        try:
            s.commit()
        except IntegrityError as exc:
            reason = str(getattr(exc, "orig", exc))
            if "FOREIGN KEY" in reason:
                raise HTTPException(422, "That refers to something that no longer exists") from None
            if "NOT NULL" in reason:
                raise HTTPException(422, f"{reason.rsplit('.', 1)[-1]} cannot be empty") from None
            raise HTTPException(409, "That name is already in use") from None
    return row


# ---------- providers ----------

class ProviderIn(BaseModel):
    name: str = Field(min_length=1)
    kind: str
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    options: dict = {}


class ProviderPatch(BaseModel):
    name: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    options: Optional[dict] = None


def _provider_out(p: Provider) -> dict:
    """Never returns the key itself, only whether one is stored and its last four characters."""
    d = p.model_dump(exclude={"api_key"})
    d["has_key"] = bool(p.api_key)
    d["key_hint"] = f"…{p.api_key[-4:]}" if p.api_key and len(p.api_key) > 8 else None
    return d


@app.get("/api/provider-kinds")
def provider_kinds():
    return [{"kind": k, "label": v.label, "default_base_url": v.default_base_url, "needs_key": v.needs_key,
             "family": v.family} for k, v in KINDS.items()]


@app.get("/api/cli-tools")
def cli_tools_list():
    """Command-line engines (Claude Code, Codex, Gemini CLI) found on this machine."""
    return cli_tools()


@app.get("/api/local-servers")
def local_servers():
    """Local model servers (Ollama, LM Studio, llama.cpp, vLLM) answering right now."""
    return detect_local()


@app.get("/api/providers")
def providers_list():
    with session() as s:
        return [_provider_out(p) for p in s.exec(select(Provider).order_by(Provider.name))]


FALLBACK_KEY = "fallback_models"


class FallbacksIn(BaseModel):
    models: list[dict] = []


def _fallbacks_out():
    with session() as s:
        row = s.get(Setting, FALLBACK_KEY)
        items = row.value if row and isinstance(row.value, list) else []
        out = []
        for it in items:
            if not isinstance(it, dict):
                continue
            p = s.get(Provider, it.get("provider_id"))
            out.append({"provider_id": it.get("provider_id"), "model": it.get("model") or "",
                        "provider_name": p.name if p else "(missing provider)"})
    return out


class CtfIn(BaseModel):
    on: bool


@app.get("/api/ctf")
def ctf_get():
    """CTF / exploit mode. When on, agents are told to actively exploit, get RCE, pivot and read the real flag, the
    coding CLI runs with full autonomy (no sandbox), and internal/metadata targets are reachable. Off by default."""
    import os
    return {"on": ctf_mode(), "env": os.environ.get("BLACKARC_CTF", "").strip().lower() in ("1", "true", "yes", "on")}


@app.put("/api/ctf")
def ctf_set(body: CtfIn):
    set_ctf_mode(bool(body.on))
    return ctf_get()


@app.get("/api/fallbacks")
def fallbacks_get():
    """The ordered backup-model chain. If a run's model errors or a guardrail blocks it, the next model here
    takes over and finishes the job. Reading or setting this costs no model tokens."""
    return _fallbacks_out()


@app.put("/api/fallbacks")
def fallbacks_set(body: FallbacksIn):
    clean = []
    with session() as s:
        for it in body.models:
            pid = (it or {}).get("provider_id")
            if not pid:
                continue
            p = s.get(Provider, pid)
            if p is None:
                raise HTTPException(422, "Unknown provider in the backup list")
            clean.append({"provider_id": pid, "model": ((it.get("model") or "").strip())})
        row = s.get(Setting, FALLBACK_KEY) or Setting(key=FALLBACK_KEY)
        row.value = clean
        s.add(row)
        s.commit()
    return _fallbacks_out()


# ---------- the shared browser (a human can take over) ----------

class BrowserNav(BaseModel):
    url: str
    session: str = "A"


class BrowserInput(BaseModel):
    type: str              # click | move | type | key | scroll
    x: float = 0
    y: float = 0
    text: str = ""
    key: str = ""
    dy: float = 0
    session: str = "A"


class BrowserResume(BaseModel):
    note: str = ""


class BrowserSessionIn(BaseModel):
    name: str


@app.get("/api/browser/status")
def browser_status():
    from . import browser_session
    return browser_session.SESSION.status()


@app.post("/api/browser/start")
def browser_start():
    from . import browser_session
    try:
        browser_session.SESSION.ensure_started()
    except Exception as exc:   # no Xvfb/Chromium on this host, or the browser didn't come up — give a clean error
        raise HTTPException(503, f"The shared browser could not start: {exc}") from None
    return browser_session.SESSION.status()


@app.post("/api/browser/stop")
def browser_stop():
    from . import browser_session
    browser_session.SESSION.stop()
    return {"ok": True}


@app.post("/api/browser/navigate")
def browser_navigate(body: BrowserNav):
    from . import browser_session
    try:
        return browser_session.SESSION.navigate(body.url, body.session)
    except Exception as exc:
        raise HTTPException(503, f"The shared browser is not available: {exc}") from None


@app.post("/api/browser/session")
def browser_new_session(body: BrowserSessionIn):
    """Open another isolated session (tab) — its own cookies, for a separate login (IDOR / access-control testing)."""
    from . import browser_session
    return {"sessions": browser_session.SESSION.create_session(body.name)}


@app.post("/api/browser/session/close")
def browser_close_session(body: BrowserSessionIn):
    from . import browser_session
    return {"sessions": browser_session.SESSION.close_session(body.name)}


@app.post("/api/browser/input")
async def browser_input(body: BrowserInput):
    from . import browser_session
    S = browser_session.SESSION
    s = body.session or "A"

    def do():
        if body.type == "click":
            S.click_xy(body.x, body.y, s)
        elif body.type == "move":
            S.move_xy(body.x, body.y, s)
        elif body.type == "type":
            S.type_text(body.text, s)
        elif body.type == "key":
            S.key(body.key, s)
        elif body.type == "scroll":
            S.scroll(body.x, body.y, body.dy, s)
    await asyncio.to_thread(do)
    return {"ok": True}


@app.post("/api/browser/resume")
def browser_resume(body: BrowserResume):
    """The person finished the manual step (CAPTCHA, login, …): let the paused run carry on."""
    from . import browser_session
    return {"ok": browser_session.SESSION.resume(body.note)}


@app.get("/api/browser/stream")
async def browser_stream(session: str = "A"):
    """A live view of one shared-browser session: JPEG frames over server-sent events. Reading it costs no model tokens."""
    from . import browser_session
    S = browser_session.SESSION

    async def gen():
        last = -1
        alive = False
        last_check = 0.0
        while True:
            # S.running() does a blocking HTTP probe of Chromium, so it must run off the event loop (otherwise it
            # freezes every other async request — including other SSE streams — for up to 2s per probe). Throttle it
            # to ~once a second rather than probing on every 0.05s frame tick.
            now = asyncio.get_running_loop().time()
            if now - last_check > 1.0:
                alive = await asyncio.to_thread(S.running)
                last_check = now
            if not alive:
                yield "event: off\ndata: {}\n\n"
                await asyncio.sleep(1.0)
                continue
            seq, b64 = S.get_frame(session)
            if b64:
                # Chromium pushes a frame on every visual change; forward each new one promptly.
                if seq != last:
                    last = seq
                    yield f"event: frame\ndata: {b64}\n\n"
                await asyncio.sleep(0.05)
            else:
                shot = await asyncio.to_thread(S.screenshot_b64, session)
                if shot:
                    yield f"event: frame\ndata: {shot}\n\n"
                await asyncio.sleep(0.3)
    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.post("/api/providers")
def providers_create(body: ProviderIn):
    if body.kind not in KINDS:
        raise HTTPException(422, f"Unknown provider kind '{body.kind}'")
    return _provider_out(_save(Provider(**body.model_dump())))


@app.patch("/api/providers/{id}")
def providers_update(id: str, body: ProviderPatch):
    p = _get(Provider, id)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(p, k, v if k in ("name", "options") else v or None)
    return _provider_out(_save(p))


@app.delete("/api/providers/{id}")
def providers_delete(id: str):
    p = _get(Provider, id)
    with session() as s:
        users = s.exec(select(Agent.name).where(Agent.provider_id == id)).all()
        if users:
            raise HTTPException(409, f"Still used by agents: {', '.join(users)}")
        s.delete(p)
        s.commit()
    return {"ok": True}


@app.get("/api/providers/{id}/models")
def providers_models(id: str):
    try:
        return {"models": list_models(_get(Provider, id))}
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(502, f"Could not list models: {exc}") from None


class PreviewIn(BaseModel):
    kind: str
    base_url: Optional[str] = None
    api_key: Optional[str] = None


@app.post("/api/preview-models")
def preview_models(body: PreviewIn):
    """List a provider's models from its kind/url/key BEFORE it is saved, so a model can be picked while adding."""
    if body.kind not in KINDS:
        raise HTTPException(422, f"Unknown provider kind '{body.kind}'")
    p = Provider(name="preview", kind=body.kind, base_url=body.base_url or None, api_key=body.api_key or None)
    try:
        return {"models": list_models(p)}
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise HTTPException(502, f"Could not list models: {exc}") from None


# ---------- test-account vault ----------
# Identities the operator provisions for authorised testing. The agent reuses them (via the test_account tool)
# instead of signing up, so runs stay autonomous without defeating any signup control. Secrets stay server-side.

class TestAccountIn(BaseModel):
    target: str = Field(min_length=1)
    username: str = Field(min_length=1)
    secret: Optional[str] = ""
    url: Optional[str] = ""
    label: Optional[str] = ""
    kind: Optional[str] = "login"
    notes: Optional[str] = ""


class TestAccountPatch(BaseModel):
    target: Optional[str] = None
    username: Optional[str] = None
    secret: Optional[str] = None
    url: Optional[str] = None
    label: Optional[str] = None
    kind: Optional[str] = None
    notes: Optional[str] = None
    status: Optional[str] = None
    session_name: Optional[str] = None


def _account_out(a: TestAccount) -> dict:
    """Never returns the secret, only whether one is stored."""
    d = a.model_dump(exclude={"secret"})
    d["has_secret"] = bool(a.secret)
    return d


@app.get("/api/test-accounts")
def test_accounts_list():
    with session() as s:
        rows = s.exec(select(TestAccount)).all()
    return [_account_out(a) for a in sorted(rows, key=lambda r: (r.target, r.label, r.created_at))]


@app.post("/api/test-accounts")
def test_accounts_create(body: TestAccountIn):
    return _account_out(_save(TestAccount(**body.model_dump())))


@app.patch("/api/test-accounts/{id}")
def test_accounts_update(id: str, body: TestAccountPatch):
    a = _get(TestAccount, id)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(a, k, v)
    return _account_out(_save(a))


@app.delete("/api/test-accounts/{id}")
def test_accounts_delete(id: str):
    _get(TestAccount, id)
    with session() as s:
        s.delete(s.get(TestAccount, id))
        s.commit()
    return {"ok": True}


# ---------- Proxy (intercepting recorder, mitmproxy) ----------

class ProxyStartIn(BaseModel):
    port: int = 8780
    scope: str = Field(default="", max_length=400)   # optional host regex


@app.get("/api/proxy/status")
def proxy_status():
    from . import proxy
    return proxy.status()


@app.post("/api/proxy/start")
def proxy_start(body: ProxyStartIn):
    from . import proxy
    out = proxy.start(body.port, body.scope)
    if out.get("error"):
        raise HTTPException(409, out["error"])
    return out


@app.post("/api/proxy/stop")
def proxy_stop():
    from . import proxy
    return proxy.stop()


@app.get("/api/proxy/flows")
def proxy_flows(query: str = "", method: str = "", limit: int = 200):
    from . import proxy
    return proxy.flows(query, method, limit)


@app.get("/api/proxy/flows/{flow_id}")
def proxy_flow(flow_id: int):
    from . import proxy
    f = proxy.flow(flow_id)
    if f is None:
        raise HTTPException(404, "No such flow")
    return f


@app.post("/api/proxy/flows/{flow_id}/to-repeater")
def proxy_flow_to_repeater(flow_id: int):
    """Turn a captured request into a saved Repeater tab, so it can be edited and resent."""
    from . import proxy
    fields = proxy.to_repeater_fields(flow_id)
    if fields is None:
        raise HTTPException(404, "No such flow")
    return _repeater_out(_save(RepeaterRequest(**fields)))


@app.post("/api/proxy/clear")
def proxy_clear():
    from . import proxy
    return {"cleared": proxy.clear()}


@app.get("/api/proxy/ca")
def proxy_ca():
    """Download the proxy's CA certificate to trust HTTPS interception in a browser."""
    from . import proxy
    if not proxy.CA_CERT.exists():
        raise HTTPException(404, "The CA is not ready yet — start the proxy once so it generates its certificate.")
    return FileResponse(proxy.CA_CERT, media_type="application/x-pem-file",
                        headers={"Content-Disposition": 'attachment; filename="blackarc-proxy-ca.pem"'})


# ---------- Repeater (manual HTTP tester) ----------

class SendIn(BaseModel):
    method: str = "GET"
    url: str = Field(min_length=1, max_length=8000)
    headers: list[dict] = []
    body: str = Field(default="", max_length=2_000_000)
    follow_redirects: bool = False
    timeout: float = 20
    http_version: str = "auto"
    verify_tls: bool = False


class RepeaterIn(SendIn):
    name: str = Field(default="", max_length=200)
    conversation_id: str = ""


class RepeaterPatch(BaseModel):
    name: Optional[str] = Field(default=None, max_length=200)
    method: Optional[str] = None
    url: Optional[str] = Field(default=None, max_length=8000)
    headers: Optional[list[dict]] = None
    body: Optional[str] = Field(default=None, max_length=2_000_000)
    follow_redirects: Optional[bool] = None
    timeout: Optional[float] = None
    http_version: Optional[str] = None
    verify_tls: Optional[bool] = None


class RawIn(BaseModel):
    raw: str = Field(min_length=1, max_length=2_000_000)
    scheme: str = "https"


def _repeater_out(r: RepeaterRequest) -> dict:
    return r.model_dump()


@app.get("/api/repeater/requests")
def repeater_list():
    with session() as s:
        rows = s.exec(select(RepeaterRequest)).all()
    return [_repeater_out(r) for r in sorted(rows, key=lambda r: r.updated_at, reverse=True)]


@app.post("/api/repeater/requests")
def repeater_create(body: RepeaterIn):
    from . import repeater
    data = body.model_dump()
    if not data.get("name"):
        from urllib.parse import urlsplit
        host = urlsplit(data["url"]).netloc or "request"
        data["name"] = f"{data['method'].upper()} {host}"
    return _repeater_out(_save(RepeaterRequest(**data)))


@app.patch("/api/repeater/requests/{id}")
def repeater_update(id: str, body: RepeaterPatch):
    r = _get(RepeaterRequest, id)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(r, k, v)
    r.updated_at = time.time()
    return _repeater_out(_save(r))


@app.delete("/api/repeater/requests/{id}")
def repeater_delete(id: str):
    _get(RepeaterRequest, id)
    with session() as s:
        s.delete(s.get(RepeaterRequest, id))
        s.commit()
    return {"ok": True}


@app.post("/api/repeater/send")
def repeater_send_adhoc(body: SendIn):
    """Send a request without saving it (the Send button on an unsaved tab)."""
    from . import repeater
    return repeater.send(body.method, body.url, body.headers, body.body, body.follow_redirects, body.timeout,
                         body.http_version, body.verify_tls)


@app.post("/api/repeater/requests/{id}/send")
def repeater_send_saved(id: str):
    """Send a saved request, store its response and add a line to its history."""
    from . import repeater
    r = _get(RepeaterRequest, id)
    resp = repeater.send(r.method, r.url, r.headers, r.body, r.follow_redirects, r.timeout,
                         r.http_version, r.verify_tls)
    with session() as s:
        row = s.get(RepeaterRequest, id)
        if row is None:   # the tab was deleted during the send (the request can take up to 120s) — don't 500
            raise HTTPException(404, "This saved request was deleted while it was being sent.")
        row.last_response = resp
        row.history = ([repeater.summary(resp)] + list(row.history or []))[:repeater.MAX_HISTORY]
        row.updated_at = time.time()
        s.add(row)
        s.commit()
        row = s.get(RepeaterRequest, id)
    return {"response": resp, "request": _repeater_out(row)}


@app.post("/api/repeater/parse")
def repeater_parse(body: RawIn):
    """Parse a pasted raw HTTP request into method/url/headers/body."""
    from . import repeater
    out = repeater.parse_raw(body.raw, body.scheme)
    if out.get("error"):
        raise HTTPException(422, out["error"])
    return out


# ---------- toolsets ----------

_HIDDEN_TOOLSETS = ("team", "reporting", "hermes-", "discord", "desktop_ui", "onboarding", "catalog", "bot_room", "project",
                    "context_engine", "kanban", "safe", "connections", "tts")


@app.get("/api/toolsets")
def toolsets():
    from tools.toolsets import TOOLSETS  # core runtime
    built_in = [{"name": k, "description": v.get("description", ""), "tools": sorted(v.get("tools", []))}
                for k, v in sorted(TOOLSETS.items()) if not k.startswith(_HIDDEN_TOOLSETS + ("mcp-",)) and k != toolkit.TOOLSET]
    off = toolkit.disabled()
    built_in.append({"name": toolkit.TOOLSET, "description": "BlackArc toolkit: web requests, DNS, certificates, decoding, hashing, JSON, text, time and maths",
                     "tools": [n for n, t in toolkit.BY_NAME.items() if n not in off and not t.get("needs_run")]})
    # Connected MCP servers are tool groups too, so an agent can be given one like any other tool.
    with session() as s:
        servers = [r for r in s.exec(select(McpServer).order_by(McpServer.created_at)).all() if r.enabled]
    return built_in + [{"name": mcp_servers.toolset(r), "description": f"MCP server {r.name}" + (f" ({r.info})" if r.info else ""),
                        "tools": [t["name"] for t in r.tools], "mcp": r.name, "all_agents": r.all_agents} for r in servers]


class ToolRun(BaseModel):
    args: dict = {}


class ToolPatch(BaseModel):
    enabled: bool


@app.get("/api/tools")
def tools_list():
    """Every tool an agent can be given, by group: BlackArc's own, the core's, and connected MCP servers."""
    from tools.registry import registry  # core runtime
    from tools.toolsets import TOOLSETS
    off = toolkit.disabled()
    own = [{"name": n, "description": t["description"], "group": t["group"], "parameters": toolkit.schema(t)["parameters"],
            "enabled": n not in off, "needs_run": bool(t.get("needs_run"))} for n, t in toolkit.BY_NAME.items()]
    core_groups = []
    for key, value in sorted(TOOLSETS.items()):
        if key.startswith(_HIDDEN_TOOLSETS + ("mcp-",)) or key == toolkit.TOOLSET or value.get("includes"):
            continue
        items = []
        for name in sorted(value.get("tools", [])):
            entry = registry.get_entry(name)
            text = (entry.schema.get("description") or entry.description or "") if entry else ""
            items.append({"name": name, "description": text.strip().split("\n")[0][:240]})
        if items:
            core_groups.append({"toolset": key, "description": value.get("description", ""), "tools": items})
    with session() as s:
        servers = [r for r in s.exec(select(McpServer).order_by(McpServer.created_at)).all() if r.enabled]
    return {"toolkit": own, "core": core_groups,
            "mcp": [{"toolset": mcp_servers.toolset(r), "server": r.name, "description": r.info, "tools": r.tools} for r in servers]}


@app.post("/api/tools/{name}/run")
def tools_run(name: str, body: ToolRun):
    """Try one of BlackArc's own tools directly."""
    if name not in toolkit.BY_NAME:
        raise HTTPException(404, "Only BlackArc toolkit tools can be run from here")
    started = time.time()
    return {"result": toolkit.run(name, body.args), "elapsed_ms": round((time.time() - started) * 1000)}


@app.patch("/api/tools/{name}")
def tools_patch(name: str, body: ToolPatch):
    if name not in toolkit.BY_NAME:
        raise HTTPException(404, "Only BlackArc toolkit tools can be switched here")
    toolkit.set_enabled(name, body.enabled)
    return {"name": name, "enabled": body.enabled}


@app.get("/api/agent-templates")
def agent_templates():
    return TEMPLATES


# ---------- skills ----------

class SkillIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=500)
    content: str = Field(min_length=1)


class SkillUpload(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    files: list[dict]


class SkillContent(BaseModel):
    content: str = Field(min_length=1)


def _skill_call(fn, *args):
    try:
        return fn(*args)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(404, "Skill not found") from None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


@app.get("/api/skills")
def skills_list():
    """Installed skills: reusable instructions an agent can load, or that you attach to a chat or task."""
    return skill_store.list_skills()


@app.post("/api/skills")
def skills_create(body: SkillIn):
    return _skill_call(skill_store.create, body.name, body.description, body.content)


@app.post("/api/skills/upload")
def skills_upload(body: SkillUpload):
    return _skill_call(skill_store.upload, body.name, body.files)


@app.get("/api/skills/{path:path}")
def skills_get(path: str):
    f = skill_store.folder(path)
    if f is None:
        raise HTTPException(404, "Skill not found")
    return {"path": path, "content": (f / "SKILL.md").read_text(errors="replace")}


@app.put("/api/skills/{path:path}")
def skills_save(path: str, body: SkillContent):
    return _skill_call(skill_store.save, path, body.content)


@app.delete("/api/skills/{path:path}")
def skills_delete(path: str):
    _skill_call(skill_store.delete, path)
    return {"ok": True}


# ---------- agents ----------

class AgentIn(BaseModel):
    name: str = Field(min_length=1)
    description: str = ""
    system_prompt: str = ""
    provider_id: Optional[str] = None
    model: str = ""
    toolsets: list[str] = []
    skills: list[str] = []
    group: str = ""
    max_iterations: int = Field(default=50, ge=1, le=1000)
    reasoning_effort: Optional[str] = None


class AgentPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    system_prompt: Optional[str] = None
    provider_id: Optional[str] = None
    model: Optional[str] = None
    toolsets: Optional[list[str]] = None
    skills: Optional[list[str]] = None
    group: Optional[str] = None
    max_iterations: Optional[int] = Field(default=None, ge=1, le=1000)
    reasoning_effort: Optional[str] = None


_VERSIONED = ("name", "description", "system_prompt", "provider_id", "model", "toolsets", "skills", "group", "max_iterations", "reasoning_effort")


def _snapshot(a: Agent) -> None:
    _save(AgentVersion(agent_id=a.id, version=a.version, snapshot={k: getattr(a, k) for k in _VERSIONED}))


@app.get("/api/agents")
def agents_list():
    with session() as s:
        return s.exec(select(Agent).order_by(Agent.name)).all()


@app.post("/api/agents")
def agents_create(body: AgentIn):
    body.provider_id = body.provider_id or None
    if body.provider_id:
        _get(Provider, body.provider_id)
    a = _save(Agent(**body.model_dump()))
    _snapshot(a)
    return a


@app.get("/api/agents/{id}")
def agents_get(id: str):
    return _get(Agent, id)


@app.get("/api/agents/{id}/prompt-preview")
def agents_prompt_preview(id: str):
    """The effective run-time system prompt for this agent: its stored instructions PLUS the skill text and
    technique checklist the runtime injects per run (from /home/ram/skills). Lets you verify the skill wiring
    in the UI — these additions are assembled fresh each run and are never saved on the agent."""
    agent = _get(Agent, id)
    return {"agent_id": agent.id, "agent_name": agent.name, **runtime.preview_injection(agent)}


@app.patch("/api/agents/{id}")
def agents_update(id: str, body: AgentPatch):
    a = _get(Agent, id)
    sent = body.model_dump(exclude_unset=True)
    if "provider_id" in sent:
        sent["provider_id"] = sent["provider_id"] or None
    # Only the provider and the effort can be cleared; a null for anything else means "leave it".
    sent = {k: v for k, v in sent.items() if v is not None or k in ("provider_id", "reasoning_effort")}
    if "name" in sent and not sent["name"].strip():
        raise HTTPException(422, "An agent needs a name")
    changes = {k: v for k, v in sent.items() if getattr(a, k) != v}
    if not changes:
        return a
    if changes.get("provider_id"):
        _get(Provider, changes["provider_id"])
    for k, v in changes.items():
        setattr(a, k, v)
    a.version += 1
    a.updated_at = time.time()
    _save(a)
    _snapshot(a)
    return a


@app.delete("/api/agents/{id}")
def agents_delete(id: str):
    a = _get(Agent, id)
    with session() as s:
        used = [t.name for t in s.exec(select(Team)) if id == t.lead_agent_id or id in t.member_agent_ids]
        if used:
            raise HTTPException(409, f"Still used by teams: {', '.join(used)}")
        for v in s.exec(select(AgentVersion).where(AgentVersion.agent_id == id)).all():
            s.delete(v)
        s.delete(a)
        s.commit()
    return {"ok": True}


@app.get("/api/agents/{id}/versions")
def agents_versions(id: str):
    with session() as s:
        return s.exec(select(AgentVersion).where(AgentVersion.agent_id == id).order_by(AgentVersion.version.desc())).all()


@app.post("/api/agents/{id}/versions/{version}/restore")
def agents_restore(id: str, version: int):
    with session() as s:
        v = s.exec(select(AgentVersion).where(AgentVersion.agent_id == id, AgentVersion.version == version)).first()
    if v is None:
        raise HTTPException(404, "Version not found")
    return agents_update(id, AgentPatch(**v.snapshot))


# ---------- teams ----------

class TeamIn(BaseModel):
    name: str = Field(min_length=1)
    description: str = ""
    lead_agent_id: str
    member_agent_ids: list[str] = []
    cross: bool = True


class TeamPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    lead_agent_id: Optional[str] = None
    member_agent_ids: Optional[list[str]] = None
    cross: Optional[bool] = None


def _check_team(lead: str, members: Optional[list[str]]) -> list[str]:
    """The member list as it is stored: every agent exists, none twice, and the lead is not also a member."""
    if not lead:
        raise HTTPException(422, "A team needs a lead agent")
    members = [m for m in dict.fromkeys(members or []) if m != lead]
    for i in (lead, *members):
        _get(Agent, i)
    return members


@app.get("/api/teams")
def teams_list():
    with session() as s:
        return s.exec(select(Team).order_by(Team.name)).all()


@app.post("/api/teams")
def teams_create(body: TeamIn):
    body.member_agent_ids = _check_team(body.lead_agent_id, body.member_agent_ids)
    return _save(Team(**body.model_dump()))


@app.patch("/api/teams/{id}")
def teams_update(id: str, body: TeamPatch):
    t = _get(Team, id)
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is not None:
            setattr(t, k, v)
    if not t.name.strip():
        raise HTTPException(422, "A team needs a name")
    t.member_agent_ids = _check_team(t.lead_agent_id, t.member_agent_ids)
    return _save(t)


@app.delete("/api/teams/{id}")
def teams_delete(id: str):
    t = _get(Team, id)
    with session() as s:
        if s.exec(select(Run).where(Run.team_id == id, Run.status.in_(("queued", "running")))).first():
            raise HTTPException(409, "This team is working on something right now. Stop that run first.")
        for k in s.exec(select(Knowledge).where(Knowledge.team_id == id)).all():   # what it learned goes with it
            s.delete(k)
        s.delete(t)
        s.commit()
    return {"ok": True}


# ---------- MCP servers ----------

class McpIn(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    url: str = ""
    command: str = ""
    args: list[str] = []
    env: dict[str, str] = {}
    headers: dict[str, str] = {}
    transport: str = "http"
    via_windows: bool = False


class McpPatch(BaseModel):
    enabled: Optional[bool] = None
    all_agents: Optional[bool] = None


class McpSay(BaseModel):
    text: str = Field(min_length=2, max_length=2000)


def _mcp_out(row: McpServer) -> dict:
    data = row.model_dump()
    data["headers"] = {k: "…" + str(v)[-4:] for k, v in (row.headers or {}).items()}
    data["env"] = {k: "…" for k in (row.env or {})}
    data["toolset"] = mcp_servers.toolset(row)
    return data


@app.get("/api/mcp")
def mcp_list():
    with session() as s:
        return [_mcp_out(r) for r in s.exec(select(McpServer).order_by(McpServer.created_at)).all()]


@app.post("/api/mcp/say")
def mcp_say(body: McpSay):
    """Add a server from a sentence such as "burp is running on 6666"."""
    result = mcp_servers.connect_from_text(body.text)
    return {"ok": result["ok"], "reply": result["reply"], "server": _mcp_out(result["server"]) if result["server"] else None}


@app.post("/api/mcp")
def mcp_create(body: McpIn):
    if bool(body.url) == bool(body.command):
        raise HTTPException(400, "Give either an address or a command")
    row = McpServer(**body.model_dump())
    row.name = mcp_servers.slug(body.name)
    row.transport = "stdio" if body.command else ("sse" if body.transport == "sse" else "http")
    from hermes_cli.mcp_security import validate_mcp_server_entry  # core runtime
    issues = validate_mcp_server_entry(row.name, mcp_servers.entry(row)) if row.command else []
    if issues:
        raise HTTPException(400, "Refused as unsafe: " + "; ".join(issues))
    with session() as s:
        if s.exec(select(McpServer).where(McpServer.name == row.name)).first():
            raise HTTPException(400, f"A server named {row.name} already exists")
    row = _save(mcp_servers.refresh(row))
    mcp_servers.sync_config()
    return _mcp_out(row)


@app.post("/api/mcp/{id}/test")
def mcp_test(id: str):
    return _mcp_out(_save(mcp_servers.refresh(_get(McpServer, id))))


@app.patch("/api/mcp/{id}")
def mcp_patch(id: str, body: McpPatch):
    row = _get(McpServer, id)
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(row, k, v)
    row = _save(row)
    if not row.enabled:
        mcp_servers.forget(row.name)
    mcp_servers.sync_config()
    return _mcp_out(row)


@app.delete("/api/mcp/{id}")
def mcp_delete(id: str):
    row = _get(McpServer, id)
    with session() as s:
        s.delete(row)
        s.commit()
    mcp_servers.forget(row.name)
    mcp_servers.sync_config()
    return {"ok": True}


# ---------- cross: the model panel ----------

class PanelIn(BaseModel):
    models: list[CrossModel]


@app.get("/api/cross/panel")
def cross_panel():
    return cross.get_panel()


@app.put("/api/cross/panel")
def cross_panel_set(body: PanelIn):
    for m in body.models:
        _get(Provider, m.provider_id)
    return cross.set_panel([m.model_dump() for m in body.models])


@app.get("/api/cross/runs")
def cross_runs(limit: int = 20):
    with session() as s:
        rows = s.exec(select(Run).where(Run.parent_run_id == None).order_by(Run.created_at.desc()).limit(400)).all()  # noqa: E711
    rows = [r for r in rows if (r.overrides or {}).get("cross")][:limit]
    return [{"id": r.id, "conversation_id": r.conversation_id, "input": r.input[:200], "status": r.status, "created_at": r.created_at,
             "models": cross.labels(r.overrides["cross"]), "check": bool(r.overrides.get("cross_check"))} for r in rows]


# ---------- cross: what teams have learned ----------

class KnowledgeIn(BaseModel):
    text: str = Field(min_length=3, max_length=600)
    team_id: Optional[str] = None  # None: shared by every team


@app.get("/api/knowledge")
def knowledge_list():
    with session() as s:
        return s.exec(select(Knowledge).order_by(Knowledge.created_at.desc())).all()


@app.post("/api/knowledge")
def knowledge_create(body: KnowledgeIn):
    if body.team_id:
        _get(Team, body.team_id)
    return _save(Knowledge(text=body.text.strip(), team_id=body.team_id))


@app.delete("/api/knowledge/{id}")
def knowledge_delete(id: str):
    k = _get(Knowledge, id)
    with session() as s:
        s.delete(k)
        s.commit()
    return {"ok": True}


# ---------- conversations and runs ----------

class CrossModel(BaseModel):
    provider_id: str
    model: str = ""
    on: bool = True


class RunIn(BaseModel):
    input: str = Field(min_length=1)
    agent_id: Optional[str] = None
    team_id: Optional[str] = None
    conversation_id: Optional[str] = None
    # Choices for this message only; anything left out uses the agent's saved settings.
    provider_id: Optional[str] = None
    model: Optional[str] = None
    toolsets: Optional[list[str]] = None
    skills: Optional[list[str]] = None
    reasoning_effort: Optional[str] = None
    autopilot: Optional[bool] = None   # self-check the result and keep working until the task is done
    mcp: Optional[list[str]] = None    # MCP servers for this run by name; None: the defaults, []: none
    unattended: Optional[bool] = None  # a task: never ask, finish the whole job, record findings, end with a report
    cross: Optional[bool] = None       # several models answer, review each other, and one conclusion is written
    cross_models: Optional[list[CrossModel]] = None  # which models; default: the ones switched on in the Cross panel
    cross_check: Optional[str] = None  # a finished run of this chat whose answer the models should verify
    side: Optional[bool] = None        # a quick reply that runs alongside a busy chat and never alters its history
    report_finding_id: Optional[str] = None  # "Draft with AI": the finding whose report this run writes (Reports page)


def _overrides(body) -> dict:
    over = {k: getattr(body, k) for k in ("provider_id", "model", "toolsets", "skills", "reasoning_effort", "autopilot", "mcp", "unattended",
                                          "report_finding_id")
            if getattr(body, k, None) not in (None, "")}
    if over.get("provider_id"):
        _get(Provider, over["provider_id"])
    return over


@app.post("/api/runs")
def runs_create(body: RunIn):
    return _start_run(body)


_start_lock = threading.Lock()
_resume_lock = threading.Lock()   # serialize task resume so a double-click cannot spawn two resume runs


def _start_run(body: RunIn) -> Run:
    with _start_lock:   # two quick messages to one chat must not both pass the "is it busy" check
        return _start_run_checked(body)


def _start_side_answer(body: RunIn) -> Run:
    """A quick reply that runs ALONGSIDE whatever is working in the chat: it reads the chat so far but never writes
    the history back, so the running turn is left untouched. No autopilot/coverage — a single, immediate pass."""
    if not body.conversation_id:
        raise HTTPException(422, "A quick question needs an existing chat")
    conv = _get(Conversation, body.conversation_id)
    with session() as s:
        agent = s.get(Agent, conv.agent_id) if conv.agent_id else None
        if agent is None and conv.team_id:
            team = s.get(Team, conv.team_id)
            agent = s.get(Agent, team.lead_agent_id) if team and team.lead_agent_id else None
    if agent is None:
        raise HTTPException(409, "No agent is available to answer here")
    run = Run(conversation_id=conv.id, agent_id=agent.id, agent_name=agent.name, model=agent.model,
              input=body.input, overrides={"side": True, "autopilot": False, "unattended": False})
    _save(run)
    runtime.submit(runtime.run_side_answer, run.id)
    return run


def _start_run_checked(body: RunIn) -> Run:
    if body.side:
        return _start_side_answer(body)
    if bool(body.agent_id) == bool(body.team_id) and not body.conversation_id:
        raise HTTPException(422, "Give exactly one of agent_id or team_id")
    if not body.input.strip():
        raise HTTPException(422, "The message is empty")
    new_chat = not body.conversation_id
    if body.conversation_id:
        conv = _get(Conversation, body.conversation_id)
        with session() as s:
            busy = s.exec(select(Run).where(Run.conversation_id == conv.id, Run.parent_run_id == None,  # noqa: E711
                                            Run.status.in_(("queued", "running")))).first()
        if busy:
            raise HTTPException(409, "This conversation already has a run in progress")
    else:
        # Saved further down, once everything else about the request has been checked.
        conv = Conversation(agent_id=body.agent_id, team_id=body.team_id, title=body.input.strip()[:80])
    if conv.team_id:
        with session() as s:
            team = s.get(Team, conv.team_id)
        if team is None:
            raise HTTPException(404 if new_chat else 409, "Team not found" if new_chat else "This chat's team was deleted. Start a new chat with another team or agent.")
        run = Run(conversation_id=conv.id, team_id=team.id, agent_name=team.name, input=body.input,
                  overrides={k: v for k, v in _overrides(body).items() if k in ("skills", "autopilot", "mcp", "unattended")})
        target = teams.run_team
    else:
        with session() as s:
            agent = s.get(Agent, conv.agent_id) if conv.agent_id else None
        if agent is None:
            raise HTTPException(404 if new_chat else 409, "Agent not found" if new_chat else "This chat's agent was deleted. Start a new chat with another agent.")
        over = _overrides(body)
        run = Run(conversation_id=conv.id, agent_id=agent.id, agent_name=agent.name, model=over.get("model") or agent.model,
                  input=body.input, overrides=over)
        target = runtime.run_agent_conversation
        if body.cross:
            models = ([m.model_dump() for m in body.cross_models] if body.cross_models
                      else [{"provider_id": m["provider_id"], "model": m["model"]} for m in cross.get_panel() if m["on"]])
            for m in models:
                _get(Provider, m["provider_id"])
            if len(models) < 2:
                raise HTTPException(422, "Cross needs at least two models. Switch them on in the Cross panel.")
            if len(models) > cross.MAX_MODELS:
                raise HTTPException(422, f"Cross takes at most {cross.MAX_MODELS} models at once")
            if body.cross_check:
                checked = _get(Run, body.cross_check)
                if checked.conversation_id != conv.id:
                    raise HTTPException(422, "That answer belongs to another chat")
            run.overrides = {**{k: v for k, v in over.items() if k not in ("provider_id", "model")}, "cross": models,
                             **({"cross_check": body.cross_check} if body.cross_check else {})}
            run.model = f"Cross · {len(models)} models"
            target = cross.run_cross
    if new_chat:
        _save(conv)
    _save(run)
    runtime.submit(target, run.id)
    return run


@app.get("/api/conversations")
def conversations_list(limit: int = 100):
    with session() as s:
        rows = s.exec(select(Conversation).order_by(Conversation.updated_at.desc()).limit(limit)).all()
    return [c.model_dump(exclude={"messages"}) for c in rows]


@app.get("/api/conversations/{id}")
def conversations_get(id: str):
    conv = _get(Conversation, id)
    with session() as s:
        runs = s.exec(select(Run).where(Run.conversation_id == id).order_by(Run.created_at)).all()
    totals = {k: sum(getattr(r, k) for r in runs) for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cost_usd")}
    return {**conv.model_dump(exclude={"messages"}), "runs": runs, **totals}


_JUNK_FOLDERS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules", ".git", ".venv", ".ipynb_checkpoints"}


def _is_junk(path) -> bool:
    """Caches and tool leftovers are not something the agent made for the user."""
    return any(part in _JUNK_FOLDERS for part in path.parts[:-1]) or path.suffix == ".pyc"


@app.get("/api/conversations/{id}/files")
def conversations_files(id: str):
    """Files the agent has in this chat's workspace folder (newest first, at most 300)."""
    _get(Conversation, id)
    root = config.WORKSPACES / id
    files = [f for f in root.rglob("*") if f.is_file() and not f.is_symlink() and not _is_junk(f.relative_to(root))] if root.is_dir() else []
    listed = []
    for f in files:   # the agent may be deleting files while this runs
        try:
            info = f.stat()
        except OSError:
            continue
        listed.append({"path": str(f.relative_to(root)), "size": info.st_size, "modified": info.st_mtime})
    return sorted(listed, key=lambda x: x["modified"], reverse=True)[:300]


@app.get("/api/conversations/{id}/files/{path:path}")
def conversations_file(id: str, path: str):
    _get(Conversation, id)
    root = (config.WORKSPACES / id).resolve()
    f = (root / path).resolve()
    if not f.is_relative_to(root) or not f.is_file():
        raise HTTPException(404, "File not found")
    return FileResponse(f, filename=f.name)


class ConversationPatch(BaseModel):
    title: str = Field(min_length=1, max_length=200)


@app.patch("/api/conversations/{id}")
def conversations_rename(id: str, body: ConversationPatch):
    conv = _get(Conversation, id)
    conv.title = body.title
    return _save(conv).model_dump(exclude={"messages"})


@app.delete("/api/conversations/{id}")
def conversations_delete(id: str):
    """Delete a chat. Anything still running in it is stopped first. Its runs stay on record for the usage
    figures, and its files stay in the data folder."""
    conv = _get(Conversation, id)
    with session() as s:
        live = s.exec(select(Run.id).where(Run.conversation_id == id, Run.status.in_(("queued", "running")))).all()
    for rid in live:
        _cancel_tree(rid)
    with session() as s:
        for task in s.exec(select(Task).where(Task.conversation_id == id)).all():
            task.conversation_id = None   # the result stays listed; the links to the chat go
            s.add(task)
        s.delete(conv)
        s.commit()
    return {"ok": True}


def _live_text(s, run_id: str) -> str:
    """What a run has written so far, for watching it before it finishes."""
    return "".join(e.data.get("text", "") for e in s.exec(
        select(RunEvent).where(RunEvent.run_id == run_id, RunEvent.type == "delta").order_by(RunEvent.id)).all())


@app.get("/api/runs/{id}")
def runs_get(id: str, live: bool = False):
    run = _get(Run, id)
    with session() as s:
        children = s.exec(select(Run).where(Run.parent_run_id == id).order_by(Run.created_at)).all()
        if live:
            children = [{**c.model_dump(), "live": _live_text(s, c.id) if c.status == "running" else ""} for c in children]
    return {**run.model_dump(), "children": children}


@app.post("/api/runs/{id}/cancel")
def runs_cancel(id: str):
    _get(Run, id)
    _cancel_tree(id)
    return {"ok": True}


class ReplayIn(BaseModel):
    model: Optional[str] = None        # override the model for the replay (e.g. rerun the same task on a stronger model)
    provider_id: Optional[str] = None  # override the provider
    unattended: Optional[bool] = None  # override autopilot/task mode


@app.post("/api/runs/{id}/replay")
def runs_replay(id: str, body: ReplayIn = ReplayIn()):
    """Re-run a past run from its ORIGINAL request — same agent/team, input and per-run settings — in a NEW
    conversation, so the original is left untouched. Optionally override the model/provider to rerun the same job on
    a different model. Cross runs replay as cross; quick side replies are not replayable. The new run records
    overrides.replay_of = <source run id> for lineage."""
    src = _get(Run, id)
    over = dict(src.overrides or {})
    if over.get("side"):
        raise HTTPException(422, "A quick side reply can't be replayed — replay the main run of the chat instead.")
    if not (src.input or "").strip():
        raise HTTPException(422, "This run has no stored input to replay.")
    if body.model:
        over["model"] = body.model
    if body.provider_id:
        _get(Provider, body.provider_id)
        over["provider_id"] = body.provider_id
    if body.unattended is not None:
        over["unattended"] = body.unattended

    kw = dict(input=src.input, agent_id=src.agent_id, team_id=src.team_id, conversation_id=None,
              toolsets=over.get("toolsets"), skills=over.get("skills"), reasoning_effort=over.get("reasoning_effort"),
              autopilot=over.get("autopilot"), mcp=over.get("mcp"), unattended=over.get("unattended"))
    if over.get("cross"):
        # cross_check points at an answer in the ORIGINAL chat; a replay starts a fresh conversation, so it cannot
        # carry over (the cross branch of _start_run_checked would reject it as "belongs to another chat"). The
        # replay re-answers the input from scratch with the same panel, which is the intended "re-run" behaviour.
        kw.update(cross=True, cross_models=[CrossModel(**m) for m in over["cross"]])
    else:
        kw.update(provider_id=over.get("provider_id"), model=over.get("model"))
    new = _start_run(RunIn(**kw))
    with session() as s:
        r = s.get(Run, new.id)
        r.overrides = {**(r.overrides or {}), "replay_of": src.id}
        s.add(r); s.commit(); s.refresh(r)
    return r


def _run_markdown(run, children, fnds, cov) -> str:
    import datetime as _dt
    def _ts(x):
        return _dt.datetime.fromtimestamp(x).strftime("%Y-%m-%d %H:%M:%S") if x else "—"
    L = [f"# BlackArc run report — {run.agent_name or 'agent'}", "",
         f"- **Run id:** `{run.id}`"]
    if (run.overrides or {}).get("replay_of"):
        L.append(f"- **Replay of:** `{run.overrides['replay_of']}`")
    L += [f"- **Model:** {run.model or '—'}",
          f"- **Status:** {run.status}" + (f" — {run.error}" if run.error else ""),
          f"- **Created:** {_ts(run.created_at)}  |  **Finished:** {_ts(run.finished_at)}",
          f"- **Tokens:** in {run.input_tokens:,} / out {run.output_tokens:,} / cache {run.cache_read_tokens:,}  |  **Est. cost:** ${run.cost_usd:.4f}",
          "", "## Input", "", "```", (run.input or ""), "```", "", "## Output", "",
          (run.output or "_(no final output recorded)_")]
    if cov:
        L += ["", "## Coverage",
              f"- {cov.get('total')} techniques · {cov.get('tested')} tested · {cov.get('found')} found · "
              f"{cov.get('na')} n/a · {cov.get('remaining_count')} remaining",
              f"- complete: {cov.get('complete')}"]
    if fnds:
        L += ["", f"## Findings ({len(fnds)})"]
        for f in fnds:
            L += ["", f"### [{(f.severity or 'info').upper()}] {f.title}",
                  f"- status: {f.status}" + (f" · CVSS: {f.cvss_vector}" if f.cvss_vector else "")]
            if f.detail:
                L += ["", f.detail]
            if f.evidence:
                L += ["", "**Evidence:**", "", "```", f.evidence, "```"]
    if children:
        L += ["", f"## Sub-runs ({len(children)})"]
        L += [f"- `{c.id}` — {c.agent_name} / {c.model} — {c.status}" for c in children]
    L += ["", f"_Exported from BlackArc · {_ts(time.time())}_"]
    return "\n".join(L)


@app.get("/api/runs/{id}/export")
def runs_export(id: str, format: str = "md"):
    """Download a run as a shareable report. format=md (default) → a Markdown report with input, output, coverage
    and findings; format=json → the full structured record (run + sub-runs + findings + coverage)."""
    from . import coverage
    run = _get(Run, id)
    with session() as s:
        fnds = s.exec(select(Finding).where(Finding.run_id == id)).all()
        children = s.exec(select(Run).where(Run.parent_run_id == id)).all()
    cov = coverage.last_report(id)
    if format == "json":
        payload = {"run": run.model_dump(), "children": [c.model_dump() for c in children],
                   "findings": [f.model_dump() for f in fnds], "coverage": cov}
        return JSONResponse(payload, headers={"Content-Disposition": f'attachment; filename="run-{id}.json"'})
    md = _run_markdown(run, children, fnds, cov)
    return Response(md, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="run-{id}.md"'})


@app.get("/api/run-compare")
def run_compare(ids: str):
    """Compare 2–4 runs side by side — status, tokens, cost, duration, coverage and findings counts. Use ?ids=a,b
    (e.g. a run and its replay on a different model). Named /api/run-compare so it can't collide with /api/runs/{id}."""
    from . import coverage
    rids = [x.strip() for x in (ids or "").split(",") if x.strip()][:4]
    if len(rids) < 2:
        raise HTTPException(422, "Give at least two run ids, e.g. ?ids=a,b")
    out = []
    with session() as s:
        for rid in rids:
            run = s.get(Run, rid)
            if not run:
                raise HTTPException(404, f"Run {rid} not found")
            fnds = s.exec(select(Finding).where(Finding.run_id == run.id)).all()
            sev: dict[str, int] = {}
            for f in fnds:
                sev[f.severity] = sev.get(f.severity, 0) + 1
            cov = coverage.last_report(run.id)
            out.append({
                "id": run.id, "conversation_id": run.conversation_id,
                "agent_name": run.agent_name, "model": run.model, "status": run.status,
                "input": run.input, "input_tokens": run.input_tokens, "output_tokens": run.output_tokens,
                "cache_read_tokens": run.cache_read_tokens, "cost_usd": run.cost_usd,
                "duration_s": (run.finished_at - run.started_at) if (run.finished_at and run.started_at) else None,
                "findings_total": len(fnds), "findings_by_severity": sev,
                "replay_of": (run.overrides or {}).get("replay_of"),
                "coverage": ({"total": cov.get("total"), "tested": cov.get("tested"), "found": cov.get("found"),
                              "na": cov.get("na"), "remaining": cov.get("remaining_count"),
                              "complete": cov.get("complete")} if cov else None),
            })
    return {"runs": out}


class WebhookIn(BaseModel):
    url: str = ""
    on_complete: bool = True
    min_severity: str = "info"


@app.get("/api/webhook")
def webhook_get():
    """The outgoing webhook config. BlackArc POSTs a JSON summary to this URL when a top-level run finishes."""
    with session() as s:
        row = s.get(Setting, "webhook")
    conf = row.value if row and isinstance(row.value, dict) else {}
    return {"url": conf.get("url", ""), "on_complete": conf.get("on_complete", True),
            "min_severity": conf.get("min_severity", "info")}


@app.put("/api/webhook")
def webhook_set(body: WebhookIn):
    with session() as s:
        row = s.get(Setting, "webhook") or Setting(key="webhook")
        row.value = {"url": body.url.strip(), "on_complete": body.on_complete, "min_severity": body.min_severity}
        s.add(row); s.commit()
    return {"ok": True}


@app.post("/api/webhook/test")
def webhook_test():
    """Send a test POST to the configured webhook so you can confirm it arrives."""
    with session() as s:
        row = s.get(Setting, "webhook")
    url = ((row.value if row and isinstance(row.value, dict) else {}).get("url") or "").strip()
    if not url:
        raise HTTPException(422, "No webhook URL is set — save one first.")
    try:
        r = httpx.post(url, json={"event": "test", "message": "BlackArc webhook test", "ts": time.time()}, timeout=8.0)
        return {"ok": True, "status": r.status_code}
    except Exception as e:
        raise HTTPException(502, f"Webhook POST failed: {e}")


@app.get("/api/runs/{id}/coverage")
def runs_coverage(id: str):
    """The technique-coverage report for a methodology run: how many techniques were tested / found / na /
    still missing, with the per-technique outcome. Null coverage means the run had no technique checklist."""
    from . import coverage
    return {"run_id": id, "coverage": coverage.last_report(id)}


class SteerIn(BaseModel):
    text: str = Field(min_length=1)


@app.post("/api/runs/{id}/steer")
def runs_steer(id: str, body: SteerIn):
    """Inject a live instruction into a running agent (or a team run's working members) without stopping it — it is
    read as a user message on the agent's next step. Lets the operator correct course mid-run: 'only use these creds',
    'no auth needed', 'stop testing that host'."""
    run = _get(Run, id)
    delivered = runtime.steer(id, body.text)
    if delivered == 0:
        # A finished run can't be steered at all; a live one whose engine can't take a live message (a coding CLI, which
        # is a one-shot subprocess) is told apart so the chat can queue the message and send it as a follow-up instead.
        if run.status not in ("queued", "running", "paused"):
            raise HTTPException(409, "This run has already stopped — send a new message in the chat instead.")
        return {"ok": False, "delivered_to": 0, "live": True,
                "reason": "This agent can't take a live message (it runs as a one-shot program); it will be sent as a follow-up when this finishes."}
    return {"ok": True, "delivered_to": delivered}


def _cancel_tree(id: str) -> None:
    """Stop a run and everything under it. A run nothing is working on any more (the server was restarted, or
    its thread died) is closed here directly, so it can never be stuck as "running"."""
    with session() as s:
        top = s.get(Run, id)
        while top is not None and top.parent_run_id:
            top = s.get(Run, top.parent_run_id)
        ids, todo = [], [id]
        while todo:
            rid = todo.pop()
            ids.append(rid)
            todo += s.exec(select(Run.id).where(Run.parent_run_id == rid)).all()
    for rid in ids:
        runtime.cancel(rid)
    if top is None or not runtime.is_active(top.id):
        runtime.close_open(id, "cancelled", include_paused=True)   # a deliberate cancel overrides a paused run too


def _events_after(run_id: str, after: int) -> list[RunEvent]:
    with session() as s:
        return s.exec(select(RunEvent).where(RunEvent.run_id == run_id, RunEvent.id > after).order_by(RunEvent.id)).all()


@app.get("/api/runs/{id}/events")
async def runs_events(id: str, after: int = 0, follow: bool = True):
    """Run events. With follow (default) this is a server-sent event stream that ends when the run does."""
    _get(Run, id)
    if not follow:
        return [e.model_dump() for e in _events_after(id, after)]

    async def stream():
        last = after
        while True:
            events = await asyncio.to_thread(_events_after, id, last)
            for e in events:
                last = e.id
                yield f"id: {e.id}\nevent: {e.type}\ndata: {json.dumps({'ts': e.ts, **e.data})}\n\n"
            if any(e.type == "run_finished" for e in events):
                return
            if not events:
                run = await asyncio.to_thread(_get, Run, id)
                if run.status in runtime.FINAL:
                    # The closing event is written just after the status: give it a moment before ending.
                    await asyncio.sleep(0.3)
                    if not await asyncio.to_thread(_events_after, id, last):
                        return
                    continue
                await asyncio.sleep(0.15)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


# ---------- tasks ----------

class TaskIn(BaseModel):
    title: str = ""
    description: str = Field(min_length=1)
    urls: list[str] = []
    skills: list[str] = []
    mode: str = "single"                 # single: one agent. multi: a team, or a master agent with helpers.
    agent_id: Optional[str] = None       # single: the agent. multi without team_id: the master (lead) agent.
    team_id: Optional[str] = None
    member_agent_ids: Optional[list[str]] = None  # multi without team_id: helpers; default is every other agent
    provider_id: Optional[str] = None    # single only: model choice for this task
    model: Optional[str] = None
    mcp: Optional[list[str]] = None      # MCP servers for this task; None: the defaults
    report_template: str = "standard"    # hackerone | bugcrowd | intigriti | standard
    auto_report: bool = True             # write every finding up on its own when the task finishes


REPORTING_RULES = """Reporting (the {template} report is written from what you record): for every finding you confirm, record it with \
report_finding including asset, steps, poc (the exact request or curl command) and cvss_vector, then attach at least one \
screenshot of the proof with attach_screenshot (or save a PNG in your working folder and use attach_file). If you do \
not have those tools, list each finding under a "Findings" heading in your final report."""


def task_prompt(description: str, urls: list[str], template: Optional[str] = None) -> str:
    parts = [description.strip()]
    if urls:
        parts.append("Pages to use (read each one in full before relying on it):\n" + "\n".join(f"- {u}" for u in urls))
    if template:
        parts.append(REPORTING_RULES.format(template=reports.TEMPLATES[reports.template_of(template)]))
    return "\n\n".join(parts)


def _master_team(lead_id: str, member_ids: Optional[list[str]]) -> Team:
    """The team for a master agent and its helpers, reused when the same line-up already exists."""
    lead = _get(Agent, lead_id)
    with session() as s:
        if member_ids is None:
            member_ids = [a.id for a in s.exec(select(Agent).order_by(Agent.name)) if a.id != lead_id]
        member_ids = [m for m in member_ids if m != lead_id]
        for t in s.exec(select(Team)):
            if t.lead_agent_id == lead_id and sorted(t.member_agent_ids) == sorted(member_ids):
                return t
        taken = {t.name for t in s.exec(select(Team))}
    member_ids = list(dict.fromkeys(member_ids))
    for m in member_ids:
        _get(Agent, m)
    base, n = f"{lead.name} + {len(member_ids)} helper{'' if len(member_ids) == 1 else 's'}", 1
    name = base
    while name in taken:   # a deleted team must not make the next name collide
        n += 1
        name = f"{base} ({n})"
    return _save(Team(name=name, lead_agent_id=lead_id,
                      description="Created for a multi-agent task", member_agent_ids=member_ids))


_DOING_EVENTS = ("tool_start", "tool_end", "delta", "reasoning", "step", "check", "plan", "handoff", "cross", "message")


def _doing(last: Optional[RunEvent]) -> str:
    """A short phrase for what a run is doing right now, from its most recent event."""
    if last is None:
        return "starting"
    d, kind = last.data, last.type
    name = str(d.get("name", ""))
    m = re.match(r"^mcp__(.+?)__(.+)$", name)
    text = {"tool_start": f"using {m.group(1) + ' · ' + m.group(2) if m else name}", "tool_end": "thinking", "reasoning": "thinking",
            "delta": "writing", "check": "checking its own result", "plan": "handing out the work", "cross": "asking the models",
            "handoff": f"{d.get('to', 'another agent')} is taking over a part",
            "message": f"{d.get('from', 'an agent')} {'asked' if d.get('kind') == 'ask' else 'answered' if d.get('kind') == 'answer' else 'told'} {d.get('to') or 'the team'}",
            "step": f"{d.get('agent', 'agent')}: " + {"plan": "planning", "answer": "writing the result", "review": "reviewing the others",
                                                       "ask": "answering a teammate", "followup": "checking what is still missing"}.get(name, "working")}
    return text.get(kind, "working")


def _activity(s, run: Run) -> dict:
    """What a working run is doing right now, and how many steps it has taken (its helpers included)."""
    ids = [run.id, *s.exec(select(Run.id).where(Run.parent_run_id == run.id)).all()]
    steps = s.exec(select(func.count()).select_from(RunEvent)
                   .where(RunEvent.run_id.in_(ids), RunEvent.type == "tool_start")).one()
    last = s.exec(select(RunEvent).where(RunEvent.run_id.in_(ids), RunEvent.type.in_(_DOING_EVENTS))
                  .order_by(RunEvent.id.desc()).limit(1)).first()
    return {"activity": _doing(last), "steps": steps}


@app.get("/api/runs")
def runs_list(active: bool = False, limit: int = 60):
    """Runs for the Activity view: each agent working now (team members included), what it is doing, and how many
    steps it has taken. With active=false, the most recent runs too. Reading this costs no model tokens."""
    limit = max(1, min(int(limit), 200))
    with session() as s:
        q = select(Run).order_by(Run.created_at.desc())
        if active:
            q = q.where(Run.status.in_(("queued", "running")))
        rows = s.exec(q.limit(limit)).all()
        task_title = {t.run_id: t.title for t in s.exec(select(Task)).all() if t.run_id}
        out = []
        for r in rows:
            last = s.exec(select(RunEvent).where(RunEvent.run_id == r.id, RunEvent.type.in_(_DOING_EVENTS))
                          .order_by(RunEvent.id.desc()).limit(1)).first()
            steps = s.exec(select(func.count()).select_from(RunEvent)
                           .where(RunEvent.run_id == r.id, RunEvent.type == "tool_start")).one()
            top = r.parent_run_id or r.id
            out.append({"id": r.id, "agent_name": r.agent_name, "status": r.status, "parent_run_id": r.parent_run_id,
                        "conversation_id": r.conversation_id, "team_id": r.team_id, "model": r.model,
                        "started_at": r.started_at, "created_at": r.created_at, "finished_at": r.finished_at,
                        "input": (r.input or "")[:140], "doing": _doing(last) if r.status in ("queued", "running") else r.status,
                        "steps": steps, "task_title": task_title.get(top, ""),
                        "replay_of": (r.overrides or {}).get("replay_of")})
        return out


def _file_count(conversation_id: Optional[str]) -> int:
    folder = config.WORKSPACES / conversation_id if conversation_id else None
    return sum(1 for p in folder.rglob("*") if p.is_file() and not _is_junk(p.relative_to(folder))) if folder and folder.is_dir() else 0


def _task_out(task: Task, run: Optional[Run], s=None, finding_counts: Optional[dict] = None) -> dict:
    out = {**task.model_dump(), "run": run, "findings": (finding_counts or {}).get(task.id, 0), "files": _file_count(task.conversation_id)}
    if run is not None and run.status in ("queued", "running") and s is not None:
        out.update(_activity(s, run))
    return out


@app.post("/api/tasks")
def tasks_create(body: TaskIn):
    if not body.description.strip():
        raise HTTPException(422, "Describe what the task should do")
    urls = [u.strip() for u in body.urls if u.strip()]
    for u in urls:
        if not re.match(r"^https?://\S+$", u):
            raise HTTPException(422, f"Not a web address: {u}")
    known = {s["name"] for s in skill_store.list_skills()}
    missing = [n for n in body.skills if n not in known]
    if missing:
        raise HTTPException(422, f"Unknown skills: {', '.join(missing)}")
    if body.mode == "multi":
        if not body.team_id and not body.agent_id:
            raise HTTPException(422, "A multi-agent task needs a team or a master agent")
        team = _get(Team, body.team_id) if body.team_id else _master_team(body.agent_id, body.member_agent_ids)
        target = {"team_id": team.id}
    elif body.mode in ("single", "cross"):
        if not body.agent_id:
            raise HTTPException(422, "Choose the agent for this task")
        target = {"agent_id": _get(Agent, body.agent_id).id, "provider_id": body.provider_id, "model": body.model}
        if body.mode == "cross":
            target = {"agent_id": target["agent_id"], "cross": True}
    else:
        raise HTTPException(422, "mode must be 'single', 'multi' or 'cross'")
    if body.report_template not in reports.TEMPLATES:
        raise HTTPException(422, f"report_template must be one of: {', '.join(reports.TEMPLATES)}")
    title = body.title.strip() or body.description.strip().splitlines()[0][:80]
    run = _start_run(RunIn(input=task_prompt(body.description, urls, body.report_template if body.auto_report else None),
                           skills=body.skills or None, autopilot=True, unattended=True, mcp=body.mcp, **target))
    with session() as s:
        conv = s.get(Conversation, run.conversation_id)
        conv.title = title
        s.add(conv)
        s.commit()
    task = _save(Task(title=title, description=body.description, urls=urls, skills=body.skills, mode=body.mode,
                      agent_id=target.get("agent_id"), team_id=target.get("team_id"),
                      conversation_id=run.conversation_id, run_id=run.id,
                      report_template=body.report_template, auto_report=body.auto_report))
    return _task_out(task, run)


class TaskReportIn(BaseModel):
    template: Optional[str] = None   # switch the task's template first
    draft: bool = True               # AI-draft the findings that are missing PoC / steps / screenshots
    redraft: bool = False            # ...including ones an AI draft already wrote up


@app.post("/api/tasks/{id}/report")
def task_report(id: str, body: TaskReportIn):
    """(Re)write a task's report now — e.g. in another template, or after editing findings by hand. Runs in the
    background; the task's report_state / report_info show the progress and the files land in blackarc-report/."""
    task = _get(Task, id)
    if body.template is not None:
        if body.template not in reports.TEMPLATES:
            raise HTTPException(422, f"template must be one of: {', '.join(reports.TEMPLATES)}")
        with session() as s:
            row = s.get(Task, id)
            row.report_template = body.template
            s.add(row)
            s.commit()
    if not reports.start(task.id, redraft=body.redraft, draft=body.draft):
        raise HTTPException(409, "This task's report is already being written")
    return {"started": True}


@app.post("/api/tasks/{id}/pause")
def task_pause(id: str):
    """Stop a running task cleanly. Its progress and conversation are kept so it can be resumed."""
    task = _get(Task, id)
    if not task.run_id:
        raise HTTPException(409, "This task has no run to pause")
    run = _get(Run, task.run_id)
    if run.status not in ("queued", "running"):
        raise HTTPException(409, f"This task is {run.status}, not running")
    if not runtime.pause(task.run_id):
        runtime.close_open(task.run_id, "paused")   # nothing was working on it (e.g. after a restart): pause it directly
    return {"ok": True}


@app.post("/api/tasks/{id}/resume")
def task_resume(id: str):
    """Carry a paused task on from where it stopped, in the same conversation, until it finishes the job."""
    task = _get(Task, id)
    if not task.conversation_id:
        raise HTTPException(409, "This task has no conversation to resume")
    # Claim the resume atomically so a double-click (or two clients) cannot spawn two divergent resume runs: under the
    # lock we re-check status and that it was not already resumed, then stamp a pending marker before starting.
    with _resume_lock:
        with session() as s:
            run = s.get(Run, task.run_id) if task.run_id else None
            if run is None or run.status != "paused":
                raise HTTPException(409, "This task is not paused")
            if (run.overrides or {}).get("resumed_into"):
                raise HTTPException(409, "This task was already resumed — open the run it continued into.")
            over = dict(run.overrides or {})
            run.overrides = {**over, "resumed_into": "pending"}
            s.add(run)
            s.commit()
        newrun = _start_run(RunIn(
            conversation_id=task.conversation_id,
            input="Resume this task: continue exactly where you left off, finish every part still outstanding, and end with the full report.",
            skills=task.skills or None, autopilot=True, unattended=True,
            provider_id=over.get("provider_id"), model=over.get("model"), mcp=over.get("mcp")))
        with session() as s:
            old = s.get(Run, task.run_id)
            old.overrides = {**(old.overrides or {}), "resumed_into": newrun.id}  # lineage: old -> new
            s.add(old)
            nr = s.get(Run, newrun.id)
            nr.overrides = {**(nr.overrides or {}), "resumed_from": task.run_id}   # lineage: new -> old
            s.add(nr)
            t = s.get(Task, id)
            t.run_id = newrun.id
            s.add(t)
            s.commit()
    return _task_out(_get(Task, id), newrun)


@app.get("/api/tasks")
def tasks_list(limit: int = 200):
    with session() as s:
        tasks = s.exec(select(Task).order_by(Task.created_at.desc()).limit(limit)).all()
        runs = {r.id: r for r in s.exec(select(Run).where(Run.id.in_([t.run_id for t in tasks])))} if tasks else {}
        counts: dict[str, int] = {}
        for task_id in s.exec(select(Finding.task_id).where(Finding.task_id != None)).all():  # noqa: E711
            counts[task_id] = counts.get(task_id, 0) + 1
        return [_task_out(t, runs.get(t.run_id), s, counts) for t in tasks]


@app.get("/api/runs/{id}/messages")
def run_messages(id: str):
    """What the agents in a team run said to each other."""
    return teamtalk.messages(id)


# The long write-up fields, only the Reports editor shows them. Omitted from the "light" list
# response the Findings/Attack-map overviews fetch, where they are 80%+ of the bytes but never rendered.
_FINDING_HEAVY = ("weakness", "steps", "poc", "impact", "remediation", "refs")


@app.get("/api/findings")
def findings_list(task_id: Optional[str] = None, limit: Optional[int] = None, light: bool = False):
    """Findings across every task and chat, newest first, each with the task it came from.

    No ``limit`` returns every finding, so the Findings/Reports/Attack-map pages never silently
    drop the oldest ones; pass a limit only to cap the result deliberately. Pass ``light=true`` for
    the overview pages: it drops the long write-up fields (steps, PoC, impact, …) that only the
    Reports editor reads, shrinking the payload several-fold."""
    with session() as s:
        q = select(Finding).order_by(Finding.created_at.desc())
        if task_id:
            q = q.where(Finding.task_id == task_id)
        if limit is not None:
            q = q.limit(limit)
        rows = s.exec(q).all()
        titles = {t.id: t.title for t in s.exec(select(Task)).all()}
    out = [_finding_out(f, titles.get(f.task_id, "")) for f in rows]
    if light:
        for d in out:
            for k in _FINDING_HEAVY:
                d.pop(k, None)
    return out


def _finding_out(f: Finding, task_title: str = "") -> dict:
    sc = reports.cvss(f.cvss_vector)
    return {**f.model_dump(), "task_title": task_title, "cvss_score": sc["score"] if sc else None,
            "report": reports.completeness(f)}


@app.get("/api/findings/{id}")
def finding_get(id: str):
    f = _get(Finding, id)
    with session() as s:
        task = s.get(Task, f.task_id) if f.task_id else None
    return _finding_out(f, task.title if task else "")


class FindingPatch(BaseModel):
    """Edit a finding's write-up from the Reports page. Every field is optional; only the ones sent change."""
    title: Optional[str] = Field(default=None, max_length=200)
    severity: Optional[str] = None
    status: Optional[str] = None
    cvss_vector: Optional[str] = Field(default=None, max_length=200)
    detail: Optional[str] = Field(default=None, max_length=20000)
    evidence: Optional[str] = Field(default=None, max_length=40000)
    note: Optional[str] = Field(default=None, max_length=8000)
    asset: Optional[str] = Field(default=None, max_length=2000)
    weakness: Optional[str] = Field(default=None, max_length=500)
    steps: Optional[str] = Field(default=None, max_length=40000)
    poc: Optional[str] = Field(default=None, max_length=60000)
    impact: Optional[str] = Field(default=None, max_length=20000)
    remediation: Optional[str] = Field(default=None, max_length=20000)
    refs: Optional[str] = Field(default=None, max_length=8000)
    report_status: Optional[str] = None


@app.patch("/api/findings/{id}")
def finding_patch(id: str, body: FindingPatch):
    changes = body.model_dump(exclude_none=True)
    if "title" in changes and not changes["title"].strip():
        raise HTTPException(422, "A finding needs a title")
    if "severity" in changes:
        if changes["severity"].strip().lower() not in findings.SEVERITIES:
            raise HTTPException(422, f"severity must be one of: {', '.join(findings.SEVERITIES)}")
        changes["severity"] = changes["severity"].strip().lower()
    if "status" in changes and changes["status"] not in ("new", "confirmed", "needs_info", "false_positive", "duplicate"):
        raise HTTPException(422, "status must be one of: new, confirmed, needs_info, false_positive, duplicate")
    if "report_status" in changes and changes["report_status"] not in findings.REPORT_STATUSES:
        raise HTTPException(422, f"report_status must be one of: {', '.join(findings.REPORT_STATUSES)}")
    if changes.get("cvss_vector", "").strip():
        try:
            changes["cvss_vector"] = findings.clean_vector(changes["cvss_vector"])
        except ValueError as exc:
            raise HTTPException(422, f"CVSS vector: {exc}")
    elif "cvss_vector" in changes:
        changes["cvss_vector"] = ""
    with session() as s:
        f = s.get(Finding, id)
        if f is None:
            raise HTTPException(404, "Finding not found")
        for k, v in changes.items():
            setattr(f, k, v.strip() if isinstance(v, str) and k != "poc" and k != "evidence" else v)
        f.updated_at = time.time()
        s.add(f)
        s.commit()
        task = s.get(Task, f.task_id) if f.task_id else None
    return _finding_out(f, task.title if task else "")


@app.post("/api/findings/{id}/draft-report")
def finding_draft_report(id: str):
    """"Draft with AI": the agent that found it (or a hunter) re-checks the finding and writes the full report —
    steps, PoC, evidence, screenshots, CVSS, impact, remediation. It runs in a fresh chat; when it completes, its
    report is read into the finding (see reports.apply_draft), so the Reports page just reloads the finding."""
    return start_report_draft(id)


def start_report_draft(id: str) -> dict:
    """Start the drafting run for one finding (also used by the automatic report of a finished task)."""
    f = _get(Finding, id)
    agent = _escalation_agent(f.conversation_id)
    with session() as s:
        task = s.get(Task, f.task_id) if f.task_id else None
        busy = s.exec(select(Run).where(Run.parent_run_id == None, Run.status.in_(("queued", "running")))).all()  # noqa: E711
    if any((r.overrides or {}).get("report_finding_id") == id for r in busy):
        raise HTTPException(409, "A report for this finding is already being drafted")
    toolsets = [t for t in (agent.toolsets or []) if t != "reporting"] + ["reporting"]
    run = _start_run(RunIn(agent_id=agent.id, input=reports.draft_prompt(f, task), toolsets=toolsets, report_finding_id=id))
    with session() as s:
        conv = s.get(Conversation, run.conversation_id)
        if conv:
            conv.title = f"Report: {f.title}"[:80]
            s.add(conv)
            s.commit()
    return {"conversation_id": run.conversation_id, "run_id": run.id, "agent": agent.name}


def _download(content: str, media: str, filename: str, download: bool) -> Response:
    headers = {"X-Content-Type-Options": "nosniff"}
    if media.startswith("text/html"):
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    if download or not media.startswith("text/html"):
        headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return Response(content, media_type=media, headers=headers)


def _template_for(template: Optional[str], task_id: Optional[str]) -> str:
    if template:
        if template not in reports.TEMPLATES:
            raise HTTPException(422, f"template must be one of: {', '.join(reports.TEMPLATES)}")
        return template
    if task_id:
        with session() as s:
            task = s.get(Task, task_id)
        if task is not None:
            return reports.template_of(task.report_template)
    return "standard"


@app.get("/api/findings/{id}/report")
def finding_report(id: str, format: str = "md", download: bool = False, template: Optional[str] = None):
    """One finding as a submission-ready report, in a platform's format (template=hackerone|bugcrowd|intigriti|
    standard; default: its task's). format=md (paste into the platform), html (a printable page with the screenshots
    in it: Print → Save as PDF), zip (the report + its screenshots) or json."""
    f = _get(Finding, id)
    tpl = _template_for(template, f.task_id)
    name = f"finding-{reports.slug(f.title)}"
    if format == "json":
        return _download(json.dumps(_finding_out(f), indent=2, default=str), "application/json", f"{name}.json", True)
    if format == "zip":
        with session() as s:
            task = s.get(Task, f.task_id) if f.task_id else None
        return Response(reports.bundle([f], f.title, task, tpl), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}-{tpl}.zip"'})
    md = reports.finding_markdown(f, template=tpl)
    if format == "html":
        return _download(reports.to_html(md, f.title, reports.image_map([f])), "text/html; charset=utf-8", f"{name}.html", download)
    if format != "md":
        raise HTTPException(422, "format must be md, html, zip or json")
    return _download(md, "text/markdown; charset=utf-8", f"{name}.md", download)


class AttachmentIn(BaseModel):
    data_b64: str = Field(min_length=8, max_length=12_000_000)   # ~8 MB of image
    caption: str = Field(default="", max_length=300)


@app.post("/api/findings/{id}/attachments")
def finding_attach(id: str, body: AttachmentIn):
    """Add a screenshot to a finding (the Reports page's upload). Only real images are kept."""
    import base64
    from . import evidence
    _get(Finding, id)
    try:
        data = base64.b64decode(body.data_b64.split(",", 1)[-1], validate=True)
    except ValueError:
        raise HTTPException(422, "data_b64 is not base64")
    out = evidence.add(id, data, body.caption, source="upload")
    if out.get("error"):
        raise HTTPException(422, out["error"])
    return _finding_out(_get(Finding, id))


@app.get("/api/findings/{id}/attachments/{name}")
def finding_attachment(id: str, name: str):
    from . import evidence
    p = evidence.path_of(id, name)
    if p is None:
        raise HTTPException(404, "No such screenshot")
    return FileResponse(p, media_type=evidence.MEDIA.get(name.rsplit(".", 1)[-1], "application/octet-stream"),
                        headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'",
                                 "Cache-Control": "private, max-age=3600"})


@app.delete("/api/findings/{id}/attachments/{name}")
def finding_attachment_delete(id: str, name: str):
    from . import evidence
    _get(Finding, id)
    if not evidence.remove(id, name):
        raise HTTPException(404, "No such screenshot")
    return _finding_out(_get(Finding, id))


@app.get("/api/reports")
def reports_export(task_id: Optional[str] = None, ids: Optional[str] = None, include_dismissed: bool = False,
                   format: str = "md", download: bool = False, title: Optional[str] = None, template: Optional[str] = None):
    """An assessment report over many findings: a task's (?task_id=), a chosen set (?ids=a,b,c) or all of them, in a
    platform's format (template=…; default: the task's). format=md, html (screenshots inside; print to PDF), zip
    (report + one ready-to-paste file per finding + screenshots) or json. False positives and duplicates are left
    out unless include_dismissed=true."""
    tpl = _template_for(template, task_id)
    with session() as s:
        q = select(Finding)
        task = None
        if task_id:
            task = s.get(Task, task_id)
            if task is None:
                raise HTTPException(404, "Task not found")
            q = q.where(Finding.task_id == task_id)
        if ids:
            wanted = [x.strip() for x in ids.split(",") if x.strip()][:500]
            q = q.where(Finding.id.in_(wanted))
        rows = [f for f in s.exec(q).all() if include_dismissed or f.status not in reports.DISMISSED]
    heading = (title or "").strip()[:150] or (f"Security assessment — {task.title}" if task else "Security assessment report")
    name = f"report-{reports.slug(task.title if task else 'blackarc')}"
    if format == "json":
        payload = {"title": heading, "template": tpl, "task": task.model_dump() if task else None,
                   "findings": [_finding_out(f) for f in rows]}
        return _download(json.dumps(payload, indent=2, default=str), "application/json", f"{name}.json", True)
    if format == "zip":
        return Response(reports.bundle(rows, heading, task, tpl), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{name}-{tpl}.zip"'})
    md = reports.combined_markdown(rows, heading, task, tpl)
    if format == "html":
        return _download(reports.to_html(md, heading, reports.image_map(rows)), "text/html; charset=utf-8", f"{name}.html", download)
    if format != "md":
        raise HTTPException(422, "format must be md, html, zip or json")
    return _download(md, "text/markdown; charset=utf-8", f"{name}.md", download)


def _escalation_agent(conversation_id: Optional[str]) -> Agent:
    """Who runs an escalation: the agent that found it if we can tell, else a methodology hunter (skills toolset)."""
    with session() as s:
        if conversation_id:
            conv = s.get(Conversation, conversation_id)
            if conv and conv.agent_id:
                a = s.get(Agent, conv.agent_id)
                if a:
                    return a
        agents = list(s.exec(select(Agent).order_by(Agent.name)))
    for a in agents:
        if "skills" in (a.toolsets or []):
            return a
    if agents:
        return agents[0]
    raise HTTPException(409, "No agent is available to escalate with. Create an agent first.")


@app.post("/api/findings/{id}/escalate")
def finding_escalate(id: str):
    """Hand a confirmed finding to the Cross panel: several models each try to escalate it to higher impact, then
    one combined escalation path is written. Runs in a fresh chat so the live task is not disturbed."""
    f = _get(Finding, id)
    agent = _escalation_agent(f.conversation_id)
    run = _start_run(RunIn(agent_id=agent.id, cross=True,
                           input=cross.escalation_prompt(f.title, f.severity, f.detail, f.evidence, target=f.asset)))
    with session() as s:
        conv = s.get(Conversation, run.conversation_id)
        if conv:
            conv.title = f"Escalate: {f.title}"[:80]
            s.add(conv)
            s.commit()
    return {"conversation_id": run.conversation_id, "run_id": run.id}


@app.delete("/api/findings/{id}")
def findings_delete(id: str):
    from . import evidence
    row = _get(Finding, id)
    with session() as s:
        s.delete(row)
        s.commit()
    evidence.delete_all(id)
    return {"ok": True}


@app.delete("/api/tasks/{id}")
def tasks_delete(id: str):
    task = _get(Task, id)
    if task.run_id:
        with session() as s:
            run = s.get(Run, task.run_id)
        if run is not None and run.status not in runtime.FINAL:
            _cancel_tree(run.id)   # a task taken off the list must not keep working unseen
    with session() as s:
        s.delete(task)
        s.commit()
    return {"ok": True}


# ---------- memory ----------

_MEMORY_FILES = {"MEMORY.md": "Notes the agent keeps about its work and environment",
                 "USER.md": "What the agent has learned about you and your preferences"}


class MemoryIn(BaseModel):
    content: str = Field(max_length=20000)


@app.get("/api/memory")
def memory_get():
    """The long-term memory files that agents with the memory toolset read and write."""
    folder = config.HOME / "memories"
    return [{"file": name, "about": about,
             "content": (folder / name).read_text(errors="replace") if (folder / name).is_file() else ""}
            for name, about in _MEMORY_FILES.items()]


@app.put("/api/memory/{file}")
def memory_put(file: str, body: MemoryIn):
    if file not in _MEMORY_FILES:
        raise HTTPException(404, "Unknown memory file")
    folder = config.HOME / "memories"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / file).write_text(body.content)
    return {"ok": True}


# ---------- usage ----------

@app.get("/api/usage")
def usage(days: int = 30):
    """Token use over the last ``days`` days. Counts each agent run once (a team run is the sum of its members)."""
    days = max(1, min(days, 365))
    now = time.time()
    # From the start of the first day shown, so the totals and the per-day bars cover the same runs.
    first = time.localtime(now - (days - 1) * 86400)
    since = time.mktime((first.tm_year, first.tm_mon, first.tm_mday, 0, 0, 0, 0, 0, -1))
    with session() as s:
        runs = s.exec(select(Run).where(Run.created_at >= since, Run.agent_id != None)).all()  # noqa: E711
        top_ids = {r.id for r in s.exec(select(Run).where(Run.created_at >= since, Run.parent_run_id == None))}  # noqa: E711
        tool_events = s.exec(select(RunEvent).where(RunEvent.ts >= since, RunEvent.type == "tool_start")).all()
        agent_names = {a.id: a.name for a in s.exec(select(Agent)).all()}
    tools: dict[str, int] = {}
    for e in tool_events:
        tools[e.data.get("name", "unknown")] = tools.get(e.data.get("name", "unknown"), 0) + 1

    def bucket():
        return {"runs": 0, "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "cost_usd": 0.0, "failed": 0}

    def add(b, r):
        b["runs"] += 1
        b["failed"] += r.status == "failed"
        for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cost_usd"):
            b[k] += getattr(r, k) or 0

    total, by_day, by_model, by_agent = bucket(), {}, {}, {}
    for i in range(days):  # every day present, so the chart shows quiet days as gaps rather than skipping them
        by_day[time.strftime("%Y-%m-%d", time.localtime(now - (days - 1 - i) * 86400))] = bucket()
    for r in runs:
        if (r.overrides or {}).get("cross"):
            continue  # a Cross run is the sum of its models' runs, which are counted themselves
        add(total, r)
        day = time.strftime("%Y-%m-%d", time.localtime(r.created_at))
        if day in by_day:
            add(by_day[day], r)
        add(by_model.setdefault(r.model or "unknown", bucket()), r)
        # A Cross model's run carries the model's name; it still belongs to the agent it ran as.
        add(by_agent.setdefault(agent_names.get(r.agent_id) or r.agent_name or "unknown", bucket()), r)
    rank = lambda d, key: sorted(({key: k, **v} for k, v in d.items()),  # noqa: E731
                                 key=lambda x: x["input_tokens"] + x["output_tokens"], reverse=True)
    recent = sorted(runs, key=lambda r: r.created_at, reverse=True)[:25]
    with session() as s:   # a deleted chat's runs still count, but there is nothing to open
        open_chats = set(s.exec(select(Conversation.id).where(Conversation.id.in_([r.conversation_id for r in recent if r.conversation_id]))).all())
    for r in recent:
        if r.conversation_id not in open_chats:
            r.conversation_id = None
    return {"days": days, "total": {**total, "conversations_or_tasks": len(top_ids)},
            "by_day": [{"day": k, **v} for k, v in by_day.items()],
            "by_model": rank(by_model, "model"), "by_agent": rank(by_agent, "agent"),
            "by_tool": [{"tool": k, "calls": v} for k, v in sorted(tools.items(), key=lambda x: -x[1])[:15]],
            "recent": [r.model_dump(include={"id", "agent_name", "model", "status", "input_tokens", "output_tokens",
                                             "cost_usd", "created_at", "started_at", "finished_at", "conversation_id",
                                             "parent_run_id"}) for r in recent]}


@app.get("/api/health")
def health():
    return {"ok": True, "data": str(config.DATA)}
