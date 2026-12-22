"""MCP servers: outside tools (Burp, Postman, browsers, databases…) that agents can use.

A server is saved here, written into the core runtime's config so agents get its tools as the tool group
`mcp-<name>`, and can be added from a plain sentence such as "burp is running on 6666": the address is worked
out, the usual MCP paths are tried from this machine and, under WSL, from the Windows side, and the first one
that answers the MCP handshake is connected.
"""
from __future__ import annotations

import asyncio
import json
import re
import shlex
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from urllib.parse import urlsplit

import httpx
import yaml
from sqlmodel import select

from . import winbridge
from .config import HOME
from .db import McpServer, session
from .providers import _gateway

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "blackarc", "version": "0.1"}}}
_ACCEPT = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_LAUNCHERS = ("npx", "uvx", "uv", "node", "python", "python3", "docker", "bunx", "deno")
_KNOWN = ("burp", "postman", "playwright", "github", "gitlab", "filesystem", "puppeteer", "chrome", "postgres",
          "sqlite", "slack", "notion", "jira", "figma", "sentry", "stripe", "zap", "caido", "ghidra", "nuclei")
_load_lock = threading.Lock()
_config_lock = threading.Lock()   # one reader-writer of the core's config file at a time
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="blackarc-mcp")


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")[:32] or "server"


def toolset(row: McpServer) -> str:
    return f"mcp-{row.name}"


def runtime_url(row: McpServer) -> str:
    return winbridge.url_for(row.url) if row.via_windows else row.url


def entry(row: McpServer) -> dict:
    if row.command:
        return {"command": row.command, "args": list(row.args or []), **({"env": dict(row.env)} if row.env else {}),
                "enabled": row.enabled}
    return {"url": runtime_url(row), **({"transport": "sse"} if row.transport == "sse" else {}),
            **({"headers": dict(row.headers)} if row.headers else {}), "enabled": row.enabled}


def sync_config() -> None:
    """Write the saved servers into the core runtime's config file."""
    path = HOME / "config.yaml"
    with _config_lock:
        before = path.read_text() if path.exists() else ""
        config = yaml.safe_load(before) if before else {}
        config = config if isinstance(config, dict) else {}
        with session() as s:
            rows = s.exec(select(McpServer)).all()
        config["mcp_servers"] = {r.name: entry(r) for r in rows}
        if not config["mcp_servers"]:
            config.pop("mcp_servers")
        # Give agents the MCP tools directly. The core's default hides them behind a search step, which smaller
        # models often fail to use.
        config.setdefault("tools", {}).setdefault("tool_search", {}).setdefault("enabled", "off")
        text = yaml.safe_dump(config, sort_keys=False)
        if before != text:
            # Written beside the file and moved into place, so nothing ever reads a half-written config.
            tmp = path.with_suffix(".yaml.tmp")
            tmp.write_text(text)
            tmp.replace(path)


def for_run(selected: list[str] | None, agent_toolsets: list[str], connect: bool = True) -> list[McpServer]:
    """The servers one run may use: exactly the ones picked for it, or by default those switched on for every
    agent plus those in the agent's own tool list. With `connect`, they are also connected inside the core
    runtime (already-connected servers are left alone)."""
    with session() as s:
        rows = [r for r in s.exec(select(McpServer).order_by(McpServer.created_at)).all() if r.enabled]
    if selected is not None:
        rows = [r for r in rows if r.name in selected]
    else:
        rows = [r for r in rows if r.all_agents or toolset(r) in agent_toolsets]
    if rows and connect:
        with _load_lock:
            sync_config()
            try:
                from tools.mcp.manager import discover_mcp_tools  # core runtime
                discover_mcp_tools()
            except Exception:
                pass
    return rows


def program_entry(row: McpServer) -> dict:
    """The server as a coding program (Claude Code, Codex) needs it described."""
    if row.command:
        return {"name": row.name, "command": row.command, "args": list(row.args or []), "env": dict(row.env or {})}
    return {"name": row.name, "url": runtime_url(row), "transport": row.transport, "headers": dict(row.headers or {})}


def forget(name: str) -> None:
    try:
        from tools.mcp.runtime import shutdown_mcp_servers  # core runtime
        shutdown_mcp_servers(names={name}, timeout=5)
    except Exception:
        pass


# ---------- talking to a server ----------

def _rpc_result(headers: dict, body: bytes) -> dict | None:
    """The JSON-RPC answer from a plain JSON body or from an event stream."""
    text = body.decode("utf-8", "replace")
    if "text/event-stream" in headers.get("content-type", ""):
        text = next((line[5:].strip() for line in text.splitlines() if line.startswith("data:") and '"jsonrpc"' in line), "")
    try:
        data = json.loads(text)
    except ValueError:
        return None
    return data if isinstance(data, dict) and data.get("jsonrpc") == "2.0" else None


def _send(url: str, via_windows: bool, method: str, headers: dict, payload: dict | None, timeout: float = 6.0):
    body = json.dumps(payload).encode() if payload is not None else None
    if via_windows:
        return winbridge.request(method, url, headers, body, timeout)
    try:
        # A stream that stays open (the old SSE transport) never finishes, so only the start is read.
        with httpx.Client(timeout=httpx.Timeout(timeout, connect=1.5), trust_env=False) as c, c.stream(method, url, headers=headers, content=body) as r:
            heads = {k.lower(): v for k, v in r.headers.items()}
            if "text/event-stream" in heads.get("content-type", "") and method == "GET":
                return r.status_code, heads, b""
            return r.status_code, heads, r.read()
    except httpx.HTTPError:
        return 0, {}, b""


def handshake(url: str, via_windows: bool, headers: dict | None = None) -> dict | None:
    """{'transport', 'info', 'tools'} if an MCP server answers at this address, else None."""
    extra = dict(headers or {})
    status, heads, body = _send(url, via_windows, "POST", {**_ACCEPT, **extra}, INIT)
    answer = _rpc_result(heads, body) if status == 200 else None
    if answer and "result" in answer:
        sid = {"Mcp-Session-Id": heads["mcp-session-id"]} if heads.get("mcp-session-id") else {}
        _send(url, via_windows, "POST", {**_ACCEPT, **extra, **sid}, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        status, heads, body = _send(url, via_windows, "POST", {**_ACCEPT, **extra, **sid},
                                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, timeout=12)
        listed = (_rpc_result(heads, body) or {}).get("result", {}) if status == 200 else {}
        info = answer["result"].get("serverInfo") or {}
        return {"transport": "http", "info": f"{info.get('name', '')} {info.get('version', '')}".strip(),
                "tools": [{"name": t.get("name", ""), "description": (t.get("description") or "").strip()[:300]}
                          for t in listed.get("tools", [])]}
    status, heads, _ = _send(url, via_windows, "GET", {"Accept": "text/event-stream", **extra}, None, timeout=3)
    if status == 200 and "text/event-stream" in heads.get("content-type", ""):
        return {"transport": "sse", "info": "", "tools": []}
    return None


async def _sdk_tools(row: McpServer) -> dict:
    from mcp import ClientSession
    if row.command:
        from mcp.client.stdio import StdioServerParameters, stdio_client
        opened = stdio_client(StdioServerParameters(command=row.command, args=list(row.args or []), env=dict(row.env or {}) or None))
    else:
        from mcp.client.sse import sse_client
        opened = sse_client(runtime_url(row), headers=dict(row.headers or {}))
    async with opened as streams, ClientSession(streams[0], streams[1]) as client:
        init = await client.initialize()
        tools = (await client.list_tools()).tools
        return {"transport": "stdio" if row.command else "sse",
                "info": f"{init.server_info.name} {init.server_info.version}".strip() if getattr(init, "server_info", None)
                else f"{init.serverInfo.name} {init.serverInfo.version}".strip(),
                "tools": [{"name": t.name, "description": (t.description or "").strip()[:300]} for t in tools]}


def inspect(row: McpServer, timeout: float = 45.0) -> dict:
    """Connect once and list the server's tools. Raises with the reason when it cannot."""
    if row.url and row.transport != "sse":
        found = handshake(row.url, row.via_windows, row.headers)
        if found is None:
            raise RuntimeError(f"No MCP server answered at {row.url}" + (" (asked from the Windows side)" if row.via_windows else ""))
        return found
    try:
        return _pool.submit(lambda: asyncio.run(asyncio.wait_for(_sdk_tools(row), timeout))).result(timeout + 5)
    except (FutureTimeout, asyncio.TimeoutError, TimeoutError):
        raise RuntimeError("The server did not answer in time") from None
    except BaseException as exc:  # the client library reports failures as exception groups
        inner = getattr(exc, "exceptions", None)
        raise RuntimeError(str(inner[0] if inner else exc) or type(exc).__name__) from None


def refresh(row: McpServer) -> McpServer:
    """Check the server now and store what was found on the row (not saved here)."""
    try:
        found = inspect(row)
        row.status, row.error, row.tools = "connected", "", found["tools"]
        row.info = found["info"] or row.info
    except Exception as exc:
        row.status, row.error = "error", str(exc)[:500]
    return row


# ---------- "it is running on …" ----------

def parse(text: str) -> dict:
    """What a sentence says about a server: a command to start it, or urls to try, plus a name and a token."""
    text = text.strip()
    low = text.lower()
    out: dict = {"name": "", "command": "", "args": [], "urls": [], "headers": {}}
    named = re.search(r"\b(?:call(?:ed)? it|called|named?|name it|as)\s+[\"']?([a-z][\w-]{1,30})[\"']?", low)
    known = next((k for k in _KNOWN if re.search(rf"\b{k}", low)), "")
    out["name"] = slug(named.group(1) if named and named.group(1) not in ("it", "a", "an", "the", "mcp") else known)
    if out["name"] == "server":
        out["name"] = ""
    token = re.search(r"\b(?:token|bearer|api[ _-]?key|key)\s*(?:is|=|:)?\s*([A-Za-z0-9._~+/=-]{12,})", text, re.I)
    if token:
        out["headers"] = {"Authorization": f"Bearer {token.group(1)}"}
    launch = re.search(rf"(?:^|[\s:`\"'])((?:{'|'.join(_LAUNCHERS)})\s+[^`\n]+)", text)
    # "my node server is on 6666" describes where a server is; it is not a command to run.
    describes = bool(launch) and re.search(r"\b(is|are|running|runs|listens|listening)\b", launch.group(1), re.I) is not None
    if launch and not describes and not re.search(r"https?://", text):
        try:
            argv = shlex.split(launch.group(1).strip().rstrip(".`\"'"))
        except ValueError:
            argv = launch.group(1).split()
        out["command"], out["args"] = argv[0], argv[1:]
        if not out["name"]:
            pkg = next((a for a in argv[1:] if not a.startswith("-")), argv[0])
            out["name"] = slug(re.sub(r"^@[^/]+/", "", pkg).replace("server-", "").replace("mcp-", "").replace("-mcp", ""))
        return out
    urls = [u.rstrip(".,;)\"'") for u in re.findall(r"https?://[^\s<>\"']+", text)]
    if not urls:
        host = re.search(r"\b((?:\d{1,3}\.){3}\d{1,3}|localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::(\d{2,5}))?\b", low)
        port = (host.group(2) if host and host.group(2) else None) or next(
            (p for p in re.findall(r"(?<![\w.])(\d{2,5})(?![\w.])", low) if 1 <= int(p) <= 65535), None)
        if port:
            path = re.search(rf":{port}(/[\w./~-]*)", text)
            urls = [f"http://{host.group(1) if host else 'localhost'}:{port}{path.group(1).rstrip('.') if path else ''}"]
        elif host and "." in host.group(1):
            urls = [f"https://{host.group(1)}"]
    for u in urls:
        parts = urlsplit(u)
        paths = [parts.path] if parts.path not in ("", "/") else ["/mcp", "/sse", "/"]
        out["urls"] += [f"{parts.scheme}://{parts.netloc}{p}" + (f"?{parts.query}" if parts.query else "") for p in paths]
    return out


def routes(url: str) -> list[tuple[str, bool]]:
    """Ways to reach an address: as given; for a local address under WSL also the Windows host directly, then
    through the Windows-side relay."""
    parts = urlsplit(url)
    found = [(url, False)]
    if parts.hostname in _LOCAL:
        gateway = _gateway()
        if gateway:
            found.append((url.replace(f"//{parts.hostname}", f"//{gateway}", 1), False))
        if winbridge.available():
            found.append((f"{parts.scheme}://127.0.0.1:{parts.port or (443 if parts.scheme == 'https' else 80)}{parts.path}"
                          + (f"?{parts.query}" if parts.query else ""), True))
    return found


def reachable(url: str, via_windows: bool) -> bool:
    """Whether anything listens at the address at all, checked quickly before trying paths on it."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if via_windows:
        return winbridge.request("GET", f"{parts.scheme}://{parts.netloc}/", {}, None, timeout=3)[0] != 0
    try:
        socket.create_connection((parts.hostname, port), timeout=1.5).close()
        return True
    except OSError:
        return False


def connect_from_text(text: str) -> dict:
    """Add (or update) a server from a sentence. Returns {'ok', 'reply', 'server'}."""
    want = parse(text)
    if not want["command"] and not want["urls"]:
        return {"ok": False, "server": None, "reply": "I could not find an address in that. Tell me a port, a URL or the command "
                "that starts the server, for example: \"burp is running on 6666\", \"connect https://mcp.example.com/mcp\" "
                "or \"add npx -y @modelcontextprotocol/server-filesystem /tmp\"."}
    row = McpServer(name=want["name"] or "server", headers=want["headers"])
    tried: list[str] = []
    alive: dict[tuple[str, bool], bool] = {}
    if want["command"]:
        row.command, row.args, row.transport = want["command"], want["args"], "stdio"
        from hermes_cli.mcp_security import validate_mcp_server_entry  # core runtime
        issues = validate_mcp_server_entry(row.name, entry(row))
        if issues:
            return {"ok": False, "server": None, "reply": "That command was refused as unsafe: " + "; ".join(issues)}
        refresh(row)
        if row.status != "connected":
            return {"ok": False, "server": None, "reply": f"I started `{' '.join([row.command, *row.args])}` but it did not "
                    f"answer as an MCP server: {row.error}"}
    else:
        found = None
        for candidate in want["urls"]:
            for url, via_windows in routes(candidate):
                origin = (urlsplit(url).netloc, via_windows)
                if origin not in alive:
                    alive[origin] = reachable(url, via_windows)
                if not alive[origin]:
                    continue
                tried.append(url + (" (from Windows)" if via_windows else ""))
                found = handshake(url, via_windows, want["headers"])
                if found:
                    row.url, row.via_windows, row.transport = url, via_windows, found["transport"]
                    break
            if found:
                break
        if not found:
            detail = ("I tried: " + ", ".join(tried)) if tried else (
                "Nothing is listening at " + ", ".join(sorted({urlsplit(u).netloc for u in want["urls"]}))
                + (" on this machine or on its Windows side" if winbridge.available() else ""))
            return {"ok": False, "server": None, "reply": f"Nothing answered as an MCP server. {detail}. "
                    "Check that the server is running and that its MCP option is switched on."}
        if found["transport"] == "sse":
            refresh(row)
        else:
            row.status, row.tools, row.info = "connected", found["tools"], found["info"]
        if row.status != "connected":
            return {"ok": False, "server": None, "reply": f"A server answered at {row.url} but the connection failed: {row.error}"}
    if not want["name"] and row.info:
        row.name = slug(row.info.split()[0])
    with session() as s:
        old = s.exec(select(McpServer).where(McpServer.name == row.name)).first()
        def place(r: McpServer) -> tuple:
            parts = urlsplit(r.url or "")
            host = "this machine" if parts.hostname in _LOCAL or r.via_windows else parts.hostname
            return (host, parts.port, parts.path.rstrip("/"), r.command or "", tuple(r.args or []))
        same_place = old is not None and place(old) == place(row)
        named_it = bool(want["name"]) or (old is not None and re.search(rf"\b{re.escape(old.name)}\b", text.lower()) is not None)
        if old and not named_it and not same_place:
            # The name was not given, only worked out: a different server must not overwrite the one already saved.
            taken, n = {r.name for r in s.exec(select(McpServer))}, 2
            while f"{row.name}-{n}" in taken:
                n += 1
            row.name, old = f"{row.name}-{n}", None
        if old:
            for k in ("url", "command", "args", "headers", "transport", "via_windows", "status", "error", "tools", "info"):
                setattr(old, k, getattr(row, k))
            old.enabled = True
            row = old
        s.add(row)
        s.commit()
        s.refresh(row)
    if old:
        forget(row.name)
    sync_config()
    where = (f"`{' '.join([row.command, *row.args])}`" if row.command else row.url) + (
        ", reached through the Windows side of this machine" if row.via_windows else "")
    names = ", ".join(t["name"] for t in row.tools[:12]) + (f" and {len(row.tools) - 12} more" if len(row.tools) > 12 else "")
    return {"ok": True, "server": row, "reply": f"{'Updated' if old else 'Connected'} **{row.name}**"
            + (f" ({row.info})" if row.info else "") + f" at {where}. {len(row.tools)} tool{'' if len(row.tools) == 1 else 's'}"
            + (f": {names}" if names else "") + ". Every agent can use them from its next message."}
