"""Runs a command-line coding agent (Claude Code, Codex, Gemini CLI) as the engine for a run.

The program is started in the chat's workspace folder with the task as its prompt. Its output is turned
into the same run events the built-in runtime produces, so the chat shows text and tool steps either way.
"""
import json
import os
import shutil
import signal
import subprocess
import threading
from typing import Any, Callable, Optional

from .providers import KINDS

TIMEOUT_SECONDS = 60 * 60


class CliProcess:
    """Handle kept while the program runs, so a run can be cancelled."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.cancelled = False

    def steer(self, _text: str) -> bool:
        """A coding CLI runs as a one-shot subprocess, so a live message can't be injected into it — the chat queues
        it and sends it as a follow-up once this finishes. Returning False tells the caller that nothing was delivered."""
        return False

    def interrupt(self, _reason: str = "") -> None:
        self.cancelled = True
        self.stop(signal.SIGTERM)
        # A program that ignores the polite request is ended for good a few seconds later.
        timer = threading.Timer(5, lambda: self.proc.poll() is None and self.stop())
        timer.daemon = True
        timer.start()

    def stop(self, sig: int = signal.SIGKILL) -> None:
        """Signal the program and everything it started; a child holding the output pipe would otherwise
        keep the run alive after the program itself is gone."""
        try:
            os.killpg(self.proc.pid, sig)
        except ProcessLookupError:
            pass


def _as_argument(text: str, limit: int = 100_000) -> str:
    """A prompt as one command-line argument. One argument cannot be longer than about 128 KB, so a very long
    prompt keeps its start and its end; and a leading dash would be read as an option, so it gets a first line."""
    raw = text.encode()
    if len(raw) > limit:
        text = (raw[: limit // 2].decode(errors="ignore") + "\n\n[… the middle of this text was left out because it was too long …]\n\n"
                + raw[-limit // 2:].decode(errors="ignore"))
    return f"Request:\n{text}" if text.lstrip().startswith("-") else text


def _toml_table(values: dict) -> str:
    return "{ " + ", ".join(f"{json.dumps(str(k))} = {json.dumps(str(v))}" for k, v in values.items()) + " }"


def command(kind: str, prompt: str, model: str, system_prompt: str, workspace: str, autonomy: str,
            mcp: list[dict] | None = None) -> list[str]:
    """`mcp`: MCP servers to hand to the program for this run, as {name, url, transport, headers} or
    {name, command, args, env}. Claude Code and Codex take them on the command line; Gemini CLI has no such
    option and uses only the servers in its own settings."""
    mcp = mcp or []
    prompt = _as_argument(prompt)
    program = KINDS[kind].cli
    path = shutil.which(program)
    if not path:
        raise RuntimeError(f"The {KINDS[kind].label} program ('{program}') is not installed on this machine")
    full = autonomy == "full"
    if kind in ("claude-code", "claude-code-windows"):
        cmd = [path, "-p", prompt, "--output-format", "stream-json", "--verbose",
               "--permission-mode", "bypassPermissions" if full else "acceptEdits"]
        if model:
            cmd += ["--model", model]
        if system_prompt:
            cmd += ["--append-system-prompt", system_prompt]
        if mcp:
            servers = {m["name"]: ({"command": m["command"], "args": m["args"], "env": m["env"]} if m.get("command") else
                                   {"type": "sse" if m.get("transport") == "sse" else "http", "url": m["url"], "headers": m["headers"]})
                       for m in mcp}
            # Without the allow-list a program run with no one at the keyboard refuses every MCP tool.
            cmd += ["--mcp-config", json.dumps({"mcpServers": servers}), "--allowedTools", *[f"mcp__{m['name']}" for m in mcp]]
        return cmd
    text = _as_argument(f"{system_prompt}\n\n{prompt}" if system_prompt else prompt)
    if kind == "codex":
        cmd = [path, "exec", "--json", "--skip-git-repo-check", "-C", workspace]
        cmd += ["--dangerously-bypass-approvals-and-sandbox"] if full else ["-s", "workspace-write"]
        if model:
            cmd += ["-m", model]
        for m in mcp:
            key = f"mcp_servers.{m['name']}"
            if m.get("command"):
                cmd += ["-c", f"{key}.command={json.dumps(m['command'])}", "-c", f"{key}.args={json.dumps(m['args'])}"]
                if m["env"]:
                    cmd += ["-c", f"{key}.env={_toml_table(m['env'])}"]
            else:
                cmd += ["-c", f"{key}.url={json.dumps(m['url'])}"]
                if m["headers"]:
                    cmd += ["-c", f"{key}.http_headers={_toml_table(m['headers'])}"]
        return cmd + [text]
    cmd = [path, "-p", text]  # gemini
    if model:
        cmd += ["-m", model]
    if full:
        cmd += ["--yolo"]
    return cmd


def _clip(value: Any, limit: int = 20000) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text if len(text) <= limit else text[:limit] + f"… [{len(text) - limit} more characters]"


def _claude_line(ev: dict, out: dict, text: Callable, event: Callable) -> None:
    kind = ev.get("type")
    if kind == "assistant":
        for block in ev.get("message", {}).get("content", []):
            if block.get("type") == "text":
                text("text", block.get("text", "") + "\n\n")
            elif block.get("type") == "thinking":
                text("reasoning", block.get("thinking", ""))
            elif block.get("type") == "tool_use":
                event("tool_start", id=block.get("id"), name=block.get("name"), args=_clip(block.get("input")))
                out["names"][block.get("id")] = block.get("name")
    elif kind == "user":
        content = ev.get("message", {}).get("content", [])
        for block in content if isinstance(content, list) else []:
            if block.get("type") == "tool_result":
                body = block.get("content")
                if isinstance(body, list):
                    body = "\n".join(b.get("text", "") for b in body if isinstance(b, dict))
                event("tool_end", id=block.get("tool_use_id"), name=out["names"].get(block.get("tool_use_id"), ""),
                      result=_clip(body or ""))
    elif kind == "result":
        usage = ev.get("usage") or {}
        cached = (usage.get("cache_read_input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0)
        out.update(final=ev.get("result") or "", cost=ev.get("total_cost_usd") or 0.0,
                   input_tokens=(usage.get("input_tokens") or 0) + cached, output_tokens=usage.get("output_tokens") or 0,
                   cache_read_tokens=usage.get("cache_read_input_tokens") or 0)
        if ev.get("is_error"):
            out["error"] = ev.get("result") or "Claude Code reported an error"


def _codex_line(ev: dict, out: dict, text: Callable, event: Callable) -> None:
    kind = ev.get("type", "")
    item = ev.get("item") or {}
    itype = item.get("type", "")
    if kind == "item.started" and itype == "command_execution":
        event("tool_start", id=item.get("id"), name="shell", args=_clip({"command": item.get("command")}))
    elif kind == "item.completed":
        if itype == "agent_message":
            out["final"] = item.get("text", "")
            text("text", item.get("text", "") + "\n\n")
        elif itype == "reasoning":
            text("reasoning", item.get("text", "") + "\n")
        elif itype == "error":
            out["error"] = item.get("message") or "Codex reported an error"
        elif itype == "command_execution":
            event("tool_end", id=item.get("id"), name="shell",
                  result=_clip({"exit_code": item.get("exit_code"), "output": item.get("aggregated_output")}))
        elif itype:
            event("tool_start", id=item.get("id"), name=itype, args=_clip({k: v for k, v in item.items() if k not in ("id", "type")}))
            event("tool_end", id=item.get("id"), name=itype, result="done")
    elif kind == "turn.completed":
        usage = ev.get("usage") or {}
        out["input_tokens"] = out.get("input_tokens", 0) + (usage.get("input_tokens") or 0)
        out["output_tokens"] = out.get("output_tokens", 0) + (usage.get("output_tokens") or 0)
        out["cache_read_tokens"] = out.get("cache_read_tokens", 0) + (usage.get("cached_input_tokens") or 0)
    elif kind in ("error", "turn.failed"):
        out["error"] = ev.get("message") or (ev.get("error") or {}).get("message") or "Codex reported an error"


def run(kind: str, *, prompt: str, model: str, system_prompt: str, workspace: str, autonomy: str,
        text: Callable[[str, str], None], event: Callable[..., None], register: Callable[[CliProcess], None],
        mcp: list[dict] | None = None) -> dict:
    """Run the program to completion. Returns final text, token counts, cost and an error if it failed."""
    cmd = command(kind, prompt, model, system_prompt, workspace, autonomy, mcp)
    # A server started from inside another agent session inherits that session's markers; the child must not.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CLAUDECODE", "CLAUDE_CODE_", "CLAUDE_AGENT_"))}
    proc = subprocess.Popen(cmd, cwd=workspace, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1, start_new_session=True)
    handle = CliProcess(proc)
    register(handle)
    errors: list[str] = []
    reader = threading.Thread(target=lambda: errors.extend(proc.stderr.readlines()[-40:]), daemon=True)
    reader.start()
    timer = threading.Timer(TIMEOUT_SECONDS, handle.stop)
    timer.start()
    out: dict = {"final": "", "names": {}, "plain": []}
    parse = {"claude-code": _claude_line, "claude-code-windows": _claude_line, "codex": _codex_line}.get(kind)
    try:
        for line in proc.stdout:
            data: Optional[dict] = None
            if parse and line.lstrip().startswith("{"):
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    data = None
            if data is not None:
                parse(data, out, text, event)
            elif line.strip():
                out["plain"].append(line)
                text("text", line)
        code = proc.wait()
    finally:
        timer.cancel()
        handle.stop()  # nothing the program started outlives the run
    reader.join(timeout=5)
    final = out["final"] or "".join(out["plain"]).strip()
    error = out.get("error")
    if code != 0 and not error and not handle.cancelled:
        error = ("".join(errors).strip()[-1500:] or f"{KINDS[kind].label} exited with code {code}")
    return {"final_response": final, "error": error, "cancelled": handle.cancelled,
            "input_tokens": out.get("input_tokens", 0), "output_tokens": out.get("output_tokens", 0),
            "cache_read_tokens": out.get("cache_read_tokens", 0), "cost_usd": out.get("cost", 0.0)}
