"""Model providers: how a stored provider record maps onto the core runtime's connection settings.

Three families:
- hosted APIs (Anthropic, OpenAI, ...), reached with a key
- local model servers (Ollama, LM Studio, llama.cpp, vLLM), reached on this machine without a key
- command-line engines (Claude Code, Codex, Gemini CLI), which BlackArc runs as a program in the chat's workspace
"""
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

import httpx

from .db import Provider


@dataclass(frozen=True)
class Kind:
    runtime_provider: str            # name the core runtime knows ("" for command-line engines)
    default_base_url: Optional[str]
    needs_key: bool
    label: str
    family: str = "hosted"           # hosted | local | cli
    cli: Optional[str] = None        # program name for command-line engines
    models: tuple[str, ...] = ()     # suggestions where the provider cannot list its models


KINDS: dict[str, Kind] = {
    "anthropic": Kind("anthropic", None, True, "Anthropic (Claude API)"),
    "openai": Kind("custom", "https://api.openai.com/v1", True, "OpenAI"),
    "google": Kind("custom", "https://generativelanguage.googleapis.com/v1beta/openai", True, "Google Gemini API"),
    "openrouter": Kind("openrouter", "https://openrouter.ai/api/v1", True, "OpenRouter"),
    "nvidia": Kind("custom", "https://integrate.api.nvidia.com/v1", True, "NVIDIA"),
    "custom": Kind("custom", None, False, "Other OpenAI-compatible API"),
    "ollama": Kind("custom", "http://localhost:11434/v1", False, "Ollama", "local"),
    "lmstudio": Kind("custom", "http://localhost:1234/v1", False, "LM Studio", "local"),
    "llamacpp": Kind("custom", "http://localhost:8080/v1", False, "llama.cpp server", "local"),
    "vllm": Kind("custom", "http://localhost:8000/v1", False, "vLLM", "local"),
    "claude-code": Kind("", None, False, "Claude Code CLI", "cli", "claude",
                        ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2",
                         "claude-opus-4-8", "opus", "sonnet", "haiku")),
    # Same program, but the Windows build (claude.exe) as seen from WSL — for a login that lives on Windows.
    "claude-code-windows": Kind("", None, False, "Claude Code CLI (Windows)", "cli", "claude.exe",
                        ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2",
                         "claude-opus-4-8", "opus", "sonnet", "haiku")),
    "codex": Kind("", None, False, "Codex CLI", "cli", "codex"),
    "gemini-cli": Kind("", None, False, "Gemini CLI", "cli", "gemini", ("gemini-2.5-pro", "gemini-2.5-flash")),
}


def is_cli(p: Provider) -> bool:
    return KINDS[p.kind].family == "cli"


def runtime_settings(p: Provider) -> dict:
    """Keyword arguments for the core agent that select this provider."""
    kind = KINDS[p.kind]
    base_url = p.base_url or kind.default_base_url
    if kind.runtime_provider == "custom" and not base_url:
        raise ValueError(f"Provider '{p.name}' needs a base URL")
    if kind.needs_key and not p.api_key:
        raise ValueError(f"Provider '{p.name}' has no API key")
    return {"provider": kind.runtime_provider, "base_url": base_url, "api_key": p.api_key or "no-key"}


def list_models(p: Provider) -> list[str]:
    """Model ids the provider reports. Raises httpx errors when the endpoint cannot be reached."""
    kind = KINDS[p.kind]
    if kind.family == "cli":
        return list(kind.models)  # the program picks its own default when no model is set
    if p.kind == "anthropic":
        url = (p.base_url or "https://api.anthropic.com").rstrip("/") + "/v1/models?limit=1000"
        headers = {"x-api-key": p.api_key or "", "anthropic-version": "2023-06-01"}
    else:
        url = (p.base_url or kind.default_base_url or "").rstrip("/") + "/models"
        headers = {"Authorization": f"Bearer {p.api_key}"} if p.api_key else {}
    r = httpx.get(url, headers=headers, timeout=15)
    r.raise_for_status()
    return sorted(m["id"] for m in r.json().get("data", []))


def _version(program: str) -> str:
    try:
        out = subprocess.run([program, "--version"], capture_output=True, text=True, timeout=15)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80]
    except Exception:
        return ""


def cli_tools() -> list[dict]:
    """Which command-line engines are installed on this machine."""
    out = []
    for key, kind in KINDS.items():
        if kind.family == "cli":
            path = shutil.which(kind.cli)
            out.append({"kind": key, "label": kind.label, "program": kind.cli, "installed": bool(path),
                        "path": path, "version": _version(path) if path else ""})
    return out


def _gateway() -> Optional[str]:
    """Default gateway address: under WSL or a container this is how the host machine is reached."""
    try:
        for line in open("/proc/net/route").read().splitlines()[1:]:
            parts = line.split()
            if parts[1] == "00000000":
                raw = bytes.fromhex(parts[2])
                return ".".join(str(b) for b in reversed(raw))
    except Exception:
        return None
    return None


def detect_local() -> list[dict]:
    """Local model servers answering right now, on this machine or on the host it runs inside."""
    hosts = ["localhost"] + ([g] if (g := _gateway()) else [])
    probes = [(key, kind, kind.default_base_url.replace("localhost", host))
              for key, kind in KINDS.items() if kind.family == "local" for host in hosts]

    def probe(item):
        key, kind, url = item
        try:
            r = httpx.get(url + "/models", timeout=1.5)
            data = r.json().get("data") if r.status_code == 200 else None
            if isinstance(data, list):
                return {"kind": key, "label": kind.label, "base_url": url, "models": sorted(m.get("id", "") for m in data)}
        except Exception:
            return None
        return None

    with ThreadPoolExecutor(len(probes)) as ex:
        return [f for f in ex.map(probe, probes) if f]
