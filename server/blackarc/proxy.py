"""Intercepting proxy (a Burp-Proxy-style recorder) built on mitmproxy. Start it, point a browser or tool at it, and
every request/response is captured to a history you can read and send to the Repeater.

Design (see the proxy research note): mitmdump runs as a child process with ``proxy_addon.py``, which writes each flow
to a dedicated SQLite file (``data/proxy.db``) — kept apart from the app DB so the two processes never fight over a
lock. mitmproxy's CA lives under ``data/proxy-ca/`` (0700); install it in your browser to see HTTPS. The addon blocks
the cloud metadata address. This module only manages the process and reads the history — it never trusts flow content.
"""
from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import subprocess
import threading
import time
from pathlib import Path
from typing import Optional

from . import config
from .db import ctf_mode

MITMDUMP = os.environ.get("BLACKARC_MITMDUMP", "/usr/bin/mitmdump")
DB_PATH = config.DATA / "proxy.db"
CA_DIR = config.DATA / "proxy-ca"
CA_CERT = CA_DIR / "mitmproxy-ca-cert.pem"
ADDON = Path(__file__).with_name("proxy_addon.py")
ERR_LOG = config.DATA / "proxy.err.log"
DEFAULT_PORT = int(os.environ.get("BLACKARC_PROXY_PORT", "8780"))

_proc: Optional[subprocess.Popen] = None
_started_at = 0.0
_port = DEFAULT_PORT
_scope = ""
_lock = threading.Lock()   # serialize start/stop so two concurrent calls can't leak a second mitmdump


def available() -> bool:
    return Path(MITMDUMP).exists()


def _alive() -> bool:
    return _proc is not None and _proc.poll() is None


def start(port: int = DEFAULT_PORT, scope: str = "") -> dict:
    """Launch mitmdump on ``port``. ``scope`` is an optional host regex — only matching hosts are recorded (all are
    still proxied). Idempotent: if it is already running it is returned as-is."""
    global _proc, _started_at, _port, _scope
    if not available():
        return {"error": f"mitmdump was not found at {MITMDUMP}. Install mitmproxy to use the proxy."}
    if scope:
        try:
            re.compile(scope)   # the addon compiles this inside mitmdump; a bad regex would otherwise just make it exit
        except re.error as e:
            return {"error": f"The scope is not a valid regular expression: {e}"}
    with _lock:   # the whole check-then-spawn must be atomic, or two callers both spawn and one leaks
        if _alive():
            return status()
        CA_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(CA_DIR, 0o700)
        # In CTF mode, let the proxy reach metadata/link-local too (SSRF-to-metadata is a common challenge class).
        env = {**os.environ, "BLACKARC_PROXY_DB": str(DB_PATH), "BLACKARC_PROXY_SCOPE": scope or "",
               "BLACKARC_PROXY_CTF": "1" if ctf_mode() else ""}
        cmd = [MITMDUMP, "-p", str(int(port)), "-s", str(ADDON), "--set", f"confdir={CA_DIR}",
               "--set", "stream_large_bodies=1m", "-q"]
        try:
            # stderr → a file (not a pipe: an unread PIPE would fill and stall mitmdump); read it only if it dies.
            errf = open(ERR_LOG, "wb")
            _proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=errf, start_new_session=True)
            errf.close()
        except Exception as e:
            return {"error": f"Could not start mitmdump: {e}"}
        _started_at, _port, _scope = time.time(), int(port), scope or ""
    time.sleep(0.6)   # let it bind / fail fast (outside the lock — don't hold it across the sleep)
    if not _alive():
        hint = ""
        try:
            tail = ERR_LOG.read_text("utf-8", "replace").strip().splitlines()
            if tail:
                hint = f": {tail[-1][:300]}"
        except Exception:
            pass
        with _lock:
            _proc = None
        return {"error": f"mitmdump exited right after starting{hint or ' — the port may be in use.'}"}
    return status()


def stop() -> dict:
    global _proc
    with _lock:
        proc = _proc
        _proc = None
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
    return status()


def status() -> dict:
    return {"running": _alive(), "port": _port, "scope": _scope, "available": available(),
            "started_at": _started_at if _alive() else 0, "ca_ready": CA_CERT.exists(),
            "flows": count(), "proxy_url": f"http://127.0.0.1:{_port}" if _alive() else ""}


# ---- history (read the addon's DB) ----

def _read() -> Optional[sqlite3.Connection]:
    if not DB_PATH.exists():
        return None
    c = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def count() -> int:
    c = _read()
    if c is None:
        return 0
    try:
        return c.execute("SELECT COUNT(*) FROM flows").fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        c.close()


def flows(query: str = "", method: str = "", limit: int = 200) -> list[dict]:
    """Most-recent flows first, as compact rows for the history table."""
    c = _read()
    if c is None:
        return []
    try:
        where, args = [], []
        if query:
            where.append("(url LIKE ? OR host LIKE ?)")
            args += [f"%{query}%", f"%{query}%"]
        if method:
            where.append("method = ?")
            args.append(method.upper())
        sql = "SELECT id, ts, method, scheme, host, port, path, status, content_type, resp_size, duration_ms, error FROM flows"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        return [dict(r) for r in c.execute(sql, args)]
    except sqlite3.Error:
        return []
    finally:
        c.close()


def flow(flow_id: int) -> Optional[dict]:
    c = _read()
    if c is None:
        return None
    try:
        r = c.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        if r is None:
            return None
        d = dict(r)
        for k in ("req_headers", "resp_headers"):
            try:
                d[k] = json.loads(d[k] or "[]")
            except (ValueError, TypeError):
                d[k] = []
        return d
    except sqlite3.Error:
        return None
    finally:
        c.close()


def to_repeater_fields(flow_id: int) -> Optional[dict]:
    """A captured request as fields for a new Repeater tab."""
    f = flow(flow_id)
    if f is None:
        return None
    headers = [{"name": k, "value": v} for k, v in (f.get("req_headers") or []) if k.lower() != "content-length"]
    return {"name": f"{f['method']} {f['host']}{f['path'][:40]}", "method": f["method"], "url": f["url"],
            "headers": headers, "body": f.get("req_body") or ""}


def clear() -> int:
    """Wipe the history (keeps the proxy running)."""
    n = count()
    try:
        c = sqlite3.connect(DB_PATH, timeout=5)
        c.execute("DELETE FROM flows")
        c.commit()
        c.close()
    except sqlite3.Error:
        pass
    return n
