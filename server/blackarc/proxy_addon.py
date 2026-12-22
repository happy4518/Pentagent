"""mitmdump addon: record each HTTP flow into a SQLite file that BlackArc's Proxy page reads.

This runs INSIDE mitmdump's own interpreter (not the app venv), so it uses the standard library only. The app starts
mitmdump with ``-s proxy_addon.py`` and these environment variables:

  BLACKARC_PROXY_DB     the SQLite file to write flows to (required)
  BLACKARC_PROXY_SCOPE  optional regex; only hosts it matches are recorded (everything is still proxied)
  BLACKARC_PROXY_MAXBODY  per-body bytes stored (default 65536; the rest is dropped and marked truncated)

Safety: requests to the cloud metadata address and to loopback/link-local metadata hostnames are blocked with a 403
(an SSRF guard — a proxied client must not be a path to 169.254.169.254). Bodies are capped. Nothing here trusts the
content it stores; the app treats stored headers/bodies as untrusted data.
"""
import ipaddress
import json
import os
import re
import socket
import sqlite3
import time

from mitmproxy import http

DB = os.environ.get("BLACKARC_PROXY_DB", "")
SCOPE = os.environ.get("BLACKARC_PROXY_SCOPE", "").strip()
MAXBODY = int(os.environ.get("BLACKARC_PROXY_MAXBODY", "65536"))
CTF = os.environ.get("BLACKARC_PROXY_CTF", "").strip() not in ("", "0", "false", "no")   # CTF mode: don't block metadata
_scope_re = re.compile(SCOPE, re.I) if SCOPE else None
BLOCK_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata", "metadata.goog"}


def _is_metadata_host(host: str) -> bool:
    """True if host resolves to a link-local address (169.254.0.0/16 / fe80::/10 — where cloud metadata lives) in ANY
    encoding, or is a known metadata hostname. Catches the decimal/hex/octal/trailing-dot/IPv6-mapped bypasses that a
    literal-string blocklist misses (e.g. http://2852039166/, http://0xA9FEA9FE/, [::ffff:169.254.169.254])."""
    h = (host or "").strip().lower().rstrip(".")
    if h in BLOCK_HOSTS or (h.endswith(".internal") and "metadata" in h):
        return True
    ips = []
    try:
        ips.append(ipaddress.ip_address(socket.inet_aton(h)))   # dotted/decimal/hex/octal IPv4 → normalized address
    except OSError:
        pass
    try:
        ips.append(ipaddress.ip_address(h.strip("[]")))         # plain IPv4/IPv6, incl. ::ffff:169.254.169.254
    except ValueError:
        pass
    for ip in ips:
        v4 = ip if ip.version == 4 else getattr(ip, "ipv4_mapped", None)
        if v4 is not None and v4.is_link_local:
            return True
        if ip.version == 6 and ip.is_link_local:
            return True
    return False


def _body(raw, maxbody=None):
    """(stored_text, real_size, truncated). A STREAMED large body (mitmproxy sets raw_content=None over
    stream_large_bodies) is recorded as truncated with size -1 (unknown), not silently as an empty 0-byte body."""
    cap = MAXBODY if maxbody is None else maxbody
    if raw is None:
        return "", -1, 1
    return raw[:cap].decode("utf-8", "replace"), len(raw), int(len(raw) > cap)

_DDL = """
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL, method TEXT, scheme TEXT, host TEXT, port INTEGER, path TEXT, url TEXT,
  status INTEGER, reason TEXT, content_type TEXT, duration_ms INTEGER, client TEXT, error TEXT,
  req_headers TEXT, req_body TEXT, req_size INTEGER, req_truncated INTEGER,
  resp_headers TEXT, resp_body TEXT, resp_size INTEGER, resp_truncated INTEGER
);
CREATE INDEX IF NOT EXISTS flows_ts ON flows(ts);
"""


def _conn():
    c = sqlite3.connect(DB, timeout=10)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    return c


class Recorder:
    def __init__(self):
        if DB:
            with _conn() as c:
                c.executescript(_DDL)

    def _in_scope(self, host: str) -> bool:
        return _scope_re.search(host or "") is not None if _scope_re else True

    def request(self, flow: http.HTTPFlow) -> None:
        if not CTF and _is_metadata_host(flow.request.host):
            flow.response = http.Response.make(403, b"Blocked by BlackArc proxy (metadata endpoint)",
                                               {"content-type": "text/plain"})

    def response(self, flow: http.HTTPFlow) -> None:
        self._store(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        self._store(flow, error=str(flow.error) if flow.error else "connection error")

    def _store(self, flow: http.HTTPFlow, error: str = "") -> None:
        if not DB or not self._in_scope(flow.request.host):
            return
        req = flow.request
        req_text, req_size, req_trunc = _body(req.raw_content)
        row = {
            "ts": req.timestamp_start or time.time(),
            "method": req.method, "scheme": req.scheme, "host": req.host, "port": req.port,
            "path": req.path, "url": req.pretty_url, "client": flow.client_conn.peername[0] if flow.client_conn and flow.client_conn.peername else "",
            "error": error,
            "req_headers": json.dumps([[k, v] for k, v in req.headers.items(multi=True)]),
            "req_body": req_text, "req_size": req_size, "req_truncated": req_trunc,
            "status": None, "reason": "", "content_type": "", "duration_ms": None,
            "resp_headers": "[]", "resp_body": "", "resp_size": 0, "resp_truncated": 0,
        }
        resp = flow.response
        if resp is not None:
            resp_text, resp_size, resp_trunc = _body(resp.raw_content)
            dur = None
            if resp.timestamp_end and req.timestamp_start:
                dur = round((resp.timestamp_end - req.timestamp_start) * 1000)
            row.update({
                "status": resp.status_code, "reason": resp.reason, "content_type": resp.headers.get("content-type", ""),
                "duration_ms": dur,
                "resp_headers": json.dumps([[k, v] for k, v in resp.headers.items(multi=True)]),
                "resp_body": resp_text, "resp_size": resp_size, "resp_truncated": resp_trunc,
            })
        cols = ",".join(row)
        qs = ",".join(["?"] * len(row))
        try:
            with _conn() as c:
                c.execute(f"INSERT INTO flows ({cols}) VALUES ({qs})", list(row.values()))
        except Exception:
            pass   # never let a logging failure break the proxy


addons = [Recorder()]
