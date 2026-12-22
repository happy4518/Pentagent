"""Reach a server that listens only on the Windows side of a WSL machine.

Programs such as Burp bind to 127.0.0.1 on Windows, which Linux under WSL cannot open. Changing that needs
administrator rights and would expose the port to the network. Instead each such address gets a small relay on
this machine's own loopback: every request is carried out by Windows' curl.exe, which can reach it, and the
answer is streamed back. Nothing is changed on Windows and nothing is opened to other machines.
"""
from __future__ import annotations

import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

_SKIP_REQUEST = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding", "expect", "user-agent"}
_SKIP_RESPONSE = {"content-length", "transfer-encoding", "connection", "keep-alive"}
_lock = threading.Lock()
_bridges: dict[str, "Bridge"] = {}


def curl() -> str | None:
    return shutil.which("curl.exe")


def available() -> bool:
    try:
        return "microsoft" in open("/proc/sys/kernel/osrelease").read().lower() and curl() is not None
    except OSError:
        return False


def request(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float = 8.0) -> tuple[int, dict, bytes]:
    """One whole request made from the Windows side. (0, {}, b"") when it cannot be made."""
    if not available():
        return 0, {}, b""
    cmd = [curl(), "-s", "-i", "-m", str(int(timeout)), "--connect-timeout", "2", "-X", method, "-H", "Expect:"]
    for k, v in headers.items():
        cmd += ["-H", f"{k}: {v}"]
    if body is not None:
        cmd += ["--data-binary", "@-"]
    try:
        out = subprocess.run([*cmd, url], input=body or b"", capture_output=True, timeout=timeout + 4, cwd="/").stdout
    except (subprocess.SubprocessError, OSError):
        return 0, {}, b""
    head, _, rest = out.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, {}, b""
    return status, {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}, rest


class Bridge:
    def __init__(self, target: str):
        parts = urlsplit(target)
        self.origin = f"{parts.scheme}://{parts.netloc}"
        origin = self.origin

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"  # the answer ends when the connection closes, so streams pass through as they come

            def log_message(self, *args):
                pass

            def _relay(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                cmd = [curl(), "-s", "-N", "-i", "-X", self.command, "-H", "Expect:"]
                for k, v in self.headers.items():
                    if k.lower() not in _SKIP_REQUEST:
                        cmd += ["-H", f"{k}: {v}"]
                if body is not None:
                    cmd += ["--data-binary", "@-"]
                proc = subprocess.Popen([*cmd, origin + self.path], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, cwd="/")
                try:
                    if body is not None:
                        proc.stdin.write(body)
                    proc.stdin.close()
                    head = b""
                    while b"\r\n\r\n" not in head:
                        chunk = proc.stdout.read1(65536)
                        if not chunk:
                            break
                        head += chunk
                    raw, sep, rest = head.partition(b"\r\n\r\n")
                    lines = raw.decode("latin-1").split("\r\n")
                    if not sep or len(lines[0].split()) < 2:
                        self.send_error(502, "The Windows side did not answer")
                        return
                    self.send_response_only(int(lines[0].split()[1]))
                    for line in lines[1:]:
                        k, _, v = line.partition(":")
                        if k.strip().lower() not in _SKIP_RESPONSE:
                            self.send_header(k.strip(), v.strip())
                    self.send_header("Connection", "close")
                    self.end_headers()
                    while rest:
                        self.wfile.write(rest)
                        self.wfile.flush()
                        rest = proc.stdout.read1(65536)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()

            do_GET = do_POST = do_DELETE = do_PUT = _relay

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True, name=f"blackarc-winbridge-{self.port}").start()


def url_for(target: str) -> str:
    """A local address that relays to `target` on the Windows side (one relay per host:port, started on first use)."""
    parts = urlsplit(target)
    key = f"{parts.scheme}://{parts.netloc}"
    with _lock:
        bridge = _bridges.get(key) or _bridges.setdefault(key, Bridge(key))
    return f"http://127.0.0.1:{bridge.port}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
