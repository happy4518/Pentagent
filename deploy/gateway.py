#!/usr/bin/env python3
"""
BlackArc login gateway — the ONLY port you expose on a cloud box.

It serves a login page, checks one username/password, sets a signed HttpOnly
cookie, and reverse-proxies every authenticated request to the local services:
  /api/*  -> the BlackArc API      (127.0.0.1:API_PORT)
  /*      -> the BlackArc web app   (127.0.0.1:WEB_PORT)
It streams responses, so the live run trace (SSE) works through it.

Nothing in the app is modified: run the API + web on localhost as usual, run this
on the public port, and everyone must log in first.

Config (env):
  GW_PORT            public port to listen on            (default 8080)
  GW_BIND            interface to bind                    (default 0.0.0.0)
  API_PORT / WEB_PORT  local upstream ports               (default 8717 / 3717)
  BLACKARC_AUTH_USER   login username                     (default "admin")
  BLACKARC_AUTH_PASS   login password  (if unset, a strong one is generated + printed)
  BLACKARC_AUTH_SECRET cookie-signing secret (if unset, persisted to data/.auth_secret)
  GW_COOKIE_SECURE=1   set the cookie Secure flag (enable only behind HTTPS/TLS)
  GW_SESSION_HOURS     session lifetime in hours          (default 168 = 7 days)

Run:  .venv/bin/python deploy/gateway.py
"""
import os, sys, hmac, time, base64, hashlib, secrets, asyncio
from pathlib import Path
from contextlib import asynccontextmanager

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse, HTMLResponse, RedirectResponse, JSONResponse
from starlette.routing import Route

# --------------------------------------------------------------------- config
API_PORT = int(os.environ.get("API_PORT", os.environ.get("BLACKARC_API_PORT", 8717)))
WEB_PORT = int(os.environ.get("WEB_PORT", os.environ.get("BLACKARC_WEB_PORT", 3717)))
GW_PORT  = int(os.environ.get("GW_PORT", 8080))
GW_BIND  = os.environ.get("GW_BIND", "0.0.0.0")
USER     = os.environ.get("BLACKARC_AUTH_USER", "admin")
SECURE   = os.environ.get("GW_COOKIE_SECURE", "") not in ("", "0", "false", "no")
TTL      = int(os.environ.get("GW_SESSION_HOURS", 168)) * 3600
COOKIE   = "blackarc_session"
DATA     = Path(__file__).resolve().parents[1] / "data"

def _password() -> str:
    p = os.environ.get("BLACKARC_AUTH_PASS")
    if not p:
        p = secrets.token_urlsafe(12)
        print("\n" + "=" * 64, flush=True)
        print(f"  BlackArc login — no BLACKARC_AUTH_PASS set, generated one:", flush=True)
        print(f"      username: {USER}", flush=True)
        print(f"      password: {p}", flush=True)
        print("  (set BLACKARC_AUTH_PASS to pin it; this one changes on restart)", flush=True)
        print("=" * 64 + "\n", flush=True)
    return p

def _secret() -> bytes:
    s = os.environ.get("BLACKARC_AUTH_SECRET")
    if s:
        return s.encode()
    DATA.mkdir(parents=True, exist_ok=True)
    f = DATA / ".auth_secret"
    if not f.exists():
        f.write_text(secrets.token_urlsafe(32))
        f.chmod(0o600)
    return f.read_text().strip().encode()

PASS   = _password()
SECRET = _secret()

# --------------------------------------------------------------------- tokens
def _sign(user: str) -> str:
    exp = str(int(time.time()) + TTL)
    payload = f"{user}:{exp}".encode()
    sig = hmac.new(SECRET, payload, hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(payload).decode() + "." + sig

def _valid(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    try:
        b64, sig = token.rsplit(".", 1)
        payload = base64.urlsafe_b64decode(b64.encode())
        good = hmac.new(SECRET, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return False
        user, exp = payload.decode().rsplit(":", 1)
        return user == USER and int(exp) > time.time()
    except Exception:
        return False

def _check_login(u: str, p: str) -> bool:
    return hmac.compare_digest(u, USER) and hmac.compare_digest(p, PASS)

# --------------------------------------------------------------------- pages
LOGIN_HTML = """<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>BlackArc — sign in</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0d10;
  font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#e7ebf0}
.card{width:340px;max-width:92vw;background:#14171c;border:1px solid #232830;border-radius:14px;
  padding:28px 26px;box-shadow:0 10px 40px rgba(0,0,0,.5)}
.brand{font-weight:700;font-size:20px;letter-spacing:.3px;margin:0 0 2px}
.sub{color:#8a93a0;font-size:13px;margin:0 0 20px}
label{display:block;font-size:12px;color:#9aa4b1;margin:14px 0 6px}
input{width:100%;padding:10px 12px;background:#0d0f13;border:1px solid #2a303a;border-radius:8px;
  color:#e7ebf0;font-size:14px;outline:none}
input:focus{border-color:#3b82f6}
button{width:100%;margin-top:20px;padding:11px;background:#2563eb;border:0;border-radius:8px;
  color:#fff;font-weight:600;font-size:14px;cursor:pointer}
button:hover{background:#1d4ed8}
.err{margin-top:14px;color:#f87171;font-size:13px;min-height:18px;text-align:center}
.dot{width:8px;height:8px;border-radius:50%;background:#2563eb;display:inline-block;margin-right:8px;vertical-align:middle}
</style></head><body>
<form class=card method=post action="/login">
  <h1 class=brand><span class=dot></span>BlackArc</h1>
  <p class=sub>Authorized access only.</p>
  <label>Username</label><input name=u autocomplete=username autofocus>
  <label>Password</label><input name=p type=password autocomplete=current-password>
  <button type=submit>Sign in</button>
  <div class=err>__ERR__</div>
</form></body></html>"""

async def login_page(request: Request):
    if request.method == "GET":
        if _valid(request.cookies.get(COOKIE)):
            return RedirectResponse("/", status_code=302)
        return HTMLResponse(LOGIN_HTML.replace("__ERR__", ""))
    form = await request.form()
    await asyncio.sleep(0.5)  # throttle brute force
    if _check_login(str(form.get("u", "")), str(form.get("p", ""))):
        resp = RedirectResponse("/", status_code=302)
        resp.set_cookie(COOKIE, _sign(USER), max_age=TTL, httponly=True,
                        samesite="lax", secure=SECURE, path="/")
        return resp
    return HTMLResponse(LOGIN_HTML.replace("__ERR__", "Invalid credentials."), status_code=401)

async def logout(request: Request):
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie(COOKIE, path="/")
    return resp

# --------------------------------------------------------------------- proxy
_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
        "te", "trailers", "transfer-encoding", "upgrade", "content-length", "host"}
_client: httpx.AsyncClient | None = None

async def proxy(request: Request):
    path = request.url.path
    if not _valid(request.cookies.get(COOKIE)):
        if path.startswith("/api/"):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return RedirectResponse("/login", status_code=302)

    upstream = f"http://127.0.0.1:{API_PORT}" if path.startswith("/api") else f"http://127.0.0.1:{WEB_PORT}"
    url = upstream + path + (("?" + request.url.query) if request.url.query else "")
    headers = [(k, v) for k, v in request.headers.items() if k.lower() not in _HOP]
    body = await request.body()

    req = _client.build_request(request.method, url, headers=headers, content=body)
    up = await _client.send(req, stream=True)
    resp_headers = [(k, v) for k, v in up.headers.items() if k.lower() not in _HOP]

    async def stream():
        try:
            async for chunk in up.aiter_raw():
                yield chunk
        finally:
            await up.aclose()

    return StreamingResponse(stream(), status_code=up.status_code, headers=dict(resp_headers),
                             media_type=up.headers.get("content-type"))

# --------------------------------------------------------------------- app
@asynccontextmanager
async def lifespan(app):
    global _client
    _client = httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=None), follow_redirects=False)
    try:
        yield
    finally:
        await _client.aclose()

app = Starlette(
    routes=[
        Route("/login", login_page, methods=["GET", "POST"]),
        Route("/logout", logout, methods=["GET"]),
        Route("/{path:path}", proxy, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]),
    ],
    lifespan=lifespan,
)

if __name__ == "__main__":
    import uvicorn
    print(f"BlackArc gateway on {GW_BIND}:{GW_PORT}  ->  web 127.0.0.1:{WEB_PORT}, api 127.0.0.1:{API_PORT}", flush=True)
    uvicorn.run(app, host=GW_BIND, port=GW_PORT, log_level="info")
