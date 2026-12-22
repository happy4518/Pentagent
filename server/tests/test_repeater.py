"""Repeater: the Burp-Repeater-style manual HTTP tester — send, save, resend, parse raw."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        who = ""
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session":
                who = v
        clen = self.headers.get("Content-Length", "")
        conn = self.headers.get("Connection", "")
        body = f'{{"path":"{self.path}","seen_as":"{who}","clen":"{clen}","conn":"{conn}"}}'.encode()
        self.send_response(200 if who else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Demo", "1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET
    def log_message(self, *a):
        pass


@pytest.fixture
def toy():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_send_resend_and_history(client, toy):
    # an ad-hoc send returns the full response without saving
    r = client.post("/api/repeater/send", json={"method": "GET", "url": f"{toy}/a",
                                                 "headers": [{"name": "Cookie", "value": "session=alice"}]}).json()
    assert r["status"] == 200 and '"seen_as":"alice"' in r["body"] and r["ms"] >= 0
    assert any(k.lower() == "x-demo" for k, _ in r["headers"])
    # without the cookie the same request is 401 — proof the headers you type are the headers that go
    assert client.post("/api/repeater/send", json={"method": "GET", "url": f"{toy}/a"}).json()["status"] == 401

    # save a request as a tab, then send it twice -> last_response + history grow
    saved = client.post("/api/repeater/requests", json={"name": "orders", "method": "GET", "url": f"{toy}/orders/2",
                                                        "headers": [{"name": "Cookie", "value": "session=bob"}]}).json()
    assert saved["name"] == "orders"
    for _ in range(2):
        out = client.post(f"/api/repeater/requests/{saved['id']}/send").json()
    assert out["response"]["status"] == 200 and '"seen_as":"bob"' in out["response"]["body"]
    assert out["request"]["last_response"]["status"] == 200 and len(out["request"]["history"]) == 2
    assert client.get("/api/repeater/requests").json()[0]["id"] == saved["id"]   # most-recent first

    # edit then delete
    patched = client.patch(f"/api/repeater/requests/{saved['id']}", json={"method": "POST"}).json()
    assert patched["method"] == "POST"
    assert client.delete(f"/api/repeater/requests/{saved['id']}").json() == {"ok": True}
    assert all(r["id"] != saved["id"] for r in client.get("/api/repeater/requests").json())


def test_send_options_version_tls_and_content_length(toy):
    """http_version / verify_tls flow through; Content-Length is always recomputed from the body."""
    import json
    from blackarc import repeater
    # cleartext http:// can't negotiate HTTP/2 even when asked for — it stays 1.1 and does not crash
    r = repeater.send("POST", toy, headers=[{"name": "Content-Length", "value": "999"}, {"name": "Cookie", "value": "session=alice"}],
                      body="hello", http_version="2", verify_tls=True)
    assert r["status"] == 200 and r["http_version"].startswith("HTTP/1")
    assert r["requested_version"] == "2"
    assert json.loads(r["body"])["clen"] == "5"      # the bogus 999 is dropped; httpx sends the real length
    # an explicit 1.1 request works too
    assert repeater.send("GET", toy, headers=[{"name": "Cookie", "value": "session=bob"}], http_version="1.1")["http_version"].startswith("HTTP/1")


def test_send_reports_a_transport_error_not_a_500(client):
    r = client.post("/api/repeater/send", json={"method": "GET", "url": "http://127.0.0.1:1/"}).json()
    assert "error" in r and "ms" in r   # refused connection comes back as data, like Burp's failed send
    assert client.post("/api/repeater/send", json={"method": "GET", "url": "ftp://x"}).json()["error"].startswith("The URL")


def test_parse_raw_request(client, toy):
    raw = f"POST /login HTTP/1.1\nHost: {toy.split('//')[1]}\nContent-Type: application/json\n\n{{\"u\":\"a\"}}"
    out = client.post("/api/repeater/parse", json={"raw": raw, "scheme": "http"}).json()
    assert out["method"] == "POST" and out["url"] == f"{toy}/login" and out["body"] == '{"u":"a"}'
    assert any(h["name"] == "Content-Type" for h in out["headers"])
    # a request with neither an absolute URL nor a Host header is a 422
    assert client.post("/api/repeater/parse", json={"raw": "GET /x HTTP/1.1"}).status_code == 422
