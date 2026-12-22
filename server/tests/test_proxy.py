"""Proxy recorder: reading the captured history and turning a flow into a Repeater tab. (The live mitmdump process is
exercised separately — here we seed the history DB the addon writes, so the tests stay fast and offline.)"""
import json
import sqlite3

import pytest


def _seed(path):
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE flows (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, method TEXT, scheme TEXT, host TEXT, port INTEGER,
      path TEXT, url TEXT, status INTEGER, reason TEXT, content_type TEXT, duration_ms INTEGER, client TEXT, error TEXT,
      req_headers TEXT, req_body TEXT, req_size INTEGER, req_truncated INTEGER,
      resp_headers TEXT, resp_body TEXT, resp_size INTEGER, resp_truncated INTEGER);
    """)
    c.execute("INSERT INTO flows (ts,method,scheme,host,port,path,url,status,reason,content_type,duration_ms,client,error,req_headers,req_body,req_size,req_truncated,resp_headers,resp_body,resp_size,resp_truncated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (1.0,"GET","http","app.example.com",80,"/api/orders/2","http://app.example.com/api/orders/2",200,"OK","application/json",12,"127.0.0.1","",
               json.dumps([["Host","app.example.com"],["Cookie","session=alice"]]),"",0,0,
               json.dumps([["Content-Type","application/json"]]),'{"owner":"bob"}',15,0))
    c.execute("INSERT INTO flows (ts,method,scheme,host,port,path,url,status,reason,content_type,duration_ms,client,error,req_headers,req_body,req_size,req_truncated,resp_headers,resp_body,resp_size,resp_truncated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (2.0,"POST","https","shop.example.com",443,"/login","https://shop.example.com/login",302,"Found","text/html",30,"127.0.0.1","",
               json.dumps([["Host","shop.example.com"],["Content-Type","application/x-www-form-urlencoded"]]),"u=a&p=b",7,0,
               json.dumps([["Location","/"]]),"",0,0))
    c.commit(); c.close()


@pytest.fixture
def seeded():
    from blackarc import proxy
    _seed(proxy.DB_PATH)
    yield proxy
    proxy.DB_PATH.unlink(missing_ok=True)


def test_history_reads_and_filters(seeded):
    assert seeded.count() == 2
    allflows = seeded.flows()
    assert [f["id"] for f in allflows] == [2, 1]   # most recent first
    assert len(seeded.flows(query="shop")) == 1 and seeded.flows(method="get")[0]["host"] == "app.example.com"
    f = seeded.flow(1)
    assert f["status"] == 200 and ["Cookie", "session=alice"] in f["req_headers"]
    assert seeded.flow(999) is None


def test_a_flow_becomes_a_repeater_request(seeded):
    rf = seeded.to_repeater_fields(2)
    assert rf["method"] == "POST" and rf["url"] == "https://shop.example.com/login" and rf["body"] == "u=a&p=b"
    assert any(h["name"] == "Content-Type" for h in rf["headers"])


def test_proxy_api_serves_history_and_sends_to_repeater(client, seeded):
    assert client.get("/api/proxy/status").json()["available"] in (True, False)   # depends on mitmdump presence
    rows = client.get("/api/proxy/flows").json()
    assert len(rows) == 2 and rows[0]["id"] == 2
    assert client.get("/api/proxy/flows/1").json()["req_body"] == ""
    assert client.get("/api/proxy/flows/999").status_code == 404
    made = client.post("/api/proxy/flows/1/to-repeater").json()
    assert made["method"] == "GET" and "app.example.com" in made["url"]
    assert any(r["id"] == made["id"] for r in client.get("/api/repeater/requests").json())   # it shows in the Repeater


def test_start_errors_cleanly_when_mitmdump_is_missing(client, monkeypatch):
    from blackarc import proxy
    monkeypatch.setattr(proxy, "MITMDUMP", "/nonexistent/mitmdump")
    assert proxy.available() is False
    r = client.post("/api/proxy/start", json={"port": 8782})
    assert r.status_code == 409 and "mitmdump" in r.json()["detail"]
