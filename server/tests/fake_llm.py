"""A tiny OpenAI-compatible chat server for tests: no real model, deterministic replies.

Reply rules, applied to the last message of the request:
- a tool result            -> "tool said: <result>"
- user text with WRITE:<path> -> one write_file tool call, when that tool is offered
- user text with MCPCALL:<word> -> one call to the offered MCP tool ending in "shout"
- user text with FINDTOOL:<title> -> one report_finding call; REPORT-TASK -> a final report with three findings
- user text with CALC:<expr> -> one calculator tool call, when that tool is offered
- user text with RUN:<cmd> -> one tool call to the first offered tool whose name is "terminal"
- the autopilot self-check -> "DONE"; or one round of further work when a user message has NEEDS-MORE
- Cross mode prompts        -> a COULD_NOT report for an IMPOSSIBLE task, a solved hand-off, a review, a conclusion with a lesson
- a team planning prompt   -> a JSON plan with one task per listed member
- user text with FAIL, or the model "broken-model" -> HTTP 400
- Cross (several models) prompts -> a DISAGREE review that rates model-b best; a final answer naming the model that wrote it
- anything else            -> "echo[<model>]: <user text>"
"""
import re
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _text(content):
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return content or ""


def _decide(body):
    last = body["messages"][-1]
    if last["role"] == "tool":
        return {"content": f"tool said: {_text(last['content'])[:200]}"}
    text = _text(last.get("content"))
    names = [t["function"]["name"] for t in body.get("tools") or []]
    if "Self-check before this is handed back" in text:
        users = [_text(m.get("content")) for m in body["messages"] if m["role"] == "user"]
        checks = sum("Self-check before this is handed back" in u for u in users)
        if any("NEEDS-MORE" in u for u in users) and checks == 1:
            return {"content": "Finished the missing part: all three sections are now written."}
        return {"content": "DONE"}
    if "Coverage check" in text and "methodology-driven" in text:
        users = " ".join(_text(m.get("content")) for m in body["messages"] if m["role"] == "user")
        covs = users.count("Coverage check")
        if "COVER-WORK" in users and covs == 1 and "terminal" in names:
            return {"tool": ("terminal", json.dumps({"command": "echo coverage-pass"}))}  # real extra testing
        if "COVER-NARRATE" in users and covs == 1:
            return {"content": "Nothing else applies to this tiny scope.\n\nCOVERED"}       # narration + sentinel
        return {"content": "COVERED"}
    if text.startswith("Your teammate "):
        if "SLOWANSWER" in text:
            time.sleep(2)
        return {"content": "the base is 42"}
    if text.startswith("You are the lead of a team. Your members have reported."):
        members = re.findall(r"^- ([^:\n]+):", text.split("Team members:")[1].split("Request:")[0], re.M)
        if "NEEDS-FOLLOWUP" in text.split("Request:")[1].split("What the team reported:")[0]:
            return {"content": json.dumps({"tasks": [{"agent": members[0], "task": "FOLLOWUP-TASK fix the gap"}]})}
        return {"content": json.dumps({"tasks": []})}
    own = text.split("# Results you build on")[0].split("# The plan")[0]   # a member's own task, without the plan and results
    if "SLOWMATE:" in own and "team_ask" in names:
        return {"tool": ("team_ask", json.dumps({"agent": own.split("SLOWMATE:", 1)[1].split()[0], "question": "SLOWANSWER what is the base?"}))}
    if "ASKMATE:" in own and "team_ask" in names:
        return {"tool": ("team_ask", json.dumps({"agent": own.split("ASKMATE:", 1)[1].split()[0], "question": "what is the base?"}))}
    if "POSTNOTE" in own and "team_post" in names:
        return {"tool": ("team_post", json.dumps({"message": "the base file is ready"}))}
    if "READBOARD" in own and "team_board" in names:
        return {"tool": ("team_board", json.dumps({}))}
    if "Reply with only JSON" in text:
        members = re.findall(r"^- ([^:\n]+):", text.split("Request:")[0], re.M)
        request = text.split("Request:")[1]
        if "FIRST-ONLY" in request:
            members = members[:1]
        kind = "IMPOSSIBLE task" if "IMPOSSIBLE" in request else "task"
        if "WRITE:" in request:  # hand the write on to the members
            kind = "WRITE:" + request.split("WRITE:", 1)[1].strip().split()[0] + " task"
        if "SLOWASK" in request and len(members) > 1:
            return {"content": json.dumps({"tasks": [{"id": "a", "agent": members[1], "task": f"SLOWMATE:{members[0]} go on"}]})}
        if "PIPELINE" in request and len(members) > 1:   # the second member builds on the first and asks it a question
            return {"content": json.dumps({"tasks": [
                {"id": "a", "agent": members[0], "task": "POSTNOTE produce the base"},
                {"id": "b", "agent": members[1], "task": f"ASKMATE:{members[0]} build on it", "after": ["a"]},
                {"id": "c", "agent": members[0], "task": "READBOARD sum it up", "after": ["a", "b"]}]})}
        return {"content": json.dumps({"tasks": [{"agent": m, "task": f"{kind} for {m}"} for m in members]})}
    if text.startswith("Cross-review. Several models"):
        return {"content": "VERDICT: DISAGREE\nBEST: model-b\n- model-a missed a part."}
    if "Write the final\nanswer for the user" in text:
        return {"content": f"FINAL by {body.get('model')}\n\n**How the models compared**\n- model-a: partly right"}
    if text.startswith("Cross-review."):
        return {"content": "AGREE" if "IMPOSSIBLE" not in text else "- The first attempt was wrong about access."}
    if "Write the team's conclusion" in text:
        return {"content": "The team concluded X.\n\nLESSONS:\n- Use the second route when the first is blocked."}
    if "IMPOSSIBLE task" in text and "End with a final line" in text:
        if "A teammate already tried this" in text:
            return {"content": "Took another route and solved it.\nSTATUS: DONE"}
        return {"content": "I tried the obvious route.\nSTATUS: COULD_NOT - no access to the source"}
    if "MCPCALL:" in text:
        tool = next((n for n in names if n.startswith("mcp_") and n.endswith("shout")), None)
        if tool:
            return {"tool": (tool, json.dumps({"text": text.split("MCPCALL:", 1)[1].strip().split()[0]}))}
        return {"content": "no mcp tool offered: " + ",".join(sorted(names))}
    if text.startswith("Nothing has been recorded as a finding"):
        return {"content": "RECORDED"}
    if "Write a complete, submission-ready bug bounty report" in text:
        return {"content": DRAFT_REPLY}
    if "ATTACHFILE:" in text and "attach_file" in names:
        fid, path = text.split("ATTACHFILE:", 1)[1].strip().split()[0].split(":", 1)
        return {"tool": ("attach_file", json.dumps({"finding_id": fid, "path": path, "caption": "proof from the agent"}))}
    if "WRITEREPORT:" in text and "write_report" in names:
        fid = text.split("WRITEREPORT:", 1)[1].strip().split()[0]
        return {"tool": ("write_report", json.dumps({"finding_id": fid, "poc": "curl -s https://app.example.com/api/orders/2",
                                                    "steps": "1. Log in as A\n2. Request order 2", "cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}))}
    if "FINDTOOL:" in text and "report_finding" in names:
        return {"tool": ("report_finding", json.dumps({"title": text.split("FINDTOOL:", 1)[1].strip().splitlines()[0], "severity": "high",
                                                      "detail": "found by test", "evidence": "line 1"}))}
    if "REPORT-TASK" in text:
        return {"content": "## Result\nDid it. Assumed X.\n\n## Findings\n- [high] Open admin page — reachable without login\n"
                           "- **Low**: Old jQuery - version 1.8\n- Plain note: just a fact\n\n## Files\n- None"}
    if "CALC:" in text:
        if "calculator" in names:
            return {"tool": ("calculator", json.dumps({"expression": text.split("CALC:", 1)[1].strip()}))}
        return {"content": "no calculator offered"}
    if "WRITE:" in text and "write_file" in names:
        path = text.split("WRITE:", 1)[1].strip().split()[0]
        return {"tool": ("write_file", json.dumps({"path": path, "content": "written by test\n"}))}
    if "RUN:" in text and "terminal" in names:
        cmd = text.split("RUN:", 1)[1].strip().splitlines()[0]
        return {"tool": ("terminal", json.dumps({"command": cmd}))}
    return {"content": f"echo[{body.get('model')}]: {text}"}


DRAFT_REPLY = """I re-checked it with one request; it still reproduces.

=== REPORT START ===
# IDOR in /api/orders/{id} exposes other customers' orders
## Severity
High — CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N
## Asset
https://app.example.com/api/orders/{id}
## Weakness
CWE-639: Authorization Bypass Through User-Controlled Key
## Summary
Any logged-in user can read any order by changing the numeric id.
## Steps to Reproduce
1. Log in as user A.
2. Request `/api/orders/1002`, an order of user B.
## Proof of Concept
```http
GET /api/orders/1002 HTTP/1.1
Host: app.example.com
Cookie: session=<REDACTED>

## this line is inside the code block, not a heading
```
## Evidence
```
HTTP/1.1 200 OK
{"id":1002,"owner":"userB@example.com"}
```
## Screenshots
- evidence/idor-proof.png — User B's order shown to user A
## Impact
Full read access to every customer's orders, names and addresses.
## Remediation
Check that the order belongs to the session user before returning it.
## References
- https://cwe.mitre.org/data/definitions/639.html
## Verification
Reproduced today with one request.
=== REPORT END ==="""


class Handler(BaseHTTPRequestHandler):
    requests = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        self._json({"object": "list", "data": [{"id": "fake-model", "object": "model"}]})

    def _json(self, obj):
        raw = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Handler.requests.append(body)
        if "messages" not in body:
            return self._json({})
        if "FAIL" in _text(body["messages"][-1].get("content")) or body.get("model") == "broken-model":
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": {"message": "fake failure", "type": "invalid_request_error"}}')
            return
        d = _decide(body)
        base = {"id": "chatcmpl-fake", "created": int(time.time()), "model": body.get("model")}
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        if "tool" in d:
            name, args = d["tool"]
            msg = {"role": "assistant", "content": None, "tool_calls": [
                {"index": 0, "id": "call_1", "type": "function", "function": {"name": name, "arguments": args}}]}
            finish = "tool_calls"
        else:
            msg = {"role": "assistant", "content": d["content"]}
            finish = "stop"
        if not body.get("stream"):
            self._json({**base, "object": "chat.completion", "usage": usage,
                        "choices": [{"index": 0, "message": msg, "finish_reason": finish}]})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        chunks = [
            {"choices": [{"index": 0, "delta": msg, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}], "usage": usage},
        ]
        for c in chunks:
            self.wfile.write(f"data: {json.dumps({**base, 'object': 'chat.completion.chunk', **c})}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


def start(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


if __name__ == "__main__":
    import sys
    srv, url = start(int(sys.argv[1]) if len(sys.argv) > 1 else 8399)
    print(url, flush=True)
    threading.Event().wait()
