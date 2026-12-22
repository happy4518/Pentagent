"""Talking to a running agent: a steer is delivered into the live run, queued when the engine can't take it live,
and refused once the run has stopped."""


def test_steer_reaches_a_live_agent_or_says_why_not(client):
    from blackarc import runtime
    from blackarc.db import Conversation, Run, session

    class Live:
        def __init__(self): self.got = []
        def steer(self, text): self.got.append(text); return True

    class OneShot:   # a coding CLI subprocess — can't take a live message
        def steer(self, text): return False

    with session() as s:
        conv = Conversation(title="c"); s.add(conv); s.commit()
        running = Run(conversation_id=conv.id, agent_name="a", input="x", status="running"); s.add(running)
        cli = Run(conversation_id=conv.id, agent_name="a", input="y", status="running"); s.add(cli)
        done = Run(conversation_id=conv.id, agent_name="a", input="z", status="completed"); s.add(done)
        s.commit()
        rid, cid, did = running.id, cli.id, done.id

    eng = Live()
    runtime._live[rid] = eng
    runtime._live[cid] = OneShot()
    try:
        out = client.post(f"/api/runs/{rid}/steer", json={"text": "only use the creds I gave you"}).json()
        assert out["ok"] and out["delivered_to"] == 1 and eng.got == ["only use the creds I gave you"]

        deaf = client.post(f"/api/runs/{cid}/steer", json={"text": "stop testing that host"})
        assert deaf.status_code == 200 and deaf.json()["ok"] is False and deaf.json()["live"] is True and deaf.json()["reason"]

        assert client.post(f"/api/runs/{did}/steer", json={"text": "hi"}).status_code == 409   # already stopped
        assert client.post(f"/api/runs/{rid}/steer", json={"text": ""}).status_code == 422      # empty rejected
    finally:
        runtime._live.pop(rid, None); runtime._live.pop(cid, None)
