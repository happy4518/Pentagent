"""How agents in a team talk to each other while they work.

Every team run has a room: the plan, the state of each task, and a message board. Members get three tools
(the tool group `team`): `team_board` to see the room, `team_post` to tell the others something, and `team_ask`
to put a question to one teammate and get the answer back before carrying on. Everything said is kept and shown
in the run, and the lead reads the whole conversation before it concludes.
"""
from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError

from sqlmodel import select

from . import runtime
from .db import Agent, Run, Team, TeamMessage, session

TOOLSET = "team"
MAX_ASKS = 6          # questions one member may ask during one task
ASK_WAIT = 150        # seconds a member waits for a teammate's answer before carrying on without it
_rooms: dict[str, dict] = {}   # team run id -> {"lead": name, "tasks": [{id, agent, task, after, state, result}]}
_lock = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="blackarc-ask")

ASK_PROMPT = """Your teammate {sender} is asking you a question. You are {target}, a member of the same team, and you both
work on this team job.

The job: {request}
{sender}'s own task: {their_task}
{mine}
{sender} asks you, {target}:
{question}

Answer as {target}, directly and briefly. Use your tools if a quick check is needed: your files are in the working
folder. If the answer depends on work of yours that is still in progress, say what exists so far and what is still
being done. If you do not know, say so plainly rather than guessing. Reply with the answer only."""

NOTE = """

# Working with your team
You are one member of a team on this job. Use the team tools while you work:
- team_ask(agent, question): put a question to one teammate and get their answer. Ask instead of guessing when
  a teammate owns the answer or already did the work.
- team_post(message): tell the whole team something they need (a decision, a file you wrote, a blocker, a result
  another task depends on). Add `to` to address one teammate.
- team_board(): see who is doing what, what is finished, and everything said so far. Pass `task` to read one
  finished task's full result.
Check the board before you finish, so your result fits what the others did.
The team shares one working folder: every file the team writes is there, under the names used in the plan. Stay in
it. Never look in other folders for a file that is missing: the board shows whether the task that writes it is
still working, so ask its owner or carry on with your other steps and look again."""


def open_room(run_id: str, lead: str, request: str, tasks: list[dict]) -> None:
    with _lock:
        _rooms[run_id] = {"lead": lead, "request": request,
                          "tasks": [{**t, "state": "waiting", "result": ""} for t in tasks]}


def add_tasks(run_id: str, tasks: list[dict]) -> None:
    with _lock:
        if run_id in _rooms:
            _rooms[run_id]["tasks"] += [{**t, "state": "waiting", "result": ""} for t in tasks]


def set_state(run_id: str, task_id: str, state: str, result: str = "", agent: str | None = None) -> None:
    with _lock:
        for t in _rooms.get(run_id, {}).get("tasks", []):
            if t["id"] == task_id:
                t["state"], t["result"] = state, result or t["result"]
                if agent:
                    t["agent"] = agent


def close_room(run_id: str) -> None:
    with _lock:
        _rooms.pop(run_id, None)


def say(run_id: str, sender: str, text: str, to: str = "", kind: str = "post") -> None:
    """Put a message on the team's board and show it in the run."""
    text = (text or "").strip()[:6000]
    with session() as s:
        s.add(TeamMessage(run_id=run_id, sender=sender, recipient=to, kind=kind, text=text))
        s.commit()
    runtime.emit(run_id, "message", **{"from": sender, "to": to, "text": text, "kind": kind})


def messages(run_id: str) -> list[TeamMessage]:
    with session() as s:
        return s.exec(select(TeamMessage).where(TeamMessage.run_id == run_id).order_by(TeamMessage.created_at, TeamMessage.id)).all()


def transcript(run_id: str, limit: int = 12000) -> str:
    """Everything the members said to each other, as text for the lead and the reviewers."""
    names = {"ask": "asked", "answer": "answered", "post": "told"}
    lines = [f"- {m.sender} {names.get(m.kind, 'told')} {m.recipient or 'the team'}: {m.text}" for m in messages(run_id)]
    return "\n".join(lines)[-limit:]


def _context(run_id: str | None):
    """(this member's run, the team run, the team) for a tool call, or None outside a team run."""
    if not run_id:
        return None
    with session() as s:
        me = s.get(Run, run_id)
        parent = s.get(Run, me.parent_run_id) if me and me.parent_run_id else None
        team = s.get(Team, parent.team_id) if parent and parent.team_id else None
        if team is None:
            return None
        people = [a for a in (s.get(Agent, i) for i in [team.lead_agent_id, *team.member_agent_ids]) if a]
    return me, parent, people


def board(run_id: str | None, task: str = "") -> dict:
    ctx = _context(run_id)
    if ctx is None:
        return {"error": "This tool only works inside a team run"}
    me, parent, _ = ctx
    with _lock:
        room = _rooms.get(parent.id) or {"lead": "", "tasks": []}
        tasks = [dict(t) for t in room["tasks"]]
    if task:
        hit = next((t for t in tasks if t["id"] == str(task).strip()), None)
        if hit is None:
            return {"error": f"No task {task}. Tasks: {', '.join(t['id'] for t in tasks)}"}
        return {"task": hit["id"], "agent": hit["agent"], "state": hit["state"], "what": hit["task"], "result": hit["result"] or "(nothing yet)"}
    return {"you": me.agent_name, "lead": room["lead"],
            "tasks": [{"task": t["id"], "agent": t["agent"], "state": t["state"], "what": t["task"][:300],
                       **({"after": t["after"]} if t.get("after") else {}),
                       **({"result_start": t["result"][:500]} if t["result"] else {})} for t in tasks],
            "messages": [{"from": m.sender, "to": m.recipient or "everyone", "kind": m.kind, "text": m.text[:1500]} for m in messages(parent.id)][-40:]}


def post(run_id: str | None, message: str, to: str = "") -> dict:
    ctx = _context(run_id)
    if ctx is None:
        return {"error": "This tool only works inside a team run"}
    me, parent, people = ctx
    if not (message or "").strip():
        return {"error": "The message is empty"}
    target = next((a.name for a in people if a.name.lower() == (to or "").strip().lower()), "")
    if to and not target:
        return {"error": f"No teammate called {to}. Teammates: {', '.join(a.name for a in people if a.name != me.agent_name)}"}
    say(parent.id, me.agent_name, message, target, "post")
    return {"posted": True, "to": target or "everyone"}


def ask(run_id: str | None, agent: str, question: str) -> dict:
    ctx = _context(run_id)
    if ctx is None:
        return {"error": "This tool only works inside a team run"}
    me, parent, people = ctx
    others = [a for a in people if a.name != me.agent_name]
    target = next((a for a in others if a.name.lower() == (agent or "").strip().lower()), None)
    if target is None:
        return {"error": f"No teammate called {agent}. You can ask: {', '.join(a.name for a in others) or 'nobody else is on this team'}"}
    if not (question or "").strip():
        return {"error": "The question is empty"}
    if (me.overrides or {}).get("no_team_tools"):
        return {"error": "Answer the question you were asked; you cannot ask further questions from here"}
    with session() as s:
        asked = len(s.exec(select(TeamMessage.id).where(TeamMessage.run_id == parent.id, TeamMessage.kind == "ask",
                                                        TeamMessage.asker_run_id == me.id)).all())
    if asked >= MAX_ASKS:
        return {"error": f"You have already asked {MAX_ASKS} questions in this task. Carry on with what you have."}
    with session() as s:
        s.add(TeamMessage(run_id=parent.id, sender=me.agent_name, recipient=target.name, kind="ask", text=question.strip()[:6000], asker_run_id=me.id))
        s.commit()
    runtime.emit(parent.id, "message", **{"from": me.agent_name, "to": target.name, "text": question.strip()[:6000], "kind": "ask"})
    with _lock:
        room = _rooms.get(parent.id) or {"request": parent.input, "tasks": []}
        mine = [t for t in room["tasks"] if t["agent"] == me.agent_name and t["state"] == "working"]
        theirs = [dict(t) for t in room["tasks"] if t["agent"] == target.name]
        request = room.get("request") or parent.input
    states = {"working": "you are working on it right now in another session; what you have written so far is in the working folder",
              "waiting": "not started yet", "done": "finished", "could not": "you could not do it"}
    own = ("Your own tasks on this job:\n" + "\n\n".join(
        f"- Task {t['id']} ({states.get(t['state'], t['state'])}): {t['task'][:400]}" + (f"\n  Your result:\n{t['result'][:6000]}" if t["result"] else "")
        for t in theirs) + "\n") if theirs else "You have no task of your own on this job.\n"
    prompt = ASK_PROMPT.format(sender=me.agent_name, target=target.name, request=request[:1500], their_task=(mine[0]["task"][:600] if mine else me.input[:600]),
                               mine=own, question=question.strip())
    keep = {k: v for k, v in (parent.overrides or {}).items() if (k == "skills" and v) or (k == "mcp" and isinstance(v, list))}
    with session() as s:
        child = Run(parent_run_id=parent.id, agent_id=target.id, agent_name=target.name, model=target.model, input=prompt,
                    overrides={**keep, "no_team_tools": True})
        s.add(child)
        s.commit()
        child_id = child.id
    runtime.emit(parent.id, "step", name="ask", child_run_id=child_id, agent=target.name, task=question.strip()[:300])

    def answer_it() -> tuple[str, str]:
        try:
            runtime.run_agent(child_id)
        except Exception:
            pass
        with session() as s:
            done = s.get(Run, child_id)
        reply = (done.output or "").strip() if done.status == "completed" else ""
        problem = "" if reply else str(done.error or done.status)
        # Posted from here, so an answer that comes after the asker stopped waiting still reaches the board.
        say(parent.id, target.name, reply or f"(could not answer: {problem})", me.agent_name, "answer")
        return reply, problem

    waiting = _pool.submit(answer_it)   # its own thread, so the two agents' working folders and state stay apart
    try:
        reply, problem = waiting.result(timeout=ASK_WAIT)
    except TimeoutError:
        return {"from": target.name, "error": f"{target.name} has not answered after {ASK_WAIT:g} seconds. Carry on with your best judgement and "
                "say what you assumed. The answer will be on the board (team_board) when it comes."}
    if not reply:
        return {"from": target.name, "error": f"{target.name} could not answer: {problem}. Carry on without it."}
    return {"from": target.name, "answer": reply}


_TOOLS = [
    ("team_board", "See your team's room: who is doing which task, what is finished, and every message so far. Pass `task` to read one finished task's full result.",
     {"task": {"type": "string", "description": "A task id from the board, to read its full result"}}, [],
     lambda args, run_id: board(run_id, args.get("task") or "")),
    ("team_post", "Tell your team something they need to know: a decision, a file you wrote, a blocker, a result another task depends on.",
     {"message": {"type": "string", "description": "What to tell them"}, "to": {"type": "string", "description": "One teammate's name; leave empty for everyone"}}, ["message"],
     lambda args, run_id: post(run_id, args.get("message") or "", args.get("to") or "")),
    ("team_ask", "Ask one teammate a question and wait for their answer. Use it when a teammate owns the answer or already did the work, instead of guessing or redoing it.",
     {"agent": {"type": "string", "description": "The teammate's name"}, "question": {"type": "string", "description": "A specific question they can answer on its own"}}, ["agent", "question"],
     lambda args, run_id: ask(run_id, args.get("agent") or "", args.get("question") or "")),
]


def register() -> None:
    from tools.registry import registry  # core runtime
    for name, description, props, required, fn in _TOOLS:
        if registry.get_entry(name) is None:
            registry.register(name=name, toolset=TOOLSET, description=description, execution_timeout=1800 if name == "team_ask" else None,
                              schema={"name": name, "description": description, "parameters": {"type": "object", "properties": props, "required": required}},
                              handler=lambda args, task_id=None, _fn=fn, **kw: json.dumps(_fn(args or {}, task_id), ensure_ascii=False, default=str))
