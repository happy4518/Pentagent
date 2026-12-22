"""Team runs: a lead agent plans the work in steps, member agents do it and talk to each other while they work,
the lead checks whether more is needed, and writes the final answer.

A plan is a list of tasks; a task may come `after` others, in which case it starts when they are done and is given
their results. Tasks with nothing between them run at the same time. Members share a room (see teamtalk): they
can ask a teammate a question, post to the board, and read what the others did.

In Cross mode the members also work as one group: everything they find goes on a shared board, a task one
member could not do is handed to another with the first attempt's notes, every member reviews the others'
findings, the lead writes a conclusion from all of it, and the team keeps what it learned for later runs.
"""
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor

from . import runtime, teamtalk
from sqlmodel import select

from .db import Agent, Conversation, Knowledge, Run, Team, session

PLAN_PROMPT = """You are the lead of a team. Split the request below into tasks for your team members.

Team members:
{members}

Rules:
- Give each task to the member best suited to it. A member may get more than one task or none.
- Write each task so the member can act on it: what to do, what to hand back, and anything it must respect.
- Order the work. Every task without "after" starts at once, at the same time as the others. So a task that
  reads, uses, tests, reviews or builds on what another task produces (its file, its decision, its findings) MUST
  list that task's id in "after": it then starts when that task is finished and is given its result. Leave
  "after" out only for tasks that truly need nothing from the others.
- A member does one task at a time: a member's tasks run in the order you list them.
- For every task fill in "needs": what it needs from the other tasks, or "nothing". Whatever it names goes in "after".
- Members can ask each other questions and post notes while they work, so do not repeat shared details in every task.
- Use at most {max_tasks} tasks. If the request is simple enough to answer yourself, use an empty task list.

Reply with only JSON in this shape:
{{"tasks": [{{"id": "1", "agent": "<member name>", "task": "<what to do>", "needs": "nothing", "after": []}},
           {{"id": "2", "agent": "<member name>", "task": "<what to do>", "needs": "<what it uses from task 1>", "after": ["1"]}}]}}

Request:
{request}"""

SYNTH_PROMPT = """You are the lead of a team. Your team members have finished their tasks. Write the final answer to the
original request from their results. Check the results against each other, say where they disagree or where a
task failed, and do not invent anything the results do not support.

You have no tools in this step. Reply with the final answer itself as plain text or markdown. Do not output tool
calls or JSON, and do not say you will save a file: files your team wrote are already in the shared working folder.

Original request:
{request}

Results:
{results}"""

MAX_TASKS = 8
MAX_FOLLOW_UPS = 4       # extra tasks the lead may order after reading the first results (one round)
LATE_ANSWER_GRACE = 15   # seconds a late answer to a teammate's question may still take once the team is done

FOLLOW_UP_PROMPT = """You are the lead of a team. Your members have reported. Decide whether the work is complete enough to
answer the request well.

If something important is missing, wrong, left inconsistent (for example a file that no longer matches what was
agreed), or two members contradict each other, order follow-up tasks (at most {max_tasks}) for the members who
should fix it. Take the reviews seriously: a gap a reviewer points out is fixed now, not just mentioned later. Each follow-up is given everything reported so far. Do not order
work that is merely nice to have, and do not repeat a task that a member already could not do.

Reply with only JSON: {{"tasks": [{{"agent": "<member name>", "task": "<what to do>"}}]}}  (an empty list if the work is complete)

Team members:
{members}

Request:
{request}

What the team reported:
{board}

What the members said to each other:
{talk}

What the members said in review:
{reviews}"""
MAX_ATTEMPTS = 3      # per task in Cross mode: the first member plus up to two others
MAX_LESSONS = 3
KNOWLEDGE_SHOWN = 20

MEMBER_SUFFIX = """

You are working as part of a team; what you report is shared with the other members.
Report what you found or made, how you checked it, and anything the others should know.
End with a final line in the form `STATUS: DONE`, or `STATUS: COULD_NOT - <the reason>` if you could not do it."""

HANDOFF_PROMPT = """{task}

A teammate already tried this and could not finish it. Do not repeat what failed: use what they learned and
take a different route.

Earlier attempts:
{attempts}"""

REVIEW_PROMPT = """Cross-review. You are {name}, a member of a team that just worked on the request below. Read what
every member reported and check it against what you know.

Reply with either the single word AGREE, or a short list of specific corrections, disagreements or missing
points, each with your reason. Do not repeat what is already correct.

Request:
{request}

What the team reported:
{board}"""

CONCLUSION_PROMPT = """You are the lead of a team. Write the team's conclusion for the request below from everything the
members reported and from their cross-review of each other.

- Give the answer the evidence supports. Where members disagreed, say who said what and which side you take and why.
- Say plainly what could not be done, and by whom it was tried.
- Do not invent anything the reports do not support.

You have no tools in this step. Reply with the conclusion as plain text or markdown; do not output tool calls or JSON.

After the conclusion, add a final block exactly in this form, with at most {max_lessons} short lessons this team
should remember for future work (facts about what works, what does not, where to look). Leave the block out if
there is nothing worth remembering:

LESSONS:
- <lesson>

Request:
{request}

What the team reported:
{board}

Cross-review:
{reviews}"""


def parse_status(text: str) -> tuple[bool, str]:
    """(done, reason) from a member's final STATUS line. A report without one counts as done."""
    for line in reversed((text or "").strip().splitlines()):
        m = re.match(r"^\W*STATUS:\s*(DONE|COULD[_ ]NOT)\b[\s:\-–—]*(.*)$", line.strip(), re.I)
        if m:
            return m.group(1).upper() == "DONE", m.group(2).strip()
    return True, ""


def split_lessons(text: str) -> tuple[str, list[str]]:
    """The conclusion without its LESSONS block, and the lessons from it."""
    m = re.search(r"\n\s*\**LESSONS:?\**:?\s*\n(.*)$", text or "", re.S | re.I)
    if not m:
        return (text or "").strip(), []
    lessons = [re.sub(r"^[\s\-*\d.)]+", "", line).strip() for line in m.group(1).splitlines()]
    return text[:m.start()].strip(), [x[:400] for x in lessons if len(x) > 8][:MAX_LESSONS]


def knowledge_for(team_id: str | None) -> list[str]:
    with session() as s:
        rows = s.exec(select(Knowledge).where((Knowledge.team_id == team_id) | (Knowledge.team_id == None))  # noqa: E711
                      .order_by(Knowledge.created_at.desc()).limit(KNOWLEDGE_SHOWN)).all()
    return [k.text for k in reversed(rows)]


def _learned_block(lessons: list[str]) -> str:
    return ("\n\nWhat this team learned in earlier work (use it; it may save you a dead end):\n"
            + "\n".join(f"- {x}" for x in lessons)) if lessons else ""


def parse_plan(text: str, member_names: list[str], limit: int = MAX_TASKS, first_id: int = 1) -> list[dict]:
    """Tasks from the lead's reply as [{id, agent, task, after}]. Unknown member names and malformed entries are
    dropped. A task may only come after tasks listed before it, so the order can never loop."""
    match = re.search(r"\{.*\}", text or "", re.S)
    if not match:
        return []
    try:
        tasks = json.loads(match.group(0)).get("tasks", [])
    except (json.JSONDecodeError, AttributeError):
        return []
    by_lower = {n.lower(): n for n in member_names}
    out: list[dict] = []
    renamed: dict[str, str] = {}
    for t in tasks if isinstance(tasks, list) else []:
        if not (isinstance(t, dict) and isinstance(t.get("task"), str) and t["task"].strip()
                and str(t.get("agent", "")).lower() in by_lower):
            continue
        new_id = str(first_id + len(out))
        if t.get("id") is not None:
            renamed[str(t["id"])] = new_id
        after = t.get("after") if isinstance(t.get("after"), list) else ([t["after"]] if t.get("after") is not None else [])
        deps = list(dict.fromkeys(renamed[str(a)] for a in after if str(a) in renamed and renamed[str(a)] != new_id))
        out.append({"id": new_id, "agent": by_lower[str(t["agent"]).lower()], "task": t["task"].strip(), "after": deps})
        if len(out) >= limit:
            break
    return _ordered(out)


_FILE_NAME = re.compile(r"(?<![\w/@.-])[\w./-]*\w\.(?:md|txt|py|js|jsx|ts|tsx|json|csv|tsv|html|css|ya?ml|sql|sh|pdf|xml|log|ipynb|go|rs|java|c|cpp|h|toml|ini|png|jpe?g|svg|docx|xlsx)\b", re.I)


def _ordered(tasks: list[dict]) -> list[dict]:
    """Ordering the lead should have asked for but often does not. A member does one task at a time, in plan
    order; and a task that names a file an earlier task also names waits for that task, because one of them
    writes what the other reads. Only ever adds waiting on earlier tasks, so the order cannot loop."""
    for i, task in enumerate(tasks):
        after = set(task["after"])
        mine = {m.lower() for m in _FILE_NAME.findall(task["task"])}
        same_member = next((t for t in reversed(tasks[:i]) if t["agent"] == task["agent"]), None)
        same_file = next((t for t in reversed(tasks[:i]) if mine & {m.lower() for m in _FILE_NAME.findall(t["task"])}), None)
        after |= {t["id"] for t in (same_member, same_file) if t}
        task["after"] = sorted(after, key=int)
    return tasks


def _child(parent: Run, agent: Agent, text: str) -> str:
    with session() as s:
        # Members follow the skills chosen for the team run; model choices stay per agent.
        inherited = {k: v for k, v in (parent.overrides or {}).items()
                     if (k in ("skills", "autopilot", "unattended") and v) or (k == "mcp" and isinstance(v, list))}
        run = Run(parent_run_id=parent.id, agent_id=agent.id, agent_name=agent.name, model=agent.model, input=text,
                  overrides=inherited)
        s.add(run)
        s.commit()
        return run.id


def _output(run_id: str) -> Run:
    with session() as s:
        return s.get(Run, run_id)


def _safe_run(run_id: str, **kw) -> Run:
    try:
        runtime.run_agent(run_id, **kw)
    except Exception:
        pass
    return _output(run_id)


def run_team(run_id: str) -> None:
    with session() as s:
        parent = s.get(Run, run_id)
        team = s.get(Team, parent.team_id)
        lead = s.get(Agent, team.lead_agent_id) if team else None
        members = [a for a in (s.get(Agent, i) for i in dict.fromkeys(team.member_agent_ids if team else [])) if a]   # each once
        conv = s.get(Conversation, parent.conversation_id) if parent.conversation_id else None
        parent.status, parent.started_at = "running", time.time()
        s.add(parent)
        s.commit()
    runtime.emit(run_id, "run_started", agent=parent.agent_name, model="")
    cross = bool(team and team.cross) and len(members) > 0
    learned = knowledge_for(team.id) if cross else []

    def finish(status: str, **fields) -> None:
        teamtalk.close_room(run_id)
        def under() -> list[Run]:
            with session() as s:  # every run under this one counts, including the answers to members' questions
                return s.exec(select(Run).where(Run.parent_run_id == run_id)).all()
        # A teammate may still be writing an answer its asker stopped waiting for. It gets a short while to
        # finish (so it is posted and counted); after that nothing is left working once the team is done.
        deadline = time.time() + (LATE_ANSWER_GRACE if status == "completed" else 0)
        totals = under()
        while time.time() < deadline and any(r.status not in runtime.FINAL for r in totals):
            time.sleep(0.25)
            totals = under()
        for r in totals:
            if r.status in ("queued", "running"):   # still working; a paused/finished child is left as it is
                runtime.cancel(r.id)
        runtime._finish(run_id, status, input_tokens=sum(r.input_tokens for r in totals),
                        cache_read_tokens=sum(r.cache_read_tokens for r in totals),
                        output_tokens=sum(r.output_tokens for r in totals),
                        cost_usd=sum(r.cost_usd for r in totals), **fields)

    def _stopped() -> bool:
        """A human cancelled or paused this team run (pause is ancestor-aware, so it also fires on a child)."""
        return runtime.is_cancelled(run_id) or runtime.is_paused(run_id)

    def _stop_status() -> str:
        return "paused" if runtime.is_paused(run_id) else "cancelled"

    def start(agent: Agent, text: str, step: str, **info) -> str:
        rid = _child(parent, agent, text)
        runtime.emit(run_id, "step", name=step, child_run_id=rid, agent=agent.name, **info)
        return rid

    try:
        if lead is None:
            raise ValueError("This team's lead agent no longer exists")
        # 1. Plan
        listing = "\n".join(f"- {m.name}: {m.description or 'no description'}" for m in members)
        plan_run = _safe_run(start(lead, PLAN_PROMPT.format(members=listing, max_tasks=MAX_TASKS, request=parent.input)
                                   + _learned_block(learned), "plan"), tools=False)
        if _stopped():
            return finish(_stop_status())
        if plan_run.status != "completed":
            raise RuntimeError(f"Planning failed: {plan_run.error}")
        tasks = parse_plan(plan_run.output, [m.name for m in members])
        runtime.emit(run_id, "plan", tasks=tasks, cross=cross)
        teamtalk.open_room(run_id, lead.name, parent.input, tasks)
        by_name = {m.name: m for m in members}

        # 2. Work. Each task keeps the attempts made on it: (member, run, done, reason).
        suffix = teamtalk.NOTE + ((MEMBER_SUFFIX + _learned_block(learned)) if cross else "")
        attempts: dict[str, list[tuple[str, Run, bool, str]]] = {t["id"]: [] for t in tasks}
        by_id = {t["id"]: t for t in tasks}

        def roster(task: dict) -> str:
            lines = [f"- {t['agent']}" + (" (you)" if t["id"] == task["id"] else "") + f", task {t['id']}: {t['task'][:160]}"
                     + (f" (after {', '.join(t['after'])})" if t["after"] else "") for t in by_id.values()]
            return f"\n\n# The plan (lead: {lead.name})\n" + "\n".join(lines)

        def built_on(task: dict) -> str:
            parts = []
            for dep in task["after"]:
                tries = attempts.get(dep) or []
                good = next((t for t in reversed(tries) if t[2]), None)
                body = (good[1].output or "") if good else f"[could not be done: {tries[-1][3] if tries else 'not run'}]"
                parts.append(f"## Task {dep}, by {good[0] if good else by_id[dep]['agent']}: {by_id[dep]['task'][:200]}\n{body[:8000]}")
            return ("\n\n# Results you build on\n" + "\n\n".join(parts)) if parts else ""

        def attempt(task: dict, member: Agent, text: str, step: str) -> None:
            teamtalk.set_state(run_id, task["id"], "working", agent=member.name)
            run = _safe_run(start(member, text + task.get("context", "") + built_on(task) + roster(task) + suffix, step, task=task["task"], task_id=task["id"]))
            done, reason = (parse_status(run.output) if run.status == "completed" else (False, run.error or "the run failed"))
            done = done if cross else run.status == "completed"
            attempts[task["id"]].append((member.name, run, done, reason))
            teamtalk.set_state(run_id, task["id"], "done" if done else "could not", run.output or reason)

        def work(task: dict) -> None:
            attempt(task, by_name[task["agent"]], task["task"], "task")
            # Cross hand-off: what one member could not do goes to the next, with the earlier notes.
            tries = attempts[task["id"]]
            while cross and not tries[-1][2] and len(tries) < min(MAX_ATTEMPTS, len(members)) and not _stopped():
                tried = {name for name, *_ in tries}
                nxt = next((m for m in members if m.name not in tried), None)
                if nxt is None:
                    break   # everyone has tried
                notes = "\n\n".join(f"### {name} could not do it: {reason or 'no reason given'}\n{(run.output or '')[:3000]}"
                                     for name, run, _, reason in tries)
                runtime.emit(run_id, "handoff", task=task["task"], to=nxt.name, **{"from": tries[-1][0]}, reason=tries[-1][3])
                teamtalk.say(run_id, tries[-1][0], f"I could not do task {task['id']}: {tries[-1][3] or 'no reason given'}", nxt.name, "post")
                attempt(task, nxt, HANDOFF_PROMPT.format(task=task["task"], attempts=notes), "retry")

        def run_in_order(batch: list[dict]) -> None:
            """Tasks start as soon as everything they come after is finished; the rest run side by side."""
            waiting = {t["id"]: t for t in batch}
            with ThreadPoolExecutor(max_workers=max(1, len(batch))) as ex:
                running: dict = {}
                while (waiting or running) and not _stopped():
                    for tid in [tid for tid, t in waiting.items() if all(d not in waiting and d not in running.values() for d in t["after"])]:
                        running[ex.submit(work, waiting.pop(tid))] = tid
                    if not running:
                        break
                    done = next(iter(_first_done(running)))
                    done.result()
                    running.pop(done)

        run_in_order(tasks)
        if _stopped():
            return finish(_stop_status())

        def board() -> str:
            parts = []
            for t in by_id.values():
                for name, run, done, reason in attempts[t["id"]]:
                    state = "done" if done else f"COULD NOT: {reason or run.error or 'no reason given'}"
                    parts.append(f"## {name} — task {t['id']}: {t['task']} [{state}]\n{run.output or ''}")
            return "\n\n".join(parts)

        # 3. Cross-review: every member who worked reads the whole board and answers the others. The lead then
        #    reads the results and the reviews, and may order one round of follow-up work to close the gaps.
        reviews: list[str] = []
        if cross and tasks:
            talk = teamtalk.transcript(run_id)
            shared = board() + (f"\n\nWhat the members said to each other:\n{talk}" if talk else "")
            reviewers = [by_name[n] for n in dict.fromkeys(name for tries in attempts.values() for name, *_ in tries)]
            if len(reviewers) > 1:
                with ThreadPoolExecutor(max_workers=len(reviewers)) as ex:
                    done = list(ex.map(lambda m: _safe_run(start(m, REVIEW_PROMPT.format(
                        name=m.name, request=parent.input, board=shared), "review"), tools=False), reviewers))
                reviews = [f"{m.name}: {(r.output or '').strip() or '[no review]'}" for m, r in zip(reviewers, done)
                           if r.status == "completed"]
            if _stopped():
                return finish(_stop_status())
            check = _safe_run(start(lead, FOLLOW_UP_PROMPT.format(
                members=listing, request=parent.input, board=board()[:40000], max_tasks=MAX_FOLLOW_UPS,
                talk=talk or "Nothing.", reviews="\n".join(reviews) or "No review was needed."), "followup"), tools=False)
            if _stopped():
                return finish(_stop_status())
            more = parse_plan(check.output, [m.name for m in members], MAX_FOLLOW_UPS, first_id=len(tasks) + 1) if check.status == "completed" else []
            if more:
                for t in more:   # each is given everything reported so far; they only wait on each other
                    by_id[t["id"]], attempts[t["id"]] = t, []
                teamtalk.add_tasks(run_id, more)
                runtime.emit(run_id, "plan", tasks=more, cross=cross, follow_up=True)
                so_far = "\n\n# What the team has reported so far\n" + board()[:30000]
                for t in more:   # given to the member with the task, but kept out of the task's own text and events
                    t["context"] = so_far
                run_in_order(more)
                if _stopped():
                    return finish(_stop_status())

        # 4. Final answer. With no tasks the lead answers the request directly, with its own tools.
        lessons: list[str] = []
        talk = teamtalk.transcript(run_id)
        said = f"\n\nWhat the members said to each other:\n{talk}" if talk else ""
        if not tasks:
            final = _safe_run(start(lead, parent.input, "answer"), history=list(conv.messages) if conv and conv.messages else None)
            answer = final.output or ""
        elif not cross:
            results = "\n\n".join(
                f"## {t['agent']} — {t['task']}\n" + (r.output or "" if r.status == "completed" else f"[FAILED: {r.error}]")
                for t in tasks for _, r, _, _ in attempts[t["id"]][-1:])
            final = _safe_run(start(lead, SYNTH_PROMPT.format(request=parent.input, results=results + said), "answer"), tools=False)
            answer = final.output or ""
        else:
            # The conclusion is written from the whole board (follow-up work included), the talk and the reviews.
            shared = board() + said
            final = _safe_run(start(lead, CONCLUSION_PROMPT.format(
                request=parent.input, board=shared, reviews="\n".join(reviews) or "No review was needed.",
                max_lessons=MAX_LESSONS), "answer"), tools=False)
            answer, lessons = split_lessons(final.output or "")
        if _stopped():
            return finish(_stop_status())
        if final.status != "completed":
            raise RuntimeError(f"Final answer failed: {final.error}")
        if lessons:
            known = {k.lower() for k in learned}
            fresh = [x for x in lessons if x.lower() not in known]
            with session() as s:
                for text in fresh:
                    s.add(Knowledge(team_id=team.id, text=text, source_run_id=run_id))
                s.commit()
            if fresh:
                runtime.emit(run_id, "learned", lessons=fresh)
        runtime.emit(run_id, "delta", text=answer)
        if conv is not None:
            with session() as s:
                conv = s.get(Conversation, conv.id)
                if conv is not None:   # the chat may have been deleted while the team worked
                    conv.messages = [*conv.messages, {"role": "user", "content": parent.input},
                                     {"role": "assistant", "content": answer}]
                    conv.updated_at = time.time()
                    s.add(conv)
                    s.commit()
        finish("completed", output=answer)
    except Exception as exc:
        runtime.emit(run_id, "error", message=str(exc))
        finish("failed", error=str(exc))
    finally:
        # All member runs are joined by now, so dropping this run's pause/cancel flags can't strand a live
        # descendant. _finish deliberately does not prune the module sets; the orchestrator prunes its own id here.
        runtime._cancelled.discard(run_id)
        runtime._paused.discard(run_id)


def _first_done(running: dict):
    from concurrent.futures import FIRST_COMPLETED, wait
    return wait(list(running), return_when=FIRST_COMPLETED).done
