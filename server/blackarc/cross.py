"""Cross answers: several models work on the same request independently, review each other, and one final
answer is written from all of it. Used from chat ("answer with Cross", or "Cross-check" on an answer that
failed or looks wrong), tasks and the Cross page.

Every model's own answer is kept as a child run, so what each one said stays visible next to the conclusion.
"""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor

from sqlmodel import select

from . import runtime
from .db import Agent, Conversation, Provider, Run, Setting, session
from .providers import is_cli

PANEL_KEY = "cross_panel"
MAX_MODELS = 6

CHECK_PROMPT = """{question}

An earlier attempt at this by {model} {outcome}
The user was not satisfied with it or wants it verified. Work the request out yourself, independently, using
your tools where they help. Then say plainly whether the earlier attempt was right, and give the correct result."""

REVIEW_PROMPT = """Cross-review. Several models answered the same request independently. You are {name}. Compare all the
answers, your own included, on substance.

Reply in exactly this form:
VERDICT: AGREE or DISAGREE   (AGREE only if every answer reaches the same substantive result)
BEST: <name of the model whose answer is most correct and complete>
Then at most six short points: specific errors, unsupported claims or missing parts in any answer, each with your reason.

You have no tools in this step. Reply in plain text.

Request:
{request}

Answers:
{answers}"""

CONCLUSION_PROMPT = """Several models answered the request below independently and then reviewed each other. Write the final
answer for the user.

- Give the single best, correct and complete answer to the request itself, written directly for the user.
- Use what the answers and reviews support. Where the models disagreed, go with the better-supported side and say so briefly.
- If none of the answers can be trusted on a point, say that plainly instead of guessing.
- After the answer, add a short section headed "**How the models compared**": one line per model on what it got
  right or wrong, and one line on where they disagreed, if they did.

You have no tools in this step. Reply with the answer as plain text or markdown; do not output tool calls or JSON.

Request:
{request}

Answers:
{answers}

Reviews:
{reviews}"""


def escalation_prompt(title: str, severity: str = "", detail: str = "", evidence: str = "", target: str = "") -> str:
    """Framing that turns a Cross run into an escalation: every model independently tries to push ONE confirmed
    vulnerability to its maximum impact with its own techniques, then Cross writes the single best escalation path."""
    vuln = [f"- Title: {title}"]
    if severity:
        vuln.append(f"- Current severity: {severity}")
    if target:
        vuln.append(f"- Target (in scope): {target}")
    if detail:
        vuln.append(f"- Detail: {detail[:2000]}")
    if evidence:
        vuln.append(f"- Evidence: {evidence[:2000]}")
    return (
        "You are given ONE confirmed vulnerability. Independently try to ESCALATE it to the maximum real impact you "
        "can reach with your own techniques — do not merely restate or re-confirm it.\n\n"
        "## Vulnerability\n" + "\n".join(vuln) + "\n\n"
        "## What to do\n"
        "- Chain it with other weaknesses, bypass any mitigations, and push toward the highest-severity outcome it "
        "can lead to: authentication bypass, account takeover, privilege escalation, RCE, SSRF→cloud-metadata, data "
        "exfiltration, full read/write, etc.\n"
        "- Give a concrete, numbered escalation path and a working proof-of-concept (requests/payloads) wherever you can.\n"
        "- State the realistic worst-case impact and the CVSS 3.1 severity it would reach, with the vector.\n"
        "- SCOPE IS LAW: stay strictly within the authorized target; if a promising step is out of scope, say so and "
        "give the in-scope route instead. Never attack anything that was not provided.\n"
        "Be specific and technical — no generic hardening advice."
    )


# ---------- the panel: which models take part ----------

def _default_panel() -> list[dict]:
    """With nothing chosen yet: the distinct models the existing agents use on API or local providers."""
    with session() as s:
        providers = {p.id: p for p in s.exec(select(Provider)).all()}
        agents = s.exec(select(Agent).order_by(Agent.created_at)).all()
    seen, panel = set(), []
    for a in agents:
        p = providers.get(a.provider_id)
        if p and a.model and not is_cli(p) and (p.id, a.model) not in seen:
            seen.add((p.id, a.model))
            panel.append({"provider_id": p.id, "model": a.model, "on": len(panel) < 3})
    return panel


def get_panel() -> list[dict]:
    """[{provider_id, provider_name, model, on, label}] for providers that still exist."""
    with session() as s:
        row = s.get(Setting, PANEL_KEY)
        providers = {p.id: p for p in s.exec(select(Provider)).all()}
    saved = row.value if row and isinstance(row.value, list) else _default_panel()
    panel = [{"provider_id": m["provider_id"], "provider_name": providers[m["provider_id"]].name, "model": m.get("model") or "",
              "on": bool(m.get("on", True))} for m in saved if m.get("provider_id") in providers]
    for m, label in zip(panel, labels(panel)):
        m["label"] = label
    return panel


def set_panel(models: list[dict]) -> list[dict]:
    seen, clean = set(), []
    for m in models:
        key = (m["provider_id"], (m.get("model") or "").strip())
        if key not in seen:
            seen.add(key)
            clean.append({"provider_id": key[0], "model": key[1], "on": bool(m.get("on", True))})
    with session() as s:
        row = s.get(Setting, PANEL_KEY) or Setting(key=PANEL_KEY)
        row.value = clean
        s.add(row)
        s.commit()
    return get_panel()


def labels(models: list[dict]) -> list[str]:
    """A short distinct name per model: the last part of its id, with the provider added when two would match."""
    with session() as s:
        names = {p.id: p.name for p in s.exec(select(Provider)).all()}
    short = [(m.get("model") or "").rsplit("/", 1)[-1] or names.get(m["provider_id"], "model") for m in models]
    out = []
    for m, name in zip(models, short):
        label = f"{name} ({names.get(m['provider_id'], '?')})" if short.count(name) > 1 else name
        while label in out:
            label += "′"
        out.append(label)
    return out


# ---------- a run ----------

def parse_review(text: str, names: list[str]) -> tuple[bool | None, str]:
    """(agrees, best model name) from a review. Either may be missing."""
    verdict = re.search(r"VERDICT\W*(AGREE|DISAGREE)", text or "", re.I)
    best = re.search(r"BEST\W*(.+)", text or "", re.I)
    picked = ""
    if best:
        line = best.group(1).lower()
        picked = next((n for n in sorted(names, key=len, reverse=True) if n.lower() in line), "")
    return (verdict.group(1).upper() == "AGREE") if verdict else None, picked


def _get(run_id: str) -> Run:
    with session() as s:
        return s.get(Run, run_id)


def _safe(run_id: str, **kw) -> Run:
    try:
        runtime.run_agent(run_id, **kw)
    except Exception:
        pass
    return _get(run_id)


def run_cross(run_id: str) -> None:
    with session() as s:
        parent = s.get(Run, run_id)
        agent = s.get(Agent, parent.agent_id)
        conv = s.get(Conversation, parent.conversation_id) if parent.conversation_id else None
        over = parent.overrides or {}
        checked = s.get(Run, over["cross_check"]) if over.get("cross_check") else None
        parent.status, parent.started_at = "running", time.time()
        s.add(parent)
        s.commit()
    models = list(over.get("cross") or [])[:MAX_MODELS]
    names = labels(models)
    runtime.emit(run_id, "run_started", agent=parent.agent_name, model=parent.model)
    runtime.emit(run_id, "cross", models=names, check=bool(checked))
    children: list[str] = []
    passed_on = {k: v for k, v in over.items() if k in ("toolsets", "skills", "mcp", "reasoning_effort", "unattended")}

    def finish(status: str, **fields) -> None:
        totals = [_get(c) for c in children]
        runtime._finish(run_id, status, input_tokens=sum(r.input_tokens for r in totals),
                        cache_read_tokens=sum(r.cache_read_tokens for r in totals),
                        output_tokens=sum(r.output_tokens for r in totals),
                        cost_usd=sum(r.cost_usd for r in totals), **fields)

    def _stopped() -> bool:
        """A human cancelled or paused this Cross run. Pause is ancestor-aware, so pausing the parent also interrupts
        its child model runs (they finish as "paused"); without this check run_cross would see the paused children as
        'not completed' and wrongly end the whole run as failed/completed instead of the resumable 'paused' state."""
        return runtime.is_cancelled(run_id) or runtime.is_paused(run_id)

    def _stop_status() -> str:
        return "paused" if runtime.is_paused(run_id) else "cancelled"

    def start(index: int, text: str, step: str) -> str:
        m = models[index]
        with session() as s:
            run = Run(parent_run_id=run_id, agent_id=agent.id, agent_name=names[index], model=m.get("model") or "", input=text,
                      overrides={**passed_on, "provider_id": m["provider_id"], "model": m.get("model") or ""})
            s.add(run)
            s.commit()
            rid = run.id
        children.append(rid)
        runtime.emit(run_id, "step", name=step, child_run_id=rid, agent=names[index], task="")
        return rid

    try:
        if agent is None:
            raise ValueError("The agent for this chat no longer exists")
        if not models:
            raise ValueError("No models are switched on for Cross. Choose them on the Cross page.")
        question = parent.input
        earlier = runtime._plain_history(list(conv.messages) if conv and conv.messages else None)
        context = f"Earlier in this conversation:\n{earlier}\n\nNow:\n" if earlier else ""
        prompt = context + question
        if checked is not None:
            question = checked.input
            outcome = (f"gave this answer:\n<<<\n{(checked.output or '')[:12000]}\n>>>" if checked.status == "completed" and checked.output
                       else f"failed with: {checked.error or checked.status}.")
            prompt = CHECK_PROMPT.format(question=context + question, outcome=outcome,
                                         model=checked.model or checked.agent_name or "another model")

        # 1. Every model answers on its own, at the same time.
        with ThreadPoolExecutor(max_workers=len(models)) as ex:
            answers = list(ex.map(lambda i: _safe(start(i, prompt, "model")), range(len(models))))
        if _stopped():
            return finish(_stop_status())
        good = [i for i, r in enumerate(answers) if r.status == "completed" and (r.output or "").strip()]
        if not good:
            if _stopped():   # all children stopped because a human paused/cancelled — not a real failure
                return finish(_stop_status())
            raise RuntimeError("Every model failed: " + "; ".join(f"{names[i]}: {r.error or r.status}" for i, r in enumerate(answers)))
        board = "\n\n".join(f"## {names[i]}\n{(answers[i].output or '')[:12000]}" for i in good)

        final_text = answers[good[0]].output or ""
        if len(good) > 1:
            # 2. Each model that answered reviews all the answers.
            with ThreadPoolExecutor(max_workers=len(good)) as ex:
                reviews = list(ex.map(lambda i: _safe(start(i, REVIEW_PROMPT.format(name=names[i], request=question, answers=board),
                                                            "review"), tools=False), good))
            if _stopped():
                return finish(_stop_status())
            parsed = [parse_review(r.output or "", [names[i] for i in good]) for r in reviews if r.status == "completed"]
            votes: dict[str, int] = {}
            for _, best in parsed:
                if best:
                    votes[best] = votes.get(best, 0) + 1
            runtime.emit(run_id, "cross_summary", agree=sum(1 for a, _ in parsed if a is True),
                         disagree=sum(1 for a, _ in parsed if a is False), reviews=len(parsed), best=votes,
                         failed=[names[i] for i in range(len(models)) if i not in good])
            review_text = "\n\n".join(f"### Review by {names[i]}\n{(r.output or '').strip()[:6000]}"
                                      for i, r in zip(good, reviews) if r.status == "completed") or "No reviews were produced."
            # 3. One model writes the final answer: the one the reviews rated best, else the first that answered.
            top = max(votes, key=votes.get) if votes else names[good[0]]
            order = [names.index(top)] + [i for i in good if names[i] != top]
            final_text = answers[order[0]].output or ""
            for judge in order[:2]:
                final = _safe(start(judge, CONCLUSION_PROMPT.format(request=question, answers=board, reviews=review_text),
                                    "answer"), tools=False)
                if final.status == "completed" and (final.output or "").strip():
                    final_text = final.output
                    break
                if _stopped():
                    return finish(_stop_status())
        else:
            failed = [f"{names[i]} ({answers[i].error or answers[i].status})" for i in range(len(models)) if i not in good]
            runtime.emit(run_id, "cross_summary", agree=0, disagree=0, reviews=0, best={}, failed=[names[i] for i in range(len(models)) if i not in good])
            if failed:
                final_text += f"\n\n*Only {names[good[0]]} answered, so this was not cross-checked. Failed: {'; '.join(failed)}.*"
        runtime.emit(run_id, "delta", text=final_text)
        if conv is not None:
            with session() as s:
                conv = s.get(Conversation, conv.id)
                if conv is not None:   # the chat may have been deleted while the models worked
                    conv.messages = [*conv.messages, {"role": "user", "content": parent.input}, {"role": "assistant", "content": final_text}]
                    conv.updated_at = time.time()
                    s.add(conv)
                    s.commit()
        finish("completed", output=final_text)
    except Exception as exc:
        if _stopped():   # a human paused/cancelled mid-flight; don't record it as a failure
            return finish(_stop_status())
        runtime.emit(run_id, "error", message=str(exc))
        finish("failed", error=str(exc))
    finally:
        # All child model runs are joined by now (the ThreadPoolExecutor blocks are inside the try), so dropping this
        # run's pause/cancel flags can't strand a live descendant. _finish does not prune these; the orchestrator does.
        runtime._cancelled.discard(run_id)
        runtime._paused.discard(run_id)
