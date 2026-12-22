"use client";
import { useEffect, useRef, useState } from "react";
import { API } from "@/lib/api";

/** A live feed of one run's events, streamed straight from the server (Server-Sent Events).
 *  It only renders events the run already produced — it never calls a model, so watching costs no tokens. */

type Ev = { n: number; type: string; label: string; text: string; tone: string };
const TYPES = ["run_started", "delta", "reasoning", "tool_start", "tool_end", "step", "plan", "message", "handoff", "cross", "check", "check_done", "fallback", "attention", "attention_done", "error", "run_finished"];

function describe(type: string, d: Record<string, unknown>): Omit<Ev, "n"> | null {
  const s = (v: unknown) => (typeof v === "string" ? v : v == null ? "" : JSON.stringify(v));
  const name = s(d.name);
  const mcp = name.match(/^mcp__(.+?)__(.+)$/);
  switch (type) {
    case "run_started": return { type, label: "start", text: `${s(d.agent)} · ${s(d.model)}`, tone: "dim" };
    case "tool_start": return { type, label: "tool", text: (mcp ? `${mcp[1]} · ${mcp[2]}` : name) + (d.args ? `  ${s(d.args).slice(0, 160)}` : ""), tone: "tool" };
    case "tool_end": return { type, label: "✓", text: `${mcp ? mcp[2] : name}${d.result ? `  →  ${s(d.result).slice(0, 160)}` : ""}`, tone: "dim" };
    case "reasoning": return s(d.text).trim() ? { type, label: "thinking", text: s(d.text).slice(0, 400), tone: "dim" } : null;
    case "delta": return s(d.text).trim() ? { type, label: "", text: s(d.text), tone: "text" } : null;
    case "step": return { type, label: "step", text: `${s(d.agent)}: ${name || "working"}${d.task ? ` — ${s(d.task).slice(0, 120)}` : ""}`, tone: "step" };
    case "plan": return { type, label: "plan", text: `handing out ${Array.isArray(d.tasks) ? (d.tasks as unknown[]).length : ""} tasks${d.follow_up ? " (follow-up)" : ""}`, tone: "step" };
    case "handoff": return { type, label: "handoff", text: `${s(d.to)} takes over — ${s(d.reason).slice(0, 160)}`, tone: "step" };
    case "message": return { type, label: "msg", text: `${s(d.from)} ${d.kind === "ask" ? "asked" : d.kind === "answer" ? "answered" : "told"} ${s(d.to) || "the team"}: ${s(d.text).slice(0, 200)}`, tone: "msg" };
    case "cross": return { type, label: "cross", text: `asking ${Array.isArray(d.models) ? (d.models as unknown[]).join(", ") : "the models"}`, tone: "step" };
    case "check": return d.kind === "coverage"
      ? { type, label: "coverage", text: "checking it covered every technique across the whole surface (not just the first finding)", tone: "step" }
      : { type, label: "check", text: "checking its own result", tone: "dim" };
    case "fallback": return { type, label: "backup", text: `model ${s(d.from)} failed → switched to ${s(d.to)}${d.reason ? ` (${s(d.reason).slice(0, 120)})` : ""}, continuing`, tone: "fallback" };
    case "attention": return { type, label: "needs you", text: `paused for a person: ${s(d.reason)}${d.url ? ` — ${s(d.url)}` : ""} · open the Browser tab to finish it`, tone: "attention" };
    case "attention_done": return { type, label: "resumed", text: `continuing — ${s(d.note) || "the person finished the step"}`, tone: "step" };
    case "error": return { type, label: "error", text: s(d.message) || "error", tone: "err" };
    case "run_finished": return { type, label: "done", text: `${s(d.status)}${d.error ? ` — ${s(d.error)}` : ""}`, tone: d.error ? "err" : "done" };
    default: return null;
  }
}

export default function LiveTrace({ runId, live }: { runId: string; live: boolean }) {
  const [events, setEvents] = useState<Ev[]>([]);
  const [ended, setEnded] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  const seenMax = useRef(-1);

  useEffect(() => {
    setEvents([]); setEnded(false); seenMax.current = -1;
    const es = new EventSource(`${API}/api/runs/${runId}/events?after=0`);
    const add = (type: string) => es.addEventListener(type, (e) => {
      const n = Number((e as MessageEvent).lastEventId);
      // EventSource auto-reconnects on any blip and the stream always starts at after=0, so it re-sends events
      // we already have. Event ids are monotonic per run — ignore any id we've already applied, so a reconnect
      // can't double the feed (notably merged delta lines).
      if (!Number.isNaN(n) && n <= seenMax.current) return;
      if (!Number.isNaN(n)) seenMax.current = Math.max(seenMax.current, n);
      let d: Record<string, unknown> = {};
      try { d = JSON.parse((e as MessageEvent).data); } catch { /* ignore */ }
      const shown = describe(type, d);
      if (shown) setEvents((prev) => {
        // consecutive writing chunks merge into one growing line
        if (shown.type === "delta" && prev.length && prev[prev.length - 1].type === "delta") {
          const copy = prev.slice(); copy[copy.length - 1] = { ...copy[copy.length - 1], text: copy[copy.length - 1].text + shown.text };
          return copy;
        }
        return [...prev.slice(-300), { n, ...shown }];
      });
      if (type === "run_finished") { setEnded(true); es.close(); }
    });
    TYPES.forEach(add);
    es.onerror = () => { /* the browser retries; if the run ended the stream just closes */ };
    return () => es.close();
  }, [runId]);

  useEffect(() => {
    if (stick.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [events]);

  return (
    <div className="livetrace">
      <div className="ltnote">
        {live && !ended ? <><span className="dot" /> live — streamed from the server, no model tokens used</>
          : ended ? "run finished" : "replaying what this run did — no model tokens used"}
      </div>
      <div className="ltfeed" ref={box}
           onScroll={(e) => { const el = e.currentTarget; stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40; }}>
        {events.length === 0 && <div className="note">Waiting for the agent’s first step…</div>}
        {events.map((e, i) => (
          <div key={`${e.n}-${i}`} className={`ltrow ${e.tone}`}>
            {e.label && <span className="ltlabel">{e.label}</span>}
            <span className="lttext">{e.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
