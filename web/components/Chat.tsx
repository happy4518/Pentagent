"use client";

import { memo, useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { API, api, compact, isFinal, TOOL_INFO, toolLabel, toolName, type Agent, type Conversation, type PanelModel, type Provider, type Run, type RunEvent, type Skill, type Toolset } from "@/lib/api";

type Item =
  | { kind: "text" | "reasoning"; text: string }
  | { kind: "tool"; id: string; name: string; args: string; result?: string }
  | { kind: "step"; name: string; agent: string; task?: string; childRunId: string }
  | { kind: "plan"; tasks: { id?: string; agent: string; task: string; after?: string[] }[]; cross?: boolean; followUp?: boolean }
  | { kind: "message"; from: string; to: string; text: string; how: string }
  | { kind: "handoff"; from: string; to: string; reason: string }
  | { kind: "learned"; lessons: string[] }
  | { kind: "cross"; models: string[]; check: boolean }
  | { kind: "summary"; agree: number; disagree: number; reviews: number; best: Record<string, number>; failed: string[] }
  | { kind: "check"; round: number; passed?: boolean; cov?: boolean }
  | { kind: "fallback"; from: string; to: string; reason: string }
  | { kind: "attention"; reason: string; url: string; done?: boolean; note?: string }
  | { kind: "error"; message: string };

interface Turn { run: Run; items: Item[]; lastEvent: number }

const EVENT_TYPES = ["run_started", "delta", "reasoning", "tool_start", "tool_end", "step", "plan", "message", "handoff", "learned", "cross", "cross_summary", "check", "check_done", "fallback", "attention", "attention_done", "error", "run_finished"];

function apply(items: Item[], type: string, d: Record<string, any>): Item[] {
  const last = items[items.length - 1];
  switch (type) {
    case "delta":
    case "reasoning": {
      const kind = type === "delta" ? "text" : "reasoning";
      if (last && last.kind === kind) return [...items.slice(0, -1), { kind, text: last.text + d.text }];
      return [...items, { kind, text: d.text }];
    }
    case "tool_start":
      return [...items, { kind: "tool", id: d.id, name: d.name, args: d.args }];
    case "tool_end":
      return items.map((i) => (i.kind === "tool" && i.id === d.id ? { ...i, result: d.result } : i));
    case "step":
      return [...items, { kind: "step", name: d.name, agent: d.agent, task: d.task, childRunId: d.child_run_id }];
    case "plan":
      return [...items, { kind: "plan", tasks: d.tasks, cross: d.cross, followUp: d.follow_up }];
    case "message":
      return [...items, { kind: "message", from: d.from, to: d.to, text: d.text, how: d.kind }];
    case "handoff":
      return [...items, { kind: "handoff", from: d.from, to: d.to, reason: d.reason }];
    case "learned":
      return [...items, { kind: "learned", lessons: d.lessons }];
    case "cross":
      return [...items, { kind: "cross", models: d.models, check: d.check }];
    case "cross_summary":
      return [...items, { kind: "summary", agree: d.agree, disagree: d.disagree, reviews: d.reviews, best: d.best ?? {}, failed: d.failed ?? [] }];
    case "check":
      return [...items, { kind: "check", round: d.round, cov: d.kind === "coverage" }];
    case "check_done":
      return items.map((i) => (i.kind === "check" && i.round === d.round ? { ...i, passed: d.passed } : i));
    case "fallback":
      return [...items, { kind: "fallback", from: d.from, to: d.to, reason: d.reason }];
    case "attention":
      return [...items, { kind: "attention", reason: d.reason, url: d.url }];
    case "attention_done":
      return items.map((i) => (i.kind === "attention" && !i.done ? { ...i, done: true, note: d.note } : i));
    case "error":
      return [...items, { kind: "error", message: d.message }];
    default:
      return items;
  }
}

const Markdown = memo(function Markdown({ text }: { text: string }) {
  return (
    <div className="msg text md">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={{ a: (props) => <a {...props} target="_blank" rel="noreferrer" /> }}>
        {text}
      </ReactMarkdown>
    </div>
  );
});

function StatusTag({ status }: { status: string }) {
  const cls = status === "completed" ? "ok" : status === "failed" ? "bad" : status === "cancelled" ? "warn" : "run";
  return <span className={`tag ${cls}`}>{status}</span>;
}

function pretty(s: string | undefined) {
  if (!s) return "";
  try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; }
}

function todoItems(item: Extract<Item, { kind: "tool" }>): { content: string; status: string }[] | null {
  for (const raw of [item.result, item.args]) {
    try {
      const todos = JSON.parse(raw ?? "")?.todos;
      if (Array.isArray(todos) && todos.length && todos.every((t) => typeof t?.content === "string")) return todos;
    } catch { /* not JSON: fall through to the generic tool view */ }
  }
  return null;
}

interface Choices { providerId: string; model: string; toolsets: string[] | null; skills: string[]; effort: string; autopilot: boolean; mcp: string[] | null; cross: boolean }
const NO_CHOICES: Choices = { providerId: "", model: "", toolsets: null, skills: [], effort: "", autopilot: true, mcp: null, cross: false };

/** Slash commands for the message box: type "/" to pick one. Each drops a ready prompt in, so you can edit before sending. */
const SLASH: { cmd: string; hint: string; text: string }[] = [
  { cmd: "ask", hint: "Ask it about itself / its setup", text: "Quick question — " },
  { cmd: "instructions", hint: "Show its role & operating rules", text: "Summarise your role and the instructions you are operating under right now, in a few lines." },
  { cmd: "skills", hint: "List the skills it can load", text: "List the security skills you can load from the arsenal, grouped by area, and say when you'd reach for each." },
  { cmd: "tools", hint: "List the tools it has", text: "List the tools you have in this chat and what each one does." },
  { cmd: "scope", hint: "Restate in/out of scope", text: "Restate exactly what is in scope and out of scope for this engagement, and confirm you will stay within it." },
  { cmd: "plan", hint: "Make a plan before acting", text: "Before taking any action, lay out your step-by-step plan for this and wait for my go-ahead." },
  { cmd: "recon", hint: "Passive recon on a target", text: "Run passive recon on the following target and summarise the attack surface (no active probing yet): " },
  { cmd: "findings", hint: "Summarise findings so far", text: "Summarise every finding you have recorded so far in this chat, ordered by severity, with a one-line why for each." },
  { cmd: "report", hint: "Write up a report", text: "Write up the findings so far as a concise report: title, severity, affected endpoint, evidence, and remediation for each." },
  { cmd: "continue", hint: "Carry on where it left off", text: "Continue where you left off and push the current lead further." },
];

/** The row above the message box: model, tools, skills and effort for the next message. */
function Controls({ agent, isTeam, choices, setChoices }: {
  agent: Agent | null; isTeam: boolean; choices: Choices; setChoices: (c: Choices) => void;
}) {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [toolsets, setToolsets] = useState<Toolset[]>([]);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [typingModel, setTypingModel] = useState(false);
  const [skillQuery, setSkillQuery] = useState("");
  const [panel, setPanel] = useState<PanelModel[]>([]);
  const [add, setAdd] = useState({ providerId: "", model: "" });
  const [panelError, setPanelError] = useState("");
  const savePanel = (next: { provider_id: string; model: string; on: boolean }[]) => {
    setPanelError("");
    return api<PanelModel[]>("/api/cross/panel", "PUT", { models: next }).then((p) => { setPanel(p); return true; })
      .catch((e) => { setPanelError((e as Error).message); return false; });
  };
  const addKind = ["claude-code", "claude-code-windows", "codex", "gemini-cli"].includes(providers.find((p) => p.id === add.providerId)?.kind ?? "");
  const addBlocked = !add.providerId || (!addKind && !add.model.trim()) || panel.some((m) => m.provider_id === add.providerId && m.model === add.model.trim());
  // The menus: one open at a time, kept on screen, closed by a click elsewhere or Escape.
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = box.current;
    const pops = () => [...(root?.querySelectorAll<HTMLDetailsElement>("details.pop") ?? [])];
    const onToggle = (e: Event) => {
      const d = e.target as HTMLDetailsElement;
      if (!d.matches?.("details.pop") || !d.open) return;
      pops().forEach((x) => { if (x !== d) x.open = false; });
      const body = d.querySelector<HTMLElement>(".popbody");
      if (!body) return;
      body.style.left = "0px";
      const r = body.getBoundingClientRect();
      const over = r.right - (window.innerWidth - 12);
      if (over > 0) body.style.left = `${-Math.min(over, r.left - 8)}px`;
    };
    const onDown = (e: MouseEvent) => { if (!(e.target as Element).closest?.("details.pop")) pops().forEach((x) => { x.open = false; }); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") pops().forEach((x) => { x.open = false; }); };
    root?.addEventListener("toggle", onToggle, true);
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { root?.removeEventListener("toggle", onToggle, true); document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, []);

  useEffect(() => {
    api<Provider[]>("/api/providers").then(setProviders).catch(() => {});
    api<Toolset[]>("/api/toolsets").then(setToolsets).catch(() => {});
    api<Skill[]>("/api/skills").then(setSkills).catch(() => {});
    api<PanelModel[]>("/api/cross/panel").then(setPanel).catch(() => {});
  }, []);

  const providerId = choices.providerId || agent?.provider_id || "";
  useEffect(() => {
    setModels([]); setTypingModel(false);
    if (!providerId) return;
    let stale = false;
    api<{ models: string[] }>(`/api/providers/${providerId}/models`).then((r) => { if (!stale) setModels(r.models); }).catch(() => {});
    return () => { stale = true; };
  }, [providerId]);

  const activeTools = (choices.toolsets ?? agent?.toolsets ?? []).filter((t) => !t.startsWith("mcp-"));
  // MCP servers: the ones every agent gets plus the ones this agent lists, unless picked for this chat.
  const servers = toolsets.filter((t) => t.mcp);
  const activeMcp = choices.mcp ?? servers.filter((t) => t.all_agents || agent?.toolsets?.includes(t.name)).map((t) => t.mcp!);
  const toggleMcp = (name: string) =>
    setChoices({ ...choices, mcp: activeMcp.includes(name) ? activeMcp.filter((m) => m !== name) : [...activeMcp, name] });
  const toggleTool = (name: string) =>
    setChoices({ ...choices, toolsets: activeTools.includes(name) ? activeTools.filter((t) => t !== name) : [...activeTools, name] });
  const toggleSkill = (name: string) =>
    setChoices({ ...choices, skills: choices.skills.includes(name) ? choices.skills.filter((s) => s !== name) : [...choices.skills, name] });
  const q = skillQuery.trim().toLowerCase();
  const shownSkills = skills.filter((s) => !q || `${s.name} ${s.description}`.toLowerCase().includes(q));
  const provider = providers.find((p) => p.id === providerId);
  const isCli = ["claude-code", "claude-code-windows", "codex", "gemini-cli"].includes(provider?.kind ?? "");
  const ownProvider = !choices.providerId || choices.providerId === agent?.provider_id;
  const model = choices.model || (ownProvider ? agent?.model : "") || (isCli ? `${provider?.name} default` : "no model");

  return (
    <div className="controls" ref={box}>
      <button type="button" className={`toggle${choices.autopilot ? " on" : ""}`} onClick={() => setChoices({ ...choices, autopilot: !choices.autopilot })}
        title="After the agent finishes, it checks its result against your request and keeps working until everything asked for is done">
        Autopilot: <b style={{ color: choices.autopilot ? "var(--accent2)" : undefined, fontWeight: 500 }}>{choices.autopilot ? "on" : "off"}</b>
      </button>
      {!isTeam && (
        <details className="pop">
          <summary className={choices.cross ? "hot" : ""} title="Several models answer, review each other, and one checked answer is written">
            Cross: <b>{choices.cross ? `${panel.filter((m) => m.on).length} models` : "off"}</b></summary>
          <div className="popbody wide">
            <label className="check" style={{ margin: 0 }}>
              <input type="checkbox" checked={choices.cross} onChange={() => setChoices({ ...choices, cross: !choices.cross })} />
              <div><b>Answer with Cross</b><span>Every model below answers on its own, they review each other, and you get one final answer plus what each model said. Slower and uses more tokens.</span></div>
            </label>
            <div className="lbl2" style={{ marginTop: 10 }}>Models taking part</div>
            {panel.map((m, i) => (
              <label key={m.provider_id + m.model} className="check" style={{ margin: 0 }}>
                <input type="checkbox" checked={m.on} onChange={() => savePanel(panel.map((x, j) => (j === i ? { ...x, on: !x.on } : x)))} />
                <div><b>{m.label}</b><span>{m.provider_name}{m.model ? ` · ${m.model}` : ""}</span></div>
              </label>
            ))}
            {panel.length === 0 && <div className="note">No models yet. Add at least two.</div>}
            <div className="row" style={{ marginTop: 8 }}>
              <select value={add.providerId} onChange={(e) => setAdd({ ...add, providerId: e.target.value })} style={{ width: 130 }}>
                <option value="">Provider…</option>
                {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
              <input className="grow" value={add.model} placeholder="Model id" onChange={(e) => setAdd({ ...add, model: e.target.value })} />
              <button type="button" className="ghost small" disabled={addBlocked}
                onClick={async () => { if (await savePanel([...panel, { provider_id: add.providerId, model: add.model.trim(), on: true }])) setAdd({ providerId: "", model: "" }); }}>Add</button>
            </div>
            {panelError && <div className="err">{panelError}</div>}
            {choices.cross && panel.filter((m) => m.on).length < 2 && <div className="err">Switch on at least two models.</div>}
            <div className="note">The same panel is used everywhere. Manage it on the <a href="/cross" style={{ color: "var(--accent2)" }}>Cross page</a>.</div>
          </div>
        </details>
      )}
      {!isTeam && (
        <details className="pop">
          <summary title="Model or engine for the next message">{isCli ? "Engine" : "Model"}: <b>{model}</b>{choices.model || choices.providerId ? " ·" : ""}</summary>
          <div className="popbody">
            <label>Provider</label>
            <select value={providers.some((p) => p.id === providerId) ? providerId : ""} onChange={(e) => setChoices({ ...choices, providerId: e.target.value, model: "" })}>
              {!providers.some((p) => p.id === providerId) && <option value="">Select a provider…</option>}
              {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            {isCli && <div className="note">This engine is a program on your machine. It uses its own tools, so the Tools setting does not apply.</div>}
            <label>Model ({models.length} {isCli ? "suggested, optional" : "available"})</label>
            <select
              value={typingModel || (choices.model && !models.includes(choices.model)) ? "__custom__" : choices.model}
              onChange={(e) => {
                if (e.target.value === "__custom__") { setTypingModel(true); setChoices({ ...choices, model: "" }); }
                else { setTypingModel(false); setChoices({ ...choices, model: e.target.value }); }
              }}>
              <option value="">{(ownProvider && agent?.model) ? `Agent default (${agent.model})` : isCli ? "Program default" : "Agent default"}</option>
              {models.map((m) => <option key={m} value={m}>{m}</option>)}
              <option value="__custom__">Type a model id…</option>
            </select>
            {(typingModel || models.length === 0 || (choices.model && !models.includes(choices.model))) && (
              <input autoFocus={typingModel} value={choices.model}
                placeholder={isCli ? "Leave empty for the program's default" : "Type a model id"}
                onChange={(e) => setChoices({ ...choices, model: e.target.value })} />
            )}
            <label>Reasoning effort</label>
            <select value={choices.effort} onChange={(e) => setChoices({ ...choices, effort: e.target.value })}>
              <option value="">Agent default</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
            </select>
            <div className="row" style={{ marginTop: 10, justifyContent: "space-between" }}>
              <span className="note">Applies to this chat only.</span>
              <button className="ghost small" onClick={() => { setTypingModel(false); setChoices({ ...choices, providerId: "", model: "", effort: "" }); }}>Use agent default</button>
            </div>
          </div>
        </details>
      )}
      {!isTeam && !isCli && (
        <details className="pop">
          <summary title="What the agent may use">Tools: <b>{activeTools.length}</b>{choices.toolsets ? " ·" : ""}</summary>
          <div className="popbody wide">
            {toolsets.filter((t) => !t.mcp).map((t) => (
              <label key={t.name} className="check" style={{ margin: 0 }} title={t.tools.join(", ")}>
                <input type="checkbox" checked={activeTools.includes(t.name)} onChange={() => toggleTool(t.name)} />
                <div><b>{toolLabel(t.name)}</b><span className="clamp">{TOOL_INFO[t.name]?.can ?? t.description}</span></div>
              </label>
            ))}
            <div className="row" style={{ marginTop: 8, justifyContent: "flex-end" }}>
              <button className="ghost small" onClick={() => setChoices({ ...choices, toolsets: null })}>Use agent default</button>
            </div>
          </div>
        </details>
      )}
      <details className="pop">
        <summary title="Outside tool servers (Burp, Postman, …) the agent may use">MCP: <b>{activeMcp.length ? (activeMcp.length <= 2 ? activeMcp.join(", ") : activeMcp.length) : "none"}</b>{choices.mcp ? " ·" : ""}</summary>
        <div className="popbody wide">
          {servers.map((t) => (
            <label key={t.name} className="check" style={{ margin: 0 }} title={t.tools.join(", ")}>
              <input type="checkbox" checked={activeMcp.includes(t.mcp!)} onChange={() => toggleMcp(t.mcp!)} />
              <div><b>{t.mcp}</b><span>{t.tools.length} tools · {t.description.replace(/^MCP server \S+ ?/, "") || "MCP server"}</span></div>
            </label>
          ))}
          {servers.length === 0 && <div className="note">No MCP servers are connected yet.</div>}
          {provider?.kind === "gemini-cli" && <div className="note">Gemini CLI only uses the MCP servers in its own settings.</div>}
          <div className="row" style={{ marginTop: 8, justifyContent: "space-between" }}>
            <a className="note" href="/mcp" style={{ color: "var(--accent2)" }}>Connect a server…</a>
            <button className="ghost small" onClick={() => setChoices({ ...choices, mcp: null })}>Use default</button>
          </div>
        </div>
      </details>
      <details className="pop">
        <summary title="Skills the agent must follow">Skills: <b>{choices.skills.length || "none"}</b></summary>
        <div className="popbody wide">
          <input placeholder="Search skills" value={skillQuery} onChange={(e) => setSkillQuery(e.target.value)} />
          <div style={{ maxHeight: 260, overflow: "auto", marginTop: 6 }}>
            {shownSkills.map((s) => (
              <label key={s.path} className="check" style={{ margin: 0 }}>
                <input type="checkbox" checked={choices.skills.includes(s.name)} onChange={() => toggleSkill(s.name)} />
                <div><b>{s.name}</b><span className="clamp">{s.description}</span></div>
              </label>
            ))}
            {shownSkills.length === 0 && <div className="note">No matching skills.</div>}
          </div>
        </div>
      </details>
    </div>
  );
}

/** A Cross run: what each model answered (live while it works), how they reviewed each other, and the verdict. */
function CrossPanel({ run, items }: { run: Run; items: Item[] }) {
  const [kids, setKids] = useState<Record<string, Run>>({});
  const [wide, setWide] = useState<string | null>(null);
  const final = isFinal(run.status);
  useEffect(() => {
    let stop = false, fails = 0;
    const tick = async () => {
      const r = await api<Run>(`/api/runs/${run.id}?live=true`).catch(() => null);
      if (stop) return;
      if (r?.children) setKids(Object.fromEntries(r.children.map((c) => [c.id, c])));
      fails = r ? 0 : fails + 1;
      if (fails < 30 && (!r || !isFinal(r.status))) setTimeout(tick, r ? 1200 : 2500);
    };
    tick();
    return () => { stop = true; };
  }, [run.id, final]);
  const info = items.find((i) => i.kind === "cross") as Extract<Item, { kind: "cross" }>;
  const summary = items.find((i) => i.kind === "summary") as Extract<Item, { kind: "summary" }> | undefined;
  const steps = items.filter((i) => i.kind === "step") as Extract<Item, { kind: "step" }>[];
  const answers = steps.filter((s) => s.name === "model");
  const reviews = steps.filter((s) => s.name === "review");
  const writer = steps.filter((s) => s.name === "answer").pop();
  const top = summary ? Object.entries(summary.best).sort((a, b) => b[1] - a[1])[0] : undefined;
  const verdict = !summary ? null
    : summary.reviews === 0 ? { text: "Not cross-checked: only one model answered", cls: "warn" }
    : summary.disagree === 0 && summary.agree > 0 ? { text: `All ${summary.agree} reviewing models agree`, cls: "ok" }
    : summary.disagree > 0 ? { text: `Models disagreed (${summary.disagree} of ${summary.reviews} reviews)`, cls: "warn" }
    : { text: `${summary.reviews} reviews`, cls: "" };
  return (
    <div className="crossbox">
      <div className="crosshead">
        <b>Cross</b>
        <span>{info.check ? "checking the earlier answer with" : "answered by"} {info.models.length} models</span>
        {verdict && <span className={`tag ${verdict.cls}`}>{verdict.text}</span>}
        {top && summary!.reviews > 0 && <span className="tag">rated best: {top[0]} ({top[1]} vote{top[1] === 1 ? "" : "s"})</span>}
        {writer && <span className="tag">conclusion written by {writer.agent}</span>}
      </div>
      <div className={`crossgrid${wide ? " one" : ""}`}>
        {answers.filter((s) => !wide || s.childRunId === wide).map((s) => {
          const k = kids[s.childRunId];
          const text = k?.output || k?.live || "";
          const secs = k?.started_at ? (k.finished_at ?? Date.now() / 1000) - k.started_at : 0;
          return (
            <div key={s.childRunId} className={`crosscard${top && top[0] === s.agent && summary!.reviews > 0 ? " best" : ""}${k?.status === "failed" ? " failed" : ""}`}>
              <div className="top">
                <b title={k?.model}>{s.agent}</b>
                <StatusTag status={k?.status ?? "queued"} />
                {k && isFinal(k.status) && <span className="tag">{secs.toFixed(0)}s · {compact(k.input_tokens)} in · {compact(k.output_tokens)} out</span>}
                <span className="grow" />
                <button className="linkbtn" onClick={() => setWide(wide ? null : s.childRunId)}>{wide ? "Show all" : "Expand"}</button>
              </div>
              <div className="body">
                {k?.error && <div style={{ color: "var(--bad)" }}>{k.error}</div>}
                {text ? <Markdown text={text} /> : !k?.error && <span className="note">{k?.status === "running" ? "Working…" : "Waiting…"}</span>}
              </div>
            </div>
          );
        })}
      </div>
      {reviews.length > 0 && (
        <details className="steps">
          <summary>How they reviewed each other · {reviews.length} review{reviews.length === 1 ? "" : "s"}</summary>
          <div className="inner">
            {reviews.map((s) => {
              const k = kids[s.childRunId];
              const agrees = /VERDICT\W*AGREE/i.test(k?.output ?? "") ? true : /VERDICT\W*DISAGREE/i.test(k?.output ?? "") ? false : null;
              return (
                <div key={s.childRunId} className="item">
                  <div style={{ padding: "7px 12px", display: "flex", gap: 8, alignItems: "center" }}>
                    <b>{s.agent}</b>
                    {agrees !== null && <span className={`tag ${agrees ? "ok" : "warn"}`}>{agrees ? "agrees" : "disagrees"}</span>}
                    {!k || !isFinal(k.status) ? <span className="dot" /> : null}
                  </div>
                  {(k?.output || k?.error) && <pre>{k.output || k.error}</pre>}
                </div>
              );
            })}
          </div>
        </details>
      )}
    </div>
  );
}

function StepItem({ item }: { item: Extract<Item, { kind: "step" }> }) {
  const [run, setRun] = useState<Run | null>(null);
  useEffect(() => {
    let stop = false, fails = 0;
    const tick = async () => {
      const r = await api<Run>(`/api/runs/${item.childRunId}`).catch(() => null);
      if (stop) return;
      if (r) setRun(r);
      fails = r ? 0 : fails + 1;
      if (fails < 30 && (!r || !isFinal(r.status))) setTimeout(tick, r ? 1000 : 2000);
    };
    tick();
    return () => { stop = true; };
  }, [item.childRunId]);
  const label = item.name === "plan" ? "Planning" : item.name === "answer" ? "Writing the conclusion"
    : item.name === "review" ? "Reviewing what the others found" : item.name === "retry" ? `Taking over: ${item.task}`
    : item.name === "ask" ? `Answering a teammate: ${item.task}` : item.name === "followup" ? "Checking whether anything is still missing" : item.task;
  return (
    <details className="item">
      <summary>
        <b>{item.agent}</b>
        <span className="what">{label}</span>
        {run?.model && <span className="tag">{run.model}</span>}
        <StatusTag status={run?.status ?? "queued"} />
      </summary>
      {run?.error && <pre style={{ color: "var(--bad)" }}>{run.error}</pre>}
      <pre>{run?.output ?? "No output yet."}</pre>
    </details>
  );
}

function ItemView({ item }: { item: Item }) {
  switch (item.kind) {
    case "text":
      return item.text.trim() ? <Markdown text={item.text.trim()} /> : null;
    case "reasoning":
      return (
        <details className="item">
          <summary><b>Thinking</b><span className="what">{item.text.slice(0, 120)}</span></summary>
          <pre>{item.text}</pre>
        </details>
      );
    case "tool": {
      const todos = item.name === "todo_list" ? todoItems(item) : null;
      if (todos) {
        return (
          <div className="item plan">
            <div className="lbl" style={{ borderTop: 0 }}>Plan</div>
            {todos.map((t, i) => (
              <div key={i} className={`todo ${t.status}`}>
                <span>{t.status === "completed" ? "✓" : t.status === "in_progress" ? "▸" : t.status === "cancelled" ? "–" : "○"}</span>{t.content}
              </div>
            ))}
          </div>
        );
      }
      return (
        <details className="item">
          <summary>
            <b>{toolName(item.name)}</b>
            <span className="what">{item.args}</span>
            {item.result === undefined ? <span className="dot" /> : <span className="tag ok">done</span>}
          </summary>
          <div className="lbl">Input</div><pre>{pretty(item.args)}</pre>
          {item.result !== undefined && <><div className="lbl">Result</div><pre>{pretty(item.result)}</pre></>}
        </details>
      );
    }
    case "step":
      return <StepItem item={item} />;
    case "plan":
      if (!item.tasks.length) return <div className="meta">{item.followUp ? "" : "Plan: the lead will answer directly"}</div>;
      return (
        <div className="item plan">
          <div className="lbl" style={{ borderTop: 0 }}>
            {item.followUp ? "The lead ordered follow-up work" : `Plan · ${item.tasks.length} task${item.tasks.length > 1 ? "s" : ""}${item.cross ? " · members talk, review each other and hand off what they cannot do" : ""}`}
          </div>
          {item.tasks.map((t, i) => (
            <div key={i} className="todo plantask">
              <span>{t.id ?? i + 1}</span>
              <div><b>{t.agent}</b>{t.after?.length ? <em> after {t.after.join(", ")}</em> : null}<div className="what">{t.task}</div></div>
            </div>
          ))}
        </div>
      );
    case "message":
      return <TalkLine item={item} />;
    case "handoff":
      return <div className="meta">Cross: {item.from} could not do it{item.reason ? ` (${item.reason})` : ""}. {item.to} is taking over with {item.from}&apos;s notes.</div>;
    case "learned":
      return (
        <div className="item plan">
          <div className="lbl" style={{ borderTop: 0 }}>The team will remember</div>
          {item.lessons.map((l, i) => <div key={i} className="todo"><span>+</span>{l}</div>)}
        </div>
      );
    case "check":
      return (
        <div className="meta">
          {item.cov
            ? (item.passed === undefined ? "Coverage: checking it worked every technique across the whole surface…"
              : item.passed ? "Coverage: every technique covered — not just the first finding" : "Coverage: techniques still untested, kept hunting")
            : (item.passed === undefined ? "Autopilot: checking the result against your request…"
              : item.passed ? "Autopilot: checked, everything asked for is done" : "Autopilot: found unfinished parts, kept working")}
        </div>
      );
    case "fallback":
      return <div className="meta fallback">Backup: <b>{item.from}</b> failed{item.reason ? ` (${item.reason})` : ""} — switched to <b>{item.to}</b> to finish the job.</div>;
    case "attention":
      return item.done
        ? <div className="meta">Resumed — {item.note || "the step was completed"}.</div>
        : <div className="attention"><div><b>⚠ Needs you</b><span>{item.reason}{item.url ? ` — ${item.url}` : ""}</span></div><div className="note">Open the <a href="/browser">Browser</a> tab, finish the step, then click Continue there.</div></div>;
    case "error":
      return <div className="err">{item.message}</div>;
  }
}

function TalkLine({ item }: { item: Extract<Item, { kind: "message" }> }) {
  const verb = item.how === "ask" ? "asked" : item.how === "answer" ? "answered" : "told";
  return (
    <div className={`talk ${item.how}`}>
      <div className="who"><b>{item.from}</b> {verb} <b>{item.to || "the team"}</b></div>
      <div className="said">{item.text}</div>
    </div>
  );
}

function describe(item: Item | undefined): string {
  if (!item) return "starting";
  switch (item.kind) {
    case "tool": return item.result === undefined ? `using ${toolName(item.name)}` : "thinking";
    case "reasoning": return "thinking";
    case "text": return "writing";
    case "step": return `${item.agent}: ${item.name === "plan" ? "planning" : item.name === "answer" ? "writing the answer" : item.name === "review" ? "reviewing the others" : item.name === "ask" ? "answering a teammate" : item.name === "followup" ? "checking what is still missing" : "working"}`;
    case "message": return `${item.from} ${item.how === "ask" ? "asked" : item.how === "answer" ? "answered" : "told"} ${item.to || "the team"}`;
    case "plan": return "handing out the work";
    case "cross": return "asking the models";
    case "summary": return "writing the final answer";
    case "check": return "checking the result";
    default: return "working";
  }
}

function Elapsed({ since }: { since: number }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(t); }, []);
  const s = Math.max(0, Math.round(Date.now() / 1000 - since));
  return <>{s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`}</>;
}

const TurnView = memo(function TurnView({ turn, last, busy, interjections, onRetry, onCross, onEscalate }: {
  turn: Turn; last: boolean; busy: boolean; interjections?: string[]; onRetry: (text: string) => void; onCross?: (run: Run) => void; onEscalate?: (run: Run) => void;
}) {
  const { run } = turn;
  // A Cross run shows its models in their own panel; the rest of the turn is laid out as usual.
  const isCross = turn.items.some((i) => i.kind === "cross");
  const items = isCross ? turn.items.filter((i) => i.kind !== "cross" && i.kind !== "summary" && i.kind !== "step") : turn.items;
  const done = isFinal(run.status);
  const [copied, setCopied] = useState(false);
  // Once finished, everything before the final answer folds away so the answer is what you see.
  let answerAt = -1;
  if (done && run.status === "completed") {
    for (let i = items.length - 1; i >= 0; i--) { if (items[i].kind === "text") { answerAt = i; break; } }
  }
  // Everything except the answer itself (and any error) is "the work": steps before it and the self-check after it.
  const folded = answerAt >= 0;
  const keep = (item: Item) => item.kind === "error" || item.kind === "check" || item.kind === "handoff" || item.kind === "learned" || item.kind === "fallback" || item.kind === "attention";
  const talk = folded ? (items.filter((i) => i.kind === "message") as Extract<Item, { kind: "message" }>[]) : [];
  const work = folded ? items.filter((item, i) => i !== answerAt && !keep(item) && item.kind !== "message") : [];
  const shown = folded ? items.filter((item, i) => i === answerAt || keep(item)) : items;
  const steps = work.filter((i) => i.kind === "tool" || i.kind === "step").length;
  const seconds = run.started_at && run.finished_at ? run.finished_at - run.started_at : 0;
  const expand = typeof window !== "undefined" && window.location.search.includes("expand=1");  // a link that opens the work
  const copy = () => navigator.clipboard.writeText(run.output ?? "").then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); });
  return (
    <div style={{ display: "contents" }}>
      <div className="msg user">{run.input}</div>
      {(interjections ?? []).map((t, i) => (
        <div key={`st${i}`} className="msg user steermsg" title="Sent to the running agent — it reads this on its next step">➤ {t}</div>
      ))}
      {isCross && <CrossPanel run={run} items={turn.items} />}
      {isCross && folded && <div className="lbl2" style={{ alignSelf: "flex-start", marginTop: 4 }}>Final answer</div>}
      {work.length > 0 && (
        <details className="steps" open={expand || undefined}>
          <summary>Worked for {seconds >= 60 ? `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s` : `${seconds.toFixed(0)}s`} · {steps} step{steps === 1 ? "" : "s"} · show the work</summary>
          <div className="inner">{work.map((item, i) => <ItemView key={i} item={item} />)}</div>
        </details>
      )}
      {talk.length > 0 && (
        <details className="steps" open={expand || undefined}>
          <summary>The agents exchanged {talk.length} message{talk.length === 1 ? "" : "s"} · show the conversation</summary>
          <div className="inner">{talk.map((item, i) => <TalkLine key={i} item={item} />)}</div>
        </details>
      )}
      {shown.map((item, i) => <ItemView key={i} item={item} />)}
      {run.status === "failed" && !items.some((i) => i.kind === "error") && <div className="err">{run.error}</div>}
      {!done && (
        <div className="activity">
          <span className="dot" /> <b>{describe(turn.items[turn.items.length - 1])}</b>
          {run.started_at ? <><span>·</span><Elapsed since={run.started_at} /></> : null}
        </div>
      )}
      {done && (
        <div className="meta acts">
          <StatusTag status={run.status} />
          {run.model && <span className="tag">{run.model}</span>}
          {run.input_tokens + run.output_tokens > 0 && <span className="tag" title={`${run.input_tokens} input tokens (${run.cache_read_tokens} from cache), ${run.output_tokens} output tokens`}>{compact(run.input_tokens)} in · {compact(run.output_tokens)} out</span>}
          {run.cost_usd > 0 && <span className="tag">${run.cost_usd.toFixed(4)}</span>}
          {seconds > 0 && <span className="tag">{seconds.toFixed(1)}s</span>}
          {run.output && <button className="linkbtn" onClick={copy}>{copied ? "Copied" : "Copy answer"}</button>}
          {last && !busy && !isCross && <button className="linkbtn" onClick={() => onRetry(run.input)}>{run.status === "completed" ? "Run again" : "Retry"}</button>}
          {onCross && !busy && !isCross && run.status !== "cancelled" && (
            <button className="linkbtn cross" title="Several models work this out independently, review each other, and one checked answer is written"
              onClick={() => onCross(run)}>{run.status === "completed" ? "Cross-check this" : "Try with Cross"}</button>
          )}
          {onEscalate && !busy && !isCross && run.status === "completed" && (
            <button className="linkbtn escalate" title="Several models each try to escalate the vulnerability above to higher impact with their own techniques, then one combined escalation path is written"
              onClick={() => onEscalate(run)}>Escalate ↑</button>
          )}
        </div>
      )}
    </div>
  );
});

export default function Chat(props: {
  title: string; agentId?: string; teamId?: string; conversationId?: string; hint?: string;
  hideNewChat?: boolean; header?: React.ReactNode;
  controls?: boolean;                     // show the model / tools / skills row
  starters?: string[];                     // example tasks offered while the chat is empty
  onConversation?: (id: string) => void;  // a new conversation was created by the first message
  onActivity?: () => void;                // a run started or finished
}) {
  const [conversationId, setConversationId] = useState(props.conversationId);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState("");
  const [slashIdx, setSlashIdx] = useState(0);
  const taRef = useRef<HTMLTextAreaElement>(null);
  const [error, setError] = useState("");
  const [files, setFiles] = useState<{ path: string; size: number }[]>([]);
  const [choices, setChoices] = useState<Choices>(NO_CHOICES);
  const [agent, setAgent] = useState<Agent | null>(null);
  const [isTeam, setIsTeam] = useState(Boolean(props.teamId));
  const [loading, setLoading] = useState(Boolean(props.conversationId));

  // Whose settings the controls start from: the chosen agent, or the agent behind an existing chat.
  useEffect(() => {
    let stale = false;
    setIsTeam(Boolean(props.teamId));
    if (!props.conversationId) setChoices(NO_CHOICES);   // picking another agent or team starts from its own settings
    if (props.agentId) api<Agent>(`/api/agents/${props.agentId}`).then((a) => { if (!stale) setAgent(a); }).catch(() => { if (!stale) setAgent(null); });
    else if (!props.conversationId) setAgent(null);
    return () => { stale = true; };
  }, [props.agentId, props.teamId, props.conversationId]);
  const sources = useRef<Map<string, EventSource>>(new Map());
  const logRef = useRef<HTMLDivElement>(null);

  const onActivity = useRef(props.onActivity);
  onActivity.current = props.onActivity;

  const patch = useCallback((runId: string, fn: (t: Turn) => Turn) => {
    setTurns((ts) => ts.map((t) => (t.run.id === runId ? fn(t) : t)));
  }, []);

  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  const retries = useRef<Record<string, number>>({});
  const subscribe = useCallback((runId: string, after: number) => {
    if (!alive.current) return;
    sources.current.get(runId)?.close();
    const es = new EventSource(`${API}/api/runs/${runId}/events?after=${after}`);
    sources.current.set(runId, es);
    let last = after;
    const refresh = () => api<Run>(`/api/runs/${runId}`).then((run) => patch(runId, (t) => ({ ...t, run }))).catch(() => {});
    for (const type of EVENT_TYPES) {
      es.addEventListener(type, (e) => {
        const ev = e as MessageEvent;
        const id = Number(ev.lastEventId);   // kept per event: the update below runs later, after newer events have arrived
        last = id;
        const data = JSON.parse(ev.data);
        patch(runId, (t) => (id <= t.lastEvent ? t : { ...t, items: apply(t.items, type, data), lastEvent: id }));
        if (type === "run_started") refresh();
        if (type === "run_finished") { es.close(); sources.current.delete(runId); refresh().then(() => onActivity.current?.()); }
      });
    }
    es.onerror = () => {
      // The stream closes when the run ends; anything else is a dropped connection, so pick up where it stopped.
      es.close();
      if (sources.current.get(runId) !== es) return;
      sources.current.delete(runId);
      const tries = (retries.current[runId] = (retries.current[runId] ?? 0) + 1);
      api<Run>(`/api/runs/${runId}`).then((run) => {
        retries.current[runId] = 0;
        patch(runId, (t) => ({ ...t, run }));
        if (!isFinal(run.status)) setTimeout(() => subscribe(runId, last), 1000);
      }).catch(() => {
        // The server is away. Keep trying for a few minutes, slower each time, then say so.
        if (tries <= 40) setTimeout(() => subscribe(runId, last), Math.min(10000, 1000 + tries * 500));
        else if (alive.current) setError("Lost the connection to the BlackArc server. Reload the page once it is running again.");
      });
    };
  }, [patch]);

  // Load an existing conversation: every past run with its recorded events.
  useEffect(() => {
    if (!props.conversationId) return;
    let stale = false;
    (async () => {
      try {
        const conv = await api<Conversation>(`/api/conversations/${props.conversationId}`);
        if (!stale) {
          setIsTeam(Boolean(conv.team_id));
          if (conv.agent_id) api<Agent>(`/api/agents/${conv.agent_id}`).then((a) => { if (!stale) setAgent(a); }).catch(() => {});
          // Carry on with the choices the last message used.
          const last = conv.runs?.[conv.runs.length - 1]?.overrides;
          if (last) setChoices({ providerId: last.provider_id ?? "", model: last.model ?? "", toolsets: last.toolsets ?? null, skills: last.skills ?? [], effort: last.reasoning_effort ?? "", autopilot: last.autopilot ?? true, mcp: last.mcp ?? null, cross: Boolean(last.cross) && !last.cross_check });
        }
        const loaded: Turn[] = [];
        for (const run of conv.runs ?? []) {
          const events = await api<RunEvent[]>(`/api/runs/${run.id}/events?follow=false`);
          loaded.push({
            run,
            items: events.reduce<Item[]>((items, e) => apply(items, e.type, e.data), []),
            lastEvent: events.length ? events[events.length - 1].id : 0,
          });
        }
        if (stale) return;
        // A message sent while this was loading is kept.
        setTurns((now) => [...loaded, ...now.filter((t) => !loaded.some((l) => l.run.id === t.run.id))]);
        setLoading(false);
        for (const t of loaded) if (!isFinal(t.run.status)) subscribe(t.run.id, t.lastEvent);
      } catch (e) {
        if (!stale) { setError((e as Error).message); setLoading(false); }
      }
    })();
    return () => { stale = true; };
  }, [props.conversationId, subscribe]);

  useEffect(() => () => { for (const es of sources.current.values()) es.close(); sources.current.clear(); }, []);
  // Follow new output only while the reader is at the bottom; scrolling up to read is never yanked back.
  const pinned = useRef(true);
  useEffect(() => { if (pinned.current) logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [turns]);
  useEffect(() => { if (error) logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [error]);

  const busy = turns.some((t) => !isFinal(t.run.status));

  // Files the agent has written in this chat's workspace; refreshed whenever a run finishes.
  const finished = turns.filter((t) => isFinal(t.run.status)).length;
  useEffect(() => {
    if (!conversationId || finished === 0) { setFiles([]); return; }
    api<{ path: string; size: number }[]>(`/api/conversations/${conversationId}/files`).then(setFiles).catch(() => {});
  }, [conversationId, finished]);

  const [queued, setQueued] = useState("");
  const [steerMsgs, setSteerMsgs] = useState<Record<string, string[]>>({});
  const [ack, setAck] = useState<{ text: string; bad?: boolean } | null>(null);
  const sending = useRef(false);
  const queuedSent = useRef("");

  // Talk to the agent that is running right now: the message is injected into the live run (not a separate reply), so
  // the agent reads it on its next step, acknowledges it and can change course. If the agent can't take a live message
  // (a coding CLI is a one-shot program), it is queued and sent as a follow-up when the run finishes.
  const steer = useCallback(async (override?: string) => {
    const text = (override ?? input).trim();
    if (!text) return;
    const live = turns.find((t) => !isFinal(t.run.status));
    if (!live) { sendRef.current(text); return; }
    setError(""); setAck(null);
    try {
      const r = await api<{ ok: boolean; delivered_to: number; live?: boolean; reason?: string }>(`/api/runs/${live.run.id}/steer`, "POST", { text });
      if (r.delivered_to > 0) {
        setSteerMsgs((m) => ({ ...m, [live.run.id]: [...(m[live.run.id] ?? []), text] }));
        setInput("");
        setAck({ text: "Sent — the agent will follow this and continue." });
      } else {
        setQueued(text); setInput("");
        setAck({ text: r.reason ?? "The agent can't take a live message now; it'll be sent when this finishes." });
      }
    } catch (e) {
      // the run stopped between busy-check and send: fall back to a normal new message
      const msg = (e as Error).message;
      if (msg.includes("already stopped")) sendRef.current(text);
      else setError(msg);
    }
  }, [input, turns]);
  useEffect(() => { if (!ack) return; const t = setTimeout(() => setAck(null), 6000); return () => clearTimeout(t); }, [ack]);
  const retry = useCallback((text: string) => { sendRef.current(text); }, []);
  const crossCheck = useCallback((run: Run) => {
    sendRef.current(`Cross-check: ${run.input.replace(/^Cross-check: /, "")}`, { cross: true, cross_check: run.id });
  }, []);
  const escalate = useCallback((_run: Run) => {
    sendRef.current(
      "Escalate the vulnerability above to its maximum real impact. Each model independently tries its own techniques "
      + "— chaining, auth bypass, privilege escalation, RCE, SSRF, data exfiltration — then write ONE combined, concrete "
      + "escalation path with a proof-of-concept and the worst-case CVSS. SCOPE IS LAW: stay within the authorized target.",
      { cross: true });
  }, []);

  async function send(retryText?: string, extra?: Record<string, unknown>) {
    const text = (retryText ?? input).trim();
    if (!text) return;
    if (sending.current) return;   // a second Enter while the first message is still being handed over
    // send() always starts a NEW run (a fresh task). A message typed while a run is working does not come here — it is
    // steered into the running agent instead (see steer()), so the agent follows it and carries on without a detour.
    sending.current = true;
    setError("");
    try {
      const picked = {
        ...(isTeam ? {} : { provider_id: choices.providerId || undefined, model: choices.model.trim() || undefined,
          toolsets: choices.toolsets ?? undefined, reasoning_effort: choices.effort || undefined }),
        skills: choices.skills.length ? choices.skills : undefined,
        autopilot: props.controls ? choices.autopilot : undefined,
        mcp: choices.mcp ?? undefined,
        cross: choices.cross && !isTeam ? true : undefined,
        ...extra,
      };
      const body = conversationId ? { conversation_id: conversationId, input: text, ...picked }
        : { agent_id: props.agentId, team_id: props.teamId, input: text, ...picked };
      const run = await api<Run>("/api/runs", "POST", body);
      props.onActivity?.();
      if (!alive.current) return;   // the chat was closed meanwhile: the run goes on, but this view must not take over the page
      if (!retryText) setInput("");
      setConversationId(run.conversation_id ?? undefined);
      if (!conversationId && run.conversation_id) props.onConversation?.(run.conversation_id);
      setTurns((ts) => [...ts, { run, items: [], lastEvent: 0 }]);
      pinned.current = true;
      subscribe(run.id, 0);
    } catch (e) {
      if (alive.current) setError((e as Error).message);
      if (alive.current && retryText && retryText === queuedSent.current) setInput(retryText);   // a queued message that failed goes back in the box
    } finally {
      sending.current = false;
    }
  }

  const totalIn = turns.reduce((n, t) => n + t.run.input_tokens, 0);
  const totalOut = turns.reduce((n, t) => n + t.run.output_tokens, 0);
  const totalCost = turns.reduce((n, t) => n + t.run.cost_usd, 0);

  const sendRef = useRef(send);
  sendRef.current = send;
  // A message typed while the agent was working goes out as soon as it is free.
  useEffect(() => {
    if (!busy && queued) { const text = queued; setQueued(""); queuedSent.current = text; sendRef.current(text); }
  }, [busy, queued]);

  function exportChat() {
    const lines = [`# ${props.title}`, ""];
    for (const t of turns) lines.push(`## You`, "", t.run.input, "", `## ${t.run.agent_name || "Agent"}`, "", t.run.output ?? `(${t.run.status})`, "");
    const url = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/markdown" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: `${props.title.replace(/[^\w-]+/g, "-").slice(0, 60) || "chat"}.md` });
    a.click();
    URL.revokeObjectURL(url);
  }

  async function cancel() {
    const live = turns.find((t) => !isFinal(t.run.status));
    if (queued) { setInput((now) => now || queued); setQueued(""); }   // Stop means stop: the waiting message goes back in the box
    if (live) await api(`/api/runs/${live.run.id}/cancel`, "POST").catch((e) => setError((e as Error).message));
  }

  const slashOpen = /^\/[a-z]*$/i.test(input);   // commands work while the agent is running too (the message queues)
  const slashMatches = slashOpen ? SLASH.filter((c) => c.cmd.startsWith(input.slice(1).toLowerCase())) : [];
  const applySlash = (c: { cmd: string; text: string }) => {
    setInput(c.text); setSlashIdx(0);
    requestAnimationFrame(() => { const el = taRef.current; if (el) { el.focus(); el.setSelectionRange(c.text.length, c.text.length); } });
  };

  return (
    <div className="chat">
      <div className="title">
        {props.header ?? <b>{props.title}</b>}
        <div className="row" style={{ marginLeft: "auto", flex: "none" }}>
          {totalIn + totalOut > 0 && (
            <span className="tag" title="Tokens used by every message in this chat">
              Chat total: {compact(totalIn)} in · {compact(totalOut)} out{totalCost > 0 ? ` · $${totalCost.toFixed(4)}` : ""}
            </span>
          )}
          {turns.length > 0 && <button className="linkbtn" onClick={exportChat} title="Download this chat as a markdown file">Export</button>}
        </div>
        {conversationId && !props.conversationId && !props.hideNewChat && (
          <button className="ghost small" onClick={() => { setConversationId(undefined); setTurns([]); }} disabled={busy}>New chat</button>
        )}
      </div>
      <div className="log" ref={logRef} onScroll={(e) => {
        const el = e.currentTarget;
        pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80;
      }}>
        {turns.length === 0 && loading && <div className="empty">Loading this chat…</div>}
        {turns.length === 0 && !loading && (
          <div className="empty">{props.hint ?? "Send a message to start."}</div>
        )}
        {turns.map((t, i) => <TurnView key={t.run.id} turn={t} last={i === turns.length - 1} busy={busy} interjections={steerMsgs[t.run.id]} onRetry={retry} onCross={isTeam ? undefined : crossCheck} onEscalate={isTeam ? undefined : escalate} />)}
        {queued && <div className="queued">Queued, sends when this finishes: {queued}</div>}
        {ack && <div className={`steerack${ack.bad ? " bad" : ""}`}>{ack.text}</div>}
        {error && <div className="err">{error}</div>}
      </div>
      {files.length > 0 && (
        <div className="files">
          <span>Files</span>
          {files.slice(0, 12).map((f) => (
            <a key={f.path} className="tag" href={`${API}/api/conversations/${conversationId}/files/${f.path.split("/").map(encodeURIComponent).join("/")}`}
              target="_blank" rel="noreferrer" title={`${f.size} bytes`}>{f.path}</a>
          ))}
          {files.length > 12 && <span>+{files.length - 12} more</span>}
        </div>
      )}
      {props.controls && <Controls agent={agent} isTeam={isTeam} choices={choices} setChoices={setChoices} />}
      <div className="composer">
        {slashMatches.length > 0 && (
          <div className="slashmenu">
            <div className="slashhead">Commands — pick one to drop a prompt in, then edit &amp; send</div>
            {slashMatches.map((c, i) => (
              <button key={c.cmd} className={`slashrow ${i === slashIdx ? "on" : ""}`}
                onMouseEnter={() => setSlashIdx(i)} onClick={() => applySlash(c)}>
                <b>/{c.cmd}</b><span>{c.hint}</span>
              </button>
            ))}
          </div>
        )}
        <textarea
          ref={taRef}
          rows={1} value={input} placeholder={busy ? "Say anything — the running agent follows it and keeps going (it reads it on its next step)" : "Give a task, ask anything, or type / for commands…  (Enter to send, Shift+Enter for a new line)"} onChange={(e) => { setInput(e.target.value); setSlashIdx(0); }}
          onKeyDown={(e) => {
            if (slashMatches.length > 0) {
              if (e.key === "ArrowDown") { e.preventDefault(); setSlashIdx((n) => (n + 1) % slashMatches.length); return; }
              if (e.key === "ArrowUp") { e.preventDefault(); setSlashIdx((n) => (n - 1 + slashMatches.length) % slashMatches.length); return; }
              if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); applySlash(slashMatches[Math.min(slashIdx, slashMatches.length - 1)]); return; }
              if (e.key === "Escape") { e.preventDefault(); setInput(""); return; }
            }
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); busy ? void steer() : send(); }
          }}
        />
        {busy && <button className="ghost" onClick={cancel}>Stop</button>}
        <button onClick={() => (busy ? void steer() : send())} disabled={!input.trim()} title={busy ? "The running agent reads this on its next step, follows it, and continues" : undefined}>Send</button>
      </div>
    </div>
  );
}
