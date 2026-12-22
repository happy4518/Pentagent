"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import ConfirmButton from "@/components/ConfirmButton";
import { API, api, compact, isFinal, when, REPORT_TEMPLATES, templateLabel, type Agent, type Finding, type WorkFile, type Provider, type Skill, type Toolset, type TaskRow, type Team } from "@/lib/api";

const EMPTY = { title: "", description: "", urls: "", skills: [] as string[], mode: "single", agentId: "", teamId: "", helpers: null as string[] | null, providerId: "", model: "", mcp: null as string[] | null,
  reportTemplate: "hackerone", autoReport: true };
const TEMPLATE_KEY = "blackarc.reportTemplate";

/** The task's report: its state while it is being written, the downloads, and redoing it in another format. */
function TaskReport({ task, onChanged }: { task: TaskRow; onChanged: () => void }) {
  const [tpl, setTpl] = useState(task.report_template || "standard");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { setTpl(task.report_template || "standard"); }, [task.report_template]);
  const state = task.report_state || "";
  const writing = state === "drafting";
  const base = `${API}/api/reports?task_id=${task.id}&template=${tpl}`;
  const redo = async (draft: boolean) => {
    setBusy(true); setErr("");
    try { await api(`/api/tasks/${task.id}/report`, "POST", { template: tpl, draft }); onChanged(); }
    catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <div className="taskreport">
      <div className="row" style={{ gap: 8 }}>
        <div className="lbl2" style={{ margin: 0 }}>Report · {templateLabel(task.report_template)}</div>
        <span className={`rstat ${state === "ready" ? "ready" : state === "failed" ? "failed" : ""}`}>
          {writing ? "writing…" : state === "ready" ? "ready" : state === "failed" ? "failed" : task.auto_report ? "after the task" : "not written"}</span>
        <span className="note grow" style={{ margin: 0 }}>{task.report_info}</span>
      </div>
      <div className="row" style={{ flexWrap: "wrap", gap: 6, marginTop: 8 }}>
        <select value={tpl} onChange={(e) => setTpl(e.target.value)} style={{ width: "auto" }} title="Download (or rebuild) the report in this format">
          {REPORT_TEMPLATES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
        <a className="btn ghost small" href={`${base}&format=zip`} title="report.md + report.html + one ready-to-paste file per finding + the screenshots">↓ Bundle (.zip)</a>
        <a className="btn ghost small" href={`${base}&format=html`} target="_blank" rel="noreferrer" title="Screenshots included — Print → Save as PDF">Printable / PDF ↗</a>
        <a className="btn ghost small" href={`${base}&format=md&download=true`}>↓ Markdown</a>
        <span className="grow" />
        <button className="small escalate" disabled={busy || writing} onClick={() => redo(true)}
          title="Re-check and write up every finding still missing its PoC, steps or screenshots, then rebuild the report files">✦ Write up with AI</button>
        <button className="ghost small" disabled={busy || writing} onClick={() => redo(false)}
          title="Rebuild the report files (blackarc-report/) in this format from the findings as they are now — no new AI runs">Rebuild files</button>
        <Link className="btn ghost small" href="/reports">Edit in Reports</Link>
      </div>
      {err && <div className="err">{err}</div>}
    </div>
  );
}

function Status({ status }: { status: string }) {
  const cls = status === "completed" ? "ok" : status === "failed" ? "bad" : (status === "cancelled" || status === "paused") ? "warn" : "run";
  return <span className={`tag ${cls}`}>{isFinal(status) ? status : "working"}</span>;
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const span = (s: number) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s` : `${Math.round(s)}s`);

function Elapsed({ since }: { since: number }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(t); }, []);
  return <>{span(Math.max(0, Date.now() / 1000 - since))}</>;
}

const plural = (n: number, word: string) => (n === 1 ? word : `${word}s`);

function Sev({ level }: { level: string }) {
  return <span className={`sev ${level}`}>{level}</span>;
}

function FindingRows({ items, showTask, onDelete, onEscalate, escalatingId }: {
  items: Finding[]; showTask?: boolean; onDelete?: (f: Finding) => void; onEscalate?: (f: Finding) => void; escalatingId?: string | null;
}) {
  return (
    <div className="findings">
      {items.map((f) => (
        <details key={f.id} className="finding">
          <summary>
            <Sev level={f.severity} />
            <b>{f.title}</b>
            {showTask && <span className="what">{f.task_title || "from a chat"}{f.source ? ` · ${f.source}` : ""}</span>}
            <span className="note" style={{ margin: 0, marginLeft: "auto", whiteSpace: "nowrap" }}>{when(f.created_at)}</span>
          </summary>
          <div className="body">
            {f.detail ? <p>{f.detail}</p> : <p className="note">No further detail was recorded.</p>}
            {f.evidence && <><div className="lbl2">Evidence</div><pre>{f.evidence}</pre></>}
            <div className="row" style={{ justifyContent: "flex-end" }}>
              {f.conversation_id && <Link className="btn ghost small" href={`/chat?c=${f.conversation_id}`}>Open the run</Link>}
              {onEscalate && <button className="small escalate" disabled={escalatingId === f.id} onClick={() => onEscalate(f)}
                title="Several models each try to escalate this to higher impact, then one combined escalation path is written">
                {escalatingId === f.id ? "Starting…" : "Escalate ↑"}</button>}
              {onDelete && <ConfirmButton onConfirm={() => onDelete(f)} confirmLabel="Delete?" title="Delete this finding">Delete</ConfirmButton>}
            </div>
          </div>
        </details>
      ))}
    </div>
  );
}

/** A finished task opened up: the report, its findings and the files it wrote. */
function ResultBody({ task, onChanged }: { task: TaskRow; onChanged: () => void }) {
  const router = useRouter();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [files, setFiles] = useState<WorkFile[]>([]);
  const [err, setErr] = useState("");
  const [escalating, setEscalating] = useState<string | null>(null);
  useEffect(() => {
    api<Finding[]>(`/api/findings?task_id=${task.id}`).then(setFindings).catch(() => {});
    if (task.conversation_id) api<WorkFile[]>(`/api/conversations/${task.conversation_id}/files`).then(setFiles).catch(() => {});
  }, [task.id, task.conversation_id, task.run?.status]);
  const escalate = async (f: Finding) => {
    setEscalating(f.id); setErr("");
    try {
      const r = await api<{ conversation_id: string }>(`/api/findings/${f.id}/escalate`, "POST");
      router.push(`/chat?c=${r.conversation_id}`);
    } catch (e) { setErr((e as Error).message); setEscalating(null); }
  };
  const order = (f: Finding) => SEVERITIES.indexOf(f.severity);
  return (
    <div className="resultbody">
      {task.run?.error && <div className="err">{task.run.error}</div>}
      {err && <div className="err">{err}</div>}
      <div className="lbl2">Result</div>
      {task.run?.output ? <div className="md"><ReactMarkdown remarkPlugins={[remarkGfm]} components={{ a: (props) => <a {...props} target="_blank" rel="noreferrer" /> }}>{task.run.output}</ReactMarkdown></div> : <p className="note">No result was produced.</p>}
      <TaskReport task={task} onChanged={onChanged} />
      {findings.length > 0 && <><div className="lbl2" style={{ marginTop: 14 }}>Findings · {findings.length}</div>
        <FindingRows items={[...findings].sort((a, b) => order(a) - order(b))} onEscalate={escalate} escalatingId={escalating}
          onDelete={async (f) => {
            setErr("");
            try { await api(`/api/findings/${f.id}`, "DELETE"); setFindings((x) => x.filter((y) => y.id !== f.id)); onChanged(); }
            catch (e) { setErr(`Could not delete it: ${(e as Error).message}`); }
          }} /></>}
      {files.length > 0 && <><div className="lbl2" style={{ marginTop: 14 }}>Files · {files.length}</div>
        <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
          {files.map((f) => <a key={f.path} className="tag" target="_blank" rel="noreferrer" href={`${API}/api/conversations/${task.conversation_id}/files/${f.path.split("/").map(encodeURIComponent).join("/")}`}>{f.path}</a>)}
        </div></>}
      <details className="steps" style={{ marginTop: 12 }}>
        <summary>What was asked</summary>
        <pre className="asked">{task.description}{task.urls.length ? `\n\nPages:\n${task.urls.join("\n")}` : ""}{task.skills.length ? `\n\nSkills: ${task.skills.join(", ")}` : ""}</pre>
      </details>
    </div>
  );
}

export default function TasksPage() {
  const [tasks, setTasks] = useState<TaskRow[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [skills, setSkills] = useState<Skill[]>([]);
  const [servers, setServers] = useState<Toolset[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [form, setForm] = useState(EMPTY);
  const [skillQuery, setSkillQuery] = useState("");
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const [tab, setTab] = useState<"running" | "results" | "new" | "">("");
  const [open, setOpen] = useState<string | null>(null);

  const load = useCallback(() => {
    return api<TaskRow[]>("/api/tasks").then((t) => {
      setTasks(t);
      setError((e) => (e.startsWith("Cannot reach") ? "" : e));   // the server is back
      // First visit: show what is running, else the results, else the form.
      setTab((now) => now || (t.some((x) => x.run && !isFinal(x.run.status)) ? "running" : t.length ? "results" : "new"));
    }).catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    const asked = new URLSearchParams(window.location.search).get("tab");
    if (asked === "running" || asked === "results" || asked === "new") setTab(asked);
    load();
    api<Agent[]>("/api/agents").then((a) => { setAgents(a); setForm((f) => ({ ...f, agentId: f.agentId || a[0]?.id || "" })); }).catch(() => {});
    api<Team[]>("/api/teams").then(setTeams).catch(() => {});
    api<Skill[]>("/api/skills").then(setSkills).catch(() => {});
    api<Toolset[]>("/api/toolsets").then((t) => setServers(t.filter((x) => x.mcp))).catch(() => {});
    api<Provider[]>("/api/providers").then(setProviders).catch(() => {});
  }, [load]);

  // Keep the list live while anything is still working.
  const working = tasks.some((t) => (t.run && !isFinal(t.run.status)) || t.report_state === "drafting");
  useEffect(() => {
    if (!working) return;
    const timer = setInterval(load, 2000);
    return () => clearInterval(timer);
  }, [working, load]);

  useEffect(() => {
    setModels([]);
    if (!form.providerId) return;
    let stale = false;
    api<{ models: string[] }>(`/api/providers/${form.providerId}/models`).then((r) => { if (!stale) setModels(r.models); }).catch(() => {});
    return () => { stale = true; };
  }, [form.providerId]);

  const set = (patch: Partial<typeof EMPTY>) => setForm((f) => ({ ...f, ...patch }));
  useEffect(() => {
    const saved = window.localStorage.getItem(TEMPLATE_KEY);
    if (saved && REPORT_TEMPLATES.some(([k]) => k === saved)) setForm((f) => ({ ...f, reportTemplate: saved }));
  }, []);
  const others = agents.filter((a) => a.id !== form.agentId);
  const helperIds = form.helpers ?? others.map((a) => a.id);
  const urls = form.urls.split(/\s+/).filter(Boolean);
  const q = skillQuery.trim().toLowerCase();
  const shownSkills = skills.filter((s) => form.skills.includes(s.name) || !q || `${s.name} ${s.description}`.toLowerCase().includes(q));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setSending(true);
    try {
      const multi = form.mode === "multi", single = form.mode === "single";
      const program = ["claude-code", "codex", "gemini-cli"].includes(providers.find((p) => p.id === form.providerId)?.kind ?? "");
      if (single && form.providerId && !form.model.trim() && !program) throw new Error("Type or pick a model id for the provider you chose, or switch back to the agent's own model.");
      await api("/api/tasks", "POST", {
        title: form.title, description: form.description, urls, skills: form.skills, mode: form.mode,
        agent_id: multi && form.teamId ? null : form.agentId || null,
        team_id: multi && form.teamId ? form.teamId : null,
        member_agent_ids: multi && !form.teamId ? helperIds : null,
        provider_id: single && form.providerId ? form.providerId : null,
        model: single && form.providerId && form.model.trim() ? form.model.trim() : null,
        mcp: form.mcp,
        report_template: form.reportTemplate, auto_report: form.autoReport,
      });
      window.localStorage.setItem(TEMPLATE_KEY, form.reportTemplate);
      setForm({ ...EMPTY, agentId: form.agentId, mode: form.mode, teamId: form.teamId, reportTemplate: form.reportTemplate, autoReport: form.autoReport });
      setTab("running");
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSending(false);
    }
  }

  async function remove(t: TaskRow) {
    try { await api(`/api/tasks/${t.id}`, "DELETE"); load(); } catch (e) { setError((e as Error).message); }
  }

  const name = (t: TaskRow) => t.team_id ? teams.find((x) => x.id === t.team_id)?.name ?? "team" : agents.find((x) => x.id === t.agent_id)?.name ?? "agent";

  // A paused task is at rest but still "in progress": it stays under Running with a Resume button.
  const isPaused = (t: TaskRow) => t.run?.status === "paused";
  const running = tasks.filter((t) => t.run && (!isFinal(t.run.status) || isPaused(t)));
  const finished = tasks.filter((t) => !t.run || (isFinal(t.run.status) && !isPaused(t)));
  const mode = (t: TaskRow) => (t.mode === "multi" ? "Multi-agent" : t.mode === "cross" ? "Cross" : "Single agent");
  const stop = (t: TaskRow) => api(`/api/runs/${t.run_id}/cancel`, "POST").then(load).catch((e) => setError(e.message));
  const pause = (t: TaskRow) => api(`/api/tasks/${t.id}/pause`, "POST").then(load).catch((e) => setError(e.message));
  const resume = (t: TaskRow) => api(`/api/tasks/${t.id}/resume`, "POST").then(() => { setTab("running"); load(); }).catch((e) => setError(e.message));
  const [starting, setStarting] = useState(false);
  async function again(t: TaskRow) {
    if (starting) return;
    setStarting(true);
    setError("");
    try {
      // Same task, same choices: the model and MCP servers it ran with are kept on its run.
      const kept = t.run?.overrides ?? {};
      await api("/api/tasks", "POST", { title: t.title, description: t.description, urls: t.urls, skills: t.skills, mode: t.mode, agent_id: t.team_id ? null : t.agent_id, team_id: t.team_id,
        provider_id: t.mode === "single" ? kept.provider_id ?? null : null, model: t.mode === "single" ? kept.model ?? null : null, mcp: kept.mcp ?? null,
        report_template: t.report_template || "standard", auto_report: t.auto_report ?? true });
      await load(); setTab("running");
    } catch (e) { setError((e as Error).message); } finally { setStarting(false); }
  }
  return (
    <>
      <div className="head">
        <div>
          <h1>Tasks</h1>
          <p className="sub">Define a job once and it runs on its own to the end: no questions, no approvals. Watch it under Running, read the outcome under Results, and see everything it turned up under Findings.</p>
        </div>
        <button onClick={() => setTab("new")}>+ New task</button>
      </div>
      {error && <div className="err">{error}</div>}

      <div className="tabs">
        <button className={tab === "running" ? "on" : ""} onClick={() => setTab("running")}>Running <span>{running.length}</span></button>
        <button className={tab === "results" ? "on" : ""} onClick={() => setTab("results")}>Results <span>{finished.length}</span></button>
        <Link className="tablink" href="/findings">Findings ↗</Link>
        <button className={tab === "new" ? "on" : ""} onClick={() => setTab("new")}>New task</button>
      </div>

      {tab === "running" && (
        <>
          {running.length === 0 && <div className="panel empty">Nothing is running. <button className="ghost small" onClick={() => setTab("new")}>Start a task</button></div>}
          <div className="runcards">
            {running.map((t) => (
              <div key={t.id} className="panel runcard">
                <div className="row">
                  {isPaused(t) ? <span className="tag warn">paused</span> : <span className="dot" />}<b className="grow">{t.title}</b>
                  <span className="tag">{mode(t)} · {name(t)}</span>
                </div>
                <div className="now">{isPaused(t) ? "Paused — resume to carry on from where it stopped." : (t.activity ?? "starting")}</div>
                <div className="row stats">
                  {!isPaused(t) && <span><b>{t.run?.started_at ? <Elapsed since={t.run.started_at} /> : "queued"}</b> running</span>}
                  <span><b>{t.steps ?? 0}</b> steps</span>
                  <span><b>{t.findings}</b> {plural(t.findings, "finding")}</span>
                  <span><b>{t.files}</b> {plural(t.files, "file")}</span>
                  <span className="grow" />
                  {t.conversation_id && <Link className="btn ghost small" href={`/chat?c=${t.conversation_id}`}>{isPaused(t) ? "Open" : "Watch live"}</Link>}
                  {isPaused(t) ? (
                    <>
                      <button className="small" onClick={() => resume(t)}>Resume</button>
                      <ConfirmButton onConfirm={() => remove(t)} confirmLabel="Remove?" title="Remove this task from the list (its chat and files are kept)">Remove</ConfirmButton>
                    </>
                  ) : (
                    <>
                      <button className="ghost small" onClick={() => pause(t)}>Pause</button>
                      <button className="danger small" onClick={() => stop(t)}>Stop</button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {tab === "results" && (
        <>
          {finished.length === 0 && <div className="panel empty">No finished tasks yet.</div>}
          {finished.map((t) => (
            <div key={t.id} className={`panel result${open === t.id ? " open" : ""}`}>
              <div className="row top" style={{ cursor: "pointer" }} role="button" tabIndex={0} aria-expanded={open === t.id} onClick={() => setOpen(open === t.id ? null : t.id)}
                onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) setOpen(open === t.id ? null : t.id); }}>
                <div className="grow">
                  <div className="row"><b>{t.title}</b>{t.run ? <Status status={t.run.status} /> : <span className="tag warn">run removed</span>}</div>
                  <div className="note">{mode(t)} · {name(t)} · {when(t.created_at)}</div>
                  {open !== t.id && t.run?.output && <div className="peek">{t.run.output.replace(/[#*`>]/g, "").replace(/^\s*Result\s*/i, "").trim().slice(0, 240)}</div>}
                  {open !== t.id && t.run?.error && <div className="peek" style={{ color: "var(--bad)" }}>{t.run.error.slice(0, 240)}</div>}
                </div>
                <div className="row stats" style={{ flex: "none" }}>
                  {t.report_state && <span className={`rstat ${t.report_state === "ready" ? "ready" : t.report_state === "failed" ? "failed" : ""}`}
                    title={t.report_info}>{t.report_state === "drafting" ? "writing report…" : `${templateLabel(t.report_template)} report ${t.report_state}`}</span>}
                  {t.findings > 0 && <span><b>{t.findings}</b> {plural(t.findings, "finding")}</span>}
                  {t.files > 0 && <span><b>{t.files}</b> {plural(t.files, "file")}</span>}
                  {t.run?.started_at && t.run.finished_at && <span><b>{span(t.run.finished_at - t.run.started_at)}</b></span>}
                  {t.run && t.run.input_tokens + t.run.output_tokens > 0 && <span>{compact(t.run.input_tokens)} in · {compact(t.run.output_tokens)} out</span>}
                </div>
              </div>
              {open === t.id && (
                <>
                  <ResultBody task={t} onChanged={load} />
                  <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
                    <ConfirmButton onConfirm={() => remove(t)} confirmLabel="Remove?" title="Remove this task from the list (its chat and files are kept)">Remove</ConfirmButton>
                    <button className="ghost small" disabled={starting} onClick={() => again(t)}>{starting ? "Starting…" : "Run again"}</button>
                    {t.conversation_id && <Link className="btn ghost small" href={`/chat?c=${t.conversation_id}`}>Full trace and follow-up</Link>}
                  </div>
                </>
              )}
            </div>
          ))}
        </>
      )}

      {tab === "new" && (
        <>
      <form className="panel" onSubmit={submit}>
        <div className="row top">
          <div className="grow" style={{ flex: 2 }}>
            <label>What should be done</label>
            <textarea style={{ minHeight: 120, fontFamily: "inherit", fontSize: 14 }} value={form.description}
              placeholder="e.g. Read the pricing pages below, compare the plans in a table, and write the comparison to pricing.md."
              onChange={(e) => set({ description: e.target.value })} />
          </div>
          <div className="grow">
            <label>Title (optional)</label>
            <input value={form.title} onChange={(e) => set({ title: e.target.value })} placeholder="Taken from the description if empty" />
            <label>Web addresses to use (one per line)</label>
            <textarea style={{ minHeight: 62, fontSize: 13 }} value={form.urls} placeholder="https://…" onChange={(e) => set({ urls: e.target.value })} />
          </div>
        </div>

        <div className="row top">
          <div className="grow">
            <label>Who does it</label>
            <div className="seg">
              <button type="button" className={form.mode === "single" ? "on" : ""} onClick={() => set({ mode: "single" })}>Single agent</button>
              <button type="button" className={form.mode === "multi" ? "on" : ""} onClick={() => set({ mode: "multi" })}>Master + helpers (multi-agent)</button>
              <button type="button" className={form.mode === "cross" ? "on" : ""} onClick={() => set({ mode: "cross" })}>Cross (several models)</button>
            </div>
            <div className="note">
              {form.mode === "single" ? "One agent works through the whole task with its tools."
                : form.mode === "cross" ? "Every model in the Cross panel does the task on its own, they review each other, and one checked result is written. Choose the models on the Cross page."
                : "The master splits the job into parts and helpers work on them at the same time. In Cross mode they share findings, take over what another could not do, review each other, and the master writes the conclusion."}
            </div>
            {form.mode === "multi" && teams.length > 0 && (
              <>
                <label>Line-up</label>
                <select value={form.teamId} onChange={(e) => set({ teamId: e.target.value })}>
                  <option value="">Pick a master and helpers below</option>
                  {teams.map((t) => <option key={t.id} value={t.id}>Saved team: {t.name}</option>)}
                </select>
              </>
            )}
            {!(form.mode === "multi" && form.teamId) && (
              <>
                <label>{form.mode === "multi" ? "Master agent" : "Agent"}</label>
                <select value={form.agentId} onChange={(e) => set({ agentId: e.target.value, helpers: null })}>
                  {agents.length === 0 && <option value="">No agents yet</option>}
                  {agents.map((a) => <option key={a.id} value={a.id}>{a.name}{a.model ? ` · ${a.model}` : ""}</option>)}
                </select>
              </>
            )}
            {form.mode === "multi" && !form.teamId && (
              <>
                <label>Helpers</label>
                {others.length === 0 && <div className="note">Create more agents to use as helpers.</div>}
                {others.map((a) => (
                  <label key={a.id} className="check" style={{ margin: 0 }}>
                    <input type="checkbox" checked={helperIds.includes(a.id)}
                      onChange={() => set({ helpers: helperIds.includes(a.id) ? helperIds.filter((h) => h !== a.id) : [...helperIds, a.id] })} />
                    <div><b>{a.name}</b><span>{a.description || "No description"} · {a.model || "no model"}</span></div>
                  </label>
                ))}
              </>
            )}
            {form.mode === "single" && (
              <div className="row top">
                <div className="grow"><label>Model for this task (optional)</label>
                  <select value={form.providerId} onChange={(e) => set({ providerId: e.target.value, model: "" })}>
                    <option value="">Agent's own model</option>
                    {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                  </select></div>
                {form.providerId && <div className="grow"><label>Model id</label>
                  <input list="task-models" value={form.model} onChange={(e) => set({ model: e.target.value })} placeholder="Pick or type" />
                  <datalist id="task-models">{models.map((m) => <option key={m} value={m} />)}</datalist></div>}
              </div>
            )}
          </div>
          <div className="grow">
            <label>Skills to follow ({form.skills.length} selected)</label>
            <input placeholder="Search skills" value={skillQuery} onChange={(e) => setSkillQuery(e.target.value)} />
            <div style={{ maxHeight: 210, overflow: "auto", marginTop: 6 }}>
              {shownSkills.map((s) => (
                <label key={s.path} className="check" style={{ margin: 0 }}>
                  <input type="checkbox" checked={form.skills.includes(s.name)}
                    onChange={() => set({ skills: form.skills.includes(s.name) ? form.skills.filter((x) => x !== s.name) : [...form.skills, s.name] })} />
                  <div><b>{s.name}</b><span>{s.description.slice(0, 90)}</span></div>
                </label>
              ))}
            </div>
          </div>
        </div>
        {servers.length > 0 && (
          <div style={{ marginTop: 10 }}>
            <label>MCP servers it may use</label>
            <div className="row" style={{ flexWrap: "wrap" }}>
              {servers.map((t) => {
                const active = form.mcp ?? servers.filter((x) => x.all_agents).map((x) => x.mcp!);
                return (
                  <button type="button" key={t.name} className={`toggle${active.includes(t.mcp!) ? " on" : ""}`} title={t.tools.join(", ")}
                    onClick={() => set({ mcp: active.includes(t.mcp!) ? active.filter((m) => m !== t.mcp) : [...active, t.mcp!] })}>
                    {t.mcp} · {t.tools.length} tools
                  </button>
                );
              })}
            </div>
          </div>
        )}
        <div className="reportpick">
          <label>Report format</label>
          <div className="seg">
            {REPORT_TEMPLATES.map(([k, label, hint]) => (
              <button type="button" key={k} title={hint} className={form.reportTemplate === k ? "on" : ""} onClick={() => set({ reportTemplate: k })}>{label}</button>
            ))}
          </div>
          <div className="note">{REPORT_TEMPLATES.find(([k]) => k === form.reportTemplate)?.[2]}</div>
          <label className="check" style={{ marginTop: 6 }}>
            <input type="checkbox" checked={form.autoReport} onChange={(e) => set({ autoReport: e.target.checked })} />
            <div><b>Write the reports automatically</b>
              <span>The agent records each finding with its PoC and screenshots while it hunts. When the task ends, every finding still
                missing them is re-checked and written up, and the full report (Markdown, printable PDF page, ZIP) is saved with the task&apos;s files.</span></div>
          </label>
        </div>
        <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
          <button disabled={sending || !form.description.trim() || !(form.agentId || (form.mode === "multi" && form.teamId))}>{sending ? "Starting…" : "Start task"}</button>
        </div>
      </form>
        </>
      )}
    </>
  );
}
