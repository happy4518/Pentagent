"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api, when, type Agent, type CrossRun, type Knowledge, type PanelModel, type Provider, type Run, type Team } from "@/lib/api";

const MODEL_STAGES = [
  ["1 · Every model answers", "Each model in the panel works on the request on its own, with the agent's tools, at the same time."],
  ["2 · They review each other", "Each model reads all the answers, says whether they agree, names the best one and lists errors."],
  ["3 · One final answer", "The best-rated model writes the answer from everything, and says how the models compared."],
];

const STAGES = [
  ["1 · Shared board", "Everything each member finds or makes is posted where the whole team can read it."],
  ["2 · Hand-off", "If a member reports it could not do a task, another member takes it over with the first one's notes and tries a different route."],
  ["3 · Cross-review", "Each member reads what the others reported and agrees or raises corrections."],
  ["4 · Conclusion", "The lead weighs the reports and the reviews, and says where members disagreed and what could not be done."],
  ["5 · Learning", "The team keeps a few short lessons. Members get them at the start of the next run."],
];

export default function CrossPage() {
  const [teams, setTeams] = useState<Team[]>([]);
  const [items, setItems] = useState<Knowledge[]>([]);
  const [text, setText] = useState("");
  const [teamId, setTeamId] = useState("");
  const [error, setError] = useState("");
  const router = useRouter();
  const [panel, setPanel] = useState<PanelModel[]>([]);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [runs, setRuns] = useState<CrossRun[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [pick, setPick] = useState({ providerId: "", model: "" });
  const [ask, setAsk] = useState({ agentId: "", text: "" });
  const [sending, setSending] = useState(false);
  const active = panel.filter((m) => m.on).length;

  useEffect(() => {
    api<PanelModel[]>("/api/cross/panel").then(setPanel).catch((e) => setError(e.message));
    api<Provider[]>("/api/providers").then(setProviders).catch(() => {});
    api<Agent[]>("/api/agents").then((a) => { setAgents(a); setAsk((x) => ({ ...x, agentId: x.agentId || a[0]?.id || "" })); }).catch(() => {});
    api<CrossRun[]>("/api/cross/runs").then(setRuns).catch(() => {});
  }, []);
  useEffect(() => {
    setModels([]);
    if (!pick.providerId) return;
    let stale = false;
    api<{ models: string[] }>(`/api/providers/${pick.providerId}/models`).then((r) => { if (!stale) setModels(r.models); }).catch(() => {});
    return () => { stale = true; };
  }, [pick.providerId]);

  const savePanel = (next: { provider_id: string; model: string; on: boolean }[]) => {
    setError("");
    return api<PanelModel[]>("/api/cross/panel", "PUT", { models: next }).then((p) => { setPanel(p); return true; }).catch((e) => { setError(e.message); return false; });
  };
  const pickIsProgram = ["claude-code", "claude-code-windows", "codex", "gemini-cli"].includes(providers.find((p) => p.id === pick.providerId)?.kind ?? "");
  const pickTaken = panel.some((m) => m.provider_id === pick.providerId && m.model === pick.model.trim());
  const pickBlocked = !pick.providerId || (!pickIsProgram && !pick.model.trim()) || pickTaken || panel.length >= 6;
  async function askPanel(e: React.FormEvent) {
    e.preventDefault();
    if (sending) return;
    setError("");
    setSending(true);
    try {
      const run = await api<Run>("/api/runs", "POST", { agent_id: ask.agentId, input: ask.text, cross: true });
      router.push(run.conversation_id ? `/chat?c=${run.conversation_id}` : "/chat");
    } catch (err) { setError((err as Error).message); setSending(false); }
  }

  const load = useCallback(() => {
    api<Team[]>("/api/teams").then(setTeams).catch((e) => setError(e.message));
    api<Knowledge[]>("/api/knowledge").then(setItems).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function toggle(t: Team) {
    try { await api(`/api/teams/${t.id}`, "PATCH", { cross: !t.cross }); load(); } catch (e) { setError((e as Error).message); }
  }
  async function add(e: React.FormEvent) {
    e.preventDefault();
    try { await api("/api/knowledge", "POST", { text, team_id: teamId || null }); setText(""); load(); } catch (err) { setError((err as Error).message); }
  }
  async function remove(k: Knowledge) {
    try { await api(`/api/knowledge/${k.id}`, "DELETE"); load(); } catch (e) { setError((e as Error).message); }
  }

  const groups: [string, string | null][] = [["Shared by every team", null], ...teams.map((t) => [t.name, t.id] as [string, string])];

  return (
    <>
      <h1>Cross</h1>
      <p className="sub">Several models reason about the same thing, check each other, and reach one conclusion. Use it when an answer failed, looks wrong, or matters enough to verify.</p>
      {error && <div className="err">{error}</div>}

      <div className="fam" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))" }}>
        {MODEL_STAGES.map(([title, body]) => (
          <div key={title} className="card"><div className="name">{title}</div><div style={{ color: "var(--dim)", marginTop: 6 }}>{body}</div></div>
        ))}
      </div>

      <h2>Model panel · {active} of {panel.length} switched on</h2>
      <div className="panel scrollx">
        {panel.length > 0 && (
          <table className="wide">
            <thead><tr><th>Model</th><th>Provider</th><th>Model id</th><th>Takes part</th><th /></tr></thead>
            <tbody>
              {panel.map((m, i) => (
                <tr key={m.provider_id + m.model}>
                  <td><b>{m.label}</b></td>
                  <td>{m.provider_name}</td>
                  <td style={{ color: "var(--dim)" }}>{m.model || "program default"}</td>
                  <td><button className={`toggle${m.on ? " on" : ""}`} onClick={() => savePanel(panel.map((x, j) => (j === i ? { ...x, on: !x.on } : x)))}>{m.on ? "On" : "Off"}</button></td>
                  <td style={{ textAlign: "right" }}><button className="danger small" onClick={() => savePanel(panel.filter((_, j) => j !== i))}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="row top" style={{ marginTop: 10 }}>
          <div style={{ width: 220 }}><label>Add a model from</label>
            <select value={pick.providerId} onChange={(e) => setPick({ providerId: e.target.value, model: "" })}>
              <option value="">Choose a provider…</option>
              {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select></div>
          <div className="grow"><label>Model id{models.length ? ` (${models.length} available)` : ""}</label>
            <input list="cross-models" value={pick.model} placeholder="Pick or type. Leave empty for a coding program's default." onChange={(e) => setPick({ ...pick, model: e.target.value })} />
            <datalist id="cross-models">{models.map((m) => <option key={m} value={m} />)}</datalist></div>
          <div style={{ alignSelf: "flex-end" }}><button disabled={pickBlocked}
            onClick={async () => { if (await savePanel([...panel, { provider_id: pick.providerId, model: pick.model.trim(), on: true }])) setPick({ providerId: "", model: "" }); }}>Add</button></div>
        </div>
        {pick.providerId && pickTaken && <div className="note" style={{ color: "var(--warn)" }}>That model is already in the panel.</div>}
        {pick.providerId && !pickTaken && !pickIsProgram && !pick.model.trim() && <div className="note">Pick or type a model id to add it.</div>}
        {panel.length >= 6 && <div className="note">The panel is full: six models is the most that can take part.</div>}
        <p className="note" style={{ marginTop: 8 }}>Different model families catch each other's mistakes best. Two to four models is a good size: every extra model adds its own answer and a review. Up to six can take part.</p>
      </div>

      <h2>Ask the panel</h2>
      <form className="panel" onSubmit={askPanel}>
        <div className="row top">
          <div style={{ width: 220 }}><label>Agent (its instructions and tools)</label>
            <select value={ask.agentId} onChange={(e) => setAsk({ ...ask, agentId: e.target.value })}>
              {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select></div>
          <div className="grow"><label>Question or task</label>
            <input value={ask.text} placeholder="Opens as a chat where you can watch each model's answer" onChange={(e) => setAsk({ ...ask, text: e.target.value })} /></div>
          <div style={{ alignSelf: "flex-end" }}><button disabled={sending || !ask.agentId || !ask.text.trim() || active < 2}>{sending ? "Starting…" : "Ask"}</button></div>
        </div>
        {active < 2 && <div className="note">Switch on at least two models first.</div>}
        <p className="note" style={{ marginTop: 8 }}>In any chat you can also switch Cross on for your messages, or press "Cross-check this" under an answer that failed or looks wrong.</p>
      </form>

      {runs.length > 0 && (
        <>
          <h2>Recent Cross runs</h2>
          <div className="panel scrollx">
            <table>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id} style={{ cursor: r.conversation_id ? "pointer" : undefined }} tabIndex={r.conversation_id ? 0 : undefined}
                    onClick={() => { if (r.conversation_id) router.push(`/chat?c=${r.conversation_id}`); }}
                    onKeyDown={(e) => { if (e.key === "Enter" && r.conversation_id) router.push(`/chat?c=${r.conversation_id}`); }}>
                    <td style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.input}</td>
                    <td style={{ color: "var(--dim)" }}>{r.models.join(", ")}</td>
                    <td><span className={`tag ${r.status === "completed" ? "ok" : r.status === "failed" ? "bad" : "run"}`}>{r.status}</span></td>
                    <td style={{ whiteSpace: "nowrap", color: "var(--dim)" }}>{when(r.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      <h2>Cross inside teams</h2>
      <p className="sub">Teams of different agents use the same idea on split-up work.</p>
      <div className="fam" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))" }}>
        {STAGES.map(([title, body]) => (
          <div key={title} className="card"><div className="name">{title}</div><div style={{ color: "var(--dim)", marginTop: 6 }}>{body}</div></div>
        ))}
      </div>

      <h2>Teams</h2>
      {teams.length === 0 && <p className="sub">No teams yet. <Link href="/teams" style={{ color: "var(--accent2)" }}>Create a team</Link> or start a multi-agent task.</p>}
      {teams.length > 0 && (
        <div className="panel">
          <table>
            <thead><tr><th>Team</th><th>Members</th><th>Lessons kept</th><th>Cross mode</th></tr></thead>
            <tbody>
              {teams.map((t) => (
                <tr key={t.id}>
                  <td><b>{t.name}</b></td>
                  <td>{t.member_agent_ids.length}</td>
                  <td>{items.filter((k) => k.team_id === t.id).length}</td>
                  <td><button className={`toggle${t.cross ? " on" : ""}`} onClick={() => toggle(t)}>{t.cross ? "On" : "Off"}</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="note" style={{ marginTop: 8 }}>With Cross mode off, members work separately and the lead only merges their results. Cross mode adds a review step per member, so it uses more tokens.</p>
        </div>
      )}

      <h2>What the teams have learned</h2>
      <form className="panel row top" onSubmit={add}>
        <div className="grow" style={{ flex: 3 }}><label>Teach a lesson yourself</label>
          <input value={text} placeholder="e.g. The pricing page needs a browser; plain page reading returns an empty shell." onChange={(e) => setText(e.target.value)} /></div>
        <div className="grow"><label>For</label>
          <select value={teamId} onChange={(e) => setTeamId(e.target.value)}>
            <option value="">Every team</option>
            {teams.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select></div>
        <div style={{ alignSelf: "flex-end" }}><button disabled={text.trim().length < 3}>Add</button></div>
      </form>
      {items.length === 0 && <p className="sub">Nothing yet. Lessons appear here after a team finishes a Cross run.</p>}
      {groups.map(([label, id]) => {
        const rows = items.filter((k) => k.team_id === id);
        if (!rows.length) return null;
        return (
          <div key={label} className="panel">
            <b>{label}</b>
            <table>
              <tbody>
                {rows.map((k) => (
                  <tr key={k.id}>
                    <td>{k.text}</td>
                    <td style={{ whiteSpace: "nowrap", color: "var(--dim)" }}>{k.source_run_id ? "learned" : "added by you"} · {when(k.created_at)}</td>
                    <td style={{ textAlign: "right" }}><button className="danger small" onClick={() => remove(k)}>Forget</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      })}
    </>
  );
}
