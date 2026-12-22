"use client";

import { useCallback, useEffect, useState } from "react";
import Chat from "@/components/Chat";
import { api, type Agent, type Team } from "@/lib/api";

const EMPTY = { name: "", description: "", lead_agent_id: "", member_agent_ids: [] as string[], cross: true };

export default function TeamsPage() {
  const [teams, setTeams] = useState<Team[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selected, setSelected] = useState<string | null>(null); // team id, or "new"
  const [form, setForm] = useState(EMPTY);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => api<Team[]>("/api/teams").then(setTeams).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); api<Agent[]>("/api/agents").then(setAgents).catch(() => {}); }, [load]);

  const team = teams.find((t) => t.id === selected);
  const open = (t: Team | null) => {
    setError("");
    setSelected(t ? t.id : "new");
    setForm(t ? { name: t.name, description: t.description, lead_agent_id: t.lead_agent_id, member_agent_ids: t.member_agent_ids, cross: t.cross } : EMPTY);
  };

  async function save() {
    if (saving) return;
    setSaving(true);
    setError("");
    try {
      // The lead is not also a member, and agents that no longer exist are dropped.
      const body = { ...form, member_agent_ids: form.member_agent_ids.filter((m) => m !== form.lead_agent_id && agents.some((a) => a.id === m)) };
      const t = team ? await api<Team>(`/api/teams/${team.id}`, "PATCH", body) : await api<Team>("/api/teams", "POST", body);
      await load();
      setSelected(t.id);
      setForm({ name: t.name, description: t.description, lead_agent_id: t.lead_agent_id, member_agent_ids: t.member_agent_ids, cross: t.cross });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  const leadOk = agents.some((a) => a.id === form.lead_agent_id);

  async function remove() {
    if (!team || !confirm(`Delete team "${team.name}"?`)) return;
    try { await api(`/api/teams/${team.id}`, "DELETE"); setSelected(null); load(); } catch (e) { setError((e as Error).message); }
  }

  const toggle = (id: string) => setForm((f) => ({
    ...f, member_agent_ids: f.member_agent_ids.includes(id) ? f.member_agent_ids.filter((m) => m !== id) : [...f.member_agent_ids, id],
  }));
  const agentName = (id: string) => agents.find((a) => a.id === id)?.name ?? "deleted agent";

  return (
    <div className="split" style={{ margin: "-24px -28px" }}>
      <div className="edit">
        <div className="head">
          <div>
            <h1>Teams</h1>
            <p className="sub">A team is a lead agent plus members, each on its own model. The lead plans the work in steps: tasks that build on each other run in order and are handed the earlier results, the rest run at the same time. While they work, members can ask each other questions, post notes to the team and read what the others did. The lead reads all of it and writes the final answer.</p>
          </div>
          <button onClick={() => open(null)}>New team</button>
        </div>
        {error && <div className="err">{error}</div>}
        <div className="cards">
          {teams.map((t) => (
            <a key={t.id} className="card" role="button" tabIndex={0} style={{ cursor: "pointer", borderColor: t.id === selected ? "var(--accent)" : undefined }} onClick={() => open(t)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(t); } }}>
              <div className="name">{t.name}</div>
              <div className="desc">{t.description || "No description"}</div>
              <span className="tag">lead: {agentName(t.lead_agent_id)}</span>
              <span className="tag">{t.member_agent_ids.filter((m) => m !== t.lead_agent_id).length} member{t.member_agent_ids.filter((m) => m !== t.lead_agent_id).length === 1 ? "" : "s"}</span>
              {t.cross && <span className="tag run">cross</span>}
            </a>
          ))}
        </div>
        {teams.length === 0 && selected === null && <p className="sub">No teams yet.</p>}

        {selected && (
          <div className="panel" style={{ marginTop: 16 }}>
            <div className="row top">
              <div className="grow"><label>Name</label><input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
              <div className="grow"><label>Lead agent</label>
                <select value={leadOk ? form.lead_agent_id : ""} onChange={(e) => setForm({ ...form, lead_agent_id: e.target.value, member_agent_ids: form.member_agent_ids.filter((m) => m !== e.target.value) })}>
                  <option value="">Select…</option>
                  {agents.map((a) => <option key={a.id} value={a.id}>{a.name}{a.model ? ` (${a.model})` : ""}</option>)}
                </select></div>
            </div>
            <label>Description</label>
            <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
            <label>Members (the lead plans and concludes; members do the tasks)</label>
            <div className="toolgrid">
              {agents.filter((a) => a.id !== form.lead_agent_id).map((a) => (
                <label key={a.id} className="check" style={{ margin: 0 }}>
                  <input type="checkbox" checked={form.member_agent_ids.includes(a.id)} onChange={() => toggle(a.id)} />
                  <div><b>{a.name}</b><span>{a.description || "No description"} · {a.model || "no model"}</span></div>
                </label>
              ))}
            </div>
            {agents.length === 0 && <div className="note">Create agents first, then add them here.</div>}
            {agents.length === 1 && <div className="note">Only one agent exists, so the lead would do everything itself. Create more agents to give it members.</div>}
            {form.lead_agent_id && !leadOk && <div className="note" style={{ color: "var(--warn)" }}>This team's lead agent was deleted. Choose a new lead.</div>}
            <label className="check" style={{ marginTop: 10 }}>
              <input type="checkbox" checked={form.cross} onChange={() => setForm({ ...form, cross: !form.cross })} />
              <div><b>Cross mode</b><span>Members take over tasks another could not do and review each other's work. The lead then orders follow-up work for any gap the reviews found, and the team remembers what it learned. Uses more tokens.</span></div>
            </label>
            <div className="row" style={{ marginTop: 14, justifyContent: "flex-end" }}>
              {team && <button className="danger" onClick={remove}>Delete</button>}
              <button onClick={save} disabled={!form.name.trim() || !leadOk || saving}>{saving ? "Saving…" : team ? "Save team" : "Create team"}</button>
            </div>
          </div>
        )}
      </div>
      <div className="chatcol">
        {team ? <Chat key={team.id} title={`Run ${team.name}`} teamId={team.id} hint="Give the team a task. You will see the plan, each member's work, and the final answer." />
          : <div className="chat"><div className="log"><div className="empty">Select a team to run it.</div></div></div>}
      </div>
    </div>
  );
}
