"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { api, type Agent, type AgentTemplate, type Provider } from "@/lib/api";

const OTHER = "Other";
// Preferred order for the group selector; any group not listed falls to the end, "Other" last.
const GROUP_ORDER = [
  "Apex Bug Hunter (single agent)",
  "Bug Hunting (Core)", "Bug Hunting V2 (squad)", "Bug Hunting V2 (per-skill)", "Utility",
];

export default function AgentsPage() {
  const router = useRouter();
  const [agents, setAgents] = useState<Agent[] | null>(null);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [name, setName] = useState("");
  const [templates, setTemplates] = useState<AgentTemplate[]>([]);
  const [template, setTemplate] = useState("general");
  const [error, setError] = useState("");
  const [creating, setCreating] = useState(false);
  const [group, setGroup] = useState<string>("All");
  const [q, setQ] = useState("");
  // Bulk "set the same model for every agent in this group" controls.
  const [bulkProvider, setBulkProvider] = useState<string>("");
  const [bulkModel, setBulkModel] = useState<string>("");
  const [bulkModels, setBulkModels] = useState<string[]>([]);
  const [bulkTyping, setBulkTyping] = useState(false);
  const [applying, setApplying] = useState(false);
  const [bulkMsg, setBulkMsg] = useState("");
  useEffect(() => { const g = new URLSearchParams(window.location.search).get("group"); if (g) setGroup(g); }, []);

  function pickGroup(g: string) {
    setGroup(g);
    const url = new URL(window.location.href);
    if (g === "All") url.searchParams.delete("group"); else url.searchParams.set("group", g);
    router.replace(url.pathname + url.search);
  }

  useEffect(() => {
    Promise.all([api<Agent[]>("/api/agents"), api<Provider[]>("/api/providers")])
      .then(([a, p]) => { setAgents(a); setProviders(p); })
      .catch((e) => setError(e.message));
    api<AgentTemplate[]>("/api/agent-templates").then(setTemplates).catch(() => {});
  }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (creating) return;
    setCreating(true);
    setError("");
    try {
      const t = templates.find((x) => x.key === template);
      // Start on the model the newest working agent uses, so a new agent can run straight away.
      const like = [...(agents ?? [])].sort((x, y) => y.updated_at - x.updated_at).find((x) => x.model && providers.some((p) => p.id === x.provider_id));
      const a = await api<Agent>("/api/agents", "POST", {
        name: name.trim(), provider_id: like?.provider_id ?? providers[0]?.id ?? null, model: like?.model ?? "",
        ...(t ? { description: t.description, system_prompt: t.system_prompt, toolsets: t.toolsets, max_iterations: t.max_iterations } : {}),
      });
      router.push(`/agents/${a.id}`);
    } catch (err) {
      setError((err as Error).message);
      setCreating(false);
    }
  }

  // Load the chosen provider's model list for the bulk picker; typing an id by hand still works.
  useEffect(() => {
    setBulkModels([]); setBulkTyping(false);
    if (!bulkProvider) return;
    let stale = false;
    api<{ models: string[] }>(`/api/providers/${bulkProvider}/models`)
      .then((r) => { if (!stale) setBulkModels(r.models); })
      .catch(() => {});
    return () => { stale = true; };
  }, [bulkProvider]);

  const providerName = (id: string | null) => providers.find((p) => p.id === id)?.name;

  // Every agent in the selected group, regardless of the search box, so bulk apply covers the whole tier.
  const groupAgents = useMemo(
    () => group === "All" ? [] : (agents ?? []).filter((a) => ((a.group || "").trim() || OTHER) === group),
    [agents, group]);

  async function applyModelToGroup() {
    // Require a model too: applying with an empty model would overwrite every agent in the group to model "" and
    // break them (same hazard the single-agent editor warns about).
    if (applying || !bulkProvider || !bulkModel.trim() || groupAgents.length === 0) return;
    setApplying(true);
    setBulkMsg("");
    try {
      const body = { provider_id: bulkProvider, model: bulkModel };
      const updated = await Promise.all(groupAgents.map((a) => api<Agent>(`/api/agents/${a.id}`, "PATCH", body)));
      const byId = new Map(updated.map((a) => [a.id, a]));
      setAgents((prev) => (prev ?? []).map((a) => byId.get(a.id) ?? a));
      setBulkMsg(`Updated ${updated.length} agent${updated.length === 1 ? "" : "s"} in “${group}”.`);
    } catch (err) {
      setBulkMsg((err as Error).message);
    } finally {
      setApplying(false);
    }
  }

  const groups = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of agents ?? []) {
      const g = (a.group || "").trim() || OTHER;
      counts.set(g, (counts.get(g) || 0) + 1);
    }
    const names = [...counts.keys()].sort((x, y) => {
      if (x === OTHER) return 1; if (y === OTHER) return -1;
      const ix = GROUP_ORDER.indexOf(x), iy = GROUP_ORDER.indexOf(y);
      if (ix !== -1 || iy !== -1) return (ix === -1 ? 99 : ix) - (iy === -1 ? 99 : iy);
      return x.localeCompare(y);
    });
    return { counts, names };
  }, [agents]);

  const shown = useMemo(() => {
    let list = agents ?? [];
    if (group !== "All") list = list.filter((a) => ((a.group || "").trim() || OTHER) === group);
    const term = q.trim().toLowerCase();
    if (term) list = list.filter((a) => a.name.toLowerCase().includes(term) || (a.description || "").toLowerCase().includes(term));
    return list;
  }, [agents, group, q]);

  return (
    <>
      <div className="head">
        <div>
          <h1>Agents</h1>
          <p className="sub">Each agent has its own model, instructions and tools. Open one to edit it or chat with it.</p>
        </div>
        <form className="row" onSubmit={create}>
          <select value={template} onChange={(e) => setTemplate(e.target.value)} style={{ width: 170 }}
            title={templates.find((x) => x.key === template)?.summary}>
            {templates.map((t) => <option key={t.key} value={t.key}>{t.label}</option>)}
          </select>
          <input placeholder="New agent name" value={name} onChange={(e) => setName(e.target.value)} style={{ width: 220 }} />
          <button disabled={!name.trim() || creating}>{creating ? "Creating…" : "Create agent"}</button>
        </form>
      </div>
      {templates.find((x) => x.key === template) && <p className="note" style={{ textAlign: "right", marginTop: -4 }}>
        {templates.find((x) => x.key === template)!.label}: {templates.find((x) => x.key === template)!.summary}</p>}
      {error && <div className="err">{error}</div>}
      {agents && providers.length === 0 && (
        <div className="panel">No model provider is set up yet. <Link href="/providers" style={{ color: "var(--accent2)" }}>Add one under Models</Link> so agents have a model to run on.</div>
      )}
      {agents?.length === 0 && <p className="sub">No agents yet. Name one above to create it.</p>}
      {agents && agents.length > 0 && (
        <div className="groupbar">
          <button className={`gchip ${group === "All" ? "on" : ""}`} onClick={() => pickGroup("All")}>
            All <span className="gn">{agents.length}</span>
          </button>
          {groups.names.map((g) => (
            <button key={g} className={`gchip ${group === g ? "on" : ""}`} onClick={() => pickGroup(g)}>
              {g} <span className="gn">{groups.counts.get(g)}</span>
            </button>
          ))}
          <input className="gsearch" placeholder="Search agents…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
      )}
      {group !== "All" && groupAgents.length > 0 && providers.length > 0 && (
        <div className="panel">
          <div className="row" style={{ flexWrap: "wrap" }}>
            <strong>Set model for all {groupAgents.length} agent{groupAgents.length === 1 ? "" : "s"} in “{group}”</strong>
            <select value={bulkProvider} onChange={(e) => { setBulkProvider(e.target.value); setBulkModel(""); }} style={{ width: 180 }}>
              <option value="">Provider…</option>
              {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            {bulkModels.length > 0 && !bulkTyping && !(bulkModel && !bulkModels.includes(bulkModel)) ? (
              <select value={bulkModel} onChange={(e) => { if (e.target.value === "__custom__") setBulkTyping(true); else setBulkModel(e.target.value); }} style={{ width: 220 }}>
                <option value="">Select a model…</option>
                {bulkModels.map((m) => <option key={m} value={m}>{m}</option>)}
                <option value="__custom__">Type a model id…</option>
              </select>
            ) : (
              <input value={bulkModel} placeholder="Model id" onChange={(e) => setBulkModel(e.target.value)} disabled={!bulkProvider} style={{ width: 220 }} />
            )}
            <button onClick={applyModelToGroup} disabled={applying || !bulkProvider || !bulkModel.trim()}>
              {applying ? "Applying…" : "Apply to group"}
            </button>
          </div>
          <p className="note" style={{ marginTop: 8 }}>
            This overwrites the provider and model on every agent in this tier. Other settings stay as they are.
            {bulkMsg && <> {bulkMsg}</>}
          </p>
        </div>
      )}
      <div className="cards">
        {shown.map((a) => (
          <Link key={a.id} href={`/agents/${a.id}`} className="card">
            <div className="name">{a.name}</div>
            <div className="desc">{a.description || "No description"}</div>
            {a.model ? <span className="tag clip" title={`${providerName(a.provider_id) ?? "provider removed"} / ${a.model}`}>{providerName(a.provider_id) ?? "provider removed"} / {a.model}</span>
              : providers.find((p) => p.id === a.provider_id && ["claude-code", "claude-code-windows", "codex", "gemini-cli"].includes(p.kind)) ? <span className="tag">{providerName(a.provider_id)}</span>
              : <span className="tag warn">no model yet</span>}
            {a.group ? <span className="tag soft">{a.group}</span> : null}
            <span className="tag">{a.toolsets.length} toolset{a.toolsets.length === 1 ? "" : "s"}</span>
            <span className="tag">v{a.version}</span>
          </Link>
        ))}
        {shown.length === 0 && <p className="sub">No agents match. Try another group or clear the search.</p>}
      </div>
    </>
  );
}
