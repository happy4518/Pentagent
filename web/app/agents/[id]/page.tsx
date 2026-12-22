"use client";

import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import Chat from "@/components/Chat";
import ConfirmButton from "@/components/ConfirmButton";
import { api, when, TOOL_INFO, toolLabel, type Agent, type AgentVersion, type Provider, type Toolset } from "@/lib/api";

const FIELDS = ["name", "description", "system_prompt", "provider_id", "model", "toolsets", "max_iterations", "reasoning_effort"] as const;

export default function AgentPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [saved, setSaved] = useState<Agent | null>(null);
  const [draft, setDraft] = useState<Agent | null>(null);
  const [providers, setProviders] = useState<Provider[]>([]);
  const [toolsets, setToolsets] = useState<Toolset[]>([]);
  const [models, setModels] = useState<string[]>([]);
  const [modelsNote, setModelsNote] = useState("");
  const [typingModel, setTypingModel] = useState(false);
  const [versions, setVersions] = useState<AgentVersion[]>([]);
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const loadVersions = useCallback(() => api<AgentVersion[]>(`/api/agents/${id}/versions`).then(setVersions).catch(() => {}), [id]);

  useEffect(() => {
    Promise.all([api<Agent>(`/api/agents/${id}`), api<Provider[]>("/api/providers"), api<Toolset[]>("/api/toolsets")])
      .then(([a, p, t]) => { setSaved(a); setDraft(a); setProviders(p); setToolsets(t); })
      .catch((e) => setError(e.message));
    loadVersions();
  }, [id, loadVersions]);

  // The model list comes from the selected provider; typing a model id by hand always works too.
  const providerId = draft?.provider_id;
  useEffect(() => {
    setModels([]);
    setModelsNote("");
    setTypingModel(false);
    if (!providerId) return;
    let stale = false;
    api<{ models: string[] }>(`/api/providers/${providerId}/models`)
      .then((r) => { if (!stale) setModels(r.models); })
      .catch((e) => { if (!stale) setModelsNote(`${e.message}. You can still type a model id.`); });
    return () => { stale = true; };
  }, [providerId]);

  const [chatHidden, setChatHidden] = useState(false);
  const dirty = Boolean(draft && saved && FIELDS.some((f) => JSON.stringify(draft[f]) !== JSON.stringify(saved[f])));
  // Only the browser's own guard on a full tab close/reload — no in-app popups when you click around (the unsaved
  // state is shown on the Save button instead).
  useEffect(() => {
    if (!dirty) return;
    const onUnload = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ""; };
    window.addEventListener("beforeunload", onUnload);
    return () => window.removeEventListener("beforeunload", onUnload);
  }, [dirty]);

  if (!draft || !saved) return <>{error ? <div className="err">{error}</div> : <p className="sub">Loading…</p>}</>;

  const set = <K extends keyof Agent>(k: K, v: Agent[K]) => setDraft({ ...draft, [k]: v });
  const provider = providers.find((p) => p.id === draft.provider_id);
  const isCli = ["claude-code", "claude-code-windows", "codex", "gemini-cli"].includes(provider?.kind ?? "");
  const stepsOk = draft.max_iterations >= 1 && draft.max_iterations <= 1000;

  async function save() {
    if (!draft) return;
    setSaving(true);
    setError("");
    try {
      const body = Object.fromEntries(FIELDS.map((f) => [f, draft[f]]));
      const a = await api<Agent>(`/api/agents/${id}`, "PATCH", body);
      setSaved(a); setDraft(a); loadVersions();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function restore(version: number) {
    if (saving) return;
    setSaving(true);
    try {
      const a = await api<Agent>(`/api/agents/${id}/versions/${version}/restore`, "POST");
      setSaved(a); setDraft(a); loadVersions();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove() {
    try {
      await api(`/api/agents/${id}`, "DELETE");
      router.push("/agents");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const toggle = (name: string) =>
    set("toolsets", draft.toolsets.includes(name) ? draft.toolsets.filter((t) => t !== name) : [...draft.toolsets, name]);

  return (
    <div className={`split${chatHidden ? " chathidden" : ""}`} style={{ margin: "-24px -28px" }}>
      <div className="edit">
        <div className="head">
          <div><h1>{saved.name}</h1><p className="sub">Version {saved.version} · saved {when(saved.updated_at)}</p></div>
          <div className="row">
            <button className="ghost" onClick={() => setChatHidden((h) => !h)} title={chatHidden ? "Show the try-it chat" : "Hide the try-it chat"}>{chatHidden ? "Show chat ‹" : "Hide chat ›"}</button>
            <ConfirmButton onConfirm={remove} className="danger" confirmLabel="Delete agent?" title="Delete this agent (its past chats stay, but it can no longer run)">Delete</ConfirmButton>
            <button onClick={save} disabled={!dirty || saving || !draft.name.trim() || !stepsOk}>{saving ? "Saving…" : dirty ? "Save changes" : "Saved"}</button>
          </div>
        </div>
        {error && <div className="err">{error}</div>}

        <div className="row top">
          <div className="grow"><label>Name</label><input value={draft.name} onChange={(e) => set("name", e.target.value)} /></div>
          <div className="grow"><label>Description (teams use this to decide what to hand this agent)</label>
            <input value={draft.description} onChange={(e) => set("description", e.target.value)} /></div>
        </div>

        <h2>Model</h2>
        <div className="row top">
          <div className="grow">
            <label>Provider</label>
            <select value={draft.provider_id ?? ""} onChange={(e) => {
              const pid = e.target.value || null;
              const prov = providers.find((x) => x.id === pid);
              const def = (prov?.options?.model as string | undefined) || "";
              setDraft((d) => d ? { ...d, provider_id: pid, model: (!d.model.trim() && def) ? def : d.model } : d);
            }}>
              <option value="">Select a provider…</option>
              {providers.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.kind})</option>)}
            </select>
          </div>
          <div className="grow">
            <label>Model</label>
            {models.length > 0 && (
              <select
                value={typingModel || (draft.model && !models.includes(draft.model)) ? "__custom__" : draft.model}
                onChange={(e) => {
                  if (e.target.value === "__custom__") { setTypingModel(true); }
                  else { setTypingModel(false); set("model", e.target.value); }
                }}
              >
                <option value="">Select a model…</option>
                {models.map((m) => <option key={m} value={m}>{m}</option>)}
                <option value="__custom__">Type a model id…</option>
              </select>
            )}
            {(models.length === 0 || typingModel || (draft.model && !models.includes(draft.model))) && (
              <input value={draft.model} placeholder="Type a model id (optional for coding programs)"
                     onChange={(e) => set("model", e.target.value)} />
            )}
            {modelsNote && <div className="note">{modelsNote}</div>}
            {!modelsNote && models.length > 0 && <div className="note">{models.length} models available from this provider. Choose one, or “Type a model id” for anything else.</div>}
            {!draft.provider_id && <div className="note" style={{ color: "var(--warn)" }}>Choose a provider and a model: this agent cannot run without one.</div>}
            {draft.provider_id && !draft.model.trim() && !isCli && <div className="note" style={{ color: "var(--warn)" }}>Pick a model: this agent cannot run without one.</div>}
          </div>
        </div>
        <div className="row top">
          <div className="grow">
            <label>Reasoning effort (models that support it)</label>
            <select value={draft.reasoning_effort ?? ""} onChange={(e) => set("reasoning_effort", e.target.value || null)}>
              <option value="">Model default</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
            </select>
          </div>
          <div className="grow">
            <label>Maximum steps per run</label>
            <input type="number" min={1} max={1000} value={draft.max_iterations || ""} onChange={(e) => set("max_iterations", Math.max(0, Math.floor(Number(e.target.value) || 0)))} />
            {!stepsOk && <div className="note" style={{ color: "var(--warn)" }}>Between 1 and 1000.</div>}
          </div>
        </div>

        <h2>Instructions</h2>
        <textarea value={draft.system_prompt} placeholder="What this agent is for and how it should work." onChange={(e) => set("system_prompt", e.target.value)} />
        <PromptPreview id={id} />

        <h2>Tools</h2>
        <div className="toolgrid">
          {toolsets.filter((t) => !t.mcp).map((t) => (
            <label key={t.name} className="check" style={{ margin: 0 }} title={t.tools.join(", ")}>
              <input type="checkbox" checked={draft.toolsets.includes(t.name)} onChange={() => toggle(t.name)} />
              <div><b>{toolLabel(t.name)}</b><span className="clamp">{TOOL_INFO[t.name]?.can ?? t.description}</span></div>
            </label>
          ))}
        </div>

        <h2>MCP servers</h2>
        <div className="toolgrid">
          {toolsets.filter((t) => t.mcp).map((t) => (
            <label key={t.name} className="check" style={{ margin: 0 }} title={t.tools.join(", ")}>
              <input type="checkbox" disabled={t.all_agents} checked={t.all_agents || draft.toolsets.includes(t.name)} onChange={() => toggle(t.name)} />
              <div><b>{t.mcp}</b><span>{t.tools.length} tools{t.all_agents ? " · on for every agent" : ""}</span></div>
            </label>
          ))}
        </div>
        {toolsets.every((t) => !t.mcp) && <div className="note">No MCP servers are connected. Add one on the MCP page.</div>}
        <div className="note">Terminal and file tools currently run on this machine, in a folder kept per chat.</div>

        <h2>Version history</h2>
        <div className="scrollx"><table>
          <tbody>
            {versions.map((v) => (
              <tr key={v.id}>
                <td>v{v.version}</td><td>{when(v.created_at)}</td><td>{v.snapshot.model || "no model"}</td>
                <td style={{ textAlign: "right" }}>
                  {v.version === saved.version ? <span className="tag ok">current</span>
                    : <button className="ghost small" disabled={saving} onClick={() => restore(v.version)}>Restore</button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table></div>
      </div>
      <div className="chatcol">
        {/* key on the agent id: App Router reuses this page across /agents/A → /agents/B, and without a remount Chat
            would keep agent A's turns and local conversationId and post B's messages into A's conversation. */}
        <Chat key={id} title={`Chat with ${saved.name}`} agentId={id} controls
          hint={dirty ? "You have unsaved changes. Messages use the last saved version." : "Try the agent here. Every message uses the last saved version."} />
      </div>
    </div>
  );
}

type Preview = {
  arsenal_dir: string;
  skills: { name: string; found: boolean; path?: string; techniques?: number }[];
  base_prompt: string; injected_additions: string; effective_prompt: string;
  coverage: { total: number } | null; note: string;
};

// Shows the EFFECTIVE run-time prompt = the stored Instructions above + the skill text and technique checklist
// the runtime injects per run (from the arsenal on disk). Lets you verify the skill wiring instead of taking it on trust.
function PromptPreview({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<Preview | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState("");
  async function toggle() {
    const next = !open;
    setOpen(next);
    if (next && !data) {
      setLoading(true); setErr("");
      try { setData(await api<Preview>(`/api/agents/${id}/prompt-preview`)); }
      catch (e) { setErr((e as Error).message); }
      finally { setLoading(false); }
    }
  }
  return (
    <div className="preview">
      <button type="button" className="btn ghost small" onClick={toggle}>
        {open ? "Hide" : "Show"} run-time prompt — skills are injected here, not stored above
      </button>
      {open && (
        <div className="previewbody">
          {loading && <p className="sub">Assembling…</p>}
          {err && <div className="err">{err}</div>}
          {data && (<>
            <div className="note">{data.note}</div>
            {data.skills.length === 0
              ? <div className="note">No skills are mapped to this agent, so nothing is injected.</div>
              : <ul className="skilllist">{data.skills.map((s) => (
                  <li key={s.name}>{s.found
                    ? <>Injected from <code>{data.arsenal_dir}</code>: <b>{s.name}</b> — <b>{s.techniques}</b> techniques <span className="dim2">({s.path})</span></>
                    : <>⚠ <b>{s.name}</b> not found under {data.arsenal_dir}</>}</li>
                ))}</ul>}
            <div className="note">Effective prompt = your Instructions + these injections ({data.effective_prompt.length.toLocaleString()} chars):</div>
            <pre className="promptbox">{data.effective_prompt}</pre>
          </>)}
        </div>
      )}
    </div>
  );
}
