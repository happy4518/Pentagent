"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type CliTool, type LocalServer, type Provider, type ProviderKind } from "@/lib/api";

// Inline editor for a connected provider's default model: lists the provider's models on demand,
// lets you pick one or type an id, and saves it into options.model.
function ModelCell({ p, onSaved }: { p: Provider; onSaved: () => void }) {
  const [editing, setEditing] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [val, setVal] = useState<string>(p.options?.model || "");
  const [loading, setLoading] = useState(false);
  const [note, setNote] = useState("");
  const current = p.options?.model as string | undefined;

  const open = async () => {
    setEditing(true); setVal(current || ""); setNote(""); setLoading(true); setModels([]);
    try { const r = await api<{ models: string[] }>(`/api/providers/${p.id}/models`); setModels(r.models); }
    catch (e) { setNote(`Couldn't list models: ${(e as Error).message}. Type one.`); }
    finally { setLoading(false); }
  };
  const save = async () => {
    try {
      await api(`/api/providers/${p.id}`, "PATCH", { options: { ...p.options, model: val.trim() || undefined } });
      setEditing(false); onSaved();
    } catch (e) { setNote((e as Error).message); }
  };

  if (!editing) return (
    <div className="row" style={{ gap: 6, alignItems: "center" }}>
      <span className={current ? "" : "note"} style={{ margin: 0 }}>{current || "default"}</span>
      <button className="linkbtn" onClick={open}>Edit</button>
    </div>
  );
  const usingCustom = models.length === 0 || !models.includes(val);
  return (
    <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
      {models.length > 0 && (
        <select value={usingCustom ? "__c" : val} style={{ width: "auto", padding: "3px 6px" }}
          onChange={(e) => setVal(e.target.value === "__c" ? "" : e.target.value)}>
          <option value="">default</option>
          {models.map((m) => <option key={m} value={m}>{m}</option>)}
          <option value="__c">Type an id…</option>
        </select>
      )}
      {usingCustom && <input value={val} placeholder="model id" onChange={(e) => setVal(e.target.value)} style={{ width: 170, padding: "3px 6px" }} />}
      <button className="small" onClick={save} disabled={loading}>Save</button>
      <button className="ghost small" onClick={() => setEditing(false)}>Cancel</button>
      {loading && <span className="note" style={{ margin: 0 }}>loading…</span>}
      {note && <span className="note" style={{ margin: 0, color: "var(--warn)" }}>{note}</span>}
    </div>
  );
}

export default function ProvidersPage() {
  const [providers, setProviders] = useState<Provider[]>([]);
  const [kinds, setKinds] = useState<ProviderKind[]>([]);
  const [cli, setCli] = useState<CliTool[]>([]);
  const [found, setFound] = useState<LocalServer[] | null>(null);
  const [scanning, setScanning] = useState(false);
  const [hosted, setHosted] = useState({ name: "", kind: "anthropic", base_url: "", api_key: "", model: "" });
  const [hostedModels, setHostedModels] = useState<string[]>([]);
  const [loadingHM, setLoadingHM] = useState(false);
  const [hmNote, setHmNote] = useState("");
  const [local, setLocal] = useState({ name: "", kind: "ollama", base_url: "" });
  const [error, setError] = useState("");
  const [checks, setChecks] = useState<Record<string, string>>({});
  type Fallback = { provider_id: string; model: string; provider_name: string };
  const [fallbacks, setFallbacks] = useState<Fallback[]>([]);
  const [fbAdd, setFbAdd] = useState({ provider_id: "", model: "" });

  const loadFb = useCallback(() => api<Fallback[]>("/api/fallbacks").then(setFallbacks).catch(() => {}), []);
  const saveFb = async (list: Fallback[]) => {
    try { setFallbacks(await api<Fallback[]>("/api/fallbacks", "PUT", { models: list.map((f) => ({ provider_id: f.provider_id, model: f.model })) })); }
    catch (e) { setError((e as Error).message); }
  };

  const load = useCallback(() => api<Provider[]>("/api/providers").then(setProviders).catch((e) => setError(e.message)), []);
  const scan = useCallback(() => {
    setScanning(true);
    api<LocalServer[]>("/api/local-servers").then(setFound).catch((e) => setError(e.message)).finally(() => setScanning(false));
  }, []);
  useEffect(() => {
    load(); scan(); loadFb();
    api<ProviderKind[]>("/api/provider-kinds").then(setKinds).catch((e) => setError(`Could not load the list of provider types: ${e.message}`));
    api<CliTool[]>("/api/cli-tools").then(setCli).catch(() => {});
  }, [load, scan, loadFb]);

  const kind = (k: string) => kinds.find((x) => x.kind === k);
  const of = (family: string) => kinds.filter((k) => k.family === family);

  const adding = useRef(false);
  async function add(body: Record<string, unknown>) {
    if (adding.current) return false;
    adding.current = true;
    setError("");
    try {
      const p = await api<Provider>("/api/providers", "POST", body);
      await load();
      check(p);   // say straight away whether it can be reached
      return true;
    } catch (e) { setError((e as Error).message); return false; } finally { adding.current = false; }
  }
  const freeName = (base: string) => {
    let name = base, n = 2;
    while (providers.some((p) => p.name === name)) name = `${base} ${n++}`;
    return name;
  };

  // list a hosted provider's models from the key/address entered, before it is saved
  async function loadHostedModels() {
    setLoadingHM(true); setHmNote(""); setHostedModels([]);
    try {
      const r = await api<{ models: string[] }>("/api/preview-models", "POST",
        { kind: hosted.kind, base_url: hosted.base_url.trim() || null, api_key: hosted.api_key.trim() || null });
      setHostedModels(r.models);
      setHmNote(r.models.length ? `${r.models.length} models — pick one below (optional).` : "No models returned.");
    } catch (e) { setHmNote((e as Error).message); } finally { setLoadingHM(false); }
  }

  async function check(p: Provider) {
    setChecks((c) => ({ ...c, [p.id]: "Checking…" }));
    try {
      const r = await api<{ models: string[] }>(`/api/providers/${p.id}/models`);
      setChecks((c) => ({ ...c, [p.id]: kind(p.kind)?.family === "cli" ? "Program found" : `Connected · ${r.models.length} models` }));
    } catch (err) {
      setChecks((c) => ({ ...c, [p.id]: `Not reachable: ${(err as Error).message}` }));
    }
  }
  async function replaceKey(p: Provider) {
    const key = prompt(`New API key for ${p.name}`);
    if (!key) return;
    try { await api(`/api/providers/${p.id}`, "PATCH", { api_key: key.trim() }); load(); } catch (err) { setError((err as Error).message); }
  }
  async function setAutonomy(p: Provider, autonomy: string) {
    if (autonomy === "full" && !confirm(`Let ${p.name} run any command on this machine without asking? It will not be limited to the chat's folder.`)) return;
    try { await api(`/api/providers/${p.id}`, "PATCH", { options: { ...p.options, autonomy } }); load(); } catch (err) { setError((err as Error).message); }
  }
  async function remove(p: Provider) {
    if (!confirm(`Remove "${p.name}"?`)) return;
    try { await api(`/api/providers/${p.id}`, "DELETE"); load(); } catch (err) { setError((err as Error).message); }
  }

  const hk = kind(hosted.kind);
  const lk = kind(local.kind);
  const hmCustom = hostedModels.length === 0 || !hostedModels.includes(hosted.model);

  return (
    <>
      <h1>Models</h1>
      <p className="sub">Everything an agent can run on: hosted model APIs, model servers on your own machine, and coding programs such as Claude Code and Codex.</p>
      {error && <div className="err">{error}</div>}

      {providers.length > 0 && (
        <div className="panel scrollx">
          <b>Connected</b>
          <table>
            <thead><tr><th>Name</th><th>Type</th><th>Where</th><th>Model</th><th>Key</th><th></th></tr></thead>
            <tbody>
              {providers.map((p) => {
                const k = kind(p.kind);
                return (
                  <tr key={p.id}>
                    <td><b>{p.name}</b>{checks[p.id] && <div className="note" style={checks[p.id].startsWith("Not reachable") ? { color: "var(--warn)" } : undefined}>{checks[p.id]}</div>}</td>
                    <td>{k?.label ?? p.kind} <span className="tag">{k?.family === "cli" ? "program" : k?.family === "local" ? "local" : "API"}</span></td>
                    <td>{k?.family === "cli" ? "runs on this machine" : p.base_url ?? k?.default_base_url ?? "default"}</td>
                    <td>{k?.family === "cli" ? <span className="note" style={{ margin: 0 }}>chosen per agent</span> : <ModelCell p={p} onSaved={load} />}</td>
                    <td>{k?.family === "cli" ? (
                      <select value={p.options?.autonomy ?? "edits"} onChange={(e) => setAutonomy(p, e.target.value)} style={{ width: "auto", padding: "3px 6px" }}>
                        <option value="edits">Edits files in the chat folder</option>
                        <option value="full">Full access, never asks</option>
                      </select>
                    ) : p.has_key ? p.key_hint ?? "set" : k?.needs_key ? <span className="tag warn">none</span> : "not needed"}</td>
                    <td style={{ textAlign: "right" }}>
                      <div className="row" style={{ justifyContent: "flex-end" }}>
                        <button className="ghost small" onClick={() => check(p)}>Test</button>
                        {k?.family !== "cli" && <button className="ghost small" onClick={() => replaceKey(p)}>{p.has_key ? "Replace key" : "Add key"}</button>}
                        <button className="danger small" onClick={() => remove(p)}>Remove</button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <p className="note" style={{ marginTop: 8 }}>The <b>Model</b> is this provider&apos;s default — used when an agent on it has no model of its own, and offered first when you build one. Edit it any time.</p>
        </div>
      )}

      {providers.length > 0 && (
        <div className="panel">
          <b>Backup models</b>
          <p className="sub" style={{ margin: "4px 0 10px" }}>
            If a run&apos;s model errors or a guardrail blocks it, the next model here takes over and finishes the job — no restart, same workspace.
            Tried in order, top first. Leave the model blank to use the provider&apos;s default.
          </p>
          {fallbacks.length === 0 && <div className="note" style={{ marginBottom: 8 }}>No backup set. Add one so runs survive a failed or blocked model.</div>}
          {fallbacks.map((f, i) => (
            <div key={i} className="row" style={{ alignItems: "center", gap: 8, marginBottom: 6 }}>
              <span className="tag">{i + 1}</span>
              <b>{f.provider_name}</b>
              <span className="note" style={{ margin: 0 }}>{f.model || "provider default"}</span>
              <span className="grow" />
              <button className="ghost small" disabled={i === 0} onClick={() => { const l = [...fallbacks]; [l[i - 1], l[i]] = [l[i], l[i - 1]]; saveFb(l); }}>↑</button>
              <button className="danger small" onClick={() => saveFb(fallbacks.filter((_, idx) => idx !== i))}>Remove</button>
            </div>
          ))}
          <div className="row" style={{ gap: 8, marginTop: 10, flexWrap: "wrap" }}>
            <select value={fbAdd.provider_id} onChange={(e) => setFbAdd({ ...fbAdd, provider_id: e.target.value })} style={{ width: 200 }}>
              <option value="">Add a backup provider…</option>
              {providers.filter((p) => kind(p.kind)?.family !== "cli").map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
            <input className="grow" placeholder="Model id (optional)" value={fbAdd.model} onChange={(e) => setFbAdd({ ...fbAdd, model: e.target.value })} />
            <button className="small" disabled={!fbAdd.provider_id} onClick={() => { saveFb([...fallbacks, { provider_id: fbAdd.provider_id, model: fbAdd.model.trim(), provider_name: "" }]); setFbAdd({ provider_id: "", model: "" }); }}>Add backup</button>
          </div>
        </div>
      )}

      <h2>Coding programs on this machine</h2>
      <div className="fam">
        {cli.map((t) => {
          const added = providers.some((p) => p.kind === t.kind);
          return (
            <div key={t.kind} className="card">
              <div className="name">{t.label}</div>
              <div className="desc">{t.installed ? t.version || t.path : `Not installed (no "${t.program}" program found)`}</div>
              <span className={`tag ${t.installed ? "ok" : "warn"}`}>{t.installed ? "installed" : "not installed"}</span>
              {added && <span className="tag">connected</span>}
              {t.installed && !added && (
                <div className="row"><button className="small" onClick={() => add({ name: freeName(t.label.replace(" CLI", "")), kind: t.kind, options: { autonomy: "edits" } })}>Connect</button></div>
              )}
            </div>
          );
        })}
      </div>
      <p className="note">A connected program becomes an engine you can pick for any agent or chat. It works in the chat's own folder using the login already set up for that program.</p>

      <h2>Local model servers</h2>
      <div className="panel">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <span>{found === null || scanning ? "Looking for servers on this machine…" : found.length ? `Found ${found.length} running` : "None running right now. Start Ollama, LM Studio, llama.cpp or vLLM and scan again, or add one by address."}</span>
          <button className="ghost small" onClick={scan} disabled={scanning}>Scan again</button>
        </div>
        {found?.map((s) => {
          const added = providers.some((p) => (p.base_url ?? kind(p.kind)?.default_base_url) === s.base_url);
          return (
            <div key={s.base_url} className="row" style={{ marginTop: 10, justifyContent: "space-between" }}>
              <div><b>{s.label}</b> <span className="note">{s.base_url} · {s.models.length} model{s.models.length === 1 ? "" : "s"}{s.models.length ? `: ${s.models.slice(0, 4).join(", ")}` : ""}</span></div>
              {added ? <span className="tag ok">connected</span>
                : <button className="small" onClick={() => add({ name: freeName(s.label), kind: s.kind, base_url: s.base_url })}>Connect</button>}
            </div>
          );
        })}
        <form className="row top" style={{ marginTop: 6 }} onSubmit={async (e) => {
          e.preventDefault();
          if (await add({ name: local.name.trim() || freeName(lk?.label ?? "Local"), kind: local.kind, base_url: local.base_url.trim() || null })) setLocal({ name: "", kind: local.kind, base_url: "" });
        }}>
          <div className="grow"><label>Server</label>
            <select value={local.kind} onChange={(e) => setLocal({ ...local, kind: e.target.value })}>
              {of("local").map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
            </select></div>
          <div className="grow" style={{ flex: 2 }}><label>Address</label>
            <input value={local.base_url} placeholder={lk?.default_base_url ?? ""} onChange={(e) => setLocal({ ...local, base_url: e.target.value })} /></div>
          <div className="grow"><label>Name (optional)</label><input value={local.name} onChange={(e) => setLocal({ ...local, name: e.target.value })} /></div>
          <div style={{ alignSelf: "flex-end" }}><button>Add</button></div>
        </form>
      </div>

      <h2>Hosted model APIs</h2>
      <form className="panel" onSubmit={async (e) => {
        e.preventDefault();
        const ok = await add({
          name: hosted.name.trim() || freeName(hk?.label ?? "API"), kind: hosted.kind,
          base_url: hosted.base_url.trim() || null, api_key: hosted.api_key.trim() || null,
          options: hosted.model.trim() ? { model: hosted.model.trim() } : {},
        });
        if (ok) { setHosted({ name: "", kind: hosted.kind, base_url: "", api_key: "", model: "" }); setHostedModels([]); setHmNote(""); }
      }}>
        <div className="row top">
          <div className="grow"><label>Provider</label>
            <select value={hosted.kind} onChange={(e) => { setHosted({ ...hosted, kind: e.target.value, model: "" }); setHostedModels([]); setHmNote(""); }}>
              {of("hosted").map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
            </select></div>
          <div className="grow"><label>API key{hk && !hk.needs_key ? " (optional)" : ""}</label>
            <input type="password" autoComplete="off" value={hosted.api_key} onChange={(e) => setHosted({ ...hosted, api_key: e.target.value })} /></div>
          <div className="grow"><label>Address{hosted.kind === "custom" ? "" : " (optional)"}</label>
            <input value={hosted.base_url} placeholder={hk?.default_base_url ?? (hosted.kind === "custom" ? "https://host/v1" : "Default")}
              onChange={(e) => setHosted({ ...hosted, base_url: e.target.value })} /></div>
          <div className="grow"><label>Name (optional)</label><input value={hosted.name} onChange={(e) => setHosted({ ...hosted, name: e.target.value })} /></div>
        </div>

        {/* model selection — list the API's models from the key/address above, then pick a default (optional) */}
        <div className="row top" style={{ marginTop: 10, alignItems: "flex-end" }}>
          <div className="grow"><label>Default model (optional)</label>
            {hostedModels.length > 0 ? (
              <select value={hmCustom ? "__c" : hosted.model} onChange={(e) => setHosted({ ...hosted, model: e.target.value === "__c" ? "" : e.target.value })}>
                <option value="">Provider default</option>
                {hostedModels.map((m) => <option key={m} value={m}>{m}</option>)}
                <option value="__c">Type an id…</option>
              </select>
            ) : (
              <input value={hosted.model} placeholder="Load the list, or type a model id" onChange={(e) => setHosted({ ...hosted, model: e.target.value })} />
            )}
            {hostedModels.length > 0 && hmCustom && <input style={{ marginTop: 6 }} value={hosted.model} placeholder="model id" onChange={(e) => setHosted({ ...hosted, model: e.target.value })} />}
          </div>
          <div><button type="button" className="ghost" disabled={loadingHM || (Boolean(hk?.needs_key) && !hosted.api_key.trim()) || (hosted.kind === "custom" && !hosted.base_url.trim())}
            onClick={loadHostedModels} title="Fetch this API's model list using the key and address above">{loadingHM ? "Loading…" : "Load models"}</button></div>
        </div>
        {hmNote && <div className="note" style={{ marginTop: 4, color: hmNote.includes("models") ? undefined : "var(--warn)" }}>{hmNote}</div>}

        <div className="row" style={{ marginTop: 14, justifyContent: "space-between" }}>
          <span className="note">Keys are stored in BlackArc's local database on this machine and are never sent back to the browser.</span>
          <button disabled={(Boolean(hk?.needs_key) && !hosted.api_key.trim()) || (hosted.kind === "custom" && !hosted.base_url.trim())}>Add provider</button>
        </div>
      </form>
    </>
  );
}
