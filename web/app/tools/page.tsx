"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, toolLabel, type ToolkitTool, type ToolList } from "@/lib/api";

function TryTool({ tool }: { tool: ToolkitTool }) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState<{ text: string; ms: number; failed: boolean } | null>(null);
  const props = Object.entries(tool.parameters?.properties ?? {});
  const required = tool.parameters?.required ?? [];

  async function run(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    const args: Record<string, unknown> = {};
    for (const [name, spec] of props) {
      const raw = (values[name] ?? "").trim();
      if (!raw) continue;
      try {
        args[name] = spec.type === "integer" || spec.type === "number" ? Number(raw)
          : spec.type === "boolean" ? raw === "true"
          : spec.type === "object" ? JSON.parse(raw)
          : spec.type === "array" ? raw.split(",").map((x) => x.trim()).filter(Boolean)
          : values[name];
      } catch { setOut({ text: `${name} must be valid JSON, for example {"Accept": "application/json"}`, ms: 0, failed: true }); setBusy(false); return; }
    }
    try {
      const r = await api<{ result: Record<string, unknown>; elapsed_ms: number }>(`/api/tools/${tool.name}/run`, "POST", { args });
      const failed = Boolean(r.result) && typeof r.result === "object" && "error" in r.result;
      setOut({ text: typeof r.result === "string" ? r.result : JSON.stringify(r.result, null, 2), ms: r.elapsed_ms, failed });
    } catch (err) { setOut({ text: (err as Error).message, ms: 0, failed: true }); }
    setBusy(false);
  }

  return (
    <form onSubmit={run} className="trytool">
      {props.map(([name, spec]) => (
        <div key={name}>
          <label>{name}{required.includes(name) ? " *" : ""} <span>{spec.description}</span></label>
          {spec.enum ? (
            <select value={values[name] ?? ""} onChange={(e) => setValues({ ...values, [name]: e.target.value })}>
              <option value="">Choose…</option>{spec.enum.map((x) => <option key={x}>{x}</option>)}
            </select>
          ) : spec.type === "boolean" ? (
            <select value={values[name] ?? ""} onChange={(e) => setValues({ ...values, [name]: e.target.value })}>
              <option value="">Default</option><option value="true">Yes</option><option value="false">No</option>
            </select>
          ) : (
            <input value={values[name] ?? ""} onChange={(e) => setValues({ ...values, [name]: e.target.value })}
              placeholder={spec.type === "object" ? '{"Name": "value"}' : spec.type === "array" ? "comma separated" : ""} />
          )}
        </div>
      ))}
      <div className="row" style={{ marginTop: 10 }}>
        <button disabled={busy}>{busy ? "Running…" : "Run"}</button>
        {out && !out.failed && <span className="note">{out.ms} ms</span>}
      </div>
      {out && <pre style={out.failed ? { color: "var(--bad)" } : undefined}>{out.text}</pre>}
    </form>
  );
}

export default function ToolsPage() {
  const [data, setData] = useState<ToolList | null>(null);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(() => { api<ToolList>("/api/tools").then((d) => { setData(d); setError(""); }).catch((e) => setError(e.message)); }, []);
  useEffect(() => { load(); }, [load]);

  const needle = q.trim().toLowerCase();
  const hit = (t: { name: string; description: string }) => !needle || `${t.name} ${t.description}`.toLowerCase().includes(needle);
  const groups = data ? Array.from(new Set(data.toolkit.map((t) => t.group))) : [];
  const total = data ? data.toolkit.length + data.core.reduce((n, g) => n + g.tools.length, 0) + data.mcp.reduce((n, g) => n + g.tools.length, 0) : 0;

  async function toggle(t: ToolkitTool) {
    try { await api(`/api/tools/${t.name}`, "PATCH", { enabled: !t.enabled }); load(); } catch (e) { setError((e as Error).message); }
  }
  const matches = data ? data.toolkit.filter(hit).length + data.core.reduce((n, g) => n + g.tools.filter(hit).length, 0) + data.mcp.reduce((n, g) => n + g.tools.filter(hit).length, 0) : 0;

  return (
    <>
      <div className="head">
        <div>
          <h1>Tools</h1>
          <p className="sub">Everything an agent can do, tool by tool{data ? `: ${total} tools` : ""}. An agent gets a tool when its group is ticked in the agent's settings or in a chat's Tools menu.</p>
        </div>
        <input style={{ width: 260 }} placeholder="Search tools" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {error && <div className="err">{error}</div>}
      {!data && !error && <p className="sub">Loading…</p>}
      {data && needle && matches === 0 && <div className="panel empty">No tool matches “{q.trim()}”.</div>}

      {data && !(needle && matches === 0) && (
        <>
          <h2>BlackArc toolkit · {data.toolkit.filter((t) => t.enabled).length} of {data.toolkit.length} on</h2>
          <p className="sub">Built into BlackArc and given to agents as the <b>Toolkit</b> group. Try any of them here, or switch one off for every agent.</p>
          {groups.map((g) => {
            const tools = data.toolkit.filter((t) => t.group === g && hit(t));
            if (!tools.length) return null;
            return (
              <div key={g} className="panel">
                <b>{g}</b>
                {tools.map((t) => (
                  <div key={t.name} className="toolrow">
                    <div className="row">
                      <code>{t.name}</code>
                      <span className="grow desc">{t.description}</span>
                      {t.needs_run ? <span className="note" style={{ margin: 0 }}>used inside runs</span>
                        : <button className="ghost small" onClick={() => setOpen(open === t.name ? null : t.name)}>{open === t.name ? "Close" : "Try it"}</button>}
                      <button className={`toggle${t.enabled ? " on" : ""}`} onClick={() => toggle(t)}>{t.enabled ? "On" : "Off"}</button>
                    </div>
                    {open === t.name && <TryTool tool={t} />}
                  </div>
                ))}
              </div>
            );
          })}

          {data.mcp.length > 0 && <h2>From MCP servers</h2>}
          {data.mcp.map((g) => {
            const tools = g.tools.filter(hit);
            if (!tools.length) return null;
            return (
              <div key={g.toolset} className="panel">
                <div className="row"><b>{g.server}</b>{g.description && <span className="tag">{g.description}</span>}<span className="tag">{g.tools.length} tools</span>
                  <span className="grow" /><Link className="note" href="/mcp">Manage on the MCP page</Link></div>
                {tools.map((t) => <div key={t.name} className="toolrow"><div className="row"><code>{t.name}</code><span className="grow desc">{t.description}</span></div></div>)}
              </div>
            );
          })}

          <h2>Core tools</h2>
          <p className="sub">The agent runtime's own tool groups.</p>
          {data.core.map((g) => {
            const tools = g.tools.filter(hit);
            if (!tools.length) return null;
            return (
              <div key={g.toolset} className="panel">
                <div className="row"><b>{toolLabel(g.toolset)}</b><span className="tag">{g.toolset}</span><span className="note" style={{ margin: 0 }}>{g.description}</span></div>
                {tools.map((t) => <div key={t.name} className="toolrow"><div className="row"><code>{t.name}</code><span className="grow desc">{t.description}</span></div></div>)}
              </div>
            );
          })}
        </>
      )}
    </>
  );
}
