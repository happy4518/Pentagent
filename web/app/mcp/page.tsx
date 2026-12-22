"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import { api, type McpServer } from "@/lib/api";

type Line = { who: "you" | "blackarc"; text: string; ok?: boolean };
const EXAMPLES = ["burp is running on 6666", "postman mcp at localhost:3000/sse", "add npx -y @modelcontextprotocol/server-filesystem /tmp",
  "connect https://mcp.example.com/mcp token <your token>"];

export default function McpPage() {
  const [servers, setServers] = useState<McpServer[]>([]);
  const [lines, setLines] = useState<Line[]>([]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [error, setError] = useState("");
  const end = useRef<HTMLDivElement>(null);

  const load = useCallback(() => { api<McpServer[]>("/api/mcp").then(setServers).catch((e) => setError(e.message)); }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [lines]);

  async function say(e?: React.FormEvent, preset?: string) {
    e?.preventDefault();
    const message = (preset ?? text).trim();
    if (!message || busy) return;
    setText("");
    setBusy(true);
    setLines((l) => [...l, { who: "you", text: message }]);
    try {
      const r = await api<{ ok: boolean; reply: string }>("/api/mcp/say", "POST", { text: message });
      setLines((l) => [...l, { who: "blackarc", text: r.reply, ok: r.ok }]);
      load();
    } catch (err) {
      setLines((l) => [...l, { who: "blackarc", text: (err as Error).message, ok: false }]);
    } finally { setBusy(false); }
  }
  const [working, setWorking] = useState("");   // "<server id>:<what>" while a button's request is out
  async function act(fn: () => Promise<unknown>, key = "") {
    if (working) return;
    setWorking(key || "x");
    setError("");
    try { await fn(); load(); } catch (e) { setError((e as Error).message); } finally { setWorking(""); }
  }

  return (
    <>
      <h1>MCP</h1>
      <p className="sub">Outside tools your agents can use: Burp, Postman, browsers, databases and anything else that speaks MCP. Say where a server is running and BlackArc finds it, connects it and gives its tools to your agents.</p>
      {error && <div className="err">{error}</div>}

      <div className="panel">
        <b>Connect by telling it</b>
        <div className="mcpchat">
          {lines.length === 0 && (
            <div className="note">Try one of these, or type your own:
              <div className="row" style={{ flexWrap: "wrap", marginTop: 8 }}>
                {EXAMPLES.map((x) => <button key={x} type="button" className="ghost small" onClick={() => (x.includes("<") ? setText(x) : say(undefined, x))}>{x}</button>)}
              </div>
            </div>
          )}
          {lines.map((l, i) => (
            <div key={i} className={`msg ${l.who === "you" ? "user" : "bot"}`} style={l.ok === false ? { color: "var(--bad)" } : undefined}>
              {l.who === "you" ? l.text : <ReactMarkdown>{l.text}</ReactMarkdown>}
            </div>
          ))}
          {busy && <div className="meta">Looking for the server…</div>}
          <div ref={end} />
        </div>
        <form className="row" onSubmit={say}>
          <input className="grow" value={text} placeholder='e.g. "burp is running on 6666"' onChange={(e) => setText(e.target.value)} />
          <button disabled={busy || text.trim().length < 2}>Connect</button>
        </form>
      </div>

      <h2>Connected servers</h2>
      {servers.length === 0 && <p className="sub">None yet.</p>}
      {servers.map((s) => (
        <div key={s.id} className="panel">
          <div className="row" style={{ alignItems: "center", flexWrap: "wrap" }}>
            <b style={{ fontSize: 15 }}>{s.name}</b>
            {s.info && <span className="tag">{s.info}</span>}
            <span className={`tag ${s.status === "connected" && s.enabled ? "completed" : s.status === "error" ? "failed" : ""}`}>
              {!s.enabled ? "off" : s.status === "connected" ? "connected" : s.status || "not checked"}</span>
            {s.via_windows && <span className="tag">via Windows side</span>}
            <span className="tag">{s.tools.length} tool{s.tools.length === 1 ? "" : "s"}</span>
            <span className="grow" />
            <button className="ghost small" onClick={() => setOpen(open === s.id ? null : s.id)}>{open === s.id ? "Hide tools" : "Show tools"}</button>
            <button className="ghost small" disabled={Boolean(working)} onClick={() => act(() => api(`/api/mcp/${s.id}/test`, "POST"), `${s.id}:check`)}>{working === `${s.id}:check` ? "Checking…" : "Check now"}</button>
            <button className={`toggle${s.enabled ? " on" : ""}`} disabled={Boolean(working)} onClick={() => act(() => api(`/api/mcp/${s.id}`, "PATCH", { enabled: !s.enabled }), `${s.id}:toggle`)}>{working === `${s.id}:toggle` ? "…" : s.enabled ? "On" : "Off"}</button>
            <button className="danger small" disabled={Boolean(working)} onClick={() => { if (confirm(`Remove ${s.name}?`)) act(() => api(`/api/mcp/${s.id}`, "DELETE"), `${s.id}:remove`); }}>Remove</button>
          </div>
          <div className="note" style={{ marginTop: 6, overflowWrap: "anywhere" }}>{s.command ? `${s.command} ${s.args.join(" ")}` : s.url}</div>
          {s.error && s.status === "error" && <div className="err" style={{ marginTop: 8 }}>{s.error}</div>}
          <label className="check" style={{ marginTop: 8 }}>
            <input type="checkbox" checked={s.all_agents} onChange={() => act(() => api(`/api/mcp/${s.id}`, "PATCH", { all_agents: !s.all_agents }))} />
            <div><b>Every agent can use it</b><span>When off, only agents whose tool list includes <code>{s.toolset}</code> get these tools.</span></div>
          </label>
          {open === s.id && (
            <table className="wraps" style={{ marginTop: 8 }}>
              <tbody>{s.tools.map((t) => <tr key={t.name}><td style={{ whiteSpace: "nowrap" }}><code>{t.name}</code></td><td style={{ color: "var(--dim)" }}>{t.description}</td></tr>)}</tbody>
            </table>
          )}
        </div>
      ))}
    </>
  );
}
