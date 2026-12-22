"use client";
import { Suspense, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "next/navigation";
import { API, api, when, HTTP_METHODS, HTTP_VERSIONS, type Header, type RepeaterRequest, type RepeaterResponse } from "@/lib/api";

type Draft = { name: string; method: string; url: string; headers: Header[]; body: string; follow_redirects: boolean; timeout: number;
  http_version: string; verify_tls: boolean };
const BLANK: Draft = { name: "", method: "GET", url: "", headers: [], body: "", follow_redirects: false, timeout: 20,
  http_version: "auto", verify_tls: false };

/** Build the editable raw request from the fields (mirrors server repeater.to_raw). */
function toRaw(d: Draft): string {
  let path = "/";
  try { const u = new URL(d.url); path = u.pathname + u.search || "/"; } catch { /* partial url */ }
  const hasHost = d.headers.some((h) => h.name.toLowerCase() === "host");
  let host = ""; try { host = new URL(d.url).host; } catch { /* */ }
  const lines = [`${d.method.toUpperCase()} ${path} HTTP/1.1`];
  if (!hasHost && host) lines.push(`Host: ${host}`);
  d.headers.filter((h) => h.name.trim()).forEach((h) => lines.push(`${h.name}: ${h.value}`));
  return lines.join("\n") + (d.body ? "\n\n" + d.body : "");
}

function prettyBody(resp: RepeaterResponse): string {
  const b = resp.body ?? "";
  if ((resp.content_type ?? "").includes("json")) {
    try { return JSON.stringify(JSON.parse(b), null, 2); } catch { /* not valid json */ }
  }
  return b;
}
const statusClass = (s?: number) => (!s ? "" : s < 300 ? "ok" : s < 400 ? "redir" : s < 500 ? "warn" : "bad");

/** A classic offset / hex / ascii dump of the (decoded) response body, capped so a big response can't hang the tab. */
function hexDump(text: string, max = 65536): string {
  const bytes = new TextEncoder().encode(text).subarray(0, max);
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.subarray(i, i + 16);
    const hex = [...chunk].map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = [...chunk].map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${i.toString(16).padStart(8, "0")}  ${hex}  ${ascii}`);
  }
  return (lines.join("\n") || "(empty)") + (new TextEncoder().encode(text).length > max ? "\n… (truncated)" : "");
}

/** Render text with case-insensitive matches of q wrapped in <mark>, for the response search. */
function highlight(text: string, q: string): ReactNode {
  if (!q) return text;
  const out: ReactNode[] = [];
  const lower = text.toLowerCase(), ql = q.toLowerCase();
  let i = 0, idx = 0, key = 0;
  while ((idx = lower.indexOf(ql, i)) !== -1) {
    if (idx > i) out.push(text.slice(i, idx));
    out.push(<mark key={key++}>{text.slice(idx, idx + q.length)}</mark>);
    i = idx + q.length;
  }
  out.push(text.slice(i));
  return out;
}
const countMatches = (text: string, q: string) => (!q ? 0 : text.toLowerCase().split(q.toLowerCase()).length - 1);

/** The text shown for a given response tab (pretty/raw/hex/headers). */
function respText(resp: RepeaterResponse, tab: string): string {
  if (tab === "headers") return (resp.headers ?? []).map(([k, v]) => `${k}: ${v}`).join("\n");
  if (tab === "hex") return hexDump(resp.body ?? "");
  if (tab === "raw") return resp.body ?? "";
  return prettyBody(resp);
}
function downloadBody(resp: RepeaterResponse) {
  const blob = new Blob([resp.body ?? ""], { type: resp.content_type || "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  let host = "response"; try { host = new URL(resp.url ?? "").hostname || "response"; } catch { /* */ }
  a.download = `${host}-${resp.status ?? "resp"}.txt`;
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(a.href);
}

function RepeaterInner() {
  const sp = useSearchParams();
  const [list, setList] = useState<RepeaterRequest[]>([]);
  const [selId, setSelId] = useState<string | null>(null);
  const [d, setD] = useState<Draft>(BLANK);
  const [mode, setMode] = useState<"params" | "raw">("params");
  const [raw, setRaw] = useState("");
  const [resp, setResp] = useState<RepeaterResponse | null>(null);
  const [history, setHistory] = useState<RepeaterRequest["history"]>([]);
  const [rtab, setRtab] = useState<"pretty" | "raw" | "headers" | "render" | "hex">("pretty");
  const [search, setSearch] = useState("");
  const [sending, setSending] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [showImport, setShowImport] = useState(false);
  const [importText, setImportText] = useState("");

  const reload = useCallback(() => api<RepeaterRequest[]>("/api/repeater/requests").then(setList).catch(() => {}), []);
  useEffect(() => { void reload(); }, [reload]);

  const set = (patch: Partial<Draft>) => setD((x) => ({ ...x, ...patch }));
  const loadRequest = useCallback((r: RepeaterRequest) => {
    setSelId(r.id);
    setD({ name: r.name, method: r.method, url: r.url, headers: r.headers ?? [], body: r.body, follow_redirects: r.follow_redirects, timeout: r.timeout,
      http_version: r.http_version ?? "auto", verify_tls: r.verify_tls ?? false });
    setResp(r.last_response && (r.last_response.status || r.last_response.error) ? r.last_response : null);
    setHistory(r.history ?? []); setMode("params"); setErr(""); setMsg("");
  }, []);

  // ?url= or ?f= (a finding's PoC) seeds a scratch request
  useEffect(() => {
    const url = sp.get("url");
    if (url) { setSelId(null); set({ url, method: sp.get("method") || "GET" }); }
  }, [sp]);

  const newRequest = () => { setSelId(null); setD(BLANK); setResp(null); setHistory([]); setMode("params"); setErr(""); setMsg(""); };

  // keep the raw text in sync when entering raw mode
  const toMode = async (m: "params" | "raw") => {
    if (m === mode) return;
    if (m === "raw") { setRaw(toRaw(d)); setMode("raw"); return; }
    // raw -> params: parse on the server so it matches exactly how a send is built
    try {
      let scheme = "https"; try { scheme = new URL(d.url).protocol.replace(":", "") || "https"; } catch { /* */ }
      const p = await api<{ method: string; url: string; headers: Header[]; body: string }>("/api/repeater/parse", "POST", { raw, scheme });
      set({ method: p.method, url: p.url, headers: p.headers, body: p.body }); setErr("");
    } catch (e) { setErr(`Raw request: ${(e as Error).message}`); }
    setMode("params");
  };

  const headersForSend = (): Header[] => d.headers.filter((h) => h.name.trim());

  const send = async () => {
    setSending(true); setErr(""); setMsg("");
    try {
      let current = d;
      if (mode === "raw") {   // commit the raw edit first
        let scheme = "https"; try { scheme = new URL(d.url).protocol.replace(":", "") || "https"; } catch { /* */ }
        const p = await api<{ method: string; url: string; headers: Header[]; body: string }>("/api/repeater/parse", "POST", { raw, scheme });
        current = { ...d, ...p }; setD(current); setMode("params");
      }
      const payload = { method: current.method, url: current.url, headers: current.headers.filter((h) => h.name.trim()), body: current.body,
        follow_redirects: current.follow_redirects, timeout: current.timeout, http_version: current.http_version,
        verify_tls: current.verify_tls };
      if (selId) {
        await api(`/api/repeater/requests/${selId}`, "PATCH", payload);
        const out = await api<{ response: RepeaterResponse; request: RepeaterRequest }>(`/api/repeater/requests/${selId}/send`, "POST");
        setResp(out.response); setHistory(out.request.history ?? []); void reload();
      } else {
        setResp(await api<RepeaterResponse>("/api/repeater/send", "POST", payload));
      }
      setRtab("pretty");
    } catch (e) { setErr((e as Error).message); } finally { setSending(false); }
  };

  const save = async () => {
    setErr(""); setMsg("");
    const payload = { ...d, headers: headersForSend() };
    try {
      if (selId) { const r = await api<RepeaterRequest>(`/api/repeater/requests/${selId}`, "PATCH", payload); setMsg("Saved."); await reload(); loadRequest(r); }
      else { const r = await api<RepeaterRequest>("/api/repeater/requests", "POST", payload); setMsg("Saved as a tab."); await reload(); loadRequest(r); }
    } catch (e) { setErr((e as Error).message); }
  };

  const del = async (id: string) => {
    try { await api(`/api/repeater/requests/${id}`, "DELETE"); if (id === selId) newRequest(); await reload(); }
    catch (e) { setErr((e as Error).message); }
  };

  const doImport = async () => {
    try {
      let scheme = "https"; try { scheme = new URL(d.url).protocol.replace(":", "") || "https"; } catch { /* */ }
      const p = await api<{ method: string; url: string; headers: Header[]; body: string }>("/api/repeater/parse", "POST", { raw: importText, scheme });
      setSelId(null); setD({ ...BLANK, ...p }); setResp(null); setHistory([]); setMode("params");
      setShowImport(false); setImportText(""); setMsg("Imported. Review and Send.");
    } catch (e) { setErr(`Import: ${(e as Error).message}`); }
  };

  const setHeader = (i: number, patch: Partial<Header>) => set({ headers: d.headers.map((h, j) => (j === i ? { ...h, ...patch } : h)) });
  const curlFor = useMemo(() => {
    const parts = [`curl -i -X ${d.method}`];
    if (d.http_version === "2") parts.push("--http2");
    else if (d.http_version === "1.1") parts.push("--http1.1");
    if (!d.verify_tls) parts.push("-k");
    if (d.follow_redirects) parts.push("-L");
    parts.push(...d.headers.filter((h) => h.name.trim()).map((h) => `-H ${JSON.stringify(`${h.name}: ${h.value}`)}`));
    if (d.body) parts.push(`--data ${JSON.stringify(d.body)}`);
    parts.push(JSON.stringify(d.url));
    return parts.join(" ");
  }, [d]);

  return (
    <div className="repeater">
      <div className="head">
        <div>
          <h1>Repeater</h1>
          <p className="sub">Craft an HTTP request by hand, send it, read the whole response, then edit and resend — like Burp Repeater. Save requests as tabs and resend them any time. For authorized testing only.</p>
          <p className="note" style={{ marginTop: 4 }}>Pick a method, type the full URL (include <code>https://</code>), then <b>Send</b> — or press Enter in the URL box. Add headers/body below; the response shows on the right.</p>
        </div>
        <div className="row" style={{ gap: 8 }}>
          <button className="ghost" onClick={() => setShowImport((v) => !v)}>Paste raw</button>
          <button className="ghost" onClick={() => void reload()}>Refresh</button>
        </div>
      </div>
      {err && <div className="err">{err}</div>}

      {showImport && (
        <div className="panel" style={{ marginBottom: 12 }}>
          <label>Paste a raw HTTP request (from Burp, the browser, or <code>curl -v</code>)</label>
          <textarea className="mono" rows={7} value={importText} onChange={(e) => setImportText(e.target.value)}
            placeholder={"GET /api/orders/1002 HTTP/1.1\nHost: target.example.com\nCookie: session=…"} />
          <div className="row" style={{ justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
            <button className="ghost small" onClick={() => setShowImport(false)}>Cancel</button>
            <button className="small" onClick={() => void doImport()}>Import</button>
          </div>
        </div>
      )}

      <div className="rpgrid">
        <div className="rplist">
          <button className="full" onClick={newRequest}>+ New request</button>
          {list.length === 0 ? <p className="note" style={{ marginTop: 10 }}>No saved requests yet.</p> : list.map((r) => (
            <div key={r.id} className={`rpitem${r.id === selId ? " on" : ""}`} onClick={() => loadRequest(r)}>
              <div className="grow">
                <div className="row" style={{ gap: 6 }}>
                  <span className={`m ${r.method.toLowerCase()}`}>{r.method}</span>
                  <b className="ellip">{r.name || r.url || "request"}</b>
                </div>
                <div className="note ellip" style={{ margin: "2px 0 0" }}>{r.url}</div>
              </div>
              <div className="row" style={{ flex: "none", gap: 6 }}>
                {r.last_response?.status ? <span className={`rstat ${statusClass(r.last_response.status)}`}>{r.last_response.status}</span> : null}
                <button className="x" title="Delete" onClick={(e) => { e.stopPropagation(); void del(r.id); }}>✕</button>
              </div>
            </div>
          ))}
        </div>

        <div className="rpwork">
          <label className="rpurllabel">Request URL</label>
          <div className="rpbar">
            <select value={d.method} onChange={(e) => set({ method: e.target.value })} className={`m ${d.method.toLowerCase()}`} title="HTTP method">
              {HTTP_METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
            <input className="url" autoFocus aria-label="Request URL" placeholder="https://target.example.com/path?id=1  — type the full URL here, then Send"
              value={d.url} onChange={(e) => set({ url: e.target.value })}
              onKeyDown={(e) => { if (e.key === "Enter") void send(); }} />
            <button disabled={sending || !d.url.trim()} onClick={() => void send()} title="Send the request (or press Enter)">{sending ? "Sending…" : "Send ▸"}</button>
            <button className="ghost" onClick={() => void save()} title="Save this request as a tab to resend later">{selId ? "Save" : "Save tab"}</button>
          </div>

          <div className="rpcols">
            <div className="rpcol rpleft">
              <div className="rptitle">Request</div>
              <div className="row" style={{ gap: 10, margin: "4px 0 8px" }}>
            <div className="seg small">
              <button className={mode === "params" ? "on" : ""} onClick={() => void toMode("params")}>Params</button>
              <button className={mode === "raw" ? "on" : ""} onClick={() => void toMode("raw")}>Raw</button>
            </div>
            <select className="rpver" value={d.http_version} onChange={(e) => set({ http_version: e.target.value })} title="HTTP version to send: Auto negotiates HTTP/2 over TLS and falls back to 1.1">
              {HTTP_VERSIONS.map((v) => <option key={v.value} value={v.value}>{v.label}</option>)}
            </select>
            <label className="check" style={{ margin: 0 }}>
              <input type="checkbox" checked={d.follow_redirects} onChange={(e) => set({ follow_redirects: e.target.checked })} />
              <span>follow redirects</span>
            </label>
            <label className="check" style={{ margin: 0 }} title="Validate TLS certificates (off: accept self-signed, like Burp)">
              <input type="checkbox" checked={d.verify_tls} onChange={(e) => set({ verify_tls: e.target.checked })} />
              <span>verify TLS</span>
            </label>
            <label className="check" style={{ margin: 0 }}>
              <span className="note" style={{ margin: 0 }}>timeout</span>
              <input type="number" min={1} max={120} value={d.timeout} onChange={(e) => set({ timeout: Number(e.target.value) || 20 })} style={{ width: 64 }} />
            </label>
            {msg && <span className="note" style={{ margin: 0, color: "var(--accent2)" }}>{msg}</span>}
          </div>

          {mode === "raw" ? (
            <textarea className="mono raweditor" value={raw} onChange={(e) => setRaw(e.target.value)} spellCheck={false} />
          ) : (
            <div className="rpreq">
              <label>Headers</label>
              <div className="hdrs">
                {d.headers.map((h, i) => (
                  <div key={i} className="hrow">
                    <input placeholder="Name" value={h.name} onChange={(e) => setHeader(i, { name: e.target.value })} />
                    <input placeholder="Value" value={h.value} onChange={(e) => setHeader(i, { value: e.target.value })} />
                    <button className="x" onClick={() => set({ headers: d.headers.filter((_, j) => j !== i) })}>✕</button>
                  </div>
                ))}
                <button className="ghost small" onClick={() => set({ headers: [...d.headers, { name: "", value: "" }] })}>+ Add header</button>
              </div>
              <label style={{ marginTop: 10 }}>Body</label>
              <textarea className="mono" rows={6} value={d.body} onChange={(e) => set({ body: e.target.value })} spellCheck={false}
                placeholder='{"example":"request body"}' />
            </div>
          )}
              <details className="rpcurl"><summary>curl</summary><pre className="mono">{curlFor}</pre></details>
            </div>

            <div className="rpcol rpright">
              <div className="rptitle">Response <span className="note">(fills in when you Send)</span></div>
              <div className="rpresp">
            {!resp ? <div className="empty">Send the request to see the response here.</div> : resp.error ? (
              <div className="err" style={{ margin: 0 }}>Request failed: {resp.error}{resp.ms != null ? ` (${resp.ms} ms)` : ""}</div>
            ) : (
              <>
                <div className="rpstatus">
                  <span className={`rstat big ${statusClass(resp.status)}`}>{resp.status} {resp.reason}</span>
                  {resp.http_version && <span className="vbadge" title="Negotiated HTTP version">{resp.http_version}</span>}
                  <span className="grow" />
                  <button className="ghost xs" onClick={() => { void navigator.clipboard?.writeText(curlFor); setMsg("curl copied."); }} title="Copy this request as a curl command">Copy curl</button>
                  <button className="ghost xs" onClick={() => downloadBody(resp)} title="Download the response body to a file">Download</button>
                  <span className="note">{resp.ms} ms · {((resp.size ?? 0) / 1024).toFixed(1)} KB{resp.truncated ? " · truncated" : ""}</span>
                </div>
                {resp.redirects && resp.redirects.length > 0 && <div className="note">redirects: {resp.redirects.join(" → ")}</div>}
                <div className="row" style={{ gap: 8, margin: "8px 0", flexWrap: "wrap" }}>
                  <div className="seg small">
                    <button className={rtab === "pretty" ? "on" : ""} onClick={() => setRtab("pretty")}>Pretty</button>
                    <button className={rtab === "raw" ? "on" : ""} onClick={() => setRtab("raw")}>Raw</button>
                    <button className={rtab === "hex" ? "on" : ""} onClick={() => setRtab("hex")}>Hex</button>
                    <button className={rtab === "headers" ? "on" : ""} onClick={() => setRtab("headers")}>Headers {resp.headers ? `(${resp.headers.length})` : ""}</button>
                    {(resp.content_type ?? "").includes("html") && (
                      <button className={rtab === "render" ? "on" : ""} onClick={() => setRtab("render")} title="Preview the HTML response as a page (scripts disabled)">Render</button>
                    )}
                  </div>
                  {rtab !== "render" && (
                    <span className="rpsearch">
                      <input placeholder="search response…" value={search} onChange={(e) => setSearch(e.target.value)} />
                      {search && <span className="note">{countMatches(respText(resp, rtab), search)} match{countMatches(respText(resp, rtab), search) === 1 ? "" : "es"}</span>}
                    </span>
                  )}
                </div>
                {rtab === "render" && (resp.content_type ?? "").includes("html") ? (
                  <>
                    <iframe className="rprender" sandbox="" srcDoc={resp.body ?? ""} title="Rendered response preview" />
                    <div className="note" style={{ marginTop: 4 }}>Preview only — scripts, forms and external requests are disabled; relative images/CSS may not load.</div>
                  </>
                ) : (
                  <pre className="mono respbody">{highlight(respText(resp, rtab), search)}</pre>
                )}
              </>
            )}
          </div>

          {history.length > 0 && (
            <div className="rphist">
              <label>History</label>
              {history.map((h, i) => (
                <span key={i} className="hchip" title={when(h.ts)}>
                  {h.error ? <b style={{ color: "var(--bad)" }}>err</b> : <b className={statusClass(h.status)}>{h.status}</b>} {h.ms}ms
                </span>
              ))}
            </div>
          )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function RepeaterPage() {
  return <Suspense fallback={<div className="panel empty">Loading…</div>}><RepeaterInner /></Suspense>;
}
