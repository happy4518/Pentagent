"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api, compact, when, type Usage } from "@/lib/api";

const INPUT = "#338ced", OUTPUT = "#e76624"; // validated as a pair against the dark panel surface

/** One measure per chart: input and output tokens differ by orders of magnitude, so they never share an axis. */
function DayBars({ title, color, days, pick }: { title: string; color: string; days: Usage["by_day"]; pick: (d: Usage["by_day"][number]) => number }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!days.length) {   // an empty period would make marks=[0] and days[0] crash below
    return (
      <div className="panel chart">
        <div className="row" style={{ justifyContent: "space-between" }}><b>{title}</b></div>
        <div className="note">No activity in this period.</div>
      </div>
    );
  }
  const values = days.map(pick);
  const max = Math.max(...values, 1);
  const total = values.reduce((a, b) => a + b, 0);
  const n = days.length;
  const marks = [...new Set([0, Math.floor((n - 1) / 2), n - 1])].filter((i) => i >= 0);
  const at = hover !== null && hover < n ? hover : null;   // the period can get shorter while the mouse rests on a bar
  const where = at === null ? 0 : ((at + 0.5) / n) * 100;
  return (
    <div className="panel chart">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <b>{title}</b><span className="note">{compact(total)} in this period</span>
      </div>
      <div className="plot" onMouseLeave={() => setHover(null)}>
        <div className="grid"><span>{compact(max)}</span><span>{compact(Math.round(max / 2))}</span><span>0</span></div>
        <div className="bars">
          {days.map((d, i) => (
            <div key={d.day} className="col" onMouseEnter={() => setHover(i)}>
              <div className="bar" style={{ height: `${(values[i] / max) * 100}%`, background: color, opacity: at === null || at === i ? 1 : 0.45 }} />
            </div>
          ))}
          {at !== null && (
            // Kept inside the plot: it hangs to the right of early days and to the left of late ones.
            <div className="tip" style={{ left: `${where}%`, transform: `translateX(${where < 25 ? "0" : where > 75 ? "-100%" : "-50%"})` }}>
              <b>{days[at].day}</b><br />{values[at].toLocaleString()} tokens · {days[at].runs} run{days[at].runs === 1 ? "" : "s"}
            </div>
          )}
        </div>
      </div>
      <div className="xaxis">
        {marks.map((i, k) => (
          <span key={i} style={k === 0 ? { left: 0 } : k === marks.length - 1 ? { right: 0 } : { left: `${((i + 0.5) / n) * 100}%`, transform: "translateX(-50%)" }}>{days[i].day.slice(5)}</span>
        ))}
      </div>
    </div>
  );
}

function WebhookCard() {
  const [url, setUrl] = useState("");
  const [on, setOn] = useState(true);
  const [msg, setMsg] = useState("");
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    api<{ url: string; on_complete: boolean }>("/api/webhook")
      .then((d) => { setUrl(d.url); setOn(d.on_complete); }).catch(() => {}).finally(() => setLoaded(true));
  }, []);
  async function save() {
    setMsg("");
    try { await api("/api/webhook", "PUT", { url: url.trim(), on_complete: on }); setMsg("Saved."); }
    catch (e) { setMsg((e as Error).message); }
    setTimeout(() => setMsg(""), 4000);
  }
  async function test() {
    setMsg("Sending…");
    try { const r = await api<{ status: number }>("/api/webhook/test", "POST", {}); setMsg(`Sent — your endpoint replied ${r.status}.`); }
    catch (e) { setMsg((e as Error).message); }
  }
  return (
    <div className="panel" style={{ marginTop: 16 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <b>Webhook</b><span className="note">BlackArc POSTs a JSON summary (status, cost, findings) here when a top-level run finishes.</span>
      </div>
      <div className="row" style={{ marginTop: 8, gap: 8, alignItems: "center" }}>
        <input className="grow steerin" placeholder="https://your-endpoint.example/hook" value={url} onChange={(e) => setUrl(e.target.value)} />
        <label className="note" style={{ display: "flex", alignItems: "center", gap: 6, whiteSpace: "nowrap" }}>
          <input type="checkbox" checked={on} onChange={(e) => setOn(e.target.checked)} /> on completion
        </label>
        <button className="btn" onClick={save} disabled={!loaded}>Save</button>
        <button className="btn ghost" onClick={test} disabled={!url.trim()}>Send test</button>
      </div>
      {msg && <div className="note" style={{ marginTop: 6 }}>{msg}</div>}
    </div>
  );
}

export default function Dashboard() {
  const [days, setDays] = useState(30);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [error, setError] = useState("");
  const [table, setTable] = useState(false);

  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let stale = false;   // a slow answer for a period that is no longer selected is dropped
    setLoading(true);
    api<Usage>(`/api/usage?days=${days}`).then((u) => { if (!stale) { setUsage(u); setError(""); } })
      .catch((e) => { if (!stale) setError(e.message); }).finally(() => { if (!stale) setLoading(false); });
    return () => { stale = true; };
  }, [days]);

  const t = usage?.total;
  const success = t && t.runs ? Math.round(((t.runs - t.failed) / t.runs) * 100) : null;

  return (
    <>
      <div className="head">
        <div>
          <h1>Dashboard</h1>
          <p className="sub">Token use across every chat, task and team run. A team run is counted as the sum of its members.</p>
        </div>
        <div className="row">
          <div className="seg">
            {[7, 30, 90].map((d) => <button key={d} className={days === d ? "on" : ""} onClick={() => setDays(d)}>{d} days</button>)}
          </div>
          <button className="ghost" onClick={() => setTable(!table)}>{table ? "Show charts" : "Show as table"}</button>
        </div>
      </div>
      {error && <div className="err">{error}</div>}
      {!usage && loading && <p className="sub">Loading…</p>}
      {usage && t && (
        <>
          <div className="tiles">
            <div className="tile"><span>Input tokens</span><b>{compact(t.input_tokens)}</b><small>{t.cache_read_tokens > 0 ? `${compact(t.cache_read_tokens)} read from cache` : "sent to models"}</small></div>
            <div className="tile"><span>Output tokens</span><b>{compact(t.output_tokens)}</b><small>written by models</small></div>
            <div className="tile"><span>Agent runs</span><b>{t.runs}</b><small>{t.conversations_or_tasks} messages and tasks</small></div>
            <div className="tile"><span>Completed</span><b>{success === null ? "–" : `${success}%`}</b><small>{t.failed} failed</small></div>
            <div className="tile"><span>Estimated cost</span><b>{t.cost_usd > 0 ? `$${t.cost_usd.toFixed(2)}` : "–"}</b><small>{t.cost_usd > 0 ? "where prices are known" : "no price data for these models"}</small></div>
          </div>

          {table ? (
            <div className="panel">
              <table>
                <thead><tr><th>Day</th><th>Runs</th><th>Input tokens</th><th>Output tokens</th><th>Failed</th></tr></thead>
                <tbody>{[...usage.by_day].reverse().map((d) => (
                  <tr key={d.day}><td>{d.day}</td><td>{d.runs}</td><td>{d.input_tokens.toLocaleString()}</td><td>{d.output_tokens.toLocaleString()}</td><td>{d.failed}</td></tr>
                ))}</tbody>
              </table>
            </div>
          ) : (
            <div className="two">
              <DayBars title="Input tokens per day" color={INPUT} days={usage.by_day} pick={(d) => d.input_tokens} />
              <DayBars title="Output tokens per day" color={OUTPUT} days={usage.by_day} pick={(d) => d.output_tokens} />
            </div>
          )}

          <div className="two">
            <div className="panel scrollx">
              <b>By model</b>
              <table>
                <thead><tr><th>Model</th><th>Runs</th><th>Input</th><th>Output</th></tr></thead>
                <tbody>{usage.by_model.map((m) => <tr key={m.model}><td>{m.model}</td><td>{m.runs}</td><td>{compact(m.input_tokens)}</td><td>{compact(m.output_tokens)}</td></tr>)}</tbody>
              </table>
              {usage.by_model.length === 0 && <p className="note">No runs in this period.</p>}
            </div>
            <div className="panel scrollx">
              <b>By agent</b>
              <table>
                <thead><tr><th>Agent</th><th>Runs</th><th>Input</th><th>Output</th><th>Failed</th></tr></thead>
                <tbody>{usage.by_agent.map((a) => <tr key={a.agent}><td>{a.agent}</td><td>{a.runs}</td><td>{compact(a.input_tokens)}</td><td>{compact(a.output_tokens)}</td><td>{a.failed}</td></tr>)}</tbody>
              </table>
              {usage.by_agent.length === 0 && <p className="note">No runs in this period.</p>}
            </div>
          </div>

          <div className="two">
            <div className="panel scrollx">
              <b>Most used tools</b>
              <table>
                <thead><tr><th>Tool</th><th>Calls</th></tr></thead>
                <tbody>{usage.by_tool.map((x) => <tr key={x.tool}><td>{x.tool}</td><td>{x.calls}</td></tr>)}</tbody>
              </table>
              {usage.by_tool.length === 0 && <p className="note">No tool calls in this period.</p>}
            </div>
            <div className="panel scrollx">
              <b>Recent runs</b>
              <table>
                <thead><tr><th>When</th><th>Agent</th><th>Tokens</th><th>Status</th><th /></tr></thead>
                <tbody>{usage.recent.slice(0, 12).map((r) => (
                  <tr key={r.id}>
                    <td style={{ whiteSpace: "nowrap" }}>{when(r.created_at)}</td>
                    <td>{r.agent_name}</td><td>{compact(r.input_tokens)} / {compact(r.output_tokens)}</td>
                    <td><span className={`tag ${r.status === "completed" ? "ok" : r.status === "failed" ? "bad" : "warn"}`}>{r.status}</span></td>
                    <td style={{ textAlign: "right" }}>{r.conversation_id && <Link className="linkbtn" href={`/chat?c=${r.conversation_id}`}>Open</Link>}</td>
                  </tr>
                ))}</tbody>
              </table>
              {usage.recent.length === 0 && <p className="note">No runs in this period.</p>}
            </div>
          </div>
        </>
      )}
      <WebhookCard />
    </>
  );
}
