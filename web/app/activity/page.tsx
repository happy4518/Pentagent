"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { API, api, when, type RunLite, type Run } from "@/lib/api";
import LiveTrace from "@/components/LiveTrace";

function Elapsed({ since }: { since: number }) {
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(t); }, []);
  const s = Math.max(0, Math.floor(Date.now() / 1000 - since));
  return <>{s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`}</>;
}

function Steer({ runId }: { runId: string }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState(false);
  async function send() {
    const t = text.trim();
    if (!t || busy) return;
    setBusy(true); setMsg(""); setErr(false);
    try {
      const r = await api<{ delivered_to: number }>(`/api/runs/${runId}/steer`, "POST", { text: t });
      setText(""); setErr(false);
      setMsg(`Sent — the agent reads it on its next step${r.delivered_to > 1 ? ` (${r.delivered_to} workers)` : ""}.`);
      setTimeout(() => setMsg(""), 6000);
    } catch (e) { setErr(true); setMsg((e as Error).message); }
    finally { setBusy(false); }
  }
  return (
    <div className="steer">
      <div className="steerlbl">Steer this run — correct it without stopping it (e.g. “only use the creds I gave you”, “no auth needed”, “stop testing that host”). It arrives as a message on the agent’s next step.</div>
      <div className="row">
        <input className="grow steerin" placeholder="Type an instruction and press Enter…" value={text}
          onChange={(e) => setText(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") send(); }} />
        <button className="btn" disabled={!text.trim() || busy} onClick={send}>{busy ? "Sending…" : "Steer"}</button>
      </div>
      {msg && <div className={`note steerack ${err ? "bad" : ""}`}>{msg}</div>}
    </div>
  );
}

function ReplayBtn({ runId }: { runId: string }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function replay() {
    if (busy) return;
    setBusy(true); setErr("");
    try {
      const r = await api<Run>(`/api/runs/${runId}/replay`, "POST", {});
      if (r.conversation_id) router.push(`/chat?c=${r.conversation_id}`);
    } catch (e) { setErr((e as Error).message); setBusy(false); }
  }
  return (
    <>
      <button className="btn ghost small" disabled={busy} onClick={replay}
        title="Re-run this from its original request in a fresh chat (the original is untouched).">
        {busy ? "Replaying…" : "↻ Replay"}
      </button>
      {err && <span className="note bad" style={{ marginLeft: 6 }}>{err}</span>}
    </>
  );
}

export default function ActivityPage() {
  const [runs, setRuns] = useState<RunLite[]>([]);
  const [recent, setRecent] = useState<RunLite[]>([]);
  const [sel, setSel] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [clearedAt, setClearedAt] = useState(0);   // hide finished runs from before this (per-browser, deletes nothing)
  const selRef = useRef<string | null>(null);
  selRef.current = sel;
  useEffect(() => { setClearedAt(Number(localStorage.getItem("activityClearedAt") || 0)); }, []);
  const clearHistory = () => { const t = Date.now() / 1000; localStorage.setItem("activityClearedAt", String(t)); setClearedAt(t); };

  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const [act, all] = await Promise.all([api<RunLite[]>("/api/runs?active=true"), api<RunLite[]>("/api/runs?limit=40")]);
        if (stop) return;
        setRuns(act); setError(""); setLoaded(true);
        setRecent(all.filter((r) => r.status !== "queued" && r.status !== "running").slice(0, 20));
        // keep a selection that is still meaningful; otherwise follow the newest active run
        if (!selRef.current || !act.some((r) => r.id === selRef.current)) {
          if (act.length && (!selRef.current || !all.some((r) => r.id === selRef.current))) setSel(act[0].id);
        }
      } catch (e) { if (!stop) { setError((e as Error).message); setLoaded(true); } }
    };
    load();
    const t = setInterval(load, 2500);   // polling the list is cheap and uses no model tokens
    return () => { stop = true; clearInterval(t); };
  }, []);

  const shownRecent = recent.filter((r) => (r.finished_at ?? r.started_at ?? r.created_at ?? 0) > clearedAt);
  const selected = runs.find((r) => r.id === sel) || recent.find((r) => r.id === sel) || null;
  const live = runs.some((r) => r.id === sel);

  // A render function, not a component, so the 2.5s poll re-render doesn't remount every row (dropping hover/focus).
  const renderRow = (r: RunLite) => (
    <button key={r.id} className={`actrow ${r.id === sel ? "on" : ""}`} onClick={() => setSel(r.id)}>
      <span className={r.status === "running" || r.status === "queued" ? "dot" : `statusdot ${r.status}`} />
      <span className="actname">{r.agent_name || "agent"}{r.parent_run_id && <i className="sub2"> · helper</i>}</span>
      <span className="actdoing">{r.doing}</span>
      <span className="actmeta">{r.steps > 0 && `${r.steps} steps`}{r.started_at && (r.status === "running" || r.status === "queued") ? <> · <Elapsed since={r.started_at} /></> : ""}</span>
    </button>
  );

  return (
    <>
      <div className="head">
        <div>
          <h1>Activity</h1>
          <p className="sub">Every agent working right now — the team’s members too. Click one to watch what it is doing live.
            The live view is streamed from the server and uses <b>no model tokens</b>.</p>
        </div>
      </div>
      {error && <div className="err">{error}</div>}

      <div className="actwrap">
        <div className="actlist">
          <div className="lbl2">Working now · {runs.length}</div>
          {loaded && runs.length === 0 && <div className="panel empty">Nothing is running. Start a task or a chat and it shows up here.</div>}
          {runs.map((r) => renderRow(r))}
          {shownRecent.length > 0 && <>
            <div className="lbl2 clearrow" style={{ marginTop: 16 }}>
              <span>Recently finished</span>
              <button className="linkbtn" onClick={clearHistory} title="Hide the finished runs below from this list (nothing is deleted)">Clear</button>
            </div>
            {shownRecent.map((r) => renderRow(r))}
          </>}
        </div>

        <div className="actpane">
          {selected ? (
            <div className="panel">
              <div className="row top" style={{ alignItems: "baseline" }}>
                <b className="grow">{selected.agent_name || "agent"}</b>
                <span className="tag">{selected.model || "—"}</span>
                {!live && <ReplayBtn runId={selected.id} />}
                {!live && <a className="btn ghost small" href={`${API}/api/runs/${selected.id}/export`}
                  title="Download this run as a Markdown report (input, output, coverage, findings).">↓ Report</a>}
                {!live && selected.replay_of && <Link className="btn ghost small" href={`/compare?ids=${selected.replay_of},${selected.id}`}
                  title="Compare this replay against the run it came from, side by side.">⇄ Compare</Link>}
                {selected.conversation_id && <Link className="btn ghost small" href={`/chat?c=${selected.conversation_id}`}>Open the chat</Link>}
              </div>
              {(selected.task_title || selected.input) && <div className="note" style={{ marginTop: 2 }}>{selected.task_title || selected.input}</div>}
              <LiveTrace runId={selected.id} live={live} />
              {live && <Steer runId={selected.id} />}
            </div>
          ) : <div className="panel empty">{loaded ? "Pick an agent on the left to watch it work." : "Loading…"}</div>}
        </div>
      </div>
    </>
  );
}
