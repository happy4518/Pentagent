"use client";
import { Suspense, useEffect, useState, type ReactNode } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { api } from "@/lib/api";

interface CmpRun {
  id: string; conversation_id: string | null; agent_name: string; model: string; status: string; input: string;
  input_tokens: number; output_tokens: number; cache_read_tokens: number; cost_usd: number;
  duration_s: number | null; findings_total: number; findings_by_severity: Record<string, number>;
  replay_of: string | null;
  coverage: { total: number; tested: number; found: number; na: number; remaining: number; complete: boolean } | null;
}

function dur(s: number | null) { return s == null ? "—" : s < 60 ? `${s.toFixed(0)}s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`; }
function sevStr(m: Record<string, number>) { const e = Object.entries(m); return e.length ? e.map(([k, v]) => `${v} ${k}`).join(", ") : "none"; }

function CompareInner() {
  const sp = useSearchParams();
  const ids = sp.get("ids") || "";
  const [runs, setRuns] = useState<CmpRun[]>([]);
  const [err, setErr] = useState("");
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    if (!ids) { setErr("Add two run ids to the URL, e.g. /compare?ids=runA,runB — or hit “Compare” on a replayed run in Activity."); setLoaded(true); return; }
    let stale = false;   // a slow earlier response for a previous ids= must not overwrite the current comparison
    api<{ runs: CmpRun[] }>(`/api/run-compare?ids=${encodeURIComponent(ids)}`)
      .then((d) => { if (!stale) setRuns(d.runs); })
      .catch((e) => { if (!stale) setErr((e as Error).message); })
      .finally(() => { if (!stale) setLoaded(true); });
    return () => { stale = true; };
  }, [ids]);

  if (!loaded) return <div className="panel empty">Loading…</div>;
  if (err) return <div className="panel empty">{err}</div>;

  const rows: [string, (r: CmpRun) => ReactNode][] = [
    ["Agent", (r) => r.agent_name || "—"],
    ["Model", (r) => <span className="tag">{r.model || "—"}</span>],
    ["Status", (r) => <span className={`statusdot ${r.status}`} style={{ marginRight: 6 }} />],
    ["Duration", (r) => dur(r.duration_s)],
    ["Cost (est.)", (r) => `$${r.cost_usd.toFixed(4)}`],
    ["Input tokens", (r) => r.input_tokens.toLocaleString()],
    ["Output tokens", (r) => r.output_tokens.toLocaleString()],
    ["Cache read", (r) => r.cache_read_tokens.toLocaleString()],
    ["Findings", (r) => `${r.findings_total}${r.findings_total ? ` (${sevStr(r.findings_by_severity)})` : ""}`],
    ["Coverage", (r) => r.coverage ? `${r.coverage.tested}/${r.coverage.total} tested · ${r.coverage.found} found · ${r.coverage.remaining} left${r.coverage.complete ? " ✓" : ""}` : "—"],
    ["Chat", (r) => r.conversation_id ? <Link className="btn ghost small" href={`/chat?c=${r.conversation_id}`}>open</Link> : "—"],
  ];

  return (
    <div className="panel">
      <div className="row top" style={{ alignItems: "baseline" }}>
        <b className="grow">Compare runs</b>
        <span className="note">{runs.length} runs</span>
      </div>
      {runs[0]?.input && <div className="note" style={{ marginTop: 2 }}>Task: {runs[0].input.slice(0, 160)}</div>}
      <table className="cmp">
        <thead>
          <tr>
            <th></th>
            {runs.map((r) => (
              <th key={r.id}><code>{r.id.slice(0, 8)}</code>{r.replay_of && <div className="dim2">replay</div>}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(([label, fn]) => (
            <tr key={label}>
              <td className="cmplbl">{label}</td>
              {runs.map((r) => <td key={r.id}>{fn(r)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function ComparePage() {
  return (
    <div className="page">
      <Suspense fallback={<div className="panel empty">Loading…</div>}><CompareInner /></Suspense>
    </div>
  );
}
