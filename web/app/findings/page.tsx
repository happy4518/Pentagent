"use client";
import { useEffect, useMemo, useState, type CSSProperties } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import ConfirmButton from "@/components/ConfirmButton";
import { api, when, type Finding } from "@/lib/api";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const STATUSES = ["new", "confirmed", "needs_info", "false_positive", "duplicate"];
const STATUS_LABEL: Record<string, string> = {
  new: "new", confirmed: "confirmed", needs_info: "needs info", false_positive: "false positive", duplicate: "duplicate",
};
// severity accent colors — kept in step with .sev.* in globals.css
const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#f08a80", medium: "#f5a742", low: "#8fb4e8", info: "#9aa0ab",
};
// how much each open finding weighs toward the risk score (capped at 100)
const SEV_WEIGHT: Record<string, number> = { critical: 20, high: 8, medium: 2, low: 0.5, info: 0 };

function Sev({ level }: { level: string }) { return <span className={`sev ${level}`}>{level}</span>; }
function Status({ s }: { s?: string }) {
  const v = s || "new";
  return <span className={`fstatus ${v}`}>{STATUS_LABEL[v] ?? v}</span>;
}

// semicircular "speedometer" risk gauge: green → amber → red zones, with a needle at the score
function RiskGauge({ score }: { score: number }) {
  const cx = 100, cy = 100, r = 80, sw = 14;
  const L = Math.PI * r;
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`; // over the top, value 0 at left → 100 at right
  const angle = (180 - (score / 100) * 180) * (Math.PI / 180);       // 0 → left, 100 → right
  const tipX = cx + (r - 20) * Math.cos(angle), tipY = cy - (r - 20) * Math.sin(angle);
  const color = score >= 67 ? "#ef4444" : score >= 34 ? "#f5a742" : "#3ddc84";
  return (
    <svg viewBox="0 0 200 116" role="img" aria-label={`Risk score ${score} of 100`}>
      <path d={arc} fill="none" stroke="#2a2a2a" strokeWidth={sw} strokeLinecap="round" />
      <path d={arc} fill="none" stroke="#3ddc84" strokeWidth={sw} strokeDasharray={`${0.33 * L} ${L}`} />
      <path d={arc} fill="none" stroke="#f5a742" strokeWidth={sw} strokeDasharray={`${0.33 * L} ${L}`} strokeDashoffset={-0.33 * L} />
      <path d={arc} fill="none" stroke="#ef4444" strokeWidth={sw} strokeDasharray={`${0.34 * L} ${L}`} strokeDashoffset={-0.66 * L} />
      <line x1={cx} y1={cy} x2={tipX} y2={tipY} stroke={color} strokeWidth={3} strokeLinecap="round" />
      <circle cx={cx} cy={cy} r={6} fill={color} />
      <text x={cx} y={cy - 24} textAnchor="middle" fontSize="30" fontWeight="700" fill={color}>{score}</text>
    </svg>
  );
}

const GROUP_CHATS = "__chats__";

export default function FindingsPage() {
  const router = useRouter();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [escalating, setEscalating] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [onlySelected, setOnlySelected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [taskFilter, setTaskFilter] = useState("all");
  const [level, setLevel] = useState<string>("all");
  const [status, setStatus] = useState("all");
  const [q, setQ] = useState("");

  const load = () => api<Finding[]>("/api/findings?light=1").then((d) => { setFindings(d); setError(""); setLoaded(true); })
    .catch((e) => { setError((e as Error).message); setLoaded(true); });
  useEffect(() => { load(); }, []);

  // the list of sources (tasks + "from chats") to offer in the task filter
  const sources = useMemo(() => {
    const byTask = new Map<string, string>();
    let chats = 0;
    for (const f of findings) {
      if (f.task_id) byTask.set(f.task_id, f.task_title || "Untitled task");
      else chats++;
    }
    return { tasks: [...byTask.entries()], chats };
  }, [findings]);

  const needle = q.trim().toLowerCase();
  // "scope" = everything the task / status / search filters allow (NOT severity, NOT selection).
  // The dashboard summarises the scope; the list below narrows it further by severity & selection.
  const scope = findings.filter((f) =>
    (taskFilter === "all" || (taskFilter === GROUP_CHATS ? !f.task_id : f.task_id === taskFilter)) &&
    (status === "all" || (f.status || "new") === status) &&
    (!needle || `${f.title} ${f.detail} ${f.task_title} ${f.source}`.toLowerCase().includes(needle)));

  const counts = useMemo(() => Object.fromEntries(
    SEVERITIES.map((s) => [s, scope.filter((f) => f.severity === s).length])) as Record<string, number>,
    [scope]);
  // risk score ignores dismissed findings (false positive / duplicate)
  const active = scope.filter((f) => f.status !== "false_positive" && f.status !== "duplicate");
  const score = Math.min(100, Math.round(active.reduce((s, f) => s + (SEV_WEIGHT[f.severity] || 0), 0)));
  const activeCrit = active.filter((f) => f.severity === "critical").length;
  const activeHigh = active.filter((f) => f.severity === "high").length;
  const riskWord = score >= 67 ? "High" : score >= 34 ? "Elevated" : "Low";

  const shown = scope
    .filter((f) => level === "all" || f.severity === level)
    .filter((f) => !onlySelected || selected.has(f.id));

  // group the shown findings by their task (or "from chats")
  const groups = useMemo(() => {
    const m = new Map<string, { title: string; items: Finding[] }>();
    for (const f of shown) {
      const key = f.task_id || GROUP_CHATS;
      if (!m.has(key)) m.set(key, { title: f.task_id ? (f.task_title || "Untitled task") : "From chats", items: [] });
      m.get(key)!.items.push(f);
    }
    const order = (f: Finding) => SEVERITIES.indexOf(f.severity as typeof SEVERITIES[number]);
    return [...m.values()].map((g) => ({ ...g, items: g.items.sort((a, b) => order(a) - order(b)) }))
      .sort((a, b) => b.items.length - a.items.length);
  }, [shown]);

  const shownIds = shown.map((f) => f.id);
  const allSel = shownIds.length > 0 && shownIds.every((id) => selected.has(id));
  const toggleSel = (id: string) => setSelected((prev) => {
    const n = new Set(prev); n.has(id) ? n.delete(id) : n.add(id); return n;
  });
  const toggleAll = () => setSelected((prev) => {
    const n = new Set(prev);
    if (allSel) shownIds.forEach((id) => n.delete(id)); else shownIds.forEach((id) => n.add(id));
    return n;
  });
  const clearSel = () => { setSelected(new Set()); setOnlySelected(false); };

  const del = async (f: Finding) => {
    try { await api(`/api/findings/${f.id}`, "DELETE"); setFindings((x) => x.filter((y) => y.id !== f.id)); }
    catch (e) { setError((e as Error).message); }
  };
  const deleteSelected = async () => {
    const ids = [...selected];
    setBusy(true); setError("");
    try {
      await Promise.all(ids.map((id) => api(`/api/findings/${id}`, "DELETE")));
      setFindings((x) => x.filter((y) => !selected.has(y.id)));
      setSelected(new Set()); setOnlySelected(false);
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const escalate = async (f: Finding) => {
    setEscalating(f.id); setError("");
    try {
      const r = await api<{ conversation_id: string }>(`/api/findings/${f.id}/escalate`, "POST");
      router.push(`/chat?c=${r.conversation_id}`);
    } catch (e) { setError((e as Error).message); setEscalating(null); }
  };

  // A plain render function, NOT a component: calling renderRow(f) inline keeps these as ordinary elements, so a
  // state change (search, filter, select) does not remount the <details> and collapse an expanded finding.
  const renderRow = (f: Finding) => (
    <details key={f.id} className={`finding${selected.has(f.id) ? " sel" : ""}`}>
      <summary>
        <input type="checkbox" className="selcheck" checked={selected.has(f.id)}
          onClick={(e) => e.stopPropagation()} onChange={() => toggleSel(f.id)}
          title="Select this finding" aria-label="Select finding" />
        <Sev level={f.severity} />
        <b>{f.title}</b>
        <Status s={f.status} />
        <span className="what">{f.source ? f.source : ""}{f.cvss_vector ? ` · ${f.cvss_vector}` : ""}</span>
        <span className="note" style={{ margin: 0, marginLeft: "auto", whiteSpace: "nowrap" }}>{when(f.created_at)}</span>
      </summary>
      <div className="body">
        {f.asset && <p className="note" style={{ marginTop: 0 }}>Asset: <code>{f.asset}</code></p>}
        {f.detail ? <p>{f.detail}</p> : <p className="note">No further detail was recorded.</p>}
        {f.evidence && <><div className="lbl2">Evidence</div><pre>{f.evidence}</pre></>}
        {f.note && <><div className="lbl2">Validator note</div><p>{f.note}</p></>}
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <Link className="btn ghost small" href={`/reports?f=${f.id}`} title="Write this up as a submission-ready report with steps, PoC and CVSS">Write report</Link>
          {f.conversation_id && <Link className="btn ghost small" href={`/chat?c=${f.conversation_id}`}>Open the run</Link>}
          <button className="small escalate" disabled={escalating === f.id} onClick={() => escalate(f)}
            title="Several models each try to escalate this to higher impact, then one combined escalation path is written">
            {escalating === f.id ? "Starting…" : "Escalate ↑"}</button>
          <ConfirmButton onConfirm={() => del(f)} confirmLabel="Delete?" title="Delete this finding">Delete</ConfirmButton>
        </div>
      </div>
    </details>
  );

  return (
    <>
      <div className="head">
        <div>
          <h1>Findings</h1>
          <p className="sub">Everything the agents turned up, across every task and chat — summarised up top, filterable below.</p>
        </div>
        <button className="ghost" onClick={load}>Refresh</button>
      </div>
      {error && <div className="err">{error}</div>}

      {/* ---- dashboard: risk gauge + severity tiles ---- */}
      <div className="fdash">
        <div className="fgauge">
          <RiskGauge score={score} />
          <div className="glabel">Risk score</div>
          <div className="gsub"><b style={{ color: "var(--text)" }}>{riskWord}</b> · {scope.length} in view · {activeCrit} critical · {activeHigh} high</div>
        </div>
        <div className="fkpis">
          {SEVERITIES.map((s) => (
            <button key={s} className={`kpi${level === s ? " on" : ""}`} style={{ "--kc": SEV_COLOR[s] } as CSSProperties}
              onClick={() => setLevel(level === s ? "all" : s)}
              title={`${counts[s]} ${s} — click to ${level === s ? "clear the filter" : "show only these"}`}>
              <b style={{ color: SEV_COLOR[s] }}>{counts[s]}</b>
              <span>{s}</span>
            </button>
          ))}
        </div>
      </div>

      {/* ---- filters ---- */}
      <div className="row" style={{ marginBottom: 10, flexWrap: "wrap", gap: 8 }}>
        <select value={taskFilter} onChange={(e) => setTaskFilter(e.target.value)}>
          <option value="all">All tasks &amp; chats ({findings.length})</option>
          {sources.tasks.map(([id, title]) => (
            <option key={id} value={id}>{title} ({findings.filter((f) => f.task_id === id).length})</option>
          ))}
          {sources.chats > 0 && <option value={GROUP_CHATS}>From chats ({sources.chats})</option>}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="all">Any status</option>
          {STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}
        </select>
        <div className="seg">
          {["all", ...SEVERITIES].map((s) => (
            <button key={s} className={level === s ? "on" : ""} onClick={() => setLevel(s)}>
              {s === "all" ? "All" : s[0].toUpperCase() + s.slice(1)}
            </button>
          ))}
        </div>
        <input className="grow" placeholder="Search findings" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      {/* ---- selection toolbar ---- */}
      {shown.length > 0 && (
        <div className="selbar">
          <label className="check" style={{ margin: 0 }}>
            <input type="checkbox" checked={allSel} onChange={toggleAll} />
            <span>Select all ({shown.length})</span>
          </label>
          <span className="grow" />
          {selected.size > 0 ? <>
            <span className="note" style={{ margin: 0 }}>{selected.size} selected</span>
            <button className={`toggle small${onlySelected ? " on" : ""}`} onClick={() => setOnlySelected((v) => !v)}
              title="Show only the findings you have selected">Only selected</button>
            <ConfirmButton onConfirm={deleteSelected} confirmLabel={`Delete ${selected.size}?`}
              title="Delete every selected finding">{busy ? "Deleting…" : `Delete ${selected.size}`}</ConfirmButton>
            <button className="ghost small" onClick={clearSel}>Clear</button>
          </> : <span className="note" style={{ margin: 0 }}>Tick findings to act on several at once.</span>}
        </div>
      )}

      {shown.length === 0 && <div className="panel empty">{findings.length ? "No findings match these filters." : loaded ? "No findings yet. Agents record them while they work." : "Loading…"}</div>}

      {/* when one task or severity is picked, show a flat list; otherwise group by task */}
      {taskFilter !== "all" || level !== "all" || onlySelected ? (
        <div className="findings">{shown.sort((a, b) => SEVERITIES.indexOf(a.severity as typeof SEVERITIES[number]) - SEVERITIES.indexOf(b.severity as typeof SEVERITIES[number])).map((f) => renderRow(f))}</div>
      ) : (
        groups.map((g) => (
          <div key={g.title} className="fgroup">
            <div className="fgrouphead">
              <b>{g.title}</b>
              <span className="fcounts">{SEVERITIES.map((s) => [s, g.items.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0).map(([s, n]) => <span key={s} className={`sev ${s}`}>{n}</span>)}</span>
              <span className="note" style={{ marginLeft: "auto" }}>{g.items.length} total</span>
            </div>
            <div className="findings">{g.items.map((f) => renderRow(f))}</div>
          </div>
        ))
      )}
    </>
  );
}
