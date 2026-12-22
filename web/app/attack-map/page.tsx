"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { api, type Finding } from "@/lib/api";
import Treemap from "@/components/Treemap";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
type Sev = typeof SEVERITIES[number];
// Ordinal ramp, saturated red reserved for the worst; distinct hues so adjacent levels separate under CVD.
const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#fb923c", medium: "#eab308", low: "#60a5fa", info: "#9aa0ab",
};
const HOST_RE = /https?:\/\/([^/\s"'<>)\]]+)/i;
const TOP_N = 40;

// The "surface" a finding sits on: the host from its evidence/detail if there is one, else its task / chat.
function surfaceOf(f: Finding): string {
  const m = `${f.evidence} ${f.detail} ${f.source} ${f.title}`.match(HOST_RE);
  if (m) return m[1].replace(/^www\./, "").toLowerCase();
  return f.task_title || (f.task_id ? "task" : "chats");
}
const sevRank = (s: string) => { const i = SEVERITIES.indexOf(s as Sev); return i === -1 ? SEVERITIES.length : i; };
const worst = (items: Finding[]) => SEVERITIES.find((s) => items.some((f) => f.severity === s)) ?? "info";

export default function AttackMapPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [only, setOnly] = useState<Sev | null>(null);   // severity filter
  const [view, setView] = useState<"bars" | "map">("bars");
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const [mapW, setMapW] = useState(820);
  useEffect(() => {
    // Also depend on loaded/findings: the panel that holds wrapRef isn't mounted until findings arrive, so on a
    // fresh load wrapRef is null on the first run; re-running once the panel exists actually attaches the observer
    // (otherwise the map stayed stuck at the default width until the user toggled the view).
    const el = wrapRef.current; if (!el) return;
    const ro = new ResizeObserver(() => setMapW(Math.max(320, el.clientWidth - 24)));
    ro.observe(el); return () => ro.disconnect();
  }, [view, loaded, findings.length]);

  const load = () => api<Finding[]>("/api/findings?light=1").then((d) => { setFindings(d); setError(""); setLoaded(true); })
    .catch((e) => { setError((e as Error).message); setLoaded(true); });
  useEffect(() => { load(); }, []);

  const shown = useMemo(() => only ? findings.filter((f) => f.severity === only) : findings, [findings, only]);

  // Group findings into surfaces, with a per-severity breakdown, ranked worst-first then by volume.
  const groups = useMemo(() => {
    const m = new Map<string, Finding[]>();
    for (const f of shown) { const k = surfaceOf(f); (m.get(k) ?? m.set(k, []).get(k)!).push(f); }
    return [...m.entries()].map(([name, items]) => {
      const breakdown = SEVERITIES.map((s) => ({ s, n: items.filter((f) => f.severity === s).length })).filter((b) => b.n > 0);
      return { name, items, worst: worst(items), breakdown };
    }).sort((a, b) => sevRank(a.worst) - sevRank(b.worst) || b.items.length - a.items.length);
  }, [shown]);

  const top = groups.slice(0, TOP_N);
  const rest = groups.slice(TOP_N);
  const restCount = rest.reduce((n, g) => n + g.items.length, 0);
  const maxN = Math.max(1, ...groups.map((g) => g.items.length));

  const total = findings.length;
  const bySev = (s: Sev) => findings.filter((f) => f.severity === s).length;
  const selected = groups.find((g) => g.name === sel) || null;

  return (
    <>
      <div className="head">
        <div>
          <h1>Attack map</h1>
          <p className="sub">The engagement&apos;s attack surface, drawn from your findings. Each row is a surface (a host, or
            the task/chat that produced it); the bar&apos;s length is how many findings it has and its colours are their
            severities. Sorted worst-first. Click a surface to see its findings.</p>
        </div>
        <button className="ghost" onClick={load}>Refresh</button>
      </div>
      {error && <div className="err">{error}</div>}

      <div className="tiles" style={{ marginBottom: 12 }}>
        <div className="tile"><span>Surfaces</span><b>{groups.length}</b></div>
        <div className="tile"><span>Findings{only ? ` (${only})` : ""}</span><b>{shown.length}</b></div>
        <div className="tile"><span>Critical</span><b style={{ color: SEV_COLOR.critical }}>{bySev("critical")}</b></div>
        <div className="tile"><span>High</span><b style={{ color: SEV_COLOR.high }}>{bySev("high")}</b></div>
      </div>

      {/* severity filter + legend in one row */}
      <div className="sevbar">
        <button className={`sevchip ${only === null ? "on" : ""}`} onClick={() => setOnly(null)}>All <span className="gn">{total}</span></button>
        {SEVERITIES.map((s) => (
          <button key={s} className={`sevchip ${only === s ? "on" : ""}`} onClick={() => setOnly(only === s ? null : s)}
            style={only === s ? { borderColor: SEV_COLOR[s] } : undefined}>
            <i style={{ background: SEV_COLOR[s] }} />{s} <span className="gn">{bySev(s)}</span>
          </button>
        ))}
        <div className="viewtoggle">
          <button className={view === "bars" ? "on" : ""} onClick={() => setView("bars")}>Bars</button>
          <button className={view === "map" ? "on" : ""} onClick={() => setView("map")}>Treemap</button>
        </div>
      </div>

      {loaded && total === 0 ? (
        <div className="panel empty">No findings yet, so there is nothing to map. As agents record findings, the surface fills in here.</div>
      ) : groups.length === 0 ? (
        <div className="panel empty">No {only} findings. Clear the filter to see the rest.</div>
      ) : (
        <div className="amap2">
          <div className="panel surfpanel" ref={wrapRef}>
            {view === "map" ? (
              <Treemap
                data={groups.map((g) => ({ label: g.name, value: g.items.length, level: sevRank(g.worst), items: g.items }))}
                colorRamp={SEVERITIES.map((s) => SEV_COLOR[s])}
                width={mapW} height={520} selected={sel}
                onSelect={(e) => setSel(sel === e.label ? null : e.label)}
              />
            ) : (
            <div className="surflist">
              {top.map((g) => (
                <button key={g.name} className={`surf ${sel === g.name ? "on" : ""}`}
                  onClick={() => setSel(sel === g.name ? null : g.name)}>
                  <span className="surfname" title={g.name}>{g.name}</span>
                  <span className="surftrack">
                    <span className="surfbar" style={{ width: `${(g.items.length / maxN) * 100}%` }}>
                      {g.breakdown.map((b) => (
                        <i key={b.s} title={`${b.n} ${b.s}`} style={{ flexGrow: b.n, background: SEV_COLOR[b.s] }} />
                      ))}
                    </span>
                  </span>
                  <span className="surfn">{g.items.length}</span>
                </button>
              ))}
              {rest.length > 0 && (
                <div className="surf muted">
                  <span className="surfname">+ {rest.length} smaller surface{rest.length === 1 ? "" : "s"}</span>
                  <span className="surftrack"><span className="surfbar" style={{ width: `${(restCount / maxN / rest.length) * 100}%`, opacity: .5 }}><i style={{ flexGrow: 1, background: "var(--line)" }} /></span></span>
                  <span className="surfn">{restCount}</span>
                </div>
              )}
            </div>
            )}
          </div>

          <div className="aside">
            {selected ? (
              <div className="panel" style={{ marginBottom: 0 }}>
                <div className="row top" style={{ alignItems: "baseline" }}>
                  <b className="grow" style={{ wordBreak: "break-all" }}>{selected.name}</b>
                  <Link className="btn ghost small" href="/findings">Findings</Link>
                </div>
                <div className="note" style={{ margin: "4px 0 10px" }}>{selected.items.length} finding{selected.items.length === 1 ? "" : "s"} · worst: <b style={{ color: SEV_COLOR[selected.worst] }}>{selected.worst}</b></div>
                <div className="findings">
                  {[...selected.items].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)).map((f) => (
                    <div key={f.id} className="row" style={{ gap: 8, alignItems: "center", padding: "5px 0", borderTop: "1px solid var(--line)" }}>
                      <span className="sevpill" style={{ background: SEV_COLOR[f.severity] }}>{f.severity}</span>
                      <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={f.title}>{f.title}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="panel empty" style={{ marginBottom: 0 }}>Pick a surface on the left to see its findings.</div>
            )}
          </div>
        </div>
      )}
    </>
  );
}
