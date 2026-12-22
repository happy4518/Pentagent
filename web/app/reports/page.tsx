"use client";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { API, api, isFinal, when, REPORT_TEMPLATES, templateLabel, type Finding, type Run, type TaskRow } from "@/lib/api";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES: [string, string][] = [["new", "new"], ["confirmed", "confirmed"], ["needs_info", "needs info"],
  ["false_positive", "false positive"], ["duplicate", "duplicate"]];
const REPORT_STATUSES = ["draft", "ready", "submitted"] as const;
const DISMISSED = ["false_positive", "duplicate"];
const CHECKS: [string, string][] = [["summary", "Summary"], ["asset", "Asset"], ["steps", "Steps"], ["poc", "PoC"],
  ["evidence", "Evidence"], ["screenshot", "Screenshot"], ["impact", "Impact"], ["remediation", "Fix"], ["cvss", "CVSS"]];
const TEMPLATE_KEY = "blackarc.reportTemplate";

function readFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error("Could not read the file"));
    r.readAsDataURL(file);
  });
}

type Draft = {
  title: string; severity: string; status: string; cvss_vector: string; asset: string; weakness: string; detail: string;
  steps: string; poc: string; evidence: string; impact: string; remediation: string; refs: string; report_status: string;
};
const FIELDS = ["title", "severity", "status", "cvss_vector", "asset", "weakness", "detail", "steps", "poc", "evidence",
  "impact", "remediation", "refs", "report_status"] as const;
const toDraft = (f: Finding): Draft =>
  Object.fromEntries(FIELDS.map((k) => [k, String((f as unknown as Record<string, unknown>)[k] ?? (k === "report_status" ? "draft" : k === "status" ? "new" : ""))])) as Draft;
const sevRank = (s: string) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 9 : i; };

async function fetchText(path: string) {
  const r = await fetch(API + path);
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
  return r.text();
}

/** Copy text. The Clipboard API only exists on https/localhost, so fall back to the old way on a plain-http box. */
function copyText(s: string): boolean {
  try {
    if (navigator.clipboard && window.isSecureContext) { void navigator.clipboard.writeText(s); return true; }
  } catch { /* fall through */ }
  const ta = document.createElement("textarea");
  ta.value = s; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  document.body.removeChild(ta);
  return ok;
}

function ReportsInner() {
  const sp = useSearchParams();
  const router = useRouter();
  const [all, setAll] = useState<Finding[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState("");
  const [msg, setMsg] = useState("");
  const [selId, setSelId] = useState<string | null>(sp.get("f"));
  const [draft, setDraft] = useState<Draft | null>(null);
  const [base, setBase] = useState<Draft | null>(null);
  const draftFor = useRef<string | null>(null);
  const [tab, setTab] = useState<"edit" | "preview">("edit");
  const [preview, setPreview] = useState("");
  const [saving, setSaving] = useState(false);
  const [drafting, setDrafting] = useState<{ finding_id: string; run_id: string; conversation_id: string; agent: string } | null>(null);
  const [taskFilter, setTaskFilter] = useState("all");
  const [q, setQ] = useState("");
  const [showDismissed, setShowDismissed] = useState(false);
  const [exportScope, setExportScope] = useState("all");
  const [exportDismissed, setExportDismissed] = useState(false);
  const [template, setTemplateState] = useState("hackerone");
  const [caption, setCaption] = useState("");
  const [uploading, setUploading] = useState(false);
  useEffect(() => {
    const saved = window.localStorage.getItem(TEMPLATE_KEY);
    if (saved && REPORT_TEMPLATES.some(([k]) => k === saved)) setTemplateState(saved);
  }, []);
  const setTemplate = (v: string) => { setTemplateState(v); window.localStorage.setItem(TEMPLATE_KEY, v); };

  const [reports, setReports] = useState<TaskRow[]>([]);
  const [busyTask, setBusyTask] = useState("");
  const loadReports = useCallback(() => api<TaskRow[]>("/api/tasks")
    .then((d) => setReports(d.filter((t) => t.report_state)))
    .catch(() => {}), []);
  const load = useCallback(() => {
    void loadReports();
    return api<Finding[]>("/api/findings")
      .then((d) => { setAll(d); setError(""); return d; })
      .catch((e) => { setError((e as Error).message); return [] as Finding[]; })
      .finally(() => setLoaded(true));
  }, [loadReports]);
  useEffect(() => { void load(); }, [load]);

  // keep the generated-report list live while any is still being written
  useEffect(() => {
    if (!reports.some((t) => t.report_state === "drafting")) return;
    const timer = setInterval(loadReports, 3000);
    return () => clearInterval(timer);
  }, [reports, loadReports]);

  const taskReport = (id: string, format: string, tpl?: string) => {
    const p = new URLSearchParams({ task_id: id, format });
    if (tpl) p.set("template", tpl);
    if (format !== "html") p.set("download", "true");
    return `${API}/api/reports?${p}`;
  };
  const rebuild = async (id: string, draftAI: boolean) => {
    setBusyTask(id); setError(""); setMsg("");
    try {
      await api(`/api/tasks/${id}/report`, "POST", { draft: draftAI });
      setMsg(draftAI ? "Writing up the findings with AI and rebuilding the report…" : "Rebuilding the report files…");
      await loadReports();
    } catch (e) { setError((e as Error).message); } finally { setBusyTask(""); }
  };

  const tasks = useMemo(() => {
    const m = new Map<string, string>();
    all.forEach((f) => { if (f.task_id) m.set(f.task_id, f.task_title || "Untitled task"); });
    return [...m.entries()];
  }, [all]);

  const needle = q.trim().toLowerCase();
  const visible = useMemo(() => all
    .filter((f) => showDismissed || !DISMISSED.includes(f.status || "new"))
    .filter((f) => taskFilter === "all" || (taskFilter === "__chats__" ? !f.task_id : f.task_id === taskFilter))
    .filter((f) => !needle || `${f.title} ${f.asset ?? ""} ${f.task_title} ${f.weakness ?? ""}`.toLowerCase().includes(needle))
    .sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || b.created_at - a.created_at),
  [all, showDismissed, taskFilter, needle]);

  // nothing picked yet: open the worst finding
  useEffect(() => { if (!selId && visible.length) setSelId(visible[0].id); }, [selId, visible]);

  const current = all.find((f) => f.id === selId) ?? null;
  // (re)load the editor when another finding is opened — never over the top of edits to the same one
  useEffect(() => {
    if (current && draftFor.current !== current.id) {
      draftFor.current = current.id;
      setDraft(toDraft(current)); setBase(toDraft(current)); setPreview(""); setMsg("");
    }
  }, [current]);

  const dirty = !!draft && !!base && FIELDS.some((k) => draft[k] !== base[k]);
  const set = (k: keyof Draft) => (e: { target: { value: string } }) => setDraft((d) => d && { ...d, [k]: e.target.value });

  const pick = (id: string) => {
    if (id === selId) return;
    if (dirty && !window.confirm("You have unsaved changes to this report. Discard them?")) return;
    draftFor.current = null;
    setSelId(id); setTab("edit");
    router.replace(`/reports?f=${id}`);
  };

  const replace = (f: Finding) => {
    setAll((xs) => xs.map((x) => (x.id === f.id ? f : x)));
    if (f.id === draftFor.current) { setDraft(toDraft(f)); setBase(toDraft(f)); }
  };

  const save = useCallback(async () => {
    if (!current || !draft || !base || !dirty) return;
    const changes = Object.fromEntries(FIELDS.filter((k) => draft[k] !== base[k]).map((k) => [k, draft[k]]));
    setSaving(true); setError("");
    try {
      replace(await api<Finding>(`/api/findings/${current.id}`, "PATCH", changes));
      setMsg("Saved.");
    } catch (e) { setError((e as Error).message); } finally { setSaving(false); }
  }, [current, draft, base, dirty]);

  // Ctrl/⌘+S saves
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); void save(); }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [save]);

  useEffect(() => {
    if (tab !== "preview" || !current) return;
    let stale = false;   // guard against a slow earlier fetch overwriting the preview after template/finding changed
    fetchText(`/api/findings/${current.id}/report?template=${template}`)
      .then((t) => { if (!stale) setPreview(t); })
      .catch((e) => { if (!stale) setError((e as Error).message); });
    return () => { stale = true; };
  }, [tab, current, template]);

  const upload = async (files: FileList | null) => {
    if (!current || !files?.length) return;
    setUploading(true); setError("");
    try {
      let f = current;
      for (const file of Array.from(files)) {
        if (file.size > 8 * 1024 * 1024) throw new Error(`${file.name} is larger than 8 MB`);
        f = await api<Finding>(`/api/findings/${current.id}/attachments`, "POST", { data_b64: await readFile(file), caption: caption || file.name.replace(/\.[^.]+$/, "") });
      }
      setAll((xs) => xs.map((x) => (x.id === f.id ? f : x)));
      setCaption(""); setMsg("Screenshot added.");
    } catch (e) { setError((e as Error).message); } finally { setUploading(false); }
  };
  const removeShot = async (name: string) => {
    if (!current) return;
    try {
      const f = await api<Finding>(`/api/findings/${current.id}/attachments/${encodeURIComponent(name)}`, "DELETE");
      setAll((xs) => xs.map((x) => (x.id === f.id ? f : x)));
    } catch (e) { setError((e as Error).message); }
  };

  const draftWithAI = async () => {
    if (!current) return;
    setError(""); setMsg("");
    try {
      const r = await api<{ run_id: string; conversation_id: string; agent: string }>(`/api/findings/${current.id}/draft-report`, "POST");
      setDrafting({ ...r, finding_id: current.id });
    } catch (e) { setError((e as Error).message); }
  };

  // follow the drafting run; when it ends, load the finding it wrote
  useEffect(() => {
    if (!drafting) return;
    let stop = false;
    const tick = async () => {
      try {
        const run = await api<Run>(`/api/runs/${drafting.run_id}`);
        if (stop) return;
        if (isFinal(run.status)) {
          replace(await api<Finding>(`/api/findings/${drafting.finding_id}`));
          setMsg(run.status === "completed" ? "The AI draft is in. Check every line against what really happened, then mark it Ready."
            : `The drafting run ${run.status}${run.error ? `: ${run.error}` : ""}.`);
          setDrafting(null);
          return;
        }
      } catch (e) { if (!stop) setError((e as Error).message); }
      if (!stop) timer = setTimeout(tick, 4000);
    };
    let timer = setTimeout(tick, 2500);
    return () => { stop = true; clearTimeout(timer); };
  }, [drafting]);

  const copyMarkdown = async () => {
    if (!current) return;
    try {
      const md = await fetchText(`/api/findings/${current.id}/report?template=${template}`);
      setMsg(copyText(md) ? "Report copied as Markdown — paste it into the program's submission form." : "Could not copy; use ↓ .md instead.");
    } catch (e) { setError((e as Error).message); }
  };

  const combined = (format: string) => {
    const p = new URLSearchParams();
    if (exportScope === "__chats__") p.set("ids", all.filter((f) => !f.task_id).map((f) => f.id).join(","));
    else if (exportScope !== "all") p.set("task_id", exportScope);
    if (exportDismissed) p.set("include_dismissed", "true");
    p.set("template", template);
    p.set("format", format);
    if (format !== "html") p.set("download", "true");
    return `${API}/api/reports?${p}`;
  };
  const one = (format: string) => current ? `${API}/api/findings/${current.id}/report?template=${template}&format=${format}${format !== "html" ? "&download=true" : ""}` : "#";
  const busyDraft = !!drafting && drafting.finding_id === current?.id;

  return (
    <>
      <div className="head">
        <div>
          <h1>Reports</h1>
          <p className="sub">Turn findings into submission-ready reports: steps to reproduce, a working PoC, evidence, CVSS, impact and fix.</p>
        </div>
        <button className="ghost" onClick={() => void load()}>Refresh</button>
      </div>
      {error && <div className="err">{error}</div>}

      <div className="panel rexport">
        <b>Format</b>
        <div className="seg">
          {REPORT_TEMPLATES.map(([k, label, hint]) => (
            <button key={k} title={hint} className={template === k ? "on" : ""} onClick={() => setTemplate(k)}>{label}</button>
          ))}
        </div>
        <b style={{ marginLeft: 8 }}>Assessment</b>
        <select value={exportScope} onChange={(e) => setExportScope(e.target.value)} style={{ width: "auto" }}>
          <option value="all">All findings</option>
          {tasks.map(([id, title]) => <option key={id} value={id}>{title}</option>)}
          {all.some((f) => !f.task_id) && <option value="__chats__">From chats</option>}
        </select>
        <label className="check" style={{ margin: 0 }}>
          <input type="checkbox" checked={exportDismissed} onChange={(e) => setExportDismissed(e.target.checked)} />
          <span>include false positives &amp; duplicates</span>
        </label>
        <span className="grow" />
        <a className="btn ghost small" href={combined("zip")} title="report.md + report.html + one ready-to-paste file per finding + the screenshots">↓ Bundle (.zip)</a>
        <a className="btn ghost small" href={combined("md")} title="Executive summary, overview table and every finding in full">↓ Markdown</a>
        <a className="btn ghost small" href={combined("html")} target="_blank" rel="noreferrer" title="Open a printable page — Print → Save as PDF">Printable / PDF ↗</a>
        <a className="btn ghost small" href={combined("json")}>↓ JSON</a>
      </div>

      {reports.length > 0 && (
        <div className="panel genreports">
          <div className="row" style={{ marginBottom: 6 }}>
            <b>Generated reports</b>
            <span className="note" style={{ margin: 0 }}>Reports written automatically when a task finished — saved with the task&apos;s files.</span>
          </div>
          {reports.map((t) => {
            const tpl = t.report_template || "standard";
            const writing = t.report_state === "drafting";
            return (
              <div key={t.id} className="greport">
                <div className="grow">
                  <div className="row" style={{ gap: 8 }}>
                    <b>{t.title}</b>
                    <span className={`rstat ${t.report_state === "ready" ? "ready" : t.report_state === "failed" ? "failed" : ""}`}>
                      {writing ? "writing…" : t.report_state}</span>
                    <span className="tag">{templateLabel(tpl)}</span>
                  </div>
                  {t.report_info && <div className="note" style={{ margin: "2px 0 0" }}>{t.report_info}</div>}
                </div>
                <div className="row" style={{ gap: 6, flex: "none" }}>
                  <a className="btn ghost small" href={taskReport(t.id, "zip", tpl)} title="report.md + printable report.html + one file per finding + the screenshots">↓ Bundle</a>
                  <a className="btn ghost small" href={taskReport(t.id, "html", tpl)} target="_blank" rel="noreferrer" title="Screenshots included — Print → Save as PDF">Printable ↗</a>
                  <a className="btn ghost small" href={taskReport(t.id, "md", tpl)}>↓ .md</a>
                  <button className="ghost small" disabled={busyTask === t.id || writing} onClick={() => void rebuild(t.id, false)} title="Rebuild the files from the findings as they are now — no new AI runs">Rebuild</button>
                  <button className="small escalate" disabled={busyTask === t.id || writing} onClick={() => void rebuild(t.id, true)} title="Re-check and write up every finding still missing its PoC, steps or screenshots, then rebuild">✦ Write up with AI</button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {!loaded ? <div className="panel empty">Loading…</div> : all.length === 0 ? (
        <div className="panel empty">No findings yet. Agents record them while they hunt; they show up here to be written up.</div>
      ) : (
        <div className="rgrid">
          <div className="rlist">
            <input placeholder="Search findings" value={q} onChange={(e) => setQ(e.target.value)} />
            <div className="row" style={{ margin: "8px 0", gap: 8 }}>
              <select value={taskFilter} onChange={(e) => setTaskFilter(e.target.value)}>
                <option value="all">All tasks &amp; chats</option>
                {tasks.map(([id, title]) => <option key={id} value={id}>{title}</option>)}
                {all.some((f) => !f.task_id) && <option value="__chats__">From chats</option>}
              </select>
              <button className={`toggle small${showDismissed ? " on" : ""}`} onClick={() => setShowDismissed((v) => !v)}
                title="Also list false positives and duplicates">dismissed</button>
            </div>
            {visible.length === 0 && <p className="note">No findings match.</p>}
            {visible.map((f) => (
              <button key={f.id} className={`ritem${f.id === selId ? " on" : ""}`} onClick={() => pick(f.id)}>
                <span className="rtop"><span className={`sev ${f.severity}`}>{f.severity}</span>
                  <span className={`rstat ${f.report_status || "draft"}`}>{f.report_status || "draft"}</span></span>
                <span className="rtitle">{f.title}</span>
                <span className="rmeta">
                  <span className="rbar"><i style={{ width: `${f.report?.score ?? 0}%` }} /></span>
                  {f.report?.score ?? 0}% · {f.task_title || "from a chat"}
                </span>
              </button>
            ))}
          </div>

          {current && draft ? (
            <div className="reditor panel">
              <input className="rtitlein" value={draft.title} onChange={set("title")} aria-label="Title" />
              <div className="rfields4">
                <div><label>Severity</label>
                  <select value={draft.severity} onChange={set("severity")}>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select></div>
                <div><label>Validation</label>
                  <select value={draft.status} onChange={set("status")}>{STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
                <div className="wide"><label>CVSS 3.1 vector {current.cvss_score != null && draft.cvss_vector === base?.cvss_vector && <b className="cvss">{current.cvss_score}</b>}</label>
                  <input value={draft.cvss_vector} onChange={set("cvss_vector")} placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" spellCheck={false} /></div>
                <div><label>Report</label>
                  <div className="seg">{REPORT_STATUSES.map((s) => (
                    <button key={s} className={draft.report_status === s ? "on" : ""} onClick={() => setDraft((d) => d && { ...d, report_status: s })}>{s}</button>
                  ))}</div></div>
              </div>

              <div className="rchecks">
                {CHECKS.map(([k, label]) => {
                  const ok = current.report?.done.includes(k);
                  return <span key={k} className={`rchk${ok ? " ok" : ""}`}>{ok ? "✓" : "○"} {label}</span>;
                })}
                <span className="note" style={{ margin: "0 0 0 auto" }}>
                  {current.report_by ? "AI-drafted · " : ""}{current.updated_at ? `saved ${when(current.updated_at)}` : ""}
                </span>
              </div>

              <div className="row" style={{ margin: "10px 0 4px" }}>
                <div className="seg">
                  <button className={tab === "edit" ? "on" : ""} onClick={() => setTab("edit")}>Edit</button>
                  <button className={tab === "preview" ? "on" : ""} onClick={() => setTab("preview")}>Preview</button>
                </div>
                <span className="grow" />
                {busyDraft ? (
                  <Link className="btn ghost small" href={`/chat?c=${drafting!.conversation_id}`} title="Watch the agent re-check the finding and write the report">
                    ✦ {drafting!.agent} is drafting… open the chat</Link>
                ) : (
                  <button className="small escalate" onClick={draftWithAI} disabled={dirty}
                    title={dirty ? "Save your edits first — the AI draft replaces the fields it writes"
                      : "The agent that found it re-checks the finding (in scope, minimal requests) and writes steps, PoC, evidence, CVSS, impact and fix"}>
                    ✦ Draft with AI</button>
                )}
                <button className="small" onClick={() => void save()} disabled={!dirty || saving}>{saving ? "Saving…" : dirty ? "Save (Ctrl+S)" : "Saved"}</button>
              </div>
              {msg && <div className="note" style={{ marginBottom: 6 }}>{msg}</div>}

              {tab === "edit" ? (
                <>
                  <div className="rfields2">
                    <div><label>Affected asset (URL / endpoint)</label><input value={draft.asset} onChange={set("asset")} placeholder="https://app.example.com/api/orders/{id}" /></div>
                    <div><label>Weakness</label><input value={draft.weakness} onChange={set("weakness")} placeholder="CWE-639: Authorization Bypass Through User-Controlled Key" /></div>
                  </div>
                  <label>Summary — what is wrong and why it matters</label>
                  <textarea className="prose" value={draft.detail} onChange={set("detail")} />
                  <label>Steps to reproduce</label>
                  <textarea className="prose tall" value={draft.steps} onChange={set("steps")} placeholder={"1. Log in as user A\n2. Send the request below with order id of user B\n3. Observe user B's order in the response"} />
                  <label>Proof of concept — raw HTTP request(s), curl command or script</label>
                  <textarea value={draft.poc} onChange={set("poc")} spellCheck={false} placeholder={"GET /api/orders/1002 HTTP/1.1\nHost: app.example.com\nCookie: session=<REDACTED>"} />
                  <label>Evidence — the part of the response / output that proves it</label>
                  <textarea value={draft.evidence} onChange={set("evidence")} spellCheck={false} />
                  <label>Impact</label>
                  <textarea className="prose" value={draft.impact} onChange={set("impact")} />
                  <label>Remediation</label>
                  <textarea className="prose" value={draft.remediation} onChange={set("remediation")} />
                  <label>References (one per line)</label>
                  <textarea className="prose short" value={draft.refs} onChange={set("refs")} placeholder="https://cwe.mitre.org/data/definitions/639.html" />
                  <label>Screenshots — the proof a triager looks at first</label>
                  <div className="rshots">
                    {(current.attachments ?? []).map((a) => {
                      const src = `${API}/api/findings/${current.id}/attachments/${encodeURIComponent(a.file)}`;
                      return (
                        <div key={a.file} className="rshot">
                          <a href={src} target="_blank" rel="noreferrer"><img src={src} alt={a.caption || a.file} /></a>
                          <div className="cap">{a.caption || a.file}{a.source ? ` · ${a.source}` : ""}</div>
                          <div className="row"><button className="ghost small" onClick={() => void removeShot(a.file)} title="Remove this screenshot">Remove</button></div>
                        </div>
                      );
                    })}
                    <label className="rshotadd">
                      <input type="file" accept="image/png,image/jpeg,image/gif,image/webp" multiple style={{ display: "none" }}
                        onChange={(e) => { void upload(e.target.files); e.target.value = ""; }} disabled={uploading} />
                      {uploading ? "Uploading…" : <>+ Add screenshot<br />PNG / JPEG, up to 8 MB</>}
                    </label>
                  </div>
                  <input value={caption} onChange={(e) => setCaption(e.target.value)} placeholder="Caption for the next screenshot you add (optional)" style={{ marginTop: 6 }} />
                  {current.note && <><label>Validator note</label><p className="note" style={{ whiteSpace: "pre-wrap" }}>{current.note}</p></>}
                </>
              ) : (
                <div className="rpreview md">
                  {dirty && <p className="note">Showing the saved version — save to see your latest edits.</p>}
                  <ReactMarkdown remarkPlugins={[remarkGfm]} components={{ a: (props) => <a {...props} target="_blank" rel="noreferrer" /> }}>{preview || "Loading…"}</ReactMarkdown>
                </div>
              )}

              <div className="row ractions">
                <button className="ghost small" onClick={() => void copyMarkdown()} title="Copy the saved report as Markdown, ready to paste into HackerOne / Bugcrowd / Intigriti">Copy Markdown</button>
                <a className="btn ghost small" href={one("zip")} title="This report + its screenshots">↓ .zip</a>
                <a className="btn ghost small" href={one("md")}>↓ .md</a>
                <a className="btn ghost small" href={one("html")} target="_blank" rel="noreferrer" title="Open a printable page — Print → Save as PDF">Printable / PDF ↗</a>
                <a className="btn ghost small" href={one("json")}>↓ JSON</a>
                <span className="grow" />
                {/^https?:\/\//i.test(current.asset ?? "") && <Link className="btn ghost small" href={`/repeater?url=${encodeURIComponent(current.asset as string)}`} title="Open this endpoint in the Repeater to re-test it by hand">Open in Repeater</Link>}
                {current.conversation_id && <Link className="btn ghost small" href={`/chat?c=${current.conversation_id}`}>Open the hunt</Link>}
              </div>
            </div>
          ) : <div className="panel empty">Pick a finding on the left to write its report.</div>}
        </div>
      )}
    </>
  );
}

export default function ReportsPage() {
  return <Suspense fallback={<div className="panel empty">Loading…</div>}><ReportsInner /></Suspense>;
}
