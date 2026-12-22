"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { API, api } from "@/lib/api";

type Sess = { name: string; url: string; title: string; captcha: boolean };
type Status = {
  running: boolean; width: number; height: number; sessions: Sess[];
  attention: { reason: string; url: string; session?: string } | null;
};

export default function BrowserPage() {
  const [status, setStatus] = useState<Status | null>(null);
  const [sess, setSess] = useState("A");
  const [frame, setFrame] = useState<string>("");
  const [url, setUrl] = useState("");
  const [focused, setFocused] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const imgRef = useRef<HTMLImageElement>(null);
  const cursorRef = useRef<HTMLDivElement>(null);
  const lastMove = useRef(0);
  const size = useRef({ w: 1280, h: 800 });

  const loadStatus = useCallback(() => api<Status>("/api/browser/status")
    .then((s) => { setStatus(s); size.current = { w: s.width || 1280, h: s.height || 800 }; })
    .catch(() => {}), []);

  // live frames of the ACTIVE session (server-sent events) — no model tokens; re-subscribe when the tab changes
  useEffect(() => {
    setFrame("");
    const es = new EventSource(`${API}/api/browser/stream?session=${encodeURIComponent(sess)}`);
    es.addEventListener("frame", (e) => setFrame(`data:image/jpeg;base64,${(e as MessageEvent).data}`));
    es.addEventListener("off", () => setFrame(""));
    return () => es.close();
  }, [sess]);

  useEffect(() => { loadStatus(); const t = setInterval(loadStatus, 1200); return () => clearInterval(t); }, [loadStatus]);

  // when a run needs a human in a specific session, bring that tab to the front
  useEffect(() => {
    const s = status?.attention?.session;
    if (s && s !== sess) setSess(s);
  }, [status?.attention?.session]); // eslint-disable-line react-hooks/exhaustive-deps

  const sessions = status?.sessions ?? [];
  const cur = sessions.find((s) => s.name === sess);
  const curUrl = cur?.url || "";
  const blank = !curUrl || curUrl.startsWith("about:");           // nothing real open yet
  const showLive = !!frame && !!status?.running && !blank;         // show the live view only once a site is open
  const send = (body: Record<string, unknown>) => api("/api/browser/input", "POST", { ...body, session: sess }).catch(() => {});

  const start = async () => { setBusy(true); setError(""); try { await api("/api/browser/start", "POST"); await loadStatus(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); } };
  const stop = async () => { setBusy(true); try { await api("/api/browser/stop", "POST"); setFrame(""); setSess("A"); await loadStatus(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); } };
  const go = async () => {
    if (!url.trim()) return;
    setBusy(true); setError("");
    try { await api("/api/browser/navigate", "POST", { url: url.trim(), session: sess }); await loadStatus(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const addSession = async () => {
    const used = new Set(sessions.map((s) => s.name));
    const name = "ABCDEFGH".split("").find((c) => !used.has(c)) || `S${sessions.length + 1}`;
    setBusy(true); setError("");
    try { await api("/api/browser/session", "POST", { name }); setSess(name); await loadStatus(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const closeSession = async (name: string) => {
    try { await api("/api/browser/session/close", "POST", { name }); if (sess === name) setSess("A"); await loadStatus(); } catch (e) { setError((e as Error).message); }
  };
  const resume = async () => { try { await api("/api/browser/resume", "POST", { note: "Done by the operator." }); await loadStatus(); } catch (e) { setError((e as Error).message); } };

  const toPage = (e: React.MouseEvent) => {
    const el = imgRef.current; if (!el) return null;
    const r = el.getBoundingClientRect();
    return { x: ((e.clientX - r.left) / r.width) * size.current.w, y: ((e.clientY - r.top) / r.height) * size.current.h };
  };
  const onClick = (e: React.MouseEvent) => { const p = toPage(e); if (p) send({ type: "click", x: p.x, y: p.y }); };
  const onWheel = (e: React.WheelEvent) => { const p = toPage(e); if (p) send({ type: "scroll", x: p.x, y: p.y, dy: e.deltaY }); };
  const onMove = (e: React.MouseEvent) => {
    const el = imgRef.current, curd = cursorRef.current; if (!el) return;
    const r = el.getBoundingClientRect();
    if (curd) { curd.style.left = `${e.clientX - r.left}px`; curd.style.top = `${e.clientY - r.top}px`; curd.style.display = "block"; }
    const now = Date.now();
    if (now - lastMove.current > 40) { lastMove.current = now; const p = toPage(e); if (p) send({ type: "move", x: p.x, y: p.y }); }
  };
  const onLeave = () => { if (cursorRef.current) cursorRef.current.style.display = "none"; };
  const onKey = (e: React.KeyboardEvent) => {
    if (!focused) return;
    if (["Enter", "Tab", "Backspace", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Delete", "Escape"].includes(e.key)) {
      e.preventDefault(); send({ type: "key", key: e.key });
    } else if (e.key.length === 1 && !e.metaKey && !e.ctrlKey) {
      e.preventDefault(); send({ type: "type", text: e.key });
    }
  };

  return (
    <>
      <div className="head">
        <div>
          <h1>Browser</h1>
          <p className="sub">A real browser the agents share with you. Each <b>session</b> is a tab with its own cookies, so a run can be
            logged in as different users at once — open a resource in session A and session B to test access control / IDOR.
            When a run hits a <b>CAPTCHA</b>, login or one-time code it pauses and asks you to finish that step here, then carries on.
            The live view is streamed from the server — <b>no model tokens</b>.</p>
        </div>
        {status?.running ? <button className="ghost" onClick={stop} disabled={busy}>Stop browser</button>
          : <button onClick={start} disabled={busy}>{busy ? "Starting…" : "Start browser"}</button>}
      </div>
      {error && <div className="err">{error}</div>}

      {status?.attention && (
        <div className="attention">
          <div><b>⚠ A run needs you{status.attention.session ? ` in session ${status.attention.session}` : ""}</b><span>{status.attention.reason}{status.attention.url ? ` — ${status.attention.url}` : ""}</span></div>
          <div className="note">Do the step in the view below (click / type), then:</div>
          <button onClick={resume}>I&apos;ve done it ▸ Continue</button>
        </div>
      )}

      <div className="panel" style={{ padding: 10 }}>
        {status?.running && (
          <div className="sesstabs">
            {sessions.map((s) => (
              <button key={s.name} className={`sesstab ${s.name === sess ? "on" : ""}`} onClick={() => setSess(s.name)}
                title={s.title || s.url || "blank"}>
                {s.captcha && <span className="cdot" title="CAPTCHA on this page" />}
                Session {s.name}
                {sessions.length > 1 && <span className="x" onClick={(e) => { e.stopPropagation(); closeSession(s.name); }} title="Close session">×</span>}
              </button>
            ))}
            <button className="sesstab add" onClick={addSession} disabled={busy} title="New isolated session (separate login)">+ Session</button>
          </div>
        )}

        <div className="row" style={{ gap: 8, marginBottom: 10 }}>
          <input className="grow" placeholder={`Open a URL in session ${sess}…  e.g. example.com`} value={url}
            onChange={(e) => setUrl(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") go(); }} />
          <button className="ghost small" onClick={go} disabled={busy || !url.trim()}>Go</button>
          <span className={`tag ${focused ? "ok" : ""}`} onClick={() => setFocused((f) => !f)} style={{ cursor: "pointer" }}
            title="When on, your keystrokes go to the browser">Keyboard: {focused ? "on" : "off"}</span>
        </div>
        <div className="row" style={{ marginBottom: 8, gap: 8 }}>
          {status?.running && <span className="livedot"><span className="dot" /> live · {sess}</span>}
          {cur?.url && <span className="note" style={{ margin: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{cur.title ? `${cur.title} · ` : ""}{cur.url}</span>}
          {cur?.captcha && <span className="tag warn" style={{ marginLeft: "auto" }}>⚠ CAPTCHA on page</span>}
        </div>

        <div className="browserstage">
          {showLive ? (
            <div className="browserwrap" onMouseMove={onMove} onMouseLeave={onLeave}>
              <img ref={imgRef} src={frame} alt="live browser"
                className={`browserview ${focused ? "focused" : ""}`} tabIndex={0} draggable={false}
                onClick={onClick} onWheel={onWheel} onKeyDown={onKey}
                onFocus={() => setFocused(true)} onBlur={() => setFocused(false)} />
              <div ref={cursorRef} className="vcursor" />
            </div>
          ) : (
            <div className="browserspace">
              <span>{status?.running
                ? `Session ${sess} is ready. Type a URL above and hit Go — or let an agent open a site. The live view appears here.`
                : "The browser is off. Start it, then open a URL — or just let an agent use it and watch here."}</span>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
