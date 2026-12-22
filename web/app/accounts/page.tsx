"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

interface TestAccount {
  id: string; target: string; label: string; username: string; url: string;
  kind: string; notes: string; status: string; session_name: string; has_secret: boolean; created_at: number;
}
const BLANK = { target: "", label: "", username: "", secret: "", url: "", kind: "login", notes: "" };
const STATUS_COLOR: Record<string, string> = { available: "var(--ok)", in_use: "var(--warn)", broken: "var(--bad)" };

export default function AccountsPage() {
  const [rows, setRows] = useState<TestAccount[]>([]);
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);
  const [form, setForm] = useState({ ...BLANK });
  const [busy, setBusy] = useState(false);

  const load = () => api<TestAccount[]>("/api/test-accounts").then((d) => { setRows(d); setError(""); setLoaded(true); })
    .catch((e) => { setError((e as Error).message); setLoaded(true); });
  useEffect(() => { load(); }, []);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!form.target.trim() || !form.username.trim()) { setError("Target and username are required."); return; }
    setBusy(true);
    try { await api("/api/test-accounts", "POST", { ...form }); setForm({ ...BLANK }); await load(); }
    catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  }
  async function setStatus(a: TestAccount, status: string) {
    try { await api(`/api/test-accounts/${a.id}`, "PATCH", { status }); load(); } catch (e) { setError((e as Error).message); }
  }
  async function remove(a: TestAccount) {
    if (!confirm(`Delete the test account ${a.username} (${a.target})?`)) return;
    try { await api(`/api/test-accounts/${a.id}`, "DELETE"); load(); } catch (e) { setError((e as Error).message); }
  }

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setForm((f) => ({ ...f, [k]: e.target.value }));

  return (
    <>
      <div className="head">
        <div>
          <h1>Test accounts</h1>
          <p className="sub">Identities you provision for authorised testing. The Access agent pulls from here with the <code>test_account</code> tool and reuses them instead of signing up — so runs stay autonomous without defeating any signup control. Passwords are stored locally and never shown again or sent to the browser.</p>
        </div>
        <button className="ghost" onClick={load}>Refresh</button>
      </div>
      {error && <div className="err">{error}</div>}

      <form className="panel" onSubmit={add} style={{ display: "grid", gap: 10 }}>
        <b>Add an account</b>
        <div className="grid2">
          <label>Target (host / scope)<input placeholder="atomicmail.io" value={form.target} onChange={set("target")} /></label>
          <label>Label<input placeholder="user1" value={form.label} onChange={set("label")} /></label>
          <label>Username / email<input placeholder="user1@example.com" value={form.username} onChange={set("username")} autoComplete="off" /></label>
          <label>Password<input type="password" placeholder="•••••••" value={form.secret} onChange={set("secret")} autoComplete="new-password" /></label>
          <label>Login URL<input placeholder="https://atomicmail.io/app/mailbox/" value={form.url} onChange={set("url")} /></label>
          <label>Kind
            <select value={form.kind} onChange={set("kind")}>
              <option value="login">login — a site account</option>
              <option value="email">email — an inbox for verification</option>
            </select>
          </label>
        </div>
        <label>Notes<input placeholder="e.g. victim identity for IDOR tests" value={form.notes} onChange={set("notes")} /></label>
        <div><button disabled={busy}>{busy ? "Saving…" : "Add account"}</button></div>
      </form>

      {loaded && rows.length === 0 ? (
        <div className="panel empty">No test accounts yet. Add the ones you want the Access agent to reuse.</div>
      ) : (
        <table className="tbl">
          <thead><tr><th>Target</th><th>Label</th><th>Username</th><th>Kind</th><th>Password</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.id}>
                <td>{a.url ? <a href={a.url} target="_blank" rel="noreferrer" style={{ color: "var(--accent2)" }}>{a.target}</a> : a.target}</td>
                <td>{a.label || <span className="dim">—</span>}</td>
                <td style={{ wordBreak: "break-all" }}>{a.username}</td>
                <td>{a.kind}</td>
                <td>{a.has_secret ? "••••••" : <span className="dim">none</span>}</td>
                <td><span style={{ color: STATUS_COLOR[a.status] ?? "var(--dim)" }}>{a.status}</span></td>
                <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                  {a.status !== "available" && <button className="linkbtn" onClick={() => setStatus(a, "available")}>Free</button>}
                  {a.status !== "broken" && <button className="linkbtn" onClick={() => setStatus(a, "broken")}>Broken</button>}
                  <button className="linkbtn danger" onClick={() => remove(a)}>Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
