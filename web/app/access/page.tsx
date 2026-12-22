"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import Chat from "@/components/Chat";
import { api, type Agent } from "@/lib/api";

interface TestAccount { id: string; label: string; username: string; kind: string; status: string; }

export default function AccessConsole() {
  const [access, setAccess] = useState<Agent | null>(null);
  const [accounts, setAccounts] = useState<TestAccount[]>([]);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<Agent[]>("/api/agents")
      .then((a) => { const x = a.find((y) => y.name === "Access"); setAccess(x ?? null); if (!x) setErr("No Access agent found — it seeds on server start."); })
      .catch((e) => setErr((e as Error).message));
    api<TestAccount[]>("/api/test-accounts").then(setAccounts).catch(() => {});
  }, []);

  return (
    <div className="accesspage">
      <div className="head">
        <div>
          <h1>Access console</h1>
          <p className="sub">A direct line to the Access steward — talk to it live, any time. Ask it to set up or hand over a logged-in session, pull an account from the vault, or read a verification code (OTP) from an agent inbox. It works autonomously and only pauses to ask you in the <Link href="/browser" style={{ color: "var(--accent2)" }}>Browser</Link> when a CAPTCHA or login genuinely needs a human.</p>
        </div>
      </div>
      {err && <div className="err">{err}</div>}

      {accounts.length > 0 && (
        <div className="idstrip">
          {accounts.map((a) => (
            <span key={a.id} className="idchip" title={`${a.kind} · ${a.status}`}>
              <i className={`dot ${a.status}`} />{a.username}<small>{a.label}</small>
            </span>
          ))}
        </div>
      )}

      {access && (
        <div className="accesschat">
          <Chat key={access.id} title="Access steward" agentId={access.id} controls
            hint="Tell the steward what you need — e.g. “set up a logged-in session on example.com in session 'auth'”, or “read the latest verification code from inbox A”." />
        </div>
      )}
    </div>
  );
}
