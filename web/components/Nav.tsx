"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

const MAIN = [["/chat", "Chat"], ["/tasks", "Tasks"], ["/findings", "Findings"], ["/reports", "Reports"], ["/attack-map", "Attack map"], ["/activity", "Activity"], ["/browser", "Browser"], ["/repeater", "Repeater"], ["/access", "Access"], ["/dashboard", "Dashboard"]];
const BUILD = [["/agents", "Agents"], ["/teams", "Teams"], ["/cross", "Cross"], ["/tools", "Tools"], ["/skills", "Skills"], ["/accounts", "Accounts"], ["/mcp", "MCP"], ["/memory", "Memory"], ["/providers", "Models"]];

function CtfToggle() {
  const [on, setOn] = useState<boolean | null>(null);
  const [env, setEnv] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let alive = true;
    api<{ on: boolean; env: boolean }>("/api/ctf").then((r) => { if (alive) { setOn(r.on); setEnv(r.env); } }).catch(() => { if (alive) setOn(false); });
    return () => { alive = false; };
  }, []);
  const toggle = async () => {
    if (busy || on === null) return;
    setBusy(true);
    try { const r = await api<{ on: boolean; env: boolean }>("/api/ctf", "PUT", { on: !on }); setOn(r.on); setEnv(r.env); }
    catch { /* leave as-is */ } finally { setBusy(false); }
  };
  const active = on === true;
  return (
    <button type="button" className={`ctftoggle${active ? " on" : ""}`} onClick={toggle} disabled={busy || on === null}
      title={active
        ? "Offensive mode is ON (CTF / internal pentest / red-team) — agents actively exploit, get RCE, escalate, pivot and read the real flag/loot; the coding CLI runs unsandboxed; internal & metadata targets are reachable. Only for targets you are authorized to attack. Click to turn off."
        : "Offensive mode is OFF. Turn on only for authorized engagements (CTF, internal pentest, red-team) — agents will exploit, pivot and capture flags/proof instead of just reporting."}>
      <span className="ctfdot" />
      {active ? "Offensive: ON" : "Offensive: off"}{env && active ? " (env)" : ""}
    </button>
  );
}

export default function Nav() {
  const path = usePathname() ?? "";
  const link = ([href, label]: string[]) => (
    <Link key={href} href={href} className={path === href || path.startsWith(href + "/") ? "on" : ""}>{label}</Link>
  );
  return (
    <nav className="side">
      <Link href="/chat" className="brand">
        <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">
          <path d="M3 18a9.5 9.5 0 0 1 18 0" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" />
          <circle cx="12" cy="18" r="2.2" fill="currentColor" />
        </svg>
        <i>Black<span>Arc</span></i>
      </Link>
      <CtfToggle />
      {MAIN.map(link)}
      <div className="navsep">Build</div>
      {BUILD.map(link)}
    </nav>
  );
}
