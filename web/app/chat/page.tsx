"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import Chat from "@/components/Chat";
import { api, type Agent, type Conversation, type Team } from "@/lib/api";

function dayLabel(ts: number) {
  const d = new Date(ts * 1000), now = new Date();
  const days = Math.floor((new Date(now.toDateString()).getTime() - new Date(d.toDateString()).getTime()) / 86400000);
  return days <= 0 ? "Today" : days === 1 ? "Yesterday" : days < 7 ? "This week" : "Older";
}

export default function ChatWorkspace() {
  const [chats, setChats] = useState<Conversation[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [teams, setTeams] = useState<Team[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [activeId, setActiveId] = useState<string | null>(null); // highlighted conversation
  const [view, setView] = useState<{ key: string; conversationId?: string }>({ key: "new-0" });
  const [target, setTarget] = useState(""); // "a:<agent id>" or "t:<team id>" for a new chat
  const [draftSeed, setDraftSeed] = useState(0);

  const loadChats = useCallback(() => api<Conversation[]>("/api/conversations?limit=300").then((c) => { setChats(c); setError(""); }).catch((e) => setError(e.message)), []);
  const [failed, setFailed] = useState(false);   // the first load did not work
  const [showList, setShowList] = useState(false); // small screens: the chat list is a drawer
  const [collapsed, setCollapsed] = useState(false); // desktop: hide the chat list to go full-width
  useEffect(() => { setCollapsed(localStorage.getItem("blackarc.chatCollapsed") === "1"); }, []);
  const collapse = (v: boolean) => { setCollapsed(v); localStorage.setItem("blackarc.chatCollapsed", v ? "1" : "0"); };

  useEffect(() => {
    Promise.all([api<Agent[]>("/api/agents"), api<Team[]>("/api/teams"), loadChats()])
      .then(([a, t]) => {
        setAgents(a); setTeams(t);
        const saved = localStorage.getItem("blackarc.target") ?? "";
        const ok = saved && (a.some((x) => `a:${x.id}` === saved) || t.some((x) => `t:${x.id}` === saved));
        const gen = a.find((x) => x.name === "General");
        setTarget(ok ? saved : gen ? `a:${gen.id}` : a[0] ? `a:${a[0].id}` : "");
        const c = new URLSearchParams(window.location.search).get("c");
        if (c) { setActiveId(c); setView({ key: c, conversationId: c }); }
      })
      .catch((e) => { setError(e.message); setFailed(true); })
      .finally(() => setLoaded(true));
  }, [loadChats]);

  const names = useMemo(() => Object.fromEntries([...agents, ...teams].map((x) => [x.id, x.name])), [agents, teams]);
  const setUrl = (id: string | null) => window.history.replaceState(null, "", id ? `/chat?c=${id}` : "/chat");

  const openChat = (id: string) => { setActiveId(id); setView({ key: id, conversationId: id }); setUrl(id); setShowList(false); };
  const newChat = () => {
    setShowList(false); setActiveId(null); setDraftSeed((n) => n + 1); setView({ key: `new-${draftSeed + 1}` }); setUrl(null);
    const gen = agents.find((a) => a.name === "General");   // a new chat starts as the General assistant by default
    if (gen) pickTarget(`a:${gen.id}`);
  };

  async function rename(c: Conversation) {
    const title = prompt("Chat name", c.title)?.trim();
    if (!title || title === c.title) return;
    try { await api(`/api/conversations/${c.id}`, "PATCH", { title }); loadChats(); } catch (e) { setError((e as Error).message); }
  }

  async function remove(c: Conversation) {
    if (!confirm(`Delete the chat "${c.title || "Untitled"}"?`)) return;
    try {
      await api(`/api/conversations/${c.id}`, "DELETE");
      if (activeId === c.id) newChat();
      loadChats();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const q = query.trim().toLowerCase();
  const shown = chats.filter((c) => !q || c.title.toLowerCase().includes(q) || (names[c.team_id ?? c.agent_id ?? ""] ?? "").toLowerCase().includes(q));
  const groups: [string, Conversation[]][] = [];
  for (const c of shown) {
    const label = dayLabel(c.updated_at);
    if (groups[groups.length - 1]?.[0] === label) groups[groups.length - 1][1].push(c); else groups.push([label, [c]]);
  }

  const active = chats.find((c) => c.id === activeId);
  const generalAgent = agents.find((a) => a.name === "General");
  const pickTarget = (v: string) => { setTarget(v); localStorage.setItem("blackarc.target", v); };
  const isNew = !view.conversationId;
  const [kind, targetId] = target.split(":");

  return (
    <div className={`work${showList ? " showlist" : ""}${collapsed ? " collapsed" : ""}`}>
      <div className="list">
        <div className="top">
          <div className="toprow">
            <button className="grow" onClick={newChat}>+ New chat</button>
            <button className="ghost icon" title="Hide the chat list" aria-label="Hide the chat list" onClick={() => collapse(true)}>«</button>
          </div>
          <input placeholder="Search chats" value={query} onChange={(e) => setQuery(e.target.value)} />
        </div>
        <div className="items">
          {loaded && chats.length === 0 && <div className="note" style={{ padding: 10 }}>Your chats will be listed here.</div>}
          {chats.length > 0 && shown.length === 0 && <div className="note" style={{ padding: 10 }}>No chat matches “{query.trim()}”.</div>}
          {groups.map(([label, items]) => (
            <div key={label}>
              <div className="day">{label}</div>
              {items.map((c) => (
                <div key={c.id} className={`conv${c.id === activeId ? " on" : ""}`} role="button" tabIndex={0} onClick={() => openChat(c.id)}
                  onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) openChat(c.id); }}>
                  <div className="t">
                    <div>{c.title || "Untitled"}</div>
                    <small>{c.team_id ? "Team · " : ""}{names[c.team_id ?? c.agent_id ?? ""] ?? (c.team_id ? "deleted team" : "deleted agent")}</small>
                  </div>
                  <button title="Delete chat" aria-label="Delete chat" onClick={(e) => { e.stopPropagation(); remove(c); }}>×</button>
                </div>
              ))}
            </div>
          ))}
        </div>
      </div>
      <div className="pane">
        {collapsed && <div className="deskbar"><button className="ghost small" onClick={() => collapse(false)} title="Show the chat list">☰ Chats</button></div>}
        <div className="mobilebar"><button className="ghost small" onClick={() => setShowList(!showList)}>{showList ? "Close" : "Chats"}</button></div>
        {error && <div className="err" style={{ margin: 12 }}>{error}</div>}
        {failed ? null : loaded && agents.length === 0 ? (
          <div className="chat"><div className="log"><div className="empty">
            No agents yet. <Link href="/providers" style={{ color: "var(--accent2)" }}>Connect a model</Link>, then{" "}
            <Link href="/agents" style={{ color: "var(--accent2)" }}>create an agent</Link> to start chatting.
          </div></div></div>
        ) : loaded && (isNew ? target : true) ? (
          <Chat
            key={view.key}
            title={active?.title ?? "New chat"}
            conversationId={view.conversationId}
            agentId={isNew && kind === "a" ? targetId : undefined}
            teamId={isNew && kind === "t" ? targetId : undefined}
            hideNewChat
            controls
            onConversation={(id) => { setActiveId(id); setUrl(id); }}
            onActivity={loadChats}
            header={isNew && !activeId ? (
              <div className="pick">
                <b>New chat with</b>
                <select value={target} onChange={(e) => pickTarget(e.target.value)}>
                  {generalAgent && <optgroup label="General"><option value={`a:${generalAgent.id}`}>General assistant{generalAgent.model ? ` · ${generalAgent.model}` : ""}</option></optgroup>}
                  <optgroup label="Agents">{agents.filter((a) => a.name !== "General").map((a) => <option key={a.id} value={`a:${a.id}`}>{a.name}{a.model ? ` · ${a.model}` : ""}</option>)}</optgroup>
                  {teams.length > 0 && <optgroup label="Teams">{teams.map((t) => <option key={t.id} value={`t:${t.id}`}>{t.name}</option>)}</optgroup>}
                </select>
              </div>
            ) : (
              <div className="chathead">
                <b title={active?.title}>{active?.title ?? "Chat"}</b>
                {active && <span className="tag">{names[active.team_id ?? active.agent_id ?? ""] ?? (active.team_id ? "deleted team" : "deleted agent")}</span>}
                {active && <button className="linkbtn" onClick={() => rename(active)}>Rename</button>}
              </div>
            )}
          />
        ) : null}
      </div>
    </div>
  );
}
