"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

interface MemoryFile { file: string; about: string; content: string }

export default function MemoryPage() {
  const [files, setFiles] = useState<MemoryFile[]>([]);
  const [saved, setSaved] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    api<MemoryFile[]>("/api/memory")
      .then((f) => { setFiles(f); setSaved(Object.fromEntries(f.map((x) => [x.file, x.content]))); })
      .catch((e) => setError(e.message)).finally(() => setLoaded(true));
  }, []);

  async function save(f: MemoryFile) {
    setError("");
    try {
      // An agent may have added to this memory since the page was opened: never overwrite that silently.
      const now = (await api<MemoryFile[]>("/api/memory")).find((x) => x.file === f.file);
      if (now && now.content !== saved[f.file] && now.content !== f.content
        && !confirm(`${f.file} was changed by an agent while this page was open. Saving replaces it with your text.\n\nSave anyway?`)) return;
      await api(`/api/memory/${f.file}`, "PUT", { content: f.content });
      setSaved((s) => ({ ...s, [f.file]: f.content }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <>
      <h1>Memory</h1>
      <p className="sub">What agents remember between chats. Agents with the <b>Memory</b> tool read this at the start of a chat and add to it as they learn. You can correct or clear it here. It is shared by all agents.</p>
      {error && <div className="err">{error}</div>}
      {!loaded && <p className="sub">Loading…</p>}
      {files.map((f) => (
        <div key={f.file} className="panel">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div><b>{f.file}</b> <span className="note">{f.about}</span></div>
            <button onClick={() => save(f)} disabled={saved[f.file] === f.content}>{saved[f.file] === f.content ? "Saved" : "Save"}</button>
          </div>
          <textarea style={{ marginTop: 10, minHeight: 200 }} value={f.content} placeholder="Nothing remembered yet."
            onChange={(e) => setFiles((all) => all.map((x) => (x.file === f.file ? { ...x, content: e.target.value } : x)))} />
        </div>
      ))}
    </>
  );
}
