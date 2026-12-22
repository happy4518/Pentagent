"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Skill } from "@/lib/api";

const TEMPLATE = `# When to use this skill
Describe the kind of task this skill is for.

# Steps
1. First step.
2. Second step.

# Rules
- Things the agent must always or never do.
`;

function SkillRow({ skill, onChanged }: { skill: Skill; onChanged: () => void }) {
  const [content, setContent] = useState<string | null>(null);
  const [saved, setSaved] = useState("");
  const [error, setError] = useState("");
  const asked = useRef(false);
  const load = (open: boolean) => {
    if (open && content === null && !asked.current) {
      asked.current = true;
      api<{ content: string }>(`/api/skills/${skill.path}`).then((r) => { setContent(r.content); setSaved(r.content); setError(""); })
        .catch((e) => { setError(`Could not open this skill: ${e.message}`); asked.current = false; });
    }
  };
  async function save() {
    try { await api(`/api/skills/${skill.path}`, "PUT", { content }); setSaved(content ?? ""); setError(""); onChanged(); } catch (e) { setError((e as Error).message); }
  }
  async function remove() {
    if (!confirm(`Delete the skill "${skill.name}"?`)) return;
    try { await api(`/api/skills/${skill.path}`, "DELETE"); onChanged(); } catch (e) { setError((e as Error).message); }
  }
  return (
    <details className="item" style={{ marginBottom: 6 }} onToggle={(e) => load((e.target as HTMLDetailsElement).open)}>
      <summary>
        <b>{skill.name}</b><span className="what">{skill.description}</span>
        {skill.files.length > 1 && <span className="tag">{skill.files.length} files</span>}
        {skill.custom && <span className="tag run">yours</span>}
      </summary>
      {error && <div className="err" style={{ margin: 10 }}>{error}</div>}
      <textarea style={{ border: 0, borderTop: "1px solid var(--line)", borderRadius: 0, minHeight: 260 }} value={content ?? ""} placeholder={error ? "" : "Loading…"}
        readOnly={content === null} onChange={(e) => setContent(e.target.value)} />
      <div className="row" style={{ padding: "8px 12px", borderTop: "1px solid var(--line)", justifyContent: "space-between" }}>
        <span className="note">{skill.files.join(" · ")}</span>
        <div className="row">
          <button className="danger small" onClick={remove}>Delete</button>
          <button className="small" onClick={save} disabled={content === null || content === saved}>{content === saved ? "Saved" : "Save"}</button>
        </div>
      </div>
    </details>
  );
}

export default function SkillsPage() {
  const [skills, setSkills] = useState<Skill[] | null>(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [mode, setMode] = useState<"" | "write" | "upload">("");
  const [form, setForm] = useState({ name: "", description: "", content: TEMPLATE });
  const [picked, setPicked] = useState<{ path: string; content: string }[]>([]);
  const [uploadName, setUploadName] = useState("");
  const [skipped, setSkipped] = useState<string[]>([]);
  const folderInput = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);

  // Dropped items can be files or whole folders; folders are walked so every file keeps its path.
  async function onDrop(e: React.DragEvent) {
    e.preventDefault();
    setOver(false);
    const entries = Array.from(e.dataTransfer.items).map((i) => i.webkitGetAsEntry?.()).filter(Boolean) as FileSystemEntry[];
    const files: File[] = [];
    const walk = async (entry: FileSystemEntry, prefix: string): Promise<void> => {
      if (entry.isFile) {
        const file = await new Promise<File>((res, rej) => (entry as FileSystemFileEntry).file(res, rej));
        Object.defineProperty(file, "webkitRelativePath", { value: prefix + file.name });
        files.push(file);
      } else {
        const reader = (entry as FileSystemDirectoryEntry).createReader();
        for (;;) {
          const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
          if (!batch.length) break;
          for (const child of batch) await walk(child, `${prefix}${entry.name}/`);
        }
      }
    };
    for (const entry of entries) await walk(entry, "");
    if (!files.length) return;
    setMode("upload");
    await readFiles(files);
  }

  const load = useCallback(() => api<Skill[]>("/api/skills").then(setSkills).catch((e) => setError(e.message)), []);
  const fileInput = useRef<HTMLInputElement>(null);
  const nameTyped = useRef(false);
  const creating = useRef(false);
  useEffect(() => { load(); }, [load]);
  // React does not know the folder-picker attribute, so it is set on the element directly.
  useEffect(() => { folderInput.current?.setAttribute("webkitdirectory", ""); }, [mode]);

  async function readFiles(list: FileList | File[] | null) {
    if (!list?.length) return;
    const out: { path: string; content: string }[] = [], skip: string[] = [];
    for (const f of Array.from(list)) {
      const path = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
      if (f.size > 2_000_000 || /\.(png|jpe?g|gif|webp|pdf|zip|gz|ico|woff2?|mp[34]|bin|exe)$/i.test(f.name) || path.split("/").some((p) => p.startsWith("."))) { skip.push(path); continue; }
      out.push({ path, content: await f.text() });
    }
    setPicked(out);
    setSkipped(skip);
    // The name follows what was picked until you type your own.
    if (!nameTyped.current) setUploadName((out[0]?.path.includes("/") ? out[0].path.split("/")[0] : out[0]?.path.replace(/\.(md|markdown|txt)$/i, "")) ?? "");
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (creating.current) return;
    creating.current = true;
    setError("");
    setNotice("");
    try {
      const s = mode === "write" ? await api<Skill>("/api/skills", "POST", form)
        : await api<Skill>("/api/skills/upload", "POST", { name: uploadName, files: picked });
      setNotice(`Skill "${s.name}" added. Agents with the Skills tool can use it, and you can attach it to any chat or task.`);
      setMode(""); setForm({ name: "", description: "", content: TEMPLATE }); setPicked([]); setUploadName(""); setSkipped([]); nameTyped.current = false;
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      creating.current = false;
    }
  }

  const q = query.trim().toLowerCase();
  const shown = (skills ?? []).filter((s) => !q || `${s.name} ${s.description} ${s.category}`.toLowerCase().includes(q));
  const categories = [...new Set(shown.map((s) => s.category || "other"))].sort((a, b) => (a === "custom" ? -1 : b === "custom" ? 1 : a.localeCompare(b)));

  return (
    <>
      <div className="head">
        <div>
          <h1>Skills</h1>
          <p className="sub">A skill is a set of instructions for one kind of work, kept as a folder with a SKILL.md file. Attach skills to a chat or task, or let agents with the <b>Skills</b> tool pick them up on their own.</p>
        </div>
        <div className="row">
          <input placeholder="Search skills" value={query} onChange={(e) => setQuery(e.target.value)} style={{ width: 200 }} />
          <button className="ghost" onClick={() => setMode(mode === "upload" ? "" : "upload")}>Upload files or folder</button>
          <button onClick={() => setMode(mode === "write" ? "" : "write")}>Write a skill</button>
        </div>
      </div>
      {error && <div className="err">{error}</div>}
      {notice && <div className="panel" style={{ borderColor: "var(--ok)" }}>{notice}</div>}

      <div className={`drop${over ? " over" : ""}`} onDragOver={(e) => { e.preventDefault(); setOver(true); }}
        onDragLeave={() => setOver(false)} onDrop={onDrop}>
        <b>Drop a skill here</b> — a folder with a SKILL.md, or one or more .md files. Or use the buttons above.
      </div>

      {mode === "write" && (
        <form className="panel" onSubmit={create}>
          <div className="row top">
            <div className="grow"><label>Name</label><input value={form.name} placeholder="e.g. competitor-report" onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="grow" style={{ flex: 2 }}><label>One-line description (agents use this to decide when the skill applies)</label>
              <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
          </div>
          <label>Instructions (markdown)</label>
          <textarea style={{ minHeight: 240 }} value={form.content} onChange={(e) => setForm({ ...form, content: e.target.value })} />
          <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
            <button disabled={!form.name.trim() || !form.description.trim() || !form.content.trim()}>Create skill</button>
          </div>
        </form>
      )}

      {mode === "upload" && (
        <form className="panel" onSubmit={create}>
          <div className="row top">
            <div className="grow"><label>Markdown file(s)</label><input type="file" multiple accept=".md,.markdown,.txt" ref={fileInput}
              onChange={(e) => { if (folderInput.current) folderInput.current.value = ""; readFiles(e.target.files); }} /></div>
            <div className="grow"><label>Or a whole skill folder</label><input type="file" multiple ref={folderInput}
              onChange={(e) => { if (fileInput.current) fileInput.current.value = ""; readFiles(e.target.files); }} /></div>
            <div className="grow"><label>Skill name</label><input value={uploadName} onChange={(e) => { nameTyped.current = e.target.value.trim() !== ""; setUploadName(e.target.value); }} /></div>
          </div>
          <div className="note" style={{ marginTop: 8 }}>
            A folder needs a SKILL.md at its top. A single .md file becomes the skill's SKILL.md. Text files only, up to 2 MB each.
          </div>
          {picked.length > 0 && <div className="note">Ready to upload: {picked.map((p) => p.path).join(" · ")}</div>}
          {skipped.length > 0 && <div className="note" style={{ color: "var(--warn)" }}>Skipped (not text, hidden, or too large): {skipped.join(" · ")}</div>}
          <div className="row" style={{ justifyContent: "flex-end", marginTop: 12 }}>
            <button disabled={!uploadName.trim() || picked.length === 0}>Upload skill</button>
          </div>
        </form>
      )}

      {skills?.length === 0 && <p className="sub">No skills are installed yet. Bundled skills install when the server starts; reload in a moment.</p>}
      {skills === null && !error && <p className="sub">Loading…</p>}
      {skills && skills.length > 0 && shown.length === 0 && <div className="panel empty">No skill matches “{query.trim()}”.</div>}
      {categories.map((c) => (
        <div key={c}>
          <h2>{c === "custom" ? "Your skills" : c}</h2>
          {shown.filter((s) => (s.category || "other") === c).map((s) => <SkillRow key={s.path} skill={s} onChanged={load} />)}
        </div>
      ))}
    </>
  );
}
