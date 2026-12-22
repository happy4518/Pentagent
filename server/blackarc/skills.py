"""Skills on disk: folders under the data folder, each with a SKILL.md and optional supporting files."""
import re
import shutil
from pathlib import Path
from typing import Optional

from . import config

ROOT = config.HOME / "skills"
CUSTOM = "custom"  # category folder for skills created or uploaded in BlackArc
MAX_FILE_BYTES = 2_000_000


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if not s:
        raise ValueError("A skill name needs at least one letter or digit")
    return s[:64]


def _meta(skill_md: Path) -> dict:
    head = skill_md.read_text(errors="replace")[:4000]
    name = re.search(r"^name:\s*(.+)$", head, re.M)
    desc = re.search(r"^description:\s*(.+)$", head, re.M)
    rel = skill_md.parent.relative_to(ROOT)
    clean = lambda m, default: (m.group(1) if m else default).strip().strip("\"'")  # noqa: E731
    return {"name": clean(name, skill_md.parent.name), "description": clean(desc, ""),
            "category": rel.parts[0] if len(rel.parts) > 1 else "", "path": str(rel),
            "custom": rel.parts[0] == CUSTOM,
            "files": sorted(str(f.relative_to(skill_md.parent)) for f in skill_md.parent.rglob("*") if f.is_file())}


def list_skills() -> list[dict]:
    return [_meta(f) for f in sorted(ROOT.rglob("SKILL.md"))] if ROOT.is_dir() else []


def folder(path: str) -> Optional[Path]:
    """The skill folder for a listed path, or None when it is not a skill inside the skills root."""
    f = (ROOT / path).resolve()
    return f if f.is_relative_to(ROOT.resolve()) and (f / "SKILL.md").is_file() else None


def content_by_name(name: str) -> Optional[str]:
    for s in list_skills():
        if s["name"] == name:
            return (ROOT / s["path"] / "SKILL.md").read_text(errors="replace")
    return None


def full_content_by_name(name: str) -> Optional[str]:
    """SKILL.md plus every supporting .md (the references/ catalog), concatenated — the whole
    technique list, for building a coverage checklist. SKILL.md alone is only the overview."""
    for s in list_skills():
        if s["name"] == name:
            base = ROOT / s["path"]
            parts: list[str] = []
            md = base / "SKILL.md"
            if md.is_file():
                parts.append(md.read_text(errors="replace"))
            for f in sorted(base.rglob("*.md")):
                if f.name != "SKILL.md":
                    parts.append(f.read_text(errors="replace"))
            return "\n\n".join(parts)
    return None


def _frontmatter(name: str, description: str) -> str:
    one_line = " ".join(description.split()).replace('"', "'")
    return f'---\nname: {name}\ndescription: "{one_line}"\nversion: 1.0.0\n---\n\n'


def create(name: str, description: str, body: str) -> dict:
    """A new skill from a name, a one-line description and markdown instructions."""
    target = ROOT / CUSTOM / slug(name)
    if target.exists():
        raise FileExistsError(f"A skill named '{slug(name)}' already exists")
    target.mkdir(parents=True)
    (target / "SKILL.md").write_text(_frontmatter(slug(name), description) + body.strip() + "\n")
    return _meta(target / "SKILL.md")


def upload(name: str, files: list[dict]) -> dict:
    """A new skill from uploaded text files ({path, content}). One file must be SKILL.md; a lone .md file
    becomes SKILL.md. A SKILL.md without frontmatter gets one, so the skill is always discoverable."""
    if not files:
        raise ValueError("No files were uploaded")
    cleaned = {}
    for f in files:
        rel = Path(str(f.get("path", "")).replace("\\", "/"))
        if rel.is_absolute() or ".." in rel.parts or not rel.parts:
            raise ValueError(f"Bad file path: {f.get('path')}")
        data = str(f.get("content", ""))
        if len(data.encode()) > MAX_FILE_BYTES:
            raise ValueError(f"{rel} is larger than {MAX_FILE_BYTES // 1_000_000} MB")
        cleaned[rel] = data
    # A folder upload carries its top folder in every path; drop it when all files share it.
    tops = {p.parts[0] for p in cleaned}
    if len(tops) == 1 and all(len(p.parts) > 1 for p in cleaned):
        cleaned = {Path(*p.parts[1:]): d for p, d in cleaned.items()}
    if len(cleaned) == 1 and next(iter(cleaned)).suffix.lower() == ".md":
        cleaned = {Path("SKILL.md"): next(iter(cleaned.values()))}
    main = next((p for p in cleaned if p.as_posix().lower() == "skill.md"), None)
    if main is None:
        raise ValueError("The upload needs a SKILL.md file (or be a single .md file)")
    text = cleaned.pop(main)
    if not re.match(r"^---\s*\n.*?^name:", text, re.S | re.M):
        first = next((line.strip("# ").strip() for line in text.splitlines() if line.strip()), "")
        text = _frontmatter(slug(name), first[:200]) + text
    target = ROOT / CUSTOM / slug(name)
    if target.exists():
        raise FileExistsError(f"A skill named '{slug(name)}' already exists")
    target.mkdir(parents=True)
    (target / "SKILL.md").write_text(text)
    for rel, data in cleaned.items():
        dest = target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(data)
    return _meta(target / "SKILL.md")


def save(path: str, content: str) -> dict:
    f = folder(path)
    if f is None:
        raise FileNotFoundError(path)
    (f / "SKILL.md").write_text(content)
    return _meta(f / "SKILL.md")


def delete(path: str) -> None:
    f = folder(path)
    if f is None:
        raise FileNotFoundError(path)
    shutil.rmtree(f)
