"""Screenshots attached to findings — the proof a triager looks at first.

They come from three places: the shared browser (``attach_screenshot``: the page as the agent sees it, logged in),
an image file the agent saved in its working folder (``attach_file``, or the "## Screenshots" list at the end of an
AI-drafted report — how the coding programs, which cannot call BlackArc's tools, hand theirs over), or a person
uploading one on the Reports page. Files live in DATA/attachments/<finding id>/ and are listed on the finding.

Only real images are kept (checked by their first bytes, not their name), at most MAX_PER_FINDING of at most
MAX_BYTES each, and a workspace path can never reach outside that workspace.
"""
from __future__ import annotations

import base64
import re
import secrets
import shutil
import threading
import time
from pathlib import Path
from typing import Optional

from . import config

_attach_lock = threading.Lock()   # serialize attach: read-index → write-file → append-entry must not interleave
from .db import Finding, Run, session

ROOT = config.DATA / "attachments"
MAX_BYTES = 8 * 1024 * 1024
MAX_PER_FINDING = 12
MEDIA = {"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")


def image_kind(data: bytes) -> Optional[str]:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _caption(text: str) -> str:
    return " ".join((text or "").split())[:300]


def add(finding_id: str, data: bytes, caption: str = "", source: str = "", extra: dict | None = None) -> dict:
    """Keep an image as evidence of a finding. ``extra`` adds context fields to the stored entry (e.g. the page
    url/title a browser shot was taken on), so the saved evidence records what it actually shows."""
    if not data:
        return {"error": "The image is empty"}
    if len(data) > MAX_BYTES:
        return {"error": f"The image is larger than {MAX_BYTES // (1024 * 1024)} MB"}
    ext = image_kind(data)
    if ext is None:
        return {"error": "Not an image: attach a PNG, JPEG, GIF or WebP file"}
    # The lock makes the read-index → write-file → append-entry sequence atomic, so two concurrent attaches to the
    # same finding can't compute the same index (overwriting each other's file) or lose one entry on the second commit.
    with _attach_lock, session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return {"error": f"No finding with id {finding_id}"}
        have = list(f.attachments or [])
        if len(have) >= MAX_PER_FINDING:
            return {"error": f"This finding already has {MAX_PER_FINDING} screenshots; remove one first"}
        n = 1 + max((int(m.group(1)) for a in have if (m := re.search(r"-(\d+)\.\w+$", a.get("file", "")))), default=0)
        name = f"{finding_id[:12]}-{secrets.token_hex(3)}-{n}.{ext}"   # random mid-segment: never overwrites an existing file
        folder = ROOT / finding_id
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
        entry = {"file": name, "caption": _caption(caption), "source": source[:40], "added": time.time(), "size": len(data),
                 **{k: str(v)[:1000] for k, v in (extra or {}).items() if v}}
        f.attachments = have + [entry]   # a new list, so the JSON column is seen as changed
        f.updated_at = time.time()
        s.add(f)
        s.commit()
    return {"attached": True, **entry}


def path_of(finding_id: str, name: str) -> Optional[Path]:
    """The file of one of the finding's screenshots, or None (also for any name that is not one of them)."""
    if not _NAME.match(name or ""):
        return None
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None or name not in {a.get("file") for a in (f.attachments or [])}:
            return None
    p = ROOT / finding_id / name
    return p if p.is_file() else None


def remove(finding_id: str, name: str) -> bool:
    with session() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            return False
        keep = [a for a in (f.attachments or []) if a.get("file") != name]
        if len(keep) == len(f.attachments or []):
            return False
        f.attachments = keep
        f.updated_at = time.time()
        s.add(f)
        s.commit()
    if _NAME.match(name):
        (ROOT / finding_id / name).unlink(missing_ok=True)
    return True


def delete_all(finding_id: str) -> None:
    if re.match(r"^[A-Za-z0-9_-]+$", finding_id or ""):
        shutil.rmtree(ROOT / finding_id, ignore_errors=True)


def data_uri(finding_id: str, name: str) -> Optional[str]:
    p = path_of(finding_id, name)
    if p is None:
        return None
    ext = name.rsplit(".", 1)[-1]
    return f"data:{MEDIA.get(ext, 'image/png')};base64,{base64.b64encode(p.read_bytes()).decode()}"


def workspace_of(run_id: str) -> Optional[Path]:
    """The working folder of a run — the chat's folder, as the runtime sets it up (a team member uses its parent's)."""
    with session() as s:
        run = s.get(Run, run_id)
        if run is None:
            return None
        home = run.conversation_id
        if not home and run.parent_run_id:
            parent = s.get(Run, run.parent_run_id)
            home = (parent.conversation_id if parent else None) or run.parent_run_id
    return config.WORKSPACES / (home or run_id)


def from_workspace(finding_id: str, workspace: Optional[Path], rel: str, caption: str = "", source: str = "agent") -> dict:
    """Attach an image the agent saved in its working folder. The path must stay inside that folder."""
    if workspace is None:
        return {"error": "No working folder for this run"}
    rel = (rel or "").strip().strip("`'\"")
    if not rel:
        return {"error": "Give the path of the image in your working folder"}
    root = workspace.resolve()
    target = (root / rel).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return {"error": f"No file {rel} in your working folder"}
    if target.stat().st_size > MAX_BYTES:
        return {"error": f"{rel} is larger than {MAX_BYTES // (1024 * 1024)} MB"}
    return add(finding_id, target.read_bytes(), caption or Path(rel).stem.replace("-", " ").replace("_", " "), source)


def from_browser(finding_id: str, caption: str = "", session_name: str = "A", url: str = "") -> dict:
    """Screenshot a shared-browser session (optionally opening a URL in it first) and attach it."""
    from . import browser_session
    b = browser_session.SESSION
    try:
        if url:
            opened = b.navigate(url, session_name)
            if isinstance(opened, dict) and opened.get("error"):
                return {"error": f"Could not open {url}: {opened['error']}"}
            time.sleep(1.5)   # let the page paint
        shot = b.screenshot_b64(session_name)
    except Exception as exc:   # no display / no Chromium on this machine
        return {"error": f"The shared browser is not available ({type(exc).__name__}). Save a screenshot in your working "
                         "folder and use attach_file instead."}
    if not shot:
        return {"error": "The shared browser is not running or has no such session. Open the page with browser_open first, "
                         "or save a screenshot in your working folder and use attach_file."}
    try:
        data = base64.b64decode(shot)
    except ValueError:
        return {"error": "The browser returned an unreadable screenshot"}
    # Capture WHAT the shot shows, so it is a checkable artifact rather than a blind "attached": the page the shot was
    # taken on (url/title/visible text) is stored with the evidence and returned so the caller can confirm it really
    # shows the proof — and a CAPTCHA/anti-bot or an empty page is flagged, because that is almost never valid proof.
    info = {}
    try:
        info = browser_session.SESSION.page_info(session_name) or {}
    except Exception:
        info = {}
    page_url, page_title = (info.get("url") or "")[:1000], (info.get("title") or "")[:300]
    text = " ".join((info.get("text") or "").split())
    res = add(finding_id, data, caption, source=f"browser:{session_name}",
              extra={"page_url": page_url, "page_title": page_title})
    if "error" in res:
        return res
    res["captured"] = {"url": page_url, "title": page_title, "text_snippet": text[:300], "captcha": bool(info.get("captcha"))}
    warn = [w for w, bad in (("a CAPTCHA / anti-bot challenge is on the page", info.get("captcha")),
                             ("the page has no visible text", not text)) if bad]
    if warn:
        res["warning"] = ("This screenshot probably does NOT show the proof: " + "; ".join(warn) +
                          ". Confirm it shows what your caption claims; re-capture the right page before relying on it.")
    return res
