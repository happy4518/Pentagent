"""Paths and process-wide settings. Import this before anything from the core runtime."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(os.environ.get("BLACKARC_DATA", ROOT / "data")).resolve()
HOME = DATA / "home"            # the core runtime's state folder (sessions, skills, memory)
WORKSPACES = DATA / "workspaces"  # one working folder per conversation
DB_URL = os.environ.get("BLACKARC_DB", f"sqlite:///{DATA / 'blackarc.db'}")

for _p in (HOME, WORKSPACES):
    _p.mkdir(parents=True, exist_ok=True)
# The core reads its home from this variable; BlackArc always points it at its own data folder.
os.environ["HERMES_HOME"] = str(HOME)

# The bug-hunting skills arsenal: one folder per web-security skill (recon, auth, sqli, xss, ssrf, …), each a
# SKILL.md plus reference files. This is the source the core's skill sync copies into HOME/skills, so every
# specialist can load any skill by name. Point BLACKARC_ARSENAL elsewhere to use a different arsenal.
ARSENAL = Path(os.environ.get("BLACKARC_ARSENAL", "/home/ram/skills")).resolve()
if ARSENAL.is_dir() and "HERMES_BUNDLED_SKILLS" not in os.environ:
    os.environ["HERMES_BUNDLED_SKILLS"] = str(ARSENAL)

# Web tools: search uses the keyless DuckDuckGo backend; page reading uses a free keyless route (the page URL is
# sent to that third-party reader). Edit data/home/config.yaml to switch to a keyed backend.
_core_config = HOME / "config.yaml"
if not _core_config.exists():
    _core_config.write_text("web:\n  extract_backend: exa\n")
