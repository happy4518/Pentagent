#!/usr/bin/env bash
# =============================================================================
# BlackArc setup for ANOTHER MACHINE — run once after copying the repo here.
#
#   bash setup.sh          # then:  ./run-here.sh
#
# Does the one-time work: Python 3.14 venv (via uv), install core+server,
# install web deps (pnpm), point at the skills arsenal, init the database.
# Everything stays on localhost — this is the normal local setup, not a server.
#
# Before running, copy the skills arsenal onto this machine too (it is NOT part
# of the repo). Put it next to the repo as ./skills, or set BLACKARC_ARSENAL.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"
API_PORT="${BLACKARC_API_PORT:-8717}"
WEB_PORT="${BLACKARC_WEB_PORT:-3717}"
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# ---- skills arsenal (separate from the repo) --------------------------------
if [ -z "${BLACKARC_ARSENAL:-}" ]; then
  if   [ -d "$ROOT/skills" ];      then BLACKARC_ARSENAL="$ROOT/skills"
  elif [ -d "/home/ram/skills" ];  then BLACKARC_ARSENAL="/home/ram/skills"
  else die "Skills arsenal not found. Copy the 'skills' folder next to this repo (./skills) or set BLACKARC_ARSENAL=/path/to/skills, then re-run."; fi
fi
[ -f "$BLACKARC_ARSENAL/sqli/SKILL.md" ] || die "BLACKARC_ARSENAL=$BLACKARC_ARSENAL isn't the arsenal (no sqli/SKILL.md)."
say "Arsenal: $BLACKARC_ARSENAL"

# ---- python 3.14 venv via uv (the project requires 3.14) --------------------
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
  say "installing uv (user-space, no sudo)"
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi
command -v uv >/dev/null 2>&1 || die "uv not available; see https://docs.astral.sh/uv/"
say "Python 3.14 venv + core/server (editable, pulls all deps)"
uv python install 3.14
[ -x .venv/bin/python ] || uv venv --python 3.14 .venv
# core/pyproject's [tool.uv].override-dependencies is only honored for the project
# root, not a bare `uv pip install -e ./core`; extract and pass it via --override.
.venv/bin/python - > deploy/overrides.txt <<'PY'
import tomllib
d = tomllib.load(open("core/pyproject.toml", "rb"))
for line in d.get("tool", {}).get("uv", {}).get("override-dependencies", []):
    print(line)
PY
# core extras: `anthropic` (Claude provider) + `mcp` (the MCP page + httpx2 testclient).
# Without them the Anthropic model provider and every MCP tool-server silently fail.
# pytest is included so this machine can self-verify with ./test-here.sh below.
uv pip install --python .venv/bin/python --override deploy/overrides.txt -e "./core[anthropic,mcp]" -e ./server pytest
.venv/bin/python -c "import blackarc.api, run_agent, mcp, anthropic" \
  || die "import check failed (core/server or the anthropic/mcp extras not wired)."

# ---- node + web deps --------------------------------------------------------
command -v node >/dev/null 2>&1 || die "Node.js not found. Install Node 20+ (e.g. via nvm) and re-run."
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 20 ] || die "Node $NODE_MAJOR is too old; need 20+."
if ! command -v pnpm >/dev/null 2>&1; then
  say "enabling pnpm via corepack (shim into ~/.local/bin, no sudo)"
  mkdir -p "$HOME/.local/bin"
  corepack enable --install-directory "$HOME/.local/bin" pnpm 2>/dev/null \
    || corepack prepare pnpm@latest --activate 2>/dev/null \
    || npm i -g pnpm
fi
command -v pnpm >/dev/null 2>&1 || die "pnpm not available; enable corepack or install pnpm, then re-run."
say "web: install deps"
( cd web && pnpm install )

# ---- data dir + db ----------------------------------------------------------
say "init database + skill sync"
export BLACKARC_ARSENAL
.venv/bin/python -c "from blackarc import config; from blackarc.db import init_db; init_db(); print('ready at', config.DATA)"

# ---- start script that remembers the arsenal path ---------------------------
cat > "$ROOT/run-here.sh" <<EOF
#!/usr/bin/env bash
# Start BlackArc on this machine (localhost). Ctrl-C stops both.
set -euo pipefail
cd "\$(dirname "\$0")"
export BLACKARC_ARSENAL="$BLACKARC_ARSENAL"
export NEXT_PUBLIC_BLACKARC_API="http://localhost:$API_PORT"
( cd web && pnpm exec next build )                       # serve the current code
trap 'kill \$(jobs -p) 2>/dev/null' EXIT
.venv/bin/uvicorn blackarc.api:app --host 127.0.0.1 --port $API_PORT &
( cd web && exec pnpm exec next start -p $WEB_PORT ) &
echo "BlackArc: open http://localhost:$WEB_PORT"
wait
EOF
chmod +x "$ROOT/run-here.sh"

# ---- self-test script (no API key needed; uses the fake model server) -------
cat > "$ROOT/test-here.sh" <<EOF
#!/usr/bin/env bash
# Verify this install: server suite (fake model, no key) + web type-check.
set -euo pipefail
cd "\$(dirname "\$0")"
export BLACKARC_ARSENAL="$BLACKARC_ARSENAL"
PY="\$PWD/.venv/bin/python"       # absolute: avoids a sys.prefix warning from ../ paths
echo "== server tests =="
( cd server && BLACKARC_AUTO_REPORT=0 "\$PY" -m pytest -q -p no:cacheprovider )
echo "== web type-check =="
( cd web && pnpm exec tsc --noEmit -p . )
echo "All checks passed."
EOF
chmod +x "$ROOT/test-here.sh"

cat <<EOF

=========================  Setup complete.  =========================

VERIFY:  ./test-here.sh         (server suite + web type-check; no API key needed)
START:   ./run-here.sh          then open  http://localhost:$WEB_PORT

Next, in the web app -> Models: add your provider + API key (this machine starts with a fresh DB and no key).
Only point agents at targets you are authorized to test.
EOF
