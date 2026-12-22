#!/usr/bin/env bash
# =============================================================================
# BlackArc cloud setup — run this ONCE after copying the repo to a cloud box.
#
#   bash deploy/cloud-setup.sh
#
# What it does (no sudo needed for the app itself):
#   1. installs `uv` (if missing) and makes a Python 3.14 venv  (the project needs 3.14)
#   2. installs the core (hermes-agent) and server (blackarc-server) editable
#   3. provisions pnpm via corepack and builds the web app
#   4. prepares the data dir + points at the skills arsenal
#   5. prints how to start it and the security warning you MUST read
#
# Env you can set before running:
#   BLACKARC_ARSENAL   path to the 44-skill arsenal (default: ./skills, else /home/ram/skills)
#   PUBLIC_API         URL the BROWSER uses to reach the API. Leave EMPTY for the
#                      reverse-proxy/same-origin setup (recommended). Set to e.g.
#                      http://1.2.3.4:8717 only if you expose the API directly.
#   BLACKARC_API_PORT  default 8717     BLACKARC_WEB_PORT  default 3717
#   WITH_SYSTEMD=1     also write+enable systemd services (needs sudo)
#   WITH_NGINX=1       also write an nginx same-origin reverse proxy (needs sudo; set DOMAIN)
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."                       # repo root
ROOT="$(pwd)"
API_PORT="${BLACKARC_API_PORT:-8717}"
WEB_PORT="${BLACKARC_WEB_PORT:-3717}"
PUBLIC_API="${PUBLIC_API-}"                   # empty by default (same-origin behind a proxy)

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- arsenal ----
if [ -z "${BLACKARC_ARSENAL:-}" ]; then
  if [ -d "$ROOT/skills" ]; then BLACKARC_ARSENAL="$ROOT/skills"
  elif [ -d "/home/ram/skills" ]; then BLACKARC_ARSENAL="/home/ram/skills"
  else die "Skills arsenal not found. Copy the 44-skill 'skills' folder next to this repo (./skills) or set BLACKARC_ARSENAL=/path/to/skills, then re-run."; fi
fi
[ -f "$BLACKARC_ARSENAL/sqli/SKILL.md" ] || die "BLACKARC_ARSENAL=$BLACKARC_ARSENAL does not look like the arsenal (no sqli/SKILL.md). Copy the skills folder and point BLACKARC_ARSENAL at it."
say "Arsenal: $BLACKARC_ARSENAL ($(find "$BLACKARC_ARSENAL" -maxdepth 1 -type d | wc -l) skill folders)"

# ---------------------------------------------------------------- python -----
say "Python 3.14 venv via uv"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if ! command -v uv >/dev/null 2>&1; then
  say "installing uv (user-space, no sudo)"
  curl -LsSf https://astral.sh/uv/install.sh | sh
fi
command -v uv >/dev/null 2>&1 || die "uv install failed; install it manually: https://docs.astral.sh/uv/"
uv python install 3.14
[ -x .venv/bin/python ] || uv venv --python 3.14 .venv
say "installing core + server (editable) — this pulls all Python deps"
# core/pyproject's [tool.uv].override-dependencies (e.g. Pillow==13.0.0 over a
# transitive ==12.3.0 pin) is only honored for the project root, not for a bare
# `uv pip install -e ./core`. Extract and pass it explicitly via --override.
.venv/bin/python - > deploy/overrides.txt <<'PY'
import tomllib
d = tomllib.load(open("core/pyproject.toml", "rb"))
for line in d.get("tool", {}).get("uv", {}).get("override-dependencies", []):
    print(line)
PY
uv pip install --python .venv/bin/python --override deploy/overrides.txt -e ./core -e ./server
.venv/bin/python -c "import blackarc.api, run_agent" || die "Python import check failed (core/server not wired)."

# ---------------------------------------------------------------- node/web ---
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
say "web: install deps + build (browser API URL = '${PUBLIC_API:-<same-origin /api>}')"
( cd web && pnpm install && NEXT_PUBLIC_BLACKARC_API="$PUBLIC_API" pnpm exec next build )

# ---------------------------------------------------------------- data -------
say "initialising data dir + skill sync"
export BLACKARC_ARSENAL
.venv/bin/python -c "from blackarc import config; from blackarc.db import init_db; init_db(); print('db + home ready at', config.DATA)"

# ---------------------------------------------------------------- run file ---
cat > "$ROOT/run-cloud.sh" <<EOF
#!/usr/bin/env bash
# Start BlackArc on this box. Edit BIND if you front it with a reverse proxy (recommended: 127.0.0.1).
set -euo pipefail
cd "\$(dirname "\$0")"
export BLACKARC_ARSENAL="$BLACKARC_ARSENAL"
export BIND="\${BIND:-127.0.0.1}"
trap 'kill \$(jobs -p) 2>/dev/null' EXIT
.venv/bin/uvicorn blackarc.api:app --host "\$BIND" --port $API_PORT &
( cd web && exec pnpm exec next start -H "\$BIND" -p $WEB_PORT ) &
echo "BlackArc up: API \$BIND:$API_PORT  web \$BIND:$WEB_PORT"
wait
EOF
chmod +x "$ROOT/run-cloud.sh"

# ---------------------------------------------------------------- systemd ----
if [ "${WITH_SYSTEMD:-0}" = "1" ]; then
  say "writing systemd services (needs sudo)"
  U="$(id -un)"
  sudo tee /etc/systemd/system/blackarc-api.service >/dev/null <<EOF
[Unit]
Description=BlackArc API
After=network.target
[Service]
User=$U
WorkingDirectory=$ROOT
Environment=BLACKARC_ARSENAL=$BLACKARC_ARSENAL
ExecStart=$ROOT/.venv/bin/uvicorn blackarc.api:app --host 127.0.0.1 --port $API_PORT
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
  sudo tee /etc/systemd/system/blackarc-web.service >/dev/null <<EOF
[Unit]
Description=BlackArc web
After=blackarc-api.service
[Service]
User=$U
WorkingDirectory=$ROOT/web
ExecStart=$(command -v pnpm) exec next start -H 127.0.0.1 -p $WEB_PORT
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
  sudo systemctl daemon-reload
  sudo systemctl enable --now blackarc-api blackarc-web
  say "systemd: blackarc-api + blackarc-web enabled"
fi

# ---------------------------------------------------------------- nginx ------
if [ "${WITH_NGINX:-0}" = "1" ]; then
  [ -n "${DOMAIN:-}" ] || die "WITH_NGINX=1 needs DOMAIN=your.host.com"
  say "writing nginx same-origin proxy for $DOMAIN (needs sudo)"
  sudo tee /etc/nginx/sites-available/blackarc >/dev/null <<EOF
server {
  listen 80;
  server_name $DOMAIN;
  # Same origin: browser hits https://$DOMAIN, /api/* goes to the API, everything else to the web app.
  location /api/ { proxy_pass http://127.0.0.1:$API_PORT; proxy_set_header Host \$host; proxy_buffering off; }
  location /     { proxy_pass http://127.0.0.1:$WEB_PORT; proxy_set_header Host \$host;
                   proxy_set_header Upgrade \$http_upgrade; proxy_set_header Connection "upgrade"; }
  # !!! ADD AUTH HERE (see the warning below) — e.g. auth_basic + an htpasswd file.
}
EOF
  sudo ln -sf /etc/nginx/sites-available/blackarc /etc/nginx/sites-enabled/blackarc
  sudo nginx -t && sudo systemctl reload nginx
  say "nginx proxy enabled for $DOMAIN (rebuild web with PUBLIC_API='' so the browser uses same-origin /api)"
fi

# ---------------------------------------------------------------- done -------
cat <<EOF

=========================  BlackArc setup complete.  =========================

START IT:
  ./run-cloud.sh                       # API 127.0.0.1:$API_PORT, web 127.0.0.1:$WEB_PORT
  (or if you ran WITH_SYSTEMD=1, it's already running: systemctl status blackarc-web)

THEN, in the web app → Models: add your real provider + API key. The copied database does NOT carry a
working key to a new box, and the key you tested with here is a sandbox key — add a production one.

*** SECURITY — READ THIS ***
BlackArc has NO built-in login, and its agents run shell/file/code tools and make outbound requests ON THIS BOX
with your API key. Do NOT expose it on a public IP unprotected. Choose ONE:
  • SSH tunnel (simplest):   ssh -L $WEB_PORT:127.0.0.1:$WEB_PORT user@cloudhost   then open http://localhost:$WEB_PORT
  • nginx + auth (WITH_NGINX=1 DOMAIN=…): add auth_basic to the generated config and put TLS in front (certbot).
Keep the services bound to 127.0.0.1 (the defaults above do). Only point agents at targets you are authorized to test.
EOF
