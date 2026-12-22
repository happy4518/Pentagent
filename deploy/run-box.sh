#!/usr/bin/env bash
# Start BlackArc on a remote box WITH the login gateway.
#   - API  on 127.0.0.1:8717   (not public)
#   - web  on 127.0.0.1:3717   (not public)
#   - login gateway on 0.0.0.0:${GW_PORT:-8080}  <-- the only public port
# Credentials come from deploy/auth.env (created by cloud-setup if missing).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
export PATH="$HOME/.local/bin:$PATH"   # pnpm (corepack shim) lives here
[ -f "$ROOT/deploy/auth.env" ] && set -a && . "$ROOT/deploy/auth.env" && set +a
export BLACKARC_ARSENAL="${BLACKARC_ARSENAL:-$ROOT/skills}"
export GW_PORT="${GW_PORT:-8080}"
API_PORT="${BLACKARC_API_PORT:-8717}"
WEB_PORT="${BLACKARC_WEB_PORT:-3717}"

trap 'kill $(jobs -p) 2>/dev/null' EXIT
.venv/bin/uvicorn blackarc.api:app --host 127.0.0.1 --port "$API_PORT" &
( cd web && exec pnpm exec next start -H 127.0.0.1 -p "$WEB_PORT" ) &
sleep 1
.venv/bin/python deploy/gateway.py &
echo "BlackArc up. Public login: http://<this-box>:${GW_PORT}/login"
# If ANY of the three dies, exit non-zero so systemd (Restart=on-failure) restarts the whole stack.
wait -n || true
echo "BlackArc: a process exited - exiting so systemd restarts the whole stack" >&2
exit 1
