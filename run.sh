#!/usr/bin/env bash
# Start BlackArc: API on :8717 and web app on :3717. Ctrl-C stops both.
# Other ports: BLACKARC_API_PORT=9001 BLACKARC_WEB_PORT=9002 ./run.sh
set -euo pipefail
cd "$(dirname "$0")"
export BLACKARC_API_PORT="${BLACKARC_API_PORT:-8717}"
export BLACKARC_WEB_PORT="${BLACKARC_WEB_PORT:-3717}"
export NEXT_PUBLIC_BLACKARC_API="http://localhost:${BLACKARC_API_PORT}"
for port in "$BLACKARC_API_PORT" "$BLACKARC_WEB_PORT"; do
  if ss -ltn 2>/dev/null | grep -q ":${port}\b"; then
    echo "Port ${port} is already in use. BlackArc may already be running (open http://localhost:${BLACKARC_WEB_PORT})," >&2
    echo "or pick other ports: BLACKARC_API_PORT=9001 BLACKARC_WEB_PORT=9002 ./run.sh" >&2
    exit 1
  fi
done
# The web app is built first and then served, so what you open is always the current code.
(cd web && pnpm exec next build)
trap 'kill $(jobs -p) 2>/dev/null' EXIT
.venv/bin/uvicorn blackarc.api:app --host 127.0.0.1 --port "$BLACKARC_API_PORT" &
(cd web && exec pnpm exec next start -p "$BLACKARC_WEB_PORT") &
echo "BlackArc: open http://localhost:${BLACKARC_WEB_PORT}"
wait
