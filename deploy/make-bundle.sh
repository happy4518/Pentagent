#!/usr/bin/env bash
# =============================================================================
# Build a single transferable archive of BlackArc for another machine:
# the clean repo + the skills arsenal, minus every generated/machine-specific dir.
#
#   bash deploy/make-bundle.sh                 # -> deploy/blackarc-bundle.tar.gz
#   BLACKARC_ARSENAL=/path/to/skills bash deploy/make-bundle.sh
#
# On the new machine:
#   mkdir blackarc && tar -xzf blackarc-bundle.tar.gz -C blackarc && cd blackarc
#   bash setup.sh && ./test-here.sh && ./run-here.sh
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."            # repo root
ROOT="$(pwd)"
OUT="$ROOT/deploy/blackarc-bundle.tar.gz"
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# ---- locate the skills arsenal (same rules as setup.sh) ---------------------
if [ -z "${BLACKARC_ARSENAL:-}" ]; then
  if   [ -d "$ROOT/skills" ];     then BLACKARC_ARSENAL="$ROOT/skills"
  elif [ -d "/home/ram/skills" ]; then BLACKARC_ARSENAL="/home/ram/skills"
  else die "Skills arsenal not found. Set BLACKARC_ARSENAL=/path/to/skills and re-run."; fi
fi
[ -f "$BLACKARC_ARSENAL/sqli/SKILL.md" ] || die "BLACKARC_ARSENAL=$BLACKARC_ARSENAL isn't the arsenal (no sqli/SKILL.md)."

# ---- stage a clean copy, then add skills/ so setup.sh auto-detects it -------
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
STAGE="$TMP/blackarc"
EXCLUDES=(
  --exclude='.venv/' --exclude='node_modules/' --exclude='.next/' --exclude='data/'
  --exclude='.git/' --exclude='__pycache__/' --exclude='*.egg-info/' --exclude='*.pyc'
  --exclude='.pytest_cache/' --exclude='qa/out/' --exclude='deploy/overrides.txt'
  --exclude='run-here.sh' --exclude='test-here.sh' --exclude='server/from-cli.txt'
  --exclude='deploy/blackarc-bundle.tar.gz' --exclude='skills/'
)
rsync -a "${EXCLUDES[@]}" "$ROOT/" "$STAGE/"
rsync -a --exclude='.git/' "$BLACKARC_ARSENAL/" "$STAGE/skills/"

# ---- pack -------------------------------------------------------------------
tar -czf "$OUT" -C "$TMP" blackarc
printf '\nBundle written: %s  (%s)\n' "$OUT" "$(du -h "$OUT" | cut -f1)"
printf 'Arsenal included from: %s\n' "$BLACKARC_ARSENAL"
printf '\nOn the new machine:\n  mkdir blackarc && tar -xzf %s -C blackarc && cd blackarc\n  bash setup.sh && ./test-here.sh && ./run-here.sh\n' "$(basename "$OUT")"
