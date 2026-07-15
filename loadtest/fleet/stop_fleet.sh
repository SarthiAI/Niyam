#!/usr/bin/env bash
# Stop a fleet started by run_fleet.sh. Usage: stop_fleet.sh [home=/opt/fleet]
set -euo pipefail
HOME_DIR="${1:-/opt/fleet}"
if [ -f "$HOME_DIR/pids" ]; then
  while read -r pid; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done < "$HOME_DIR/pids"
  echo "signalled $(wc -l < "$HOME_DIR/pids" | tr -d ' ') fleet processes"
  : > "$HOME_DIR/pids"
else
  echo "no pids file at $HOME_DIR/pids" >&2
fi
