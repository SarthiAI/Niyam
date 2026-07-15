#!/usr/bin/env bash
# Launch a fleet of real gateway nodes that enroll to the control plane and then
# continuously refresh (pull policy + marg-config + keys + issuer + revocations)
# and push signed audit on their interval. This exercises the control plane the way
# a real estate does: N independent nodes, each doing the full refresh cycle, with
# real Kavach-signed audit the centre independently re-verifies.
#
# Runs the niyam binary directly (gateway profile never loads the ONNX runtime), one
# lightweight process per node on its own port and state dir. Use a host whose glibc
# is >= the build host's (Ubuntu 24.04 is fine for a debian-bookworm binary).
#
# Usage:
#   run_fleet.sh <niyam-bin> <control-url> <enroll-token> <upstream-base-url> <N> \
#                [base_port=8100] [home=/opt/fleet] [interval_seconds=10]
# Teardown: kill $(cat <home>/pids)   (or loadtest/fleet/stop_fleet.sh <home>)
set -euo pipefail
BIN="${1:?niyam binary path required}"
CONTROL="${2:?control-plane url required}"
ENROLL="${3:?enrollment token required}"
UPSTREAM="${4:?upstream base url required}"
N="${5:?node count required}"
BASEPORT="${6:-8100}"
HOME_DIR="${7:-/opt/fleet}"
INTERVAL="${8:-10}"

export OPENAI_API_KEY="${OPENAI_API_KEY:-sk-p15-placeholder}"
mkdir -p "$HOME_DIR"
: > "$HOME_DIR/pids"

echo "launching ${N} fleet nodes -> ${CONTROL} (upstream ${UPSTREAM}, interval ${INTERVAL}s)"
for i in $(seq 1 "$N"); do
  port=$((BASEPORT + i))
  d="$HOME_DIR/node${i}"
  mkdir -p "$d/audit" "$d/marg-audit"
  cat > "$d/marg.toml" <<EOF
[server]
bind = "127.0.0.1:${port}"
[storage]
backend = "sqlite"
path = "${d}/marg.db"
[providers]
default = "openai"
[providers.openai]
api_key = "env:OPENAI_API_KEY"
base_url = "${UPSTREAM}"
timeout_seconds = 30
[admin]
enabled = false
[kavach]
mode = "enforce"
policy_path = "${d}/central-policy.toml"
keypair_path = "${d}/marg.key"
audit_export_path = "${d}/marg-audit/"
EOF
  cat > "$d/gateway.toml" <<EOF
profile = "gateway"
[server]
bind = "0.0.0.0:${port}"
[gateway]
marg_config_path = "${d}/marg.toml"
[audit]
hybrid = true
export_path = "${d}/audit/chain.jsonl"
keypair_path = "${d}/node-audit.key"
[control_plane]
server = "${CONTROL}"
enrollment_token = "${ENROLL}"
node_name = "fleet-${i}"
policy_write_path = "${d}/central-policy.toml"
marg_sqlite_path = "${d}/marg.db"
push_interval_seconds = ${INTERVAL}
EOF
  "$BIN" run --profile gateway --config "$d/gateway.toml" > "$d/node.log" 2>&1 &
  echo $! >> "$HOME_DIR/pids"
  # Stagger so the enroll wave is concurrent-but-not-instantaneous (realistic rollout).
  sleep 0.1
done
echo "started $(wc -l < "$HOME_DIR/pids" | tr -d ' ') nodes; pids in ${HOME_DIR}/pids"
echo "ports ${BASEPORT}..$((BASEPORT + N)); logs in ${HOME_DIR}/nodeN/node.log"
