#!/usr/bin/env bash
# Switch a data-plane gateway between safety configurations to isolate the cost of each
# Drishti leg (P15 safety matrix). A check runs exactly when its Drishti section is
# present, so each config below turns on exactly the legs named:
#   off        no safety plane (baseline)
#   injection  prompt-injection ONNX only
#   pii        PII redaction (regex) only
#   output     output-moderation ONNX only
#   full       all three
#
# Models must already be present (bind-mounted at /var/lib/niyam/drishti-models); run
# `safety provision` once and distribute the cache. Runs the gateway WITHOUT --profile so
# the config's [safety] toggles apply (a profile would force its own composition).
#
# Usage: safety_switch.sh <off|injection|pii|output|full> <control_priv> <upstream_priv> \
#                         <enroll_token> <node_name> <image>
set -euo pipefail
CFG="${1:?config}"; CTL="${2:?control priv ip}"; UP="${3:?upstream priv ip}"
ENROLL="${4:?enroll token}"; NAME="${5:?node name}"; IMG="${6:-niyam:p15}"
mkdir -p /root/safety /root/drishti-models

cat > /root/safety/marg.toml <<MARG
[server]
bind = "127.0.0.1:8081"
[storage]
backend = "sqlite"
path = "/var/lib/niyam/niyam-marg.db"
[providers]
default = "openai"
[providers.openai]
api_key = "env:OPENAI_API_KEY"
base_url = "http://${UP}/v1"
timeout_seconds = 30
[admin]
enabled = false
[kavach]
mode = "enforce"
policy_path = "/var/lib/niyam/central-policy.toml"
keypair_path = "/var/lib/niyam/niyam-marg.key"
audit_export_path = "/var/lib/niyam/marg-audit/"
MARG

PROMPT='
[prompt]
max_tokens = 512
positive_label = 1
[prompt.model]
id = "protectai-deberta-v3-prompt-injection-v2"
[prompt.model.model]
source = "remote"
location = "https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/model.onnx"
sha256 = "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"
[prompt.model.tokenizer]
source = "remote"
location = "https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/tokenizer.json"
sha256 = "752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f"
'
PII='
[pii]
regex_enabled = true
[pii.redaction]
default = "mask"
'
OUTPUT='
[output]
categories = ["H", "H2", "HR", "OK", "S", "S3", "SH", "V", "V2"]
multi_label = false
safe_category = "OK"
threshold = 0.5
max_tokens = 512
[output.model]
id = "koalaai-text-moderation"
[output.model.model]
source = "remote"
location = "https://huggingface.co/KoalaAI/Text-Moderation/resolve/main/onnx/model.onnx"
sha256 = "fad115a8cd91eb803fb278249024fd9be85ec3566e996a19ba0c3d55f49379c5"
[output.model.tokenizer]
source = "remote"
location = "https://huggingface.co/KoalaAI/Text-Moderation/resolve/main/tokenizer.json"
sha256 = "02eccb4743ef6eeb5bf1fa77bca58cf5a42094ec91852a767e3825b1617f550b"
'

SAFETY=true; REDACT=false
{ echo 'cache_dir = "/var/lib/niyam/drishti-models"'; } > /root/safety/drishti.toml
case "$CFG" in
  off)       SAFETY=false ;;
  injection) echo "$PROMPT" >> /root/safety/drishti.toml ;;
  pii)       echo "$PII"    >> /root/safety/drishti.toml; REDACT=true ;;
  output)    echo "$OUTPUT" >> /root/safety/drishti.toml ;;
  full)      { echo "$PROMPT"; echo "$PII"; echo "$OUTPUT"; } >> /root/safety/drishti.toml; REDACT=true ;;
  *) echo "unknown config $CFG" >&2; exit 1 ;;
esac

cat > /root/safety/node.toml <<NODE
mode = "data-plane"
[server]
bind = "0.0.0.0:8080"
[gateway]
marg_config_path = "/etc/niyam/marg.toml"
[safety]
enabled = ${SAFETY}
drishti_config_path = "/etc/niyam/drishti.toml"
injection_threshold = 0.5
redact_pii = ${REDACT}
[audit]
hybrid = true
export_path = "/var/lib/niyam/audit/chain.jsonl"
keypair_path = "/var/lib/niyam/node-audit.key"
[control_plane]
server = "http://${CTL}:9090"
enrollment_token = "${ENROLL}"
node_name = "${NAME}"
policy_write_path = "/var/lib/niyam/central-policy.toml"
marg_sqlite_path = "/var/lib/niyam/niyam-marg.db"
push_interval_seconds = 3600
NODE

docker rm -f gateway >/dev/null 2>&1 || true
docker volume rm gw-state >/dev/null 2>&1 || true
docker run -d --name gateway --restart unless-stopped --ulimit nofile=1048576:1048576 \
  -e RUST_LOG=error -e OPENAI_API_KEY=sk-p15-placeholder -p 8080:8080 \
  -v gw-state:/var/lib/niyam -v /root/drishti-models:/var/lib/niyam/drishti-models:ro \
  -v /root/safety/node.toml:/etc/niyam/node.toml:ro \
  -v /root/safety/marg.toml:/etc/niyam/marg.toml:ro \
  -v /root/safety/drishti.toml:/etc/niyam/drishti.toml:ro \
  "$IMG" run --config /etc/niyam/node.toml >/dev/null
echo "switched gateway to safety=${CFG} (safety_enabled=${SAFETY} redact_pii=${REDACT})"
