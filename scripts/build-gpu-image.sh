#!/usr/bin/env bash
# Build the GPU safety-server image (P22, ADR-029). Run from the repo root. The BUILD
# needs Docker but NO GPU (onnxruntime is load-dynamic; only the RUN needs an NVIDIA
# GPU + the container toolkit). Linux/amd64 image.
#
# Usage: scripts/build-gpu-image.sh [tag]
#   tag defaults to niyam:<version>-gpu, where <version> is [niyam].version in
#   version-train.toml. Push it to YOUR registry (Niyam is self-hosted; there is no
#   central registry):  docker tag <tag> registry.example.com/<tag> && docker push ...
set -euo pipefail

VERSION="$(grep -A1 '^\[niyam\]' version-train.toml | grep '^version' | head -1 | sed -E 's/.*"([^"]+)".*/\1/')"
TAG="${1:-niyam:${VERSION}-gpu}"

echo ">> coherence gate (single Kavach trust-root line)"
bash scripts/check-coherence.sh Cargo.lock

echo ">> building GPU image $TAG (platform linux/amd64; no GPU needed to build)"
docker build --platform linux/amd64 -f deploy/Dockerfile.gpu -t "$TAG" .

echo ">> smoke: version train embedded in the image"
docker run --rm --platform linux/amd64 "$TAG" bom >/dev/null && echo ">> bom OK"

echo ">> smoke: the binary runs and parses a safety-server config"
docker run --rm --platform linux/amd64 "$TAG" run --help >/dev/null && echo ">> run --help OK"

cat <<EOF
>> done: $TAG
   Run it on a GPU host (NVIDIA container toolkit installed):
     docker run --gpus all -p 8443:8443 \\
       -v /path/to/models:/var/lib/niyam/drishti-models \\
       $TAG run --profile safety-server --config /etc/niyam/profiles/safety-server-gpu.toml
   Point each gateway at it with [safety] mode = "remote", service_url = "https://<host>:8443".
EOF
