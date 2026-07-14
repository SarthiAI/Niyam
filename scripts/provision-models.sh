#!/usr/bin/env bash
# Provision the content-safety runtime + models for a bare-metal safety/full node.
# The container image already bundles libonnxruntime (deploy/Dockerfile); this is
# for running the niyam binary directly on a host. It:
#   1. downloads the pinned libonnxruntime for this host and verifies its sha256,
#   2. runs `niyam safety provision` to fetch + checksum-verify the models named in
#      the Drishti config into the cache (skip with --runtime-only).
#
# The runtime version + hashes below MUST match version-train.toml [external.onnx_runtime].
#
# Usage:
#   scripts/provision-models.sh [--lib-dir DIR] [--config niyam.toml] [--runtime-only]
# Env: NIYAM_BIN (default "niyam"), NIYAM_LIB_DIR (default ./niyam-runtime/lib)
set -euo pipefail

ORT_VERSION="1.24.4"
SHA_OSX_ARM64="93787795f47e1eee369182e43ed51b9e5da0878ab0346aecf4258979b8bba989"
SHA_LINUX_X64="3a211fbea252c1e66290658f1b735b772056149f28321e71c308942cdb54b747"
SHA_LINUX_AARCH64="866109a9248d057671a039b9d725be4bd86888e3754140e6701ec621be9d4d7e"

LIB_DIR="${NIYAM_LIB_DIR:-./niyam-runtime/lib}"
CONFIG="niyam.toml"
NIYAM_BIN="${NIYAM_BIN:-niyam}"
RUNTIME_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --lib-dir) LIB_DIR="$2"; shift 2 ;;
    --config)  CONFIG="$2";  shift 2 ;;
    --runtime-only) RUNTIME_ONLY=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

os="$(uname -s)"; arch="$(uname -m)"
case "$os/$arch" in
  Darwin/arm64)  rt="onnxruntime-osx-arm64-${ORT_VERSION}";     sha="$SHA_OSX_ARM64";     libname="libonnxruntime.dylib" ;;
  Linux/x86_64)  rt="onnxruntime-linux-x64-${ORT_VERSION}";     sha="$SHA_LINUX_X64";     libname="libonnxruntime.so" ;;
  Linux/aarch64) rt="onnxruntime-linux-aarch64-${ORT_VERSION}"; sha="$SHA_LINUX_AARCH64"; libname="libonnxruntime.so" ;;
  *) echo "unsupported host $os/$arch: pin libonnxruntime ${ORT_VERSION} manually and export ORT_DYLIB_PATH" >&2; exit 1 ;;
esac

sha_verify() { # file expected-hash
  if command -v sha256sum >/dev/null 2>&1; then echo "$2  $1" | sha256sum -c - >/dev/null
  else shasum -a 256 -c <(echo "$2  $1") >/dev/null; fi
}

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
url="https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/${rt}.tgz"
echo ">> fetching ONNX runtime ${ORT_VERSION} for ${os}/${arch}"
curl -sSL --retry 4 --retry-delay 3 -o "$tmp/ort.tgz" "$url"
echo ">> verifying sha256"
sha_verify "$tmp/ort.tgz" "$sha"
tar -xzf "$tmp/ort.tgz" -C "$tmp"
mkdir -p "$LIB_DIR"
find "$tmp/$rt/lib" -maxdepth 1 \( -name 'libonnxruntime.so*' -o -name 'libonnxruntime*.dylib' \) \
  -exec cp -P {} "$LIB_DIR"/ \;
DYLIB_PATH="$(cd "$LIB_DIR" && pwd)/$libname"
echo ">> libonnxruntime installed: $DYLIB_PATH"

if [ "$RUNTIME_ONLY" -eq 1 ]; then
  echo ">> runtime-only; skipping model provisioning"
  echo ">> export ORT_DYLIB_PATH=$DYLIB_PATH before running niyam"
  exit 0
fi

echo ">> provisioning models via '$NIYAM_BIN safety provision --config $CONFIG'"
ORT_DYLIB_PATH="$DYLIB_PATH" "$NIYAM_BIN" safety provision --config "$CONFIG"
echo ">> done. Run niyam with:  export ORT_DYLIB_PATH=$DYLIB_PATH"
