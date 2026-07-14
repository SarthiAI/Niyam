#!/usr/bin/env bash
# Build one release target's static niyam binary. CI runs this across the matrix;
# locally it reproduces a single target. Usage: scripts/build-release.sh <target>
set -euo pipefail
TARGET="${1:?usage: build-release.sh <rust-target-triple>}"
export SQLX_OFFLINE=true
echo ">> coherence gate"
scripts/check-coherence.sh Cargo.lock
echo ">> building niyam for $TARGET (release, static)"
rustup target add "$TARGET" >/dev/null 2>&1 || true
cargo build -p niyam --release --target "$TARGET"
BIN="target/$TARGET/release/niyam"
[ -f "$BIN.exe" ] && BIN="$BIN.exe"
echo ">> built $BIN"
"$BIN" bom >/dev/null && echo ">> bom embedded OK"
