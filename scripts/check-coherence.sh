#!/usr/bin/env bash
# Release gate: the Kavach line Niyam pins MUST resolve to a single copy shared with
# the one Marg embeds (version-coherence invariant, ADR-005/ADR-006). Cargo unifies
# semver-compatible deps, so more than one resolved kavach-core/kavach-pq version in
# Cargo.lock means the trust root was split - fail the release.
set -euo pipefail
LOCK="${1:-Cargo.lock}"
fail=0
for crate in kavach-core kavach-pq kavach-redis; do
  vers=$(awk -v c="$crate" '
    $1=="name" && $3=="\""c"\"" {found=1; next}
    found && $1=="version" {gsub(/"/,"",$3); print $3; found=0}
  ' "$LOCK" | sort -u)
  n=$(printf "%s" "$vers" | grep -c . || true)
  if [ "$n" -eq 0 ]; then
    echo "  ?  $crate: not in $LOCK (ok if unused)"
  elif [ "$n" -eq 1 ]; then
    echo "  OK $crate = $vers (single copy)"
  else
    echo "  FAIL $crate resolved to MULTIPLE versions:"; echo "$vers" | sed 's/^/       /'
    fail=1
  fi
done
if [ "$fail" -ne 0 ]; then
  echo "version coherence BROKEN: the trust root is split. Align the Kavach pins." >&2
  exit 1
fi
echo "version coherence OK: one Kavach trust root across the workspace."
