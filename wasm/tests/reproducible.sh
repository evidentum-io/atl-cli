#!/usr/bin/env bash
# Builds the artifact twice, each time from scratch into its own empty target and output
# directories, and fails unless both builds succeeded and are byte-identical.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${CARGO_TARGET_DIR:=$(cd .. && pwd -P)/target}"
base="$CARGO_TARGET_DIR/reproducible"

build() { # <n>
  rm -rf "$base/$1"
  mkdir -p "$base/$1"
  if ! CARGO_TARGET_DIR="$base/$1/target" DIST_DIR="$base/$1/dist" ./build.sh >"$base/$1/log" 2>&1; then
    echo "build $1 failed:" >&2
    tail -20 "$base/$1/log" >&2
    exit 1
  fi
}

build 1
build 2
for file in atl_verify.wasm atl_verify.mjs; do
  cmp "$base/1/dist/$file" "$base/2/dist/$file" || { echo "$file differs between builds" >&2; exit 1; }
done
echo "reproducible:"
( cd "$base/1/dist" && cat SHA256SUMS )
