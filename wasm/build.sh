#!/usr/bin/env bash
# Reproducible build of atl_verify.wasm and atl_verify.mjs (default output: ./dist, or $DIST_DIR).
# Pinned: the Rust toolchain (rust-toolchain.toml), the dependency versions (Cargo.lock),
# wasm-bindgen-cli and wasm-opt (pins.env, installed into $ATL_WASM_TOOLS_DIR, default ./.tools).
# Nothing is written to the output directory unless every step succeeded, and then only the three
# files this script produces: atl_verify.wasm, atl_verify.mjs and SHA256SUMS.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
cd "$here"
repo="$(cd "$here/.." && pwd -P)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$repo/target}"
dist="${DIST_DIR:-$here/dist}"
tools="${ATL_WASM_TOOLS_DIR:-$here/.tools}"
# shellcheck source=pins.env
source "$here/pins.env"

fail() { echo "$*" >&2; exit 1; }

# The toolchain the file pins, and no other (an environment override would silently win over it).
[ "$(rustc --version | cut -d' ' -f2)" = "$RUST_TOOLCHAIN_VERSION" ] \
  || fail "rustc is not $RUST_TOOLCHAIN_VERSION (rust-toolchain.toml; is RUSTUP_TOOLCHAIN set?)"

# One build at a time: the intermediate directories are cleared before they are written.
mkdir -p "$CARGO_TARGET_DIR"
lock="$CARGO_TARGET_DIR/wasm-build.lock"
mkdir "$lock" 2>/dev/null || fail "another build holds $lock"
trap 'rmdir "$lock"' EXIT

# `cargo install --list` prints "<crate> v<version>:" for each installed crate.
installed() { # <crate> <version>
  cargo install --list --root "$tools" 2>/dev/null | grep -qx "$1 v$2:"
}
if ! installed wasm-bindgen-cli "$WASM_BINDGEN_VERSION"; then
  cargo install --locked --root "$tools" wasm-bindgen-cli --version "=$WASM_BINDGEN_VERSION"
fi
if ! installed wasm-opt "$WASM_OPT_VERSION"; then
  cargo install --locked --root "$tools" wasm-opt --version "=$WASM_OPT_VERSION"
fi
wasm_bindgen="$tools/bin/wasm-bindgen"
wasm_opt="$tools/bin/wasm-opt"
[ "$("$wasm_bindgen" --version)" = "wasm-bindgen $WASM_BINDGEN_VERSION" ] \
  || fail "wasm-bindgen is not $WASM_BINDGEN_VERSION"
installed wasm-opt "$WASM_OPT_VERSION" || fail "wasm-opt is not $WASM_OPT_VERSION"
[ "$("$wasm_opt" --version)" = "wasm-opt version $BINARYEN_VERSION (version_$BINARYEN_VERSION)" ] \
  || fail "wasm-opt is not $WASM_OPT_VERSION (the binary does not report binaryen $BINARYEN_VERSION)"

# Paths that would otherwise be embedded in the binary.
sysroot="$(rustc --print sysroot)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
# The std source path is the same whether or not the rust-src component is installed (the last
# matching mapping wins).
rustc_hash="$(rustc -vV | sed -n 's/^commit-hash: //p')"
[ -n "$rustc_hash" ] || fail "rustc -vV prints no commit-hash"
export RUSTFLAGS="--remap-path-prefix=$repo=/atl-cli --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$sysroot=/rustc --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$rustc_hash"

cargo build --profile wasm --locked --target wasm32-unknown-unknown -p atl-verify-wasm

stage="$CARGO_TARGET_DIR/wasm-stage"
rm -rf "$stage"
mkdir -p "$stage/bindgen"
"$wasm_bindgen" --target web --no-typescript --remove-name-section --remove-producers-section \
  --out-dir "$stage/bindgen" "$CARGO_TARGET_DIR/wasm32-unknown-unknown/wasm/atl_verify_wasm.wasm"

"$wasm_opt" -Os --enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext \
  --enable-mutable-globals --enable-multivalue --enable-reference-types --strip-debug --strip-producers \
  "$stage/bindgen/atl_verify_wasm_bg.wasm" -o "$stage/atl_verify.wasm"

# Fails, and writes nothing, if the glue is not shaped as expected.
node js/assemble.mjs "$stage/bindgen/atl_verify_wasm.js" js/wrapper.js "$stage/atl_verify.mjs"

( cd "$stage" && shasum -a 256 atl_verify.wasm atl_verify.mjs > SHA256SUMS )

# Only the three files this script produces are replaced; anything else in $dist is not its.
mkdir -p "$dist"
rm -f "$dist/atl_verify.wasm" "$dist/atl_verify.mjs" "$dist/SHA256SUMS"
cp "$stage/atl_verify.wasm" "$stage/atl_verify.mjs" "$stage/SHA256SUMS" "$dist/"
rm -rf "$stage"
cat "$dist/SHA256SUMS"
