#!/usr/bin/env bash
# Rebuilds sentry_relay_inbox.wasm reproducibly and prints its code hash.
#
#   ./build-wasm.sh          rebuild and overwrite the committed wasm
#   ./build-wasm.sh --check  rebuild and fail if it differs from the committed wasm
#
# Runs in the flake's dev shell, so the toolchain is the one pinned in flake.lock.
# A new wasm is a new inbox for every source: run `sentry-relay deploy` after it.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
committed="$here/sentry_relay_inbox.wasm"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) echo "usage: $0 [--check]" >&2; exit 2 ;;
esac

if [ -z "${INBOX_WASM_IN_NIX:-}" ]; then
  exec nix develop "$root" --command env INBOX_WASM_IN_NIX=1 "$0" "$@"
fi

target="$root/target/inbox-wasm"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc --print sysroot)"
echo "toolchain: $(rustc -V)" >&2

# Source paths end up in panic messages; remap them so the output does not depend
# on where the repo, the cargo registry or the toolchain live.
env -u CARGO_ENCODED_RUSTFLAGS -u CARGO_BUILD_RUSTFLAGS -u CARGO_BUILD_TARGET -u RUSTC_WRAPPER \
  CARGO_TARGET_DIR="$target" \
  CARGO_PROFILE_RELEASE_STRIP=debuginfo \
  RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$root=/src --remap-path-prefix=$sysroot=/rust-sysroot" \
  cargo build --locked --release --target wasm32-unknown-unknown --package sentry-relay-inbox

built="$target/wasm32-unknown-unknown/release/sentry_relay_inbox.wasm"
if grep -q '\.debug_' "$built"; then
  echo "error: $built contains .debug_* sections; nodes reject it" >&2
  exit 1
fi
if [ "$check" = 1 ]; then
  cmp -s "$built" "$committed" || { echo "error: rebuilt wasm differs from $committed" >&2; exit 1; }
  echo "committed wasm matches rebuild" >&2
else
  cp "$built" "$committed"
fi
echo "code hash: $(env -u RUSTC_WRAPPER cargo run --locked --quiet -p sentry-relay --features relay -- code-hash)"
