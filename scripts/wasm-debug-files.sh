#!/usr/bin/env bash
# Make a web app's wasm symbolicable in Sentry, between building and publishing:
# for every .wasm under DIR, add a build id, split the DWARF into a companion file,
# upload the companion to Sentry and leave DIR with the stripped wasm (function names
# kept, so browser stack traces stay readable too).
#
#   SENTRY_ORG=my-org SENTRY_PROJECT=my-app-frontend scripts/wasm-debug-files.sh DIR
#
# Needs the `sentry` CLI, logged in (`sentry auth login`) or SENTRY_AUTH_TOKEN. Build
# the wasm with DWARF (dx: `--debug-symbols true`). Fails if a wasm has no DWARF, so a
# build that lost its debug info is not published unsymbolicable without notice.
set -euo pipefail

dir="${1:?usage: $0 DIR}"
: "${SENTRY_ORG:?set SENTRY_ORG}" "${SENTRY_PROJECT:?set SENTRY_PROJECT}"
export SENTRY_ORG SENTRY_PROJECT
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

found=0
while IFS= read -r -d '' wasm; do
  found=1
  name="$(basename "$wasm" .wasm)"
  if ! grep -q '\.debug_info' "$wasm"; then
    echo "error: $wasm has no DWARF; build it with debug symbols" >&2
    exit 1
  fi
  id="$(sentry wasm-split "$wasm" --debug-out "$work/$name.debug.wasm" --strip | tail -n1)"
  echo "$name: build id $id" >&2
done < <(find "$dir" -name '*.wasm' -print0)

[ "$found" = 1 ] || { echo "error: no .wasm under $dir" >&2; exit 1; }
sentry debug-files upload --wait "$work"
