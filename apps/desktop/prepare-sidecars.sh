#!/usr/bin/env sh
# Builds rednetd and rednet for the target and places them where Tauri
# expects its sidecar binaries (binaries/<name>-<target triple>[.exe]).
set -eu
cd "$(dirname "$0")/../.."
TARGET="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
BUILD="${CARGO_BUILD:-cargo build}"
$BUILD --release -p rednetd -p rednet-cli --target "$TARGET"
EXT=""
case "$TARGET" in *windows*) EXT=".exe" ;; esac
mkdir -p apps/desktop/src-tauri/binaries
for bin in rednetd rednet; do
  cp "target/$TARGET/release/$bin$EXT" "apps/desktop/src-tauri/binaries/$bin-$TARGET$EXT"
done
echo "sidecars ready for $TARGET"
