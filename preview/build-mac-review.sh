#!/bin/sh
# Compile the shared Mac candidate without provisioning, installing, or starting services.
set -eu
cd "$(dirname "$0")/.."
umask 077
out=$(mktemp -d "${TMPDIR:-/tmp}/sudo-relay-review.XXXXXXXX")
echo "$out"
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_TARGET_DIR="$out/cargo"
cargo build --locked --release --features mac-console --lib --bin mac-console --bin mcp-server --bin sudo-relay-origin
xcodebuild -project security-lab/native-execution/SudoRelay.xcodeproj -scheme SudoRelay \
  -configuration Release -destination 'platform=macOS,name=My Mac' \
  -derivedDataPath "$out/xcode" CODE_SIGNING_ALLOWED=NO \
  LIBRARY_SEARCH_PATHS="$CARGO_TARGET_DIR/release" build
echo "Review binaries in $CARGO_TARGET_DIR/release and $out/xcode/Build/Products/Release"
python3 -B preview/package_mac_review.py "$out"
