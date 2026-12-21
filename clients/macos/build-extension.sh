#!/usr/bin/env sh
# Builds the File Provider extension and places it where the Tauri bundle
# picks it up (clients/macos/build/RednetFileProvider.appex).
set -eu
cd "$(dirname "$0")"
command -v xcodegen >/dev/null || brew install xcodegen
xcodegen generate
# Both architectures: the same extension serves Apple Silicon and Intel apps.
xcodebuild -project Rednet.xcodeproj -scheme RednetFileProvider -configuration Release \
  -derivedDataPath .derived ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO ${SIGN:-CODE_SIGNING_ALLOWED=NO} build
rm -rf build && mkdir -p build
cp -R .derived/Build/Products/Release/RednetFileProvider.appex build/
echo "extension ready: clients/macos/build/RednetFileProvider.appex"
