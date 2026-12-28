#!/usr/bin/env bash
set -euo pipefail

# Pack the Bare worklet, link its native addons, copy the C++ STL, build the APK.
# Usage: scripts/build-bare.sh [entry.js]
#   default entry: ../../p2p/bare/bridge.js

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
APP_ROOT=$(cd "$HERE/.." && pwd)
REPO_ROOT=$(cd "$APP_ROOT/.." && pwd)
ENTRY=${1:-"$REPO_ROOT/p2p/bare/bridge.js"}
ENTRY_ABS=$(cd "$(dirname "$ENTRY")" && pwd)/$(basename "$ENTRY")
BASE_DIR="$REPO_ROOT/p2p"
ENTRY_REL=$(realpath --relative-to="$BASE_DIR" "$ENTRY_ABS")

PACK="$APP_ROOT/tools/node_modules/.bin/bare-pack"
LINK="$APP_ROOT/tools/node_modules/.bin/bare-link"
BUNDLE="$APP_ROOT/app/src/main/assets/app.bundle"
JNI="$APP_ROOT/app/src/main/jniLibs/arm64-v8a"

# Locate NDK 27 portably: explicit env var first, then the SDK from the
# environment or android-bare/local.properties.
NDK="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK" ]; then
  SDK_DIR="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -z "$SDK_DIR" ] && [ -f "$APP_ROOT/local.properties" ]; then
    SDK_DIR=$(sed -n 's/^sdk\.dir=//p' "$APP_ROOT/local.properties" | head -1)
  fi
  if [ -n "$SDK_DIR" ]; then
    NDK=$(ls -d "$SDK_DIR"/ndk/27.* 2>/dev/null | sort -V | tail -1 || true)
  fi
fi
if [ -z "$NDK" ]; then
  echo "NDK 27 not found: set ANDROID_NDK_HOME or sdk.dir in android-bare/local.properties" >&2
  exit 1
fi
STL="$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so"

[ -x "$PACK" ] || { echo "missing $PACK; run: npm install --prefix tools" >&2; exit 1; }
[ -x "$LINK" ] || { echo "missing $LINK; run: npm install --prefix tools" >&2; exit 1; }
[ -f "$STL" ] || { echo "missing libc++_shared.so under $NDK" >&2; exit 1; }

echo "[bare] entry=$ENTRY_ABS (base $BASE_DIR/$ENTRY_REL)"
(cd "$BASE_DIR" && "$PACK" --linked --host android-arm64 --out "$BUNDLE" "$ENTRY_REL")

rm -rf "$JNI"
mkdir -p "$JNI"
(cd "$BASE_DIR" && "$LINK" --host android-arm64 --out "$JNI" "$ENTRY_REL")
# bare-link writes a per-host subdirectory; move its libs up to the ABI dir.
if [ -d "$JNI/arm64-v8a" ]; then
  mv "$JNI/arm64-v8a"/*.so "$JNI"/
  rmdir "$JNI/arm64-v8a"
fi
cp "$STL" "$JNI/libc++_shared.so"

echo "[bare] bundle=$(du -h "$BUNDLE" | cut -f1) addons=$(ls "$JNI" | wc -l)"
cd "$APP_ROOT"
exec ./gradlew assembleDebug
