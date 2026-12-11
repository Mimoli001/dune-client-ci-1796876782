#!/usr/bin/env bash
set -euo pipefail

VERSION="${XRAY_VERSION:-26.2.6}"
COMMIT="${XRAY_COMMIT:-12ee51e4bb1d02ece4ef4b7114efa2bcdc130995}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="${XRAY_ANDROID_WORK_DIR:-/tmp/opencode/dune/xray-android-$VERSION}"
SOURCE="$WORK_DIR/source"
DEST="${XRAY_ANDROID_DEST:-$ROOT/android/app/src/main/jniLibs}"
NDK="${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-}}"

if [[ -z "$NDK" ]]; then
  echo "Set ANDROID_NDK_ROOT (or ANDROID_NDK_HOME) to build the Android Xray executable." >&2
  exit 1
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) host_tag=linux-x86_64 ;;
  Darwin-x86_64) host_tag=darwin-x86_64 ;;
  Darwin-arm64) host_tag=darwin-x86_64 ;;
  *) echo "Unsupported Android NDK host" >&2; exit 1 ;;
esac
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$host_tag"
if [[ ! -d "$TOOLCHAIN" ]]; then
  echo "Android NDK LLVM toolchain not found at $TOOLCHAIN" >&2
  exit 1
fi

mkdir -p "$WORK_DIR" "$DEST"
if [[ ! -d "$SOURCE/.git" ]]; then
  git clone --filter=blob:none https://github.com/XTLS/Xray-core.git "$SOURCE"
fi
git -C "$SOURCE" fetch origin "$COMMIT"
git -C "$SOURCE" checkout --detach "$COMMIT"
test "$(git -C "$SOURCE" rev-parse HEAD)" = "$COMMIT"

build_target() {
  local abi="$1" goarch="$2" compiler="$3" goarm="${4:-}"
  local output="$DEST/$abi/libxrayjump.so"
  mkdir -p "$(dirname "$output")"
  echo "Building pinned Xray $VERSION ($COMMIT) for $abi"
  (
    cd "$SOURCE"
    export CGO_ENABLED=1 GOOS=android GOARCH="$goarch" CC="$TOOLCHAIN/bin/$compiler"
    if [[ -n "$goarm" ]]; then export GOARM="$goarm"; fi
    # External linking with a 16 KiB max page size: Android devices with
    # 16 KiB pages (Android 15+) refuse to load 4 KiB-aligned libraries.
    go build -trimpath -buildmode=pie -ldflags='-s -w -linkmode=external -extldflags=-Wl,-z,max-page-size=16384' -o "$output" ./main
  )
  chmod 0755 "$output"
}

build_target arm64-v8a arm64 aarch64-linux-android24-clang
build_target x86_64 amd64 x86_64-linux-android24-clang
