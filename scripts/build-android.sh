#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JNI="$ROOT/android/app/src/main/jniLibs"
AAR="$ROOT/android/app/libs/libbox.aar"

if ! cargo ndk --version >/dev/null 2>&1; then
  echo "cargo-ndk is required: cargo install cargo-ndk" >&2
  exit 1
fi
if [[ -z "${ANDROID_NDK_ROOT:-${ANDROID_NDK_HOME:-}}" ]]; then
  echo "Set ANDROID_NDK_ROOT (or ANDROID_NDK_HOME) to the Android NDK directory." >&2
  exit 1
fi
if [[ ! -f "$AAR" || "${DUNE_BUILD_LIBBOX:-0}" == "1" ]]; then
  "$ROOT/scripts/build-android-router.sh"
fi

# 32-bit ARM (armeabi-v7a) is intentionally not built: the Skia prebuilt
# binaries used by the Slint Android backend no longer ship an armv7 variant.
abis=(arm64-v8a x86_64)
if [[ "${DUNE_BUILD_XRAY:-0}" == "1" ]]; then
  "$ROOT/scripts/build-android-xray.sh"
else
  for abi in "${abis[@]}"; do
    if [[ ! -f "$JNI/$abi/libxrayjump.so" ]]; then
      "$ROOT/scripts/build-android-xray.sh"
      break
    fi
  done
fi

rustup target add aarch64-linux-android x86_64-linux-android
mkdir -p "$JNI"
cargo ndk \
  --link-libcxx-shared \
  --target arm64-v8a \
  --target x86_64 \
  --output-dir "$JNI" \
  build --release -p dune-app --lib

for abi in "${abis[@]}"; do
  for library in libdune_app.so libxrayjump.so; do
    if [[ ! -f "$JNI/$abi/$library" ]]; then
      echo "Missing Android native library: $JNI/$abi/$library" >&2
      exit 1
    fi
  done
done

# Xray needs geoip.dat/geosite.dat at runtime on Android (the generated
# config references geoip:private), and DuneVpnService.prepareCoreAssets
# extracts exactly those two files from the APK assets before any engine
# starts. Stage only the two data files — never the whole Xray
# distribution directory — and point Gradle at the staging dir.
XRAY_ASSET_SRC="$ROOT/third_party/xray/26.2.6"
if [[ ! -f "$XRAY_ASSET_SRC/geoip.dat" || ! -f "$XRAY_ASSET_SRC/geosite.dat" ]]; then
  "$ROOT/scripts/fetch-xray.sh"
fi
ASSET_STAGE="$ROOT/android/app/build/generated/dune-assets"
mkdir -p "$ASSET_STAGE"
cp "$XRAY_ASSET_SRC/geoip.dat" "$XRAY_ASSET_SRC/geosite.dat" "$ASSET_STAGE/"
export DUNE_JUMPJUMP_ASSET_DIR="$ASSET_STAGE"

if [[ -x "$ROOT/android/gradlew" ]]; then
  "$ROOT/android/gradlew" -p "$ROOT/android" assembleRelease
elif command -v gradle >/dev/null 2>&1; then
  gradle -p "$ROOT/android" assembleRelease
else
  echo "Native libraries are in $JNI. Open android/ in Android Studio or install Gradle to assemble the APK." >&2
fi
