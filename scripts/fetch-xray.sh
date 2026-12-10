#!/usr/bin/env bash
set -euo pipefail
# Pin and verify the official Xray sidecar. Never download at application runtime.
VERSION="${XRAY_VERSION:-26.2.6}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/third_party/xray/$VERSION"
mkdir -p "$DEST"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) asset="Xray-linux-64.zip" ;;
  Linux-aarch64) asset="Xray-linux-arm64-v8a.zip" ;;
  Darwin-x86_64) asset="Xray-macos-64.zip" ;;
  Darwin-arm64) asset="Xray-macos-arm64-v8a.zip" ;;
  *) echo "Unsupported development host" >&2; exit 1 ;;
esac
base="https://github.com/XTLS/Xray-core/releases/download/v$VERSION"
curl --fail --location --proto '=https' --tlsv1.2 "$base/$asset" -o "$DEST/$asset"
curl --fail --location --proto '=https' --tlsv1.2 "$base/$asset.dgst" -o "$DEST/$asset.dgst"
expected="$(awk 'tolower($1)=="sha256=" || tolower($1)=="sha2-256=" {print $2; exit}' "$DEST/$asset.dgst")"
if [[ -z "$expected" ]]; then echo "SHA-256 digest missing" >&2; exit 1; fi
if [[ -n "$expected" ]]; then echo "$expected  $DEST/$asset" | sha256sum -c -; fi
unzip -o "$DEST/$asset" -d "$DEST"
echo "Xray $VERSION unpacked to $DEST"
