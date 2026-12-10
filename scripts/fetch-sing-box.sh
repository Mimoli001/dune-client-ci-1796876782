#!/usr/bin/env bash
set -euo pipefail
VERSION="${SING_BOX_VERSION:-1.11.15}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/third_party/sing-box/$VERSION"
mkdir -p "$DEST"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) asset="sing-box-$VERSION-linux-amd64.tar.gz"; dir="sing-box-$VERSION-linux-amd64" ;;
  Linux-aarch64) asset="sing-box-$VERSION-linux-arm64.tar.gz"; dir="sing-box-$VERSION-linux-arm64" ;;
  *) echo "Unsupported development host" >&2; exit 1 ;;
esac
base="https://github.com/SagerNet/sing-box/releases/download/v$VERSION"
curl --fail --location --proto '=https' --tlsv1.2 "$base/$asset" -o "$DEST/$asset"
curl --fail --location --proto '=https' --tlsv1.2 "$base/$asset.sha256sum" -o "$DEST/$asset.sha256sum"
test -s "$DEST/$asset.sha256sum"
(cd "$DEST" && sha256sum -c "$asset.sha256sum")
tar -xzf "$DEST/$asset" -C "$DEST"
cp "$DEST/$dir/sing-box" "$DEST/sing-box"
echo "Downloaded sing-box. Run scripts/build-sing-box.sh for the required with_v2ray_api statistics build."
