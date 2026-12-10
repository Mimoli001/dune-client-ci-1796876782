#!/usr/bin/env bash
set -euo pipefail
VERSION="${SING_BOX_VERSION:-1.11.15}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/third_party/sing-box-src-$VERSION"
DEST="$ROOT/third_party/sing-box/$VERSION"
if [[ ! -d "$SRC/.git" ]]; then
  git clone --depth=1 --branch "v$VERSION" https://github.com/SagerNet/sing-box.git "$SRC"
fi
mkdir -p "$DEST"
(cd "$SRC" && CGO_ENABLED=0 go build -trimpath \
  -tags 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_reality_server,with_acme,with_clash_api,with_ech,with_v2ray_api' \
  -o "$DEST/sing-box" ./cmd/sing-box)
"$DEST/sing-box" version
