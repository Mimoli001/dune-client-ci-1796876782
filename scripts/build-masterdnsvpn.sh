#!/usr/bin/env bash
set -euo pipefail

COMMIT="${MASTERDNSVPN_COMMIT:-7198b45b86c7def2e226e41bcca3eca8ca2ea502}"
WORK_DIR="${MASTERDNSVPN_WORK_DIR:-/tmp/opencode/dune/masterdnsvpn}"
DEST="${MASTERDNSVPN_DEST:-$PWD/third_party/masterdnsvpn}"
SOURCE="$WORK_DIR/source"

mkdir -p "$WORK_DIR" "$DEST"
if [[ ! -d "$SOURCE/.git" ]]; then
  git clone --filter=blob:none https://github.com/masterking32/MasterDnsVPN.git "$SOURCE"
fi
git -C "$SOURCE" fetch origin "$COMMIT"
git -C "$SOURCE" checkout --detach "$COMMIT"
test "$(git -C "$SOURCE" rev-parse HEAD)" = "$COMMIT"

(
  cd "$SOURCE"
  go build -trimpath -o "$DEST/masterdnsvpn-client" ./cmd/client
  go build -trimpath -o "$DEST/masterdnsvpn-server" ./cmd/server
)
printf 'MasterDnsVPN client and server built at %s\n' "$DEST"
