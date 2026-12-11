#!/usr/bin/env bash
set -euo pipefail
VERSION=1.11.15
# Newer gomobile releases require changing sing-box's go.mod to add a tool directive.
GOMOBILE_VERSION=v0.0.0-20241213221354-a87c1cf6cf46
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/third_party/sing-box-src-$VERSION"
if [[ ! -d "$SRC/.git" ]]; then git clone --depth=1 --branch "v$VERSION" https://github.com/SagerNet/sing-box.git "$SRC"; fi
export GOTOOLCHAIN=auto
go install "golang.org/x/mobile/cmd/gomobile@$GOMOBILE_VERSION"
"$(go env GOPATH)/bin/gomobile" init
mkdir -p "$ROOT/android/app/libs"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# gomobile runs `go mod tidy`; use a disposable module so its mobile dependency
# and tidy updates never touch the sing-box checkout.
git clone --quiet --shared "$SRC" "$WORK/sing-box"
cd "$WORK/sing-box"
go get "golang.org/x/mobile/bind@$GOMOBILE_VERSION"
# External linking with a 16 KiB max page size so libgojni.so loads on
# Android devices with 16 KiB pages (Android 15+), which reject the
# Go linker's default 4 KiB segment alignment.
"$(go env GOPATH)/bin/gomobile" bind -target "${GOMOBILE_TARGET:-android}" -androidapi 24 \
  -javapkg io.nekohasekai \
  -tags 'with_gvisor,with_quic,with_wireguard,with_utls,with_ech,with_clash_api,with_v2ray_api' \
  -ldflags='-linkmode=external -extldflags=-Wl,-z,max-page-size=16384' \
  -o "$ROOT/android/app/libs/libbox.aar" ./experimental/libbox
