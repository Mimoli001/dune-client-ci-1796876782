# Dune

Dune is a native Rust VPN client for Windows, Linux and Android. Its interface is implemented in Slint, Xray handles VLESS/VMess/Trojan/Shadowsocks, and pinned sing-box/JumpJump/MasterDnsVPN sidecars cover public and private outbounds. `/workspaces/Dune-server` is the separate server/private API project; public provider code exists only in this client.

## Public configurations

Production public synchronization uses exactly two providers:

- **JumpJump:** the authenticated guest/node API behavior recovered from the official Android and Windows 3.5.2 applications, including the official encrypted transport and response validation. Nodes are converted into validated `dune.jumpjump.v1` bundles with stable IDs and provider locations; the public website feed is not used as a production substitute.
- **Lantern:** the source-documented `/user-create` and `config-new` flow below.

The composite provider keeps their caches independent. A failure or cold 304 from one provider cannot erase the other provider's validated configurations. Production never substitutes the development fixtures for these providers.

`dune-api` implements Lantern's source-documented public flow:

1. Provision an anonymous public identity through the official `/user-create` API only when no identity exists.
2. POST supported capabilities to `https://df.iantem.io/api/v1/config-new`.
3. Preserve ETag/Last-Modified, cache only valid entries, and tolerate invalid individual outbounds.
4. Keep unsupported Lantern-specific protocols out of manual/automatic selection instead of silently converting them.

The public identity is stored with owner-only permissions and is never printed in logs. Dune account login, private configurations, subscriptions, plans and sessions remain isolated behind `AccountBackend`; `UnconfiguredBackend` returns `BackendUnavailable` instead of simulating success.

Run the network integration examples (the first run may provision an anonymous public identity):

```bash
cargo run -p dune-api --example fetch_lantern
DUNE_SINGBOX_PATH="$PWD/third_party/sing-box/1.11.15/sing-box" \
  cargo run -p dune-singbox --example probe_lantern
```

## Private Mezd and emergency DNS

`MezdBackend` uses the authenticated `/api/v1/app/auth/login` flow and owner-only session storage. Private VLESS/VMess/Trojan entries use Xray. A `dune.masterdnsvpn.v1` profile uses the separate `dune-masterdnsvpn` engine and is never passed to Xray. Set `DUNE_MEZD_BASE_URL` only for a staging origin; production defaults to `https://panel.mezd.ir`.

Build the pinned MasterDnsVPN client/server with:

```bash
scripts/build-masterdnsvpn.sh
export DUNE_MASTERDNSVPN_PATH="$PWD/third_party/masterdnsvpn/masterdnsvpn-client"
```

MasterDnsVPN is marked as an emergency protocol in the Locations UI. The help button recommends it only for crises such as nationwide outages; everyday use should select Public mode or another Private protocol. Automatic public rotation does not include it. Upstream exposes no authenticated per-user byte-statistics API, so this engine reports zero client-side traffic instead of inventing usage. Android UDP socket protection requires `DUNE_MASTERDNSVPN_FD_CONTROL_SOCKET` and a real host implementation; desktop smoke tests do not prove Android integration.

Real provider/engine examples:

```bash
cargo run -p dune-api --example fetch_jumpjump
DUNE_JUMPJUMP_SINGBOX_PATH="$PWD/third_party/sing-box/1.11.15/sing-box-v2ray" \
  cargo run -p dune-jumpjump --example probe_jumpjump
DUNE_MASTERDNSVPN_PROFILE=masterdnsvpn://BASE64URL_PROFILE \
DUNE_MASTERDNSVPN_PROBE_URL=https://cp.cloudflare.com/generate_204 \
  cargo run -p dune-masterdnsvpn --example probe
```

## Build

Desktop prerequisites are the stable Rust toolchain, a C compiler and the platform libraries required by Slint. Building the pinned router from source also requires Go; the repository includes development binaries for its integration tests.

```bash
rustup default stable
scripts/fetch-xray.sh
scripts/build-sing-box.sh
cargo test --workspace
cargo build --release -p dune-app
```

The sing-box source build enables `with_v2ray_api`, which is required for real traffic statistics. Sidecars are not downloaded at application runtime. `DUNE_XRAY_PATH` and `DUNE_SINGBOX_PATH` can select development binaries explicitly; installed packages should place them in Dune's application directory or use the platform helper's configured path.

### Linux

System Proxy mode supports GNOME `gsettings`. TUN mode uses a narrow root helper over a versioned, size-limited Unix-socket protocol. The helper never accepts a binary path or shell command from the UI.

```bash
cargo build --release -p dune-app -p dune-linux-helper
sudo groupadd --system --force dune
sudo usermod --append --groups dune "$USER"
sudo install -D target/release/dune-linux-helper /usr/lib/dune/dune-linux-helper
sudo install -D third_party/sing-box/1.11.15/sing-box /usr/lib/dune/sing-box
sudo cp packaging/linux/dune-helper.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dune-helper.service
```

Log out and back in after adding the user to `dune`. The service creates `/run/dune/helper.sock` as `root:dune` with mode `0660`; the UI remains unprivileged, while only members of that dedicated group may request attach/detach operations.

The helper uses sing-box TUN with `auto_route`, `strict_route` and process/package rules. Its dedicated nftables table blocks unexpected physical-interface traffic when the kill switch is active; intentional direct router flows are marked separately. Normal disconnect removes the table.

### Windows

Build the UI and helper for Windows. Copy `dune-windows-helper.exe`, the pinned `sing-box.exe` and `packaging/windows/install-helper.ps1` into `C:\Program Files\Dune`, then run the script elevated from that directory. The UI itself stays unprivileged. Named-pipe IPC controls the service. The service owns TUN and its Windows Firewall kill-switch rules; the installer checks native service-command failures and removes a registration whose initial start fails.

### Android

Prerequisites: Android SDK 35, an Android NDK, JDK 17, Go, `cargo-ndk`, and the Rust Android targets. Set `ANDROID_HOME` and `ANDROID_NDK_ROOT` (or `ANDROID_NDK_HOME`). Then run:

```bash
cargo install cargo-ndk
scripts/build-android.sh
```

The script builds `libbox.aar` when needed, builds the pinned Xray 26.2.6 commit as an Android PIE `libxrayjump.so` when that native executable is absent, compiles `libdune_app.so` for arm64-v8a and x86_64 into `android/app/src/main/jniLibs` (32-bit ARM is not built because the upstream Skia prebuilt binaries used by the Slint Android backend no longer ship an armv7 variant), verifies every required ABI library, and assembles the release APK with the pinned, checksum-verified Gradle 8.11.1 wrapper. Android Studio can also open `android/` after the native build. Use `DUNE_BUILD_LIBBOX=1` or `DUNE_BUILD_XRAY=1` with `scripts/build-android.sh` to force those respective rebuilds.

`MainActivity` is a `NativeActivity` using Slint's `backend-android-activity-06`; no separate Slint AAR is required. Rust owns configuration, connection state and statistics (including the real TUN inbound). Kotlin is limited to VPN consent, `VpnService`, notifications, OS network interfaces and the libbox platform interface. VPN consent is awaited before the service starts. Connections always use `VpnService`; automatic startup and lockdown must be enabled with Android's Always-on VPN and “Block connections without VPN” settings rather than simulated by the desktop-only start-on-login switch.

### Windows and Android cross-checks

From a Linux development host, the Windows helper can be type-checked with its GNU target installed:

```bash
rustup target add x86_64-pc-windows-gnu
cargo check -p dune-platform -p dune-windows-helper --target x86_64-pc-windows-gnu
cargo check -p dune-app -p dune-android
```

Actual Windows service installation and Android APK/device tests require their respective SDKs and devices. They are not emulated by host tests.

## Verification

```bash
DUNE_XRAY_PATH="$PWD/third_party/xray/26.2.6/xray" \
DUNE_SINGBOX_PATH="$PWD/third_party/sing-box/1.11.15/sing-box-v2ray" \
DUNE_MASTERDNSVPN_PATH="$PWD/third_party/masterdnsvpn/masterdnsvpn-client" \
cargo test --workspace
```

The workspace suite covers parsing, routing, storage, connection transitions, sidecar configuration and real local Xray/sing-box processes with gRPC traffic accounting. Extended TrustTunnel/Mieru tests require `DUNE_JUMPJUMP_EXTENDED_SINGBOX_PATH`; they are skipped when that compatible core is not installed. The Lantern/JumpJump examples additionally exercise real public providers and are not part of the hermetic suite. On 2026-12-07 the real JumpJump catalog and a 22 ms outbound probe, three Lantern probes, and a local MasterDnsVPN client/server probe passed. The Mezd account flow is covered by a typed local HTTP contract test; no production account credentials were used.

## Architecture

- `dune-domain`: serializable models and errors
- `dune-config`: strict share-link and JSON parsing
- `dune-routing`: normalized domain/application/CIDR matching and presets
- `dune-store`: SQLite migrations, settings, usage and connection history
- `dune-api`: Mezd account backend and independent JumpJump/Lantern public providers
- `dune-xray`: sidecar lifecycle, generated config, gRPC stats and probing
- `dune-singbox`: extended protocols and Lantern-compatible data plane
- `dune-jumpjump`: validated public bundles, routing, statistics and probing
- `dune-masterdnsvpn`: emergency DNS profile validation and isolated client lifecycle
- `dune-core`: serialized connection state machine, rotation and real traffic accounting
- `dune-platform`: system proxy and privileged-helper clients
- `dune-app`: native Slint application

The UI never infers a connected state locally. It consumes the core state machine, which only reports Connected after a working proxy probe and successful network attachment.

## Legal

Dune is GPL-3.0-only. See `LICENSE` and `NOTICE` for upstream licenses. Lantern support follows its open-source client contract. JumpJump interoperability uses protocol behavior independently recovered from the official Android and Windows applications; no upstream application binary or source file is redistributed by this repository.
