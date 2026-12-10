# Dune Slint UI — Rust bridge contract

`main.slint` exports `AppWindow` and all public enums/structs. The existing `build.rs` only needs to compile `ui/main.slint`; the other files are imported by it.

The UI is deliberately **state-driven**. It contains no `Timer`, random number generation, simulated ping, simulated sync, simulated traffic, or automatic Xray state transition. Rust owns the session, Xray, subscription, routing, and persisted settings.

## Files

| File | Responsibility |
|---|---|
| `main.slint` | Exported `AppWindow`, complete public property/callback API, page composition, auth gates, responsive shell, toast |
| `models.slint` | Enums and row structs shared with generated Rust code |
| `theme.slint` | Exact light/dark CSS colour roles |
| `i18n.slint` | English/Persian strings |
| `widgets.slint` | Native Slint buttons, inputs, toggles, segmented controls, paths, rings, tracks, icons |
| `auth.slint` | Login and real sync-progress screens |
| `home.slint` | Connection control, current server, live speed, cycle usage |
| `locations.slint` | Public/private tabs, automatic choice, `ServerRow` list |
| `routing.slint` | Route flow, presets, rule editor, `RuleRow` list, route query |
| `usage.slint` | 7/30-day chart and history from `UsageBar` models |
| `profile.slint` | Plan, sessions, subscription, security, `LogRow` history |
| `settings.slint` | Appearance, network, and safety settings |
| `navigation.slint` | 212 px desktop sidebar and 66 px mobile bottom navigation |

## Direction, fonts, theme, and layout

- `language = Language.persian` selects Vazirmatn, right-aligned text, mirrored navigation and row controls. `Language.english` selects Schibsted Grotesk and LTR.
- `theme` is `light`, `dark`, or `system`. For `system`, Rust must update `system-dark` from the operating system. The effective dark state is derived in Slint.
- Fonts are imported from `../assets/fonts`; no network font loading occurs.
- Compact/mobile layout starts below **760 px**. Home changes to one column below **1000 px**. The desktop sidebar is **212 px** and the page content is capped at **1040 px**.
- All colours come from the reference CSS: background `#e9edee/#0d1415`, surface `#f6f8f8/#141d1e`, accent `#dea584`, upload `#5f9c97`, and error `#d8574f`.

## Enums

```slint
AppPhase { login, syncing, ready }
Page { home, locations, routing, usage, profile, settings }
ConnectionState { disconnected, connecting, connected, failed }
ThemePreference { light, dark, system }
Language { english, persian }
```

`phase` should normally follow this flow:

1. Start at `login`.
2. `sign-in(username, password)` asks Rust to authenticate. UI does not authenticate by itself.
3. Rust sets `phase = syncing`, updates `sync-progress` and `synced-configs` from real results.
4. Rust sets `signed-in = true`, populates models, then sets `phase = ready`.
5. `continue-public()` is handled by Rust, normally with `phase = ready` and `signed-in = false`.
6. Usage and Profile display a sign-in gate while `signed-in` is false. `request-sign-in()` lets Rust preserve/restore the desired destination.

## Structs and models

All models default to empty. They can be backed by `VecModel`, filtered models, or another Slint `Model` implementation in Rust.

### `ServerRow` → `servers`

| Field | Meaning |
|---|---|
| `id: int` | Stable server/config ID, passed back by selection callbacks |
| `country-code: string` | Short badge text such as `DE` |
| `city-en`, `city-fa: string` | Localised city names |
| `protocol: string` | Actual protocol label |
| `ping-ms: int` | Latest measured ping; use `0` when unavailable |
| `load-percent: int` | Real load, clamped by the view to 0…100 |
| `is-private: bool` | Selects Public versus Private tab |
| `is-testing: bool` | Displays the pending ellipsis for this row |

Related properties: `selected-server-id`, `auto-mode`, `locations-private-tab`, `public-server-count`, `private-server-count`, `total-server-count`, `best-server-city-en/fa`, `locations-refreshing`, and `locations-testing`.

### `RuleRow` → `rules`

| Field | Meaning |
|---|---|
| `id: int` | Stable rule ID |
| `name: string` | Site pattern or app name |
| `kind: string` | Exactly `"site"` or `"app"` for the localised badge |
| `use-vpn: bool` | VPN when true, Direct when false |

Routing callbacks use IDs rather than array offsets, so model reordering is safe.

### `UsageBar` → `usage-bars`, `usage-history`

| Field | Meaning |
|---|---|
| `label: string` | Weekday/day label or localised history month |
| `download-gb`, `upload-gb: float` | Actual values; also determine segment proportions |
| `total-label: string` | Formatted total used by history rows |
| `fraction: float` | Bar height normalized to 0…1 against the largest visible bar/history item |

For the chart, supply the already selected 7 or 30 entries in `usage-bars`. For history, use the same normalized convention. The view does not invent the 84/16 split from the HTML demo; it uses the real download/upload values.

### `LogRow` → `connection-logs`

- `id`: stable log ID.
- `location`: localised location title.
- `detail`: formatted duration/traffic text for a successful entry.
- `successful`: selects the accent/error status dot; failed entries show the localised failure text.

### `SessionRow` → `sessions`

- `id`: stable session ID passed to `revoke-session`.
- `name`: device/session name.
- `last-active`: already localised relative-time text.
- `is-current`: shows “This device / Active now” and hides the revoke button.

Keep `session-count` and `max-sessions` consistent with the real account policy. The UI draws five capacity pips, matching the reference design.

### `SyncRow` → `synced-configs`

- `name`: real config name, displayed LTR.
- `loaded`: controls the check mark and row emphasis.

`sync-progress` is a real 0…1 fraction, not elapsed time.

### `PresetRow` → `routing-presets`

- `id`: stable preset ID passed to `routing-preset-selected`.
- `label-en`, `label-fa`: display labels.
- `applied`: displays the completed state; applying remains Rust’s responsibility.

## Public properties by page

### Session and UI

| Property | Direction / purpose |
|---|---|
| `phase`, `current-page` | `in-out`; Rust can navigate and navigation updates the value |
| `language`, `theme` | `in-out`; controls update immediately and emit their callbacks |
| `system-dark` | `in`; OS dark-mode state |
| `signed-in` | `in`; controls account-only content |
| `toast-text`, `toast-visible` | `in`; Rust controls content and lifetime |
| `animation-tick` | `in`; monotonic seconds used only for visual phase |

`animation-tick` may be advanced by Rust’s frame/update loop at 30 or 60 Hz while animated views are visible. It drives ripples, the connecting dashed ring, refresh shimmer, and routing particles. It never advances connection time, rotation countdown, ping, usage, or sync. `connection-elapsed` and `next-rotation` are separately supplied real values.

There is no toast timer in Slint. Set `toast-visible = true`, then clear it from Rust after the desired duration.

### Home

- `connection-state`, `auto-mode`
- `connection-elapsed`, `next-rotation`
- `current-country-code`, `current-city-en`, `current-city-fa`, `current-ping-ms`
- `download-speed`, `upload-speed`: formatted real rates, without the `MB/s` suffix
- `download-graph-path`, `upload-graph-path`: SVG path commands in a **240 × 64** viewbox, computed from actual samples; for example `M0 62 L6 58 L12 60`
- `cycle-total`, `cycle-quota`, `cycle-download`, `cycle-upload`, `cycle-days-left`: formatted account values
- `cycle-download-fraction`, `cycle-upload-fraction`: real fractions of quota, normally each in 0…1

The power button only emits `toggle-connection()`. Rust performs the requested connect/disconnect operation and updates `connection-state` (`disconnected → connecting → connected/failed`, or back to `disconnected`).

### Routing

- `rules`, `routing-presets`, `default-vpn`, `vpn-rule-count`, `direct-rule-count`
- `rule-draft` (`in-out`) and `rule-suggestion`
- `route-query` (`in-out`), `route-result`, `route-result-visible`, `route-result-vpn`
- `show-tun-warning`
- `current-country-code` and `connection-state` also feed the route-flow visual

Rust parses/normalises drafts and computes suggestions and route results. The UI does not guess domains, app rules, or presets.

### Usage

- `usage-range-days` (`in-out`, expected `7` or `30`)
- `usage-bars`, `usage-history`
- `usage-download-total`, `usage-upload-total`, `usage-combined-total`

Formatted total strings allow Rust to use Persian digits and locale-correct units. Raw `download-gb/upload-gb` remain numeric for accurate chart proportions.

### Profile

- Identity/plan: `profile-name`, `profile-initial`, `plan-name`, `member-since`, `profile-days-left`
- Quota: `profile-quota-left`, `profile-quota-fraction`, `profile-cycle-used`; cycle fractions are shared with Home
- Sessions: `sessions`, `session-count`, `max-sessions`
- Subscription: `subscription-link`, `subscription-host`
- Security: `two-factor-enabled`, `password-strength` (0…4), `password-strength-label`, `password-error`
- History: `connection-logs`

Accordion expansion and link show/hide are local presentation state. Copy, reset, revoke, password change, plan renewal, sync, and sign-out always call Rust.

`new-password-changed(text)` can be used to compute strength and validation feedback. No password is stored on `AppWindow`; the three password values exist only in the Profile component and are passed to `change-password` on submission.

### Settings

`rotation-minutes`, `preferred-protocol`, `tun-mode`, `kill-switch`, `bypass-lan`, and `start-on-login` are `in-out`. Controls update the visible value and emit the corresponding callback. Rust remains authoritative and can reject/reset a value if persistence or engine configuration fails.

## Callbacks

Slint converts kebab-case names to snake_case in generated Rust (`toggle-connection` → `on_toggle_connection`).

### Authentication, navigation, preferences

```text
sign-in(username: string, password: string)
continue-public()
request-sign-in()
page-changed(page: Page)
language-changed(language: Language)
theme-changed(theme: ThemePreference)
```

### Connection and locations

```text
toggle-connection()
connection-mode-changed(auto: bool)
location-tab-changed(private: bool)
auto-server-selected()
server-selected(id: int)
refresh-locations()
test-locations()
```

A private-tab request while signed out emits `request-sign-in()` instead of silently opening private content. Ping tests and refreshes only emit requests; Rust owns pending flags and result models.

### Routing

```text
default-route-changed(use-vpn: bool)
routing-preset-selected(id: int)
rule-draft-changed(text: string)
add-rule(text: string, use-vpn: bool)
rule-route-changed(id: int, use-vpn: bool)
remove-rule(id: int)
route-query-changed(text: string)
```

### Usage and profile

```text
usage-range-changed(days: int)
renew-plan()
revoke-session(id: int)
end-other-sessions()
copy-subscription-link()
reset-subscription-link()
two-factor-changed(enabled: bool)
new-password-changed(text: string)
change-password(current: string, new: string, confirmation: string)
sync-configs()
sign-out()
```

Clipboard writes, subscription reset, session revocation, password validation, and sign-out cleanup are intentionally not performed in Slint.

### Settings

```text
rotation-changed(minutes: int)
protocol-changed(protocol: string)
tunnel-mode-changed(tun: bool)
kill-switch-changed(enabled: bool)
bypass-lan-changed(enabled: bool)
start-on-login-changed(enabled: bool)
```

## Minimal Rust shape

After `slint::include_modules!()`, the generated API can be connected along these lines:

```rust
let app = AppWindow::new()?;

app.on_sign_in({
    let app = app.as_weak();
    move |username, password| {
        // Start real authentication. Update the upgraded AppWindow as work progresses.
    }
});

app.on_toggle_connection({
    let app = app.as_weak();
    move || {
        // Ask the real connection/Xray controller; publish ConnectionState updates.
    }
});

app.set_phase(AppPhase::Login);
app.set_system_dark(false); // Replace with the OS value and subscribe to changes.
app.run()?;
```

No callback is required for static rendering, but all operational buttons remain request-only until their corresponding bridge handler and state updates are installed.
