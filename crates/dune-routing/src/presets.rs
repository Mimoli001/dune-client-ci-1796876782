use dune_domain::{RouteAction, RouteRule, RuleKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preset {
    pub key: &'static str,
    pub entries: &'static [(&'static str, RuleKind, RouteAction)],
}

const MESSAGING: &[(&str, RuleKind, RouteAction)] = &[
    ("telegram.org", RuleKind::Domain, RouteAction::Proxy),
    ("t.me", RuleKind::Domain, RouteAction::Proxy),
    (
        "org.telegram.messenger",
        RuleKind::Application,
        RouteAction::Proxy,
    ),
    ("whatsapp.com", RuleKind::Domain, RouteAction::Proxy),
    ("com.whatsapp", RuleKind::Application, RouteAction::Proxy),
    ("instagram.com", RuleKind::Domain, RouteAction::Proxy),
    (
        "com.instagram.android",
        RuleKind::Application,
        RouteAction::Proxy,
    ),
];
const STREAMING: &[(&str, RuleKind, RouteAction)] = &[
    ("youtube.com", RuleKind::Domain, RouteAction::Proxy),
    ("googlevideo.com", RuleKind::Domain, RouteAction::Proxy),
    ("netflix.com", RuleKind::Domain, RouteAction::Proxy),
    ("spotify.com", RuleKind::Domain, RouteAction::Proxy),
    (
        "com.netflix.mediaclient",
        RuleKind::Application,
        RouteAction::Proxy,
    ),
];
const LOCAL: &[(&str, RuleKind, RouteAction)] = &[
    ("ir", RuleKind::Domain, RouteAction::Direct),
    ("shaparak.ir", RuleKind::Domain, RouteAction::Direct),
];
const GAMES: &[(&str, RuleKind, RouteAction)] = &[
    ("steampowered.com", RuleKind::Domain, RouteAction::Direct),
    ("steamcontent.com", RuleKind::Domain, RouteAction::Direct),
    (
        "com.valvesoftware.android.steam.community",
        RuleKind::Application,
        RouteAction::Direct,
    ),
    ("epicgames.com", RuleKind::Domain, RouteAction::Direct),
];

pub const PRESETS: &[Preset] = &[
    Preset {
        key: "messaging",
        entries: MESSAGING,
    },
    Preset {
        key: "streaming",
        entries: STREAMING,
    },
    Preset {
        key: "local_sites",
        entries: LOCAL,
    },
    Preset {
        key: "games",
        entries: GAMES,
    },
];

/// Adds only missing entries and never overwrites a user's explicit route.
pub fn apply_preset(rules: &mut Vec<RouteRule>, preset: &Preset) -> usize {
    let mut added = 0;
    for &(value, kind, action) in preset.entries {
        let normalized = if kind == RuleKind::Domain {
            value.to_ascii_lowercase()
        } else {
            value.to_owned()
        };
        if rules
            .iter()
            .any(|r| r.kind == kind && r.value.eq_ignore_ascii_case(&normalized))
        {
            continue;
        }
        rules.push(RouteRule::new(normalized, kind, action));
        added += 1;
    }
    added
}
