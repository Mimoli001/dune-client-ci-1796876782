use crate::{Protocol, RouteRule, RoutingMode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn default_rotation() -> u64 {
    15
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    English,
    Persian,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Light,
    Dark,
    #[default]
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SelectionMode {
    #[default]
    Automatic,
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub language: Language,
    pub theme: Theme,
    pub guest: bool,
    pub selection_mode: SelectionMode,
    pub selected_server: Option<Uuid>,
    #[serde(default = "default_rotation")]
    pub rotation_minutes: u64,
    pub preferred_protocol: Protocol,
    pub routing_mode: RoutingMode,
    pub kill_switch: bool,
    pub bypass_lan: bool,
    pub start_on_login: bool,
    pub default_action_proxy: bool,
    pub rules: Vec<RouteRule>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            language: Language::English,
            theme: Theme::System,
            guest: false,
            selection_mode: SelectionMode::Automatic,
            selected_server: None,
            rotation_minutes: default_rotation(),
            preferred_protocol: Protocol::Auto,
            routing_mode: RoutingMode::Tun,
            kill_switch: true,
            bypass_lan: true,
            start_on_login: true,
            default_action_proxy: true,
            rules: Vec::new(),
        }
    }
}

impl Settings {
    pub fn sanitize(&mut self) {
        if !matches!(self.rotation_minutes, 5 | 15 | 30 | 60) {
            self.rotation_minutes = default_rotation();
        }
        // Rule order is significant to the user and mirrors the routing table.
    }
}
