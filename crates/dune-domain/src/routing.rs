use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Proxy,
}

impl RouteAction {
    pub fn is_proxy(self) -> bool {
        matches!(self, Self::Proxy)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Domain,
    Application,
    IpCidr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub id: Uuid,
    pub value: String,
    pub kind: RuleKind,
    pub action: RouteAction,
    pub enabled: bool,
}

impl RouteRule {
    pub fn new(value: String, kind: RuleKind, action: RouteAction) -> Self {
        Self {
            id: Uuid::new_v4(),
            value,
            kind,
            action,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    Domain(String),
    Application(String),
    Ip(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub matched_rule: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    SystemProxy,
    #[default]
    Tun,
}
