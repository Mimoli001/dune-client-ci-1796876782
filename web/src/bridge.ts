import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { UnlistenFn } from "@tauri-apps/api/event";

export type NativeLanguage = "english" | "persian";
export type NativeTheme = "light" | "dark" | "system";
export type NativeProtocol =
  | "auto" | "vless" | "vmess" | "trojan" | "shadowsocks" | "wireguard"
  | "hysteria" | "hysteria2" | "tuic" | "shadow_tls" | "ssh" | "any_tls"
  | "socks" | "http" | "jump_jump" | "master_dns_vpn" | "other";
export type NativeConnectionState =
  | "disconnected" | "preparing" | "connecting" | "connected" | "reconnecting"
  | "switching_server" | "disconnecting" | "failed";
export type NativeRuleKind = "domain" | "application" | "ip_cidr";
export type NativeRouteAction = "direct" | "proxy";

export interface NativeUsageTotals {
  downloaded: number;
  uploaded: number;
}

export interface NativeAccount {
  id: string;
  displayName: string;
  planName: string;
  memberSince: string | null;
  expiresAt: string | null;
  quotaBytes: number | null;
  cycleTotalBytes: number | null;
  cycleUsage: NativeUsageTotals | null;
}

export interface NativeServerView {
  id: number;
  uuid: string;
  cc: string;
  c: [string, string];
  p: number | null;
  l: number | null;
  pv: 0 | 1;
  reachable: boolean;
  healthKnown: boolean;
  protocol: string;
  provider: string;
}

export interface NativeRule {
  id: string;
  value: string;
  kind: NativeRuleKind;
  action: NativeRouteAction;
  enabled: boolean;
}

export interface NativeSettings {
  language: NativeLanguage;
  theme: NativeTheme;
  selectionMode: "automatic" | "manual";
  selectedServer: string | null;
  rotationMinutes: number;
  preferredProtocol: NativeProtocol;
  routingMode: "system_proxy" | "tun";
  killSwitch: boolean;
  bypassLan: boolean;
  startOnLogin: boolean;
  defaultActionProxy: boolean;
  rules: NativeRule[];
}

export interface NativeConnectionFailure {
  message: string;
  serverId: string | null;
  at: string;
}

export interface NativeConnectionSnapshot {
  state: NativeConnectionState;
  activeServerId: string | null;
  connectedSince: string | null;
  nextRotationSeconds: number | null;
  failure: NativeConnectionFailure | null;
}

export interface NativeTrafficSample {
  downloadBytes: number;
  uploadBytes: number;
  downloadBytesPerSecond: number;
  uploadBytesPerSecond: number;
}

export interface NativeDailyUsage {
  day: string;
  downloaded: number;
  uploaded: number;
}

export interface NativeConnectionLog {
  id: string;
  serverId: string | null;
  serverName: string;
  startedAt: string;
  endedAt: string | null;
  successful: boolean;
  downloaded: number;
  uploaded: number;
}

export interface NativeSession {
  id: string;
  deviceName: string;
  current: boolean;
  lastActive: string;
}

export interface NativeState {
  revision: number;
  authenticated: boolean;
  guest: boolean;
  account: NativeAccount | null;
  servers: NativeServerView[];
  settings: NativeSettings;
  connection: NativeConnectionSnapshot;
  usage: NativeDailyUsage[];
  logs: NativeConnectionLog[];
  sessions: NativeSession[];
  subscriptionUrl: string | null;
  remoteError: string | null;
  syncError: string | null;
  localError: string | null;
  capabilities: {
    subscriptionReset: boolean;
    twoFactor: boolean;
    startOnLogin: boolean;
  };
}

export interface NativeStateEvent {
  revision: number;
  state: NativeState;
  traffic: NativeTrafficSample | null;
  warning: string | null;
}

export interface NativeSettingsPatch {
  language?: NativeLanguage;
  theme?: NativeTheme;
  rotationMinutes?: number;
  preferredProtocol?: NativeProtocol;
  routingMode?: "system_proxy" | "tun";
  killSwitch?: boolean;
  bypassLan?: boolean;
  startOnLogin?: boolean;
  defaultActionProxy?: boolean;
}

export interface NativeRouteDecision {
  action: NativeRouteAction;
  matchedRule: string | null;
}

export const hasNativeBridge = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

function requireNative(): void {
  if (!hasNativeBridge) {
    throw new Error("Dune's native desktop service is unavailable. Open this UI in the Dune desktop app.");
  }
}

export function bootstrapNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("bootstrap_state");
}

export function signInNative(username: string, password: string): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("sign_in", { username, password });
}

export function continueGuestNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("continue_guest");
}

export function signOutNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("sign_out");
}

export function toggleConnectionNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("toggle_connection");
}

export function refreshLocationsNative(privateTab: boolean): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("refresh_locations", { private: privateTab });
}

export function testLocationsNative(privateTab: boolean): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("test_locations", { private: privateTab });
}

export function selectServerNative(uuid: string): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("select_server", { uuid });
}

export function selectAutomaticNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("select_automatic");
}

export function updateSettingsNative(patch: NativeSettingsPatch): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("update_settings", { patch });
}

export function addRoutingRuleNative(
  value: string,
  kind: NativeRuleKind,
  action: NativeRouteAction,
): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("add_routing_rule", { value, kind, action });
}

export function removeRoutingRuleNative(id: string): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("remove_routing_rule", { id });
}

export function setRoutingRuleActionNative(id: string, action: NativeRouteAction): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("set_routing_rule_action", { id, action });
}

export function applyRoutingPresetNative(index: number): Promise<{ state: NativeState; added: number }> {
  requireNative();
  return invoke<{ state: NativeState; added: number }>("apply_routing_preset", { index });
}

export function checkRouteNative(target: string, kind: NativeRuleKind): Promise<NativeRouteDecision> {
  requireNative();
  return invoke<NativeRouteDecision>("check_route", { target, kind });
}

export function accountUsageNative(days: number): Promise<NativeDailyUsage[]> {
  requireNative();
  return invoke<NativeDailyUsage[]>("account_usage", { days });
}

export function accountDetailsNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("account_details");
}

export function revokeSessionNative(id: string): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("revoke_session", { id });
}

export function revokeOtherSessionsNative(): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("revoke_other_sessions");
}

export function subscriptionUrlNative(): Promise<string> {
  requireNative();
  return invoke<string>("subscription_url");
}

export function changePasswordNative(current: string, newPassword: string): Promise<NativeState> {
  requireNative();
  return invoke<NativeState>("change_password", { current, newPassword });
}

export function onNativeState(callback: (event: NativeStateEvent) => void): Promise<UnlistenFn> {
  requireNative();
  return listen<NativeStateEvent>("dune:state", (event) => callback(event.payload));
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "object" && error !== null && "message" in error) {
    return String((error as { message: unknown }).message);
  }
  return String(error);
}
