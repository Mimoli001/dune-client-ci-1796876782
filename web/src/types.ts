import type {
  NativeAccount,
  NativeConnectionSnapshot,
  NativeConnectionState,
  NativeProtocol,
  NativeServerView,
} from "./bridge";

export type Language = "en" | "fa";
export type Theme = "light" | "dark" | "system";
export type Page = "home" | "locs" | "rout" | "usage" | "prof" | "sett";
export type ConnectionStatus = "off" | "ing" | "on";
export type ConnectionResult = "" | "ok" | "fail";
export type RuleKind = "app" | "site" | "ip";
export type RouteValue = 0 | 1;

export interface Rule {
  id: string;
  n: string;
  k: RuleKind;
  v: RouteValue;
  enabled: boolean;
}

export interface SettingsState {
  lang: Language;
  theme: Theme;
  user: string;
  guest: boolean;
  plan: string;
  mode: "auto" | "manual";
  /** Legacy numeric presentation ID. Native selection always uses selectedUuid. */
  sid: number;
  selectedUuid: string | null;
  rot: number;
  proto: NativeProtocol;
  kill: RouteValue;
  lan: RouteValue;
  boot: RouteValue;
  tun: "tun" | "sys";
  def: RouteValue;
  rules: Rule[];
}

export type Server = Omit<NativeServerView, "p" | "l"> & {
  p: number | null;
  l: number | null;
};

export interface AccountSession {
  id: string;
  name: string;
  current: boolean;
  lastActive: string;
}

export interface DailyUsage {
  day: string;
  downloaded: number;
  uploaded: number;
}

export interface ConnectionLog {
  id: string;
  serverId: string | null;
  serverName: string;
  startedAt: string;
  endedAt: string | null;
  successful: boolean;
  downloaded: number;
  uploaded: number;
}

export interface RuntimeState {
  pg: Page;
  st: ConnectionStatus;
  connection: NativeConnectionSnapshot;
  dn: number[];
  upl: number[];
  nx: number | null;
  sync: boolean;
  rng: 7 | 30;
  fresh: boolean;
  test: boolean;
  ref: boolean;
  dv: number;
  uv: number;
  res: ConnectionResult;
  sd: number;
  su: number;
  show: boolean;
  log: ConnectionLog[];
  devs: AccountSession[];
  usage: DailyUsage[];
  servers: Server[];
  account: NativeAccount | null;
  lt: "pub" | "pv";
  lg: boolean;
  back?: Page;
  op: string;
  rt: string;
  out: string | null;
  revision: number;
  booting: boolean;
  nativeError: string;
  remoteError: string;
  syncError: string;
  localError: string;
  warning: string;
  startOnLoginSupported: boolean;
  busy: string;
  sub?: string;
}

export function connectionStatus(state: NativeConnectionState): ConnectionStatus {
  if (state === "connected" || state === "reconnecting") return "on";
  if (["preparing", "connecting", "disconnecting", "switching_server"].includes(state)) return "ing";
  return "off";
}
