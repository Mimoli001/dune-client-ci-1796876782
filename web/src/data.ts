import type { RuntimeState, SettingsState } from "./types";

export const defaultSettings: SettingsState = {
  lang: "en",
  theme: "system",
  user: "",
  guest: false,
  plan: "Mezd",
  mode: "auto",
  sid: 0,
  selectedUuid: null,
  rot: 15,
  proto: "auto",
  kill: 1,
  lan: 1,
  boot: 1,
  tun: "tun",
  def: 1,
  rules: [],
};

export function loadSettings(): SettingsState {
  try {
    const stored = JSON.parse(localStorage.getItem("dune-appearance") || "{}") as {
      lang?: SettingsState["lang"];
      theme?: SettingsState["theme"];
    };
    return {
      ...defaultSettings,
      lang: stored.lang === "fa" ? "fa" : "en",
      theme: ["light", "dark", "system"].includes(stored.theme || "")
        ? stored.theme || "system"
        : "system",
    };
  } catch {
    return { ...defaultSettings };
  }
}

export function initialRuntime(): RuntimeState {
  return {
    pg: "home",
    st: "off",
    connection: {
      state: "disconnected",
      activeServerId: null,
      connectedSince: null,
      nextRotationSeconds: null,
      failure: null,
    },
    dn: [],
    upl: [],
    nx: null,
    sync: false,
    rng: 7,
    fresh: false,
    test: false,
    ref: false,
    dv: 0,
    uv: 0,
    res: "",
    sd: 0,
    su: 0,
    show: false,
    log: [],
    devs: [],
    usage: [],
    servers: [],
    account: null,
    lt: "pub",
    lg: false,
    op: "",
    rt: "",
    out: null,
    revision: 0,
    booting: true,
    nativeError: "",
    remoteError: "",
    syncError: "",
    localError: "",
    warning: "",
    startOnLoginSupported: false,
    busy: "",
  };
}

/** Labels only. Rule contents and results always come from dune-core. */
export const presets = ["pr1", "pr2", "pr3", "pr4"] as const;
