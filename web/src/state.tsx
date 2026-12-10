import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  accountDetailsNative,
  addRoutingRuleNative,
  applyRoutingPresetNative,
  bootstrapNative,
  changePasswordNative,
  checkRouteNative,
  continueGuestNative,
  errorMessage,
  hasNativeBridge,
  onNativeState,
  refreshLocationsNative,
  removeRoutingRuleNative,
  revokeOtherSessionsNative,
  revokeSessionNative,
  selectAutomaticNative,
  selectServerNative,
  setRoutingRuleActionNative,
  signInNative,
  signOutNative,
  testLocationsNative,
  toggleConnectionNative,
  updateSettingsNative,
} from "./bridge";
import type {
  NativeRouteDecision,
  NativeRuleKind,
  NativeSettingsPatch,
  NativeState,
  NativeTrafficSample,
} from "./bridge";
import { initialRuntime, loadSettings } from "./data";
import { translations } from "./translations";
import { connectionStatus } from "./types";
import type { Page, RouteValue, RuleKind, RuntimeState, Server, SettingsState } from "./types";
import { bytesPerSecondToMb, shouldApplyRevision } from "./utils";

interface AppContextValue {
  settings: SettingsState;
  runtime: RuntimeState;
  t: (key: string) => string;
  n: (value: string | number) => string;
  fa: boolean;
  locale: string;
  city: (server: Server) => string;
  best: () => Server | null;
  current: () => Server | null;
  patchSettings: (patch: Partial<SettingsState>, preservePageEnter?: boolean) => void;
  patchRuntime: (patch: Partial<RuntimeState>, preservePageEnter?: boolean) => void;
  navigate: (page: Page) => void;
  toast: (message: string) => void;
  toastMessage: string;
  toastVisible: boolean;
  continuePublic: () => Promise<void>;
  signIn: (username: string, password: string) => Promise<void>;
  signOut: () => Promise<void>;
  requestLogin: () => void;
  toggleConnection: () => Promise<void>;
  selectMode: (mode: "auto" | "manual") => Promise<void>;
  pickServer: (uuid: string) => Promise<void>;
  testLocations: () => Promise<void>;
  refreshLocations: () => Promise<void>;
  saveSettings: (patch: NativeSettingsPatch, local: Partial<SettingsState>) => Promise<void>;
  addRule: (value: string, kind: RuleKind, route: RouteValue) => Promise<boolean>;
  removeRule: (id: string) => Promise<void>;
  setRuleRoute: (id: string, route: RouteValue) => Promise<void>;
  applyPreset: (index: number) => Promise<void>;
  checkRoute: (target: string, kind: NativeRuleKind) => Promise<NativeRouteDecision | null>;
  refreshAccount: () => Promise<void>;
  revokeSession: (id: string) => Promise<void>;
  revokeOtherSessions: () => Promise<void>;
  changePassword: (current: string, next: string) => Promise<void>;
  syncConfigs: () => Promise<void>;
}

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<SettingsState>(loadSettings);
  const [runtime, setRuntime] = useState<RuntimeState>(initialRuntime);
  const [toastMessage, setToastMessage] = useState("");
  const [toastVisible, setToastVisible] = useState(false);
  const settingsRef = useRef(settings);
  const runtimeRef = useRef(runtime);
  const revisionRef = useRef(0);
  const queueRef = useRef<Promise<void>>(Promise.resolve());
  const toastTimer = useRef<number | undefined>(undefined);
  const accountHydrated = useRef("");
  settingsRef.current = settings;
  runtimeRef.current = runtime;

  const fa = settings.lang === "fa";
  const locale = fa ? "fa-IR" : "en-US";
  const t = useCallback((key: string) => {
    return (translations[settingsRef.current.lang] as Record<string, string>)[key] || key;
  }, []);
  const n = useCallback((value: string | number) => {
    const string = String(value);
    return settingsRef.current.lang === "fa"
      ? string.replace(/\d/g, (digit) => "۰۱۲۳۴۵۶۷۸۹"[Number(digit)])
      : string;
  }, []);
  const city = useCallback((server: Server) => {
    const localized = server.c[settingsRef.current.lang === "fa" ? 1 : 0];
    return localized || server.c[0] || server.uuid;
  }, []);
  const best = useCallback((): Server | null => {
    return runtimeRef.current.servers
      .filter((server) => !server.pv && (!server.healthKnown || server.reachable))
      .sort((a, b) => {
        const ap = a.p ?? 30_000;
        const bp = b.p ?? 30_000;
        const al = a.l ?? 50;
        const bl = b.l ?? 50;
        return ap * (100 + al) - bp * (100 + bl);
      })[0] || null;
  }, []);
  const current = useCallback((): Server | null => {
    const state = settingsRef.current;
    const live = runtimeRef.current;
    if (live.connection.activeServerId) {
      const active = live.servers.find((server) => server.uuid === live.connection.activeServerId);
      if (active) return active;
    }
    if (state.mode === "manual" && state.selectedUuid) {
      return live.servers.find((server) => server.uuid === state.selectedUuid) || null;
    }
    return best();
  }, [best]);

  const patchSettings = useCallback((patch: Partial<SettingsState>, preservePageEnter = false) => {
    setSettings((previous) => ({ ...previous, ...patch }));
    if (!preservePageEnter) setRuntime((previous) => ({ ...previous, fresh: false }));
  }, []);
  const patchRuntime = useCallback((patch: Partial<RuntimeState>, preservePageEnter = false) => {
    setRuntime((previous) => ({ ...previous, ...(preservePageEnter ? {} : { fresh: false }), ...patch }));
  }, []);
  const toast = useCallback((message: string) => {
    setToastMessage(message);
    setToastVisible(true);
    window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToastVisible(false), 3200);
  }, []);
  const navigate = useCallback((page: Page) => {
    setRuntime((previous) => ({ ...previous, pg: page, fresh: true }));
  }, []);

  const applyNative = useCallback((native: NativeState, traffic?: NativeTrafficSample | null, warning?: string | null) => {
    if (!shouldApplyRevision(revisionRef.current, native.revision)) return;
    revisionRef.current = native.revision;
    const selected = native.servers.find((server) => server.uuid === native.settings.selectedServer);
    setSettings((previous) => ({
      ...previous,
      lang: native.settings.language === "persian" ? "fa" : "en",
      theme: native.settings.theme,
      user: native.authenticated ? native.account?.displayName || "" : "",
      guest: native.guest,
      plan: native.account?.planName || "Mezd",
      mode: native.settings.selectionMode === "manual" ? "manual" : "auto",
      sid: selected?.id || 0,
      selectedUuid: native.settings.selectedServer,
      rot: native.settings.rotationMinutes,
      proto: native.settings.preferredProtocol,
      kill: Number(native.settings.killSwitch) as RouteValue,
      lan: Number(native.settings.bypassLan) as RouteValue,
      boot: Number(native.settings.startOnLogin) as RouteValue,
      tun: native.settings.routingMode === "system_proxy" ? "sys" : "tun",
      def: Number(native.settings.defaultActionProxy) as RouteValue,
      rules: native.settings.rules.map((rule) => ({
        id: rule.id,
        n: rule.value,
        k: rule.kind === "domain" ? "site" : rule.kind === "application" ? "app" : "ip",
        v: Number(rule.action === "proxy") as RouteValue,
        enabled: rule.enabled,
      })),
    }));
    setRuntime((previous) => {
      if (native.revision < previous.revision) return previous;
      const status = connectionStatus(native.connection.state);
      const sessionChanged = previous.connection.connectedSince !== native.connection.connectedSince
        || previous.connection.activeServerId !== native.connection.activeServerId;
      const online = status === "on";
      const download = traffic ? bytesPerSecondToMb(traffic.downloadBytesPerSecond) : 0;
      const upload = traffic ? bytesPerSecondToMb(traffic.uploadBytesPerSecond) : 0;
      return {
        ...previous,
        booting: false,
        nativeError: "",
        revision: native.revision,
        st: status,
        connection: native.connection,
        servers: native.servers,
        account: native.account,
        usage: native.usage,
        log: native.logs,
        devs: native.sessions.map((session) => ({
          id: session.id,
          name: session.deviceName,
          current: session.current,
          lastActive: session.lastActive,
        })),
        sub: native.subscriptionUrl || undefined,
        remoteError: native.remoteError || "",
        syncError: native.syncError || "",
        localError: native.localError || "",
        warning: warning || "",
        startOnLoginSupported: native.capabilities.startOnLogin,
        nx: native.connection.nextRotationSeconds,
        res: native.connection.failure ? "fail" : "",
        dn: online ? (sessionChanged ? [] : previous.dn).concat(traffic ? [download] : []).slice(-40) : [],
        upl: online ? (sessionChanged ? [] : previous.upl).concat(traffic ? [upload] : []).slice(-40) : [],
        dv: online ? (traffic ? download : sessionChanged ? 0 : previous.dv) : 0,
        uv: online ? (traffic ? upload : sessionChanged ? 0 : previous.uv) : 0,
        sd: online
          ? (sessionChanged ? 0 : previous.sd) + (traffic ? traffic.downloadBytesPerSecond : 0)
          : 0,
        su: online
          ? (sessionChanged ? 0 : previous.su) + (traffic ? traffic.uploadBytesPerSecond : 0)
          : 0,
      };
    });
  }, []);

  const enqueue = useCallback(<T,>(label: string, operation: () => Promise<T>): Promise<T> => {
    const run = async () => {
      setRuntime((previous) => ({ ...previous, busy: label }));
      try {
        return await operation();
      } finally {
        setRuntime((previous) => ({ ...previous, busy: "" }));
      }
    };
    const result = queueRef.current.then(run, run);
    queueRef.current = result.then(() => undefined, () => undefined);
    return result;
  }, []);

  const continuePublic = useCallback(async () => {
    patchRuntime({ sync: true });
    try {
      const snapshot = await enqueue("guest", continueGuestNative);
      applyNative(snapshot);
      accountHydrated.current = "";
      patchRuntime({ lg: false, lt: "pub", back: undefined });
    } finally {
      patchRuntime({ sync: false });
    }
  }, [applyNative, enqueue, patchRuntime]);

  const signIn = useCallback(async (username: string, password: string) => {
    patchRuntime({ sync: true });
    try {
      const snapshot = await enqueue("sign-in", () => signInNative(username, password));
      applyNative(snapshot);
      accountHydrated.current = snapshot.account?.id || "";
      patchRuntime({ lg: false, pg: runtimeRef.current.back || "home", back: undefined });
      if (snapshot.syncError) toast(`${t("syncFailed")}: ${snapshot.syncError}`);
    } finally {
      patchRuntime({ sync: false });
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const signOut = useCallback(async () => {
    try {
      const snapshot = await enqueue("sign-out", signOutNative);
      applyNative(snapshot);
      accountHydrated.current = "";
      patchRuntime({ pg: "home", lt: "pub", sub: undefined, show: false });
      toast(t("signedOut"));
    } catch (error) {
      toast(`${t("signOutFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const requestLogin = useCallback(() => {
    patchRuntime({ lg: true, back: runtimeRef.current.pg });
  }, [patchRuntime]);

  const toggleConnection = useCallback(async () => {
    if (runtimeRef.current.busy) return;
    try {
      const snapshot = await enqueue("connection", toggleConnectionNative);
      applyNative(snapshot);
    } catch (error) {
      patchRuntime({ res: "fail" });
      toast(`${t("failed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const selectMode = useCallback(async (mode: "auto" | "manual") => {
    if (mode === "manual") {
      const server = current();
      if (!server) {
        toast(t("noServers"));
        return;
      }
      return pickServerInternal(server.uuid);
    }
    try {
      const snapshot = await enqueue("selection", selectAutomaticNative);
      applyNative(snapshot);
    } catch (error) {
      toast(`${t("selectionFailed")}: ${errorMessage(error)}`);
    }
    async function pickServerInternal(uuid: string) {
      try {
        const snapshot = await enqueue("selection", () => selectServerNative(uuid));
        applyNative(snapshot);
      } catch (error) {
        toast(`${t("selectionFailed")}: ${errorMessage(error)}`);
      }
    }
  }, [applyNative, current, enqueue, t, toast]);

  const pickServer = useCallback(async (uuid: string) => {
    try {
      const snapshot = await enqueue("selection", () => selectServerNative(uuid));
      applyNative(snapshot);
    } catch (error) {
      toast(`${t("selectionFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const testLocations = useCallback(async () => {
    if (runtimeRef.current.test) return;
    const privateTab = runtimeRef.current.lt === "pv";
    patchRuntime({ test: true });
    try {
      const snapshot = await enqueue("location-test", () => testLocationsNative(privateTab));
      applyNative(snapshot);
      toast(t("testComplete"));
    } catch (error) {
      toast(`${t("testFailed")}: ${errorMessage(error)}`);
    } finally {
      patchRuntime({ test: false });
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const refreshLocations = useCallback(async () => {
    if (runtimeRef.current.ref) return;
    const privateTab = runtimeRef.current.lt === "pv";
    patchRuntime({ ref: true });
    try {
      const snapshot = await enqueue("location-refresh", () => refreshLocationsNative(privateTab));
      applyNative(snapshot);
      toast(t("updated"));
    } catch (error) {
      toast(`${t("updateFailed")}: ${errorMessage(error)}`);
    } finally {
      patchRuntime({ ref: false });
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const saveSettings = useCallback(async (patch: NativeSettingsPatch, local: Partial<SettingsState>) => {
    const previous = Object.fromEntries(
      Object.keys(local).map((key) => [key, settingsRef.current[key as keyof SettingsState]]),
    ) as Partial<SettingsState>;
    patchSettings(local, true);
    try {
      const snapshot = await enqueue("settings", () => updateSettingsNative(patch));
      applyNative(snapshot);
    } catch (error) {
      setSettings((currentSettings) => {
        const rollback: Partial<SettingsState> = {};
        for (const key of Object.keys(local) as (keyof SettingsState)[]) {
          if (currentSettings[key] === local[key]) Object.assign(rollback, { [key]: previous[key] });
        }
        return { ...currentSettings, ...rollback };
      });
      toast(`${t("settingsFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, patchSettings, t, toast]);

  const addRule = useCallback(async (value: string, kind: RuleKind, route: RouteValue) => {
    const nativeKind: NativeRuleKind = kind === "site" ? "domain" : kind === "app" ? "application" : "ip_cidr";
    try {
      const snapshot = await enqueue("routing", () => addRoutingRuleNative(value, nativeKind, route ? "proxy" : "direct"));
      applyNative(snapshot);
      patchRuntime({ rt: "" });
      return true;
    } catch (error) {
      toast(`${t("routingFailed")}: ${errorMessage(error)}`);
      return false;
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const removeRule = useCallback(async (id: string) => {
    patchRuntime({ out: id });
    try {
      const snapshot = await enqueue("routing", () => removeRoutingRuleNative(id));
      applyNative(snapshot);
    } catch (error) {
      toast(`${t("routingFailed")}: ${errorMessage(error)}`);
    } finally {
      patchRuntime({ out: null });
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const setRuleRoute = useCallback(async (id: string, route: RouteValue) => {
    try {
      const snapshot = await enqueue("routing", () => setRoutingRuleActionNative(id, route ? "proxy" : "direct"));
      applyNative(snapshot);
    } catch (error) {
      toast(`${t("routingFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const applyPreset = useCallback(async (index: number) => {
    try {
      const result = await enqueue("routing", () => applyRoutingPresetNative(index));
      applyNative(result.state);
      toast(t(result.added ? "psa" : "psd"));
    } catch (error) {
      toast(`${t("routingFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const checkRoute = useCallback(async (target: string, kind: NativeRuleKind) => {
    try {
      return await enqueue("route-check", () => checkRouteNative(target, kind));
    } catch (error) {
      toast(`${t("checkFailed")}: ${errorMessage(error)}`);
      return null;
    }
  }, [enqueue, t, toast]);

  const refreshAccount = useCallback(async () => {
    try {
      const snapshot = await enqueue("account", accountDetailsNative);
      applyNative(snapshot);
      accountHydrated.current = snapshot.account?.id || "";
    } catch (error) {
      toast(`${t("accountFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const revokeSession = useCallback(async (id: string) => {
    try {
      const snapshot = await enqueue("session-revoke", () => revokeSessionNative(id));
      applyNative(snapshot);
      toast(t("sessionEnded"));
    } catch (error) {
      toast(`${t("revokeFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const revokeOtherSessions = useCallback(async () => {
    try {
      const snapshot = await enqueue("session-revoke-others", revokeOtherSessionsNative);
      applyNative(snapshot);
      toast(t("othersEnded"));
    } catch (error) {
      toast(`${t("revokeFailed")}: ${errorMessage(error)}`);
    }
  }, [applyNative, enqueue, t, toast]);

  const changePassword = useCallback(async (currentPassword: string, nextPassword: string) => {
    const snapshot = await enqueue("password", () => changePasswordNative(currentPassword, nextPassword));
    applyNative(snapshot);
    accountHydrated.current = "";
    patchRuntime({ sub: undefined, show: false });
    toast(t("pwok"));
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  const syncConfigs = useCallback(async () => {
    patchRuntime({ ref: true });
    try {
      const privateState = await enqueue("config-sync-private", () => refreshLocationsNative(true));
      applyNative(privateState);
      const publicState = await enqueue("config-sync-public", () => refreshLocationsNative(false));
      applyNative(publicState);
      toast(t("synced"));
    } catch (error) {
      toast(`${t("syncFailed")}: ${errorMessage(error)}`);
    } finally {
      patchRuntime({ ref: false });
    }
  }, [applyNative, enqueue, patchRuntime, t, toast]);

  useEffect(() => {
    let mounted = true;
    let unlisten: (() => void) | undefined;
    if (!hasNativeBridge) {
      patchRuntime({
        booting: false,
        nativeError: "Dune's native desktop service is unavailable. Open this UI in the Dune desktop app.",
      });
      return () => { mounted = false; };
    }
    void onNativeState((event) => {
      if (mounted) applyNative(event.state, event.traffic, event.warning);
    }).then((dispose) => {
      if (mounted) unlisten = dispose;
      else dispose();
    }).catch((error) => {
      if (mounted) patchRuntime({ warning: errorMessage(error) });
    });
    void enqueue("bootstrap", bootstrapNative)
      .then((snapshot) => {
        if (!mounted) return;
        applyNative(snapshot);
        accountHydrated.current = snapshot.account?.id || "";
      })
      .catch((error) => {
        if (mounted) patchRuntime({ booting: false, nativeError: errorMessage(error) });
      });
    return () => {
      mounted = false;
      unlisten?.();
    };
  }, [applyNative, enqueue, patchRuntime]);

  useEffect(() => {
    const id = runtime.account?.id || "";
    if (!id) {
      accountHydrated.current = "";
      return;
    }
    if (!runtime.booting && accountHydrated.current !== id) {
      accountHydrated.current = id;
      void refreshAccount();
    }
  }, [runtime.account?.id, runtime.booting, refreshAccount]);

  useEffect(() => {
    try {
      localStorage.setItem("dune-appearance", JSON.stringify({ lang: settings.lang, theme: settings.theme }));
    } catch { /* storage may be unavailable */ }
    const root = document.documentElement;
    root.lang = settings.lang;
    root.dir = settings.lang === "fa" ? "rtl" : "ltr";
    if (settings.theme === "system") root.removeAttribute("data-theme");
    else root.dataset.theme = settings.theme;
  }, [settings.lang, settings.theme]);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const value = useMemo<AppContextValue>(() => ({
    settings, runtime, t, n, fa, locale, city, best, current,
    patchSettings, patchRuntime, navigate, toast, toastMessage, toastVisible,
    continuePublic, signIn, signOut, requestLogin, toggleConnection,
    selectMode, pickServer, testLocations, refreshLocations, saveSettings,
    addRule, removeRule, setRuleRoute, applyPreset, checkRoute, refreshAccount,
    revokeSession, revokeOtherSessions, changePassword, syncConfigs,
  }), [
    settings, runtime, t, n, fa, locale, city, best, current, patchSettings,
    patchRuntime, navigate, toast, toastMessage, toastVisible, continuePublic,
    signIn, signOut, requestLogin, toggleConnection, selectMode, pickServer,
    testLocations, refreshLocations, saveSettings, addRule, removeRule,
    setRuleRoute, applyPreset, checkRoute, refreshAccount, revokeSession,
    revokeOtherSessions, changePassword, syncConfigs,
  ]);

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp() {
  const value = useContext(AppContext);
  if (!value) throw new Error("useApp must be used within AppProvider");
  return value;
}
