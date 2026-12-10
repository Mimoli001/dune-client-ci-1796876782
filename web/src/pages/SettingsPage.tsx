import { Segmented, ToggleRow } from "../components/common";
import { useApp } from "../state";
import type { NativeProtocol } from "../bridge";
import type { Language, Theme } from "../types";

const protocolOptions: { value: NativeProtocol; label: string }[] = [
  { value: "auto", label: "Auto" },
  { value: "vless", label: "VLESS" },
  { value: "vmess", label: "VMess" },
  { value: "trojan", label: "Trojan" },
  { value: "shadowsocks", label: "Shadowsocks" },
];

export function SettingsPage() {
  const { settings, t, n, saveSettings, runtime } = useApp();
  const disabled = Boolean(runtime.busy);
  const protocols = protocolOptions.some((protocol) => protocol.value === settings.proto)
    ? protocolOptions
    : [...protocolOptions, { value: settings.proto, label: settings.proto }];
  const rotationValues = [5, 15, 30, 60].includes(settings.rot) ? [5, 15, 30, 60] : [...[5, 15, 30, 60], settings.rot].sort((a, b) => a - b);
  return (
    <>
      <h1>{t("set")}</h1>
      <h2>{t("gen")}</h2>
      <div className="pn">
        <div className="row"><b>{t("theme")}</b><Segmented label={t("theme")} disabled={disabled} action="theme" options={[{ value: "light", label: t("light") }, { value: "dark", label: t("dark") }, { value: "system", label: t("sys") }]} value={settings.theme} onSelect={(theme) => void saveSettings({ theme: theme as Theme }, { theme: theme as Theme })} /></div>
        <div className="row"><div><b>{t("lang")}</b><small>{t("acc")}</small></div><Segmented label={t("lang")} disabled={disabled} action="lang" options={[{ value: "en", label: "English" }, { value: "fa", label: "فارسی" }]} value={settings.lang} onSelect={(lang) => {
          const language = lang as Language;
          void saveSettings({ language: language === "fa" ? "persian" : "english" }, { lang: language });
        }} /></div>
      </div>
      <h2>{t("net")}</h2>
      <div className="pn">
        <div className="row"><b>{t("rot")}</b><Segmented label={t("rot")} disabled={disabled} action="rot" options={rotationValues.map((value) => ({ value, label: n(value) }))} value={settings.rot} onSelect={(rotation) => {
          const rot = Number(rotation);
          void saveSettings({ rotationMinutes: rot }, { rot });
        }} /></div>
        <div className="row"><label className="inline-label" htmlFor="protocol">{t("proto")}</label><select id="protocol" aria-label={t("proto")} disabled={disabled} data-a="proto" className="proto-select" value={settings.proto} onChange={(event) => {
          const proto = event.target.value as NativeProtocol;
          void saveSettings({ preferredProtocol: proto }, { proto });
        }}>{protocols.map((protocol) => <option key={protocol.value} value={protocol.value}>{protocol.label}</option>)}</select></div>
        <div className="row"><b>{t("mode")}</b><Segmented label={t("mode")} disabled={disabled} action="tun" options={[{ value: "tun", label: t("tun") }, { value: "sys", label: t("sysp") }]} value={settings.tun} onSelect={(tun) => {
          const routing = tun as "tun" | "sys";
          void saveSettings({ routingMode: routing === "sys" ? "system_proxy" : "tun" }, { tun: routing });
        }} /></div>
      </div>
      <h2>{t("saf")}</h2>
      <div className="pn">
        <ToggleRow disabled={disabled} setting="kill" label={t("kill")} description={t("killD")} value={Boolean(settings.kill)} onChange={() => {
          const kill = settings.kill ? 0 as const : 1 as const;
          void saveSettings({ killSwitch: Boolean(kill) }, { kill });
        }} />
        <ToggleRow disabled={disabled} setting="lan" label={t("lan")} description={t("lanD")} value={Boolean(settings.lan)} onChange={() => {
          const lan = settings.lan ? 0 as const : 1 as const;
          void saveSettings({ bypassLan: Boolean(lan) }, { lan });
        }} />
        {runtime.startOnLoginSupported && <ToggleRow disabled={disabled} setting="boot" label={t("boot")} description="" value={Boolean(settings.boot)} onChange={() => {
          const boot = settings.boot ? 0 as const : 1 as const;
          void saveSettings({ startOnLogin: Boolean(boot) }, { boot });
        }} />}
      </div>
    </>
  );
}
