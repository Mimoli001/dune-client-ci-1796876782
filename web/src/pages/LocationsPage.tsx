import { useState } from "react";
import { EmptyState, Icon, SignalBars } from "../components/common";
import { useApp } from "../state";
import { formatPing } from "../utils";

export function LocationsPage() {
  const [showDnsHelp, setShowDnsHelp] = useState(false);
  const {
    settings, runtime, t, n, city, best, patchRuntime, requestLogin,
    selectMode, pickServer, testLocations, refreshLocations,
  } = useApp();
  const visible = runtime.servers.filter((server) => server.pv === (runtime.lt === "pv" ? 1 : 0));
  const automatic = best();
  const changeTab = (tab: "pub" | "pv") => {
    if (tab === "pv" && !settings.user) {
      patchRuntime({ lt: "pv" });
      requestLogin();
    } else {
      patchRuntime({ lt: tab });
    }
  };
  return (
    <>
      <h1>{t("loc")}</h1>
      <div className="tabs2" role="tablist" aria-label={t("configType")}>
        {([["pub", t("pubc")], ["pv", t("pvc")]] as const).map(([tab, label]) => (
          <button
            type="button"
            role="tab"
            aria-selected={runtime.lt === tab}
            aria-controls="location-list"
            key={tab}
            className={runtime.lt === tab ? "on" : ""}
            data-a="lt"
            data-v={tab}
            onClick={() => changeTab(tab)}
          >
            {tab === "pv" && <Icon name="lock" />}{label}<small className="num">{n(runtime.servers.filter((server) => server.pv === (tab === "pv" ? 1 : 0)).length)}</small>
          </button>
        ))}
      </div>
      {runtime.lt === "pv" && visible.some((server) => server.protocol.includes("MasterDnsVPN")) && <div className="bar2">
        <button type="button" className="btn" aria-label={t("dnsHelpLabel")} aria-expanded={showDnsHelp} onClick={() => setShowDnsHelp((visibleHelp) => !visibleHelp)}>?</button>
        {showDnsHelp ? <small role="note">{t("dnsHelp")}</small> : <small>MasterDnsVPN</small>}
      </div>}
      <div className="bar2">
        <small>{n(visible.length)} {t("cfgs")}</small>
        <div style={{ display: "flex", gap: 8 }}>
          <button type="button" className={`btn ${runtime.ref ? "busy" : ""}`} data-a="refresh" disabled={Boolean(runtime.busy)} aria-busy={runtime.ref} onClick={() => void refreshLocations()}><Icon name="rf" />{t("upd")}</button>
          <button type="button" className={`btn ${runtime.test ? "busy" : ""}`} data-a="test" disabled={Boolean(runtime.busy) || !visible.length} aria-busy={runtime.test} onClick={() => void testLocations()}><Icon name="rf" />{t("test")}</button>
        </div>
      </div>
      {runtime.syncError && <p className="notice er" role="alert">{runtime.syncError}</p>}
      <div id="location-list" role="tabpanel">
        <button type="button" className={`srow ${settings.mode === "auto" ? "sel" : ""}`} data-a="mode" data-v="auto" disabled={Boolean(runtime.busy) || !automatic} onClick={() => void selectMode("auto")}>
          <span className="cc">{t("auto")}</span><div><b>{t("best")}</b><small>{automatic ? city(automatic) : t("noServers")}</small></div>
        </button>
        {visible.length ? visible.map((server) => {
          const selected = settings.mode === "manual" && settings.selectedUuid === server.uuid;
          return (
            <button
              type="button"
              id={`r${server.id}`}
              key={server.uuid}
              className={`srow ${selected ? "sel" : ""}`}
              data-a="pick"
              data-v={server.uuid}
              aria-pressed={selected}
              disabled={Boolean(runtime.busy)}
              onClick={() => void pickServer(server.uuid)}
            >
              <span className="cc">{server.cc}</span>
              <div><b>{city(server)}</b><small>{server.provider} · {server.protocol}</small></div>
              {server.l === null ? <small className="load-unknown">{t("load")}: —</small> : <span className="ld" role="img" aria-label={`${t("load")}: ${server.l}%`}><i style={{ width: `${server.l}%` }} /></span>}
              <SignalBars ping={server.p} label={`${t("ping")} ${city(server)}`} />
              <span className="num pp" style={{ minWidth: 58, textAlign: "end" }}>{formatPing(server.p, n)}</span>
            </button>
          );
        }) : <EmptyState>{runtime.lt === "pv" ? t("noPrivate") : t("noPublic")}</EmptyState>}
      </div>
    </>
  );
}
