import { useEffect, useState } from "react";
import { EmptyState, Icon, Segmented, formatData, formatMinutes, graphPoints } from "../components/common";
import { useApp } from "../state";
import { elapsedSeconds, formatPing } from "../utils";

export function HomePage() {
  const { settings, runtime, t, n, current, city, toggleConnection, selectMode } = useApp();
  const [, setClock] = useState(0);
  const server = current();
  const on = runtime.st === "on";
  const connecting = runtime.st === "ing";
  const pendingLabel = runtime.connection.state === "disconnecting"
    ? t("disconnecting")
    : runtime.connection.state === "switching_server" ? t("switching") : t("connecting");
  const maximum = Math.max(1, ...runtime.dn, ...runtime.upl);
  const elapsed = elapsedSeconds(runtime.connection);
  const elapsedText = n([
    Math.floor(elapsed / 3600),
    Math.floor(elapsed / 60) % 60,
    elapsed % 60,
  ].map((value) => String(value).padStart(2, "0")).join(":"));
  const cycleUsage = runtime.account?.cycleUsage;
  const cycleTotal = runtime.account?.cycleTotalBytes ?? null;
  const quota = runtime.account?.quotaBytes ?? null;
  const quotaText = quota ? formatData(quota, n).replace(/\.0 GB$/, " GB") : null;
  const cycleDownloadPercent = quota && cycleUsage ? Math.min(100, cycleUsage.downloaded / quota * 100) : 0;
  const cycleUploadPercent = quota && cycleUsage ? Math.min(100 - cycleDownloadPercent, cycleUsage.uploaded / quota * 100) : 0;
  const daysLeft = runtime.account?.expiresAt
    ? Math.max(0, Math.ceil((Date.parse(runtime.account.expiresAt) - Date.now()) / 86_400_000))
    : null;

  useEffect(() => {
    if (!runtime.connection.connectedSince || runtime.st === "off") return;
    const timer = window.setInterval(() => setClock((value) => value + 1), 1000);
    return () => window.clearInterval(timer);
  }, [runtime.st, runtime.connection.connectedSince]);

  return (
    <>
      <h1>{t("home")}</h1>
      <div className="grid">
        <div className={`field ${on ? "on" : ""} ${runtime.res}`}>
          <span className={`chip ${on ? "on" : ""} ${runtime.res === "fail" ? "er" : ""}`} id="connection-status" role="status">
            {runtime.res === "fail" ? t("failed") : on ? t("connected") : connecting ? pendingLabel : t("off")}
          </span>
          <button
            type="button"
            className={`pw ${on ? "on" : connecting ? "ing" : ""} ${runtime.res}`}
            data-a="conn"
            aria-label={connecting ? pendingLabel : on ? t("disc") : t("connect")}
            aria-describedby="connection-status"
            aria-busy={connecting}
            disabled={Boolean(runtime.busy) || connecting || !server}
            onClick={() => void toggleConnection()}
          >
            <span className="r" /><span className="r" style={{ animationDelay: "1.3s" }} />
            {runtime.res === "fail" ? <Icon name="x" className="draw" /> : on ? <Icon name="ok" /> : <Icon name="home" />}
          </button>
          <div className="num big" id="tm" dir="ltr" aria-label={t("elapsed")}>{elapsedText}</div>
          {server ? (
            <div className="srv">
              <span className="cc">{server.cc}</span>
              <div><b>{city(server)}</b><small>{t("ping")} <span className="num" id="pg">{formatPing(server.p, n)}</span></small></div>
            </div>
          ) : <EmptyState>{t("noServers")}</EmptyState>}
          <Segmented
            action="mode"
            label={t("selectionMode")}
            disabled={Boolean(runtime.busy) || !runtime.servers.length}
            options={[{ value: "auto", label: t("auto") }, { value: "manual", label: t("manual") }]}
            value={settings.mode}
            onSelect={(mode) => void selectMode(mode as "auto" | "manual")}
          />
          <small>
            {runtime.res === "fail" ? runtime.connection.failure?.message || t("failD") : settings.mode === "auto" ? (
              <>{t("autoD")}{on && runtime.nx !== null && <><br />{t("next")} <span className="num" id="nx">{formatMinutes(runtime.nx, n)}</span></>}</>
            ) : t("manD")}
          </small>
        </div>
        <div className="side2">
          <section>
            <h2>{t("live")}</h2>
            <div className="two">
              <div><small>{t("down")}</small><div><span className="num big" id="dv">{n(runtime.dv.toFixed(1))}</span> <small>MB/s</small></div></div>
              <div><small>{t("up")}</small><div><span className="num big" id="uv">{n(runtime.uv.toFixed(1))}</span> <small>MB/s</small></div></div>
            </div>
            {runtime.dn.length || runtime.upl.length ? (
              <svg className="spk" viewBox="0 0 240 64" preserveAspectRatio="none" role="img" aria-label={t("trafficGraph")}>
                <polyline id="sd" points={graphPoints(runtime.dn, maximum)} />
                <polyline id="su" points={graphPoints(runtime.upl, maximum)} />
              </svg>
            ) : <EmptyState>{on ? t("waitingTraffic") : t("trafficOffline")}</EmptyState>}
            {on && runtime.sd + runtime.su > 0 && <small>{t("sessionTotal")}: {formatData(runtime.sd + runtime.su, n)}</small>}
          </section>
          {settings.user && <section>
            <h2>{t("cycle")}</h2>
            {cycleTotal !== null ? (
              <>
                <div className="big"><span className="num" id="pt">{formatData(cycleTotal, n)}</span> <small>{quotaText ? <>{t("of")} {quotaText}</> : t("unlimited")}</small></div>
                {quota && <div className="track" role="progressbar" aria-label={t("cycle")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.min(100, Math.round(cycleTotal / quota * 100))}>
                  <i style={{ width: `${cycleUsage ? cycleDownloadPercent : Math.min(100, cycleTotal / quota * 100)}%`, background: "var(--ac)" }} />
                  {cycleUsage && <i style={{ width: `${cycleUploadPercent}%`, background: "var(--up)" }} />}
                </div>}
                {cycleUsage && <div className="two">
                  <small><span className="dot" style={{ background: "var(--ac)" }} />{t("down")} <b className="num">{formatData(cycleUsage.downloaded, n)}</b></small>
                  <small><span className="dot" style={{ background: "var(--up)" }} />{t("up")} <b className="num">{formatData(cycleUsage.uploaded, n)}</b></small>
                </div>}
              </>
            ) : <EmptyState>{t("cycleUnavailable")}</EmptyState>}
            <small style={{ display: "block", marginTop: 10 }}>{daysLeft === null ? t("expiryUnavailable") : `${n(daysLeft)} ${t("left")}`}</small>
          </section>}
        </div>
      </div>
    </>
  );
}
