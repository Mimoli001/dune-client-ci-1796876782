import { CountUpGb, EmptyState, Segmented, cssVariables, formatData } from "../components/common";
import { useApp } from "../state";

export function UsagePage() {
  const { runtime, t, n, locale, patchRuntime } = useApp();
  const values = runtime.usage.slice(-runtime.rng);
  const maximum = Math.max(0, ...values.map((value) => value.downloaded + value.uploaded));
  const downloaded = values.reduce((total, value) => total + value.downloaded, 0);
  const uploaded = values.reduce((total, value) => total + value.uploaded, 0);
  return (
    <>
      <h1>{t("usage")}</h1>
      <p className="mu">{t("deviceUsage")}</p>
      <div className="stats">
        <div><small>{t("down")}</small><CountUpGb value={downloaded / 1_000_000_000} /></div>
        <div><small>{t("up")}</small><CountUpGb value={uploaded / 1_000_000_000} /></div>
        <div><small>{t("total")}</small><CountUpGb value={(downloaded + uploaded) / 1_000_000_000} /></div>
      </div>
      <div className="bar2">
        <Segmented label={t("usageRange")} action="rng" options={[{ value: 7, label: t("d7") }, { value: 30, label: t("d30") }]} value={runtime.rng} onSelect={(value) => patchRuntime({ rng: Number(value) as 7 | 30 })} />
        <small><span className="dot" style={{ background: "var(--ac)" }} />{t("down")} <span className="dot" style={{ background: "var(--up)", marginInlineStart: 10 }} />{t("up")}</small>
      </div>
      {maximum > 0 ? <>
        <div className="chart" role="img" aria-label={t("usageChart")}>
          {values.map((value, index) => {
            const total = value.downloaded + value.uploaded;
            const day = new Date(`${value.day}T00:00:00Z`).toLocaleDateString(locale, { month: "short", day: "numeric", timeZone: "UTC" });
            return (
              <div title={`${day}: ${formatData(value.downloaded, n)} / ${formatData(value.uploaded, n)}`} key={value.day}>
                <div className="st" style={cssVariables({ height: `${total / maximum * 100}%`, "--i": index })}>
                  <i style={{ flex: value.uploaded }} /><i style={{ flex: value.downloaded }} />
                </div>
              </div>
            );
          })}
        </div>
        {runtime.rng === 7 && <div className="xl">{values.map((value) => <small key={value.day}>{new Date(`${value.day}T00:00:00Z`).toLocaleDateString(locale, { weekday: "short", timeZone: "UTC" })}</small>)}</div>}
      </> : <EmptyState>{t("noUsage")}</EmptyState>}
    </>
  );
}
