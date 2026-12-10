import { useState } from "react";
import type { FormEvent } from "react";
import { EmptyState, Icon, Segmented } from "../components/common";
import { presets } from "../data";
import { useApp } from "../state";
import type { NativeRouteDecision, NativeRuleKind } from "../bridge";
import type { RuleKind, RouteValue } from "../types";

export function RoutingPage() {
  const { settings, runtime, t, n, current, saveSettings, addRule, removeRule, setRuleRoute, applyPreset, checkRoute } = useApp();
  const [draft, setDraft] = useState("");
  const [draftKind, setDraftKind] = useState<RuleKind>("site");
  const [query, setQuery] = useState("");
  const [queryKind, setQueryKind] = useState<NativeRuleKind>("domain");
  const [decision, setDecision] = useState<NativeRouteDecision | null>(null);
  const [checking, setChecking] = useState(false);
  const server = current();
  const vpnCount = settings.rules.filter((rule) => rule.v && rule.enabled).length;
  const directCount = settings.rules.filter((rule) => !rule.v && rule.enabled).length;
  const on = runtime.st === "on";
  const disabled = Boolean(runtime.busy);

  const add = (route: RouteValue) => {
    if (!draft.trim()) return;
    void addRule(draft, draftKind, route).then((added) => {
      if (added) setDraft("");
    });
  };

  const check = (event: FormEvent) => {
    event.preventDefault();
    if (!query.trim() || checking) return;
    setChecking(true);
    setDecision(null);
    void checkRoute(query.trim(), queryKind).then((result) => {
      setDecision(result);
    }).finally(() => setChecking(false));
  };

  return (
    <>
      <h1>{t("rt")}</h1><span className="mu">{t("routD")}</span>
      <div className={`flow ${on ? "live" : ""}`}>
        <div className="fr">
          <span className="nd"><Icon name="ss" /></span>
          <div className="ln v">
            <span className="lb">{t("viav")} <b className="num">{n(vpnCount)}</b>{settings.def ? ` + ${t("rest")}` : ""}{on ? "" : ` (${t("off")})`}</span>
            {[0, 1, 2].map((index) => <i key={index} style={{ animationDelay: `${index * 0.8}s` }} />)}
          </div>
          <span className="nd">{server?.cc || "—"}</span>
        </div>
        <div className="fr">
          <span className="nd"><Icon name="ss" /></span>
          <div className="ln d">
            <span className="lb">{t("direct")} <b className="num">{n(directCount)}</b>{settings.def ? "" : ` + ${t("rest")}`}</span>
            {[0, 1, 2].map((index) => <i key={index} style={{ animationDelay: `${index * 0.8}s` }} />)}
          </div>
          <span className="nd"><Icon name="loc" /></span>
        </div>
      </div>
      <h2>{t("pres")}</h2>
      <div className="chips pre" style={{ margin: "0 0 18px" }}>
        {presets.map((label, index) => <button type="button" className="chip" disabled={disabled} data-a="ps" data-v={index} key={label} onClick={() => void applyPreset(index)}>+ {t(label)}</button>)}
      </div>
      <div className="pn">
        <div className="row rule-form" style={{ display: "block" }}>
          <label htmlFor="rn">{t("newRule")}</label>
          <input id="rn" dir="ltr" placeholder={t("rph")} value={draft} disabled={disabled} onChange={(event) => setDraft(event.target.value)} />
          <div className="rule-actions">
            <label htmlFor="rule-kind">{t("ruleType")}</label>
            <select id="rule-kind" value={draftKind} disabled={disabled} onChange={(event) => setDraftKind(event.target.value as RuleKind)}>
              <option value="site">{t("site")}</option><option value="app">{t("app")}</option><option value="ip">{t("ip")}</option>
            </select>
            <button type="button" className="btn" disabled={disabled || !draft.trim()} data-a="addr" data-v="1" onClick={() => add(1)}>+ VPN</button>
            <button type="button" className="btn" disabled={disabled || !draft.trim()} data-a="addr" data-v="0" onClick={() => add(0)}>+ {t("direct")}</button>
          </div>
        </div>
      </div>
      <h2>{t("rules")}</h2>
      <div className="pn">
        <div className="row">
          <div><b>{t("rest")}</b><small>{t("restD")}</small></div>
          <Segmented label={t("defaultRoute")} disabled={disabled} action="def" options={[{ value: 1, label: "VPN" }, { value: 0, label: t("direct") }]} value={settings.def} onSelect={(value) => {
            const def = Number(value) as RouteValue;
            void saveSettings({ defaultActionProxy: Boolean(def) }, { def });
          }} />
        </div>
        {settings.rules.length ? settings.rules.map((rule) => (
          <div className={`row ${runtime.out === rule.id ? "pending" : ""}`} key={rule.id} aria-busy={runtime.out === rule.id}>
            <span className="cc">{t(rule.k)}</span><b className="lk" dir="ltr" style={{ flex: 1 }}>{rule.n}</b>
            {!rule.enabled && <small>{t("disabled")}</small>}
            <div className="seg sm" role="group" aria-label={`${t("routeFor")} ${rule.n}`}>
              <button type="button" className={rule.v ? "on" : ""} aria-pressed={Boolean(rule.v)} disabled={disabled} data-a="rset" data-v={`${rule.id}:1`} onClick={() => void setRuleRoute(rule.id, 1)}>VPN</button>
              <button type="button" className={`d ${rule.v ? "" : "on"}`} aria-pressed={!rule.v} disabled={disabled} data-a="rset" data-v={`${rule.id}:0`} onClick={() => void setRuleRoute(rule.id, 0)}>{t("direct")}</button>
            </div>
            <button type="button" className="x" disabled={disabled} data-a="delr" data-v={rule.id} aria-label={`${t("rm")} ${rule.n}`} onClick={() => void removeRule(rule.id)}><Icon name="x" /></button>
          </div>
        )) : <EmptyState>{t("none")}</EmptyState>}
      </div>
      <h2>{t("chk")}</h2>
      <form className="pn" onSubmit={check}><div className="row check-form" style={{ display: "block" }}>
        <label htmlFor="tq">{t("chkp")}</label>
        <input id="tq" dir="ltr" placeholder={t("chkp")} value={query} disabled={checking} onChange={(event) => { setQuery(event.target.value); setDecision(null); }} />
        <div className="rule-actions">
          <label htmlFor="query-kind">{t("ruleType")}</label>
          <select id="query-kind" value={queryKind} disabled={checking} onChange={(event) => { setQueryKind(event.target.value as NativeRuleKind); setDecision(null); }}>
            <option value="domain">{t("site")}</option><option value="application">{t("app")}</option><option value="ip_cidr">{t("ip")}</option>
          </select>
          <button type="submit" className="btn" disabled={checking || !query.trim()} aria-busy={checking}>{t("check")}</button>
        </div>
        <div className={decision ? `rs ${decision.action === "proxy" ? "v" : "d"}` : ""} role="status">
          {decision && `${decision.action === "proxy" ? t("viav") : t("direct")} (${decision.matchedRule ? settings.rules.find((rule) => rule.id === decision.matchedRule)?.n || t("matchedRule") : t("rest")})`}
        </div>
      </div></form>
      {settings.tun === "sys" && settings.rules.some((rule) => rule.k === "app") && <small>{t("tunN")}</small>}
    </>
  );
}
