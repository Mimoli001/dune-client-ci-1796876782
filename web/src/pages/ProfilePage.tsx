import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { EmptyState, Icon, formatData } from "../components/common";
import { cssVariables } from "../components/common";
import { errorMessage } from "../bridge";
import { useApp } from "../state";
import { maskSubscription, subscriptionHost } from "../utils";

function Accordion({ id, index, icon, title, subtitle, children }: {
  id: string;
  index: number;
  icon: string;
  title: string;
  subtitle: string;
  children: ReactNode;
}) {
  const { runtime, patchRuntime } = useApp();
  const open = runtime.op === id;
  return (
    <div className={`ac ${open ? "open" : ""}`} id={`ac${id}`} style={cssVariables({ "--i": index })}>
      <button type="button" className="ah" data-a="ac" data-v={id} aria-expanded={open} aria-controls={`${id}-content`} onClick={() => patchRuntime({ op: open ? "" : id }, true)}>
        <span className="ai"><Icon name={icon} /></span><div><b>{title}</b><small>{subtitle}</small></div><Icon name="cv" className="ch" />
      </button>
      <div className="ab" id={`${id}-content`}><div><div className="bd">{children}</div></div></div>
    </div>
  );
}

export function ProfilePage() {
  const { settings, runtime, t, n, locale, patchRuntime, toast, signOut, refreshAccount, revokeSession, revokeOtherSessions, changePassword, syncConfigs } = useApp();
  const [passwords, setPasswords] = useState({ current: "", next: "", confirmation: "" });
  const [passwordError, setPasswordError] = useState("");
  const [passwordPending, setPasswordPending] = useState(false);
  const account = runtime.account;
  const name = account?.displayName || settings.user;
  const plan = account?.planName || settings.plan;
  const subscriptionUrl = runtime.sub || "";
  const link = subscriptionUrl && !runtime.show ? maskSubscription(subscriptionUrl) : subscriptionUrl;
  const used = account?.cycleTotalBytes ?? null;
  const quota = account?.quotaBytes ?? null;
  const percentage = quota && used !== null ? Math.min(100, used / quota * 100) : 0;
  const daysLeft = account?.expiresAt
    ? Math.max(0, Math.ceil((Date.parse(account.expiresAt) - Date.now()) / 86_400_000))
    : null;
  const otherSessions = runtime.devs.filter((session) => !session.current);
  const relativeTime = (iso: string) => {
    const minutes = Math.round((Date.now() - Date.parse(iso)) / 60_000);
    if (!Number.isFinite(minutes)) return new Date(iso).toLocaleString(locale);
    const format = new Intl.RelativeTimeFormat(locale, { numeric: "auto" });
    if (Math.abs(minutes) >= 1440) return format.format(-Math.round(minutes / 1440), "day");
    if (Math.abs(minutes) >= 60) return format.format(-Math.round(minutes / 60), "hour");
    return format.format(-Math.max(1, minutes), "minute");
  };
  const cycleDownloadPercent = quota && account?.cycleUsage ? Math.min(100, account.cycleUsage.downloaded / quota * 100) : 0;
  const cycleUploadPercent = quota && account?.cycleUsage ? Math.min(100 - cycleDownloadPercent, account.cycleUsage.uploaded / quota * 100) : 0;
  const accountStatus = account?.expiresAt && Date.parse(account.expiresAt) <= Date.now()
    ? t("expired")
    : quota !== null && used !== null && used >= quota ? t("exhausted") : t("active");
  const strength = Number(passwords.next.length >= 12)
    + Number(/[a-z]/.test(passwords.next) && /[A-Z]/.test(passwords.next))
    + Number(/\d/.test(passwords.next))
    + Number(/[^\w\s]/.test(passwords.next));

  const copy = async () => {
    if (!subscriptionUrl) return;
    try {
      await navigator.clipboard.writeText(subscriptionUrl);
      toast(t("copied"));
    } catch (error) {
      toast(`${t("copyFailed")}: ${errorMessage(error)}`);
    }
  };

  const submitPassword = (event: FormEvent) => {
    event.preventDefault();
    const error = !passwords.current ? "e1"
      : passwords.next.length < 12 ? "e2"
        : passwords.next !== passwords.confirmation ? "e3"
          : passwords.next === passwords.current ? "e4" : "";
    if (error) {
      setPasswordError(t(error));
      return;
    }
    setPasswordError("");
    setPasswordPending(true);
    void changePassword(passwords.current, passwords.next).then(() => {
      setPasswords({ current: "", next: "", confirmation: "" });
    }).catch((reason) => {
      setPasswordError(errorMessage(reason));
    }).finally(() => setPasswordPending(false));
  };

  return (
    <>
      <h1>{t("prof")}</h1>
      <div className="pbn">
        <div className="rg">
          <svg viewBox="0 0 104 104" aria-hidden="true"><circle className="bg" cx="52" cy="52" r="46" /><circle className="fg" cx="52" cy="52" r="46" style={{ strokeDashoffset: 289 * (1 - percentage / 100) }} /></svg>
          <div className="av">{(name[0] || "D").toUpperCase()}</div>
        </div>
        <h2 dir="ltr" style={{ fontSize: 24, margin: "8px 0 0" }}>{name}</h2>
        <div className="chs"><span className="chip on">{plan}</span><span className="chip">{accountStatus}</span></div>
        <small>{t("since")} {account?.memberSince ? new Date(account.memberSince).toLocaleDateString(locale, { month: "long", year: "numeric" }) : "—"}</small>
        <div className="pst">
          <div><b className="num">{quota === null ? t("unlimited") : used === null ? "—" : formatData(Math.max(0, quota - used), n)}</b><small>{t("quota")}</small></div>
          <div><b className="num">{daysLeft === null ? "—" : n(daysLeft)}</b><small>{t("days")}</small></div>
          <div><b className="num">{n(runtime.devs.length)}</b><small>{t("sess")}</small></div>
        </div>
      </div>
      {runtime.remoteError && <p className="notice er" role="alert">{runtime.remoteError}</p>}
      <Accordion id="plan" index={0} icon="pl" title={t("plan")} subtitle={`${plan}, ${daysLeft === null ? "—" : `${n(daysLeft)} ${t("left")}`}`}>
        <div className="two" style={{ paddingTop: 14 }}><div><small>{t("cycle")}</small><div className="num big">{used === null ? "—" : formatData(used, n)}</div></div><div><small>{t("exp")}</small><div className="num big">{daysLeft === null ? (account?.expiresAt ? new Date(account.expiresAt).toLocaleDateString(locale) : "—") : <>{n(daysLeft)} <small>{t("days")}</small></>}</div></div></div>
        {quota && used !== null && <div className="track" style={{ margin: "14px 0 12px" }} role="progressbar" aria-label={t("cycle")} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(percentage)}>{account?.cycleUsage ? <><i style={{ width: `${cycleDownloadPercent}%`, background: "var(--ac)" }} /><i style={{ width: `${cycleUploadPercent}%`, background: "var(--up)" }} /></> : <i style={{ width: `${percentage}%`, background: "var(--ac)" }} />}</div>}
        {used === null && <EmptyState>{t("cycleUnavailable")}</EmptyState>}
      </Accordion>
      <Accordion id="ses" index={1} icon="ss" title={t("sess")} subtitle={n(runtime.devs.length)}>
        {runtime.devs.length ? runtime.devs.map((session) => (
          <div className="row" key={session.id}>
            <div><b>{session.name}</b><small>{session.current ? t("here") : relativeTime(session.lastActive)}</small></div>
            {session.current ? <span className="chip on">{t("now")}</span> : <button type="button" className="btn" disabled={Boolean(runtime.busy)} data-a="revoke" data-v={session.id} onClick={() => void revokeSession(session.id)}>{t("rev")}</button>}
          </div>
        )) : <EmptyState>{runtime.remoteError ? t("sessionsUnavailable") : t("noSessions")}</EmptyState>}
        <div className="row" style={{ gap: 8, justifyContent: "flex-start" }}>
          <button type="button" className="btn" disabled={Boolean(runtime.busy)} onClick={() => void refreshAccount()}>{t("refreshAccount")}</button>
          {otherSessions.length > 0 && <button type="button" className="btn" disabled={Boolean(runtime.busy)} data-a="revall" onClick={() => void revokeOtherSessions()}>{t("endall")}</button>}
        </div>
      </Accordion>
      <Accordion id="sub" index={2} icon="lnk" title={t("sublink")} subtitle={subscriptionHost(subscriptionUrl) || "—"}>
        {subscriptionUrl ? <>
          <span className="lk" style={{ padding: "14px 0 10px" }}>{link}</span>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className="btn" data-a="copy" onClick={() => void copy()}>{t("copy")}</button>
            <button type="button" className="btn" data-a="show" aria-pressed={runtime.show} onClick={() => patchRuntime({ show: !runtime.show })}>{runtime.show ? t("hide") : t("show")}</button>
          </div>
        </> : <><EmptyState>{t("subscriptionUnavailable")}</EmptyState><button type="button" className="btn" disabled={Boolean(runtime.busy)} onClick={() => void refreshAccount()}>{t("refreshAccount")}</button></>}
      </Accordion>
      <Accordion id="sec" index={3} icon="sh" title={t("sec")} subtitle={t("cpw")}>
        <form className="row" style={{ display: "block" }} onSubmit={submitPassword}>
          <b>{t("cpw")}</b>
          <label htmlFor="p0">{t("curp")}</label><input id="p0" type="password" autoComplete="current-password" disabled={passwordPending} value={passwords.current} onChange={(event) => setPasswords({ ...passwords, current: event.target.value })} />
          <label htmlFor="p1">{t("newp")}</label><input id="p1" type="password" autoComplete="new-password" disabled={passwordPending} value={passwords.next} onChange={(event) => setPasswords({ ...passwords, next: event.target.value })} />
          <div className="meter" aria-hidden="true"><i id="pm" style={{ width: passwords.next ? `${Math.max(1, strength) * 25}%` : "0", background: strength < 2 ? "var(--er)" : strength < 4 ? "var(--ac)" : "var(--up)" }} /></div>
          <small id="ph">{passwords.next ? t(`pw${strength < 2 ? 0 : strength < 4 ? 1 : 2}`) : ""}</small>
          <label htmlFor="p2">{t("conp")}</label><input id="p2" type="password" autoComplete="new-password" disabled={passwordPending} value={passwords.confirmation} onChange={(event) => setPasswords({ ...passwords, confirmation: event.target.value })} />
          <small id="pe" className="er" role="alert">{passwordError}</small>
          <button type="submit" className="btn pri" data-a="pw" disabled={passwordPending || Boolean(runtime.busy)} aria-busy={passwordPending} style={{ marginTop: 14 }}>{t("cpw")}</button>
        </form>
      </Accordion>
      <Accordion id="log" index={4} icon="hs" title={t("logh")} subtitle={runtime.log[0]?.serverName || "—"}>
        {runtime.log.length ? runtime.log.map((log) => {
          const ended = log.endedAt ? Date.parse(log.endedAt) : Date.now();
          const minutes = Math.max(0, Math.round((ended - Date.parse(log.startedAt)) / 60_000));
          return <div className="row" key={log.id}><div><b>{log.serverName}</b><small>{new Date(log.startedAt).toLocaleString(locale)}</small><small className="num">{log.successful ? `${n(minutes)} ${t("min")}, ${formatData(log.downloaded + log.uploaded, n)}` : t("failed")}</small></div><span className="dot" style={{ background: `var(${log.successful ? "--ac" : "--er"})`, margin: 0 }} /></div>;
        }) : <EmptyState>{t("noLogs")}</EmptyState>}
      </Accordion>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 6 }}>
        <button type="button" className="btn" disabled={Boolean(runtime.busy)} aria-busy={runtime.ref} data-a="resync" onClick={() => void syncConfigs()}>{t("sync")}</button>
        <button type="button" className="btn" disabled={Boolean(runtime.busy)} data-a="out" onClick={() => void signOut()}>{t("out")}</button>
      </div>
    </>
  );
}
