import { useState } from "react";
import type { FormEvent } from "react";
import { Logo, Segmented } from "../components/common";
import { errorMessage } from "../bridge";
import { useApp } from "../state";
import type { Language } from "../types";

export function LoginPage() {
  const { t, settings, runtime, patchRuntime, saveSettings, continuePublic, signIn } = useApp();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const run = async (action: () => Promise<void>) => {
    if (pending) return;
    setPending(true);
    setError("");
    try {
      await action();
    } catch (reason) {
      setError(errorMessage(reason));
    } finally {
      setPending(false);
    }
  };
  const submit = (event: FormEvent) => {
    event.preventDefault();
    void run(() => signIn(username, password));
  };
  return (
    <div className="lgn">
      <div className="side"><span className="mk"><Logo /></span><p>{t("welcome")}</p></div>
      <form className="fm" id="lf" onSubmit={submit} aria-busy={pending}>
        <h1>{t("signin")}</h1>
        <span className="mu">{t("sub")}</span>
        <label htmlFor="login-username">{t("user")}</label><input id="login-username" name="username" autoComplete="username" required disabled={pending} value={username} onChange={(event) => setUsername(event.target.value)} />
        <label htmlFor="login-password">{t("pass")}</label><input id="login-password" name="password" type="password" autoComplete="current-password" required disabled={pending} value={password} onChange={(event) => setPassword(event.target.value)} />
        <button className="btn pri" type="submit" disabled={pending}>{pending ? t("signingIn") : t("signin")}</button>
        <button className="btn" type="button" data-a="skip" disabled={pending} style={{ width: "100%", marginTop: 10 }} onClick={() => void run(continuePublic)}>{t("skip")}</button>
        {settings.guest && runtime.lg && <button className="btn" type="button" disabled={pending} style={{ width: "100%", marginTop: 10 }} onClick={() => patchRuntime({ lg: false, back: undefined })}>{t("cancel")}</button>}
        {(error || runtime.nativeError) && <small className="er" role="alert">{error || runtime.nativeError}</small>}
        <div style={{ marginTop: 22 }}>
          <Segmented
            action="lang"
            label={t("lang")}
            disabled={pending || Boolean(runtime.busy)}
            options={[{ value: "en", label: "English" }, { value: "fa", label: "فارسی" }]}
            value={settings.lang}
            onSelect={(language) => {
              const lang = language as Language;
              void saveSettings({ language: lang === "fa" ? "persian" : "english" }, { lang });
            }}
          />
        </div>
      </form>
    </div>
  );
}

export function SyncPage() {
  const { t } = useApp();
  return (
    <div className="lgn sy">
      <div className="pn" role="status" aria-live="polite">
        <h2>{t("loading")}</h2>
        <p className="mu">{t("syncHonest")}</p>
        <div className="track indeterminate" aria-hidden="true"><i className="fill" /></div>
      </div>
    </div>
  );
}

export function BootstrapPage() {
  const { t } = useApp();
  return <div className="lgn sy"><div className="pn" role="status"><h2>{t("bootstrap")}</h2><div className="track indeterminate" aria-hidden="true"><i className="fill" /></div></div></div>;
}
