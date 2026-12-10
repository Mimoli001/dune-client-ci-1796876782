import { Gate, Icon, Logo } from "./components/common";
import { BootstrapPage, LoginPage, SyncPage } from "./pages/AuthPages";
import { HomePage } from "./pages/HomePage";
import { LocationsPage } from "./pages/LocationsPage";
import { ProfilePage } from "./pages/ProfilePage";
import { RoutingPage } from "./pages/RoutingPage";
import { SettingsPage } from "./pages/SettingsPage";
import { UsagePage } from "./pages/UsagePage";
import { useApp } from "./state";
import type { Page } from "./types";

const navigation: [Page, string, string][] = [
  ["home", "home", "home"],
  ["locs", "loc", "loc"],
  ["rout", "rt", "rt"],
  ["usage", "usage", "usage"],
  ["prof", "prof", "prof"],
  ["sett", "set", "set"],
];

function CurrentPage() {
  const { settings, runtime } = useApp();
  if (!settings.user && (runtime.pg === "usage" || runtime.pg === "prof")) return <Gate />;
  switch (runtime.pg) {
    case "home": return <HomePage />;
    case "locs": return <LocationsPage />;
    case "rout": return <RoutingPage />;
    case "usage": return <UsagePage />;
    case "prof": return <ProfilePage />;
    case "sett": return <SettingsPage />;
  }
}

function Shell() {
  const { settings, runtime, t, navigate } = useApp();
  return (
    <div className="shell">
      <a className="skip-link" href="#main-content">{t("skipToContent")}</a>
      <nav aria-label={t("navigation")}>
        <div className="brand"><span className="mk"><Logo /></span>Dune</div>
        {navigation.map(([page, label, icon]) => (
          <button type="button" className={runtime.pg === page ? "on" : ""} aria-current={runtime.pg === page ? "page" : undefined} data-a="nav" data-v={page} key={page} onClick={() => navigate(page)}>
            <Icon name={icon} /><span>{t(label)}</span>
          </button>
        ))}
      </nav>
      <main id="main-content" tabIndex={-1}>
        {runtime.localError && <div className="notice er" role="alert">{runtime.localError}</div>}
        {runtime.warning && <div className="notice" role="status">{runtime.warning}</div>}
        {runtime.busy && <div className="busy-indicator" role="status">{t("working")}</div>}
        <section className={`pg ${runtime.fresh ? "in" : ""}`} key={`${runtime.pg}-${settings.lang}`}><CurrentPage /></section>
      </main>
    </div>
  );
}

export default function App() {
  const { settings, runtime, toastMessage, toastVisible } = useApp();
  const login = (!settings.user && !settings.guest) || runtime.lg;
  return (
    <>
      <div id="app">{runtime.booting ? <BootstrapPage /> : runtime.sync ? <SyncPage /> : login ? <LoginPage /> : <Shell />}</div>
      <div id="toast" role="status" aria-live="polite" aria-atomic="true" className={toastVisible ? "show" : ""}>{toastMessage}</div>
    </>
  );
}
