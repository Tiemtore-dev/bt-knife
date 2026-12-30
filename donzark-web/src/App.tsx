import { useEffect, useRef, useState } from "react";
import {
  Activity,
  BrainCircuit,
  FileSearch,
  FileText,
  KeyRound,
  LayoutDashboard,
  Menu,
  Moon,
  Network,
  ScrollText,
  Settings,
  Sun,
  WifiOff,
  X,
} from "lucide-react";
import { api, onUnauthorized } from "./api/client";
import { Button, ErrorAlert, TextField } from "./components/ui";
import { AnalyzerPage } from "./pages/AnalyzerPage";
import { BehavioralPage } from "./pages/BehavioralPage";
import { DashboardPage, type AppRoute } from "./pages/DashboardPage";
import { FileAnalyzerPage } from "./pages/FileAnalyzerPage";
import { LogAnalyzerPage } from "./pages/LogAnalyzerPage";
import { NetMonPage } from "./pages/NetMonPage";
import { PcapPage } from "./pages/PcapPage";
import { SettingsPage } from "./pages/SettingsPage";

type ThemeChoice = "system" | "light" | "dark";

const NAV_GROUPS: Array<{
  section: string;
  items: Array<{ id: AppRoute; label: string; icon: typeof LayoutDashboard }>;
}> = [
  {
    section: "Vue d'ensemble",
    items: [{ id: "dashboard", label: "Tableau de bord", icon: LayoutDashboard }],
  },
  {
    section: "Investigation",
    items: [
      { id: "analyzer", label: "Extracteur IOC", icon: FileText },
      { id: "files", label: "Fichiers & YARA", icon: FileSearch },
      { id: "pcap", label: "PCAP & Snort IDS", icon: Network },
      { id: "logs", label: "Logs & Sigma", icon: ScrollText },
      { id: "behavioral", label: "Comportement (UEBA)", icon: BrainCircuit },
    ],
  },
  {
    section: "Surveillance",
    items: [{ id: "netmon", label: "NetMon & Watch", icon: Activity }],
  },
  {
    section: "Administration",
    items: [{ id: "settings", label: "Paramètres & Règles", icon: Settings }],
  },
];

export default function App() {
  const [route, setRoute] = useState<AppRoute>("dashboard");
  const [theme, setTheme] = useState<ThemeChoice>(() => {
    try {
      const saved = localStorage.getItem("donzark-theme") || localStorage.getItem("bt-knife-theme");
      if (saved === "light" || saved === "dark") return saved;
    } catch {
      // ignore
    }
    return "system";
  });
  const [globalOffline, setGlobalOffline] = useState(false);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [apiVersion, setApiVersion] = useState("2.0.0");
  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState("");

  const mobileNavRef = useRef<HTMLDialogElement | null>(null);
  const authDialogRef = useRef<HTMLDialogElement | null>(null);

  const announce = (msg: string) => {
    setLiveStatus("");
    window.setTimeout(() => setLiveStatus(msg), 40);
  };

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "system") {
      delete root.dataset.theme;
      try {
        localStorage.removeItem("donzark-theme");
        localStorage.removeItem("bt-knife-theme");
      } catch {
        // ignore
      }
    } else {
      root.dataset.theme = theme;
      try {
        localStorage.setItem("donzark-theme", theme);
      } catch {
        // ignore
      }
    }
  }, [theme]);

  useEffect(() => {
    const checkHealthAndAuth = async () => {
      try {
        const [h, auth] = await Promise.all([api.health(), api.authStatus()]);
        setApiOnline(h.status === "ok");
        setApiVersion(h.version);
        setGlobalOffline(h.offline);
        setAuthRequired(!auth.authenticated);
      } catch {
        setApiOnline(false);
      }
    };
    void checkHealthAndAuth();

    return onUnauthorized(() => {
      setAuthRequired(true);
    });
  }, []);

  useEffect(() => {
    const dlg = authDialogRef.current;
    if (!dlg) return;
    if (authRequired && !dlg.open) dlg.showModal();
    if (!authRequired && dlg.open) dlg.close();
  }, [authRequired]);

  const cycleTheme = () => {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  };

  const toggleGlobalOffline = async () => {
    const next = !globalOffline;
    try {
      const res = await api.updateGlobalSettings({ offline: next });
      setGlobalOffline(res.offline);
      announce(res.offline ? "Mode hors-ligne activé." : "Mode en ligne activé.");
    } catch (e) {
      announce(e instanceof Error ? e.message : "Impossible de changer le mode hors-ligne");
    }
  };

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      await api.login(tokenInput.trim());
      setTokenInput("");
      setAuthRequired(false);
      announce("Session API authentifiée.");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Token invalide");
    }
  };

  const navigate = (nextRoute: AppRoute) => {
    setRoute(nextRoute);
    if (mobileNavRef.current?.open) {
      mobileNavRef.current.close();
    }
  };

  const renderNavLinks = () => (
    <nav aria-label="Navigation principale" className="stack" style={{ gap: "0.25rem" }}>
      {NAV_GROUPS.map((grp) => (
        <div key={grp.section} className="stack" style={{ gap: "0.2rem" }}>
          <div className="nav-section-title">{grp.section}</div>
          {grp.items.map((item) => {
            const Icon = item.icon;
            const current = route === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className="nav-link"
                aria-current={current ? "page" : undefined}
                onClick={() => navigate(item.id)}
              >
                <Icon size={17} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      ))}
    </nav>
  );

  const renderPage = () => {
    switch (route) {
      case "dashboard":
        return <DashboardPage onNavigate={navigate} onStatusMessage={announce} />;
      case "analyzer":
        return <AnalyzerPage globalOffline={globalOffline} onStatusMessage={announce} />;
      case "files":
        return <FileAnalyzerPage globalOffline={globalOffline} onStatusMessage={announce} />;
      case "pcap":
        return <PcapPage globalOffline={globalOffline} onStatusMessage={announce} />;
      case "logs":
        return <LogAnalyzerPage globalOffline={globalOffline} onStatusMessage={announce} />;
      case "behavioral":
        return <BehavioralPage onStatusMessage={announce} />;
      case "netmon":
        return <NetMonPage globalOffline={globalOffline} onStatusMessage={announce} />;
      case "settings":
        return (
          <SettingsPage
            onGlobalOfflineChange={setGlobalOffline}
            onStatusMessage={announce}
          />
        );
    }
  };

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        Aller au contenu principal
      </a>

      <div id="announcer" className="visually-hidden" role="status" aria-live="polite">
        {liveStatus}
      </div>

      <header className="app-header">
        <div className="app-header-brand">
          <Button
            size="sm"
            variant="ghost"
            className="mobile-menu-btn"
            aria-label="Ouvrir le menu de navigation"
            icon={<Menu size={18} />}
            onClick={() => mobileNavRef.current?.showModal()}
          >
            Menu
          </Button>
          <div className="cluster" style={{ gap: "0.5rem" }}>
            <img
              src="/donzark-logo.png"
              alt="Donzark"
              width={26}
              height={26}
              style={{ display: "block", objectFit: "contain" }}
            />
            <span style={{ fontWeight: 700, fontSize: "var(--text-base)", whiteSpace: "nowrap", letterSpacing: "-0.01em" }}>
              Donzark
            </span>
            <span className="badge mono hide-xs">v{apiVersion}</span>
          </div>
        </div>

        <div className="app-header-actions">
          <span
            className="badge"
            data-tone={apiOnline === true ? "success" : apiOnline === false ? "danger" : undefined}
          >
            <span className="hide-xs">API : </span>
            {apiOnline === true ? "En ligne" : apiOnline === false ? "Hors service" : "…"}
          </span>

          <Button
            size="sm"
            variant={globalOffline ? "danger" : "secondary"}
            aria-pressed={globalOffline}
            aria-label={globalOffline ? "Désactiver le mode hors-ligne" : "Activer le mode hors-ligne"}
            icon={<WifiOff size={14} />}
            onClick={() => void toggleGlobalOffline()}
          >
            {globalOffline ? "Offline ON" : "Online"}
          </Button>

          <Button
            size="sm"
            variant="secondary"
            aria-label={`Thème actuel : ${theme}. Changer de thème`}
            icon={theme === "light" ? <Sun size={14} /> : <Moon size={14} />}
            onClick={cycleTheme}
          >
            <span className="hide-xs">
              {theme === "system" ? "Auto" : theme === "dark" ? "Sombre" : "Clair"}
            </span>
          </Button>

          <Button
            size="sm"
            variant="ghost"
            aria-label="Authentification par jeton API"
            icon={<KeyRound size={14} />}
            onClick={() => setAuthRequired(true)}
          >
            <span className="hide-xs">Token</span>
          </Button>
        </div>
      </header>

      <aside className="app-sidebar">{renderNavLinks()}</aside>

      <main id="main" className="app-main" tabIndex={-1}>
        {renderPage()}
      </main>

      <dialog
        ref={mobileNavRef}
        className="mobile-nav-dialog"
        aria-label="Navigation mobile"
      >
        <div className="stack">
          <div className="split">
            <div className="cluster" style={{ gap: "0.45rem" }}>
              <img
                src="/donzark-logo.png"
                alt="Donzark"
                width={22}
                height={22}
                style={{ display: "block", objectFit: "contain" }}
              />
              <strong>Donzark</strong>
            </div>
            <Button
              size="sm"
              variant="ghost"
              aria-label="Fermer le menu"
              icon={<X size={16} />}
              onClick={() => mobileNavRef.current?.close()}
            >
              Fermer
            </Button>
          </div>
          {renderNavLinks()}
        </div>
      </dialog>

      <dialog
        ref={authDialogRef}
        className="app-dialog"
        aria-labelledby="auth-dialog-title"
        aria-describedby="auth-dialog-desc"
      >
        <form className="stack" style={{ padding: "1.5rem" }} onSubmit={(e) => void handleLoginSubmit(e)}>
          <div className="split">
            <h2 id="auth-dialog-title" style={{ margin: 0, fontSize: "var(--text-lg)", fontWeight: 600 }}>
              Authentification API Donzark
            </h2>
            <Button
              size="sm"
              variant="ghost"
              aria-label="Fermer la fenêtre d'authentification"
              icon={<X size={16} />}
              onClick={() => setAuthRequired(false)}
            >
              Fermer
            </Button>
          </div>
          <p id="auth-dialog-desc" style={{ margin: 0, fontSize: "var(--text-sm)", color: "var(--color-fg-muted)" }}>
            Saisissez le jeton API généré dans <code className="mono">donzark/.donzark-api.token</code> (ou défini via <code className="mono">DONZARK_API_TOKEN</code>).
          </p>
          <TextField
            label="Jeton API"
            type="password"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            required
            autoFocus
          />
          {authError && <ErrorAlert message={authError} />}
          <div className="cluster" style={{ justifyContent: "flex-end" }}>
            <Button type="submit">Se connecter</Button>
          </div>
        </form>
      </dialog>
    </div>
  );
}
