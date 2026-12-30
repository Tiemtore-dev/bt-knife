import { useEffect, useState } from "react";
import {
  Activity,
  BrainCircuit,
  Cpu,
  Database,
  FileSearch,
  FileText,
  History,
  Network,
  RefreshCw,
  ScrollText,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult, HistorySummaryItem, PlatformStatus } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge } from "../components/ui";

export type AppRoute =
  | "dashboard"
  | "analyzer"
  | "files"
  | "pcap"
  | "logs"
  | "behavioral"
  | "netmon"
  | "settings";

export function DashboardPage({
  onNavigate,
  onStatusMessage,
}: {
  onNavigate: (route: AppRoute) => void;
  onStatusMessage: (msg: string) => void;
}) {
  const [status, setStatus] = useState<PlatformStatus | null>(null);
  const [history, setHistory] = useState<HistorySummaryItem[]>([]);
  const [selectedScan, setSelectedScan] = useState<GenericAnalysisResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, hist] = await Promise.all([api.getStatus(), api.listHistory(25)]);
      setStatus(st);
      setHistory(hist.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Impossible de charger le tableau de bord");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDashboard();
  }, []);

  const handleOpenHistoryItem = async (id: string) => {
    setLoadingDetail(true);
    setError(null);
    try {
      const detail = await api.getHistoryItem(id);
      setSelectedScan(detail.result);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Impossible de charger l'analyse");
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleDeleteHistoryItem = async (id: string) => {
    try {
      await api.deleteHistoryItem(id);
      setHistory((prev) => prev.filter((item) => item.id !== id));
      onStatusMessage("Entrée supprimée de l'historique.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Suppression impossible");
    }
  };

  const handleClearHistory = async () => {
    try {
      await api.clearHistory();
      setHistory([]);
      setSelectedScan(null);
      onStatusMessage("Historique vidé.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Impossible de vider l'historique");
    }
  };

  const quickNav = [
    { route: "analyzer" as const, label: "Extracteur IOC", desc: "Extraction locale Rust (IP, URL, domaine, hash, Base64)", icon: FileText },
    { route: "files" as const, label: "Fichiers & YARA", desc: "Hashes, PE/PDF/Office, entropie, 5 030 règles YARA", icon: FileSearch },
    { route: "pcap" as const, label: "PCAP & Snort IDS", desc: "Conversations réseau, DNS/HTTP, 84 622 règles Snort", icon: Network },
    { route: "logs" as const, label: "Logs & Sigma", desc: "Extraction Rust mmap + 4 947 règles Sigma + enrichissement TI", icon: ScrollText },
    { route: "behavioral" as const, label: "Comportement (UEBA)", desc: "Profils par entité, ML individuel, RBA & Sigma", icon: BrainCircuit },
    { route: "netmon" as const, label: "NetMon & Watch", desc: "Connexions actives, historique & surveillance continue", icon: Activity },
  ];

  return (
    <div className="stack-lg">
      <div className="card split" style={{ padding: "1.25rem 1.5rem" }}>
        <div className="cluster" style={{ gap: "1rem", alignItems: "center", flexWrap: "nowrap" }}>
          <img
            src="/donzark-logo.png"
            alt="Donzark"
            width={48}
            height={48}
            style={{ flexShrink: 0, objectFit: "contain" }}
          />
          <div className="stack" style={{ gap: "0.2rem", minWidth: 0 }}>
            <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0, letterSpacing: "-0.02em" }}>
              Donzark
            </h1>
            <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
              Investigation SOC locale — signatures connues (TI, YARA, Snort, Sigma) et détection comportementale UEBA + RBA.
            </p>
          </div>
        </div>

        <Button
          size="sm"
          variant="secondary"
          loading={loading}
          loadingLabel="Actualisation du tableau de bord"
          icon={<RefreshCw size={15} />}
          onClick={() => void loadDashboard()}
        >
          Actualiser
        </Button>
      </div>

      {error && <ErrorAlert message={error} onRetry={() => void loadDashboard()} />}

      {!status && loading && !error && (
        <div className="stack-lg" aria-busy="true" aria-label="Chargement des indicateurs">
          <div className="skeleton" style={{ blockSize: "6rem" }} />
          <div className="auto-grid">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="skeleton" style={{ blockSize: "6rem" }} />
            ))}
          </div>
        </div>
      )}

      {status && (
        <>
          <div className="kpi-strip" role="region" aria-label="Indicateurs des moteurs">
            <div className="kpi-cell">
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <ShieldCheck size={14} style={{ color: "var(--color-success)" }} aria-hidden="true" />
                Sources TI
              </span>
              <span className="kpi-cell-value tabular-nums">{status.sources_enabled_count} / {status.sources_total}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>{status.offline ? "Hors-ligne" : "En ligne"}</span>
            </div>
            <div className="kpi-cell">
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <ScrollText size={14} style={{ color: "var(--color-brand)" }} aria-hidden="true" />
                SigmaHQ
              </span>
              <span className="kpi-cell-value tabular-nums">{status.engines.sigma.loaded.toLocaleString("fr-FR")}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>filtrage logsource strict</span>
            </div>
            <div className="kpi-cell">
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <Network size={14} style={{ color: "var(--color-accent)" }} aria-hidden="true" />
                Snort IDS
              </span>
              <span className="kpi-cell-value tabular-nums">{status.engines.snort.loaded.toLocaleString("fr-FR")}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>Emerging Threats</span>
            </div>
            <div className="kpi-cell">
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <FileSearch size={14} style={{ color: "var(--color-ueba)" }} aria-hidden="true" />
                YARA
              </span>
              <span className="kpi-cell-value tabular-nums">{status.engines.yara.loaded.toLocaleString("fr-FR")}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>moteur natif Rust</span>
            </div>
            <div className="kpi-cell">
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <Cpu size={14} style={{ color: "var(--color-info)" }} aria-hidden="true" />
                Phishing ML
              </span>
              <span className="kpi-cell-value">{status.ml.enabled ? "Actif" : "Off"}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>seuil {status.ml.threshold}</span>
            </div>
            <div className="kpi-cell" style={{ borderInlineEnd: 0 }}>
              <span className="cluster" style={{ gap: "0.4rem", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", fontWeight: 600 }}>
                <Database size={14} aria-hidden="true" />
                Cache
              </span>
              <span className="kpi-cell-value tabular-nums">{Number(status.cache.sqlite?.total_entries ?? 0)} / {status.cache.memory.valid}</span>
              <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>SQLite / RAM</span>
            </div>
          </div>

          <section aria-labelledby="quick-actions-heading" className="stack">
            <h2 id="quick-actions-heading" style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0, color: "var(--color-fg-muted)" }}>
              Modules d&apos;investigation
            </h2>
            <div className="auto-grid">
              {quickNav.map((item) => {
                const Icon = item.icon;
                const isUeba = item.route === "behavioral";
                return (
                  <button
                    key={item.route}
                    type="button"
                    onClick={() => onNavigate(item.route)}
                    className="launcher-card"
                  >
                    <div
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        justifyContent: "center",
                        inlineSize: "2.1rem",
                        blockSize: "2.1rem",
                        borderRadius: "var(--radius-md)",
                        background: isUeba ? "var(--color-ueba-subtle)" : "var(--color-surface-2)",
                        color: isUeba ? "var(--color-ueba)" : "var(--color-accent)",
                      }}
                    >
                      <Icon size={17} aria-hidden="true" />
                    </div>
                    <div className="stack" style={{ gap: "0.2rem" }}>
                      <span style={{ fontWeight: 600, fontSize: "var(--text-sm)", color: "var(--color-fg)" }}>
                        {item.label}
                      </span>
                      <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)", lineHeight: 1.4 }}>
                        {item.desc}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          <section aria-labelledby="sources-overview-heading" className="card stack">
            <div className="split">
              <h2 id="sources-overview-heading" style={{ fontSize: "var(--text-sm)", fontWeight: 600, margin: 0 }}>
                Disponibilité des 12 sources Threat Intelligence
              </h2>
              <Button size="sm" variant="ghost" onClick={() => onNavigate("settings")}>
                Configurer les clés
              </Button>
            </div>
            <div className="cluster">
              {status.sources.map((src) => (
                <span
                  key={src.id}
                  className="badge"
                  data-tone={src.enabled ? "success" : undefined}
                >
                  <span>{src.name}</span>
                  <span style={{ color: "var(--color-fg-muted)", fontWeight: 400 }}>
                    {src.enabled ? "Prête" : src.requires_key && !src.has_key ? "Clé requise" : "Off"}
                  </span>
                </span>
              ))}
            </div>
          </section>
        </>
      )}

      <section aria-labelledby="history-heading" className="card stack">
        <div className="split">
          <div className="cluster">
            <History size={18} aria-hidden="true" style={{ color: "var(--color-accent)" }} />
            <h2 id="history-heading" style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Historique récent des analyses ({history.length})
            </h2>
          </div>
          {history.length > 0 && (
            <Button size="sm" variant="ghost" icon={<Trash2 size={14} />} onClick={() => void handleClearHistory()}>
              Vider l&apos;historique
            </Button>
          )}
        </div>

        {history.length === 0 ? (
          <div className="card-subtle split">
            <span style={{ fontSize: "var(--text-sm)", color: "var(--color-fg-muted)" }}>
              Aucune analyse enregistrée pour le moment. Lancez un scan de fichier, log, PCAP ou UEBA.
            </span>
            <Button size="sm" onClick={() => onNavigate("logs")}>
              Analyser un log
            </Button>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Date</th>
                  <th scope="col">Type</th>
                  <th scope="col">Cible</th>
                  <th scope="col">Risque</th>
                  <th scope="col">Score</th>
                  <th scope="col">Durée</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.id}>
                    <td className="mono tabular-nums" style={{ fontSize: "var(--text-xs)", whiteSpace: "nowrap" }}>
                      {item.created_at.slice(0, 19).replace("T", " ")}
                    </td>
                    <td>
                      <span className="badge">{item.scan_type.toUpperCase()}</span>
                    </td>
                    <td className="mono" style={{ minWidth: "11rem", maxWidth: "20rem", overflowWrap: "anywhere" }}>
                      {item.target}
                    </td>
                    <td>
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td className="tabular-nums">{item.risk_score.toFixed(2)}</td>
                    <td className="tabular-nums">{item.duration_ms} ms</td>
                    <td style={{ whiteSpace: "nowrap" }}>
                      <div className="cluster" style={{ flexWrap: "nowrap" }}>
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={loadingDetail}
                          onClick={() => void handleOpenHistoryItem(item.id)}
                        >
                          Consulter
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Supprimer l'analyse ${item.target}`}
                          icon={<Trash2 size={14} />}
                          onClick={() => void handleDeleteHistoryItem(item.id)}
                        >
                          Supprimer
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedScan && (
        <section aria-labelledby="selected-scan-heading" className="stack">
          <div className="split">
            <h2 id="selected-scan-heading" style={{ fontSize: "var(--text-lg)", fontWeight: 600, margin: 0 }}>
              Détail de l&apos;analyse sélectionnée
            </h2>
            <Button size="sm" variant="ghost" onClick={() => setSelectedScan(null)}>
              Fermer le détail
            </Button>
          </div>
          <ResultHeaderAndSources result={selectedScan} onStatusMessage={onStatusMessage} />
        </section>
      )}
    </div>
  );
}
