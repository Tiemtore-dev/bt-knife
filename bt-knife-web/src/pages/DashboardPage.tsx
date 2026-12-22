import { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  Database,
  FileSearch,
  GitBranch,
  Globe,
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
import { Button, ErrorAlert, RiskBadge, StatCard } from "../components/ui";

export type AppRoute =
  | "dashboard"
  | "analyzer"
  | "files"
  | "pcap"
  | "logs"
  | "reconstruct"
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
    { route: "analyzer" as const, label: "Analyseur IOC", desc: "URL, IP, Domaine, Hash, Email, CVE, Bulk", icon: Globe },
    { route: "files" as const, label: "Fichiers & YARA", desc: "Hashes, PE/PDF/Office, entropie, 2 000+ règles YARA", icon: FileSearch },
    { route: "pcap" as const, label: "PCAP & Snort IDS", desc: "Conversations réseau, DNS/HTTP, 7 448 règles Snort", icon: Network },
    { route: "logs" as const, label: "Logs & Sigma", desc: "Extraction Rust mmap + 3 564 règles SigmaHQ", icon: ScrollText },
    { route: "reconstruct" as const, label: "Kill Chain MITRE", desc: "Corrélation PCAP + logs + timeline ATT&CK", icon: GitBranch },
    { route: "netmon" as const, label: "NetMon & Watch", desc: "Connexions actives, historique & surveillance continue", icon: Activity },
  ];

  return (
    <div className="stack-lg">
      <div className="split">
        <div className="stack" style={{ gap: "0.25rem" }}>
          <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
            Tableau de bord bt-knife
          </h1>
          <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
            Console d&apos;investigation Blue Team pilotée par l&apos;API REST FastAPI et les moteurs Rust.
          </p>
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
          <div className="auto-grid">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="skeleton" style={{ blockSize: "6.5rem" }} />
            ))}
          </div>
          <div className="auto-grid">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="skeleton" style={{ blockSize: "6.25rem" }} />
            ))}
          </div>
          <div className="skeleton" style={{ blockSize: "8.5rem" }} />
        </div>
      )}

      {status && (
        <>
          <div className="auto-grid">
            <StatCard
              label="Sources TI actives"
              value={`${status.sources_enabled_count} / ${status.sources_total}`}
              hint={status.offline ? "Mode hors-ligne actif" : "Mode en ligne"}
              icon={<ShieldCheck size={18} />}
            />
            <StatCard
              label="Moteur Sigma"
              value={status.engines.sigma.loaded}
              hint={status.engines.sigma.status}
              icon={<ScrollText size={18} />}
            />
            <StatCard
              label="Moteur Snort IDS"
              value={status.engines.snort.loaded}
              hint={status.engines.snort.status}
              icon={<Network size={18} />}
            />
            <StatCard
              label="Règles YARA"
              value={status.engines.yara.loaded}
              hint={status.engines.yara.status}
              icon={<FileSearch size={18} />}
            />
            <StatCard
              label="Moteur ML LightGBM"
              value={status.ml.enabled ? "Activé" : "Désactivé"}
              hint={`Seuil ${status.ml.threshold} · ${status.ml.model_present ? "modèle prêt" : "téléchargement auto"}`}
              icon={<Cpu size={18} />}
            />
            <StatCard
              label="Cache SQLite & Mémoire"
              value={`${Number(status.cache.sqlite?.total_entries ?? 0)} / ${status.cache.memory.valid}`}
              hint="Entrées SQLite / RAM valides"
              icon={<Database size={18} />}
            />
          </div>

          <section aria-labelledby="quick-actions-heading" className="stack">
            <h2 id="quick-actions-heading" style={{ fontSize: "var(--text-lg)", fontWeight: 600, margin: 0 }}>
              Modules d&apos;analyse
            </h2>
            <div className="auto-grid">
              {quickNav.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.route}
                    type="button"
                    onClick={() => onNavigate(item.route)}
                    className="card stack"
                    style={{ textAlign: "start", cursor: "pointer", gap: "0.5rem", justifyContent: "flex-start" }}
                  >
                    <div className="cluster" style={{ color: "var(--color-accent)" }}>
                      <Icon size={18} aria-hidden="true" />
                      <span style={{ fontWeight: 600, color: "var(--color-fg)" }}>{item.label}</span>
                    </div>
                    <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
                      {item.desc}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>

          <section aria-labelledby="sources-overview-heading" className="card stack">
            <div className="split">
              <h2 id="sources-overview-heading" style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                État des 12 sources Threat Intelligence
              </h2>
              <Button size="sm" variant="ghost" onClick={() => onNavigate("settings")}>
                Configurer les clés API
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
              Aucune analyse enregistrée pour le moment. Lancez un scan depuis l&apos;Analyseur IOC ou un autre module.
            </span>
            <Button size="sm" onClick={() => onNavigate("analyzer")}>
              Ouvrir l&apos;Analyseur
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
