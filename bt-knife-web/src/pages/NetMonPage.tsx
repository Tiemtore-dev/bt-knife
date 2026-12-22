import { useEffect, useState } from "react";
import { Activity, Eye, Play, RefreshCw, Square, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult, WatchTask } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

export function NetMonPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [tab, setTab] = useState<"netmon" | "watch">("netmon");

  // NetMon state
  const [mode, setMode] = useState<"active" | "history" | "web" | "full">("active");
  const [browser, setBrowser] = useState<"all" | "chrome" | "firefox" | "safari" | "brave" | "edge">("all");
  const [days, setDays] = useState(7);
  const [maxIps, setMaxIps] = useState(20);
  const [analyzeTi, setAnalyzeTi] = useState(false);
  const [logPath, setLogPath] = useState("");
  const [netmonLoading, setNetmonLoading] = useState(false);
  const [netmonError, setNetmonError] = useState<string | null>(null);
  const [netmonResult, setNetmonResult] = useState<GenericAnalysisResult | null>(null);

  // Watch state
  const [watches, setWatches] = useState<WatchTask[]>([]);
  const [watchName, setWatchName] = useState("Surveillance IOCs");
  const [watchTargets, setWatchTargets] = useState("8.8.8.8\nhttps://example.com");
  const [watchInterval, setWatchInterval] = useState(300);
  const [watchLoading, setWatchLoading] = useState(false);
  const [watchError, setWatchError] = useState<string | null>(null);

  const loadWatches = async () => {
    try {
      const res = await api.listWatches();
      setWatches(res.tasks);
    } catch (e) {
      setWatchError(e instanceof Error ? e.message : "Erreur chargement Watch");
    }
  };

  useEffect(() => {
    if (tab === "watch") void loadWatches();
  }, [tab]);

  const handleRunNetmon = async (e: React.FormEvent) => {
    e.preventDefault();
    setNetmonError(null);
    setNetmonResult(null);
    setNetmonLoading(true);
    try {
      const res = await api.runNetmon({
        mode,
        analyze: analyzeTi,
        max_ips: maxIps,
        days,
        browser,
        log_path: logPath.trim() || null,
        offline: globalOffline ? true : null,
      });
      setNetmonResult(res);
    } catch (err) {
      setNetmonError(err instanceof Error ? err.message : "Erreur NetMon");
    } finally {
      setNetmonLoading(false);
    }
  };

  const handleCreateWatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setWatchError(null);
    const targets = watchTargets
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
    if (targets.length === 0) {
      setWatchError("Indiquez au moins une cible à surveiller.");
      return;
    }
    setWatchLoading(true);
    try {
      await api.createWatch({
        name: watchName.trim() || "Surveillance",
        targets,
        interval_seconds: watchInterval,
        offline: globalOffline ? true : null,
      });
      await loadWatches();
      onStatusMessage("Tâche de surveillance démarrée.");
    } catch (err) {
      setWatchError(err instanceof Error ? err.message : "Erreur création Watch");
    } finally {
      setWatchLoading(false);
    }
  };

  const active = (netmonResult?.active_connections || {}) as Record<string, unknown>;
  const history = (netmonResult?.connection_history || {}) as Record<string, unknown>;
  const web = (netmonResult?.web_history || {}) as Record<string, unknown>;
  const ipAnalysis = (netmonResult?.ip_analysis || {}) as {
    results?: Array<Record<string, unknown>>;
    total_analyzed?: number;
  };

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Monitoring réseau (NetMon) &amp; Surveillance continue (Watch)
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Inspection locale des connexions TCP/UDP, logs d&apos;authentification, historique navigateurs et tâches de veille périodiques.
        </p>
      </div>

      <div className="tablist" role="tablist" aria-label="Outils de surveillance">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "netmon"}
          className="tab-btn"
          onClick={() => setTab("netmon")}
        >
          <Activity size={15} aria-hidden="true" />
          <span>NetMon Local</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "watch"}
          className="tab-btn"
          onClick={() => setTab("watch")}
        >
          <Eye size={15} aria-hidden="true" />
          <span>Mode Watch</span>
        </button>
      </div>

      {tab === "netmon" ? (
        <div className="stack">
          <form className="card stack" onSubmit={(e) => void handleRunNetmon(e)}>
            <div className="auto-grid">
              <div className="field">
                <label className="field-label" htmlFor="netmon-mode">Mode</label>
                <select
                  id="netmon-mode"
                  className="select"
                  value={mode}
                  onChange={(e) => setMode(e.target.value as typeof mode)}
                >
                  <option value="active">Connexions actives</option>
                  <option value="history">Historique connexions / SSH</option>
                  <option value="web">Historique web navigateurs</option>
                  <option value="full">Complet (full)</option>
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="netmon-browser">Navigateur</label>
                <select
                  id="netmon-browser"
                  className="select"
                  value={browser}
                  onChange={(e) => setBrowser(e.target.value as typeof browser)}
                >
                  <option value="all">Tous</option>
                  <option value="chrome">Chrome</option>
                  <option value="firefox">Firefox</option>
                  <option value="safari">Safari</option>
                  <option value="brave">Brave</option>
                  <option value="edge">Edge</option>
                </select>
              </div>
              <TextField
                label="Historique (jours)"
                type="number"
                min={1}
                max={365}
                value={days}
                onChange={(e) => setDays(Number(e.target.value) || 7)}
              />
              <TextField
                label="Max IPs TI"
                type="number"
                min={1}
                max={100}
                value={maxIps}
                onChange={(e) => setMaxIps(Number(e.target.value) || 20)}
              />
            </div>

            <TextField
              label="Chemin log système personnalisé (optionnel)"
              placeholder="/var/log/auth.log"
              value={logPath}
              onChange={(e) => setLogPath(e.target.value)}
            />

            <div className="split">
              <label className="cluster" style={{ fontSize: "var(--text-sm)", cursor: "pointer" }}>
                <input type="checkbox" checked={analyzeTi} onChange={(e) => setAnalyzeTi(e.target.checked)} />
                <span>Enrichir automatiquement les IPs publiques découvertes via TI</span>
              </label>
              <Button type="submit" loading={netmonLoading} loadingLabel="Collecte NetMon" icon={<Play size={15} />}>
                Lancer NetMon
              </Button>
            </div>
            {netmonError && <ErrorAlert message={netmonError} />}
          </form>

          {netmonResult && (
            <div className="stack">
              <ResultHeaderAndSources result={netmonResult} onStatusMessage={onStatusMessage} />

              <div className="auto-grid">
                {"total" in active && <StatCard label="Connexions actives" value={Number(active.total ?? 0)} />}
                {Array.isArray(active.listen_ports) && (
                  <StatCard label="Ports en écoute" value={active.listen_ports.length} />
                )}
                {Array.isArray(history.ssh_sessions) && (
                  <StatCard label="Sessions SSH" value={history.ssh_sessions.length} />
                )}
                {"total_entries" in web && (
                  <StatCard label="Entrées web" value={Number(web.total_entries ?? 0)} />
                )}
              </div>

              {Array.isArray(active.by_process) && active.by_process.length > 0 && (
                <div className="card stack">
                  <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                    Connexions par processus
                  </h3>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th scope="col">Processus</th>
                          <th scope="col">PID</th>
                          <th scope="col">Total</th>
                          <th scope="col">Externes</th>
                          <th scope="col">Ports</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(active.by_process as Array<Record<string, unknown>>).slice(0, 20).map((p, idx) => (
                          <tr key={idx}>
                            <td className="mono">{String(p.name ?? "—")}</td>
                            <td className="tabular-nums">{String(p.pid ?? "—")}</td>
                            <td className="tabular-nums">{String(p.connections ?? 0)}</td>
                            <td className="tabular-nums">{String(p.external ?? 0)}</td>
                            <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                              {Array.isArray(p.ports) ? p.ports.slice(0, 8).join(", ") : "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {ipAnalysis.results && ipAnalysis.results.length > 0 && (
                <div className="card stack">
                  <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                    IPs analysées ({ipAnalysis.total_analyzed ?? ipAnalysis.results.length})
                  </h3>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th scope="col">IP</th>
                          <th scope="col">Risque</th>
                          <th scope="col">Score</th>
                          <th scope="col">Pays / ISP</th>
                        </tr>
                      </thead>
                      <tbody>
                        {ipAnalysis.results.map((r, idx) => (
                          <tr key={idx}>
                            <td className="mono">{String(r.ip ?? "—")}</td>
                            <td><RiskBadge level={String(r.risk_level ?? "UNKNOWN")} /></td>
                            <td className="tabular-nums">{Number(r.risk_score ?? 0).toFixed(2)}</td>
                            <td>{String(r.country_code || "—")} · {String(r.isp || r.org || "—")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="stack">
          <form className="card stack" onSubmit={(e) => void handleCreateWatch(e)}>
            <div className="two-col-grid">
              <TextField
                label="Nom de la surveillance"
                value={watchName}
                onChange={(e) => setWatchName(e.target.value)}
                required
              />
              <TextField
                label="Intervalle (secondes, min 15)"
                type="number"
                min={15}
                max={86400}
                value={watchInterval}
                onChange={(e) => setWatchInterval(Number(e.target.value) || 300)}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="watch-targets">
                Cibles à surveiller (IP, URL ou domaine — une par ligne)
              </label>
              <textarea
                id="watch-targets"
                className="textarea"
                value={watchTargets}
                onChange={(e) => setWatchTargets(e.target.value)}
              />
            </div>

            <div className="split">
              <Button type="submit" loading={watchLoading} loadingLabel="Démarrage Watch" icon={<Play size={15} />}>
                Démarrer la surveillance
              </Button>
              <Button size="sm" variant="secondary" icon={<RefreshCw size={14} />} onClick={() => void loadWatches()}>
                Actualiser la liste
              </Button>
            </div>
            {watchError && <ErrorAlert message={watchError} />}
          </form>

          {watches.length === 0 ? (
            <div className="card-subtle" style={{ fontSize: "var(--text-sm)", color: "var(--color-fg-muted)" }}>
              Aucune tâche Watch active pour le moment.
            </div>
          ) : (
            <div className="stack">
              {watches.map((w) => (
                <div key={w.id} className="card stack">
                  <div className="split">
                    <div className="cluster">
                      <strong>{w.name}</strong>
                      <span className="badge" data-tone={w.status === "running" ? "success" : undefined}>
                        {w.status}
                      </span>
                      <span className="badge tabular-nums">Itérations : {w.iterations}</span>
                      <span className="badge tabular-nums">Intervalle : {w.interval_seconds}s</span>
                    </div>
                    <div className="cluster">
                      {w.status === "running" && (
                        <Button
                          size="sm"
                          variant="secondary"
                          icon={<Square size={14} />}
                          onClick={async () => {
                            await api.stopWatch(w.id);
                            await loadWatches();
                          }}
                        >
                          Arrêter
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        aria-label={`Supprimer la surveillance ${w.name}`}
                        icon={<Trash2 size={14} />}
                        onClick={async () => {
                          await api.deleteWatch(w.id);
                          await loadWatches();
                        }}
                      >
                        Supprimer
                      </Button>
                    </div>
                  </div>

                  {Object.keys(w.latest_state).length > 0 && (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th scope="col">Cible</th>
                            <th scope="col">Statut</th>
                            <th scope="col">Score</th>
                            <th scope="col">Dernier contrôle</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.entries(w.latest_state).map(([tgt, st]) => (
                            <tr key={tgt}>
                              <td className="mono">{tgt}</td>
                              <td><RiskBadge level={st.level} /></td>
                              <td className="tabular-nums">{typeof st.score === "number" ? st.score.toFixed(2) : "—"}</td>
                              <td className="mono" style={{ fontSize: "var(--text-xs)" }}>{st.checked_at.slice(0, 19)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {w.changes.length > 0 && (
                    <div className="alert" data-tone="warning">
                      <div>
                        <strong>Changements détectés ({w.changes.length})</strong>
                        <ul style={{ margin: "0.35rem 0 0", paddingInlineStart: "1.25rem" }}>
                          {w.changes.slice(0, 5).map((c, idx) => (
                            <li key={idx} className="mono" style={{ fontSize: "var(--text-xs)" }}>
                              {c.target} : {c.previous_level} → {c.current_level} ({c.score.toFixed(2)})
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
