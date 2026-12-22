import { useEffect, useState } from "react";
import { Database, KeyRound, RefreshCw, Save, ShieldCheck, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { BackgroundJob, PlatformStatus, SourceConfigStatus } from "../types/btknife";
import { Button, ErrorAlert, StatCard } from "../components/ui";

export function SettingsPage({
  onGlobalOfflineChange,
  onStatusMessage,
}: {
  onGlobalOfflineChange: (offline: boolean) => void;
  onStatusMessage: (msg: string) => void;
}) {
  const [status, setStatus] = useState<PlatformStatus | null>(null);
  const [sources, setSources] = useState<SourceConfigStatus[]>([]);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [keyDraft, setKeyDraft] = useState("");
  const [timeoutVal, setTimeoutVal] = useState(10);
  const [mlEnabled, setMlEnabled] = useState(true);
  const [offlineVal, setOfflineVal] = useState(false);
  const [rulesJob, setRulesJob] = useState<BackgroundJob | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, cfg] = await Promise.all([api.getStatus(), api.getSourcesConfig()]);
      setStatus(st);
      setSources(cfg.sources);
      setTimeoutVal(st.timeout);
      setMlEnabled(st.ml.enabled);
      setOfflineVal(st.offline);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erreur de chargement de la configuration");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  useEffect(() => {
    if (!rulesJob || rulesJob.status !== "running") return;
    const timer = window.setInterval(async () => {
      try {
        const updated = await api.getJob(rulesJob.id);
        setRulesJob(updated);
        if (updated.status !== "running") {
          window.clearInterval(timer);
          await loadAll();
        }
      } catch {
        window.clearInterval(timer);
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [rulesJob]);

  const handleSaveGlobal = async () => {
    setSaving(true);
    setError(null);
    try {
      const res = await api.updateGlobalSettings({
        offline: offlineVal,
        ml_enabled: mlEnabled,
        timeout: timeoutVal,
      });
      onGlobalOfflineChange(res.offline);
      onStatusMessage("Paramètres globaux enregistrés.");
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erreur sauvegarde paramètres");
    } finally {
      setSaving(false);
    }
  };

  const handleToggleSource = async (src: SourceConfigStatus) => {
    setError(null);
    try {
      await api.updateSourceConfig(src.id, { enabled: !src.enabled, persist_env: true });
      onStatusMessage(`Source ${src.id} ${!src.enabled ? "activée" : "désactivée"}.`);
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erreur mise à jour source");
    }
  };

  const handleSaveKey = async (sourceId: string) => {
    setError(null);
    try {
      await api.updateSourceConfig(sourceId, { api_key: keyDraft, persist_env: true });
      setEditingId(null);
      setKeyDraft("");
      onStatusMessage(`Clé API enregistrée pour ${sourceId}.`);
      await loadAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Erreur enregistrement clé API");
    }
  };

  return (
    <div className="stack-lg">
      <div className="split">
        <div className="stack" style={{ gap: "0.25rem" }}>
          <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
            Paramètres, Clés API, Cache &amp; Règles
          </h1>
          <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
            Gestion sécurisée du fichier `.env`, du cache SQLite/mémoire et des règles Sigma/Snort/YARA.
          </p>
        </div>
        <Button size="sm" variant="secondary" loading={loading} icon={<RefreshCw size={14} />} onClick={() => void loadAll()}>
          Actualiser
        </Button>
      </div>

      {error && <ErrorAlert message={error} />}

      <div className="card stack">
        <h2 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Paramètres globaux</h2>
        <div className="cluster" style={{ gap: "1.5rem", fontSize: "var(--text-sm)" }}>
          <label className="cluster" style={{ cursor: "pointer" }}>
            <input type="checkbox" checked={offlineVal} onChange={(e) => setOfflineVal(e.target.checked)} />
            <span>Mode hors-ligne global (aucun appel API externe)</span>
          </label>
          <label className="cluster" style={{ cursor: "pointer" }}>
            <input type="checkbox" checked={mlEnabled} onChange={(e) => setMlEnabled(e.target.checked)} />
            <span>Scoring ML LightGBM pour les URLs</span>
          </label>
          <label className="cluster">
            <span>Timeout par source (s) :</span>
            <input
              type="number"
              min={1}
              max={120}
              value={timeoutVal}
              onChange={(e) => setTimeoutVal(Number(e.target.value) || 10)}
              className="input"
              style={{ inlineSize: "5.5rem", minBlockSize: "var(--control-sm)" }}
            />
          </label>
        </div>
        <div>
          <Button size="sm" loading={saving} icon={<Save size={14} />} onClick={() => void handleSaveGlobal()}>
            Enregistrer les paramètres globaux
          </Button>
        </div>
      </div>

      {status && (
        <div className="two-col-grid">
          <div className="card stack">
            <div className="cluster">
              <Database size={18} aria-hidden="true" style={{ color: "var(--color-accent)" }} />
              <h2 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Gestion du Cache</h2>
            </div>
            <div className="two-col-grid">
              <StatCard label="Entrées SQLite" value={Number(status.cache.sqlite?.total_entries ?? 0)} />
              <StatCard label="Cache RAM (valides)" value={status.cache.memory.valid} />
            </div>
            <div className="cluster">
              <Button
                size="sm"
                variant="secondary"
                onClick={async () => {
                  await api.cleanupCache();
                  onStatusMessage("Entrées expirées nettoyées.");
                  await loadAll();
                }}
              >
                Nettoyer expirés
              </Button>
              <Button
                size="sm"
                variant="danger"
                icon={<Trash2 size={14} />}
                onClick={async () => {
                  await api.clearCache();
                  onStatusMessage("Caches SQLite et RAM vidés.");
                  await loadAll();
                }}
              >
                Vider tout le cache
              </Button>
            </div>
          </div>

          <div className="card stack">
            <div className="cluster">
              <ShieldCheck size={18} aria-hidden="true" style={{ color: "var(--color-accent)" }} />
              <h2 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Règles de détection</h2>
            </div>
            <div style={{ fontSize: "var(--text-sm)" }} className="stack">
              <div>Sigma : {status.engines.sigma.status}</div>
              <div>Snort IDS : {status.engines.snort.status}</div>
              <div>YARA : {status.engines.yara.status}</div>
            </div>
            <div className="cluster">
              <Button
                size="sm"
                variant="secondary"
                onClick={async () => {
                  await api.reloadRules();
                  onStatusMessage("Règles rechargées depuis le disque.");
                  await loadAll();
                }}
              >
                Recharger depuis le disque
              </Button>
              <Button
                size="sm"
                loading={rulesJob?.status === "running"}
                onClick={async () => {
                  const job = await api.triggerRulesUpdate();
                  setRulesJob(job);
                }}
              >
                Mettre à jour (SigmaHQ / YARA / ET)
              </Button>
            </div>
            {rulesJob && (
              <div className="card-subtle mono" style={{ fontSize: "var(--text-xs)" }}>
                Job {rulesJob.id} : {rulesJob.status}
                {rulesJob.error ? ` — ${rulesJob.error}` : ""}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="card stack">
        <div className="cluster">
          <KeyRound size={18} aria-hidden="true" style={{ color: "var(--color-accent)" }} />
          <h2 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
            Sources de Threat Intelligence (12)
          </h2>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th scope="col">Source</th>
                <th scope="col">État</th>
                <th scope="col">Clé API</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {sources.map((src) => (
                <tr key={src.id}>
                  <td>
                    <div className="mono" style={{ fontWeight: 600 }}>{src.id}</div>
                    <div style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>{src.api_url}</div>
                  </td>
                  <td>
                    <span className="badge" data-tone={src.available ? "success" : src.enabled ? "warning" : undefined}>
                      {src.available ? "Opérationnelle" : src.enabled ? "Clé manquante" : "Désactivée"}
                    </span>
                  </td>
                  <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                    {!src.requires_key ? "Non requise" : src.has_key ? src.key_preview : "Absente"}
                  </td>
                  <td>
                    {editingId === src.id ? (
                      <div className="cluster">
                        <input
                          type="password"
                          className="input"
                          aria-label={`Nouvelle clé API pour ${src.id}`}
                          placeholder="Coller la clé API"
                          value={keyDraft}
                          onChange={(e) => setKeyDraft(e.target.value)}
                          style={{ inlineSize: "13rem", minBlockSize: "var(--control-sm)" }}
                        />
                        <Button size="sm" onClick={() => void handleSaveKey(src.id)}>
                          Sauver
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => setEditingId(null)}>
                          Annuler
                        </Button>
                      </div>
                    ) : (
                      <div className="cluster">
                        <Button size="sm" variant="secondary" onClick={() => void handleToggleSource(src)}>
                          {src.enabled ? "Désactiver" : "Activer"}
                        </Button>
                        {src.requires_key && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => {
                              setEditingId(src.id);
                              setKeyDraft("");
                            }}
                          >
                            Modifier la clé
                          </Button>
                        )}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
