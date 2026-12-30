import { useState } from "react";
import { AlertTriangle, BrainCircuit, ScrollText, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, StatCard, TextField } from "../components/ui";

type BehavioralSummary = {
  lines_read?: number;
  events_parsed?: number;
  rejected_lines?: number;
  span_days?: number;
  train_days_requested?: number;
  train_days_effective?: number;
  train_days_auto_adjusted?: boolean;
  entities_total?: number;
  ml_active_entities?: number;
  scored_entity_days?: number;
  flagged_profiles?: Record<string, string[]>;
  sigma_lines_scanned?: number;
  sigma_hits_total?: number;
  incidents_total?: number;
  incidents_by_source?: {
    corroborated?: number;
    unknown_only?: number;
    known_only?: number;
  };
};

type BehavioralIncident = {
  source?: string;
  jour?: number;
  user?: string;
  machines?: string[];
  priorite?: number;
  sigma_rules?: string[];
  raisons?: string[];
};

type BehavioralAlert = {
  type?: string;
  entite?: string;
  jour?: number;
  priorite?: number;
  score?: number;
  nouveaute?: number;
  maturite?: string;
  ml_active?: boolean;
  rba_score?: number;
  raisons?: string[];
};

function IncidentSourceBadge({ source }: { source?: string }) {
  const norm = source || "unknown_only";
  if (norm === "corroborated") {
    return (
      <span className="badge" data-tone="danger">
        Sigma + UEBA
      </span>
    );
  }
  if (norm === "known_only") {
    return (
      <span className="badge" data-tone="info">
        Sigma seul
      </span>
    );
  }
  return (
    <span className="badge" data-tone="warning">
      UEBA seul
    </span>
  );
}

export function BehavioralPage({
  onStatusMessage,
}: {
  onStatusMessage: (msg: string) => void;
}) {
  const [sourceMode, setSourceMode] = useState<"upload" | "local">("upload");
  const [file, setFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [mode, setMode] = useState<"ml" | "baseline">("ml");
  const [mlMethod, setMlMethod] = useState<"hybrid" | "mahalanobis" | "lof" | "iforest" | "ocsvm">("hybrid");
  const [trainDays, setTrainDays] = useState(30);
  const [rbaDecay, setRbaDecay] = useState(0.55);
  const [year, setYear] = useState("");
  const [maxLines, setMaxLines] = useState(200_000);
  const [runSigma, setRunSigma] = useState(true);
  const [pseudonymize, setPseudonymize] = useState(false);
  const [incidentFilter, setIncidentFilter] = useState<"ALL" | "corroborated" | "unknown_only" | "known_only">("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GenericAnalysisResult | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);

    const parsedYear = year.trim() ? Number(year.trim()) : null;
    if (parsedYear !== null && (!Number.isInteger(parsedYear) || parsedYear < 1970 || parsedYear > 2100)) {
      setError("L'année de référence doit être comprise entre 1970 et 2100.");
      return;
    }

    if (sourceMode === "upload") {
      if (!file) {
        setError("Sélectionnez un fichier de log (syslog/SSH, Apache, Windows/Sysmon JSON, LANL, CSV, KV).");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeBehavioralUpload(file, {
          mode,
          ml_method: mlMethod,
          train_days: trainDays,
          year: parsedYear,
          run_sigma: runSigma,
          max_lines: maxLines,
          rba_decay: rbaDecay,
          pseudonymize,
        });
        setResult(res);
        onStatusMessage("Analyse comportementale terminée.");
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse comportementale");
      } finally {
        setLoading(false);
      }
    } else {
      if (!localPath.trim()) {
        setError("Indiquez le chemin local du fichier de log.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeBehavioralLocal({
          local_path: localPath.trim(),
          mode,
          ml_method: mlMethod,
          train_days: trainDays,
          year: parsedYear,
          run_sigma: runSigma,
          max_lines: maxLines,
          rba_decay: rbaDecay,
          pseudonymize,
        });
        setResult(res);
        onStatusMessage("Analyse comportementale terminée.");
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse comportementale locale");
      } finally {
        setLoading(false);
      }
    }
  };

  const summary = (result?.summary || {}) as BehavioralSummary;
  const incidents = (result?.incidents || []) as BehavioralIncident[];
  const topAlerts = (result?.top_alerts || []) as BehavioralAlert[];
  const flaggedProfiles = summary.flagged_profiles || {};
  const flaggedEntries = Object.entries(flaggedProfiles);
  const fields = (result?.fields || {}) as Record<string, unknown>;
  const fieldEntries = Object.entries(fields).filter(
    ([, val]) => Array.isArray(val) && val.length > 0,
  );
  const riskFactors = ((result?.risk as { factors?: string[] } | undefined)?.factors) || [];
  const bySource = summary.incidents_by_source || {};

  const filteredIncidents =
    incidentFilter === "ALL" ? incidents : incidents.filter((inc) => inc.source === incidentFilter);

  return (
    <div className="stack-lg">
      <div className="card cluster" style={{ gap: "1rem", alignItems: "center", flexWrap: "nowrap" }}>
        <img
          src="/ueba-chameleon.png"
          alt="Emblème du moteur comportemental UEBA — révéler les menaces camouflées"
          width={76}
          height={76}
          style={{
            borderRadius: "var(--radius-md)",
            border: "1px solid var(--color-border)",
            objectFit: "cover",
            flexShrink: 0,
            background: "#0A111F",
          }}
        />
        <div className="stack" style={{ gap: "0.25rem", minWidth: 0 }}>
          <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
            Analyse comportementale (UEBA + RBA + Sigma)
          </h1>
          <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
            Révéler les menaces camouflées dans la routine : modèles personnels indépendants par utilisateur et par machine (baseline bayésienne ou ML individuel), score cumulatif décroissant (RBA) et corroboration avec <code className="mono">sigma_rs</code>.
          </p>
        </div>
      </div>

      <form className="card stack" onSubmit={(e) => void handleAnalyze(e)}>
        <div className="tablist" role="tablist" aria-label="Source du fichier de log comportemental">
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "upload"}
            className="tab-btn"
            onClick={() => setSourceMode("upload")}
          >
            <Upload size={15} aria-hidden="true" />
            <span>Upload Log</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "local"}
            className="tab-btn"
            onClick={() => setSourceMode("local")}
          >
            <ScrollText size={15} aria-hidden="true" />
            <span>Chemin local</span>
          </button>
        </div>

        {sourceMode === "upload" ? (
          <div className="field">
            <label className="field-label" htmlFor="beh-upload-input">
              Fichier de log (syslog/SSH, Apache, Windows/Sysmon JSONL, LANL, CSV, clé=valeur)
            </label>
            <input
              id="beh-upload-input"
              type="file"
              className="input"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </div>
        ) : (
          <TextField
            label="Chemin local du fichier de log"
            placeholder="/var/log/auth.log"
            value={localPath}
            onChange={(e) => setLocalPath(e.target.value)}
          />
        )}

        <div className="two-col-grid">
          <div className="field">
            <label className="field-label" htmlFor="beh-mode">
              Mode d&apos;analyse
            </label>
            <select
              id="beh-mode"
              className="select"
              value={mode}
              onChange={(e) => setMode(e.target.value as "ml" | "baseline")}
            >
              <option value="ml">ML individuel par entité (recommandé)</option>
              <option value="baseline">Baseline statistique pure (sans ML)</option>
            </select>
            <p className="field-hint">
              {mode === "ml"
                ? "Un modèle indépendant par utilisateur et par machine (bascule auto sur la baseline si moins de 12 jours d'historique)."
                : "Profil bayésien pur : heures, paires inter-champs, transitions Markov et dérive lente CUSUM."}
            </p>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="beh-ml-method">
              Méthode ML (par entité)
            </label>
            <select
              id="beh-ml-method"
              className="select"
              value={mlMethod}
              disabled={mode !== "ml"}
              onChange={(e) =>
                setMlMethod(e.target.value as "hybrid" | "mahalanobis" | "lof" | "iforest" | "ocsvm")
              }
            >
              <option value="hybrid">Hybride consensus log1p (recommandé)</option>
              <option value="mahalanobis">Mahalanobis (LedoitWolf)</option>
              <option value="lof">LOF (Local Outlier Factor)</option>
              <option value="iforest">IsolationForest</option>
              <option value="ocsvm">One-Class SVM (RBF)</option>
            </select>
            <p className="field-hint">
              {mlMethod === "hybrid" && "Combine 4 signaux adoucis en log(1+x) : 30 % Baseline + 30 % Mahalanobis + 25 % LOF + 15 % CUSUM."}
              {mlMethod === "mahalanobis" && "Mesure l'écart multivarié aux corrélations habituelles de l'entité (matrice de covariance régularisée LedoitWolf)."}
              {mlMethod === "lof" && "Compare la densité locale d'une journée à celle des 2–10 journées habituelles les plus proches."}
              {mlMethod === "iforest" && "Isole les journées atypiques par arbres aléatoires (peut être bruité sur peu de jours par entité)."}
              {mlMethod === "ocsvm" && "Trace une frontière non linéaire RBF autour du comportement normal de chaque entité."}
            </p>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="beh-train-days">
              Jours d&apos;apprentissage (baseline)
            </label>
            <input
              id="beh-train-days"
              type="number"
              min={1}
              max={365}
              value={trainDays}
              onChange={(e) => setTrainDays(Number(e.target.value) || 30)}
              className="input"
            />
            <p className="field-hint">
              Période initiale supposée saine utilisée pour entraîner le profil de chaque entité (ajustée automatiquement si le log est plus court).
            </p>
          </div>

          <div className="field">
            <div className="split" style={{ gap: "0.5rem" }}>
              <label className="field-label" htmlFor="beh-rba-decay">
                Décroissance RBA (γ)
              </label>
              <span className="badge mono tabular-nums" data-tone="info">
                γ = {rbaDecay.toFixed(2)} · demi-vie ≈ {(Math.log(0.5) / Math.log(Math.min(0.99, Math.max(0.05, rbaDecay)))).toFixed(1)} j
              </span>
            </div>
            <input
              id="beh-rba-decay"
              type="range"
              className="range-input"
              step={0.05}
              min={0.05}
              max={0.95}
              value={rbaDecay}
              onChange={(e) => setRbaDecay(Number(e.target.value))}
            />
            <p className="field-hint">
              Mémoire du score de risque cumulatif : <code>R(t) = γ·R(t-1) + points</code>. Faible (0,2) = oublie vite ; élevé (0,85) = retient les signaux faibles sur plusieurs jours.
            </p>
          </div>
        </div>

        <details className="helper-details">
          <summary>
            <span>Options avancées (année syslog, limite de lignes, pseudonymisation)</span>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>Cliquer pour afficher</span>
          </summary>
          <div className="two-col-grid">
            <div className="field">
              <label className="field-label" htmlFor="beh-year">
                Année syslog (optionnel)
              </label>
              <input
                id="beh-year"
                type="number"
                min={1970}
                max={2100}
                placeholder="ex: 2026"
                value={year}
                onChange={(e) => setYear(e.target.value)}
                className="input"
              />
              <p className="field-hint">
                Les logs syslog/SSH (<code>Dec 30 14:22:01</code>) ne contiennent pas l&apos;année. Laissez vide pour l&apos;année courante ou précisez-la pour des archives anciennes.
              </p>
            </div>

            <div className="field">
              <label className="field-label" htmlFor="beh-max-lines">
                Plafond de lignes lues
              </label>
              <input
                id="beh-max-lines"
                type="number"
                min={10}
                max={1_000_000}
                value={maxLines}
                onChange={(e) => setMaxLines(Number(e.target.value) || 200_000)}
                className="input"
              />
              <p className="field-hint">
                Garde-fou mémoire/latence pour éviter qu&apos;un export brut de plusieurs Go ne sature le serveur local (défaut : 200 000 lignes).
              </p>
            </div>
          </div>
        </details>

        <details className="helper-details">
          <summary>
            <span>Comment le moteur entraîne un modèle propre à chaque utilisateur et machine ?</span>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--color-ueba)" }}>Guide rapide</span>
          </summary>
          <div className="stack" style={{ gap: "0.5rem", fontSize: "var(--text-sm)", color: "var(--color-fg-muted)" }}>
            <p style={{ margin: 0 }}>
              1. <strong>Séparation stricte des identités :</strong> chaque compte (<code>user:&lt;id&gt;</code>) et chaque poste/serveur (<code>host:&lt;id&gt;</code>) reçoit sa propre instance <code>EntityBaseline</code> + <code>EntityMLModel</code>. Un admin actif et un compte calme ne sont jamais comparés entre eux.
            </p>
            <p style={{ margin: 0 }}>
              2. <strong>Vecteur journalier (~15+ signaux) :</strong> volume, échecs, taux d&apos;échec, heure cyclique (sin/cos), entropie horaire, rafales (<em>burstiness</em>), machines/IPs/processus distincts, durées de session + résidus bayésiens (nouveauté, paires, Markov).
            </p>
            <p style={{ margin: 0 }}>
              3. <strong>Apprentissage &amp; anti-empoisonnement :</strong> filtrage des colonnes constantes, mise à l&apos;échelle <code>RobustScaler</code>, entraînement de <code>LedoitWolf</code> / <code>LOF</code> / <code>IForest</code> / <code>OCSVM</code> uniquement sur les jours normaux de l&apos;entité, et fusion anti-saturation <code>log1p</code> en mode <em>hybrid</em>.
            </p>
          </div>
        </details>

        <div className="split" style={{ flexWrap: "wrap", gap: "0.75rem" }}>
          <div className="cluster" style={{ fontSize: "var(--text-sm)", flexWrap: "wrap" }}>
            <label className="cluster" style={{ cursor: "pointer" }}>
              <input type="checkbox" checked={runSigma} onChange={(e) => setRunSigma(e.target.checked)} />
              <span>Coupler avec Sigma (<code className="mono">sigma_rs</code>)</span>
            </label>
            <label className="cluster" style={{ cursor: "pointer" }}>
              <input type="checkbox" checked={pseudonymize} onChange={(e) => setPseudonymize(e.target.checked)} />
              <span>Pseudonymiser (HMAC via <code className="mono">BTK_PSEUDO_KEY</code>)</span>
            </label>
          </div>
          <Button
            type="submit"
            loading={loading}
            loadingLabel="Analyse comportementale en cours"
            icon={<BrainCircuit size={15} />}
          >
            Lancer l&apos;analyse UEBA
          </Button>
        </div>

        {error && <ErrorAlert message={error} />}
      </form>

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />

          {riskFactors.length > 0 && (
            <div className="card-subtle stack" style={{ gap: "0.35rem" }}>
              <div style={{ fontSize: "var(--text-xs)", fontWeight: 600, color: "var(--color-fg-muted)" }}>
                Synthèse du couplage Sigma + UEBA
              </div>
              <div className="cluster" style={{ flexWrap: "wrap" }}>
                {riskFactors.map((f, idx) => (
                  <span key={idx} className="badge">{f}</span>
                ))}
              </div>
            </div>
          )}

          <div className="auto-grid">
            <StatCard
              label="Événements parsés"
              value={summary.events_parsed ?? 0}
              hint={`${summary.lines_read ?? 0} lues · ${summary.rejected_lines ?? 0} rejetées`}
            />
            <StatCard
              label="Entités profilées"
              value={summary.entities_total ?? 0}
              hint={`${summary.ml_active_entities ?? 0} avec ML actif`}
              icon={<BrainCircuit size={18} />}
            />
            <StatCard
              label="Fenêtre temporelle"
              value={`${summary.span_days ?? 0} j`}
              hint={
                summary.train_days_auto_adjusted
                  ? `Apprentissage ajusté : ${summary.train_days_effective} j (demandé ${summary.train_days_requested} j)`
                  : `Apprentissage : ${summary.train_days_effective ?? summary.train_days_requested ?? 0} j`
              }
            />
            <StatCard
              label="Alertes Sigma"
              value={summary.sigma_hits_total ?? 0}
              hint={`${summary.sigma_lines_scanned ?? 0} lignes scannées`}
              icon={<ShieldAlert size={18} />}
            />
            <StatCard
              label="Incidents priorisés"
              value={summary.incidents_total ?? 0}
              hint={`${bySource.corroborated ?? 0} corr. · ${bySource.unknown_only ?? 0} UEBA · ${bySource.known_only ?? 0} Sigma`}
            />
          </div>

          {flaggedEntries.length > 0 && (
            <div className="card stack">
              <div className="cluster" style={{ gap: "0.5rem" }}>
                <AlertTriangle size={18} aria-hidden="true" style={{ color: "var(--color-warning, #d97706)" }} />
                <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                  Profils douteux dès l&apos;apprentissage ({flaggedEntries.length})
                </h3>
              </div>
              <p style={{ margin: 0, fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
                Ces entités présentaient déjà des écarts statistiques forts (ex. force brute active) pendant la phase d&apos;apprentissage.
              </p>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Entité</th>
                      <th scope="col">Signaux anormaux détectés</th>
                    </tr>
                  </thead>
                  <tbody>
                    {flaggedEntries.map(([entity, reasons]) => (
                      <tr key={entity}>
                        <td className="mono">{entity}</td>
                        <td style={{ fontSize: "var(--text-xs)" }}>
                          {(Array.isArray(reasons) ? reasons : [String(reasons)]).join(" · ")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {incidents.length > 0 && (
            <div className="card stack">
              <div className="split" style={{ flexWrap: "wrap", gap: "0.75rem" }}>
                <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                  Incidents priorisés ({filteredIncidents.length} / {incidents.length})
                </h3>
                <label className="cluster" style={{ fontSize: "var(--text-xs)", gap: "0.4rem" }}>
                  <span>Origine :</span>
                  <select
                    className="select"
                    value={incidentFilter}
                    onChange={(e) =>
                      setIncidentFilter(
                        e.target.value as "ALL" | "corroborated" | "unknown_only" | "known_only",
                      )
                    }
                    style={{ inlineSize: "auto", minBlockSize: "var(--control-sm)" }}
                  >
                    <option value="ALL">Toutes ({incidents.length})</option>
                    <option value="corroborated">Sigma + UEBA ({bySource.corroborated ?? 0})</option>
                    <option value="unknown_only">UEBA seul ({bySource.unknown_only ?? 0})</option>
                    <option value="known_only">Sigma seul ({bySource.known_only ?? 0})</option>
                  </select>
                </label>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Origine</th>
                      <th scope="col">Jour</th>
                      <th scope="col">Utilisateur</th>
                      <th scope="col">Machines</th>
                      <th scope="col">Priorité</th>
                      <th scope="col">Règles Sigma</th>
                      <th scope="col">Raisons comportementales</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredIncidents.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
                          Aucun incident pour ce filtre.
                        </td>
                      </tr>
                    ) : (
                      filteredIncidents.map((inc, idx) => (
                        <tr key={`${inc.user}-${inc.jour}-${idx}`}>
                          <td><IncidentSourceBadge source={inc.source} /></td>
                          <td className="tabular-nums">J{inc.jour ?? "—"}</td>
                          <td className="mono">{inc.user || "—"}</td>
                          <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                            {(inc.machines || []).join(", ") || "—"}
                          </td>
                          <td className="tabular-nums">
                            {typeof inc.priorite === "number" ? inc.priorite.toFixed(2) : "—"}
                          </td>
                          <td style={{ fontSize: "var(--text-xs)" }}>
                            {(inc.sigma_rules || []).length > 0 ? (
                              <div className="cluster" style={{ gap: "0.25rem", flexWrap: "wrap" }}>
                                {(inc.sigma_rules || []).slice(0, 4).map((r, ri) => (
                                  <span key={ri} className="badge mono">{r}</span>
                                ))}
                              </div>
                            ) : (
                              "—"
                            )}
                          </td>
                          <td style={{ fontSize: "var(--text-xs)", maxWidth: "24rem" }}>
                            {(inc.raisons || []).join(" · ") || "—"}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {topAlerts.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Top alertes par entité ({topAlerts.length})
              </h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Type</th>
                      <th scope="col">Entité</th>
                      <th scope="col">Jour</th>
                      <th scope="col">RBA</th>
                      <th scope="col">Priorité</th>
                      <th scope="col">Score</th>
                      <th scope="col">Nouveauté</th>
                      <th scope="col">ML</th>
                      <th scope="col">Raisons</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topAlerts.map((a, idx) => (
                      <tr key={`${a.type}-${a.entite}-${a.jour}-${idx}`}>
                        <td><span className="badge">{String(a.type || "—").toUpperCase()}</span></td>
                        <td className="mono">{a.entite || "—"}</td>
                        <td className="tabular-nums">J{a.jour ?? "—"}</td>
                        <td className="tabular-nums" style={{ fontWeight: 600 }}>
                          {typeof a.rba_score === "number" ? a.rba_score.toFixed(1) : "—"}
                        </td>
                        <td className="tabular-nums">
                          {typeof a.priorite === "number" ? a.priorite.toFixed(2) : "—"}
                        </td>
                        <td className="tabular-nums">
                          {typeof a.score === "number" ? a.score.toFixed(2) : "—"}
                        </td>
                        <td className="tabular-nums">
                          {typeof a.nouveaute === "number" ? a.nouveaute.toFixed(2) : "—"}
                        </td>
                        <td>
                          {a.ml_active ? (
                            <span className="badge" data-tone="info">ML</span>
                          ) : (
                            <span className="badge">{a.maturite || "base"}</span>
                          )}
                        </td>
                        <td style={{ fontSize: "var(--text-xs)", maxWidth: "24rem" }}>
                          {(a.raisons || []).join(" · ") || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {fieldEntries.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Champs découverts automatiquement
              </h3>
              <div className="auto-grid">
                {fieldEntries.map(([group, list]) => (
                  <div key={group} className="card-subtle stack" style={{ gap: "0.35rem" }}>
                    <strong style={{ fontSize: "var(--text-xs)", textTransform: "uppercase", color: "var(--color-fg-muted)" }}>
                      {group}
                    </strong>
                    <div className="cluster" style={{ gap: "0.25rem", flexWrap: "wrap" }}>
                      {(list as string[]).map((f) => (
                        <span key={f} className="badge mono">{f}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
