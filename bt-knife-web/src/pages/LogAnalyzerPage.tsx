import { useState } from "react";
import { ScrollText, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

export function LogAnalyzerPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [sourceMode, setSourceMode] = useState<"upload" | "local">("upload");
  const [file, setFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [extractOnly, setExtractOnly] = useState(false);
  const [runSigma, setRunSigma] = useState(true);
  const [maxIocs, setMaxIocs] = useState(50);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GenericAnalysisResult | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    const offline = globalOffline ? true : null;

    if (sourceMode === "upload") {
      if (!file) {
        setError("Sélectionnez un fichier de log.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeLogUpload(file, {
          extract_only: extractOnly,
          run_sigma: runSigma,
          max_iocs: maxIocs,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse log");
      } finally {
        setLoading(false);
      }
    } else {
      if (!localPath.trim()) {
        setError("Indiquez le chemin du fichier de log.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeLogLocal({
          local_path: localPath.trim(),
          extract_only: extractOnly,
          run_sigma: runSigma,
          max_iocs: maxIocs,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse log local");
      } finally {
        setLoading(false);
      }
    }
  };

  const logStats = (result?.log_stats || {}) as { total_lines?: number; file_size?: number };
  const extracted = (result?.extracted_iocs || {}) as Record<
    string,
    { count?: number; top?: Array<{ value: string; occurrences: number }> } & Record<string, unknown>
  >;
  const sigma = (result?.sigma || {}) as {
    rules_loaded?: number;
    lines_scanned?: number;
    total_matches?: number;
    scan_duration_ms?: number;
    alerts?: Array<{
      rule: string;
      id: string;
      level: string;
      description?: string;
      tags?: string[];
      first_seen_line?: number;
      sample_line?: string;
    }>;
  };
  const analysis = (result?.analysis || {}) as {
    ips?: Array<{ ip: string; occurrences: number; risk?: { level?: string; score?: number } }>;
    domains?: Array<{ domain: string; occurrences: number; risk?: { level?: string; score?: number } }>;
  };

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Analyse de logs &amp; Règles Sigma
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Extraction haute vitesse Rust (`log_analyzer_rs` mmap), détection SigmaHQ (3 564+ règles via `sigma_rs`) et enrichissement TI des IOCs.
        </p>
      </div>

      <form className="card stack" onSubmit={(e) => void handleAnalyze(e)}>
        <div className="tablist" role="tablist" aria-label="Source du fichier de log">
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
            <label className="field-label" htmlFor="log-upload-input">
              Fichier de log (.log, .txt, .json, syslog...)
            </label>
            <input
              id="log-upload-input"
              type="file"
              className="input"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </div>
        ) : (
          <TextField
            label="Chemin local du fichier de log"
            placeholder="/Users/.../demo/sample_access.log"
            value={localPath}
            onChange={(e) => setLocalPath(e.target.value)}
          />
        )}

        <div className="split">
          <div className="cluster" style={{ fontSize: "var(--text-sm)" }}>
            <label className="cluster" style={{ cursor: "pointer" }}>
              <input type="checkbox" checked={runSigma} onChange={(e) => setRunSigma(e.target.checked)} />
              <span>Scanner avec les règles Sigma</span>
            </label>
            <label className="cluster" style={{ cursor: "pointer" }}>
              <input type="checkbox" checked={extractOnly} onChange={(e) => setExtractOnly(e.target.checked)} />
              <span>Extraction locale uniquement (sans appels TI)</span>
            </label>
            <label className="cluster">
              <span>Max IOCs :</span>
              <input
                type="number"
                min={1}
                max={200}
                value={maxIocs}
                onChange={(e) => setMaxIocs(Number(e.target.value) || 50)}
                className="input"
                style={{ inlineSize: "5.5rem", minBlockSize: "var(--control-sm)" }}
              />
            </label>
          </div>
          <Button type="submit" loading={loading} loadingLabel="Analyse du log en cours" icon={<ScrollText size={15} />}>
            Analyser le log
          </Button>
        </div>

        {error && <ErrorAlert message={error} />}
      </form>

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />

          <div className="auto-grid">
            <StatCard label="Lignes totales" value={logStats.total_lines ?? sigma.lines_scanned ?? 0} />
            <StatCard label="IPs uniques" value={extracted.ips?.count ?? 0} />
            <StatCard label="URLs / Domaines" value={`${extracted.urls?.count ?? 0} / ${extracted.domains?.count ?? 0}`} />
            <StatCard
              label="Alertes Sigma"
              value={sigma.total_matches ?? 0}
              hint={`${sigma.rules_loaded ?? 0} règles · ${sigma.scan_duration_ms ?? 0} ms`}
              icon={<ShieldAlert size={18} />}
            />
          </div>

          {sigma.alerts && sigma.alerts.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Alertes Sigma ({sigma.alerts.length} règles distinctes)
              </h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Sévérité</th>
                      <th scope="col">Règle</th>
                      <th scope="col">Ligne</th>
                      <th scope="col">Tags MITRE</th>
                      <th scope="col">Extrait</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sigma.alerts.map((a, idx) => (
                      <tr key={`${a.id}-${idx}`}>
                        <td><RiskBadge level={a.level} /></td>
                        <td>
                          <div style={{ fontWeight: 600 }}>{a.rule}</div>
                          {a.description && (
                            <div style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
                              {a.description}
                            </div>
                          )}
                        </td>
                        <td className="tabular-nums">{a.first_seen_line ?? "—"}</td>
                        <td>
                          <div className="cluster">
                            {(a.tags || []).slice(0, 4).map((t) => (
                              <span key={t} className="badge mono">{t}</span>
                            ))}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: "var(--text-xs)", maxWidth: "22rem", overflowWrap: "anywhere" }}>
                          {a.sample_line || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {((analysis.ips && analysis.ips.length > 0) || (analysis.domains && analysis.domains.length > 0)) && (
            <div className="two-col-grid">
              {analysis.ips && analysis.ips.length > 0 && (
                <div className="card stack">
                  <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Top IPs enrichies</h3>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr><th scope="col">IP</th><th scope="col">Occ.</th><th scope="col">Risque</th></tr>
                      </thead>
                      <tbody>
                        {analysis.ips.map((ip) => (
                          <tr key={ip.ip}>
                            <td className="mono">{ip.ip}</td>
                            <td className="tabular-nums">{ip.occurrences}</td>
                            <td><RiskBadge level={ip.risk?.level} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
              {analysis.domains && analysis.domains.length > 0 && (
                <div className="card stack">
                  <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Top Domaines enrichis</h3>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr><th scope="col">Domaine</th><th scope="col">Occ.</th><th scope="col">Risque</th></tr>
                      </thead>
                      <tbody>
                        {analysis.domains.map((d) => (
                          <tr key={d.domain}>
                            <td className="mono">{d.domain}</td>
                            <td className="tabular-nums">{d.occurrences}</td>
                            <td><RiskBadge level={d.risk?.level} /></td>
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
      )}
    </div>
  );
}
