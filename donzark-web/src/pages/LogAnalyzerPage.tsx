import { useState } from "react";
import { ScrollText, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

type FlaggedSourceEntry = {
  name: string;
  verdict?: string;
  detections?: string | null;
  score?: number | null;
};

type CheckedSourceEntry = {
  name: string;
  verdict: string;
  detections?: string | null;
  score?: number | null;
  error?: string | null;
};

type EnrichedIocEntry = {
  value: string;
  occurrences: number;
  enriched: boolean;
  error?: string;
  level?: string;
  score?: number;
  risk_factors?: string[];
  flagged_sources: FlaggedSourceEntry[];
  sources: CheckedSourceEntry[];
  sources_summary?: {
    checked?: number;
    flagged?: number;
    clean?: number;
    unknown?: number;
    error?: number;
  };
};

type RawAnalysisIoc = {
  ip?: string;
  domain?: string;
  occurrences?: number;
  error?: string;
  risk?: {
    level?: string;
    score?: number;
    risk_factors?: string[];
    flagged_sources?: string[];
    total_checked?: number;
  };
  flagged_sources?: FlaggedSourceEntry[];
  sources?: CheckedSourceEntry[];
  sources_summary?: {
    checked?: number;
    flagged?: number;
    clean?: number;
    unknown?: number;
    error?: number;
  };
};

function mergeAllIocs(
  extractedTop: Array<{ value: string; occurrences: number }> | undefined,
  analyzed: RawAnalysisIoc[] | undefined,
  kind: "ip" | "domain",
): EnrichedIocEntry[] {
  const byValue = new Map<string, EnrichedIocEntry>();

  for (const item of extractedTop || []) {
    const key = kind === "domain" ? item.value.toLowerCase() : item.value;
    byValue.set(key, {
      value: item.value,
      occurrences: item.occurrences,
      enriched: false,
      flagged_sources: [],
      sources: [],
    });
  }

  for (const a of analyzed || []) {
    const rawVal = kind === "ip" ? a.ip : a.domain;
    if (!rawVal) continue;
    const key = kind === "domain" ? rawVal.toLowerCase() : rawVal;
    const existing = byValue.get(key);

    const detailedFlagged =
      a.flagged_sources && a.flagged_sources.length > 0
        ? a.flagged_sources
        : (a.risk?.flagged_sources || []).map((name) => ({ name, verdict: "SUSPICIOUS" }));

    const checkedCount =
      a.sources_summary?.checked ??
      a.risk?.total_checked ??
      (a.sources
        ? a.sources.filter((s) => !["ERROR", "NOT_SUPPORTED", "UNKNOWN"].includes(String(s.verdict).toUpperCase())).length
        : undefined);

    const flaggedCount = detailedFlagged.length;
    const computedLevel = a.error
      ? "ERROR"
      : flaggedCount === 0 && typeof a.risk?.level === "string" && a.risk.level === "SUSPICIOUS" && checkedCount !== undefined && checkedCount >= 0
        ? checkedCount === 0
          ? "UNKNOWN"
          : "CLEAN"
        : a.risk?.level || (checkedCount === 0 ? "UNKNOWN" : "CLEAN");

    byValue.set(key, {
      value: rawVal,
      occurrences: a.occurrences ?? existing?.occurrences ?? 0,
      enriched: true,
      error: a.error,
      level: computedLevel,
      score: a.risk?.score,
      risk_factors: a.risk?.risk_factors || [],
      flagged_sources: detailedFlagged,
      sources: a.sources || [],
      sources_summary: a.sources_summary ?? (checkedCount !== undefined ? { checked: checkedCount, flagged: flaggedCount } : undefined),
    });
  }

  return Array.from(byValue.values()).sort((x, y) => y.occurrences - x.occurrences);
}

function IocEnrichmentTable({
  title,
  columnLabel,
  entries,
}: {
  title: string;
  columnLabel: string;
  entries: EnrichedIocEntry[];
}) {
  const [verdictFilter, setVerdictFilter] = useState<"ALL" | "FLAGGED" | "CLEAN" | "UNVERIFIED">("ALL");

  const enrichedCount = entries.filter((e) => e.enriched).length;
  const flaggedCount = entries.filter(
    (e) => e.flagged_sources.length > 0 || ["MALICIOUS", "HIGH_RISK", "SUSPICIOUS"].includes((e.level || "").toUpperCase()),
  ).length;

  const filtered = entries.filter((e) => {
    const lvl = (e.level || "").toUpperCase();
    const isFlagged = e.flagged_sources.length > 0 || ["MALICIOUS", "HIGH_RISK", "SUSPICIOUS"].includes(lvl);
    if (verdictFilter === "FLAGGED") return isFlagged;
    if (verdictFilter === "CLEAN") return e.enriched && !isFlagged && lvl === "CLEAN";
    if (verdictFilter === "UNVERIFIED") return !e.enriched || lvl === "UNKNOWN" || lvl === "ERROR";
    return true;
  });

  return (
    <div className="card stack">
      <div className="split" style={{ flexWrap: "wrap", gap: "0.75rem" }}>
        <div className="cluster" style={{ gap: "0.5rem" }}>
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
            {title} ({entries.length})
          </h3>
          <span className="badge tabular-nums">{enrichedCount} vérifiés</span>
          {flaggedCount > 0 && (
            <span className="badge tabular-nums" data-tone="warning">
              {flaggedCount} signalés
            </span>
          )}
        </div>
        <label className="cluster" style={{ fontSize: "var(--text-xs)", gap: "0.4rem" }}>
          <span>Filtre :</span>
          <select
            className="select"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as "ALL" | "FLAGGED" | "CLEAN" | "UNVERIFIED")}
            style={{ inlineSize: "auto", minBlockSize: "var(--control-sm)" }}
          >
            <option value="ALL">Tous ({entries.length})</option>
            <option value="FLAGGED">Signalés ({flaggedCount})</option>
            <option value="CLEAN">Clean</option>
            <option value="UNVERIFIED">Unknown / Non vérifiés</option>
          </select>
        </label>
      </div>

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{columnLabel}</th>
              <th scope="col">Occ.</th>
              <th scope="col">Verdict</th>
              <th scope="col">Sources ayant signalé</th>
              <th scope="col">Détail vérifications</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} style={{ color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
                  Aucun élément pour ce filtre.
                </td>
              </tr>
            ) : (
              filtered.map((item) => {
                const checkedCount = item.sources_summary?.checked;
                const cleanCount = item.sources_summary?.clean;
                const errCount = item.sources_summary?.error;
                return (
                  <tr key={item.value}>
                    <td className="mono" style={{ wordBreak: "break-all" }}>{item.value}</td>
                    <td className="tabular-nums">{item.occurrences}</td>
                    <td>
                      {item.enriched ? (
                        <RiskBadge level={item.level} />
                      ) : (
                        <span className="badge">NON VÉRIFIÉ</span>
                      )}
                    </td>
                    <td style={{ fontSize: "var(--text-xs)" }}>
                      {item.error ? (
                        <span style={{ color: "var(--color-danger)" }}>{item.error}</span>
                      ) : item.flagged_sources.length > 0 ? (
                        <div className="cluster" style={{ gap: "0.35rem", flexWrap: "wrap" }}>
                          {item.flagged_sources.map((src, idx) => (
                            <span
                              key={`${src.name}-${idx}`}
                              className="badge"
                              data-tone={String(src.verdict).toUpperCase() === "MALICIOUS" ? "danger" : "warning"}
                              title={src.detections || src.verdict}
                            >
                              <strong>{src.name}</strong>
                              {src.detections ? ` · ${src.detections}` : ""}
                            </span>
                          ))}
                        </div>
                      ) : item.enriched ? (
                        <span style={{ color: "var(--color-fg-muted)" }}>
                          Aucune source{typeof checkedCount === "number" ? ` (${checkedCount} vérifiées)` : ""}
                        </span>
                      ) : (
                        <span style={{ color: "var(--color-fg-muted)" }}>—</span>
                      )}
                    </td>
                    <td style={{ fontSize: "var(--text-xs)" }}>
                      {item.sources.length > 0 ? (
                        <details>
                          <summary style={{ cursor: "pointer", color: "var(--color-fg-muted)", whiteSpace: "nowrap" }}>
                            {item.sources.length} sources
                            {typeof cleanCount === "number" ? ` · ${cleanCount} clean` : ""}
                            {typeof errCount === "number" && errCount > 0 ? ` · ${errCount} err.` : ""}
                          </summary>
                          <div className="stack" style={{ gap: "0.25rem", marginTop: "0.35rem" }}>
                            {item.sources.map((s, idx) => (
                              <div key={`${s.name}-${idx}`} className="cluster" style={{ gap: "0.35rem" }}>
                                <span style={{ fontWeight: 500 }}>{s.name}</span>
                                <RiskBadge level={s.verdict} />
                                <span className="mono" style={{ color: "var(--color-fg-muted)" }}>
                                  {s.error ? s.error : s.detections || "—"}
                                </span>
                              </div>
                            ))}
                          </div>
                        </details>
                      ) : item.risk_factors && item.risk_factors.length > 0 ? (
                        <span style={{ color: "var(--color-fg-muted)" }}>
                          {item.risk_factors.join(" · ")}
                        </span>
                      ) : (
                        <span style={{ color: "var(--color-fg-muted)" }}>—</span>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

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

  const logStats = (result?.log_stats || {}) as {
    total_lines?: number;
    data_lines?: number;
    event_count?: number;
    corrupt_records?: number;
    truncated?: boolean;
    file_size?: number;
    format?: string;
    top_event_ids?: Array<{ event_id: string; count: number }>;
    channels?: Array<{ channel: string; count: number }>;
  };
  const extracted = (result?.extracted_iocs || {}) as Record<
    string,
    { count?: number; top?: Array<{ value: string; occurrences: number }> } & Record<string, unknown>
  >;
  const sigma = (result?.sigma || {}) as {
    error?: string;
    rules_loaded?: number;
    lines_scanned?: number;
    total_matches?: number;
    source_format?: string;
    corrupt_records?: number;
    truncated?: boolean;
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
    ips?: RawAnalysisIoc[];
    domains?: RawAnalysisIoc[];
  };
  const allIps = mergeAllIocs(extracted.ips?.top, analysis.ips, "ip");
  const privateIps = extracted.private_ips?.top || [];
  const allDomains = mergeAllIocs(extracted.domains?.top, analysis.domains, "domain");

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Analyse de logs &amp; Règles Sigma
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Extraction haute vitesse Rust (`log_analyzer_rs` mmap), détection SigmaHQ (3 684 règles via `sigma_rs`) et enrichissement TI des IOCs.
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
              Fichier de log (.log, .evtx, .txt, .json, IIS W3C, syslog...)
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
            placeholder="/var/log/nginx/access.log"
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
            <StatCard
              label={logStats.format === "evtx" ? "Événements EVTX" : "Lignes totales"}
              value={logStats.event_count ?? logStats.total_lines ?? sigma.lines_scanned ?? 0}
              hint={
                logStats.format
                  ? `Format : ${logStats.format.toUpperCase()}${
                      logStats.corrupt_records ? ` · ${logStats.corrupt_records} corrompus` : ""
                    }${logStats.truncated ? " · tronqué" : ""}`
                  : undefined
              }
            />
            <StatCard
              label="IPs publiques / internes"
              value={`${extracted.ips?.count ?? 0} / ${extracted.private_ips?.count ?? 0}`}
              hint="Seules les IPs publiques sont enrichies via TI"
            />
            <StatCard label="URLs / Domaines" value={`${extracted.urls?.count ?? 0} / ${extracted.domains?.count ?? 0}`} />
            <StatCard
              label="Alertes Sigma"
              value={sigma.error ? "Erreur" : sigma.total_matches ?? 0}
              hint={
                sigma.error
                  ? "Échec du scan Sigma"
                  : `${sigma.rules_loaded ?? 0} règles · ${sigma.scan_duration_ms ?? 0} ms`
              }
              icon={<ShieldAlert size={18} />}
            />
          </div>

          {sigma.error && <ErrorAlert message={`Erreur moteur Sigma : ${sigma.error}`} />}

          {logStats.format === "evtx" && (logStats.top_event_ids?.length || logStats.channels?.length) ? (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Résumé Windows EVTX
              </h3>
              {logStats.channels && logStats.channels.length > 0 && (
                <div className="cluster">
                  {logStats.channels.map((ch) => (
                    <span key={ch.channel} className="badge mono">
                      {ch.channel} ({ch.count})
                    </span>
                  ))}
                </div>
              )}
              {logStats.top_event_ids && logStats.top_event_ids.length > 0 && (
                <div className="cluster">
                  {logStats.top_event_ids.map((e) => (
                    <span key={e.event_id} className="badge mono">
                      EventID {e.event_id} : {e.count}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ) : null}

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

          {(allIps.length > 0 || privateIps.length > 0 || allDomains.length > 0) && (
            <div className="stack">
              {allIps.length > 0 && (
                <IocEnrichmentTable
                  title="Adresses IP publiques extraites"
                  columnLabel="IP"
                  entries={allIps}
                />
              )}
              {privateIps.length > 0 && (
                <div className="card stack">
                  <div>
                    <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                      Adresses IP internes / privées ({privateIps.length})
                    </h3>
                    <p style={{ margin: "0.25rem 0 0", fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
                      Conservées pour l&apos;investigation locale (mouvement latéral, tunneling RDP) — jamais transmises aux APIs TI externes.
                    </p>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th scope="col">Adresse IP</th>
                          <th scope="col">Occurrences</th>
                        </tr>
                      </thead>
                      <tbody>
                        {privateIps.map((item) => (
                          <tr key={item.value}>
                            <td className="mono">{item.value}</td>
                            <td className="tabular-nums">{item.occurrences}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
              {allDomains.length > 0 && (
                <IocEnrichmentTable
                  title="Noms de domaine extraits"
                  columnLabel="Domaine"
                  entries={allDomains}
                />
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
