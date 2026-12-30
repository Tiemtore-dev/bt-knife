import { useState } from "react";
import { Clock, Download, FileCode2, FileJson, FileSpreadsheet, Globe, Shield } from "lucide-react";
import { api } from "../api/client";
import type { ExportFormat, GenericAnalysisResult, SourceCheckResult } from "../types/btknife";
import { Button, ErrorAlert, RiskBadge } from "./ui";

const EXPORT_FORMATS: Array<{ id: ExportFormat; label: string; icon: typeof Download }> = [
  { id: "stix2", label: "STIX 2.1", icon: Shield },
  { id: "misp", label: "MISP", icon: Globe },
  { id: "csv", label: "CSV", icon: FileSpreadsheet },
  { id: "json", label: "JSON", icon: FileJson },
  { id: "html", label: "HTML", icon: FileCode2 },
];

export function ResultHeaderAndSources({
  result,
  onStatusMessage,
}: {
  result: GenericAnalysisResult;
  onStatusMessage?: (msg: string) => void;
}) {
  const [exporting, setExporting] = useState<ExportFormat | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const target = result.target;
  const risk = result.risk;
  const meta = result.meta;
  const sources = (result.sources || []) as SourceCheckResult[];
  const threats = (result.threats || []) as string[];
  const riskFactors = risk?.risk_factors || [];

  const handleExport = async (fmt: ExportFormat) => {
    setExporting(fmt);
    setExportError(null);
    try {
      await api.exportDownload(result, fmt);
      onStatusMessage?.(`Export ${fmt.toUpperCase()} téléchargé.`);
    } catch (e) {
      setExportError(e instanceof Error ? e.message : "Erreur d'export");
    } finally {
      setExporting(null);
    }
  };

  return (
    <div className="stack">
      <div className="card stack">
        <div className="split">
          <div className="stack" style={{ gap: "0.25rem" }}>
            <div className="cluster">
              <span className="badge">{(target?.type || "ANALYSE").toUpperCase()}</span>
              {risk && <RiskBadge level={risk.level} />}
              {typeof risk?.score === "number" && (
                <span className="badge tabular-nums">Score : {risk.score.toFixed(2)} / 1.00</span>
              )}
            </div>
            <h2 className="mono" style={{ fontSize: "var(--text-lg)", fontWeight: 600, wordBreak: "break-all" }}>
              {target?.filename || target?.value || "Résultat"}
            </h2>
          </div>

          <div className="cluster" style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
            {meta?.scan_date && <span>Date : {meta.scan_date.slice(0, 19).replace("T", " ")}</span>}
            {typeof meta?.scan_duration_ms === "number" && (
              <span className="cluster tabular-nums" style={{ gap: "0.25rem" }}>
                <Clock size={13} aria-hidden="true" />
                {meta.scan_duration_ms} ms
              </span>
            )}
          </div>
        </div>

        {(riskFactors.length > 0 || threats.length > 0) && (
          <div className="card-subtle stack" style={{ gap: "0.4rem" }}>
            <div style={{ fontSize: "var(--text-xs)", fontWeight: 600, color: "var(--color-fg-muted)" }}>
              Indicateurs et menaces détectés
            </div>
            <ul style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-sm)" }}>
              {[...riskFactors, ...threats].map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="split">
          <div className="cluster" role="group" aria-label="Exporter les résultats selon les normes">
            <span style={{ fontSize: "var(--text-xs)", fontWeight: 600, color: "var(--color-fg-muted)", marginInlineEnd: "0.25rem" }}>
              Exports normalisés :
            </span>
            {EXPORT_FORMATS.map(({ id, label, icon: Icon }) => (
              <Button
                key={id}
                size="sm"
                variant={id === "stix2" || id === "misp" ? "secondary" : "ghost"}
                loading={exporting === id}
                loadingLabel={`Export ${label}`}
                icon={<Icon size={14} />}
                onClick={() => handleExport(id)}
              >
                {label}
              </Button>
            ))}
          </div>

          <Button size="sm" variant="ghost" aria-expanded={showRaw} onClick={() => setShowRaw((v) => !v)}>
            {showRaw ? "Masquer JSON brut" : "Afficher JSON brut"}
          </Button>
        </div>

        {exportError && <ErrorAlert message={exportError} />}
      </div>

      {sources.length > 0 && (
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600 }}>
            Sources de Threat Intelligence ({sources.length})
          </h3>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Source</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Détections / Détail</th>
                  <th scope="col">Score</th>
                  <th scope="col">Latence</th>
                </tr>
              </thead>
              <tbody>
                {sources.map((src, i) => (
                  <tr key={`${src.name}-${i}`}>
                    <td style={{ fontWeight: 500 }}>{src.name}</td>
                    <td>
                      <RiskBadge level={src.verdict} />
                    </td>
                    <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                      {src.error ? (
                        <span style={{ color: "var(--color-danger)" }}>{src.error}</span>
                      ) : (
                        src.detections || "—"
                      )}
                    </td>
                    <td className="tabular-nums">
                      {typeof src.score === "number" ? src.score.toFixed(2) : "—"}
                    </td>
                    <td className="tabular-nums">
                      {typeof src.response_time_ms === "number" ? `${src.response_time_ms} ms` : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {showRaw && (
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600 }}>Payload JSON brut</h3>
          <pre
            className="mono"
            style={{
              margin: 0,
              padding: "1rem",
              borderRadius: "var(--radius-md)",
              background: "var(--color-surface-2)",
              fontSize: "var(--text-xs)",
              overflowX: "auto",
              maxBlockSize: "26rem",
            }}
          >
            {JSON.stringify(result, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
