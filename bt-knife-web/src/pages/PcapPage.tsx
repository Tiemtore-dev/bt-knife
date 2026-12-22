import { useState } from "react";
import { Network, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

export function PcapPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [sourceMode, setSourceMode] = useState<"upload" | "local">("upload");
  const [file, setFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [autoAnalyze, setAutoAnalyze] = useState(true);
  const [maxIocs, setMaxIocs] = useState(20);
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
        setError("Sélectionnez un fichier .pcap, .pcapng ou .cap.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzePcapUpload(file, {
          auto_analyze: autoAnalyze,
          max_iocs: maxIocs,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse PCAP");
      } finally {
        setLoading(false);
      }
    } else {
      if (!localPath.trim()) {
        setError("Indiquez le chemin du fichier PCAP.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzePcapLocal({
          local_path: localPath.trim(),
          auto_analyze: autoAnalyze,
          max_iocs: maxIocs,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'analyse PCAP local");
      } finally {
        setLoading(false);
      }
    }
  };

  const network = (result?.network || {}) as {
    total_packets?: number;
    protocols?: Record<string, number>;
    top_dst_ports?: Record<string, number>;
    statistics?: Record<string, number>;
  };
  const conversations = (result?.conversations || []) as Array<Record<string, unknown>>;
  const snort = (result?.snort_ids || {}) as {
    rules_loaded?: number;
    packets_scanned?: number;
    total_alerts?: number;
    scan_duration_ms?: number;
    alerts?: Array<Record<string, unknown>>;
    summary_by_priority?: Record<string, number>;
  };
  const dns = (result?.dns || {}) as { queries?: string[] };
  const http = (result?.http || {}) as {
    requests?: Array<{ method?: string; host?: string; path?: string; user_agent?: string }>;
    user_agents?: string[];
  };

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Analyse réseau PCAP &amp; Snort/Suricata IDS
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Inspection Scapy des paquets, conversations réseau, DNS/HTTP, détection IDS Snort (7 448 règles) et enrichissement TI des IOCs extraits.
        </p>
      </div>

      <form className="card stack" onSubmit={(e) => void handleAnalyze(e)}>
        <div className="tablist" role="tablist" aria-label="Source de la capture PCAP">
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "upload"}
            className="tab-btn"
            onClick={() => setSourceMode("upload")}
          >
            <Upload size={15} aria-hidden="true" />
            <span>Upload PCAP</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "local"}
            className="tab-btn"
            onClick={() => setSourceMode("local")}
          >
            <Network size={15} aria-hidden="true" />
            <span>Chemin local</span>
          </button>
        </div>

        {sourceMode === "upload" ? (
          <div className="field">
            <label className="field-label" htmlFor="pcap-upload-input">
              Capture réseau (.pcap, .pcapng, .cap)
            </label>
            <input
              id="pcap-upload-input"
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="input"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </div>
        ) : (
          <TextField
            label="Chemin local du fichier PCAP"
            placeholder="/Users/.../demo/capture.pcap"
            value={localPath}
            onChange={(e) => setLocalPath(e.target.value)}
          />
        )}

        <div className="split">
          <div className="cluster" style={{ fontSize: "var(--text-sm)" }}>
            <label className="cluster" style={{ cursor: "pointer" }}>
              <input type="checkbox" checked={autoAnalyze} onChange={(e) => setAutoAnalyze(e.target.checked)} />
              <span>Auto-analyser les IOCs via TI</span>
            </label>
            <label className="cluster">
              <span>Max IOCs :</span>
              <input
                type="number"
                min={1}
                max={100}
                value={maxIocs}
                onChange={(e) => setMaxIocs(Number(e.target.value) || 20)}
                className="input"
                style={{ inlineSize: "5.5rem", minBlockSize: "var(--control-sm)" }}
              />
            </label>
          </div>
          <Button type="submit" loading={loading} loadingLabel="Analyse PCAP en cours" icon={<Network size={15} />}>
            Analyser la capture
          </Button>
        </div>

        {error && <ErrorAlert message={error} />}
      </form>

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />

          <div className="auto-grid">
            <StatCard label="Paquets" value={network.total_packets ?? 0} />
            <StatCard label="Requêtes DNS" value={network.statistics?.dns_queries ?? dns.queries?.length ?? 0} />
            <StatCard label="Requêtes HTTP" value={http.requests?.length ?? 0} />
            <StatCard
              label="Alertes Snort IDS"
              value={snort.total_alerts ?? 0}
              hint={`${snort.rules_loaded ?? 0} règles · ${snort.scan_duration_ms ?? 0} ms`}
              icon={<ShieldAlert size={18} />}
            />
          </div>

          {snort.alerts && snort.alerts.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Alertes Snort / Suricata IDS (top {snort.alerts.length} / {snort.total_alerts})
              </h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Priorité</th>
                      <th scope="col">SID</th>
                      <th scope="col">Message</th>
                      <th scope="col">Flux (Src → Dst)</th>
                      <th scope="col">Catégorie</th>
                      <th scope="col">Occ.</th>
                    </tr>
                  </thead>
                  <tbody>
                    {snort.alerts.map((a, idx) => {
                      const pri = Number(a.priority ?? 3);
                      const level = pri === 1 ? "CRITICAL" : pri === 2 ? "HIGH" : pri === 3 ? "MEDIUM" : "LOW";
                      return (
                        <tr key={idx}>
                          <td><RiskBadge level={level} /></td>
                          <td className="mono">{String(a.sid ?? "—")}</td>
                          <td>{String(a.msg ?? "—")}</td>
                          <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                            {String(a.src_ip ?? "?")}:{String(a.src_port ?? "?")} → {String(a.dst_ip ?? "?")}:{String(a.dst_port ?? "?")}
                          </td>
                          <td>{String(a.classtype ?? "—")}</td>
                          <td className="tabular-nums">{String(a.occurrences ?? 1)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {conversations.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Conversations réseau ({conversations.length})
              </h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Source</th>
                      <th scope="col">Destination</th>
                      <th scope="col">Protocole</th>
                      <th scope="col">Port Dst</th>
                      <th scope="col">Paquets</th>
                      <th scope="col">Octets</th>
                    </tr>
                  </thead>
                  <tbody>
                    {conversations.slice(0, 30).map((c, idx) => (
                      <tr key={idx}>
                        <td className="mono">{String(c.src_ip ?? "—")}</td>
                        <td className="mono">{String(c.dst_ip ?? "—")}</td>
                        <td><span className="badge">{String(c.proto ?? "—")}</span></td>
                        <td className="tabular-nums">{String(c.dst_port ?? "—")}</td>
                        <td className="tabular-nums">{String(c.packets ?? 0)}</td>
                        <td className="tabular-nums">{String(c.bytes ?? 0)}</td>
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
  );
}
