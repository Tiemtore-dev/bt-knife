import { useState } from "react";
import { GitBranch, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

export function ReconstructPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [sourceMode, setSourceMode] = useState<"upload" | "local">("upload");
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [logFile, setLogFile] = useState<File | null>(null);
  const [pcapPath, setPcapPath] = useState("");
  const [logPath, setLogPath] = useState("");
  const [sevFilter, setSevFilter] = useState<string>("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GenericAnalysisResult | null>(null);

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    const offline = globalOffline ? true : null;

    if (sourceMode === "upload") {
      if (!pcapFile && !logFile) {
        setError("Fournissez au moins un fichier PCAP ou un fichier de log.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.reconstructUpload({ pcapFile, logFile, offline });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur de reconstitution");
      } finally {
        setLoading(false);
      }
    } else {
      if (!pcapPath.trim() && !logPath.trim()) {
        setError("Indiquez au moins un chemin PCAP ou log.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.reconstructLocal({
          pcap_path: pcapPath.trim() || null,
          log_path: logPath.trim() || null,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur de reconstitution locale");
      } finally {
        setLoading(false);
      }
    }
  };

  const summary = (result?.summary || {}) as Record<string, number>;
  const actors = (result?.actors || []) as Array<Record<string, unknown>>;
  const phases = (result?.phases || {}) as Record<
    string,
    { event_count: number; severity_max: string; events: Array<Record<string, unknown>> }
  >;
  const timeline = (result?.timeline || []) as Array<Record<string, unknown>>;
  const recommendations = (result?.recommendations || []) as Array<{ phase: string; actions: string[] }>;

  const filteredTimeline =
    sevFilter === "ALL" ? timeline : timeline.filter((e) => String(e.severity) === sevFilter);

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Reconstitution d&apos;attaque &amp; Kill Chain MITRE ATT&amp;CK
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Corrélation multi-source (PCAP + Snort IDS + Logs + Sigma) pour identifier acteurs, tactiques MITRE, timeline et recommandations.
        </p>
      </div>

      <form className="card stack" onSubmit={(e) => void handleRun(e)}>
        <div className="tablist" role="tablist" aria-label="Source de reconstitution">
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "upload"}
            className="tab-btn"
            onClick={() => setSourceMode("upload")}
          >
            <Upload size={15} aria-hidden="true" />
            <span>Upload fichiers</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "local"}
            className="tab-btn"
            onClick={() => setSourceMode("local")}
          >
            <GitBranch size={15} aria-hidden="true" />
            <span>Chemins locaux</span>
          </button>
        </div>

        {sourceMode === "upload" ? (
          <div className="two-col-grid">
            <div className="field">
              <label className="field-label" htmlFor="recon-pcap-input">Capture PCAP (optionnelle)</label>
              <input
                id="recon-pcap-input"
                type="file"
                accept=".pcap,.pcapng,.cap"
                className="input"
                onChange={(e) => setPcapFile(e.target.files?.[0] || null)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="recon-log-input">Fichier de log (optionnel)</label>
              <input
                id="recon-log-input"
                type="file"
                className="input"
                onChange={(e) => setLogFile(e.target.files?.[0] || null)}
              />
            </div>
          </div>
        ) : (
          <div className="two-col-grid">
            <TextField
              label="Chemin PCAP local (optionnel)"
              placeholder="/Users/.../demo/capture.pcap"
              value={pcapPath}
              onChange={(e) => setPcapPath(e.target.value)}
            />
            <TextField
              label="Chemin Log local (optionnel)"
              placeholder="/Users/.../demo/sample_access.log"
              value={logPath}
              onChange={(e) => setLogPath(e.target.value)}
            />
          </div>
        )}

        <div>
          <Button type="submit" loading={loading} loadingLabel="Corrélation en cours" icon={<GitBranch size={15} />}>
            Reconstituer l&apos;attaque
          </Button>
        </div>
        {error && <ErrorAlert message={error} />}
      </form>

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />

          <div className="auto-grid">
            <StatCard label="Événements corrélés" value={summary.total_events ?? 0} />
            <StatCard label="Phases Kill Chain" value={summary.phases_detected ?? Object.keys(phases).length} />
            <StatCard label="Acteurs identifiés" value={summary.actors_count ?? actors.length} />
            <StatCard label="Tactiques MITRE" value={summary.mitre_tactics_covered ?? 0} />
          </div>

          {actors.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Acteurs identifiés</h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Adresse IP</th>
                      <th scope="col">Rôle</th>
                      <th scope="col">Source / Dest</th>
                      <th scope="col">Critique / High</th>
                    </tr>
                  </thead>
                  <tbody>
                    {actors.map((a, i) => (
                      <tr key={i}>
                        <td className="mono">{String(a.ip)}</td>
                        <td>{String(a.role)}</td>
                        <td className="tabular-nums">{String(a.as_source)} / {String(a.as_dest)}</td>
                        <td className="tabular-nums">{String(a.critical ?? 0)} / {String(a.high ?? 0)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {Object.keys(phases).length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Phases Kill Chain &amp; MITRE ATT&amp;CK
              </h3>
              <div className="auto-grid">
                {Object.entries(phases).map(([phaseName, data]) => (
                  <div key={phaseName} className="card-subtle stack" style={{ gap: "0.5rem" }}>
                    <div className="split">
                      <strong style={{ fontSize: "var(--text-sm)" }}>{phaseName}</strong>
                      <RiskBadge level={data.severity_max} />
                    </div>
                    <div style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
                      {data.event_count} événement(s)
                    </div>
                    <ul style={{ margin: 0, paddingInlineStart: "1rem", fontSize: "var(--text-xs)" }}>
                      {data.events.slice(0, 4).map((ev, idx) => (
                        <li key={idx}>
                          {String(ev.title)} {ev.mitre ? `(${String(ev.mitre)})` : ""}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          )}

          {timeline.length > 0 && (
            <div className="card stack">
              <div className="split">
                <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                  Timeline chronologique ({filteredTimeline.length})
                </h3>
                <label className="cluster" style={{ fontSize: "var(--text-sm)" }}>
                  <span>Sévérité :</span>
                  <select
                    className="select"
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value)}
                    style={{ inlineSize: "auto", minBlockSize: "var(--control-sm)" }}
                  >
                    <option value="ALL">Toutes</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                    <option value="INFO">INFO</option>
                  </select>
                </label>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Sévérité</th>
                      <th scope="col">Type</th>
                      <th scope="col">Événement</th>
                      <th scope="col">Source → Dest</th>
                      <th scope="col">Phase / MITRE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredTimeline.map((ev, idx) => (
                      <tr key={idx}>
                        <td><RiskBadge level={String(ev.severity)} /></td>
                        <td><span className="badge">{String(ev.event_type)}</span></td>
                        <td>{String(ev.title)}</td>
                        <td className="mono" style={{ fontSize: "var(--text-xs)" }}>
                          {String(ev.source || "—")} → {String(ev.dest || "—")}
                        </td>
                        <td style={{ fontSize: "var(--text-xs)" }}>
                          {String(ev.phase || "—")} {ev.mitre ? `· ${String(ev.mitre)}` : ""}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {recommendations.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Recommandations défensives</h3>
              <div className="two-col-grid">
                {recommendations.map((rec, i) => (
                  <div key={i} className="card-subtle stack" style={{ gap: "0.4rem" }}>
                    <strong style={{ fontSize: "var(--text-sm)" }}>{rec.phase}</strong>
                    <ul style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-xs)" }}>
                      {rec.actions.map((act, j) => (
                        <li key={j}>{act}</li>
                      ))}
                    </ul>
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
