import { useState } from "react";
import { FileSearch, ShieldAlert, Upload } from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, StatCard, TextField } from "../components/ui";

export function FileAnalyzerPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [sourceMode, setSourceMode] = useState<"upload" | "local">("upload");
  const [file, setFile] = useState<File | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [noUploadTi, setNoUploadTi] = useState(true);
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
        setError("Sélectionnez un fichier à analyser.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeFileUpload(file, { no_upload: noUploadTi, offline });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur analyse fichier");
      } finally {
        setLoading(false);
      }
    } else {
      if (!localPath.trim()) {
        setError("Indiquez le chemin du fichier local.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeFileLocal({
          local_path: localPath.trim(),
          no_upload: noUploadTi,
          offline,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur analyse fichier local");
      } finally {
        setLoading(false);
      }
    }
  };

  const hashes = (result?.hashes || {}) as Record<string, string>;
  const fileType = (result?.file_type || {}) as Record<string, unknown>;
  const entropy = (result?.entropy || {}) as { global?: number; likely_packed?: boolean };
  const yara = (result?.yara || {}) as {
    scanned?: boolean;
    rules_loaded?: number;
    rules_skipped?: number;
    matches?: Array<{ rule: string; namespace: string; tags: string[] }>;
  };
  const strings = (result?.strings || {}) as Record<string, string[]>;
  const staticAnalysis = (result?.static_analysis || {}) as Record<string, unknown>;

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Analyse de fichiers &amp; Scanner YARA
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Calcul des hashes (MD5/SHA1/SHA256/SHA512), magic bytes, entropie, analyse statique PE/PDF/Office/ZIP, scan YARA (2 055+ règles) et lookup TI.
        </p>
      </div>

      <form className="card stack" onSubmit={(e) => void handleAnalyze(e)}>
        <div className="tablist" role="tablist" aria-label="Source du fichier">
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "upload"}
            className="tab-btn"
            onClick={() => setSourceMode("upload")}
          >
            <Upload size={15} aria-hidden="true" />
            <span>Upload fichier</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={sourceMode === "local"}
            className="tab-btn"
            onClick={() => setSourceMode("local")}
          >
            <FileSearch size={15} aria-hidden="true" />
            <span>Chemin local</span>
          </button>
        </div>

        {sourceMode === "upload" ? (
          <div className="field">
            <label className="field-label" htmlFor="file-upload-input">
              Fichier à analyser (max 100 Mo par défaut)
            </label>
            <input
              id="file-upload-input"
              type="file"
              className="input"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
            {file && (
              <p className="field-hint mono">
                Sélectionné : {file.name} ({file.size.toLocaleString()} octets)
              </p>
            )}
          </div>
        ) : (
          <TextField
            label="Chemin local du fichier"
            placeholder="/chemin/vers/fichier.bin"
            value={localPath}
            onChange={(e) => setLocalPath(e.target.value)}
            hint="Les fichiers de secrets (.env, .pem, .key, ~/.ssh) sont bloqués par sécurité."
          />
        )}

        <div className="split">
          <label className="cluster" style={{ fontSize: "var(--text-sm)", cursor: "pointer" }}>
            <input type="checkbox" checked={noUploadTi} onChange={(e) => setNoUploadTi(e.target.checked)} />
            <span>Hash lookup uniquement (ne pas soumettre le fichier aux sandboxes externes)</span>
          </label>
          <Button type="submit" loading={loading} loadingLabel="Analyse du fichier en cours" icon={<FileSearch size={15} />}>
            Lancer l&apos;analyse
          </Button>
        </div>

        {error && <ErrorAlert message={error} />}
      </form>

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />

          <div className="auto-grid">
            <StatCard
              label="Type détecté"
              value={String(fileType.magic_type || "inconnu")}
              hint={`MIME: ${String(fileType.mime_type || "—")}${fileType.mismatch ? " · MISMATCH EXTENSION!" : ""}`}
            />
            <StatCard
              label="Entropie Shannon"
              value={typeof entropy.global === "number" ? entropy.global.toFixed(4) : "—"}
              hint={entropy.likely_packed ? "Élevée (> 7.0 : possiblement packé/chiffré)" : "Normale"}
            />
            <StatCard
              label="Matches YARA"
              value={yara.matches?.length ?? 0}
              hint={`${yara.rules_loaded ?? 0} règles chargées (${yara.rules_skipped ?? 0} ignorées)`}
              icon={<ShieldAlert size={18} />}
            />
          </div>

          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Empreintes cryptographiques</h3>
            <div className="table-wrap">
              <table className="data-table">
                <tbody>
                  {Object.entries(hashes).map(([alg, val]) => (
                    <tr key={alg}>
                      <th scope="row" style={{ inlineSize: "8rem" }}>{alg.toUpperCase()}</th>
                      <td className="mono" style={{ overflowWrap: "anywhere", fontSize: "var(--text-xs)" }}>{val}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {yara.matches && yara.matches.length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
                Règles YARA déclenchées ({yara.matches.length})
              </h3>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Règle</th>
                      <th scope="col">Namespace</th>
                      <th scope="col">Tags</th>
                    </tr>
                  </thead>
                  <tbody>
                    {yara.matches.map((m, idx) => (
                      <tr key={idx}>
                        <td className="mono" style={{ fontWeight: 600, color: "var(--color-danger)" }}>{m.rule}</td>
                        <td className="mono">{m.namespace}</td>
                        <td>
                          <div className="cluster">
                            {m.tags.map((t) => (
                              <span key={t} className="badge">{t}</span>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {Object.keys(strings).length > 0 && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Strings suspectes extraites</h3>
              <div className="auto-grid">
                {Object.entries(strings).map(([k, vals]) =>
                  Array.isArray(vals) && vals.length > 0 ? (
                    <div key={k} className="card-subtle stack" style={{ gap: "0.35rem" }}>
                      <strong style={{ fontSize: "var(--text-xs)" }}>{k.toUpperCase()} ({vals.length})</strong>
                      <ul className="mono" style={{ margin: 0, paddingInlineStart: "1rem", fontSize: "var(--text-xs)" }}>
                        {vals.slice(0, 12).map((s, idx) => (
                          <li key={idx} style={{ overflowWrap: "anywhere" }}>{s}</li>
                        ))}
                      </ul>
                    </div>
                  ) : null
                )}
              </div>
            </div>
          )}

          {staticAnalysis.analyzed !== false && (
            <div className="card stack">
              <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Analyse statique spécialisée</h3>
              <pre
                className="mono"
                style={{
                  margin: 0,
                  padding: "0.875rem",
                  borderRadius: "var(--radius-md)",
                  background: "var(--color-surface-2)",
                  fontSize: "var(--text-xs)",
                  overflowX: "auto",
                }}
              >
                {JSON.stringify(staticAnalysis, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
