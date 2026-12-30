import { useState } from "react";
import { FileText, Search } from "lucide-react";
import { api } from "../api/client";
import { Button, ErrorAlert } from "../components/ui";

export function AnalyzerPage({
  onStatusMessage,
}: {
  globalOffline?: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [extractText, setExtractText] = useState("");
  const [excludePrivateIps, setExcludePrivateIps] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [extracted, setExtracted] = useState<{
    iocs: Record<string, string[]>;
    base64_payloads: Array<{ encoded: string; decoded: string }>;
    counts: Record<string, number>;
  } | null>(null);

  const runExtraction = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setError(null);
    setExtracted(null);

    if (!extractText.trim()) {
      setError("Collez du texte brut pour extraire les IOCs.");
      return;
    }

    setLoading(true);
    try {
      const res = await api.extractIocs({
        text: extractText,
        exclude_private_ips: excludePrivateIps,
      });
      setExtracted(res);
      const total = Object.values(res.counts || {}).reduce((acc, n) => acc + n, 0);
      onStatusMessage(`${total} IOC(s) extrait(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Erreur d'extraction");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Extracteur IOC
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Extraction locale d&apos;indicateurs (IP, domaines, URLs, emails, hashes, clés registre, chemins Windows) et décodage Base64 via le moteur Rust <code className="mono">utils_rs</code>. Aucun appel réseau sortant.
        </p>
      </div>

      <div className="card stack">
        <form className="stack" onSubmit={(e) => void runExtraction(e)}>
          <div className="field">
            <label className="field-label" htmlFor="extract-textarea">
              Texte brut / alerte / extrait de log à analyser
            </label>
            <textarea
              id="extract-textarea"
              className="textarea"
              value={extractText}
              onChange={(e) => setExtractText(e.target.value)}
              placeholder="Collez du texte contenant des IPs, URLs, domaines, emails, hashes ou chaînes Base64..."
            />
          </div>
          <div className="split" style={{ flexWrap: "wrap", gap: "0.75rem" }}>
            <label className="cluster" style={{ fontSize: "var(--text-sm)", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={excludePrivateIps}
                onChange={(e) => setExcludePrivateIps(e.target.checked)}
              />
              <span>Exclure les adresses IP privées (RFC 1918)</span>
            </label>
            <Button type="submit" loading={loading} loadingLabel="Extraction des IOCs" icon={<Search size={15} />}>
              Extraire les IOCs
            </Button>
          </div>
        </form>

        {error && <ErrorAlert message={error} onRetry={() => void runExtraction()} />}
      </div>

      {extracted && (
        <div className="card stack">
          <div className="cluster" style={{ gap: "0.5rem" }}>
            <FileText size={18} aria-hidden="true" style={{ color: "var(--color-accent)" }} />
            <h2 style={{ fontSize: "var(--text-lg)", fontWeight: 600, margin: 0 }}>
              IOCs extraits
            </h2>
          </div>
          <div className="auto-grid">
            {Object.entries(extracted.iocs).map(([kind, values]) => (
              <div key={kind} className="card-subtle stack" style={{ gap: "0.4rem" }}>
                <div className="split">
                  <strong style={{ fontSize: "var(--text-sm)" }}>{kind.toUpperCase()}</strong>
                  <span className="badge tabular-nums">{values.length}</span>
                </div>
                {values.length === 0 ? (
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>Aucun</span>
                ) : (
                  <ul className="mono" style={{ margin: 0, paddingInlineStart: "1rem", fontSize: "var(--text-xs)" }}>
                    {values.slice(0, 15).map((v) => (
                      <li key={v} style={{ overflowWrap: "anywhere" }}>{v}</li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
          {extracted.base64_payloads.length > 0 && (
            <div className="card-subtle stack">
              <strong style={{ fontSize: "var(--text-sm)" }}>
                Payloads Base64 décodés ({extracted.base64_payloads.length})
              </strong>
              {extracted.base64_payloads.map((b, i) => (
                <div key={i} className="mono" style={{ fontSize: "var(--text-xs)" }}>
                  {b.encoded} → <strong>{b.decoded}</strong>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
