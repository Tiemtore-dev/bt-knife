import { useState } from "react";
import {
  FileText,
  Globe,
  Key,
  Layers,
  Link2,
  Mail,
  Search,
  Shield,
  Tag,
} from "lucide-react";
import { api } from "../api/client";
import type { GenericAnalysisResult } from "../types/btknife";
import { ResultHeaderAndSources } from "../components/ResultHeaderAndSources";
import { Button, ErrorAlert, RiskBadge, StatCard, TextField } from "../components/ui";

type AnalyzerTab = "url" | "ip" | "domain" | "hash" | "email" | "cve" | "bulk" | "extract";

const TABS: Array<{ id: AnalyzerTab; label: string; icon: typeof Globe; placeholder?: string }> = [
  { id: "url", label: "URL", icon: Link2, placeholder: "https://example.com/login" },
  { id: "ip", label: "IP", icon: Globe, placeholder: "185.143.223.1" },
  { id: "domain", label: "Domaine", icon: Tag, placeholder: "example.com" },
  { id: "hash", label: "Hash", icon: Key, placeholder: "44d88612fea8a8f36de82e1278abb02f" },
  { id: "email", label: "Email", icon: Mail, placeholder: "alerte@example.com" },
  { id: "cve", label: "CVE", icon: Shield, placeholder: "CVE-2021-44228" },
  { id: "bulk", label: "Analyse Bulk", icon: Layers },
  { id: "extract", label: "Extracteur IOC", icon: FileText },
];

export function AnalyzerPage({
  globalOffline,
  onStatusMessage,
}: {
  globalOffline: boolean;
  onStatusMessage: (msg: string) => void;
}) {
  const [tab, setTab] = useState<AnalyzerTab>("url");
  const [target, setTarget] = useState("");
  const [bulkText, setBulkText] = useState("");
  const [extractText, setExtractText] = useState("");
  const [useMl, setUseMl] = useState(true);
  const [followRedirects, setFollowRedirects] = useState(true);
  const [maxBulk, setMaxBulk] = useState(50);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GenericAnalysisResult | null>(null);
  const [extracted, setExtracted] = useState<{
    iocs: Record<string, string[]>;
    base64_payloads: Array<{ encoded: string; decoded: string }>;
    counts: Record<string, number>;
  } | null>(null);

  const runAnalysis = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setError(null);
    setResult(null);
    setExtracted(null);

    if (tab === "bulk") {
      const iocs = bulkText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s && !s.startsWith("#"));
      if (iocs.length === 0) {
        setError("Saisissez au moins un IOC (une cible par ligne).");
        return;
      }
      setLoading(true);
      try {
        const res = await api.analyzeBulk({
          iocs,
          max_iocs: maxBulk,
          use_ml: false,
          offline: globalOffline ? true : null,
        });
        setResult(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur analyse bulk");
      } finally {
        setLoading(false);
      }
      return;
    }

    if (tab === "extract") {
      if (!extractText.trim()) {
        setError("Collez du texte brut pour extraire les IOCs.");
        return;
      }
      setLoading(true);
      try {
        const res = await api.extractIocs({ text: extractText });
        setExtracted(res);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur d'extraction");
      } finally {
        setLoading(false);
      }
      return;
    }

    const val = target.trim();
    if (!val) {
      setError("Veuillez saisir une cible à analyser.");
      return;
    }

    setLoading(true);
    try {
      const offline = globalOffline ? true : null;
      let res: GenericAnalysisResult;
      switch (tab) {
        case "url":
          res = await api.analyzeUrl({
            url: val,
            use_ml: useMl,
            follow_redirects: followRedirects,
            offline,
          });
          break;
        case "ip":
          res = await api.analyzeIp({ ip: val, offline });
          break;
        case "domain":
          res = await api.analyzeDomain({ domain: val, offline });
          break;
        case "hash":
          res = await api.analyzeHash({ hash: val, offline });
          break;
        case "email":
          res = await api.analyzeEmail({ email: val, offline });
          break;
        case "cve":
          res = await api.analyzeCve({ cve_id: val, offline });
          break;
      }
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Erreur lors de l'analyse");
    } finally {
      setLoading(false);
    }
  };

  const handleBulkFileLoad = async (file: File | null) => {
    if (!file) return;
    const text = await file.text();
    setBulkText(text);
  };

  const sendExtractedToBulk = () => {
    if (!extracted) return;
    const all = [
      ...(extracted.iocs.ipv4 || []),
      ...(extracted.iocs.url || []),
      ...(extracted.iocs.domain || []),
      ...(extracted.iocs.md5 || []),
      ...(extracted.iocs.sha256 || []),
    ];
    setBulkText(Array.from(new Set(all)).join("\n"));
    setTab("bulk");
    setExtracted(null);
  };

  const activeTabInfo = TABS.find((t) => t.id === tab)!;

  return (
    <div className="stack-lg">
      <div className="stack" style={{ gap: "0.25rem" }}>
        <h1 style={{ fontSize: "var(--text-2xl)", fontWeight: 700, margin: 0 }}>
          Analyseur IOC &amp; Threat Intelligence
        </h1>
        <p style={{ margin: 0, color: "var(--color-fg-muted)", fontSize: "var(--text-sm)" }}>
          Interrogation parallèle des 12 sources TI, DNS/WHOIS/SSL, ML LightGBM, CVE NVD/CIRCL, analyse bulk et extraction Rust.
        </p>
      </div>

      <div className="card stack">
        <div className="tablist" role="tablist" aria-label="Types d'analyse IOC">
          {TABS.map((t) => {
            const Icon = t.icon;
            const selected = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={selected}
                className="tab-btn"
                onClick={() => {
                  setTab(t.id);
                  setError(null);
                }}
              >
                <Icon size={15} aria-hidden="true" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>

        <form className="stack" onSubmit={(e) => void runAnalysis(e)}>
          {tab === "bulk" ? (
            <>
              <div className="field">
                <label className="field-label" htmlFor="bulk-textarea">
                  Liste d&apos;IOCs (un par ligne : IP, URL, domaine ou hash)
                </label>
                <textarea
                  id="bulk-textarea"
                  className="textarea"
                  value={bulkText}
                  onChange={(e) => setBulkText(e.target.value)}
                  placeholder={"8.8.8.8\nhttps://example.com\n44d88612fea8a8f36de82e1278abb02f"}
                />
              </div>
              <div className="split">
                <div className="cluster">
                  <label className="btn" data-variant="secondary" data-size="sm" style={{ cursor: "pointer" }}>
                    Importer un .txt
                    <input
                      type="file"
                      accept=".txt,.csv,.log"
                      className="visually-hidden"
                      onChange={(e) => void handleBulkFileLoad(e.target.files?.[0] || null)}
                    />
                  </label>
                  <label className="cluster" style={{ fontSize: "var(--text-sm)" }}>
                    <span>Max IOCs :</span>
                    <input
                      type="number"
                      min={1}
                      max={100}
                      value={maxBulk}
                      onChange={(e) => setMaxBulk(Number(e.target.value) || 50)}
                      className="input"
                      style={{ inlineSize: "5.5rem", minBlockSize: "var(--control-sm)" }}
                    />
                  </label>
                </div>
                <Button type="submit" loading={loading} loadingLabel="Analyse en masse" icon={<Search size={15} />}>
                  Analyser le lot
                </Button>
              </div>
            </>
          ) : tab === "extract" ? (
            <>
              <div className="field">
                <label className="field-label" htmlFor="extract-textarea">
                  Texte brut / email / alerte à parser (extraction Rust `utils_rs`)
                </label>
                <textarea
                  id="extract-textarea"
                  className="textarea"
                  value={extractText}
                  onChange={(e) => setExtractText(e.target.value)}
                  placeholder="Collez du texte contenant des IPs, URLs, domaines, emails, hashes ou chaînes Base64..."
                />
              </div>
              <div>
                <Button type="submit" loading={loading} loadingLabel="Extraction des IOCs" icon={<Search size={15} />}>
                  Extraire les IOCs
                </Button>
              </div>
            </>
          ) : (
            <>
              <div className="two-col-grid" style={{ gridTemplateColumns: "1fr auto", alignItems: "end" }}>
                <TextField
                  label={`Cible (${activeTabInfo.label})`}
                  placeholder={activeTabInfo.placeholder}
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  required
                />
                <Button type="submit" loading={loading} loadingLabel="Analyse en cours" icon={<Search size={15} />}>
                  Analyser
                </Button>
              </div>

              {tab === "url" && (
                <div className="cluster" style={{ fontSize: "var(--text-sm)" }}>
                  <label className="cluster" style={{ cursor: "pointer" }}>
                    <input type="checkbox" checked={useMl} onChange={(e) => setUseMl(e.target.checked)} />
                    <span>Activer le scoring ML LightGBM</span>
                  </label>
                  <label className="cluster" style={{ cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={followRedirects}
                      onChange={(e) => setFollowRedirects(e.target.checked)}
                    />
                    <span>Suivre les redirections HTTP</span>
                  </label>
                </div>
              )}
            </>
          )}
        </form>

        {error && <ErrorAlert message={error} onRetry={() => void runAnalysis()} />}
      </div>

      {extracted && (
        <div className="card stack">
          <div className="split">
            <h2 style={{ fontSize: "var(--text-lg)", fontWeight: 600, margin: 0 }}>
              IOCs extraits
            </h2>
            <Button size="sm" variant="secondary" onClick={sendExtractedToBulk}>
              Envoyer vers l&apos;analyse Bulk
            </Button>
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

      {result && (
        <div className="stack">
          <ResultHeaderAndSources result={result} onStatusMessage={onStatusMessage} />
          <AnalyzerSpecificDetails result={result} />
        </div>
      )}
    </div>
  );
}

function AnalyzerSpecificDetails({ result }: { result: GenericAnalysisResult }) {
  const type = result.target?.type;

  if (type === "url") {
    const ml = result.ml as Record<string, unknown> | undefined;
    const ssl = result.ssl as Record<string, unknown> | undefined;
    const redirects = (result.redirects || []) as string[];
    const typosquatting = (result.typosquatting || []) as Array<Record<string, unknown>>;

    return (
      <div className="two-col-grid">
        {ml && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Modèle ML LightGBM
            </h3>
            {ml.enabled && typeof ml.score === "number" ? (
              <div className="stack" style={{ gap: "0.4rem", fontSize: "var(--text-sm)" }}>
                <div className="cluster">
                  <RiskBadge level={String(ml.label || "UNKNOWN")} />
                  <span className="tabular-nums">Score : {(ml.score as number).toFixed(4)}</span>
                  <span className="badge">Confiance : {String(ml.confidence_level || "—")}</span>
                </div>
                <div style={{ color: "var(--color-fg-muted)", fontSize: "var(--text-xs)" }}>
                  Seuil calibré : {String(ml.threshold)}
                </div>
              </div>
            ) : (
              <span style={{ fontSize: "var(--text-sm)", color: "var(--color-fg-muted)" }}>
                {ml.error ? String(ml.error) : "Scoring ML désactivé"}
              </span>
            )}
          </div>
        )}

        {ssl && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Certificat SSL / TLS
            </h3>
            <div style={{ fontSize: "var(--text-sm)" }} className="stack">
              <div>Valide : {ssl.valid ? "Oui" : "Non"}</div>
              <div>Émetteur : {String(ssl.issuer || "—")}</div>
              <div>Sujet : {String(ssl.subject || "—")}</div>
              <div>Jours restants : {String(ssl.days_remaining ?? "—")}</div>
            </div>
          </div>
        )}

        {redirects.length > 1 && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Chaîne de redirections ({redirects.length})
            </h3>
            <ol className="mono" style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-xs)" }}>
              {redirects.map((u, i) => (
                <li key={i} style={{ overflowWrap: "anywhere" }}>{u}</li>
              ))}
            </ol>
          </div>
        )}

        {typosquatting.length > 0 && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Alertes Typosquatting ({typosquatting.length})
            </h3>
            <ul style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-sm)" }}>
              {typosquatting.map((t, i) => (
                <li key={i}>
                  Similaire à <strong>{String(t.target || t.brand || "")}</strong> (distance : {String(t.distance ?? "—")})
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    );
  }

  if (type === "ip") {
    const geo = (result.geolocation || {}) as Record<string, unknown>;
    const net = (result.network || {}) as Record<string, unknown>;
    const dnsbl = (result.dnsbl || {}) as Record<string, unknown>;
    const det = (result.detections || {}) as Record<string, unknown>;

    return (
      <div className="two-col-grid">
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
            Géolocalisation &amp; Réseau
          </h3>
          <div style={{ fontSize: "var(--text-sm)" }} className="stack">
            <div>Pays / Ville : {String(geo.country || "—")} ({String(geo.city || "—")})</div>
            <div>ASN / ISP : {String(net.asn || "—")} · {String(net.isp || net.org || "—")}</div>
            <div>Reverse DNS : <span className="mono">{String(result.reverse_dns || "—")}</span></div>
          </div>
        </div>
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
            Listes noires &amp; Anonymisation
          </h3>
          <div className="cluster">
            <span className="badge" data-tone={det.is_tor_exit ? "danger" : "success"}>
              Tor Exit : {det.is_tor_exit ? "Oui" : "Non"}
            </span>
            <span className="badge" data-tone={det.is_proxy ? "warning" : "success"}>
              Proxy/VPN : {det.is_proxy ? "Oui" : "Non"}
            </span>
            <span className="badge" data-tone={Number(dnsbl.listed_count || 0) > 0 ? "danger" : "success"}>
              DNSBL : {String(dnsbl.listed_count ?? 0)} / {String(dnsbl.checked ?? 0)}
            </span>
          </div>
        </div>
      </div>
    );
  }

  if (type === "domain") {
    const dns = (result.dns || {}) as Record<string, unknown>;
    const whois = (result.whois || {}) as Record<string, unknown>;
    const sec = (result.email_security || {}) as Record<string, Record<string, unknown>>;
    const subdomains = (result.subdomains || {}) as { count?: number; list?: string[] };

    return (
      <div className="two-col-grid">
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>WHOIS &amp; Sécurité Email</h3>
          <div style={{ fontSize: "var(--text-sm)" }} className="stack">
            <div>Registrar : {String(whois.registrar || "—")}</div>
            <div>Âge du domaine : {String(whois.domain_age_days ?? "—")} jours</div>
            <div className="cluster">
              <span className="badge" data-tone={sec.spf?.found ? "success" : "warning"}>
                SPF : {sec.spf?.found ? "Présent" : "Absent"}
              </span>
              <span className="badge" data-tone={sec.dkim?.found ? "success" : "warning"}>
                DKIM : {sec.dkim?.found ? "Présent" : "Absent"}
              </span>
              <span className="badge" data-tone={sec.dmarc?.found ? "success" : "warning"}>
                DMARC : {sec.dmarc?.found ? "Présent" : "Absent"}
              </span>
            </div>
          </div>
        </div>
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
            DNS &amp; Sous-domaines ({subdomains.count ?? 0})
          </h3>
          <div className="mono" style={{ fontSize: "var(--text-xs)" }}>
            A : {Array.isArray(dns.A) ? dns.A.join(", ") || "—" : "—"}
          </div>
          {subdomains.list && subdomains.list.length > 0 && (
            <div className="cluster">
              {subdomains.list.slice(0, 12).map((sub) => (
                <span key={sub} className="badge mono">{sub}</span>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  if (type === "email") {
    const mx = (result.mx || {}) as { valid?: boolean; offline?: boolean; records?: Array<{ priority?: number; exchange?: string }> };
    const hibp = (result.hibp || {}) as { breached?: boolean; breach_count?: number; breach_names?: string[] };
    const sec = (result.email_security || {}) as Record<string, { found?: boolean; present?: boolean } | null>;
    return (
      <div className="two-col-grid">
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Vérifications Email</h3>
          <div className="cluster">
            <span className="badge" data-tone={result.disposable ? "danger" : "success"}>
              Jetable : {result.disposable ? "Oui" : "Non"}
            </span>
            <span className="badge" data-tone={hibp.breached ? "danger" : "success"}>
              HIBP : {hibp.breached ? `${hibp.breach_count ?? 1} fuite(s)` : "Aucune / Offline"}
            </span>
            <span className="badge">MX : {mx.offline ? "Offline" : mx.valid ? "Valide" : "Absent"}</span>
          </div>
        </div>
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>SPF / DKIM / DMARC</h3>
          <div className="cluster">
            {(["spf", "dkim", "dmarc"] as const).map((k) => {
              const ok = Boolean(sec[k]?.found || sec[k]?.present);
              return (
                <span key={k} className="badge" data-tone={ok ? "success" : "warning"}>
                  {k.toUpperCase()} : {sec[k] ? (ok ? "OK" : "Absent") : "N/A"}
                </span>
              );
            })}
          </div>
        </div>
      </div>
    );
  }

  if (type === "cve") {
    const summary = (result.summary || {}) as { description?: string; published?: string; cwes?: string[] };
    const cvss = (result.cvss || {}) as { score?: number; severity?: string; vector?: string };
    const products = (result.affected_products || []) as string[];
    const refs = (result.references || []) as Array<{ source?: string; url?: string } | string>;

    return (
      <div className="stack">
        <div className="card stack">
          <div className="split">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Détails CVE</h3>
            {cvss.score !== undefined && (
              <span className="badge" data-tone={cvss.score >= 7 ? "danger" : "warning"}>
                CVSS {cvss.score} ({cvss.severity})
              </span>
            )}
          </div>
          <p style={{ margin: 0, fontSize: "var(--text-sm)" }}>{summary.description || "Aucune description."}</p>
          {cvss.vector && (
            <div className="mono" style={{ fontSize: "var(--text-xs)", color: "var(--color-fg-muted)" }}>
              Vecteur : {cvss.vector}
            </div>
          )}
          {summary.cwes && summary.cwes.length > 0 && (
            <div className="cluster">
              {summary.cwes.map((c) => (
                <span key={c} className="badge">{c}</span>
              ))}
            </div>
          )}
        </div>

        {products.length > 0 && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>
              Produits affectés (CPE)
            </h3>
            <ul className="mono" style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-xs)" }}>
              {products.slice(0, 15).map((p, idx) => (
                <li key={idx}>{String(p)}</li>
              ))}
            </ul>
          </div>
        )}

        {refs.length > 0 && (
          <div className="card stack">
            <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Références</h3>
            <ul style={{ margin: 0, paddingInlineStart: "1.25rem", fontSize: "var(--text-xs)" }}>
              {refs.slice(0, 10).map((r, i) => {
                const rawUrl = (typeof r === "string" ? r : r.url || "").trim();
                const isSafeHttp = /^https?:\/\//i.test(rawUrl);
                return (
                  <li key={i} className="mono" style={{ overflowWrap: "anywhere" }}>
                    {isSafeHttp ? (
                      <a href={rawUrl} target="_blank" rel="noreferrer noopener" style={{ color: "var(--color-accent)" }}>
                        {rawUrl} (nouvel onglet)
                      </a>
                    ) : (
                      <span>{rawUrl}</span>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </div>
    );
  }

  if (type === "bulk") {
    const summary = (result.summary || {}) as Record<string, number>;
    const items = (result.items || []) as Array<{
      ioc: string;
      type: string;
      risk?: { level?: string; score?: number };
      error?: string;
    }>;
    return (
      <div className="stack">
        <div className="auto-grid">
          <StatCard label="Total analysé" value={summary.total ?? items.length} />
          <StatCard label="Malveillants" value={summary.malicious ?? 0} />
          <StatCard label="Suspects" value={summary.suspicious ?? 0} />
          <StatCard label="Propres" value={summary.clean ?? 0} />
        </div>
        <div className="card stack">
          <h3 style={{ fontSize: "var(--text-base)", fontWeight: 600, margin: 0 }}>Résultats par IOC</h3>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">IOC</th>
                  <th scope="col">Type</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Score</th>
                </tr>
              </thead>
              <tbody>
                {items.map((it, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ overflowWrap: "anywhere" }}>{it.ioc}</td>
                    <td><span className="badge">{it.type.toUpperCase()}</span></td>
                    <td>
                      {it.error ? (
                        <span style={{ color: "var(--color-danger)" }}>{it.error}</span>
                      ) : (
                        <RiskBadge level={it.risk?.level} />
                      )}
                    </td>
                    <td className="tabular-nums">
                      {typeof it.risk?.score === "number" ? it.risk.score.toFixed(2) : "—"}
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

  return null;
}
