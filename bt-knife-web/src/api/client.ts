import type {
  BackgroundJob,
  ExportFormat,
  GenericAnalysisResult,
  HistoryDetailItem,
  HistorySummaryItem,
  PlatformStatus,
  SourceConfigStatus,
  WatchTask,
} from "../types/btknife";

const API_BASE = "/api/v1";
const TOKEN_STORAGE_KEY = "donzark-api-token";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

let unauthorizedListener: (() => void) | null = null;

export function onUnauthorized(cb: () => void): () => void {
  unauthorizedListener = cb;
  return () => {
    if (unauthorizedListener === cb) unauthorizedListener = null;
  };
}

export function getStoredToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function setStoredToken(token: string): void {
  try {
    if (token) sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    else sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage restriction
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getStoredToken();
  if (token && !headers.has("X-API-Key")) {
    headers.set("X-API-Key", token);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "same-origin",
  });

  if (res.status === 401 && path !== "/auth/login" && path !== "/auth/status") {
    unauthorizedListener?.();
  }

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (typeof data?.detail === "string") {
        detail = data.detail;
      } else if (Array.isArray(data?.detail)) {
        detail = data.detail
          .map((d: { msg?: string; loc?: string[] }) =>
            d?.loc ? `${d.loc.join(".")}: ${d.msg}` : d?.msg || JSON.stringify(d)
          )
          .join(" ; ");
      }
    } catch {
      const txt = await res.text().catch(() => "");
      if (txt) detail = txt.slice(0, 200);
    }
    throw new ApiError(res.status, detail);
  }

  return (await res.json()) as T;
}

export const api = {
  health: () =>
    request<{ status: string; version: string; offline: boolean; engines: Record<string, unknown> }>(
      "/health"
    ),

  authStatus: () =>
    request<{ authenticated: boolean; strict_auth: boolean; loopback: boolean }>("/auth/status"),

  login: async (token: string) => {
    const res = await request<{ authenticated: boolean }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
    setStoredToken(token);
    return res;
  },

  logout: async () => {
    setStoredToken("");
    return request<{ authenticated: boolean }>("/auth/logout", { method: "POST" });
  },

  getStatus: () => request<PlatformStatus>("/status"),

  getSourcesConfig: () => request<{ sources: SourceConfigStatus[] }>("/config/sources"),

  updateSourceConfig: (
    sourceId: string,
    body: { enabled?: boolean; api_key?: string; api_url?: string; persist_env?: boolean }
  ) =>
    request<SourceConfigStatus>(`/config/sources/${encodeURIComponent(sourceId)}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  updateGlobalSettings: (body: { offline?: boolean; ml_enabled?: boolean; timeout?: number }) =>
    request<{ offline: boolean; ml_enabled: boolean; timeout: number }>("/config/settings", {
      method: "PUT",
      body: JSON.stringify(body),
    }),

  cleanupCache: () => request<{ cleaned: boolean; sqlite: Record<string, unknown> }>("/cache/cleanup", { method: "POST" }),
  clearCache: () => request<{ cleared: boolean; sqlite: Record<string, unknown> }>("/cache", { method: "DELETE" }),

  triggerRulesUpdate: () => request<BackgroundJob>("/rules/update", { method: "POST" }),
  reloadRules: () => request<{ reloaded: Record<string, number>; engines: PlatformStatus["engines"] }>("/rules/reload", { method: "POST" }),
  getJob: (jobId: string) => request<BackgroundJob>(`/jobs/${encodeURIComponent(jobId)}`),

  listHistory: (limit = 50, scanType?: string) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (scanType) params.set("scan_type", scanType);
    return request<{ items: HistorySummaryItem[]; count: number }>(`/history?${params}`);
  },
  getHistoryItem: (scanId: string) => request<HistoryDetailItem>(`/history/${encodeURIComponent(scanId)}`),
  deleteHistoryItem: (scanId: string) =>
    request<{ deleted: boolean }>(`/history/${encodeURIComponent(scanId)}`, { method: "DELETE" }),
  clearHistory: () => request<{ cleared: number }>("/history", { method: "DELETE" }),

  // IOC Analyzers
  analyzeIp: (payload: { ip: string; timeout?: number; offline?: boolean | null }) =>
    request<GenericAnalysisResult>("/analyze/ip", { method: "POST", body: JSON.stringify(payload) }),

  analyzeDomain: (payload: { domain: string; timeout?: number; offline?: boolean | null }) =>
    request<GenericAnalysisResult>("/analyze/domain", { method: "POST", body: JSON.stringify(payload) }),

  analyzeHash: (payload: { hash: string; timeout?: number; offline?: boolean | null }) =>
    request<GenericAnalysisResult>("/analyze/hash", { method: "POST", body: JSON.stringify(payload) }),

  analyzeCve: (payload: { cve_id: string; timeout?: number; offline?: boolean | null }) =>
    request<GenericAnalysisResult>("/analyze/cve", { method: "POST", body: JSON.stringify(payload) }),

  analyzeBulk: (payload: {
    iocs: string[];
    max_iocs?: number;
    use_ml?: boolean;
    timeout?: number;
    offline?: boolean | null;
  }) => request<GenericAnalysisResult>("/analyze/bulk", { method: "POST", body: JSON.stringify(payload) }),

  extractIocs: (payload: { text: string; exclude_private_ips?: boolean; max_per_type?: number }) =>
    request<{
      iocs: Record<string, string[]>;
      base64_payloads: Array<{ encoded: string; decoded: string }>;
      counts: Record<string, number>;
    }>("/utils/extract-iocs", { method: "POST", body: JSON.stringify(payload) }),

  // Files, PCAP, Logs
  analyzeFileUpload: (file: File, opts: { no_upload?: boolean; timeout?: number; offline?: boolean | null }) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("no_upload", String(opts.no_upload ?? true));
    fd.append("timeout", String(opts.timeout ?? 10));
    if (opts.offline !== null && opts.offline !== undefined) fd.append("offline", String(opts.offline));
    return request<GenericAnalysisResult>("/analyze/file", { method: "POST", body: fd });
  },

  analyzeFileLocal: (payload: { local_path: string; no_upload?: boolean; timeout?: number; offline?: boolean | null }) =>
    request<GenericAnalysisResult>("/analyze/file/local", { method: "POST", body: JSON.stringify(payload) }),

  analyzePcapUpload: (
    file: File,
    opts: { auto_analyze?: boolean; max_iocs?: number; timeout?: number; offline?: boolean | null }
  ) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("auto_analyze", String(opts.auto_analyze ?? true));
    fd.append("max_iocs", String(opts.max_iocs ?? 20));
    fd.append("timeout", String(opts.timeout ?? 10));
    if (opts.offline !== null && opts.offline !== undefined) fd.append("offline", String(opts.offline));
    return request<GenericAnalysisResult>("/analyze/pcap", { method: "POST", body: fd });
  },

  analyzePcapLocal: (payload: {
    local_path: string;
    auto_analyze?: boolean;
    max_iocs?: number;
    timeout?: number;
    offline?: boolean | null;
  }) => request<GenericAnalysisResult>("/analyze/pcap/local", { method: "POST", body: JSON.stringify(payload) }),

  analyzeLogUpload: (
    file: File,
    opts: { extract_only?: boolean; run_sigma?: boolean; max_iocs?: number; timeout?: number; offline?: boolean | null }
  ) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("extract_only", String(opts.extract_only ?? false));
    fd.append("run_sigma", String(opts.run_sigma ?? true));
    fd.append("max_iocs", String(opts.max_iocs ?? 50));
    fd.append("timeout", String(opts.timeout ?? 10));
    if (opts.offline !== null && opts.offline !== undefined) fd.append("offline", String(opts.offline));
    return request<GenericAnalysisResult>("/analyze/log", { method: "POST", body: fd });
  },

  analyzeLogLocal: (payload: {
    local_path: string;
    extract_only?: boolean;
    run_sigma?: boolean;
    max_iocs?: number;
    timeout?: number;
    offline?: boolean | null;
  }) => request<GenericAnalysisResult>("/analyze/log/local", { method: "POST", body: JSON.stringify(payload) }),

  analyzeBehavioralUpload: (
    file: File,
    opts: {
      mode?: "baseline" | "ml";
      ml_method?: "mahalanobis" | "iforest" | "lof" | "ocsvm" | "hybrid";
      train_days?: number;
      year?: number | null;
      run_sigma?: boolean;
      max_lines?: number;
      rba_decay?: number;
      pseudonymize?: boolean;
    }
  ) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("mode", opts.mode ?? "ml");
    fd.append("ml_method", opts.ml_method ?? "hybrid");
    fd.append("train_days", String(opts.train_days ?? 30));
    if (opts.year !== null && opts.year !== undefined) fd.append("year", String(opts.year));
    fd.append("run_sigma", String(opts.run_sigma ?? true));
    fd.append("max_lines", String(opts.max_lines ?? 200_000));
    fd.append("rba_decay", String(opts.rba_decay ?? 0.55));
    fd.append("pseudonymize", String(opts.pseudonymize ?? false));
    return request<GenericAnalysisResult>("/analyze/behavioral", { method: "POST", body: fd });
  },

  analyzeBehavioralLocal: (payload: {
    local_path: string;
    mode?: "baseline" | "ml";
    ml_method?: "mahalanobis" | "iforest" | "lof" | "ocsvm" | "hybrid";
    train_days?: number;
    year?: number | null;
    run_sigma?: boolean;
    max_lines?: number;
    rba_decay?: number;
    pseudonymize?: boolean;
  }) => request<GenericAnalysisResult>("/analyze/behavioral/local", { method: "POST", body: JSON.stringify(payload) }),

  // NetMon & Watch
  runNetmon: (payload: {
    mode: "active" | "history" | "web" | "full";
    analyze: boolean;
    max_ips: number;
    days: number;
    browser: "all" | "chrome" | "firefox" | "safari" | "brave" | "edge";
    log_path?: string | null;
    timeout?: number;
    offline?: boolean | null;
  }) => request<GenericAnalysisResult>("/netmon", { method: "POST", body: JSON.stringify(payload) }),

  listWatches: () => request<{ tasks: WatchTask[]; count: number }>("/watch/tasks"),

  createWatch: (payload: {
    name: string;
    targets: string[];
    interval_seconds: number;
    timeout?: number;
    offline?: boolean | null;
  }) => request<WatchTask>("/watch/tasks", { method: "POST", body: JSON.stringify(payload) }),

  stopWatch: (id: string) =>
    request<{ stopped: boolean }>(`/watch/tasks/${encodeURIComponent(id)}/stop`, { method: "POST" }),

  deleteWatch: (id: string) =>
    request<{ deleted: boolean }>(`/watch/tasks/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Export download
  exportDownload: async (result: GenericAnalysisResult, format: ExportFormat) => {
    const headers = new Headers({ "Content-Type": "application/json" });
    const token = getStoredToken();
    if (token) headers.set("X-API-Key", token);

    const res = await fetch(`${API_BASE}/export`, {
      method: "POST",
      headers,
      credentials: "same-origin",
      body: JSON.stringify({ result, format }),
    });
    if (!res.ok) {
      let detail = `Export HTTP ${res.status}`;
      try {
        const d = await res.json();
        if (d?.detail) detail = String(d.detail);
      } catch {
        // ignore
      }
      throw new ApiError(res.status, detail);
    }

    const blob = await res.blob();
    const ext = format === "csv" ? "csv" : format === "html" ? "html" : format === "json" ? "json" : `${format}.json`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `donzark-report.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
