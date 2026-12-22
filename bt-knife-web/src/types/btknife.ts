export type RiskLevel =
  | "CLEAN"
  | "LOW"
  | "MEDIUM"
  | "HIGH"
  | "SUSPICIOUS"
  | "HIGH_RISK"
  | "MALICIOUS"
  | "CRITICAL"
  | "UNKNOWN";

export type ExportFormat = "stix2" | "misp" | "csv" | "json" | "html";

export interface SourceCheckResult {
  name: string;
  verdict: string;
  detections?: string | null;
  score?: number | null;
  response_time_ms?: number;
  error?: string | null;
  raw?: Record<string, unknown>;
}

export interface RiskSummary {
  score: number;
  level: RiskLevel | string;
  verdict?: string;
  confidence?: number;
  risk_factors?: string[];
  threats_detected?: number;
  cvss_score?: number;
  cvss_severity?: string;
  has_exploit?: boolean;
  malicious_sources?: number;
  suspicious_sources?: number;
  total_checked?: number;
}

export interface AnalysisMeta {
  tool?: string;
  version?: string;
  module?: string;
  mode?: string;
  scan_date?: string;
  scan_duration_ms?: number;
}

export interface AnalysisTarget {
  type: string;
  value: string;
  filename?: string;
  size_bytes?: number;
  hash_type?: string;
  local_part?: string;
  domain?: string;
}

export interface GenericAnalysisResult {
  scan_id?: string;
  meta?: AnalysisMeta;
  target?: AnalysisTarget;
  risk?: RiskSummary;
  sources?: SourceCheckResult[];
  threats?: string[];
  [key: string]: unknown;
}

export interface SourceConfigStatus {
  id: string;
  name?: string;
  enabled: boolean;
  configured_enabled?: boolean;
  available?: boolean;
  requires_key: boolean;
  has_key: boolean;
  key_preview: string;
  api_url: string;
  rate_limit_per_min?: number;
}

export interface PlatformStatus {
  version: string;
  offline: boolean;
  timeout: number;
  sources: SourceConfigStatus[];
  sources_enabled_count: number;
  sources_total: number;
  ml: {
    enabled: boolean;
    threshold: number;
    model_present: boolean;
  };
  cache: {
    enabled: boolean;
    sqlite: Record<string, unknown>;
    memory: { total: number; valid: number; expired: number };
  };
  engines: {
    sigma: { status: string; loaded: number };
    snort: { status: string; loaded: number };
    yara: { status: string; loaded: number; skipped?: number };
  };
  rust_backends: string[];
}

export interface HistorySummaryItem {
  id: string;
  scan_type: string;
  target: string;
  risk_level: string;
  risk_score: number;
  duration_ms: number;
  created_at: string;
}

export interface HistoryDetailItem extends HistorySummaryItem {
  result: GenericAnalysisResult;
}

export interface WatchTask {
  id: string;
  name: string;
  targets: string[];
  interval_seconds: number;
  timeout: number;
  offline: boolean | null;
  status: string;
  iterations: number;
  created_at: string;
  last_run_at: string | null;
  latest_state: Record<
    string,
    { level: string; score?: number; error?: string; checked_at: string }
  >;
  changes: Array<{
    target: string;
    previous_level: string;
    current_level: string;
    score: number;
    timestamp: string;
  }>;
}

export interface BackgroundJob {
  id: string;
  type: string;
  status: "running" | "completed" | "failed" | "cancelled";
  started_at: string;
  finished_at: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
}
