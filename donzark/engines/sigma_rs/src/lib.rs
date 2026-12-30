//! sigma_rs — Moteur de détection Sigma en Rust pour bt-knife.
//!
//! Charge des règles Sigma (YAML), filtre strictement par `logsource`
//! (`product`, `category`, `service`), effectue un matching structuré des
//! champs sur les événements JSON (Windows Event Log, Sysmon, PowerShell, etc.)
//! ainsi que le matching mots-clés / regex sur les logs texte (Syslog/SSH,
//! Apache/Nginx), et évalue les conditions booléennes complètes.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

// ════════════════════════════════════════════════════════════════════════════
// Structures de données Sigma
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Deserialize)]
struct SigmaRuleRaw {
    title: Option<String>,
    id: Option<String>,
    #[allow(dead_code)]
    status: Option<String>,
    description: Option<String>,
    level: Option<String>,
    author: Option<String>,
    tags: Option<Vec<String>>,
    logsource: Option<HashMap<String, serde_yaml::Value>>,
    detection: Option<HashMap<String, serde_yaml::Value>>,
    falsepositives: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LogSource {
    product: Option<String>,
    category: Option<String>,
    service: Option<String>,
}

#[derive(Debug, Clone)]
struct SigmaRule {
    title: String,
    id: String,
    description: String,
    level: String,
    #[allow(dead_code)]
    author: String,
    tags: Vec<String>,
    falsepositives: Vec<String>,
    #[allow(dead_code)]
    filepath: String,
    logsource: LogSource,
    selections: Vec<CompiledSelection>,
    condition: String,
}

#[derive(Debug, Clone)]
struct CompiledSelection {
    name: String,
    /// Matchers combinés en AND au sein d'une sélection (OU logique entre variantes de liste de dicts).
    variants: Vec<Vec<SelectionMatcher>>,
}

#[derive(Debug, Clone)]
enum SelectionMatcher {
    /// Keyword list — match si la ligne (ou une valeur JSON) contient au moins un keyword.
    Keywords(Vec<String>),
    /// Field-value — match si le champ correspond aux valeurs selon les modifiers.
    FieldValues {
        field_lower: String,
        values: Vec<String>,
        has_contains: bool,
        has_startswith: bool,
        has_endswith: bool,
        has_all: bool,
        has_re: bool,
        has_cidr: bool,
        has_windash: bool,
        compiled_regexes: Vec<Regex>,
        wildcard_regexes: Vec<Option<Regex>>,
        cidrs: Vec<CidrRange>,
    },
}

#[derive(Debug, Clone)]
enum CidrRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrRange {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (addr_str, prefix_len) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().ok()?),
            None => {
                let ip: std::net::IpAddr = s.parse().ok()?;
                let p = if ip.is_ipv4() { 32 } else { 128 };
                (s, p)
            }
        };
        let ip: std::net::IpAddr = addr_str.parse().ok()?;
        match ip {
            std::net::IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix_len)
                };
                Some(CidrRange::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            std::net::IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix_len)
                };
                Some(CidrRange::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn contains(&self, actual: &str) -> bool {
        let Ok(ip) = actual.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        match (self, ip) {
            (CidrRange::V4 { network, mask }, std::net::IpAddr::V4(v4)) => {
                (u32::from(v4) & *mask) == *network
            }
            (CidrRange::V6 { network, mask }, std::net::IpAddr::V6(v6)) => {
                (u128::from(v6) & *mask) == *network
            }
            _ => false,
        }
    }
}

/// Dé-échappe les séquences Sigma `\*`, `\?` et `\\` en conservant les chemins Windows (`\cmd.exe`).
fn unescape_sigma_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.peek() {
                Some('*') | Some('?') | Some('\\') => {
                    out.push(chars.next().unwrap());
                }
                _ => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Représentation normalisée d'une ligne de log avant matching.
struct ParsedEvent<'a> {
    raw_line: &'a str,
    line_lower: String,
    logsource: LogSource,
    /// Champs extraits si la ligne est un JSON (clés en minuscules, valeurs en minuscules).
    json_fields: Option<HashMap<String, String>>,
    /// Valeurs d'origine (casse préservée) pour les règles utilisant `|re`.
    json_fields_raw: Option<HashMap<String, String>>,
    /// Indicateur d'événements texte reconnus comme authentification / webserver.
    is_plain_text: bool,
}

// ════════════════════════════════════════════════════════════════════════════
// Moteur Sigma
// ════════════════════════════════════════════════════════════════════════════

#[pyclass]
struct SigmaEngine {
    rules: Vec<SigmaRule>,
    /// Index rapide par produit pour éviter de tester les règles d'une autre plateforme.
    by_product: HashMap<String, Vec<usize>>,
    /// Règles sans `product` explicite (catégorie/service seuls ou génériques).
    unscoped_indices: Vec<usize>,
}

#[pymethods]
impl SigmaEngine {
    #[new]
    fn new() -> Self {
        SigmaEngine {
            rules: Vec::new(),
            by_product: HashMap::new(),
            unscoped_indices: Vec::new(),
        }
    }

    /// Charge les règles Sigma depuis un répertoire.
    fn load_rules(&mut self, rules_dir: &str) -> PyResult<HashMap<String, usize>> {
        let path = Path::new(rules_dir);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(format!(
                "Répertoire non trouvé : {}",
                rules_dir
            )));
        }

        let mut loaded = 0usize;
        let mut skipped = 0usize;

        let yaml_files = collect_yaml_files(path);

        for file_path in &yaml_files {
            match fs::read_to_string(file_path) {
                Ok(content) => {
                    for doc in content.split("\n---") {
                        let doc = doc.trim();
                        if doc.is_empty() {
                            continue;
                        }
                        match serde_yaml::from_str::<SigmaRuleRaw>(doc) {
                            Ok(raw) => {
                                if let Some(rule) = compile_sigma_rule(raw, file_path) {
                                    let idx = self.rules.len();
                                    match &rule.logsource.product {
                                        Some(prod) => {
                                            self.by_product
                                                .entry(prod.clone())
                                                .or_default()
                                                .push(idx);
                                        }
                                        None => {
                                            self.unscoped_indices.push(idx);
                                        }
                                    }
                                    self.rules.push(rule);
                                    loaded += 1;
                                } else {
                                    skipped += 1;
                                }
                            }
                            Err(_) => skipped += 1,
                        }
                    }
                }
                Err(_) => skipped += 1,
            }
        }

        let mut stats = HashMap::new();
        stats.insert("loaded".to_string(), loaded);
        stats.insert("skipped".to_string(), skipped);
        stats.insert("files".to_string(), yaml_files.len());
        Ok(stats)
    }

    /// Nombre de règles chargées.
    fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Scanne une seule ligne de log (JSON structuré ou texte brut).
    fn scan_line(&self, py: Python, line: &str) -> PyResult<Vec<Py<PyDict>>> {
        let event = parse_event(line);
        let mut results = Vec::new();

        for rule in self.candidate_rules(&event.logsource) {
            if evaluate_rule(rule, &event) {
                let dict = PyDict::new(py);
                dict.set_item("rule", &rule.title)?;
                dict.set_item("id", &rule.id)?;
                dict.set_item("level", &rule.level)?;
                dict.set_item("description", &rule.description)?;
                dict.set_item("tags", &rule.tags)?;
                dict.set_item("falsepositives", &rule.falsepositives)?;
                if let Some(p) = &rule.logsource.product {
                    dict.set_item("product", p)?;
                }
                if let Some(c) = &rule.logsource.category {
                    dict.set_item("category", c)?;
                }
                if let Some(s) = &rule.logsource.service {
                    dict.set_item("service", s)?;
                }
                results.push(dict.into());
            }
        }
        Ok(results)
    }

    /// Scanne un fichier de log complet. Retourne un dict de résultats.
    fn scan_file(
        &self,
        py: Python,
        filepath: &str,
        max_lines: Option<usize>,
    ) -> PyResult<Py<PyDict>> {
        let max_lines = max_lines.unwrap_or(100_000);
        let path = Path::new(filepath);

        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(format!(
                "Fichier introuvable : {}",
                filepath
            )));
        }

        let start = std::time::Instant::now();

        // ── Cas 1 : Windows Event Log binaire (.evtx) ───────────────────────
        if log_common::is_evtx_file(path) {
            let parsed = log_common::parse_evtx_events(path, max_lines)
                .map_err(pyo3::exceptions::PyIOError::new_err)?;
            let events_scanned = parsed.events.len();

            let owned_events: Vec<(usize, String, HashMap<String, String>, HashMap<String, String>, LogSource)> =
                parsed
                    .events
                    .into_iter()
                    .enumerate()
                    .map(|(idx, ev)| {
                        let mut fields_lower = HashMap::with_capacity(ev.raw_fields.len());
                        for (k, v) in &ev.raw_fields {
                            fields_lower.insert(k.to_lowercase(), v.to_lowercase());
                        }
                        let mut fields_raw = HashMap::with_capacity(ev.raw_fields.len() + 4);
                        for (k, v) in ev.raw_fields {
                            fields_raw.insert(k.to_lowercase(), v);
                        }
                        apply_windows_field_aliases(&mut fields_lower, &mut fields_raw);
                        let logsource = infer_json_logsource(&fields_lower);
                        (idx + 1, ev.json_line, fields_lower, fields_raw, logsource)
                    })
                    .collect();

            let chunk_size = 500;
            let all_matches: Vec<(usize, Vec<(&SigmaRule, &str)>)> = owned_events
                .par_chunks(chunk_size)
                .flat_map(|chunk| {
                    let mut chunk_matches = Vec::new();
                    for (line_num, json_line, fields_lower, fields_raw, logsource) in chunk {
                        let event = ParsedEvent {
                            raw_line: json_line.as_str(),
                            line_lower: json_line.to_lowercase(),
                            logsource: logsource.clone(),
                            json_fields: Some(fields_lower.clone()),
                            json_fields_raw: Some(fields_raw.clone()),
                            is_plain_text: false,
                        };
                        let mut line_matches = Vec::new();
                        for rule in self.candidate_rules(&event.logsource) {
                            if evaluate_rule(rule, &event) {
                                line_matches.push((rule, json_line.as_str()));
                            }
                        }
                        if !line_matches.is_empty() {
                            chunk_matches.push((*line_num, line_matches));
                        }
                    }
                    chunk_matches
                })
                .collect();

            return build_scan_result(
                py,
                filepath,
                self.rules.len(),
                events_scanned,
                "evtx",
                parsed.corrupt_records,
                parsed.truncated,
                &all_matches,
                start.elapsed().as_millis() as u64,
            );
        }

        // ── Cas 2 : Logs texte (UTF-8 lossy pour ne jamais crasher) ────────
        let raw_bytes = fs::read(path)
            .map_err(|e| pyo3::exceptions::PyIOError::new_err(format!("Erreur lecture : {}", e)))?;
        let content = String::from_utf8_lossy(&raw_bytes);
        let raw_lines: Vec<&str> = content.lines().collect();

        // ── Sous-cas 2a : IIS / W3C Extended Log Format (`#Fields: ...`) ────
        if log_common::is_iis_w3c_log(&raw_lines) {
            let mut active_fields: Vec<String> = Vec::new();
            let mut w3c_rows: Vec<(usize, &str, HashMap<String, String>, HashMap<String, String>)> =
                Vec::new();
            let mut truncated = false;

            for (idx, line) in raw_lines.iter().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(new_fields) = log_common::parse_w3c_fields_line(trimmed) {
                    active_fields = new_fields;
                    continue;
                }
                if trimmed.starts_with('#') {
                    continue;
                }
                if w3c_rows.len() >= max_lines {
                    truncated = true;
                    break;
                }
                if let Some((lower, raw)) = log_common::parse_w3c_row(trimmed, &active_fields) {
                    w3c_rows.push((idx + 1, *line, lower, raw));
                }
            }

            let lines_scanned = w3c_rows.len();
            let webserver_ls = LogSource {
                product: None,
                category: Some("webserver".to_string()),
                service: None,
            };
            let chunk_size = 1000;
            let all_matches: Vec<(usize, Vec<(&SigmaRule, &str)>)> = w3c_rows
                .par_chunks(chunk_size)
                .flat_map(|chunk| {
                    let mut chunk_matches = Vec::new();
                    for (line_num, line, lower, raw) in chunk {
                        let event = ParsedEvent {
                            raw_line: line,
                            line_lower: line.to_lowercase(),
                            logsource: webserver_ls.clone(),
                            json_fields: Some(lower.clone()),
                            json_fields_raw: Some(raw.clone()),
                            is_plain_text: true,
                        };
                        let mut line_matches = Vec::new();
                        for rule in self.candidate_rules(&event.logsource) {
                            if evaluate_rule(rule, &event) {
                                line_matches.push((rule, *line));
                            }
                        }
                        if !line_matches.is_empty() {
                            chunk_matches.push((*line_num, line_matches));
                        }
                    }
                    chunk_matches
                })
                .collect();

            return build_scan_result(
                py,
                filepath,
                self.rules.len(),
                lines_scanned,
                "iis",
                0,
                truncated,
                &all_matches,
                start.elapsed().as_millis() as u64,
            );
        }

        // ── Sous-cas 2b : Logs texte génériques / JSONL ─────────────────────
        let lines: Vec<&str> = raw_lines
            .into_iter()
            .filter(|l| !l.trim().is_empty())
            .collect();
        let truncated = lines.len() > max_lines;
        let lines = if truncated { &lines[..max_lines] } else { &lines[..] };

        let lines_scanned = lines.len();

        let chunk_size = 1000;
        let all_matches: Vec<(usize, Vec<(&SigmaRule, &str)>)> = lines
            .par_chunks(chunk_size)
            .enumerate()
            .flat_map(|(chunk_idx, chunk)| {
                let mut chunk_matches = Vec::new();
                for (line_offset, line) in chunk.iter().enumerate() {
                    let event = parse_event(line);
                    let line_num = chunk_idx * chunk_size + line_offset + 1;
                    let mut line_matches = Vec::new();

                    for rule in self.candidate_rules(&event.logsource) {
                        if evaluate_rule(rule, &event) {
                            line_matches.push((rule, *line));
                        }
                    }

                    if !line_matches.is_empty() {
                        chunk_matches.push((line_num, line_matches));
                    }
                }
                chunk_matches
            })
            .collect();

        build_scan_result(
            py,
            filepath,
            self.rules.len(),
            lines_scanned,
            "text",
            0,
            truncated,
            &all_matches,
            start.elapsed().as_millis() as u64,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn build_scan_result(
    py: Python,
    filepath: &str,
    rules_loaded: usize,
    lines_scanned: usize,
    source_format: &str,
    corrupt_records: usize,
    truncated: bool,
    all_matches: &[(usize, Vec<(&SigmaRule, &str)>)],
    scan_duration_ms: u64,
) -> PyResult<Py<PyDict>> {
    let result = PyDict::new(py);
    result.set_item("file", filepath)?;
    result.set_item("rules_loaded", rules_loaded)?;
    result.set_item("lines_scanned", lines_scanned)?;
    result.set_item("source_format", source_format)?;
    result.set_item("corrupt_records", corrupt_records)?;
    result.set_item("truncated", truncated)?;

    let mut total_matches = 0usize;
    let mut summary_by_level: HashMap<String, usize> = HashMap::new();
    let mut seen_rules = HashSet::new();
    let alerts = pyo3::types::PyList::empty(py);

    for (line_num, matches) in all_matches {
        for (rule, sample_line) in matches {
            total_matches += 1;
            *summary_by_level.entry(rule.level.clone()).or_insert(0) += 1;

            if seen_rules.insert(&rule.title) {
                let alert = PyDict::new(py);
                alert.set_item("rule", &rule.title)?;
                alert.set_item("id", &rule.id)?;
                alert.set_item("level", &rule.level)?;
                alert.set_item("description", &rule.description)?;
                alert.set_item("tags", &rule.tags)?;
                alert.set_item("falsepositives", &rule.falsepositives)?;
                alert.set_item("first_seen_line", line_num)?;
                let sample: String = sample_line.chars().take(240).collect();
                alert.set_item("sample_line", sample)?;
                alerts.append(alert)?;
            }
        }
    }

    result.set_item("total_matches", total_matches)?;
    result.set_item("alerts", alerts)?;
    result.set_item("summary_by_level", summary_by_level)?;
    result.set_item("scan_duration_ms", scan_duration_ms)?;

    Ok(result.into())
}

impl SigmaEngine {
    /// Retourne uniquement les règles compatibles avec le `logsource` de l'événement.
    fn candidate_rules(&self, ev_ls: &LogSource) -> Vec<&SigmaRule> {
        let mut out = Vec::new();
        if let Some(prod) = &ev_ls.product {
            if let Some(indices) = self.by_product.get(prod) {
                for &i in indices {
                    out.push(&self.rules[i]);
                }
            }
        } else if ev_ls.category.as_deref() == Some("webserver") {
            // Pour une requête HTTP brute ne mentionnant pas "apache"/"nginx",
            // autoriser les règles webserver apache/nginx/sans product.
            for prod in ["apache", "nginx"] {
                if let Some(indices) = self.by_product.get(prod) {
                    for &i in indices {
                        out.push(&self.rules[i]);
                    }
                }
            }
        }
        for &i in &self.unscoped_indices {
            out.push(&self.rules[i]);
        }
        out
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Détection automatique du `logsource` d'un événement
// ════════════════════════════════════════════════════════════════════════════

fn parse_event<'a>(line: &'a str) -> ParsedEvent<'a> {
    let trimmed = line.trim();
    let line_lower = line.to_lowercase();

    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            let mut fields_lower: HashMap<String, String> = HashMap::with_capacity(map.len() + 4);
            let mut fields_raw: HashMap<String, String> = HashMap::with_capacity(map.len() + 4);
            for (k, v) in &map {
                let s = json_scalar_to_string(v);
                let kl = k.to_lowercase();
                fields_lower.insert(kl.clone(), s.to_lowercase());
                fields_raw.insert(kl, s);
            }
            apply_windows_field_aliases(&mut fields_lower, &mut fields_raw);
            let logsource = infer_json_logsource(&fields_lower);
            return ParsedEvent {
                raw_line: line,
                line_lower,
                logsource,
                json_fields: Some(fields_lower),
                json_fields_raw: Some(fields_raw),
                is_plain_text: false,
            };
        }
    }

    let logsource = infer_text_logsource(&line_lower);
    ParsedEvent {
        raw_line: line,
        line_lower,
        logsource,
        json_fields: None,
        json_fields_raw: None,
        is_plain_text: true,
    }
}

/// Normalise les alias standards Windows Security (4688) et PowerShell Classic (400/600/800)
/// vers les noms de champs attendus par les règles SigmaHQ (`Image`, `ParentImage`, `Data`).
fn apply_windows_field_aliases(
    fields_lower: &mut HashMap<String, String>,
    fields_raw: &mut HashMap<String, String>,
) {
    let channel = fields_lower.get("channel").map(String::as_str).unwrap_or("");
    let eid = fields_lower.get("eventid").map(String::as_str).unwrap_or("");

    if (channel == "security" || channel.contains("security-auditing")) && eid == "4688" {
        if !fields_lower.contains_key("image") {
            if let Some(v) = fields_lower.get("newprocessname").cloned() {
                fields_lower.insert("image".to_string(), v);
            }
            if let Some(v) = fields_raw.get("newprocessname").cloned() {
                fields_raw.insert("image".to_string(), v);
            }
        }
        if !fields_lower.contains_key("parentimage") {
            if let Some(v) = fields_lower.get("parentprocessname").cloned() {
                fields_lower.insert("parentimage".to_string(), v);
            }
            if let Some(v) = fields_raw.get("parentprocessname").cloned() {
                fields_raw.insert("parentimage".to_string(), v);
            }
        }
        if !fields_lower.contains_key("processid") {
            if let Some(v) = fields_lower.get("newprocessid").cloned() {
                fields_lower.insert("processid".to_string(), v);
            }
            if let Some(v) = fields_raw.get("newprocessid").cloned() {
                fields_raw.insert("processid".to_string(), v);
            }
        }
    } else if channel == "windows powershell" {
        if !fields_lower.contains_key("data") {
            if let Some(v) = fields_lower.get("message").cloned() {
                fields_lower.insert("data".to_string(), v);
            }
            if let Some(v) = fields_raw.get("message").cloned() {
                fields_raw.insert("data".to_string(), v);
            }
        }
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn infer_json_logsource(fields: &HashMap<String, String>) -> LogSource {
    // 1. Déduction prioritaire Windows / Sysmon / PowerShell via `Channel` + `EventID`.
    // Les événements Windows/NXLog/Winlogbeat exposent nativement `Product` (nom PE de
    // l'exécutable, ex. "Rubeus") et `Category` (sous-catégorie d'audit, ex. "Directory
    // Service Access") qui ne correspondent PAS au `logsource` Sigma.
    if let Some(channel) = fields.get("channel") {
        let eid = fields.get("eventid").and_then(|s| s.parse::<u32>().ok());
        if channel.contains("sysmon") {
            let cat = match eid {
                Some(1) => Some("process_creation"),
                Some(2) => Some("file_change"),
                Some(3) => Some("network_connection"),
                Some(5) => Some("process_termination"),
                Some(6) => Some("driver_load"),
                Some(7) => Some("image_load"),
                Some(8) => Some("create_remote_thread"),
                Some(9) => Some("raw_access_thread"),
                Some(10) => Some("process_access"),
                Some(11) => Some("file_event"),
                Some(12) | Some(13) | Some(14) => Some("registry_event"),
                Some(15) => Some("create_stream_hash"),
                Some(17) | Some(18) => Some("pipe_created"),
                Some(19) | Some(20) | Some(21) => Some("wmi_event"),
                Some(22) => Some("dns_query"),
                Some(23) | Some(26) => Some("file_delete"),
                Some(25) => Some("process_tampering"),
                _ => None,
            };
            return LogSource {
                product: Some("windows".to_string()),
                category: cat.map(str::to_string),
                service: Some("sysmon".to_string()),
            };
        }
        if channel == "security" || channel.contains("security-auditing") {
            let cat = match eid {
                Some(4688) => Some("process_creation"),
                _ => None,
            };
            return LogSource {
                product: Some("windows".to_string()),
                category: cat.map(str::to_string),
                service: Some("security".to_string()),
            };
        }
        if channel.contains("powershell/operational") {
            let cat = match eid {
                Some(4103) => Some("ps_module"),
                Some(4104) => Some("ps_script"),
                _ => None,
            };
            return LogSource {
                product: Some("windows".to_string()),
                category: cat.map(str::to_string),
                service: Some("powershell".to_string()),
            };
        }
        if channel == "windows powershell" {
            let cat = match eid {
                Some(400) | Some(800) => Some("ps_classic_start"),
                Some(600) => Some("ps_classic_provider_start"),
                _ => None,
            };
            return LogSource {
                product: Some("windows".to_string()),
                category: cat.map(str::to_string),
                service: Some("powershell-classic".to_string()),
            };
        }
        if channel.contains("ntlm") {
            return LogSource {
                product: Some("windows".to_string()),
                category: None,
                service: Some("ntlm".to_string()),
            };
        }
        let win_service = if channel.contains("taskscheduler") {
            Some("taskscheduler")
        } else if channel.contains("windows defender") {
            Some("windefend")
        } else if channel.contains("bits-client") {
            Some("bits-client")
        } else if channel.contains("wmi-activity") {
            Some("wmi")
        } else if channel.contains("dns-client") {
            Some("dns-client")
        } else if channel == "dns server" || channel.contains("dnsserver") {
            Some("dns-server")
        } else if channel.contains("smbclient") {
            Some("smbclient")
        } else if channel.contains("smbserver") {
            Some("smbserver")
        } else if channel.contains("security-mitigations") {
            Some("security-mitigations")
        } else if channel.contains("winrm") {
            Some("winrm")
        } else if channel.contains("ldap-client") {
            Some("ldap")
        } else if channel.contains("terminalservices-localsessionmanager") {
            Some("terminalservices-localsessionmanager")
        } else if channel.contains("terminalservices-remoteconnectionmanager") {
            Some("terminalservices-remoteconnectionmanager")
        } else if channel.contains("terminalservices-rdpclient") {
            Some("terminalservices-rdpclient")
        } else if channel.contains("windows firewall with advanced security") {
            Some("firewall-as")
        } else if channel.contains("codeintegrity/operational") {
            Some("codeintegrity-operational")
        } else if channel.contains("applocker") {
            Some("applocker")
        } else if channel.contains("printservice/admin") {
            Some("printservice-admin")
        } else if channel.contains("printservice/operational") {
            Some("printservice-operational")
        } else if channel.contains("driverframeworks-usermode") {
            Some("driverframeworks-usermode")
        } else if channel.contains("capi2") {
            Some("capi2")
        } else if channel.contains("certificateservicesclient-lifecycle-system") {
            Some("certificateservicesclient-lifecycle-system")
        } else if channel.contains("iis-configuration") {
            Some("iis-configuration")
        } else if channel.contains("openssh") {
            Some("openssh")
        } else if channel.contains("ms exchange") || channel == "ms exchange management" {
            Some("msexchange-management")
        } else if channel == "microsoft-windows-lsa/operational" || channel.contains("lsasrv") {
            Some("lsa-server")
        } else {
            None
        };
        if let Some(svc) = win_service {
            return LogSource {
                product: Some("windows".to_string()),
                category: None,
                service: Some(svc.to_string()),
            };
        }
        if channel == "system" {
            return LogSource {
                product: Some("windows".to_string()),
                category: None,
                service: Some("system".to_string()),
            };
        }
        if channel == "application" {
            return LogSource {
                product: Some("windows".to_string()),
                category: None,
                service: Some("application".to_string()),
            };
        }
        if channel.contains("microsoft-windows-") {
            return LogSource {
                product: Some("windows".to_string()),
                category: None,
                service: None,
            };
        }
    }

    // 2. Indices Windows JSON sans champ `Channel` explicite
    if fields.contains_key("eventid")
        && (fields.contains_key("hostname")
            || fields.contains_key("computer")
            || fields.contains_key("sourcename"))
    {
        return LogSource {
            product: Some("windows".to_string()),
            category: None,
            service: None,
        };
    }

    // 3. Champs `product`/`category`/`service` explicites en fallback pour les JSON synthétiques non-Windows
    let explicit_prod = fields.get("product").filter(|s| !s.is_empty()).cloned();
    let explicit_cat = fields.get("category").filter(|s| !s.is_empty()).cloned();
    let explicit_svc = fields.get("service").filter(|s| !s.is_empty()).cloned();
    if explicit_prod.is_some() || explicit_cat.is_some() || explicit_svc.is_some() {
        return LogSource {
            product: explicit_prod,
            category: explicit_cat,
            service: explicit_svc,
        };
    }

    LogSource::default()
}

fn infer_text_logsource(line_lower: &str) -> LogSource {
    // Requête HTTP / logs Apache / Nginx
    let looks_http = line_lower.contains("http/1.")
        || line_lower.contains("http/2")
        || line_lower.contains("\"get ")
        || line_lower.contains("\"post ")
        || line_lower.contains("\"put ")
        || line_lower.contains("\"delete ")
        || line_lower.contains("\"head ")
        || line_lower.contains("get /")
        || line_lower.contains("post /")
        || line_lower.contains("mod_jk")
        || line_lower.contains("[client ");
    if looks_http {
        let product = if line_lower.contains("apache")
            || line_lower.contains("httpd")
            || line_lower.contains("mod_jk")
        {
            Some("apache".to_string())
        } else if line_lower.contains("nginx") {
            Some("nginx".to_string())
        } else {
            None
        };
        return LogSource {
            product,
            category: Some("webserver".to_string()),
            service: None,
        };
    }

    // Syslog Linux / SSH / PAM / sudo
    let looks_linux_auth = line_lower.contains("sshd")
        || line_lower.contains("pam_unix")
        || line_lower.contains("failed password")
        || line_lower.contains("accepted password")
        || line_lower.contains("accepted publickey")
        || line_lower.contains("authentication failure")
        || line_lower.contains("invalid user")
        || line_lower.contains("sudo:");
    if looks_linux_auth {
        let service = if line_lower.contains("sshd") {
            Some("sshd".to_string())
        } else if line_lower.contains("sudo") {
            Some("sudo".to_string())
        } else {
            None
        };
        return LogSource {
            product: Some("linux".to_string()),
            category: Some("authentication".to_string()),
            service,
        };
    }

    LogSource::default()
}

fn logsource_matches(rule: &LogSource, ev: &LogSource) -> bool {
    // 1. Product
    if let Some(rp) = &rule.product {
        match &ev.product {
            Some(ep) if ep == rp => {}
            None if ev.category.as_deref() == Some("webserver")
                && (rp == "apache" || rp == "nginx") => {}
            _ => return false,
        }
    }

    // 2. Category
    if let Some(rc) = &rule.category {
        match &ev.category {
            Some(ec) if ec == rc => {}
            // Compatibilité registre Sigma : `registry_set`/`registry_add`/`registry_delete`
            // arrivent tous en Sysmon EID 12/13/14 (`registry_event`).
            Some(ec)
                if ec == "registry_event"
                    && matches!(
                        rc.as_str(),
                        "registry_set" | "registry_add" | "registry_delete" | "registry_rename"
                    ) => {}
            _ => return false,
        }
    }

    // 3. Service
    if let Some(rs) = &rule.service {
        match &ev.service {
            Some(es) if es == rs => {}
            // Un log `linux/authentication` générique ne précise pas toujours `sshd`.
            None if rule.product.as_deref() == Some("linux")
                && ev.product.as_deref() == Some("linux")
                && ev.category.as_deref() == Some("authentication")
                && rs == "sshd" => {}
            _ => return false,
        }
    }

    true
}

// ════════════════════════════════════════════════════════════════════════════
// Compilation des règles Sigma
// ════════════════════════════════════════════════════════════════════════════

fn collect_yaml_files(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_yaml_files(&path));
            } else if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }
    files
}

fn extract_ls_field(map: &HashMap<String, serde_yaml::Value>, key: &str) -> Option<String> {
    map.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
}

fn compile_sigma_rule(raw: SigmaRuleRaw, filepath: &str) -> Option<SigmaRule> {
    let detection = raw.detection?;
    let condition = detection
        .get("condition")
        .and_then(|v| v.as_str())
        .unwrap_or("selection")
        .to_string();

    // Ignorer les conditions avec agrégation pipe (`| count()`, etc.) non supportées ligne par ligne
    if condition.contains('|') {
        return None;
    }

    let logsource = match &raw.logsource {
        Some(ls) => LogSource {
            product: extract_ls_field(ls, "product"),
            category: extract_ls_field(ls, "category"),
            service: extract_ls_field(ls, "service"),
        },
        None => LogSource::default(),
    };

    let mut selections = Vec::new();

    for (key, value) in &detection {
        if key == "condition" {
            continue;
        }

        let variants = compile_selection_variants(value);
        if !variants.is_empty() {
            selections.push(CompiledSelection {
                name: key.clone(),
                variants,
            });
        }
    }

    if selections.is_empty() {
        return None;
    }

    Some(SigmaRule {
        title: raw.title.unwrap_or_else(|| "Untitled".to_string()),
        id: raw.id.unwrap_or_default(),
        description: raw.description.unwrap_or_default(),
        level: raw.level.unwrap_or_else(|| "medium".to_string()),
        author: raw.author.unwrap_or_default(),
        tags: raw.tags.unwrap_or_default(),
        falsepositives: raw.falsepositives.unwrap_or_default(),
        filepath: filepath.to_string(),
        logsource,
        selections,
        condition,
    })
}

fn compile_selection_variants(value: &serde_yaml::Value) -> Vec<Vec<SelectionMatcher>> {
    match value {
        // Liste : soit liste de strings (keywords), soit liste de dicts (variantes OR)
        serde_yaml::Value::Sequence(seq) => {
            if seq.iter().all(|v| v.is_mapping()) {
                seq.iter()
                    .map(compile_mapping_matchers)
                    .filter(|v| !v.is_empty())
                    .collect()
            } else {
                let keywords: Vec<String> = seq
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                    .collect();
                if keywords.is_empty() {
                    Vec::new()
                } else {
                    vec![vec![SelectionMatcher::Keywords(keywords)]]
                }
            }
        }
        serde_yaml::Value::Mapping(_) => {
            let matchers = compile_mapping_matchers(value);
            if matchers.is_empty() {
                Vec::new()
            } else {
                vec![matchers]
            }
        }
        serde_yaml::Value::String(s) => {
            vec![vec![SelectionMatcher::Keywords(vec![s.to_lowercase()])]]
        }
        _ => Vec::new(),
    }
}

fn compile_mapping_matchers(value: &serde_yaml::Value) -> Vec<SelectionMatcher> {
    let mut matchers = Vec::new();
    let Some(map) = value.as_mapping() else {
        return matchers;
    };
    for (k, v) in map {
        let field_raw = k.as_str().unwrap_or("");
        let parts: Vec<&str> = field_raw.split('|').collect();
        let field_lower = parts[0].trim().to_lowercase();
        if field_lower.is_empty() {
            continue;
        }
        let modifiers: Vec<String> = parts[1..].iter().map(|s| s.trim().to_lowercase()).collect();
        let values = extract_string_values(v);
        if values.is_empty() {
            continue;
        }

        let has_contains = modifiers.iter().any(|m| m == "contains");
        let has_startswith = modifiers.iter().any(|m| m == "startswith");
        let has_endswith = modifiers.iter().any(|m| m == "endswith");
        let has_all = modifiers.iter().any(|m| m == "all");
        let has_re = modifiers.iter().any(|m| m == "re");
        let has_cidr = modifiers.iter().any(|m| m == "cidr");
        let has_windash = modifiers.iter().any(|m| m == "windash");

        let cidrs = if has_cidr {
            values.iter().filter_map(|val| CidrRange::parse(val)).collect()
        } else {
            Vec::new()
        };

        let values: Vec<String> = if has_re || has_cidr {
            values
        } else if has_contains || has_startswith || has_endswith {
            values.into_iter().map(|s| unescape_sigma_value(&s)).collect()
        } else {
            values
        };

        let compiled_regexes = if has_re {
            let raw_vals = extract_raw_string_values(v);
            raw_vals
                .iter()
                .filter_map(|p| Regex::new(&format!("(?i){}", p)).ok())
                .collect()
        } else {
            Vec::new()
        };

        let wildcard_regexes = if !has_re && !has_cidr {
            values
                .iter()
                .map(|val| {
                    if !has_contains && !has_startswith && !has_endswith && has_unescaped_wildcard(val) {
                        let pat = sigma_wildcard_to_regex(val);
                        Regex::new(&format!("^{}$", pat)).ok()
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        matchers.push(SelectionMatcher::FieldValues {
            field_lower,
            values,
            has_contains,
            has_startswith,
            has_endswith,
            has_all,
            has_re,
            has_cidr,
            has_windash,
            compiled_regexes,
            wildcard_regexes,
            cidrs,
        });
    }
    matchers
}

fn has_unescaped_wildcard(s: &str) -> bool {
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '*' {
            return true;
        }
    }
    false
}

fn sigma_wildcard_to_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                if next == '*' || next == '?' || next == '\\' {
                    out.push_str(&regex::escape(&chars.next().unwrap().to_string()));
                    continue;
                }
            }
            out.push_str(r"\\");
        } else if c == '*' {
            out.push_str(".*");
        } else {
            out.push_str(&regex::escape(&c.to_string()));
        }
    }
    out
}

fn windash_variants(pat: &str) -> Vec<String> {
    let chars: Vec<char> = pat.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    let mut alt_slash = String::with_capacity(pat.len());
    let mut alt_dash = String::with_capacity(pat.len());
    let mut changed = false;
    for (i, &c) in chars.iter().enumerate() {
        let at_flag_pos = i == 0 || chars[i - 1].is_whitespace();
        if at_flag_pos && (c == '-' || c == '/' || c == '\u{2013}' || c == '\u{2014}') {
            alt_slash.push('/');
            alt_dash.push('-');
            changed = true;
        } else {
            alt_slash.push(c);
            alt_dash.push(c);
        }
    }
    if changed {
        vec![alt_dash, alt_slash]
    } else {
        vec![pat.to_string()]
    }
}

fn extract_string_values(value: &serde_yaml::Value) -> Vec<String> {
    match value {
        serde_yaml::Value::String(s) => vec![s.to_lowercase()],
        serde_yaml::Value::Number(n) => vec![n.to_string()],
        serde_yaml::Value::Bool(b) => vec![b.to_string()],
        serde_yaml::Value::Null => vec![String::new()],
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .filter_map(|v| match v {
                serde_yaml::Value::String(s) => Some(s.to_lowercase()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                serde_yaml::Value::Bool(b) => Some(b.to_string()),
                serde_yaml::Value::Null => Some(String::new()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_raw_string_values(value: &serde_yaml::Value) -> Vec<String> {
    match value {
        serde_yaml::Value::String(s) => vec![s.clone()],
        serde_yaml::Value::Number(n) => vec![n.to_string()],
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .filter_map(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Évaluation des règles Sigma
// ════════════════════════════════════════════════════════════════════════════

fn evaluate_rule(rule: &SigmaRule, event: &ParsedEvent) -> bool {
    if !logsource_matches(&rule.logsource, &event.logsource) {
        return false;
    }

    let mut selection_results: HashMap<&str, bool> = HashMap::with_capacity(rule.selections.len());
    for sel in &rule.selections {
        let matched = sel
            .variants
            .iter()
            .any(|variant| variant.iter().all(|m| evaluate_matcher(m, event)));
        selection_results.insert(&sel.name, matched);
    }

    evaluate_condition(&rule.condition, &selection_results)
}

fn evaluate_matcher(matcher: &SelectionMatcher, event: &ParsedEvent) -> bool {
    match matcher {
        SelectionMatcher::Keywords(keywords) => keywords
            .iter()
            .any(|kw| event.line_lower.contains(kw.as_str())),
        SelectionMatcher::FieldValues {
            field_lower,
            values,
            has_contains,
            has_startswith,
            has_endswith,
            has_all,
            has_re,
            has_cidr,
            has_windash,
            compiled_regexes,
            wildcard_regexes,
            cidrs,
        } => {
            // 1. Événement structuré (EVTX / JSON / IIS W3C) : matching STRICT sur le champ nommé !
            if let Some(fields) = &event.json_fields {
                let Some(actual) = fields.get(field_lower) else {
                    // Champ absent : ne matche que si la règle cherche explicitement null/""
                    return values.iter().any(|v| v.is_empty()) && !*has_all;
                };
                if *has_cidr {
                    if cidrs.is_empty() {
                        return false;
                    }
                    return if *has_all {
                        cidrs.iter().all(|c| c.contains(actual))
                    } else {
                        cidrs.iter().any(|c| c.contains(actual))
                    };
                }
                if *has_re {
                    let raw_actual = event
                        .json_fields_raw
                        .as_ref()
                        .and_then(|m| m.get(field_lower))
                        .map(|s| s.as_str())
                        .unwrap_or(actual.as_str());
                    if compiled_regexes.is_empty() {
                        return false;
                    }
                    return if *has_all {
                        compiled_regexes.iter().all(|re| re.is_match(raw_actual))
                    } else {
                        compiled_regexes.iter().any(|re| re.is_match(raw_actual))
                    };
                }
                let check = |idx: usize, pat: &str| {
                    let wre = wildcard_regexes.get(idx).and_then(|o| o.as_ref());
                    if *has_windash {
                        return windash_variants(pat).iter().any(|v| {
                            value_matches_structured(
                                v,
                                actual,
                                *has_contains,
                                *has_startswith,
                                *has_endswith,
                                wre,
                            )
                        });
                    }
                    value_matches_structured(
                        pat,
                        actual,
                        *has_contains,
                        *has_startswith,
                        *has_endswith,
                        wre,
                    )
                };
                return if *has_all {
                    values.iter().enumerate().all(|(i, v)| check(i, v))
                } else {
                    values.iter().enumerate().any(|(i, v)| check(i, v))
                };
            }

            // 2. Log texte brut (ex. SSH / Apache) : seulement si le `logsource` a déjà filtré
            if !event.is_plain_text {
                return false;
            }
            if *has_re {
                if compiled_regexes.is_empty() {
                    return false;
                }
                return if *has_all {
                    compiled_regexes
                        .iter()
                        .all(|re| re.is_match(event.raw_line))
                } else {
                    compiled_regexes
                        .iter()
                        .any(|re| re.is_match(event.raw_line))
                };
            }
            let check_text = |pat: &str| {
                if *has_startswith {
                    event.line_lower.starts_with(pat)
                } else if *has_endswith {
                    event.line_lower.ends_with(pat)
                } else {
                    event.line_lower.contains(pat)
                }
            };
            if *has_all {
                values.iter().all(|v| check_text(v))
            } else {
                values.iter().any(|v| check_text(v))
            }
        }
    }
}

fn value_matches_structured(
    value: &str,
    actual: &str,
    contains: bool,
    startswith: bool,
    endswith: bool,
    wildcard_re: Option<&Regex>,
) -> bool {
    if contains {
        actual.contains(value)
    } else if startswith {
        actual.starts_with(value)
    } else if endswith {
        actual.ends_with(value)
    } else if let Some(re) = wildcard_re {
        re.is_match(actual)
    } else {
        // Défaut Sigma conforme à la spécification : égalité exacte (insensible à la casse)
        actual == value
    }
}

/// Analyseur booléen récursif descendant pour les conditions Sigma :
/// supporte `(`, `)`, `and`, `or`, `not`, `1 of <pattern>`, `all of <pattern>`.
fn evaluate_condition(condition: &str, results: &HashMap<&str, bool>) -> bool {
    let expanded = condition.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<&str> = expanded.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    let mut pos = 0usize;
    let val = parse_or(&tokens, &mut pos, results);
    val && pos == tokens.len()
}

fn parse_or(tokens: &[&str], pos: &mut usize, results: &HashMap<&str, bool>) -> bool {
    let mut left = parse_and(tokens, pos, results);
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("or") {
        *pos += 1;
        let right = parse_and(tokens, pos, results);
        left = left || right;
    }
    left
}

fn parse_and(tokens: &[&str], pos: &mut usize, results: &HashMap<&str, bool>) -> bool {
    let mut left = parse_not(tokens, pos, results);
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("and") {
        *pos += 1;
        let right = parse_not(tokens, pos, results);
        left = left && right;
    }
    left
}

fn parse_not(tokens: &[&str], pos: &mut usize, results: &HashMap<&str, bool>) -> bool {
    if *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("not") {
        *pos += 1;
        return !parse_not(tokens, pos, results);
    }
    parse_primary(tokens, pos, results)
}

fn parse_primary(tokens: &[&str], pos: &mut usize, results: &HashMap<&str, bool>) -> bool {
    if *pos >= tokens.len() {
        return false;
    }
    let tk = tokens[*pos];
    if tk == "(" {
        *pos += 1;
        let v = parse_or(tokens, pos, results);
        if *pos < tokens.len() && tokens[*pos] == ")" {
            *pos += 1;
        }
        return v;
    }
    // `1 of pattern*` / `all of pattern*`
    if (tk == "1" || tk.eq_ignore_ascii_case("all"))
        && *pos + 2 < tokens.len()
        && tokens[*pos + 1].eq_ignore_ascii_case("of")
    {
        let is_all = tk.eq_ignore_ascii_case("all");
        let raw_pat = tokens[*pos + 2];
        *pos += 3;
        let matched: Vec<bool> = if raw_pat == "them" {
            results
                .iter()
                .filter(|(k, _)| !k.starts_with("filter"))
                .map(|(_, &v)| v)
                .collect()
        } else if let Some(prefix) = raw_pat.strip_suffix('*') {
            results
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(_, &v)| v)
                .collect()
        } else {
            results.get(raw_pat).copied().into_iter().collect()
        };
        return if is_all {
            !matched.is_empty() && matched.iter().all(|&v| v)
        } else {
            matched.iter().any(|&v| v)
        };
    }

    *pos += 1;
    results.get(tk).copied().unwrap_or(false)
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn sigma_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SigmaEngine>()?;
    Ok(())
}

// ════════════════════════════════════════════════════════════════════════════
// Tests unitaires Rust
// ════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(
        product: Option<&str>,
        category: Option<&str>,
        service: Option<&str>,
        yaml: &str,
    ) -> SigmaRule {
        let mut raw: SigmaRuleRaw = serde_yaml::from_str(yaml).unwrap();
        let mut ls = HashMap::new();
        if let Some(p) = product {
            ls.insert(
                "product".to_string(),
                serde_yaml::Value::String(p.to_string()),
            );
        }
        if let Some(c) = category {
            ls.insert(
                "category".to_string(),
                serde_yaml::Value::String(c.to_string()),
            );
        }
        if let Some(s) = service {
            ls.insert(
                "service".to_string(),
                serde_yaml::Value::String(s.to_string()),
            );
        }
        raw.logsource = Some(ls);
        compile_sigma_rule(raw, "test.yml").unwrap()
    }

    #[test]
    fn windows_sysmon_does_not_match_onelogin_or_linux() {
        let onelogin = make_rule(
            Some("onelogin"),
            None,
            None,
            "title: OneLogin Test\ndetection:\n  selection:\n    event_type_id: 24\n  filter:\n    actor: x\n  condition: selection and not filter\n",
        );
        let linux_rule = make_rule(
            Some("linux"),
            Some("authentication"),
            None,
            "title: SSH Brute Force\ndetection:\n  selection:\n    - failed password\n  condition: selection\n",
        );
        let win_ev = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":10,"Image":"C:\\Windows\\System32\\cmd.exe","TargetImage":"C:\\Windows\\System32\\lsass.exe"}"#,
        );
        assert!(!evaluate_rule(&onelogin, &win_ev));
        assert!(!evaluate_rule(&linux_rule, &win_ev));
    }

    #[test]
    fn structured_event_id_exact_match() {
        let rule = make_rule(
            Some("windows"),
            Some("process_creation"),
            Some("sysmon"),
            "title: Cmd Exec\ndetection:\n  selection:\n    EventID: 1\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n",
        );
        let ev_eid1 = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Image":"C:\\Windows\\System32\\cmd.exe"}"#,
        );
        let ev_eid10 = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":10,"Image":"C:\\Windows\\System32\\cmd.exe"}"#,
        );
        assert!(evaluate_rule(&rule, &ev_eid1));
        assert!(!evaluate_rule(&rule, &ev_eid10));
    }

    #[test]
    fn boolean_condition_with_parens_and_not_filter() {
        let mut r = HashMap::new();
        r.insert("sel_a", true);
        r.insert("sel_b", false);
        r.insert("filter_1", false);
        r.insert("filter_2", true);
        assert!(evaluate_condition("(sel_a or sel_b) and not filter_1", &r));
        assert!(!evaluate_condition(
            "(sel_a or sel_b) and not (filter_1 or filter_2)",
            &r
        ));
        assert!(evaluate_condition("1 of sel_* and not filter_1", &r));
        assert!(!evaluate_condition("all of sel_* and not filter_1", &r));
    }

    #[test]
    fn iis_w3c_structured_tunna_and_null_fields() {
        let header = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
        let fields = log_common::parse_w3c_fields_line(header).unwrap();
        let line = "2019-09-03 10:13:36 10.0.2.15 GET /erp/conn.aspx proxy&port=3389&ip=127.0.0.1 80 - 10.0.2.17 - - 200 0 0 7";
        let (lower, raw) = log_common::parse_w3c_row(line, &fields).unwrap();
        let ev = ParsedEvent {
            raw_line: line,
            line_lower: line.to_lowercase(),
            logsource: LogSource {
                product: None,
                category: Some("webserver".to_string()),
                service: None,
            },
            json_fields: Some(lower),
            json_fields_raw: Some(raw),
            is_plain_text: true,
        };
        let rule = make_rule(
            None,
            Some("webserver"),
            None,
            "title: Tunna Test\ndetection:\n  selection:\n    cs-uri-query|contains|all:\n      - 'proxy&port='\n      - '&ip='\n    cs-user-agent: null\n    sc-status: 200\n  condition: selection\n",
        );
        assert!(evaluate_rule(&rule, &ev));
    }

    #[test]
    fn infers_windows_channel_services() {
        let mut f = HashMap::new();
        f.insert(
            "channel".to_string(),
            "microsoft-windows-taskscheduler/operational".to_string(),
        );
        assert_eq!(
            infer_json_logsource(&f).service.as_deref(),
            Some("taskscheduler")
        );
        f.insert(
            "channel".to_string(),
            "microsoft-windows-windows defender/operational".to_string(),
        );
        assert_eq!(
            infer_json_logsource(&f).service.as_deref(),
            Some("windefend")
        );
    }

    #[test]
    fn cidr_filters_private_ipv4_and_ipv6() {
        let rule = make_rule(
            Some("windows"),
            None,
            Some("security"),
            "title: Public RDP\ndetection:\n  selection:\n    EventID: 4624\n    LogonType: 10\n  filter_local:\n    IpAddress|cidr:\n      - '10.0.0.0/8'\n      - '127.0.0.0/8'\n      - '::1/128'\n  condition: selection and not filter_local\n",
        );
        let ev_loop = parse_event(
            r#"{"Channel":"Security","EventID":"4624","LogonType":"10","IpAddress":"127.0.0.1"}"#,
        );
        let ev_priv = parse_event(
            r#"{"Channel":"Security","EventID":"4624","LogonType":"10","IpAddress":"10.0.2.17"}"#,
        );
        let ev_v6 = parse_event(
            r#"{"Channel":"Security","EventID":"4624","LogonType":"10","IpAddress":"::1"}"#,
        );
        let ev_pub = parse_event(
            r#"{"Channel":"Security","EventID":"4624","LogonType":"10","IpAddress":"203.0.113.42"}"#,
        );
        assert!(!evaluate_rule(&rule, &ev_loop));
        assert!(!evaluate_rule(&rule, &ev_priv));
        assert!(!evaluate_rule(&rule, &ev_v6));
        assert!(evaluate_rule(&rule, &ev_pub));
    }

    #[test]
    fn unescapes_sigma_wildcard_in_contains_and_supports_windash() {
        let rule = make_rule(
            Some("windows"),
            Some("process_creation"),
            None,
            "title: AppCmd\ndetection:\n  sel:\n    CommandLine|contains: ':\\*'\n    CommandLine|windash|contains: ' /text'\n  condition: sel\n",
        );
        let ev_slash = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":"1","CommandLine":"appcmd.exe list apppool /text:*"}"#,
        );
        let ev_dash = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":"1","CommandLine":"appcmd.exe list apppool -text:*"}"#,
        );
        assert!(evaluate_rule(&rule, &ev_slash));
        assert!(evaluate_rule(&rule, &ev_dash));
    }

    #[test]
    fn aliases_security_4688_newprocessname_to_image() {
        let rule = make_rule(
            Some("windows"),
            Some("process_creation"),
            None,
            "title: Bitsadmin\ndetection:\n  sel:\n    Image|endswith: '\\bitsadmin.exe'\n    CommandLine|contains: '/transfer'\n  condition: sel\n",
        );
        let ev = parse_event(
            r#"{"Channel":"Security","EventID":4688,"NewProcessName":"C:\\Windows\\System32\\bitsadmin.exe","ParentProcessName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"bitsadmin.exe /transfer job http://example.com/a"}"#,
        );
        assert!(evaluate_rule(&rule, &ev));
    }

    #[test]
    fn channel_overrides_windows_product_and_category_fields() {
        let ev_sysmon = parse_event(
            r#"{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Product":"Rubeus","Category":"Process Create (rule: ProcessCreate)","Image":"C:\\Users\\test\\Desktop\\Rubeus.exe","CommandLine":"Rubeus.exe asktgt /ptt"}"#,
        );
        assert_eq!(ev_sysmon.logsource.product.as_deref(), Some("windows"));
        assert_eq!(
            ev_sysmon.logsource.category.as_deref(),
            Some("process_creation")
        );
        assert_eq!(ev_sysmon.logsource.service.as_deref(), Some("sysmon"));

        let ev_sec = parse_event(
            r#"{"Channel":"Security","EventID":4662,"Category":"Directory Service Access","Properties":"{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"}"#,
        );
        assert_eq!(ev_sec.logsource.product.as_deref(), Some("windows"));
        assert_eq!(ev_sec.logsource.service.as_deref(), Some("security"));

        // Fallback conservé pour les JSON synthétiques non-Windows
        let ev_custom = parse_event(
            r#"{"product":"onelogin","category":"authentication","event_type_id":24}"#,
        );
        assert_eq!(ev_custom.logsource.product.as_deref(), Some("onelogin"));
        assert_eq!(
            ev_custom.logsource.category.as_deref(),
            Some("authentication")
        );
    }
}
