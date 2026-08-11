//! sigma_rs — Moteur de détection Sigma en Rust pour bt-knife.
//!
//! Charge des règles Sigma (YAML) et les applique sur des fichiers de log
//! avec un matching optimisé via regex compilé et memory-mapped I/O.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use rayon::prelude::*;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

// ════════════════════════════════════════════════════════════════════════════
// Structures de données Sigma
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Deserialize)]
struct SigmaRuleRaw {
    title: Option<String>,
    id: Option<String>,
    status: Option<String>,
    description: Option<String>,
    level: Option<String>,
    author: Option<String>,
    tags: Option<Vec<String>>,
    logsource: Option<HashMap<String, serde_yaml::Value>>,
    detection: Option<HashMap<String, serde_yaml::Value>>,
    falsepositives: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
struct SigmaRule {
    title: String,
    id: String,
    description: String,
    level: String,
    author: String,
    tags: Vec<String>,
    falsepositives: Vec<String>,
    filepath: String,
    // Compiled detection
    selections: Vec<CompiledSelection>,
    condition: String,
}

#[derive(Debug, Clone)]
struct CompiledSelection {
    name: String,
    /// Chaque matcher est un (field_name, patterns) où patterns sont OR'd
    matchers: Vec<SelectionMatcher>,
}

#[derive(Debug, Clone)]
enum SelectionMatcher {
    /// Keyword list — match si la ligne contient au moins un keyword
    Keywords(Vec<String>),
    /// Field-value — match si un champ == une des valeurs
    FieldValues {
        field: String,
        values: Vec<String>,
        modifiers: Vec<String>, // contains, startswith, endswith, re, all
    },
}

// ════════════════════════════════════════════════════════════════════════════
// Moteur Sigma
// ════════════════════════════════════════════════════════════════════════════

#[pyclass]
struct SigmaEngine {
    rules: Vec<SigmaRule>,
    /// Regex cache pour les patterns compilés
    regex_cache: HashMap<String, Regex>,
}

#[pymethods]
impl SigmaEngine {
    #[new]
    fn new() -> Self {
        SigmaEngine {
            rules: Vec::new(),
            regex_cache: HashMap::new(),
        }
    }

    /// Charge les règles Sigma depuis un répertoire.
    fn load_rules(&mut self, rules_dir: &str) -> PyResult<HashMap<String, usize>> {
        let path = Path::new(rules_dir);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                format!("Répertoire non trouvé : {}", rules_dir),
            ));
        }

        let mut loaded = 0usize;
        let mut skipped = 0usize;

        let yaml_files = collect_yaml_files(path);

        for file_path in &yaml_files {
            match fs::read_to_string(file_path) {
                Ok(content) => {
                    // Un fichier peut contenir plusieurs documents YAML
                    for doc in content.split("\n---") {
                        let doc = doc.trim();
                        if doc.is_empty() {
                            continue;
                        }
                        match serde_yaml::from_str::<SigmaRuleRaw>(doc) {
                            Ok(raw) => {
                                if let Some(rule) = compile_sigma_rule(raw, file_path) {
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

    /// Scanne une seule ligne de log.
    fn scan_line(&self, py: Python, line: &str) -> PyResult<Vec<Py<PyDict>>> {
        let mut results = Vec::new();
        let line_lower = line.to_lowercase();

        for rule in &self.rules {
            if evaluate_rule(rule, line, &line_lower) {
                let dict = PyDict::new(py);
                dict.set_item("rule", &rule.title)?;
                dict.set_item("id", &rule.id)?;
                dict.set_item("level", &rule.level)?;
                dict.set_item("description", &rule.description)?;
                dict.set_item("tags", &rule.tags)?;
                dict.set_item("falsepositives", &rule.falsepositives)?;
                results.push(dict.into());
            }
        }
        Ok(results)
    }

    /// Scanne un fichier de log complet. Retourne un dict de résultats.
    fn scan_file(&self, py: Python, filepath: &str, max_lines: Option<usize>) -> PyResult<Py<PyDict>> {
        let max_lines = max_lines.unwrap_or(100_000);
        let path = Path::new(filepath);

        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                format!("Fichier introuvable : {}", filepath),
            ));
        }

        let content = fs::read_to_string(path).map_err(|e| {
            pyo3::exceptions::PyIOError::new_err(format!("Erreur lecture : {}", e))
        })?;

        let start = std::time::Instant::now();

        // Collecter les lignes non-vides
        let lines: Vec<&str> = content
            .lines()
            .take(max_lines)
            .filter(|l| !l.trim().is_empty())
            .collect();

        let lines_scanned = lines.len();

        // Scanner toutes les lignes (en parallèle par chunks)
        let chunk_size = 1000;
        let all_matches: Vec<(usize, Vec<(&SigmaRule, &str)>)> = lines
            .par_chunks(chunk_size)
            .enumerate()
            .flat_map(|(chunk_idx, chunk)| {
                let mut chunk_matches = Vec::new();
                for (line_offset, line) in chunk.iter().enumerate() {
                    let line_lower = line.to_lowercase();
                    let line_num = chunk_idx * chunk_size + line_offset + 1;
                    let mut line_matches = Vec::new();

                    for rule in &self.rules {
                        if evaluate_rule(rule, line, &line_lower) {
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

        // Construire le résultat
        let result = PyDict::new(py);
        result.set_item("file", filepath)?;
        result.set_item("rules_loaded", self.rules.len())?;
        result.set_item("lines_scanned", lines_scanned)?;

        let mut total_matches = 0usize;
        let mut summary_by_level: HashMap<String, usize> = HashMap::new();
        let mut seen_rules = std::collections::HashSet::new();
        let alerts = pyo3::types::PyList::empty(py);

        for (line_num, matches) in &all_matches {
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
                    alert.set_item("sample_line", &sample_line[..sample_line.len().min(200)])?;
                    alerts.append(alert)?;
                }
            }
        }

        result.set_item("total_matches", total_matches)?;
        result.set_item("alerts", alerts)?;
        result.set_item("summary_by_level", summary_by_level)?;
        result.set_item("scan_duration_ms", start.elapsed().as_millis() as u64)?;

        Ok(result.into())
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Fonctions utilitaires
// ════════════════════════════════════════════════════════════════════════════

fn collect_yaml_files(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_yaml_files(&path));
            } else if path.extension().map_or(false, |e| e == "yml" || e == "yaml") {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }
    files
}

fn compile_sigma_rule(raw: SigmaRuleRaw, filepath: &str) -> Option<SigmaRule> {
    let detection = raw.detection?;
    let condition = detection
        .get("condition")
        .and_then(|v| v.as_str())
        .unwrap_or("selection")
        .to_string();

    let mut selections = Vec::new();

    for (key, value) in &detection {
        if key == "condition" {
            continue;
        }

        let matchers = compile_selection_value(value);
        if !matchers.is_empty() {
            selections.push(CompiledSelection {
                name: key.clone(),
                matchers,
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
        selections,
        condition,
    })
}

fn compile_selection_value(value: &serde_yaml::Value) -> Vec<SelectionMatcher> {
    let mut matchers = Vec::new();

    match value {
        // Liste de keywords : ["keyword1", "keyword2"]
        serde_yaml::Value::Sequence(seq) => {
            let keywords: Vec<String> = seq
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_lowercase()))
                .collect();
            if !keywords.is_empty() {
                matchers.push(SelectionMatcher::Keywords(keywords));
            }
        }
        // Dict de field → values
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                let field_raw = k.as_str().unwrap_or("").to_string();

                // Parser les modifiers : FieldName|contains|all
                let parts: Vec<&str> = field_raw.split('|').collect();
                let field = parts[0].to_string();
                let modifiers: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();

                let values = extract_string_values(v);
                if !values.is_empty() {
                    matchers.push(SelectionMatcher::FieldValues {
                        field,
                        values,
                        modifiers,
                    });
                }
            }
        }
        // Valeur simple (string)
        serde_yaml::Value::String(s) => {
            matchers.push(SelectionMatcher::Keywords(vec![s.to_lowercase()]));
        }
        _ => {}
    }

    matchers
}

fn extract_string_values(value: &serde_yaml::Value) -> Vec<String> {
    match value {
        serde_yaml::Value::String(s) => vec![s.to_lowercase()],
        serde_yaml::Value::Number(n) => vec![n.to_string()],
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .filter_map(|v| match v {
                serde_yaml::Value::String(s) => Some(s.to_lowercase()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Évalue une règle Sigma sur une ligne de log.
fn evaluate_rule(rule: &SigmaRule, line: &str, line_lower: &str) -> bool {
    // Évaluer chaque sélection
    let mut selection_results: HashMap<&str, bool> = HashMap::new();

    for sel in &rule.selections {
        let matched = evaluate_selection(sel, line, line_lower);
        selection_results.insert(&sel.name, matched);
    }

    // Évaluer la condition
    evaluate_condition(&rule.condition, &selection_results)
}

fn evaluate_selection(sel: &CompiledSelection, line: &str, line_lower: &str) -> bool {
    // Tous les matchers doivent matcher (AND entre matchers)
    for matcher in &sel.matchers {
        let matched = match matcher {
            SelectionMatcher::Keywords(keywords) => {
                // Au moins un keyword doit être trouvé (OR)
                keywords.iter().any(|kw| line_lower.contains(kw.as_str()))
            }
            SelectionMatcher::FieldValues {
                field: _,
                values,
                modifiers,
            } => {
                let has_contains = modifiers.iter().any(|m| m == "contains");
                let has_startswith = modifiers.iter().any(|m| m == "startswith");
                let has_endswith = modifiers.iter().any(|m| m == "endswith");
                let has_all = modifiers.iter().any(|m| m == "all");
                let has_re = modifiers.iter().any(|m| m == "re");

                if has_re {
                    // Regex matching
                    if has_all {
                        values.iter().all(|v| {
                            Regex::new(v).map_or(false, |re| re.is_match(line))
                        })
                    } else {
                        values.iter().any(|v| {
                            Regex::new(v).map_or(false, |re| re.is_match(line))
                        })
                    }
                } else if has_all {
                    // ALL values must match
                    values.iter().all(|v| {
                        value_matches(v, line_lower, has_contains, has_startswith, has_endswith)
                    })
                } else {
                    // ANY value matches (OR)
                    values.iter().any(|v| {
                        value_matches(v, line_lower, has_contains, has_startswith, has_endswith)
                    })
                }
            }
        };

        if !matched {
            return false;
        }
    }

    true
}

fn value_matches(
    value: &str,
    line_lower: &str,
    contains: bool,
    startswith: bool,
    endswith: bool,
) -> bool {
    if contains || (!startswith && !endswith) {
        // Default : contains
        line_lower.contains(value)
    } else if startswith {
        line_lower.starts_with(value)
    } else if endswith {
        line_lower.ends_with(value)
    } else {
        line_lower.contains(value)
    }
}

fn evaluate_condition(condition: &str, results: &HashMap<&str, bool>) -> bool {
    let condition = condition.trim();

    // Simple conditions
    if let Some(&result) = results.get(condition) {
        return result;
    }

    // "selection and not filter"
    if condition.contains(" and not ") {
        let parts: Vec<&str> = condition.splitn(2, " and not ").collect();
        if parts.len() == 2 {
            let sel = results.get(parts[0].trim()).copied().unwrap_or(false);
            let filt = results.get(parts[1].trim()).copied().unwrap_or(false);
            return sel && !filt;
        }
    }

    // "selection and filter"
    if condition.contains(" and ") {
        let parts: Vec<&str> = condition.split(" and ").collect();
        return parts
            .iter()
            .all(|p| results.get(p.trim()).copied().unwrap_or(false));
    }

    // "selection or filter"
    if condition.contains(" or ") {
        let parts: Vec<&str> = condition.split(" or ").collect();
        return parts
            .iter()
            .any(|p| results.get(p.trim()).copied().unwrap_or(false));
    }

    // "not selection"
    if let Some(rest) = condition.strip_prefix("not ") {
        return !results.get(rest.trim()).copied().unwrap_or(false);
    }

    // "1 of selection*" or "all of selection*"
    if condition.starts_with("1 of ") || condition.starts_with("all of ") {
        let is_all = condition.starts_with("all of ");
        let pattern = if is_all {
            condition.strip_prefix("all of ").unwrap_or("*")
        } else {
            condition.strip_prefix("1 of ").unwrap_or("*")
        };
        let pattern = pattern.trim().trim_end_matches('*');

        let matching: Vec<bool> = results
            .iter()
            .filter(|(k, _)| k.starts_with(pattern))
            .map(|(_, &v)| v)
            .collect();

        if is_all {
            return !matching.is_empty() && matching.iter().all(|&v| v);
        } else {
            return matching.iter().any(|&v| v);
        }
    }

    // Fallback : chercher "selection"
    results.get("selection").copied().unwrap_or(false)
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn sigma_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SigmaEngine>()?;
    Ok(())
}
