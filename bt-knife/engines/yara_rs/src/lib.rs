//! yara_rs — Scanner YARA en Rust pour bt-knife.
//!
//! Wrapper autour de yara-x (VirusTotal) exposé via PyO3.
//! Compile les règles une seule fois et scanne des fichiers de manière optimisée.

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::fs;
use std::path::Path;

// ════════════════════════════════════════════════════════════════════════════
// Scanner YARA
// ════════════════════════════════════════════════════════════════════════════

#[pyclass]
struct YaraScanner {
    /// Règles compilées prêtes pour le scan
    compiled_rules: Vec<CompiledRuleSet>,
    total_rules: usize,
    total_skipped: usize,
}

struct CompiledRuleSet {
    rules: yara_x::Rules,
    source_file: String,
}

#[pymethods]
impl YaraScanner {
    #[new]
    fn new() -> Self {
        YaraScanner {
            compiled_rules: Vec::new(),
            total_rules: 0,
            total_skipped: 0,
        }
    }

    /// Charge et compile les règles YARA depuis un répertoire.
    fn load_rules(&mut self, py: Python, rules_dir: &str) -> PyResult<Py<PyDict>> {
        let path = Path::new(rules_dir);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                format!("Répertoire non trouvé : {}", rules_dir),
            ));
        }

        let rule_files = collect_yara_files(path);
        let mut loaded = 0usize;
        let mut skipped = 0usize;

        for file_path in &rule_files {
            match fs::read_to_string(file_path) {
                Ok(source) => {
                    let mut compiler = yara_x::Compiler::new();
                    match compiler.add_source(source.as_str()) {
                        Ok(_) => {
                            let rules = compiler.build();
                            loaded += 1;
                            self.compiled_rules.push(CompiledRuleSet {
                                rules,
                                source_file: file_path.clone(),
                            });
                        }
                        Err(_) => skipped += 1,
                    }
                }
                Err(_) => skipped += 1,
            }
        }

        self.total_rules = loaded;
        self.total_skipped = skipped;

        let stats = PyDict::new(py);
        stats.set_item("loaded", loaded)?;
        stats.set_item("skipped", skipped)?;
        stats.set_item("files", rule_files.len())?;
        Ok(stats.into())
    }

    /// Nombre de fichiers de règles compilés.
    fn rule_count(&self) -> usize {
        self.total_rules
    }

    /// Scanne un fichier avec toutes les règles compilées.
    fn scan_file(&self, py: Python, filepath: &str) -> PyResult<Py<PyDict>> {
        let path = Path::new(filepath);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                format!("Fichier introuvable : {}", filepath),
            ));
        }

        let file_data = fs::read(path).map_err(|e| {
            pyo3::exceptions::PyIOError::new_err(format!("Erreur lecture : {}", e))
        })?;

        let start = std::time::Instant::now();
        let mut all_matches = Vec::new();

        for rule_set in &self.compiled_rules {
            let mut scanner = yara_x::Scanner::new(&rule_set.rules);
            match scanner.scan(&file_data) {
                Ok(results) => {
                    for matched_rule in results.matching_rules() {
                        all_matches.push((
                            matched_rule.identifier().to_string(),
                            matched_rule.namespace().to_string(),
                            matched_rule
                                .tags()
                                .map(|t| t.identifier().to_string())
                                .collect::<Vec<_>>(),
                            rule_set.source_file.clone(),
                        ));
                    }
                }
                Err(_) => continue,
            }
        }

        let result = PyDict::new(py);
        result.set_item("scanned", true)?;
        result.set_item("rules_loaded", self.total_rules)?;
        result.set_item("rules_skipped", self.total_skipped)?;

        let matches_list = PyList::empty(py);
        for (rule, namespace, tags, _source) in &all_matches {
            let m = PyDict::new(py);
            m.set_item("rule", rule)?;
            m.set_item("namespace", namespace)?;
            m.set_item("tags", tags)?;
            matches_list.append(m)?;
        }
        result.set_item("matches", matches_list)?;
        result.set_item("scan_duration_ms", start.elapsed().as_millis() as u64)?;

        Ok(result.into())
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Utilitaires
// ════════════════════════════════════════════════════════════════════════════

fn collect_yara_files(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_yara_files(&path));
            } else if path
                .extension()
                .map_or(false, |e| e == "yar" || e == "yara")
            {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }
    files
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn yara_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<YaraScanner>()?;
    Ok(())
}
