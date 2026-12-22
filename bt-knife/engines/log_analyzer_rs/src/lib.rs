//! log_analyzer_rs — Parsing et extraction d'IOCs haute performance pour logs.
//!
//! Utilise mmap pour lire les gros fichiers et des regex compiles pour
//! extraire IOCs et statistiques sans charger tout le fichier en memoire.

use memmap2::Mmap;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::sync::LazyLock;

// ════════════════════════════════════════════════════════════════════════════
// Regex compiles pour les IOCs (memes patterns que utils_rs)
// ════════════════════════════════════════════════════════════════════════════

struct LogPatterns {
    ipv4: Regex,
    domain: Regex,
    url: Regex,
    email: Regex,
    md5: Regex,
    sha256: Regex,
    private_ip: Regex,
    // Log format detection
    nginx_combined: Regex,
    apache_common: Regex,
    syslog: Regex,
}

static PATTERNS: LazyLock<LogPatterns> = LazyLock::new(|| LogPatterns {
    ipv4: Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b",
    ).unwrap(),
    domain: Regex::new(
        r"(?i)\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|info|biz|io|co|ru|cn|xyz|top|tk|ml|ga|cf|gq|edu|gov|mil|int|eu|uk|de|fr|es|it|nl|au|ca|br|jp|kr|in)\b",
    ).unwrap(),
    url: Regex::new(r#"(?i)https?://[^\s<>"'\)\]}{,;]+"#).unwrap(),
    email: Regex::new(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b").unwrap(),
    md5: Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap(),
    sha256: Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap(),
    private_ip: Regex::new(
        r"^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|255\.255\.255\.255)",
    ).unwrap(),
    nginx_combined: Regex::new(
        r#"^\d+\.\d+\.\d+\.\d+ - .+ \[.+\] ".+ .+ HTTP/.+" \d{3} \d+"#,
    ).unwrap(),
    apache_common: Regex::new(
        r#"^\d+\.\d+\.\d+\.\d+ .+ .+ \[.+\] ".+ .+ HTTP/.+" \d{3}"#,
    ).unwrap(),
    syslog: Regex::new(
        r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+",
    ).unwrap(),
});

// ════════════════════════════════════════════════════════════════════════════
// Analyse de fichier de log
// ════════════════════════════════════════════════════════════════════════════

/// Parse un fichier de log avec mmap et extrait toutes les IOCs + statistiques.
/// Retourne un dict Python avec extracted_iocs et log_stats.
#[pyfunction]
#[pyo3(signature = (filepath, max_per_type=10000))]
fn parse_log_file(py: Python, filepath: &str, max_per_type: usize) -> PyResult<Py<PyDict>> {
    let file = File::open(filepath).map_err(|e| {
        pyo3::exceptions::PyIOError::new_err(format!("Cannot open file: {}", e))
    })?;

    let metadata = file.metadata().map_err(|e| {
        pyo3::exceptions::PyIOError::new_err(format!("Cannot read metadata: {}", e))
    })?;

    let file_size = metadata.len() as usize;

    // Pour les petits fichiers, lire directement
    let content = if file_size == 0 {
        String::new()
    } else {
        let mmap = unsafe {
            Mmap::map(&file).map_err(|e| {
                pyo3::exceptions::PyIOError::new_err(format!("mmap failed: {}", e))
            })?
        };
        String::from_utf8_lossy(&mmap).to_string()
    };

    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();

    // Detect log format from first non-empty lines
    let format = detect_format(&lines);

    // Extract IOCs
    let patterns = &*PATTERNS;
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut domain_counts: HashMap<String, usize> = HashMap::new();
    let mut url_counts: HashMap<String, usize> = HashMap::new();
    let mut email_set: Vec<String> = Vec::new();
    let mut md5_set: Vec<String> = Vec::new();
    let mut sha256_set: Vec<String> = Vec::new();

    for line in &lines {
        // IPs
        if ip_counts.len() < max_per_type {
            for m in patterns.ipv4.find_iter(line) {
                let ip = m.as_str().to_string();
                if !patterns.private_ip.is_match(&ip) {
                    *ip_counts.entry(ip).or_insert(0) += 1;
                }
            }
        }

        // Domains
        if domain_counts.len() < max_per_type {
            for m in patterns.domain.find_iter(line) {
                *domain_counts.entry(m.as_str().to_string()).or_insert(0) += 1;
            }
        }

        // URLs
        if url_counts.len() < max_per_type {
            for m in patterns.url.find_iter(line) {
                *url_counts.entry(m.as_str().to_string()).or_insert(0) += 1;
            }
        }

        // Emails
        if email_set.len() < max_per_type {
            for m in patterns.email.find_iter(line) {
                let val = m.as_str().to_string();
                if !email_set.contains(&val) {
                    email_set.push(val);
                }
            }
        }

        // Hashes
        if md5_set.len() < max_per_type {
            for m in patterns.md5.find_iter(line) {
                let val = m.as_str().to_string();
                if val.len() == 32 && !md5_set.contains(&val) {
                    md5_set.push(val);
                }
            }
        }
        if sha256_set.len() < max_per_type {
            for m in patterns.sha256.find_iter(line) {
                let val = m.as_str().to_string();
                if val.len() == 64 && !sha256_set.contains(&val) {
                    sha256_set.push(val);
                }
            }
        }
    }

    // Sort IPs by count descending
    let mut ip_sorted: Vec<(String, usize)> = ip_counts.into_iter().collect();
    ip_sorted.sort_by(|a, b| b.1.cmp(&a.1));

    let mut url_sorted: Vec<(String, usize)> = url_counts.into_iter().collect();
    url_sorted.sort_by(|a, b| b.1.cmp(&a.1));

    let mut domain_sorted: Vec<(String, usize)> = domain_counts.into_iter().collect();
    domain_sorted.sort_by(|a, b| b.1.cmp(&a.1));

    // Build result dict
    let result = PyDict::new(py);

    // log_stats
    let stats = PyDict::new(py);
    stats.set_item("total_lines", total_lines)?;
    stats.set_item("file_size", file_size)?;
    stats.set_item("format", format)?;
    result.set_item("log_stats", stats)?;

    // extracted_iocs
    let iocs = PyDict::new(py);

    // IPs with counts
    let ips_dict = PyDict::new(py);
    ips_dict.set_item("count", ip_sorted.len())?;
    let top_ips: Vec<Py<PyDict>> = ip_sorted.iter().map(|(ip, count)| {
        let d = PyDict::new(py);
        d.set_item("value", ip).unwrap();
        d.set_item("occurrences", count).unwrap();
        d.into()
    }).collect();
    ips_dict.set_item("top", top_ips)?;
    iocs.set_item("ips", ips_dict)?;

    // URLs with counts
    let urls_dict = PyDict::new(py);
    urls_dict.set_item("count", url_sorted.len())?;
    let top_urls: Vec<Py<PyDict>> = url_sorted.iter().map(|(url, count)| {
        let d = PyDict::new(py);
        d.set_item("value", url).unwrap();
        d.set_item("occurrences", count).unwrap();
        d.into()
    }).collect();
    urls_dict.set_item("top", top_urls)?;
    iocs.set_item("urls", urls_dict)?;

    // Domains with counts
    let domains_dict = PyDict::new(py);
    domains_dict.set_item("count", domain_sorted.len())?;
    let top_domains: Vec<Py<PyDict>> = domain_sorted.iter().map(|(d, count)| {
        let dict = PyDict::new(py);
        dict.set_item("value", d).unwrap();
        dict.set_item("occurrences", count).unwrap();
        dict.into()
    }).collect();
    domains_dict.set_item("top", top_domains)?;
    iocs.set_item("domains", domains_dict)?;

    // Hashes
    let hashes_dict = PyDict::new(py);
    hashes_dict.set_item("md5", md5_set)?;
    hashes_dict.set_item("sha256", sha256_set)?;
    iocs.set_item("hashes", hashes_dict)?;

    result.set_item("extracted_iocs", iocs)?;

    Ok(result.into())
}

fn detect_format(lines: &[&str]) -> &'static str {
    let patterns = &*PATTERNS;
    let sample: Vec<&&str> = lines.iter().filter(|l| !l.is_empty()).take(10).collect();

    let mut nginx = 0;
    let mut apache = 0;
    let mut syslog = 0;

    for line in &sample {
        if patterns.nginx_combined.is_match(line) {
            nginx += 1;
        } else if patterns.apache_common.is_match(line) {
            apache += 1;
        } else if patterns.syslog.is_match(line) {
            syslog += 1;
        }
    }

    if nginx > apache && nginx > syslog {
        "nginx"
    } else if apache > syslog {
        "apache"
    } else if syslog > 0 {
        "syslog"
    } else {
        "generic"
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn log_analyzer_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_log_file, m)?)?;
    Ok(())
}
