//! log_analyzer_rs — Parsing et extraction d'IOCs haute performance pour logs.
//!
//! Supporte :
//! - Logs texte (nginx, apache, syslog, IIS / W3C Extended, générique) via mmap
//! - Fichiers binaires Windows Event Log (.evtx, BinXML / UTF-16LE) via `log_common`
//!
//! Sépare explicitement les IPs publiques (`ips`, enrichissables via TI externe)
//! des IPs privées / loopback (`private_ips`, utiles en investigation interne mais
//! jamais envoyées aux APIs de Threat Intelligence tierces).

use memmap2::Mmap;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::LazyLock;

const MAX_EVTX_EVENTS: usize = 100_000;

// ════════════════════════════════════════════════════════════════════════════
// Regex compilés pour les IOCs (mêmes patterns que utils_rs)
// ════════════════════════════════════════════════════════════════════════════

struct LogPatterns {
    ipv4: Regex,
    domain: Regex,
    url: Regex,
    email: Regex,
    md5: Regex,
    sha256: Regex,
    private_ip: Regex,
    unusable_ip: Regex,
    // Log format detection
    nginx_combined: Regex,
    apache_common: Regex,
    syslog: Regex,
}

static PATTERNS: LazyLock<LogPatterns> = LazyLock::new(|| LogPatterns {
    ipv4: Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b",
    )
    .unwrap(),
    domain: Regex::new(
        r"(?i)\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|info|biz|io|co|ru|cn|xyz|top|tk|ml|ga|cf|gq|edu|gov|mil|int|eu|uk|de|fr|es|it|nl|au|ca|br|jp|kr|in)\b",
    )
    .unwrap(),
    url: Regex::new(r#"(?i)https?://[^\s<>"'\)\]}{,;]+"#).unwrap(),
    email: Regex::new(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b").unwrap(),
    md5: Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap(),
    sha256: Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap(),
    private_ip: Regex::new(
        r"^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.)",
    )
    .unwrap(),
    unusable_ip: Regex::new(r"^(?:0\.0\.0\.0|255\.255\.255\.255)$").unwrap(),
    nginx_combined: Regex::new(
        r#"^\d+\.\d+\.\d+\.\d+ - .+ \[.+\] ".+ .+ HTTP/.+" \d{3} \d+"#,
    )
    .unwrap(),
    apache_common: Regex::new(
        r#"^\d+\.\d+\.\d+\.\d+ .+ .+ \[.+\] ".+ .+ HTTP/.+" \d{3}"#,
    )
    .unwrap(),
    syslog: Regex::new(
        r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+",
    )
    .unwrap(),
});

#[derive(Default)]
struct IocBuckets {
    ip_counts: HashMap<String, usize>,
    private_ip_counts: HashMap<String, usize>,
    domain_counts: HashMap<String, usize>,
    url_counts: HashMap<String, usize>,
    email_set: Vec<String>,
    md5_set: Vec<String>,
    sha256_set: Vec<String>,
}

impl IocBuckets {
    fn extract_from_text(&mut self, text: &str, max_per_type: usize) {
        let patterns = &*PATTERNS;

        // IPs publiques et privées (séparées pour éviter d'envoyer des RFC1918 aux APIs TI)
        for m in patterns.ipv4.find_iter(text) {
            let ip = m.as_str();
            if patterns.unusable_ip.is_match(ip) {
                continue;
            }
            if patterns.private_ip.is_match(ip) {
                if self.private_ip_counts.contains_key(ip)
                    || self.private_ip_counts.len() < max_per_type
                {
                    *self.private_ip_counts.entry(ip.to_string()).or_insert(0) += 1;
                }
            } else if self.ip_counts.contains_key(ip) || self.ip_counts.len() < max_per_type {
                *self.ip_counts.entry(ip.to_string()).or_insert(0) += 1;
            }
        }

        // Domaines
        for m in patterns.domain.find_iter(text) {
            let d = m.as_str();
            if self.domain_counts.contains_key(d) || self.domain_counts.len() < max_per_type {
                *self.domain_counts.entry(d.to_string()).or_insert(0) += 1;
            }
        }

        // URLs
        for m in patterns.url.find_iter(text) {
            let u = m.as_str();
            if self.url_counts.contains_key(u) || self.url_counts.len() < max_per_type {
                *self.url_counts.entry(u.to_string()).or_insert(0) += 1;
            }
        }

        // Emails
        if self.email_set.len() < max_per_type {
            for m in patterns.email.find_iter(text) {
                let val = m.as_str().to_string();
                if !self.email_set.contains(&val) {
                    self.email_set.push(val);
                    if self.email_set.len() >= max_per_type {
                        break;
                    }
                }
            }
        }

        // Hashes
        if self.md5_set.len() < max_per_type {
            for m in patterns.md5.find_iter(text) {
                let val = m.as_str().to_string();
                if val.len() == 32 && !self.md5_set.contains(&val) {
                    self.md5_set.push(val);
                    if self.md5_set.len() >= max_per_type {
                        break;
                    }
                }
            }
        }
        if self.sha256_set.len() < max_per_type {
            for m in patterns.sha256.find_iter(text) {
                let val = m.as_str().to_string();
                if val.len() == 64 && !self.sha256_set.contains(&val) {
                    self.sha256_set.push(val);
                    if self.sha256_set.len() >= max_per_type {
                        break;
                    }
                }
            }
        }
    }

    fn into_py_dict(self, py: Python) -> PyResult<Py<PyDict>> {
        let iocs = PyDict::new(py);

        iocs.set_item("ips", build_counted_dict(py, self.ip_counts)?)?;
        iocs.set_item("private_ips", build_counted_dict(py, self.private_ip_counts)?)?;
        iocs.set_item("urls", build_counted_dict(py, self.url_counts)?)?;
        iocs.set_item("domains", build_counted_dict(py, self.domain_counts)?)?;

        let hashes_dict = PyDict::new(py);
        hashes_dict.set_item("md5", self.md5_set)?;
        hashes_dict.set_item("sha256", self.sha256_set)?;
        iocs.set_item("hashes", hashes_dict)?;

        Ok(iocs.into())
    }
}

fn build_counted_dict(py: Python, counts: HashMap<String, usize>) -> PyResult<Py<PyDict>> {
    let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let dict = PyDict::new(py);
    dict.set_item("count", sorted.len())?;
    let top: Vec<Py<PyDict>> = sorted
        .iter()
        .map(|(val, count)| {
            let d = PyDict::new(py);
            d.set_item("value", val).unwrap();
            d.set_item("occurrences", count).unwrap();
            d.into()
        })
        .collect();
    dict.set_item("top", top)?;
    Ok(dict.into())
}

// ════════════════════════════════════════════════════════════════════════════
// Analyse de fichier de log
// ════════════════════════════════════════════════════════════════════════════

/// Parse un fichier de log (texte ou binaire Windows EVTX) et extrait IOCs + stats.
/// Retourne un dict Python avec `extracted_iocs` et `log_stats`.
#[pyfunction]
#[pyo3(signature = (filepath, max_per_type=10000))]
fn parse_log_file(py: Python, filepath: &str, max_per_type: usize) -> PyResult<Py<PyDict>> {
    let path = Path::new(filepath);
    let file = File::open(path).map_err(|e| {
        pyo3::exceptions::PyIOError::new_err(format!("Cannot open file: {}", e))
    })?;

    let metadata = file.metadata().map_err(|e| {
        pyo3::exceptions::PyIOError::new_err(format!("Cannot read metadata: {}", e))
    })?;
    let file_size = metadata.len() as usize;

    // ── Cas 1 : Windows Event Log binaire (.evtx) ───────────────────────
    if log_common::is_evtx_file(path) {
        let parsed = log_common::parse_evtx_events(path, MAX_EVTX_EVENTS)
            .map_err(pyo3::exceptions::PyIOError::new_err)?;

        let mut buckets = IocBuckets::default();
        let mut event_id_counts: HashMap<String, usize> = HashMap::new();
        let mut channel_counts: HashMap<String, usize> = HashMap::new();

        for ev in &parsed.events {
            if let Some(eid) = ev.raw_fields.get("EventID") {
                if !eid.is_empty() {
                    *event_id_counts.entry(eid.clone()).or_insert(0) += 1;
                }
            }
            if let Some(ch) = ev.raw_fields.get("Channel") {
                if !ch.is_empty() {
                    *channel_counts.entry(ch.clone()).or_insert(0) += 1;
                }
            }
            // Extraire les IOCs uniquement sur les valeurs de champs utiles (pas les noms XML)
            for val in ev.raw_fields.values() {
                if !val.is_empty() {
                    buckets.extract_from_text(val, max_per_type);
                }
            }
        }

        let mut top_event_ids: Vec<(String, usize)> = event_id_counts.into_iter().collect();
        top_event_ids.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let mut top_channels: Vec<(String, usize)> = channel_counts.into_iter().collect();
        top_channels.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let result = PyDict::new(py);
        let stats = PyDict::new(py);
        stats.set_item("total_lines", parsed.events.len())?;
        stats.set_item("event_count", parsed.events.len())?;
        stats.set_item("corrupt_records", parsed.corrupt_records)?;
        stats.set_item("truncated", parsed.truncated)?;
        stats.set_item("file_size", file_size)?;
        stats.set_item("format", "evtx")?;

        let eid_list: Vec<Py<PyDict>> = top_event_ids
            .into_iter()
            .take(15)
            .map(|(eid, count)| {
                let d = PyDict::new(py);
                d.set_item("event_id", eid).unwrap();
                d.set_item("count", count).unwrap();
                d.into()
            })
            .collect();
        let ch_list: Vec<Py<PyDict>> = top_channels
            .into_iter()
            .take(10)
            .map(|(ch, count)| {
                let d = PyDict::new(py);
                d.set_item("channel", ch).unwrap();
                d.set_item("count", count).unwrap();
                d.into()
            })
            .collect();
        stats.set_item("top_event_ids", eid_list)?;
        stats.set_item("channels", ch_list)?;

        result.set_item("log_stats", stats)?;
        result.set_item("extracted_iocs", buckets.into_py_dict(py)?)?;
        return Ok(result.into());
    }

    // ── Cas 2 : Logs texte (mmap) ────────────────────────────────────────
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
    let format = detect_format(&lines);
    let is_w3c = format == "iis";

    let mut buckets = IocBuckets::default();
    let mut data_lines = 0usize;

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Dans les logs W3C/IIS, les en-têtes `#...` sont des commentaires de schéma
        if is_w3c && trimmed.starts_with('#') {
            continue;
        }
        data_lines += 1;
        buckets.extract_from_text(trimmed, max_per_type);
    }

    let result = PyDict::new(py);
    let stats = PyDict::new(py);
    stats.set_item("total_lines", total_lines)?;
    stats.set_item("data_lines", data_lines)?;
    stats.set_item("file_size", file_size)?;
    stats.set_item("format", format)?;
    result.set_item("log_stats", stats)?;
    result.set_item("extracted_iocs", buckets.into_py_dict(py)?)?;

    Ok(result.into())
}

fn detect_format(lines: &[&str]) -> &'static str {
    if log_common::is_iis_w3c_log(lines) {
        return "iis";
    }

    let patterns = &*PATTERNS;
    let sample: Vec<&&str> = lines.iter().filter(|l| !l.trim().is_empty()).take(10).collect();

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_public_and_private_ips() {
        let mut buckets = IocBuckets::default();
        buckets.extract_from_text(
            "src=10.0.2.17 dst=10.0.2.15 loopback=127.0.0.1 pub=8.8.8.8 zero=0.0.0.0",
            100,
        );
        assert_eq!(buckets.ip_counts.get("8.8.8.8"), Some(&1));
        assert!(!buckets.ip_counts.contains_key("10.0.2.17"));
        assert!(!buckets.ip_counts.contains_key("0.0.0.0"));
        assert_eq!(buckets.private_ip_counts.get("10.0.2.17"), Some(&1));
        assert_eq!(buckets.private_ip_counts.get("10.0.2.15"), Some(&1));
        assert_eq!(buckets.private_ip_counts.get("127.0.0.1"), Some(&1));
        assert!(!buckets.private_ip_counts.contains_key("0.0.0.0"));
    }

    #[test]
    fn detects_iis_format() {
        let lines = vec![
            "#Software: Microsoft Internet Information Services 10.0",
            "#Version: 1.0",
            "#Fields: date time s-ip cs-method cs-uri-stem",
        ];
        assert_eq!(detect_format(&lines), "iis");
    }
}
