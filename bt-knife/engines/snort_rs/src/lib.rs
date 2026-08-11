//! snort_rs — Moteur Snort/Suricata IDS en Rust pour bt-knife.
//!
//! Expose un moteur de détection réseau haute performance via PyO3.
//! Supporte le parsing de règles Snort et le matching sur des paquets.

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use aho_corasick::AhoCorasick;
use rayon::prelude::*;
use regex::bytes::Regex as BytesRegex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

// ════════════════════════════════════════════════════════════════════════════
// Structures de données
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
struct SnortRule {
    sid: u32,
    rev: u32,
    action: String,
    proto: String,
    src_ip: String,
    src_port: String,
    dst_ip: String,
    dst_port: String,
    direction: String, // "->" ou "<>"
    msg: String,
    classtype: String,
    priority: u8,
    content_patterns: Vec<ContentPattern>,
    pcre_patterns: Vec<BytesRegex>,
    flow: String,
    flags: String,
    references: Vec<String>,
}

#[derive(Debug, Clone)]
struct ContentPattern {
    pattern: Vec<u8>,
    nocase: bool,
    depth: Option<usize>,
    offset: Option<usize>,
}

// ════════════════════════════════════════════════════════════════════════════
// Moteur Snort
// ════════════════════════════════════════════════════════════════════════════

#[pyclass]
struct SnortEngine {
    rules: Vec<SnortRule>,
    // Multi-pattern matcher pour le content matching rapide
    ac_matcher: Option<AhoCorasick>,
    // Mapping pattern_index → rule_indices
    pattern_to_rules: Vec<Vec<usize>>,
}

#[pymethods]
impl SnortEngine {
    #[new]
    fn new() -> Self {
        SnortEngine {
            rules: Vec::new(),
            ac_matcher: None,
            pattern_to_rules: Vec::new(),
        }
    }

    /// Charge les règles Snort depuis un répertoire.
    /// Retourne le nombre de règles chargées.
    fn load_rules(&mut self, rules_dir: &str) -> PyResult<HashMap<String, usize>> {
        let path = Path::new(rules_dir);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(
                format!("Répertoire non trouvé : {}", rules_dir),
            ));
        }

        let mut loaded = 0usize;
        let mut skipped = 0usize;
        let mut files_processed = 0usize;

        // Collecter tous les .rules
        let rule_files: Vec<_> = walkdir(path, "rules");

        for rule_file in &rule_files {
            files_processed += 1;
            if let Ok(content) = fs::read_to_string(rule_file) {
                for line in content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    match parse_rule(line) {
                        Some(rule) => {
                            self.rules.push(rule);
                            loaded += 1;
                        }
                        None => skipped += 1,
                    }
                }
            }
        }

        // Construire l'index Aho-Corasick pour le multi-pattern matching
        self.build_ac_index();

        let mut stats = HashMap::new();
        stats.insert("loaded".to_string(), loaded);
        stats.insert("skipped".to_string(), skipped);
        stats.insert("files".to_string(), files_processed);
        Ok(stats)
    }

    /// Nombre de règles chargées.
    fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Scanne un paquet et retourne les alertes.
    fn scan_packet(&self, py: Python, pkt_info: &Bound<'_, PyDict>) -> PyResult<Py<PyList>> {
        let proto: String = pkt_info
            .get_item("proto")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default();
        let src_ip: String = pkt_info
            .get_item("src_ip")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default();
        let dst_ip: String = pkt_info
            .get_item("dst_ip")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default();
        let src_port: u16 = pkt_info
            .get_item("src_port")?
            .map(|v| v.extract::<u16>().unwrap_or(0))
            .unwrap_or(0);
        let dst_port: u16 = pkt_info
            .get_item("dst_port")?
            .map(|v| v.extract::<u16>().unwrap_or(0))
            .unwrap_or(0);
        let payload: Vec<u8> = pkt_info
            .get_item("payload")?
            .map(|v| v.extract::<Vec<u8>>().unwrap_or_default())
            .unwrap_or_default();
        let flags: String = pkt_info
            .get_item("flags")?
            .map(|v| v.extract::<String>().unwrap_or_default())
            .unwrap_or_default();

        let matches = self.match_packet(&proto, &src_ip, src_port, &dst_ip, dst_port, &payload, &flags);

        let result = PyList::empty(py);
        for m in matches {
            let dict = PyDict::new(py);
            dict.set_item("sid", m.sid)?;
            dict.set_item("rev", m.rev)?;
            dict.set_item("msg", &m.msg)?;
            dict.set_item("classtype", &m.classtype)?;
            dict.set_item("priority", m.priority)?;
            dict.set_item("references", &m.references)?;
            result.append(dict)?;
        }
        Ok(result.into())
    }

    /// Scanne une liste de paquets en parallèle (batch mode).
    fn scan_packets_batch(
        &self,
        py: Python,
        packets: Vec<Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyList>> {
        let result = PyList::empty(py);

        // Conversion en données Rust pour parallélisme (dans le thread GIL)
        let rust_packets: Vec<PacketData> = packets
            .iter()
            .filter_map(|pkt| {
                Some(PacketData {
                    proto: pkt.get_item("proto").ok()??.extract::<String>().ok()?,
                    src_ip: pkt.get_item("src_ip").ok()??.extract::<String>().ok()?,
                    dst_ip: pkt.get_item("dst_ip").ok()??.extract::<String>().ok()?,
                    src_port: pkt.get_item("src_port").ok()??.extract::<u16>().ok()?,
                    dst_port: pkt.get_item("dst_port").ok()??.extract::<u16>().ok()?,
                    payload: pkt.get_item("payload").ok()??.extract::<Vec<u8>>().ok()?,
                    flags: pkt.get_item("flags").ok().flatten()
                        .and_then(|v| v.extract::<String>().ok())
                        .unwrap_or_default(),
                })
            })
            .collect();

        // Scanner en parallèle avec rayon
        let all_matches: Vec<Vec<&SnortRule>> = rust_packets
            .par_iter()
            .map(|pkt| {
                self.match_packet(
                    &pkt.proto, &pkt.src_ip, pkt.src_port,
                    &pkt.dst_ip, pkt.dst_port, &pkt.payload, &pkt.flags,
                )
            })
            .collect();

        for (pkt_idx, matches) in all_matches.iter().enumerate() {
            for m in matches {
                let dict = PyDict::new(py);
                dict.set_item("sid", m.sid)?;
                dict.set_item("msg", &m.msg)?;
                dict.set_item("classtype", &m.classtype)?;
                dict.set_item("priority", m.priority)?;
                dict.set_item("packet_index", pkt_idx)?;
                result.append(dict)?;
            }
        }
        Ok(result.into())
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Implémentation interne
// ════════════════════════════════════════════════════════════════════════════

struct PacketData {
    proto: String,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
    flags: String,
}

impl SnortEngine {
    /// Construit l'index Aho-Corasick pour le multi-pattern matching.
    fn build_ac_index(&mut self) {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pattern_to_rules: Vec<Vec<usize>> = Vec::new();

        for (rule_idx, rule) in self.rules.iter().enumerate() {
            for cp in &rule.content_patterns {
                let pattern = if cp.nocase {
                    cp.pattern.to_ascii_lowercase()
                } else {
                    cp.pattern.clone()
                };

                // Chercher si ce pattern existe déjà
                let pat_idx = patterns.iter().position(|p| p == &pattern);
                match pat_idx {
                    Some(idx) => {
                        pattern_to_rules[idx].push(rule_idx);
                    }
                    None => {
                        patterns.push(pattern);
                        pattern_to_rules.push(vec![rule_idx]);
                    }
                }
            }
        }

        if !patterns.is_empty() {
            self.ac_matcher = AhoCorasick::builder()
                .ascii_case_insensitive(false)
                .build(&patterns)
                .ok();
        }
        self.pattern_to_rules = pattern_to_rules;
    }

    /// Matche un paquet contre toutes les règles.
    fn match_packet<'a>(
        &'a self,
        proto: &str,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
        flags: &str,
    ) -> Vec<&'a SnortRule> {
        let mut matched = Vec::new();

        for rule in &self.rules {
            // Vérifier le protocole
            if rule.proto != "ip" && rule.proto != proto {
                continue;
            }

            // Vérifier les ports
            if !port_matches(&rule.dst_port, dst_port) {
                continue;
            }
            if !port_matches(&rule.src_port, src_port) {
                continue;
            }

            // Vérifier les flags TCP
            if !rule.flags.is_empty() && !flags.is_empty() {
                if !flags_match(&rule.flags, flags) {
                    continue;
                }
            }

            // Vérifier les content patterns
            let mut content_ok = true;
            for cp in &rule.content_patterns {
                if !content_match(payload, cp) {
                    content_ok = false;
                    break;
                }
            }
            if !content_ok {
                continue;
            }

            // Vérifier les PCRE patterns
            let mut pcre_ok = true;
            for pcre in &rule.pcre_patterns {
                if !pcre.is_match(payload) {
                    pcre_ok = false;
                    break;
                }
            }
            if !pcre_ok {
                continue;
            }

            matched.push(rule);
        }

        matched
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Fonctions utilitaires
// ════════════════════════════════════════════════════════════════════════════

fn walkdir(dir: &Path, extension: &str) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(walkdir(&path, extension));
            } else if path.extension().map_or(false, |e| e == extension) {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }
    files
}

fn port_matches(rule_port: &str, actual_port: u16) -> bool {
    if rule_port == "any" {
        return true;
    }
    // Port unique
    if let Ok(p) = rule_port.parse::<u16>() {
        return p == actual_port;
    }
    // Range : "1024:65535"
    if rule_port.contains(':') {
        let parts: Vec<&str> = rule_port.split(':').collect();
        if parts.len() == 2 {
            let lo = parts[0].parse::<u16>().unwrap_or(0);
            let hi = parts[1].parse::<u16>().unwrap_or(65535);
            return actual_port >= lo && actual_port <= hi;
        }
    }
    // Négation : "!80"
    if let Some(rest) = rule_port.strip_prefix('!') {
        if let Ok(p) = rest.parse::<u16>() {
            return p != actual_port;
        }
    }
    // Liste : "[80,443,8080]"
    if rule_port.starts_with('[') && rule_port.ends_with(']') {
        let inner = &rule_port[1..rule_port.len() - 1];
        return inner
            .split(',')
            .any(|p| p.trim().parse::<u16>().map_or(false, |v| v == actual_port));
    }
    true // Par défaut, matcher
}

fn flags_match(rule_flags: &str, pkt_flags: &str) -> bool {
    for c in rule_flags.chars() {
        let flag_char = match c {
            'S' | 's' => 'S',
            'A' | 'a' => 'A',
            'F' | 'f' => 'F',
            'R' | 'r' => 'R',
            'P' | 'p' => 'P',
            'U' | 'u' => 'U',
            _ => continue,
        };
        if !pkt_flags.contains(flag_char) {
            return false;
        }
    }
    true
}

fn content_match(payload: &[u8], pattern: &ContentPattern) -> bool {
    let search_data = if let Some(offset) = pattern.offset {
        if offset >= payload.len() {
            return false;
        }
        let end = pattern.depth.map_or(payload.len(), |d| (offset + d).min(payload.len()));
        &payload[offset..end]
    } else if let Some(depth) = pattern.depth {
        &payload[..depth.min(payload.len())]
    } else {
        payload
    };

    if pattern.nocase {
        let lower_data = search_data.to_ascii_lowercase();
        let lower_pattern = pattern.pattern.to_ascii_lowercase();
        memchr::memmem::find(&lower_data, &lower_pattern).is_some()
    } else {
        memchr::memmem::find(search_data, &pattern.pattern).is_some()
    }
}

/// Parse une ligne de règle Snort.
fn parse_rule(line: &str) -> Option<SnortRule> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    // Trouver la séparation header / options
    let paren_start = line.find('(')?;
    let header = &line[..paren_start].trim();
    let options_str = &line[paren_start + 1..line.len() - 1]; // Retirer ( et )

    // Parser le header : action proto src_ip src_port dir dst_ip dst_port
    let header_parts: Vec<&str> = header.split_whitespace().collect();
    if header_parts.len() < 7 {
        return None;
    }

    let mut rule = SnortRule {
        action: header_parts[0].to_string(),
        proto: header_parts[1].to_lowercase(),
        src_ip: header_parts[2].to_string(),
        src_port: header_parts[3].to_string(),
        direction: header_parts[4].to_string(),
        dst_ip: header_parts[5].to_string(),
        dst_port: header_parts[6].to_string(),
        sid: 0,
        rev: 0,
        msg: String::new(),
        classtype: String::new(),
        priority: 3,
        content_patterns: Vec::new(),
        pcre_patterns: Vec::new(),
        flow: String::new(),
        flags: String::new(),
        references: Vec::new(),
    };

    // Parser les options
    for opt in split_options(options_str) {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }

        if let Some((key, value)) = opt.split_once(':') {
            let key = key.trim();
            let value = value.trim();

            match key {
                "msg" => rule.msg = value.trim_matches('"').to_string(),
                "sid" => rule.sid = value.parse().unwrap_or(0),
                "rev" => rule.rev = value.parse().unwrap_or(0),
                "classtype" => rule.classtype = value.to_string(),
                "priority" => rule.priority = value.parse().unwrap_or(3),
                "flow" => rule.flow = value.to_string(),
                "flags" => rule.flags = value.to_string(),
                "reference" => rule.references.push(value.to_string()),
                "content" => {
                    let pattern = parse_content_value(value);
                    rule.content_patterns.push(ContentPattern {
                        pattern,
                        nocase: false,
                        depth: None,
                        offset: None,
                    });
                }
                "nocase" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.nocase = true;
                    }
                }
                "depth" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.depth = value.parse().ok();
                    }
                }
                "offset" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.offset = value.parse().ok();
                    }
                }
                "pcre" => {
                    let pcre_str = value.trim_matches('"').trim_matches('/');
                    if let Ok(re) = BytesRegex::new(pcre_str) {
                        rule.pcre_patterns.push(re);
                    }
                }
                _ => {} // Ignorer les options non supportées
            }
        } else {
            // Options sans valeur (modifiers)
            match opt {
                "nocase" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.nocase = true;
                    }
                }
                _ => {}
            }
        }
    }

    if rule.sid == 0 {
        return None; // Règle sans SID = invalide
    }

    Some(rule)
}

/// Parse la valeur d'un content Snort (supporte les hex pipes |XX XX|).
fn parse_content_value(value: &str) -> Vec<u8> {
    let value = value.trim_matches('"');
    let mut result = Vec::new();
    let mut in_hex = false;
    let mut hex_buf = String::new();

    for c in value.chars() {
        if c == '|' {
            if in_hex {
                // Fin de section hex
                for hex_byte in hex_buf.split_whitespace() {
                    if let Ok(b) = u8::from_str_radix(hex_byte, 16) {
                        result.push(b);
                    }
                }
                hex_buf.clear();
            }
            in_hex = !in_hex;
        } else if in_hex {
            hex_buf.push(c);
        } else {
            result.push(c as u8);
        }
    }

    result
}

/// Split les options Snort en respectant les guillemets et les pipes.
fn split_options(opts: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for c in opts.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                current.push(c);
            }
            ';' if !in_quotes => {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() {
                    result.push(trimmed);
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }

    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        result.push(trimmed);
    }

    result
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn snort_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SnortEngine>()?;
    Ok(())
}
