//! snort_rs — Moteur Snort/Suricata IDS haute performance en Rust pour Donzark.
//!
//! Expose un moteur de détection réseau via PyO3 :
//! - Supporte les règles Snort 2.9, Snort 3 et Suricata (content hex espacé/continu,
//!   négation, modificateurs nocase/depth/offset, PCRE avec drapeaux, ip_proto,
//!   adresses IP/CIDR/listes/négations, variables de ports standards, flags TCP, direction <>).
//! - Filtre explicitement les règles app-layer/stateful impossibles à évaluer sur paquets bruts
//!   (tls_cert_fingerprint, ja3_hash, dataset, dcerpc.iface, etc.) afin d'éviter les faux positifs.
//! - Préfiltrage multi-motifs Aho-Corasick (insensible à la casse) + parallélisme Rayon.

use aho_corasick::AhoCorasick;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use rayon::prelude::*;
use regex::bytes::RegexBuilder as BytesRegexBuilder;
use regex::bytes::Regex as BytesRegex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

// ════════════════════════════════════════════════════════════════════════════
// Structures de données
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone)]
enum IpCondition {
    Any,
    Single(IpAddr),
    Cidr { net: IpAddr, prefix: u8 },
    List(Vec<IpCondition>),
    Negated(Box<IpCondition>),
    /// Variable de contexte non résolue ($HOME_NET, $EXTERNAL_NET, etc.)
    VarAny,
}

impl IpCondition {
    fn is_specific(&self) -> bool {
        match self {
            IpCondition::Single(_) | IpCondition::Cidr { .. } => true,
            IpCondition::List(items) => !items.is_empty() && items.iter().all(|i| i.is_specific()),
            IpCondition::Negated(inner) => inner.is_specific(),
            IpCondition::Any | IpCondition::VarAny => false,
        }
    }

    fn matches(&self, addr: Option<IpAddr>) -> bool {
        match self {
            IpCondition::Any | IpCondition::VarAny => true,
            IpCondition::Single(expected) => addr == Some(*expected),
            IpCondition::Cidr { net, prefix } => match addr {
                Some(a) => ip_in_cidr(a, *net, *prefix),
                None => false,
            },
            IpCondition::List(items) => items.iter().any(|item| item.matches(addr)),
            IpCondition::Negated(inner) => !inner.matches(addr),
        }
    }
}

fn ip_in_cidr(addr: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
enum PortCondition {
    Any,
    Single(u16),
    Range(u16, u16),
    List(Vec<PortCondition>),
    Negated(Box<PortCondition>),
}

impl PortCondition {
    fn matches(&self, port: u16) -> bool {
        match self {
            PortCondition::Any => true,
            PortCondition::Single(p) => *p == port,
            PortCondition::Range(lo, hi) => port >= *lo && port <= *hi,
            PortCondition::List(items) => items.iter().any(|item| item.matches(port)),
            PortCondition::Negated(inner) => !inner.matches(port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentBuffer {
    Raw,
    HttpMethod,
    HttpUri,
    HttpHeader,
    HttpBody,
}

#[derive(Debug, Clone)]
struct ContentPattern {
    pattern: Vec<u8>,
    nocase: bool,
    negated: bool,
    depth: Option<usize>,
    offset: Option<usize>,
    buffer: ContentBuffer,
}

#[derive(Debug, Clone)]
struct SnortRule {
    sid: u32,
    rev: u32,
    proto: String,
    src_ip: IpCondition,
    src_port: PortCondition,
    dst_ip: IpCondition,
    dst_port: PortCondition,
    bidirectional: bool,
    msg: String,
    classtype: String,
    priority: u8,
    ip_proto: Option<u8>,
    content_patterns: Vec<ContentPattern>,
    pcre_patterns: Vec<BytesRegex>,
    flags: String,
    references: Vec<String>,
    /// Index du motif content positif utilisé pour le préfiltrage Aho-Corasick
    anchor_idx: Option<usize>,
}

// ════════════════════════════════════════════════════════════════════════════
// Moteur Snort
// ════════════════════════════════════════════════════════════════════════════

#[pyclass]
struct SnortEngine {
    rules: Vec<SnortRule>,
    /// Règles ancrées sur au moins un `content` positif (préfiltrées par Aho-Corasick)
    ac_matcher: Option<AhoCorasick>,
    pattern_to_rules: Vec<Vec<usize>>,
    /// Règles sans `content` positif (ex. PCRE, ip_proto, IP C2 spécifique)
    non_ac_rules: Vec<usize>,
}

#[pymethods]
impl SnortEngine {
    #[new]
    fn new() -> Self {
        SnortEngine {
            rules: Vec::new(),
            ac_matcher: None,
            pattern_to_rules: Vec::new(),
            non_ac_rules: Vec::new(),
        }
    }

    /// Charge les règles Snort/Suricata depuis un répertoire.
    fn load_rules(&mut self, rules_dir: &str) -> PyResult<HashMap<String, usize>> {
        let path = Path::new(rules_dir);
        if !path.exists() {
            return Err(pyo3::exceptions::PyFileNotFoundError::new_err(format!(
                "Répertoire non trouvé : {}",
                rules_dir
            )));
        }

        self.rules.clear();
        let mut loaded = 0usize;
        let mut skipped = 0usize;
        let mut files_processed = 0usize;

        let mut rule_files = walkdir(path, "rules");
        rule_files.sort();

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

    /// Scanne un paquet unique et retourne les alertes.
    fn scan_packet(&self, py: Python, pkt_info: &Bound<'_, PyDict>) -> PyResult<Py<PyList>> {
        let pkt = extract_packet_data(pkt_info).unwrap_or_default();
        let matches = self.match_packet(&pkt);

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

    /// Scanne une liste de paquets en parallèle (batch mode via Rayon).
    fn scan_packets_batch(
        &self,
        py: Python,
        packets: Vec<Bound<'_, PyDict>>,
    ) -> PyResult<Py<PyList>> {
        let rust_packets: Vec<(usize, PacketData)> = packets
            .iter()
            .enumerate()
            .filter_map(|(idx, pkt)| extract_packet_data(pkt).map(|p| (idx, p)))
            .collect();

        let all_matches: Vec<(usize, Vec<&SnortRule>)> = rust_packets
            .par_iter()
            .map(|(pkt_idx, pkt)| (*pkt_idx, self.match_packet(pkt)))
            .filter(|(_, m)| !m.is_empty())
            .collect();

        let result = PyList::empty(py);
        for (pkt_idx, matches) in all_matches {
            for m in matches {
                let dict = PyDict::new(py);
                dict.set_item("sid", m.sid)?;
                dict.set_item("rev", m.rev)?;
                dict.set_item("msg", &m.msg)?;
                dict.set_item("classtype", &m.classtype)?;
                dict.set_item("priority", m.priority)?;
                dict.set_item("references", &m.references)?;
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

#[derive(Default)]
struct PacketData {
    proto: String,
    ip_proto: u8,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
    flags: String,
}

fn extract_packet_data(pkt: &Bound<'_, PyDict>) -> Option<PacketData> {
    let proto = pkt
        .get_item("proto")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default()
        .to_lowercase();
    let src_ip_str = pkt
        .get_item("src_ip")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default();
    let dst_ip_str = pkt
        .get_item("dst_ip")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default();
    let src_port = pkt
        .get_item("src_port")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<u16>().ok())
        .unwrap_or(0);
    let dst_port = pkt
        .get_item("dst_port")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<u16>().ok())
        .unwrap_or(0);
    let ip_proto = pkt
        .get_item("ip_proto")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<u8>().ok())
        .unwrap_or(match proto.as_str() {
            "icmp" => 1,
            "tcp" => 6,
            "udp" => 17,
            "icmpv6" => 58,
            _ => 0,
        });
    let payload = pkt
        .get_item("payload")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<Vec<u8>>().ok())
        .unwrap_or_default();
    let flags = pkt
        .get_item("flags")
        .ok()
        .flatten()
        .and_then(|v| v.extract::<String>().ok())
        .unwrap_or_default();

    Some(PacketData {
        proto,
        ip_proto,
        src_ip: src_ip_str.parse::<IpAddr>().ok(),
        dst_ip: dst_ip_str.parse::<IpAddr>().ok(),
        src_port,
        dst_port,
        payload,
        flags,
    })
}

impl SnortEngine {
    /// Construit l'index Aho-Corasick en O(N) sur le plus long motif content positif de chaque règle.
    fn build_ac_index(&mut self) {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pat_map: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut pattern_to_rules: Vec<Vec<usize>> = Vec::new();
        let mut non_ac_rules: Vec<usize> = Vec::new();

        for (rule_idx, rule) in self.rules.iter().enumerate() {
            if let Some(anchor_idx) = rule.anchor_idx {
                let cp = &rule.content_patterns[anchor_idx];
                let key = cp.pattern.to_ascii_lowercase();
                let pat_idx = *pat_map.entry(key.clone()).or_insert_with(|| {
                    let idx = patterns.len();
                    patterns.push(key);
                    pattern_to_rules.push(Vec::new());
                    idx
                });
                pattern_to_rules[pat_idx].push(rule_idx);
            } else {
                non_ac_rules.push(rule_idx);
            }
        }

        if !patterns.is_empty() {
            self.ac_matcher = AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&patterns)
                .ok();
        } else {
            self.ac_matcher = None;
        }
        self.pattern_to_rules = pattern_to_rules;
        self.non_ac_rules = non_ac_rules;
    }

    fn rule_matches(&self, rule: &SnortRule, pkt: &PacketData) -> bool {
        // Protocole
        if !proto_matches(&rule.proto, &pkt.proto) {
            return false;
        }

        // ip_proto explicite (ex. ip_proto:41 pour 6in4)
        if let Some(expected_ip_proto) = rule.ip_proto {
            if pkt.ip_proto != expected_ip_proto {
                return false;
            }
        }

        // IPs + ports (en respectant `->` vs `<>`)
        let fwd_ok = rule.src_ip.matches(pkt.src_ip)
            && rule.dst_ip.matches(pkt.dst_ip)
            && rule.src_port.matches(pkt.src_port)
            && rule.dst_port.matches(pkt.dst_port);
        let dir_ok = if rule.bidirectional {
            fwd_ok
                || (rule.src_ip.matches(pkt.dst_ip)
                    && rule.dst_ip.matches(pkt.src_ip)
                    && rule.src_port.matches(pkt.dst_port)
                    && rule.dst_port.matches(pkt.src_port))
        } else {
            fwd_ok
        };
        if !dir_ok {
            return false;
        }

        // Flags TCP (uniquement valides sur TCP)
        if !rule.flags.is_empty() {
            if pkt.proto != "tcp" || pkt.flags.is_empty() || !flags_match(&rule.flags, &pkt.flags) {
                return false;
            }
        }

        // Motifs content (positifs et négatifs), respectant le buffer HTTP si spécifié
        let has_http_buf = rule
            .content_patterns
            .iter()
            .any(|cp| cp.buffer != ContentBuffer::Raw);
        let http_bufs = if has_http_buf {
            extract_http_buffers(&pkt.payload)
        } else {
            None
        };

        for cp in &rule.content_patterns {
            let target: &[u8] = match cp.buffer {
                ContentBuffer::Raw => &pkt.payload,
                ContentBuffer::HttpMethod => match &http_bufs {
                    Some(b) => b.method,
                    None => return false,
                },
                ContentBuffer::HttpUri => match &http_bufs {
                    Some(b) => b.uri,
                    None => return false,
                },
                ContentBuffer::HttpHeader => match &http_bufs {
                    Some(b) => b.headers,
                    None => return false,
                },
                ContentBuffer::HttpBody => match &http_bufs {
                    Some(b) => b.body,
                    None => return false,
                },
            };
            let found = content_match(target, cp);
            if cp.negated {
                if found {
                    return false;
                }
            } else if !found {
                return false;
            }
        }

        // Motifs PCRE
        for pcre in &rule.pcre_patterns {
            if !pcre.is_match(&pkt.payload) {
                return false;
            }
        }

        true
    }

    fn match_packet<'a>(&'a self, pkt: &PacketData) -> Vec<&'a SnortRule> {
        let mut matched: Vec<&'a SnortRule> = Vec::new();

        // 1. Règles sans ancre content (ex. IP C2 spécifique, ip_proto, PCRE)
        for &rule_idx in &self.non_ac_rules {
            let rule = &self.rules[rule_idx];
            if self.rule_matches(rule, pkt) {
                matched.push(rule);
            }
        }

        // 2. Règles ancrées content (préfiltrage Aho-Corasick)
        if !pkt.payload.is_empty() {
            if let Some(ac) = &self.ac_matcher {
                let mut seen_candidates: HashSet<usize> = HashSet::new();
                for mat in ac.find_overlapping_iter(&pkt.payload) {
                    let pat_idx = mat.pattern().as_usize();
                    if let Some(rule_indices) = self.pattern_to_rules.get(pat_idx) {
                        for &rule_idx in rule_indices {
                            if seen_candidates.insert(rule_idx) {
                                let rule = &self.rules[rule_idx];
                                if self.rule_matches(rule, pkt) {
                                    matched.push(rule);
                                }
                            }
                        }
                    }
                }
            }
        }

        matched
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Fonctions utilitaires de matching
// ════════════════════════════════════════════════════════════════════════════

fn walkdir(dir: &Path, extension: &str) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            // Ignorer les fichiers/dossiers cachés et les liens symboliques
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .map_or(false, |n| n.starts_with('.'))
                || path.is_symlink()
            {
                continue;
            }
            if path.is_dir() {
                files.extend(walkdir(&path, extension));
            } else if path.extension().map_or(false, |e| e == extension) {
                files.push(path.to_string_lossy().to_string());
            }
        }
    }
    files
}

fn proto_matches(rule_proto: &str, pkt_proto: &str) -> bool {
    match rule_proto {
        "ip" | "any" => true,
        "tcp" | "http" | "tls" | "ssl" | "smb" | "dcerpc" | "ftp" | "ftp-data" | "ssh" | "smtp"
        | "imap" | "pop3" | "krb5" | "rdp" | "ssh-banner" | "telnet" | "rfb" | "mqtt" => {
            pkt_proto == "tcp"
        }
        "udp" | "ntp" | "dhcp" | "tftp" | "snmp" => pkt_proto == "udp",
        "dns" | "sip" => pkt_proto == "udp" || pkt_proto == "tcp",
        "icmp" => pkt_proto == "icmp",
        "icmpv6" => pkt_proto == "icmpv6",
        other => other == pkt_proto,
    }
}

fn flags_match(rule_flags: &str, pkt_flags: &str) -> bool {
    // Supporte les flags Snort de base (`S`, `A`, `F`, `R`, `P`, `U`, `0`) et modificateur `!` / `+`
    let mut negated = false;
    for c in rule_flags.chars() {
        match c {
            '!' => {
                negated = true;
                continue;
            }
            '+' | '*' | ',' => continue,
            '0' => {
                if !pkt_flags.is_empty() && pkt_flags != "0" {
                    return false;
                }
                continue;
            }
            'S' | 's' | 'A' | 'a' | 'F' | 'f' | 'R' | 'r' | 'P' | 'p' | 'U' | 'u' | 'E' | 'C' => {
                let fc = c.to_ascii_uppercase();
                let present = pkt_flags.contains(fc);
                if negated {
                    if present {
                        return false;
                    }
                    negated = false;
                } else if !present {
                    return false;
                }
            }
            _ => continue,
        }
    }
    true
}

struct HttpBuffers<'a> {
    method: &'a [u8],
    uri: &'a [u8],
    headers: &'a [u8],
    body: &'a [u8],
}

fn extract_http_buffers(payload: &[u8]) -> Option<HttpBuffers<'_>> {
    // Détecte une requête HTTP/1.x (ex. "GET /path HTTP/1.1\r\n...")
    let line_end = memchr::memmem::find(payload, b"\r\n")
        .or_else(|| memchr::memchr(b'\n', payload))?;
    let req_line = &payload[..line_end];
    let sp1 = memchr::memchr(b' ', req_line)?;
    let method = &req_line[..sp1];
    if !matches!(
        method,
        b"GET" | b"POST" | b"PUT" | b"DELETE" | b"HEAD" | b"OPTIONS" | b"PATCH" | b"TRACE" | b"CONNECT"
    ) {
        return None;
    }
    let rest_line = &req_line[sp1 + 1..];
    let sp2 = memchr::memchr(b' ', rest_line)?;
    let uri = &rest_line[..sp2];
    let proto = &rest_line[sp2 + 1..];
    if !proto.starts_with(b"HTTP/") {
        return None;
    }

    let after_line = if payload.get(line_end..line_end + 2) == Some(b"\r\n") {
        line_end + 2
    } else {
        line_end + 1
    };
    if let Some(sep_rel) = memchr::memmem::find(&payload[after_line..], b"\r\n\r\n") {
        let headers = &payload[after_line..after_line + sep_rel + 2];
        let body = &payload[after_line + sep_rel + 4..];
        Some(HttpBuffers { method, uri, headers, body })
    } else if let Some(sep_rel) = memchr::memmem::find(&payload[after_line..], b"\n\n") {
        let headers = &payload[after_line..after_line + sep_rel + 1];
        let body = &payload[after_line + sep_rel + 2..];
        Some(HttpBuffers { method, uri, headers, body })
    } else {
        Some(HttpBuffers { method, uri, headers: &payload[after_line..], body: b"" })
    }
}

fn content_match(payload: &[u8], pattern: &ContentPattern) -> bool {
    if pattern.pattern.is_empty() || payload.is_empty() {
        return false;
    }

    let search_data = if let Some(offset) = pattern.offset {
        if offset >= payload.len() {
            return false;
        }
        let end = pattern
            .depth
            .map_or(payload.len(), |d| offset.saturating_add(d).min(payload.len()));
        &payload[offset..end]
    } else if let Some(depth) = pattern.depth {
        &payload[..depth.min(payload.len())]
    } else {
        payload
    };

    if search_data.len() < pattern.pattern.len() {
        return false;
    }

    if pattern.nocase {
        let lower_data = search_data.to_ascii_lowercase();
        let lower_pattern = pattern.pattern.to_ascii_lowercase();
        memchr::memmem::find(&lower_data, &lower_pattern).is_some()
    } else {
        memchr::memmem::find(search_data, &pattern.pattern).is_some()
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Parsing des règles Snort 2.9 / Snort 3 / Suricata
// ════════════════════════════════════════════════════════════════════════════

fn parse_ip_condition(raw: &str) -> IpCondition {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") {
        return IpCondition::Any;
    }
    if let Some(rest) = s.strip_prefix('!') {
        return IpCondition::Negated(Box::new(parse_ip_condition(rest)));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let items: Vec<IpCondition> = split_top_level_commas(inner)
            .into_iter()
            .map(parse_ip_condition)
            .collect();
        return if items.is_empty() {
            IpCondition::Any
        } else {
            IpCondition::List(items)
        };
    }
    if s.starts_with('$') {
        return IpCondition::VarAny;
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        if let (Ok(net), Ok(prefix)) = (ip_part.parse::<IpAddr>(), prefix_part.parse::<u8>()) {
            return IpCondition::Cidr { net, prefix };
        }
        return IpCondition::VarAny;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return IpCondition::Single(ip);
    }
    IpCondition::VarAny
}

fn parse_port_condition(raw: &str) -> PortCondition {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("any") {
        return PortCondition::Any;
    }
    if let Some(rest) = s.strip_prefix('!') {
        return PortCondition::Negated(Box::new(parse_port_condition(rest)));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = &s[1..s.len() - 1];
        let items: Vec<PortCondition> = split_top_level_commas(inner)
            .into_iter()
            .map(parse_port_condition)
            .collect();
        return if items.is_empty() {
            PortCondition::Any
        } else {
            PortCondition::List(items)
        };
    }
    if s.starts_with('$') {
        return match s {
            "$HTTP_PORTS" => PortCondition::List(vec![
                PortCondition::Single(80),
                PortCondition::Single(81),
                PortCondition::Single(311),
                PortCondition::Single(591),
                PortCondition::Single(593),
                PortCondition::Single(901),
                PortCondition::Single(1220),
                PortCondition::Single(1414),
                PortCondition::Single(1830),
                PortCondition::Single(2301),
                PortCondition::Single(2381),
                PortCondition::Single(2809),
                PortCondition::Single(3037),
                PortCondition::Single(3128),
                PortCondition::Single(3702),
                PortCondition::Single(4343),
                PortCondition::Single(5250),
                PortCondition::Single(7001),
                PortCondition::Single(7144),
                PortCondition::Single(7510),
                PortCondition::Single(8000),
                PortCondition::Single(8008),
                PortCondition::Single(8080),
                PortCondition::Single(8081),
                PortCondition::Single(8088),
                PortCondition::Single(8090),
                PortCondition::Single(8118),
                PortCondition::Single(8180),
                PortCondition::Single(8181),
                PortCondition::Single(8243),
                PortCondition::Single(8888),
                PortCondition::Single(9000),
                PortCondition::Single(9080),
                PortCondition::Single(9999),
            ]),
            "$DNS_PORTS" => PortCondition::Single(53),
            "$SSH_PORTS" => PortCondition::Single(22),
            "$FTP_PORTS" => PortCondition::List(vec![PortCondition::Single(20), PortCondition::Single(21)]),
            "$SSL_PORTS" | "$TLS_PORTS" => PortCondition::List(vec![
                PortCondition::Single(443),
                PortCondition::Single(465),
                PortCondition::Single(636),
                PortCondition::Single(989),
                PortCondition::Single(990),
                PortCondition::Single(992),
                PortCondition::Single(993),
                PortCondition::Single(995),
                PortCondition::Single(8443),
            ]),
            "$SMTP_PORTS" => PortCondition::List(vec![
                PortCondition::Single(25),
                PortCondition::Single(465),
                PortCondition::Single(587),
            ]),
            "$SQL_PORTS" | "$ORACLE_PORTS" => PortCondition::List(vec![
                PortCondition::Single(1433),
                PortCondition::Single(1521),
                PortCondition::Single(3306),
                PortCondition::Single(5432),
            ]),
            "$SIP_PORTS" => PortCondition::List(vec![PortCondition::Single(5060), PortCondition::Single(5061)]),
            "$MODBUS_PORTS" => PortCondition::Single(502),
            "$DNP3_PORTS" => PortCondition::Single(20000),
            "$SMB_PORTS" => PortCondition::List(vec![PortCondition::Single(139), PortCondition::Single(445)]),
            _ => PortCondition::Any,
        };
    }
    if let Some((lo_s, hi_s)) = s.split_once(':') {
        let lo = if lo_s.is_empty() { 0 } else { lo_s.parse::<u16>().unwrap_or(0) };
        let hi = if hi_s.is_empty() { 65535 } else { hi_s.parse::<u16>().unwrap_or(65535) };
        return PortCondition::Range(lo, hi);
    }
    if let Ok(p) = s.parse::<u16>() {
        return PortCondition::Single(p);
    }
    PortCondition::Any
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let slice = s[start..i].trim();
                if !slice.is_empty() {
                    parts.push(slice);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Parse une option PCRE `/pattern/flags` en `regex::bytes::Regex`.
fn parse_pcre(raw: &str) -> Option<BytesRegex> {
    let mut s = raw.trim();
    if s.starts_with('!') {
        // PCRE négatif non supporté directement → ignorer plutôt que faire un faux positif
        return None;
    }
    if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        s = &s[1..s.len() - 1];
    }
    let first_slash = s.find('/')?;
    let last_slash = s.rfind('/')?;
    if last_slash <= first_slash {
        return None;
    }
    let pattern = &s[first_slash + 1..last_slash];
    let mods = &s[last_slash + 1..];

    let mut builder = BytesRegexBuilder::new(pattern);
    builder.size_limit(1 << 20);
    for ch in mods.chars() {
        match ch {
            'i' => {
                builder.case_insensitive(true);
            }
            'm' => {
                builder.multi_line(true);
            }
            's' => {
                builder.dot_matches_new_line(true);
            }
            'x' => {
                builder.ignore_whitespace(true);
            }
            _ => {}
        }
    }
    builder.build().ok()
}

/// Options Suricata/Snort nécessitant un parseur app-layer/stateful absent au niveau paquet brut.
fn is_unsupported_app_layer_option(key: &str) -> bool {
    matches!(
        key,
        "tls_cert_fingerprint"
            | "tls.cert_fingerprint"
            | "tls_cert_serial"
            | "tls.cert_serial"
            | "ja3_hash"
            | "ja3.hash"
            | "ja3s_hash"
            | "ja3s.hash"
            | "ja4.hash"
            | "dataset"
            | "iprep"
            | "app-layer-event"
            | "app-layer-protocol"
            | "dcerpc.iface"
            | "dcerpc.opnum"
            | "dce_iface"
            | "dce_opnum"
            | "dce_stub_data"
            | "byte_math"
            | "byte_test"
            | "byte_jump"
            | "byte_extract"
            | "stream_size"
            | "flowint"
            | "xbits"
            | "bsize"
            | "icmp_id"
            | "icmp_seq"
            | "itype"
            | "icode"
            | "dsize"
            | "urilen"
            | "dns_query"
            | "dns.query"
            | "tls.sni"
            | "tls_sni"
            | "tls.cert_subject"
            | "tls_cert_subject"
            | "tls.cert_issuer"
            | "tls_cert_issuer"
            | "ssh.software"
            | "ssh_software"
            | "krb5_cname"
            | "krb5_sname"
            | "file.magic"
            | "filemagic"
            | "file.md5"
            | "file.sha1"
            | "file.sha256"
            | "http.stat_code"
            | "http_stat_code"
    )
}

/// Parse une ligne de règle Snort/Suricata.
fn parse_rule(line: &str) -> Option<SnortRule> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }

    let paren_start = line.find('(')?;
    let paren_end = line.rfind(')')?;
    if paren_end <= paren_start {
        return None;
    }
    let header = line[..paren_start].trim();
    let options_str = &line[paren_start + 1..paren_end];

    let header_parts: Vec<&str> = header.split_whitespace().collect();
    if header_parts.len() < 7 {
        return None;
    }

    let src_ip = parse_ip_condition(header_parts[2]);
    let src_port = parse_port_condition(header_parts[3]);
    let direction = header_parts[4];
    let dst_ip = parse_ip_condition(header_parts[5]);
    let dst_port = parse_port_condition(header_parts[6]);

    let mut rule = SnortRule {
        proto: header_parts[1].to_lowercase(),
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        bidirectional: direction == "<>",
        sid: 0,
        rev: 0,
        msg: String::new(),
        classtype: String::new(),
        priority: 3,
        ip_proto: None,
        content_patterns: Vec::new(),
        pcre_patterns: Vec::new(),
        flags: String::new(),
        references: Vec::new(),
        anchor_idx: None,
    };

    let mut has_unsupported_buffer = false;
    let mut requires_unsupported_neg_pcre = false;

    for opt in split_options(options_str) {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }

        if let Some((key, value)) = opt.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();

            if is_unsupported_app_layer_option(&key) {
                has_unsupported_buffer = true;
                continue;
            }

            match key.as_str() {
                "msg" => rule.msg = unquote(value),
                "sid" => rule.sid = value.trim().parse().unwrap_or(0),
                "rev" => rule.rev = value.trim().parse().unwrap_or(0),
                "classtype" => rule.classtype = value.trim().to_string(),
                "priority" => rule.priority = value.trim().parse().unwrap_or(3),
                "ip_proto" => {
                    rule.ip_proto = parse_ip_proto_value(value);
                    if rule.ip_proto.is_none() {
                        has_unsupported_buffer = true;
                    }
                }
                "flags" => rule.flags = value.trim().to_string(),
                "reference" => rule.references.push(value.trim().to_string()),
                "content" => {
                    if let Some(cp) = parse_content_option(value) {
                        rule.content_patterns.push(cp);
                    } else {
                        has_unsupported_buffer = true;
                    }
                }
                "depth" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.depth = value.trim().parse().ok();
                    }
                }
                "offset" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.offset = value.trim().parse().ok();
                    }
                }
                "pcre" => {
                    if value.trim().starts_with('!') {
                        requires_unsupported_neg_pcre = true;
                    } else if let Some(re) = parse_pcre(value) {
                        rule.pcre_patterns.push(re);
                    } else {
                        // PCRE non compilable (ex. backreference \1) -> ne pas affaiblir la règle
                        has_unsupported_buffer = true;
                    }
                }
                "flowbits" => {
                    let vlow = value.trim().to_ascii_lowercase();
                    if vlow.starts_with("isset") || vlow.starts_with("isnotset") {
                        has_unsupported_buffer = true;
                    }
                }
                _ => {}
            }
        } else {
            let opt_low = opt.to_ascii_lowercase();
            if is_unsupported_app_layer_option(&opt_low) {
                has_unsupported_buffer = true;
                continue;
            }
            match opt_low.as_str() {
                "nocase" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.nocase = true;
                    }
                }
                "http_uri" | "http_raw_uri" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.buffer = ContentBuffer::HttpUri;
                    }
                }
                "http_client_body" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.buffer = ContentBuffer::HttpBody;
                    }
                }
                "http_header" | "http_raw_header" | "http_cookie" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.buffer = ContentBuffer::HttpHeader;
                    }
                }
                "http_method" => {
                    if let Some(last) = rule.content_patterns.last_mut() {
                        last.buffer = ContentBuffer::HttpMethod;
                    }
                }
                "file_data" => {
                    // Les buffers décompressés HTTP/SMTP ne sont pas reconstruits sur paquets bruts
                    has_unsupported_buffer = true;
                }
                _ => {}
            }
        }
    }

    if rule.sid == 0 || has_unsupported_buffer || requires_unsupported_neg_pcre {
        return None;
    }

    // Choisir l'ancre Aho-Corasick : le plus long content positif non vide
    rule.anchor_idx = rule
        .content_patterns
        .iter()
        .enumerate()
        .filter(|(_, cp)| !cp.negated && !cp.pattern.is_empty())
        .max_by_key(|(_, cp)| cp.pattern.len())
        .map(|(idx, _)| idx);

    let has_specific_ip = rule.src_ip.is_specific() || rule.dst_ip.is_specific();
    let has_matchable_predicate = rule.anchor_idx.is_some()
        || !rule.pcre_patterns.is_empty()
        || rule.ip_proto.is_some()
        || has_specific_ip;

    // Refuser les règles sans prédicat vérifiable (évite de matcher 100 % des paquets)
    if !has_matchable_predicate {
        return None;
    }

    Some(rule)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_ip_proto_value(raw: &str) -> Option<u8> {
    let s = raw.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u8>() {
        return Some(n);
    }
    match s.as_str() {
        "icmp" => Some(1),
        "igmp" => Some(2),
        "ipip" => Some(4),
        "tcp" => Some(6),
        "udp" => Some(17),
        "ipv6" | "41" => Some(41),
        "gre" => Some(47),
        "esp" => Some(50),
        "ah" => Some(51),
        "icmpv6" => Some(58),
        "sctp" => Some(132),
        _ => None,
    }
}

/// Parse la valeur d'une option `content:` (Snort 2 `"abc"`, `!"abc"`, et Snort 3 `"abc",nocase,depth 16`).
fn parse_content_option(raw: &str) -> Option<ContentPattern> {
    let mut s = raw.trim();
    let mut negated = false;
    if let Some(rest) = s.strip_prefix('!') {
        negated = true;
        s = rest.trim();
    }
    if !s.starts_with('"') {
        return None;
    }
    // Trouver le guillemet fermant non échappé
    let mut end_quote = None;
    let mut escaped = false;
    for (i, ch) in s[1..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            end_quote = Some(i + 1);
            break;
        }
    }
    let end_q = end_quote?;
    let val_str = &s[1..end_q];
    let tail = s[end_q + 1..].trim();

    let pattern = parse_content_value(val_str)?;
    if pattern.is_empty() {
        return None;
    }

    let mut nocase = false;
    let mut depth = None;
    let mut offset = None;

    // Support des modificateurs inline Snort 3 (ex. `,nocase,depth 16,offset 0`)
    if let Some(mods_str) = tail.strip_prefix(',') {
        for mod_item in mods_str.split(',') {
            let m = mod_item.trim();
            if m.eq_ignore_ascii_case("nocase") {
                nocase = true;
            } else if let Some(rest) = m.strip_prefix("depth ") {
                depth = rest.trim().parse().ok();
            } else if let Some(rest) = m.strip_prefix("offset ") {
                offset = rest.trim().parse().ok();
            }
        }
    }

    Some(ContentPattern {
        pattern,
        nocase,
        negated,
        depth,
        offset,
        buffer: ContentBuffer::Raw,
    })
}

/// Parse le contenu d'un `content` Snort : supporte les hex pipes espacés (`|00 04|`)
/// ET contigus (`|0004|`), ainsi que les échappements (`\;`, `\"`, `\\`).
fn parse_content_value(value: &str) -> Option<Vec<u8>> {
    let mut result = Vec::with_capacity(value.len());
    let mut in_hex = false;
    let mut hex_buf = String::new();
    let mut chars = value.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\\' && !in_hex {
            if let Some(next) = chars.next() {
                result.push(next as u8);
            }
            continue;
        }
        if c == '|' {
            if in_hex {
                // Accepter à la fois `|00 04 00|` et `|000400|`
                let compact: String = hex_buf.chars().filter(|ch| !ch.is_whitespace()).collect();
                if compact.len() % 2 != 0 {
                    return None;
                }
                let bytes = compact.as_bytes();
                for pair in bytes.chunks_exact(2) {
                    let s = std::str::from_utf8(pair).ok()?;
                    let b = u8::from_str_radix(s, 16).ok()?;
                    result.push(b);
                }
                hex_buf.clear();
            }
            in_hex = !in_hex;
        } else if in_hex {
            hex_buf.push(c);
        } else {
            let mut buf = [0u8; 4];
            result.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }

    if in_hex {
        return None;
    }
    Some(result)
}

/// Split les options Snort en respectant les guillemets et les séquences échappées.
fn split_options(opts: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for c in opts.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            current.push(c);
            escaped = true;
            continue;
        }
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

// ════════════════════════════════════════════════════════════════════════════
// Tests unitaires
// ════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contiguous_and_spaced_hex_content() {
        assert_eq!(
            parse_content_value("|0000400907000000|").unwrap(),
            vec![0x00, 0x00, 0x40, 0x09, 0x07, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            parse_content_value("|2A 02|GET").unwrap(),
            vec![0x2A, 0x02, b'G', b'E', b'T']
        );
        assert!(parse_content_value("|abc|").is_none());
    }

    #[test]
    fn test_empty_hex_or_unmatchable_rule_rejected() {
        // Règle sans content/pcre/ip_proto/IP spécifique -> rejetée (évite 100 % FP)
        let rule = r#"alert tcp any any -> any any (msg:"Empty rule"; flow:established; sid:100; rev:1;)"#;
        assert!(parse_rule(rule).is_none());

        // Règle TLS fingerprint non supportée au niveau paquet brut -> rejetée
        let tls = r#"alert tls $EXTERNAL_NET any -> $HOME_NET any (msg:"SSLBL"; tls_cert_fingerprint; content:"aa:bb:cc"; sid:101; rev:1;)"#;
        assert!(parse_rule(tls).is_none());
    }

    #[test]
    fn test_ip_proto_and_ip_matching() {
        let rule_str = r#"alert ip $HOME_NET any -> $EXTERNAL_NET any (msg:"ET POLICY Protocol 41"; ip_proto:41; sid:2012141; rev:2;)"#;
        let rule = parse_rule(rule_str).unwrap();
        let mut eng = SnortEngine::new();
        eng.rules.push(rule);
        eng.build_ac_index();

        let tcp_pkt = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            src_ip: "10.0.0.1".parse().ok(),
            dst_ip: "8.8.8.8".parse().ok(),
            ..Default::default()
        };
        assert!(eng.match_packet(&tcp_pkt).is_empty());

        let sit_pkt = PacketData {
            proto: "ip".into(),
            ip_proto: 41,
            src_ip: "10.0.0.1".parse().ok(),
            dst_ip: "8.8.8.8".parse().ok(),
            ..Default::default()
        };
        assert_eq!(eng.match_packet(&sit_pkt).len(), 1);
    }

    #[test]
    fn test_c2_ip_and_snort3_modifiers() {
        let c2 = parse_rule(r#"alert tcp $HOME_NET any -> [162.243.103.246,1.2.3.0/24] 8080 (msg:"Feodo C2"; sid:9001; rev:1;)"#).unwrap();
        let s3 = parse_rule(r#"alert tcp any any -> any any ( msg:"Test"; content:"AbC",nocase,depth 10; sid:9002; rev:1;)"#).unwrap();
        let mut eng = SnortEngine::new();
        eng.rules.push(c2);
        eng.rules.push(s3);
        eng.build_ac_index();

        let benign = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            src_ip: "10.0.0.2".parse().ok(),
            dst_ip: "93.184.216.34".parse().ok(),
            dst_port: 8080,
            payload: b"hello world".to_vec(),
            ..Default::default()
        };
        assert!(eng.match_packet(&benign).is_empty());

        let bad_ip = PacketData {
            dst_ip: "1.2.3.99".parse().ok(),
            ..benign
        };
        assert_eq!(eng.match_packet(&bad_ip).len(), 1);

        let match_s3 = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            payload: b"xxabcxx".to_vec(),
            ..Default::default()
        };
        assert_eq!(eng.match_packet(&match_s3).len(), 1);
    }

    #[test]
    fn test_pcre_flags_and_flags_tcp() {
        let r = parse_rule(r#"alert tcp any 23 -> any any (msg:"SEL"; pcre:"/sel-[0-9]{3}/i"; flags:PA; sid:9003; rev:1;)"#).unwrap();
        let mut eng = SnortEngine::new();
        eng.rules.push(r);
        eng.build_ac_index();

        let no_flags = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            src_port: 23,
            payload: b"SEL-3530".to_vec(),
            flags: "".into(),
            ..Default::default()
        };
        assert!(eng.match_packet(&no_flags).is_empty());

        let ok = PacketData {
            flags: "PA".into(),
            ..no_flags
        };
        assert_eq!(eng.match_packet(&ok).len(), 1);
    }

    #[test]
    fn test_http_buffers_and_stateful_filters() {
        // http_client_body ne doit PAS matcher GET / dans la request line
        let smuggle = parse_rule(
            r#"alert tcp any any -> any $HTTP_PORTS (msg:"Apache Smuggle"; content:"GET|20 2f|"; http_client_body; depth:5; sid:2056423; rev:1;)"#,
        )
        .unwrap();
        // http_uri ne doit PAS matcher \r\n des headers
        let crlf = parse_rule(
            r#"alert http any any -> any any (msg:"CRLF"; content:"|0D 0A|"; http_uri; sid:51200001; rev:1;)"#,
        )
        .unwrap();
        // flowbits:isset / dce_iface / PCRE backreference doivent être rejetés
        assert!(parse_rule(r#"alert tcp any any -> any any (msg:"fb"; flowbits:isset,foo; content:"a"; sid:1; rev:1;)"#).is_none());
        assert!(parse_rule(r#"alert tcp any any -> any any (msg:"dce"; dce_iface:uuid abc; content:"a"; sid:2; rev:1;)"#).is_none());
        assert!(parse_rule(r#"alert http any any -> any any (msg:"bref"; content:"or"; pcre:"/(a)\1/i"; sid:3; rev:1;)"#).is_none());

        let mut eng = SnortEngine::new();
        eng.rules.push(smuggle);
        eng.rules.push(crlf);
        eng.build_ac_index();

        let benign_get = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            dst_port: 80,
            payload: b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            ..Default::default()
        };
        assert!(eng.match_packet(&benign_get).is_empty());

        let real_smuggle = PacketData {
            proto: "tcp".into(),
            ip_proto: 6,
            dst_port: 80,
            payload: b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\nGET /admin HTTP/1.1\r\n".to_vec(),
            ..Default::default()
        };
        assert_eq!(eng.match_packet(&real_smuggle).len(), 1);
    }
}
