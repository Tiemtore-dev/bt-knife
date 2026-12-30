//! ioc_export_rs — Export d'IOCs conforme aux normes professionnelles pour Donzark v2 :
//! - **OASIS STIX 2.1** (identity-class-ov="system", timestamps UTC `Z`, UUIDv5 déterministes
//!   pour les SCOs via le namespace officiel STIX `00abedb4-aa42-466c-9c01-fed23315a9b7`,
//!   SDO `vulnerability` pour CVE, `report` pour PCAP/Logs/UEBA/Reconstruct/Bulk, patterns échappés)
//! - **MISP Core Event JSON** (UUIDv4 sur Event & chaque Attribute, `timestamp` epoch,
//!   `distribution`, `threat_level_id` officiel 1–4, `analysis`, `to_ids` booléen strict,
//!   types natifs `ip-dst`/`domain`/`url`/`email-src`/`vulnerability`/`md5|sha1|sha256|sha512`/
//!   `filename|sha256`, machine-tags `donzark:*`)
//! - **CSV RFC 4180 + protection CWE-1236** (fins de ligne CRLF, neutralisation de formules).

use chrono::{SecondsFormat, Utc};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use uuid::Uuid;

/// Namespace UUIDv5 officiel OASIS STIX 2.1 pour les Cyber-observable Objects (SCO).
const STIX_SCO_NAMESPACE: Uuid = Uuid::from_bytes([
    0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c,
    0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7,
]);

const TOOL_NAME: &str = "Donzark";
const TOOL_SLUG: &str = "donzark";

// ════════════════════════════════════════════════════════════════════════════
// Helpers communs
// ════════════════════════════════════════════════════════════════════════════

fn py_dict_to_value(obj: &Bound<'_, PyDict>) -> PyResult<Value> {
    let json_mod = obj.py().import("json")?;
    let json_str = json_mod
        .call_method1("dumps", (obj,))?
        .extract::<String>()?;
    serde_json::from_str(&json_str)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("JSON parse error: {}", e)))
}

/// Timestamp RFC 3339 strictement en UTC avec suffixe `Z` (exigé par STIX 2.1).
fn stix_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Normalise un timestamp arbitraire en RFC 3339 UTC `Z`, repli sur `stix_now()`.
fn normalize_stix_ts(raw: Option<&str>) -> String {
    if let Some(s) = raw {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
            return dt.with_timezone(&Utc).to_rfc3339_opts(SecondsFormat::Millis, true);
        }
    }
    stix_now()
}

/// Génère un identifiant SCO STIX 2.1 déterministe (UUIDv5 selon le namespace officiel OASIS).
fn stix_sco_id(stix_type: &str, canonical_json: &str) -> String {
    let uuid = Uuid::new_v5(&STIX_SCO_NAMESPACE, canonical_json.as_bytes());
    format!("{}--{}", stix_type, uuid)
}

/// Échappe une chaîne pour un littéral STIX 2.1 Patterning (`\` puis `'`).
fn stix_escape(val: &str) -> String {
    val.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Détecte le type de hash par longueur hexadécimale exacte.
fn detect_hash_alg(h: &str) -> Option<(&'static str, &'static str)> {
    let clean = h.trim();
    if !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match clean.len() {
        32 => Some(("MD5", "md5")),
        40 => Some(("SHA-1", "sha1")),
        64 => Some(("SHA-256", "sha256")),
        128 => Some(("SHA-512", "sha512")),
        _ => None,
    }
}

/// Normalise une clé d'algorithme de hash vers le vocabulaire officiel STIX 2.1 (`hash-algorithm-ov`).
fn stix_hash_key(raw: &str) -> Option<&'static str> {
    match raw.to_ascii_lowercase().replace('-', "").as_str() {
        "md5" => Some("MD5"),
        "sha1" => Some("SHA-1"),
        "sha256" => Some("SHA-256"),
        "sha512" => Some("SHA-512"),
        "sha3256" => Some("SHA3-256"),
        "sha3512" => Some("SHA3-512"),
        "ssdeep" => Some("SSDEEP"),
        "tlsh" => Some("TLSH"),
        _ => None,
    }
}

/// Convertit un niveau de risque Donzark en `(is_actionable, is_malicious, misp_threat_level, stix_confidence)`.
fn classify_risk(level: &str, score: f64) -> (bool, bool, &'static str, i64) {
    let upper = level.trim().to_ascii_uppercase();
    let conf = (score.clamp(0.0, 1.0) * 100.0).round() as i64;
    match upper.as_str() {
        "CRITICAL" | "MALICIOUS" => (true, true, "1", conf.max(80)),
        "HIGH" | "HIGH_RISK" => (true, true, "2", conf.max(65)),
        "SUSPICIOUS" | "MEDIUM" => (true, false, "3", conf.max(40)),
        "LOW" => (false, false, "3", conf.min(35)),
        _ => (false, false, "4", conf.min(20)),
    }
}

/// Extrait de façon unifiée tous les IOCs imbriqués quel que soit le module (Log, PCAP, Email, Bulk, Reconstruct, UEBA).
#[derive(Default)]
struct ExtractedIocs {
    ipv4: Vec<String>,
    ipv6: Vec<String>,
    domains: Vec<String>,
    urls: Vec<String>,
    emails: Vec<String>,
    hashes: Vec<String>,
    cves: Vec<String>,
}

fn push_unique(vec: &mut Vec<String>, seen: &mut HashSet<String>, val: &str, limit: usize) {
    let s = val.trim();
    if s.is_empty() || vec.len() >= limit {
        return;
    }
    if seen.insert(s.to_ascii_lowercase()) {
        vec.push(s.to_string());
    }
}

fn collect_ip(out: &mut ExtractedIocs, seen: &mut HashSet<String>, val: &str) {
    if let Ok(ip) = val.trim().parse::<IpAddr>() {
        match ip {
            IpAddr::V4(_) => push_unique(&mut out.ipv4, seen, &ip.to_string(), 100),
            IpAddr::V6(_) => push_unique(&mut out.ipv6, seen, &ip.to_string(), 100),
        }
    }
}

fn collect_from_ioc_obj(out: &mut ExtractedIocs, seen: &mut HashSet<String>, obj: &Map<String, Value>) {
    let read_list = |key: &str| -> Vec<String> {
        let Some(v) = obj.get(key) else { return Vec::new() };
        if let Some(arr) = v.as_array() {
            arr.iter()
                .filter_map(|item| {
                    item.as_str()
                        .or_else(|| item.as_object().and_then(|o| o.get("value").and_then(|x| x.as_str())))
                        .map(|s| s.to_string())
                })
                .collect()
        } else if let Some(sub) = v.as_object() {
            if let Some(top) = sub.get("top").and_then(|x| x.as_array()) {
                top.iter()
                    .filter_map(|item| {
                        item.as_str()
                            .or_else(|| item.as_object().and_then(|o| o.get("value").and_then(|x| x.as_str())))
                            .map(|s| s.to_string())
                    })
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    };

    for k in ["ipv4", "ips", "ip"] {
        for s in read_list(k) {
            collect_ip(out, seen, &s);
        }
    }
    for s in read_list("ipv6") {
        collect_ip(out, seen, &s);
    }
    for k in ["domain", "domains"] {
        for s in read_list(k) {
            push_unique(&mut out.domains, seen, &s.to_ascii_lowercase(), 100);
        }
    }
    for k in ["url", "urls"] {
        for s in read_list(k) {
            if s.starts_with("http://") || s.starts_with("https://") {
                push_unique(&mut out.urls, seen, &s, 100);
            }
        }
    }
    for k in ["email", "emails"] {
        for s in read_list(k) {
            if s.contains('@') {
                push_unique(&mut out.emails, seen, &s.to_ascii_lowercase(), 100);
            }
        }
    }
    for k in ["md5", "sha1", "sha256", "sha512", "hashes", "hash"] {
        for s in read_list(k) {
            if detect_hash_alg(&s).is_some() {
                push_unique(&mut out.hashes, seen, &s.to_ascii_lowercase(), 100);
            }
        }
    }
    for k in ["cve", "cves"] {
        for s in read_list(k) {
            let up = s.to_ascii_uppercase();
            if up.starts_with("CVE-") {
                push_unique(&mut out.cves, seen, &up, 100);
            }
        }
    }
}

fn collect_all_iocs(result: &Value) -> ExtractedIocs {
    let mut out = ExtractedIocs::default();
    let mut seen = HashSet::new();

    if let Some(root) = result.as_object() {
        if let Some(emb) = root.get("embedded_iocs").and_then(|v| v.as_object()) {
            if let Some(iocs) = emb.get("iocs").and_then(|v| v.as_object()) {
                collect_from_ioc_obj(&mut out, &mut seen, iocs);
            } else {
                collect_from_ioc_obj(&mut out, &mut seen, emb);
            }
        }
        if let Some(iocs) = root.get("extracted_iocs").and_then(|v| v.as_object()) {
            collect_from_ioc_obj(&mut out, &mut seen, iocs);
        }
        if let Some(iocs) = root.get("iocs").and_then(|v| v.as_object()) {
            collect_from_ioc_obj(&mut out, &mut seen, iocs);
        }
        if let Some(items) = root.get("items").and_then(|v| v.as_array()) {
            for it in items.iter().take(100) {
                if let Some(t) = it.get("target").and_then(|v| v.as_object()) {
                    let tt = t.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    let tv = t.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    match tt {
                        "ip" => collect_ip(&mut out, &mut seen, tv),
                        "domain" => push_unique(&mut out.domains, &mut seen, &tv.to_ascii_lowercase(), 100),
                        "url" => push_unique(&mut out.urls, &mut seen, tv, 100),
                        "email" => push_unique(&mut out.emails, &mut seen, &tv.to_ascii_lowercase(), 100),
                        "hash" => {
                            if detect_hash_alg(tv).is_some() {
                                push_unique(&mut out.hashes, &mut seen, &tv.to_ascii_lowercase(), 100);
                            }
                        }
                        "cve" => push_unique(&mut out.cves, &mut seen, &tv.to_ascii_uppercase(), 100),
                        _ => {}
                    }
                }
            }
        }
        if let Some(actors) = root.get("actors").and_then(|v| v.as_array()) {
            for a in actors.iter().take(50) {
                if let Some(ip) = a.get("ip").and_then(|v| v.as_str()) {
                    collect_ip(&mut out, &mut seen, ip);
                }
            }
        }
    }
    out
}

fn extract_file_hashes(root: &Map<String, Value>) -> Map<String, Value> {
    let mut stix_hashes = Map::new();
    let candidate = root
        .get("hashes")
        .and_then(|v| v.as_object())
        .or_else(|| root.get("file_info").and_then(|v| v.get("hashes")).and_then(|v| v.as_object()));
    if let Some(hashes) = candidate {
        for (k, v) in hashes {
            if let (Some(sk), Some(hv)) = (stix_hash_key(k), v.as_str()) {
                if !hv.trim().is_empty() {
                    stix_hashes.insert(sk.to_string(), json!(hv.trim().to_ascii_lowercase()));
                }
            }
        }
    }
    stix_hashes
}

// ════════════════════════════════════════════════════════════════════════════
// 1. OASIS STIX 2.1 Bundle Export
// ════════════════════════════════════════════════════════════════════════════

#[pyfunction]
fn export_stix2(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let root = result.as_object().cloned().unwrap_or_default();

    let target = root.get("target").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let risk = root.get("risk").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let meta = root.get("meta").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let sources = root.get("sources").and_then(|v| v.as_array()).cloned().unwrap_or_default();

    let target_type = target.get("type").and_then(|v| v.as_str()).unwrap_or("unknown").to_ascii_lowercase();
    let target_value = target.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let target_filename = target.get("filename").and_then(|v| v.as_str()).unwrap_or(target_value);
    let risk_level = risk.get("level").and_then(|v| v.as_str()).unwrap_or("INFO");
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let (is_actionable, is_malicious, _misp_tl, confidence) = classify_risk(risk_level, risk_score);

    let now = normalize_stix_ts(meta.get("scan_date").and_then(|v| v.as_str()));
    let bundle_id = format!("bundle--{}", Uuid::new_v4());
    // Deterministic identity UUID for Donzark
    let identity_id = format!(
        "identity--{}",
        Uuid::new_v5(&STIX_SCO_NAMESPACE, b"{\"name\":\"Donzark\",\"identity_class\":\"system\"}")
    );

    let mut objects: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut report_refs: Vec<String> = Vec::new();

    // Official STIX 2.1 Identity SDO (`identity_class` MUST come from identity-class-ov: "system")
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": TOOL_NAME,
        "identity_class": "system",
        "description": "Donzark local-first Blue Team SOC & hybrid Sigma+UEBA/RBA platform"
    }));

    let mut add_obj = |obj: Value, track_in_report: bool| -> String {
        let id = obj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !id.is_empty() && seen_ids.insert(id.clone()) {
            if track_in_report {
                report_refs.push(id.clone());
            }
            objects.push(obj);
        }
        id
    };

    let mut primary_ref = String::new();
    let mut primary_pattern: Option<String> = None;

    match target_type.as_str() {
        "url" if !target_value.is_empty() => {
            let id = stix_sco_id("url", &json!({"value": target_value}).to_string());
            primary_ref = add_obj(json!({
                "type": "url",
                "spec_version": "2.1",
                "id": id,
                "value": target_value,
            }), true);
            primary_pattern = Some(format!("[url:value = '{}']", stix_escape(target_value)));
        }
        "ip" if !target_value.is_empty() => {
            let (stix_type, norm_ip) = match target_value.trim().parse::<IpAddr>() {
                Ok(IpAddr::V6(v6)) => ("ipv6-addr", v6.to_string()),
                Ok(IpAddr::V4(v4)) => ("ipv4-addr", v4.to_string()),
                Err(_) => ("ipv4-addr", target_value.trim().to_string()),
            };
            let id = stix_sco_id(stix_type, &json!({"value": norm_ip}).to_string());
            primary_ref = add_obj(json!({
                "type": stix_type,
                "spec_version": "2.1",
                "id": id,
                "value": norm_ip,
            }), true);
            primary_pattern = Some(format!("[{}:value = '{}']", stix_type, stix_escape(&norm_ip)));
        }
        "domain" if !target_value.is_empty() => {
            let val = target_value.trim().to_ascii_lowercase();
            let id = stix_sco_id("domain-name", &json!({"value": val}).to_string());
            primary_ref = add_obj(json!({
                "type": "domain-name",
                "spec_version": "2.1",
                "id": id,
                "value": val,
            }), true);
            primary_pattern = Some(format!("[domain-name:value = '{}']", stix_escape(&val)));
        }
        "email" if !target_value.is_empty() => {
            let val = target_value.trim().to_ascii_lowercase();
            let id = stix_sco_id("email-addr", &json!({"value": val}).to_string());
            primary_ref = add_obj(json!({
                "type": "email-addr",
                "spec_version": "2.1",
                "id": id,
                "value": val,
            }), true);
            primary_pattern = Some(format!("[email-addr:value = '{}']", stix_escape(&val)));
        }
        "cve" if !target_value.is_empty() => {
            let cve = target_value.trim().to_ascii_uppercase();
            let id = format!("vulnerability--{}", Uuid::new_v5(&STIX_SCO_NAMESPACE, cve.as_bytes()));
            let desc = root
                .get("nvd")
                .and_then(|v| v.get("description"))
                .and_then(|v| v.as_str())
                .unwrap_or("Vulnerability analyzed by Donzark.");
            primary_ref = add_obj(json!({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": cve,
                "description": desc,
                "external_references": [{
                    "source_name": "cve",
                    "external_id": cve,
                    "url": format!("https://nvd.nist.gov/vuln/detail/{}", cve)
                }]
            }), true);
        }
        "hash" if !target_value.is_empty() => {
            let hv = target_value.trim().to_ascii_lowercase();
            if let Some((stix_alg, _)) = detect_hash_alg(&hv) {
                let mut hashes = Map::new();
                hashes.insert(stix_alg.to_string(), json!(hv));
                let id = stix_sco_id("file", &json!({"hashes": hashes}).to_string());
                primary_ref = add_obj(json!({
                    "type": "file",
                    "spec_version": "2.1",
                    "id": id,
                    "hashes": hashes,
                }), true);
                primary_pattern = Some(format!("[file:hashes.'{}' = '{}']", stix_alg, stix_escape(&hv)));
            }
        }
        "file" => {
            let stix_hashes = extract_file_hashes(&root);
            let mut contrib = Map::new();
            if !stix_hashes.is_empty() {
                contrib.insert("hashes".to_string(), Value::Object(stix_hashes.clone()));
            }
            if !target_filename.is_empty() {
                contrib.insert("name".to_string(), json!(target_filename));
            }
            if !contrib.is_empty() {
                let id = stix_sco_id("file", &Value::Object(contrib).to_string());
                let mut obj = json!({
                    "type": "file",
                    "spec_version": "2.1",
                    "id": id,
                });
                if !target_filename.is_empty() {
                    obj["name"] = json!(target_filename);
                }
                if !stix_hashes.is_empty() {
                    obj["hashes"] = Value::Object(stix_hashes.clone());
                }
                primary_ref = add_obj(obj, true);
                if let Some(h) = stix_hashes.get("SHA-256").and_then(|v| v.as_str()) {
                    primary_pattern = Some(format!("[file:hashes.'SHA-256' = '{}']", stix_escape(h)));
                } else if let Some(h) = stix_hashes.get("SHA-1").and_then(|v| v.as_str()) {
                    primary_pattern = Some(format!("[file:hashes.'SHA-1' = '{}']", stix_escape(h)));
                } else if let Some(h) = stix_hashes.get("MD5").and_then(|v| v.as_str()) {
                    primary_pattern = Some(format!("[file:hashes.'MD5' = '{}']", stix_escape(h)));
                } else if !target_filename.is_empty() {
                    primary_pattern = Some(format!("[file:name = '{}']", stix_escape(target_filename)));
                }
            }
        }
        _ => {}
    }

    // Indicator SDO + `indicates` relationship for primary actionable IOC
    let mut primary_indicator_id = String::new();
    if is_actionable && !primary_ref.is_empty() {
        if let Some(pattern) = primary_pattern {
            let ind_type = if is_malicious { "malicious-activity" } else { "anomalous-activity" };
            primary_indicator_id = format!("indicator--{}", Uuid::new_v4());
            let ind_obj = json!({
                "type": "indicator",
                "spec_version": "2.1",
                "id": primary_indicator_id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": format!("{} {}: {}", risk_level, target_type, target_value),
                "description": format!(
                    "Detected by {} (v2.0.0). Risk level: {}. Score: {:.2}/1.00.",
                    TOOL_NAME, risk_level, risk_score
                ),
                "indicator_types": [ind_type],
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": now,
                "confidence": confidence,
                "labels": [risk_level.to_ascii_lowercase()],
            });
            add_obj(ind_obj, true);

            let rel_id = format!("relationship--{}", Uuid::new_v4());
            add_obj(json!({
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "relationship_type": "indicates",
                "source_ref": primary_indicator_id,
                "target_ref": primary_ref,
            }), false);
        }
    }

    // Sightings from positive Threat Intelligence sources
    for source in &sources {
        let verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("").to_ascii_uppercase();
        if matches!(verdict.as_str(), "MALICIOUS" | "SUSPICIOUS" | "HIGH_RISK" | "CRITICAL" | "HIGH") {
            let sighting_of = if !primary_indicator_id.is_empty() {
                &primary_indicator_id
            } else if !primary_ref.is_empty() {
                &primary_ref
            } else {
                continue;
            };
            let source_name = source.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");
            add_obj(json!({
                "type": "sighting",
                "spec_version": "2.1",
                "id": format!("sighting--{}", Uuid::new_v4()),
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "first_seen": now,
                "last_seen": now,
                "count": 1,
                "sighting_of_ref": sighting_of,
                "where_sighted_refs": [identity_id],
                "summary": true,
                "description": format!("{} verdict ({}): {}", source_name, verdict, detections),
            }), false);
        }
    }

    // Extracted / nested IOCs (PCAP, Log, Behavioral, Reconstruct, Bulk)
    let extracted = collect_all_iocs(&result);
    for ip in extracted.ipv4.iter().take(50) {
        let id = stix_sco_id("ipv4-addr", &json!({"value": ip}).to_string());
        add_obj(json!({"type": "ipv4-addr", "spec_version": "2.1", "id": id, "value": ip}), true);
    }
    for ip in extracted.ipv6.iter().take(50) {
        let id = stix_sco_id("ipv6-addr", &json!({"value": ip}).to_string());
        add_obj(json!({"type": "ipv6-addr", "spec_version": "2.1", "id": id, "value": ip}), true);
    }
    for d in extracted.domains.iter().take(50) {
        let id = stix_sco_id("domain-name", &json!({"value": d}).to_string());
        add_obj(json!({"type": "domain-name", "spec_version": "2.1", "id": id, "value": d}), true);
    }
    for u in extracted.urls.iter().take(50) {
        let id = stix_sco_id("url", &json!({"value": u}).to_string());
        add_obj(json!({"type": "url", "spec_version": "2.1", "id": id, "value": u}), true);
    }
    for e in extracted.emails.iter().take(50) {
        let id = stix_sco_id("email-addr", &json!({"value": e}).to_string());
        add_obj(json!({"type": "email-addr", "spec_version": "2.1", "id": id, "value": e}), true);
    }
    for h in extracted.hashes.iter().take(50) {
        if let Some((stix_alg, _)) = detect_hash_alg(h) {
            let mut hashes = Map::new();
            hashes.insert(stix_alg.to_string(), json!(h));
            let id = stix_sco_id("file", &json!({"hashes": hashes}).to_string());
            add_obj(json!({"type": "file", "spec_version": "2.1", "id": id, "hashes": hashes}), true);
        }
    }
    for cve in extracted.cves.iter().take(50) {
        let id = format!("vulnerability--{}", Uuid::new_v5(&STIX_SCO_NAMESPACE, cve.as_bytes()));
        add_obj(json!({
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": cve,
            "external_references": [{"source_name": "cve", "external_id": cve}]
        }), true);
    }

    // Wrap multi-object analyses (log, pcap, behavioral_log, reconstruction, netmon, bulk) in an official STIX 2.1 `report` SDO
    let needs_report = primary_ref.is_empty()
        || matches!(
            target_type.as_str(),
            "log" | "pcap" | "behavioral_log" | "reconstruction" | "reconstruct" | "netmon" | "bulk"
        );
    if needs_report {
        if report_refs.is_empty() {
            report_refs.push(identity_id.clone());
        }
        let mut description = format!(
            "{} {} analysis of '{}'. Risk level: {} (score {:.2}/1.00).",
            TOOL_NAME, target_type, target_value, risk_level, risk_score
        );
        if let Some(factors) = risk.get("factors").or_else(|| risk.get("risk_factors")).and_then(|v| v.as_array()) {
            let joined: Vec<&str> = factors.iter().filter_map(|v| v.as_str()).take(8).collect();
            if !joined.is_empty() {
                description.push_str(" Findings: ");
                description.push_str(&joined.join("; "));
                description.push('.');
            }
        }
        let report_id = format!("report--{}", Uuid::new_v4());
        objects.push(json!({
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": format!("{} {} report — {}", TOOL_NAME, target_type, target_value),
            "description": description,
            "report_types": ["threat-report"],
            "published": now,
            "object_refs": report_refs,
            "confidence": confidence,
            "labels": [target_type, risk_level.to_ascii_lowercase()],
        }));
    }

    let bundle = json!({
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    });

    serde_json::to_string_pretty(&bundle)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Serialization error: {}", e)))
}

// ════════════════════════════════════════════════════════════════════════════
// 2. MISP Core Format Event JSON Export
// ════════════════════════════════════════════════════════════════════════════

fn misp_attr(
    attr_type: &str,
    category: &str,
    value: &str,
    to_ids: bool,
    comment: &str,
    ts: &str,
) -> Value {
    json!({
        "uuid": Uuid::new_v4().to_string(),
        "type": attr_type,
        "category": category,
        "value": value,
        "to_ids": to_ids,
        "distribution": "5",
        "timestamp": ts,
        "comment": comment,
    })
}

#[pyfunction]
fn export_misp(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let root = result.as_object().cloned().unwrap_or_default();

    let target = root.get("target").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let risk = root.get("risk").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let sources = root.get("sources").and_then(|v| v.as_array()).cloned().unwrap_or_default();

    let target_type = target.get("type").and_then(|v| v.as_str()).unwrap_or("unknown").to_ascii_lowercase();
    let target_value = target.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let target_filename = target.get("filename").and_then(|v| v.as_str()).unwrap_or(target_value);
    let risk_level = risk.get("level").and_then(|v| v.as_str()).unwrap_or("CLEAN").to_ascii_uppercase();
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let (is_actionable, _is_malicious, threat_level_id, _conf) = classify_risk(&risk_level, risk_score);

    let now_dt = Utc::now();
    let date_str = now_dt.format("%Y-%m-%d").to_string();
    let ts_str = now_dt.timestamp().to_string();

    let mut attributes: Vec<Value> = Vec::new();
    let mut seen_attr: HashSet<String> = HashSet::new();

    let mut push_attr = |t: &str, cat: &str, val: &str, to_ids: bool, comment: &str| {
        let v = val.trim();
        if v.is_empty() {
            return;
        }
        let key = format!("{}:{}", t, v.to_ascii_lowercase());
        if seen_attr.insert(key) {
            attributes.push(misp_attr(t, cat, v, to_ids, comment, &ts_str));
        }
    };

    let base_comment = format!("{} risk: {} ({:.2}/1.00)", TOOL_NAME, risk_level, risk_score);

    match target_type.as_str() {
        "url" => push_attr("url", "Network activity", target_value, is_actionable, &base_comment),
        "ip" => push_attr("ip-dst", "Network activity", target_value, is_actionable, &base_comment),
        "domain" => push_attr("domain", "Network activity", &target_value.to_ascii_lowercase(), is_actionable, &base_comment),
        "email" => push_attr("email-src", "Payload delivery", &target_value.to_ascii_lowercase(), is_actionable, &base_comment),
        "cve" => push_attr("vulnerability", "External analysis", &target_value.to_ascii_uppercase(), false, &base_comment),
        "hash" => {
            if let Some((_, misp_alg)) = detect_hash_alg(target_value) {
                push_attr(misp_alg, "Payload delivery", &target_value.to_ascii_lowercase(), is_actionable, &base_comment);
            } else {
                push_attr("text", "Other", target_value, false, &base_comment);
            }
        }
        "file" => {
            let hashes = extract_file_hashes(&root);
            let sha256 = hashes.get("SHA-256").and_then(|v| v.as_str());
            if let Some(h256) = sha256 {
                if !target_filename.is_empty() {
                    let composite = format!("{}|{}", target_filename, h256);
                    push_attr("filename|sha256", "Payload delivery", &composite, is_actionable, &base_comment);
                } else {
                    push_attr("sha256", "Payload delivery", h256, is_actionable, &base_comment);
                }
            } else if !target_filename.is_empty() {
                push_attr("filename", "Payload delivery", target_filename, false, &base_comment);
            }
            if let Some(md5) = hashes.get("MD5").and_then(|v| v.as_str()) {
                push_attr("md5", "Payload delivery", md5, is_actionable, "File MD5");
            }
            if let Some(sha1) = hashes.get("SHA-1").and_then(|v| v.as_str()) {
                push_attr("sha1", "Payload delivery", sha1, is_actionable, "File SHA-1");
            }
        }
        _ => {
            push_attr("comment", "Other", &format!("{} {} analysis: {}", TOOL_NAME, target_type, target_value), false, &base_comment);
        }
    }

    // Extracted IOCs (PCAP, Log, Behavioral, Reconstruct, Bulk)
    let extracted = collect_all_iocs(&result);
    for ip in extracted.ipv4.iter().take(50) {
        push_attr("ip-dst", "Network activity", ip, is_actionable, "Extracted IPv4 IOC");
    }
    for ip in extracted.ipv6.iter().take(50) {
        push_attr("ip-dst", "Network activity", ip, is_actionable, "Extracted IPv6 IOC");
    }
    for d in extracted.domains.iter().take(50) {
        push_attr("domain", "Network activity", d, is_actionable, "Extracted domain IOC");
    }
    for u in extracted.urls.iter().take(50) {
        push_attr("url", "Network activity", u, is_actionable, "Extracted URL IOC");
    }
    for e in extracted.emails.iter().take(50) {
        push_attr("email-src", "Payload delivery", e, false, "Extracted email IOC");
    }
    for h in extracted.hashes.iter().take(50) {
        if let Some((_, alg)) = detect_hash_alg(h) {
            push_attr(alg, "Payload delivery", h, is_actionable, "Extracted hash IOC");
        }
    }
    for cve in extracted.cves.iter().take(50) {
        push_attr("vulnerability", "External analysis", cve, false, "Extracted CVE");
    }

    // TI source detections
    for source in &sources {
        let verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("").to_ascii_uppercase();
        if matches!(verdict.as_str(), "MALICIOUS" | "SUSPICIOUS" | "HIGH_RISK" | "CRITICAL" | "HIGH") {
            let name = source.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");
            push_attr(
                "text",
                "External analysis",
                &format!("{}: {}", name, detections),
                false,
                &format!("Source verdict: {}", verdict),
            );
        }
    }

    // Behavioral / UEBA incidents summary
    if let Some(incidents) = root.get("incidents").and_then(|v| v.as_array()) {
        for inc in incidents.iter().take(30) {
            let ent = inc.get("entite").and_then(|v| v.as_str()).unwrap_or("?");
            let src = inc.get("source").and_then(|v| v.as_str()).unwrap_or("unknown");
            let prio = inc.get("priorite").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let msg = format!("[{}] {} (priority {:.2})", src, ent, prio);
            push_attr("text", "External analysis", &msg, false, "Donzark UEBA+RBA incident");
        }
    }

    let event = json!({
        "Event": {
            "uuid": Uuid::new_v4().to_string(),
            "info": format!("{} analysis: {} {}", TOOL_NAME, target_type, target_value),
            "date": date_str,
            "timestamp": ts_str,
            "distribution": "0",
            "threat_level_id": threat_level_id,
            "analysis": "2",
            "published": false,
            "Attribute": attributes,
            "Tag": [
                {"name": format!("{}:risk-level=\"{}\"", TOOL_SLUG, risk_level)},
                {"name": format!("{}:score=\"{:.2}\"", TOOL_SLUG, risk_score)},
                {"name": format!("{}:module=\"{}\"", TOOL_SLUG, target_type)},
            ],
        }
    });

    serde_json::to_string_pretty(&event)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Serialization error: {}", e)))
}

// ════════════════════════════════════════════════════════════════════════════
// 3. CSV Export (RFC 4180 + CWE-1236 formula neutralization)
// ════════════════════════════════════════════════════════════════════════════

#[pyfunction]
fn export_csv(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let root = result.as_object().cloned().unwrap_or_default();

    let target = root.get("target").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let risk = root.get("risk").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let sources = root.get("sources").and_then(|v| v.as_array()).cloned().unwrap_or_default();

    let target_type = target.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let target_value = target.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let risk_level = risk.get("level").and_then(|v| v.as_str()).unwrap_or("");
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let risk_verdict = risk.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
    let scan_date = root
        .get("meta")
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("scan_date"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mut csv = String::from("type,value,verdict,score,source,detections,scan_date\r\n");

    // Aggregate row
    csv.push_str(&format!(
        "{},{},{},{:.2},{},{},{}\r\n",
        csv_escape(target_type),
        csv_escape(target_value),
        csv_escape(risk_level),
        risk_score,
        csv_escape("Donzark (aggregate)"),
        csv_escape(risk_verdict),
        csv_escape(scan_date),
    ));

    // TI source rows
    for source in &sources {
        let s_verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        let s_score = source.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let s_name = source.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let s_detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");

        csv.push_str(&format!(
            "{},{},{},{:.2},{},{},{}\r\n",
            csv_escape(target_type),
            csv_escape(target_value),
            csv_escape(s_verdict),
            s_score,
            csv_escape(s_name),
            csv_escape(s_detections),
            csv_escape(scan_date),
        ));
    }

    // Behavioral incidents rows
    if let Some(incidents) = root.get("incidents").and_then(|v| v.as_array()) {
        for inc in incidents.iter().take(100) {
            let ent = inc.get("entite").and_then(|v| v.as_str()).unwrap_or("");
            let src = inc.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let prio = inc.get("priorite").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let etype = inc.get("type").and_then(|v| v.as_str()).unwrap_or("entity");
            csv.push_str(&format!(
                "{},{},{},{:.2},{},{},{}\r\n",
                csv_escape(&format!("behavioral_{}", etype)),
                csv_escape(ent),
                csv_escape(src),
                prio,
                csv_escape("Donzark UEBA+RBA"),
                csv_escape(&format!("day {}", inc.get("jour").and_then(|v| v.as_i64()).unwrap_or(0))),
                csv_escape(scan_date),
            ));
        }
    }

    // Extracted IOC rows (PCAP, Log, Reconstruct, Bulk)
    let extracted = collect_all_iocs(&result);
    for (ioc_type, list) in [
        ("ipv4", &extracted.ipv4),
        ("ipv6", &extracted.ipv6),
        ("domain", &extracted.domains),
        ("url", &extracted.urls),
        ("email", &extracted.emails),
        ("hash", &extracted.hashes),
        ("cve", &extracted.cves),
    ] {
        for val in list.iter().take(100) {
            csv.push_str(&format!(
                "{},{},{},{:.2},{},{},{}\r\n",
                csv_escape(ioc_type),
                csv_escape(val),
                csv_escape(risk_level),
                risk_score,
                csv_escape("Donzark (extracted)"),
                csv_escape(""),
                csv_escape(scan_date),
            ));
        }
    }

    Ok(csv)
}

/// Échappement RFC 4180 + neutralisation CWE-1236 (CSV Formula Injection).
fn csv_escape(val: &str) -> String {
    let safe = if let Some(first) = val.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r') {
            format!("'{}", val)
        } else {
            val.to_string()
        }
    } else {
        String::new()
    };
    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn ioc_export_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(export_stix2, m)?)?;
    m.add_function(wrap_pyfunction!(export_misp, m)?)?;
    m.add_function(wrap_pyfunction!(export_csv, m)?)?;
    Ok(())
}
