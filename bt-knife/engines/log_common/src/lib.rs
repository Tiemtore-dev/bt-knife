//! log_common — Parseurs Rust partagés pour formats de logs structurés :
//! - Windows Event Log binaire (.evtx, BinXML / UTF-16LE) via la crate `evtx` 0.18
//! - IIS / W3C Extended Log Format (`#Fields: ...`)

use evtx::{EvtxParser, ParserSettings};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Signature magique d'un fichier Windows Event Log (.evtx).
pub const EVTX_MAGIC: &[u8; 8] = b"ElfFile\0";

/// Taille maximale conservée pour une valeur de champ individuelle (64 KiB)
/// afin d'éviter toute explosion mémoire sur des événements anormaux.
const MAX_FIELD_VALUE_LEN: usize = 64 * 1024;

/// Événement EVTX aplati au format clé/valeur exploitable par Sigma et par
/// l'extracteur d'IOCs.
#[derive(Debug, Clone)]
pub struct FlattenedEvtxEvent {
    pub record_id: u64,
    pub timestamp: String,
    /// Clés et valeurs d'origine (casse préservée).
    pub raw_fields: HashMap<String, String>,
    /// Représentation JSON plate sur une seule ligne (pour `sample_line` et réutilisation).
    pub json_line: String,
}

/// Résultat complet d'un parsing de fichier EVTX.
#[derive(Debug, Clone)]
pub struct EvtxParseResult {
    pub events: Vec<FlattenedEvtxEvent>,
    pub corrupt_records: usize,
    pub truncated: bool,
}

/// Détecte un fichier EVTX à partir de ses 8 premiers octets magiques (`ElfFile\0`).
pub fn is_evtx_file(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 8];
    matches!(file.read_exact(&mut magic), Ok(()) if &magic == EVTX_MAGIC)
}

/// Parse un fichier EVTX binaire en une liste d'événements aplatis.
///
/// La validation stricte des checksums est désactivée afin de ne pas rejeter
/// des échantillons forensiques tronqués ou édités, tout en comptabilisant
/// explicitement les enregistrements corrompus dans `corrupt_records`.
pub fn parse_evtx_events(path: &Path, max_events: usize) -> Result<EvtxParseResult, String> {
    let settings = ParserSettings::default()
        .separate_json_attributes(true)
        .validate_checksums(false);

    let mut parser = EvtxParser::from_path(path)
        .map_err(|e| format!("Impossible d'ouvrir le fichier EVTX : {}", e))?
        .with_configuration(settings);

    let mut events = Vec::new();
    let mut corrupt_records = 0usize;
    let mut truncated = false;

    for record_res in parser.records_json_value() {
        if events.len() >= max_events {
            truncated = true;
            break;
        }
        match record_res {
            Ok(rec) => {
                let raw_fields = flatten_evtx_value(&rec.data);
                let timestamp = rec.timestamp.to_string();
                let mut fields_with_meta = raw_fields;
                fields_with_meta
                    .entry("EventRecordID".to_string())
                    .or_insert_with(|| rec.event_record_id.to_string());
                fields_with_meta
                    .entry("SystemTime".to_string())
                    .or_insert_with(|| timestamp.clone());

                let mut json_obj = Map::with_capacity(fields_with_meta.len());
                let mut keys: Vec<&String> = fields_with_meta.keys().collect();
                keys.sort();
                for k in keys {
                    json_obj.insert(k.clone(), Value::String(fields_with_meta[k].clone()));
                }
                let json_line = Value::Object(json_obj).to_string();

                events.push(FlattenedEvtxEvent {
                    record_id: rec.event_record_id,
                    timestamp,
                    raw_fields: fields_with_meta,
                    json_line,
                });
            }
            Err(_) => {
                corrupt_records += 1;
            }
        }
    }

    Ok(EvtxParseResult {
        events,
        corrupt_records,
        truncated,
    })
}

/// Convertit un enregistrement JSON issu de `evtx` (`separate_json_attributes(true)`)
/// en un dictionnaire plat compatible avec les règles SigmaHQ (`EventID`, `Channel`,
/// `LogonType`, `IpAddress`, `CommandLine`, `Image`, `TargetImage`, etc.).
pub fn flatten_evtx_value(root: &Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let event = root.get("Event").unwrap_or(root);

    if let Some(sys) = event.get("System").and_then(Value::as_object) {
        flatten_system_section(sys, &mut out);
    }

    if let Some(ed) = event.get("EventData") {
        flatten_event_data(ed, &mut out);
    }

    if let Some(ud) = event.get("UserData") {
        flatten_nested_leaves(ud, &mut out, 0);
    }

    // Certains événements Windows (ex. Security/System anciens ou custom) ont des
    // champs supplémentaires hors System/EventData/UserData.
    if let Some(obj) = event.as_object() {
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "System" | "EventData" | "UserData" | "#attributes"
            ) || k.ends_with("_attributes")
            {
                continue;
            }
            if let Some(s) = scalar_to_clean_string(v) {
                insert_if_missing(&mut out, k, s);
            } else {
                flatten_nested_leaves(v, &mut out, 0);
            }
        }
    }

    out
}

fn flatten_system_section(sys: &Map<String, Value>, out: &mut HashMap<String, String>) {
    for (k, v) in sys {
        match k.as_str() {
            "Provider_attributes" => {
                if let Some(obj) = v.as_object() {
                    if let Some(name) = obj.get("Name").and_then(scalar_to_clean_string) {
                        insert_if_missing(out, "Provider_Name", name.clone());
                        insert_if_missing(out, "SourceName", name);
                    }
                    if let Some(guid) = obj.get("Guid").and_then(scalar_to_clean_string) {
                        insert_if_missing(out, "Provider_Guid", guid);
                    }
                }
            }
            "Provider" => {
                if let Some(obj) = v.as_object() {
                    if let Some(attrs) = obj.get("#attributes").and_then(Value::as_object) {
                        if let Some(name) = attrs.get("Name").and_then(scalar_to_clean_string) {
                            insert_if_missing(out, "Provider_Name", name.clone());
                            insert_if_missing(out, "SourceName", name);
                        }
                    } else if let Some(name) = obj.get("Name").and_then(scalar_to_clean_string) {
                        insert_if_missing(out, "Provider_Name", name.clone());
                        insert_if_missing(out, "SourceName", name);
                    }
                }
            }
            "TimeCreated_attributes" => {
                if let Some(ts) = v
                    .as_object()
                    .and_then(|o| o.get("SystemTime"))
                    .and_then(scalar_to_clean_string)
                {
                    insert_if_missing(out, "SystemTime", ts);
                }
            }
            "TimeCreated" => {
                if let Some(ts) = v
                    .as_object()
                    .and_then(|o| o.get("#attributes"))
                    .and_then(Value::as_object)
                    .and_then(|a| a.get("SystemTime"))
                    .and_then(scalar_to_clean_string)
                {
                    insert_if_missing(out, "SystemTime", ts);
                }
            }
            "Security_attributes" => {
                if let Some(uid) = v
                    .as_object()
                    .and_then(|o| o.get("UserID"))
                    .and_then(scalar_to_clean_string)
                {
                    insert_if_missing(out, "UserID", uid);
                }
            }
            "Execution_attributes" => {
                if let Some(obj) = v.as_object() {
                    if let Some(pid) = obj.get("ProcessID").and_then(scalar_to_clean_string) {
                        insert_if_missing(out, "ExecutionProcessID", pid);
                    }
                    if let Some(tid) = obj.get("ThreadID").and_then(scalar_to_clean_string) {
                        insert_if_missing(out, "ExecutionThreadID", tid);
                    }
                }
            }
            "EventID" => {
                if let Some(eid) = extract_text_or_scalar(v) {
                    out.insert("EventID".to_string(), eid);
                }
            }
            "Channel" => {
                if let Some(ch) = scalar_to_clean_string(v) {
                    out.insert("Channel".to_string(), ch);
                }
            }
            "Computer" => {
                if let Some(c) = scalar_to_clean_string(v) {
                    out.insert("Computer".to_string(), c);
                }
            }
            _ if k.ends_with("_attributes") => {}
            _ => {
                if let Some(s) = extract_text_or_scalar(v) {
                    insert_if_missing(out, k, s);
                }
            }
        }
    }
}

fn flatten_event_data(ed: &Value, out: &mut HashMap<String, String>) {
    match ed {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "#attributes" || k.ends_with("_attributes") {
                    continue;
                }
                if k == "Data" {
                    flatten_data_field(v, out);
                } else if let Some(s) = extract_text_or_scalar(v) {
                    insert_if_missing(out, k, s);
                } else {
                    flatten_nested_leaves(v, out, 0);
                }
            }
        }
        Value::String(s) => {
            insert_if_missing(out, "Data", truncate_clean(s));
        }
        Value::Array(items) => {
            flatten_data_field(&Value::Array(items.clone()), out);
        }
        _ => {}
    }
}

fn flatten_data_field(data: &Value, out: &mut HashMap<String, String>) {
    match data {
        Value::Array(items) => {
            let mut anon_parts = Vec::new();
            for item in items {
                if let Some((name, val)) = extract_named_data_item(item) {
                    insert_if_missing(out, &name, val);
                } else if let Some(s) = extract_text_or_scalar(item) {
                    if !s.is_empty() {
                        anon_parts.push(s);
                    }
                }
            }
            if !anon_parts.is_empty() {
                insert_if_missing(out, "Data", anon_parts.join(" "));
            }
        }
        Value::Object(_) => {
            if let Some((name, val)) = extract_named_data_item(data) {
                insert_if_missing(out, &name, val);
            } else {
                flatten_nested_leaves(data, out, 0);
            }
        }
        _ => {
            if let Some(s) = scalar_to_clean_string(data) {
                insert_if_missing(out, "Data", s);
            }
        }
    }
}

fn extract_named_data_item(item: &Value) -> Option<(String, String)> {
    let obj = item.as_object()?;
    let name = obj
        .get("#attributes")
        .and_then(Value::as_object)
        .and_then(|a| a.get("Name"))
        .and_then(scalar_to_clean_string)
        .or_else(|| obj.get("Name").and_then(scalar_to_clean_string))?;
    if name.is_empty() {
        return None;
    }
    let val = obj
        .get("#text")
        .and_then(scalar_to_clean_string)
        .or_else(|| obj.get("Value").and_then(scalar_to_clean_string))
        .unwrap_or_default();
    Some((name, val))
}

fn flatten_nested_leaves(value: &Value, out: &mut HashMap<String, String>, depth: usize) {
    if depth > 6 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "#attributes" || k.ends_with("_attributes") {
                    if let Some(sub) = v.as_object() {
                        for (ak, av) in sub {
                            if let Some(s) = scalar_to_clean_string(av) {
                                insert_if_missing(out, ak, s);
                            }
                        }
                    }
                    continue;
                }
                if let Some(s) = extract_text_or_scalar(v) {
                    insert_if_missing(out, k, s);
                } else {
                    flatten_nested_leaves(v, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                flatten_nested_leaves(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_text_or_scalar(v: &Value) -> Option<String> {
    if let Some(s) = scalar_to_clean_string(v) {
        return Some(s);
    }
    if let Some(obj) = v.as_object() {
        if let Some(text) = obj.get("#text") {
            return scalar_to_clean_string(text);
        }
    }
    None
}

fn scalar_to_clean_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(truncate_clean(s)),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

fn truncate_clean(s: &str) -> String {
    let cleaned = s.trim_matches('\0');
    if cleaned.len() <= MAX_FIELD_VALUE_LEN {
        return cleaned.to_string();
    }
    let mut end = MAX_FIELD_VALUE_LEN;
    while end > 0 && !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

fn insert_if_missing(out: &mut HashMap<String, String>, key: &str, value: String) {
    if !key.is_empty() {
        out.entry(key.to_string()).or_insert(value);
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Support IIS / W3C Extended Log Format
// ════════════════════════════════════════════════════════════════════════════

/// Détecte si un échantillon de lignes correspond à un log W3C / IIS Extended.
pub fn is_iis_w3c_log(lines: &[&str]) -> bool {
    let mut has_fields = false;
    let mut has_iis_software = false;
    let mut has_iis_cols = false;

    for line in lines.iter().take(30) {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("#software:")
            && (lower.contains("internet information services") || lower.contains("iis"))
        {
            has_iis_software = true;
        }
        if lower.starts_with("#fields:") {
            has_fields = true;
            if lower.contains("cs-uri-stem")
                || lower.contains("cs-method")
                || lower.contains("s-ip")
                || lower.contains("c-ip")
            {
                has_iis_cols = true;
            }
        }
    }

    has_iis_software || (has_fields && has_iis_cols)
}

/// Extrait les noms de colonnes d'une ligne `#Fields: ...` W3C.
pub fn parse_w3c_fields_line(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    let prefix_len = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("#fields:") {
        8
    } else {
        return None;
    };
    let fields: Vec<String> = trimmed[prefix_len..]
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    if fields.is_empty() {
        None
    } else {
        Some(fields)
    }
}

/// Normalise un nom de colonne W3C vers le nom de champ Sigma standard.
/// Retourne éventuellement un alias supplémentaire (ex. `cs(User-Agent)` → `cs-user-agent`).
fn w3c_sigma_alias(field_lower: &str) -> Option<&'static str> {
    match field_lower {
        "cs(user-agent)" => Some("cs-user-agent"),
        "cs(referer)" => Some("cs-referer"),
        "cs(cookie)" => Some("cs-cookie"),
        "cs(host)" => Some("cs-host"),
        "sc(status)" => Some("sc-status"),
        _ => None,
    }
}

/// Parse une ligne de données IIS / W3C en `(fields_lower, fields_raw)` selon
/// le schéma actif `#Fields:`. Le tiret `-` W3C est converti en chaîne vide
/// afin que les règles Sigma testant `null` / `""` fonctionnent correctement.
pub fn parse_w3c_row(
    line: &str,
    fields: &[String],
) -> Option<(HashMap<String, String>, HashMap<String, String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || fields.is_empty() {
        return None;
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < fields.len() {
        return None;
    }

    let mut lower_map = HashMap::with_capacity(fields.len() + 4);
    let mut raw_map = HashMap::with_capacity(fields.len() + 4);

    for (name, raw_val) in fields.iter().zip(tokens.iter()) {
        let key_lower = name.to_lowercase();
        let val = if *raw_val == "-" {
            String::new()
        } else {
            (*raw_val).to_string()
        };
        let val_lower = val.to_lowercase();

        if let Some(alias) = w3c_sigma_alias(&key_lower) {
            lower_map.insert(alias.to_string(), val_lower.clone());
            raw_map.insert(alias.to_string(), val.clone());
        }
        lower_map.insert(key_lower.clone(), val_lower);
        raw_map.insert(key_lower, val);
    }

    Some((lower_map, raw_map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flattens_evtx_system_and_event_data() {
        let sample = json!({
            "Event": {
                "System": {
                    "Provider_attributes": { "Name": "Microsoft-Windows-Security-Auditing" },
                    "EventID": 4624,
                    "Channel": "Security",
                    "Computer": "PC02.example.corp",
                    "TimeCreated_attributes": { "SystemTime": "2019-02-15T10:00:00Z" }
                },
                "EventData": {
                    "LogonType": 10,
                    "IpAddress": "127.0.0.1",
                    "TargetUserName": "IEUser"
                }
            }
        });
        let flat = flatten_evtx_value(&sample);
        assert_eq!(flat.get("EventID").map(String::as_str), Some("4624"));
        assert_eq!(flat.get("Channel").map(String::as_str), Some("Security"));
        assert_eq!(flat.get("LogonType").map(String::as_str), Some("10"));
        assert_eq!(flat.get("IpAddress").map(String::as_str), Some("127.0.0.1"));
        assert_eq!(
            flat.get("Provider_Name").map(String::as_str),
            Some("Microsoft-Windows-Security-Auditing")
        );
    }

    #[test]
    fn flattens_named_data_array() {
        let sample = json!({
            "Event": {
                "System": { "EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational" },
                "EventData": {
                    "Data": [
                        { "#attributes": { "Name": "Image" }, "#text": "C:\\Windows\\System32\\cmd.exe" },
                        { "#attributes": { "Name": "CommandLine" }, "#text": "cmd.exe /c whoami" }
                    ]
                }
            }
        });
        let flat = flatten_evtx_value(&sample);
        assert_eq!(
            flat.get("Image").map(String::as_str),
            Some("C:\\Windows\\System32\\cmd.exe")
        );
        assert_eq!(
            flat.get("CommandLine").map(String::as_str),
            Some("cmd.exe /c whoami")
        );
    }

    #[test]
    fn parses_iis_w3c_fields_and_aliases() {
        let header = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
        let fields = parse_w3c_fields_line(header).expect("fields parsed");
        let row = "2019-09-03 10:13:36 10.0.2.15 GET /erp/conn.aspx proxy&port=3389&ip=127.0.0.1 80 - 10.0.2.17 - - 200 0 0 7";
        let (lower, raw) = parse_w3c_row(row, &fields).expect("row parsed");
        assert_eq!(lower.get("cs-method").map(String::as_str), Some("get"));
        assert_eq!(raw.get("cs-uri-stem").map(String::as_str), Some("/erp/conn.aspx"));
        assert_eq!(
            lower.get("cs-uri-query").map(String::as_str),
            Some("proxy&port=3389&ip=127.0.0.1")
        );
        assert_eq!(lower.get("cs-user-agent").map(String::as_str), Some(""));
        assert_eq!(lower.get("cs-referer").map(String::as_str), Some(""));
        assert_eq!(lower.get("sc-status").map(String::as_str), Some("200"));
        assert_eq!(lower.get("c-ip").map(String::as_str), Some("10.0.2.17"));
    }

    #[test]
    fn detects_iis_w3c_header() {
        let lines = vec![
            "#Software: Microsoft Internet Information Services 10.0",
            "#Version: 1.0",
            "#Fields: date time s-ip cs-method cs-uri-stem",
        ];
        assert!(is_iis_w3c_log(&lines));
    }
}
