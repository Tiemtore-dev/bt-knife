//! ioc_export_rs — Export IOCs en STIX 2.1, MISP et CSV pour bt-knife.
//!
//! Toute la logique de serialisation JSON/CSV est en Rust pour un export
//! rapide meme sur de gros resultats d'analyse.

use chrono::Utc;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

// ════════════════════════════════════════════════════════════════════════════
// Helpers
// ════════════════════════════════════════════════════════════════════════════

fn py_dict_to_value(obj: &Bound<'_, PyDict>) -> PyResult<Value> {
    let json_mod = obj.py().import("json")?;
    let json_str = json_mod
        .call_method1("dumps", (obj,))?
        .extract::<String>()?;
    serde_json::from_str(&json_str)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("JSON parse error: {}", e)))
}

// ════════════════════════════════════════════════════════════════════════════
// STIX 2.1 Export
// ════════════════════════════════════════════════════════════════════════════

#[pyfunction]
fn export_stix2(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let result_map: HashMap<String, Value> =
        serde_json::from_value(result).unwrap_or_default();

    let target = result_map
        .get("target")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let risk = result_map
        .get("risk")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let sources = result_map
        .get("sources")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let target_type = target
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("url");
    let target_value = target
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let now = Utc::now().to_rfc3339();
    let bundle_id = format!("bundle--{}", Uuid::new_v4());
    let identity_id = format!("identity--{}", Uuid::new_v4());

    let mut objects = Vec::new();

    // Identity
    objects.push(json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "bt-knife",
        "identity_class": "tool",
    }));

    // Observable
    let stix_type = match target_type {
        "url" => "url",
        "ip" => "ipv4-addr",
        "domain" => "domain-name",
        "file" | "hash" => "file",
        _ => "artifact",
    };
    let observable_id = format!("{}--{}", stix_type, Uuid::new_v4());
    let mut observable = json!({
        "type": stix_type,
        "spec_version": "2.1",
        "id": observable_id,
    });

    match target_type {
        "url" | "ip" | "domain" => {
            observable["value"] = json!(target_value);
        }
        "file" | "hash" => {
            if let Some(hashes) = result_map.get("hashes").and_then(|v| v.as_object()) {
                let mut stix_hashes = serde_json::Map::new();
                for (k, v) in hashes {
                    if ["md5", "sha1", "sha256", "sha512"].contains(&k.as_str()) {
                        let stix_key = k.to_uppercase().replace("SHA", "SHA-");
                        stix_hashes.insert(stix_key, v.clone());
                    }
                }
                observable["hashes"] = json!(stix_hashes);
            }
        }
        _ => {}
    }
    objects.push(observable);

    // Indicator
    let risk_level = risk
        .get("level")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let mut indicator_id = String::new();

    if ["MALICIOUS", "HIGH_RISK", "SUSPICIOUS"].contains(&risk_level) {
        indicator_id = format!("indicator--{}", Uuid::new_v4());
        let pattern = match target_type {
            "url" => format!("[url:value = '{}']", target_value),
            "ip" => format!("[ipv4-addr:value = '{}']", target_value),
            "domain" => format!("[domain-name:value = '{}']", target_value),
            "hash" => format!("[file:hashes.'SHA-256' = '{}']", target_value),
            _ => format!("[artifact:payload_bin = '{}']", target_value),
        };

        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": now,
            "modified": now,
            "name": format!("Malicious {}: {}", target_type, target_value),
            "description": format!("Detected by bt-knife. Risk level: {}. Score: {}", risk_level, risk_score),
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "created_by_ref": identity_id,
            "labels": [risk_level.to_lowercase()],
        }));

        // Relationship
        objects.push(json!({
            "type": "relationship",
            "spec_version": "2.1",
            "id": format!("relationship--{}", Uuid::new_v4()),
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": indicator_id,
            "target_ref": observable_id,
        }));
    }

    // Sightings from sources
    for source in &sources {
        let verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        if verdict == "MALICIOUS" || verdict == "SUSPICIOUS" {
            let sighting_of = if indicator_id.is_empty() {
                &observable_id
            } else {
                &indicator_id
            };
            let source_name = source.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");

            objects.push(json!({
                "type": "sighting",
                "spec_version": "2.1",
                "id": format!("sighting--{}", Uuid::new_v4()),
                "created": now,
                "modified": now,
                "first_seen": now,
                "sighting_of_ref": sighting_of,
                "where_sighted_refs": [identity_id],
                "summary": true,
                "description": format!("Detected by {}: {}", source_name, detections),
            }));
        }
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
// MISP Export
// ════════════════════════════════════════════════════════════════════════════

#[pyfunction]
fn export_misp(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let result_map: HashMap<String, Value> =
        serde_json::from_value(result).unwrap_or_default();

    let target = result_map
        .get("target")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let risk = result_map
        .get("risk")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let sources = result_map
        .get("sources")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let target_type = target.get("type").and_then(|v| v.as_str()).unwrap_or("url");
    let target_value = target.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let risk_level = risk.get("level").and_then(|v| v.as_str()).unwrap_or("CLEAN");
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let now = Utc::now().format("%Y-%m-%d").to_string();

    let misp_type = match target_type {
        "url" => "url",
        "ip" => "ip-dst",
        "domain" => "domain",
        "file" => "filename|sha256",
        "hash" => "sha256",
        _ => "text",
    };

    let misp_category = match target_type {
        "url" | "ip" | "domain" => "Network activity",
        "file" | "hash" => "Payload delivery",
        _ => "Other",
    };

    let threat_level = match risk_level {
        "MALICIOUS" => "1",
        "HIGH_RISK" => "2",
        "SUSPICIOUS" => "3",
        _ => "4",
    };

    let mut attributes = vec![json!({
        "type": misp_type,
        "category": misp_category,
        "value": target_value,
        "to_ids": true,
        "comment": format!("bt-knife risk score: {:.2}", risk_score),
    })];

    // IOCs additionnels
    if let Some(embedded) = result_map.get("embedded_iocs").and_then(|v| v.as_object()) {
        if let Some(iocs) = embedded.get("iocs").and_then(|v| v.as_object()) {
            if let Some(ips) = iocs.get("ipv4").and_then(|v| v.as_array()) {
                for ip in ips.iter().take(10) {
                    if let Some(ip_str) = ip.as_str() {
                        attributes.push(json!({
                            "type": "ip-dst",
                            "category": "Network activity",
                            "value": ip_str,
                            "to_ids": true,
                            "comment": "Extracted IOC",
                        }));
                    }
                }
            }
            if let Some(domains) = iocs.get("domain").and_then(|v| v.as_array()) {
                for domain in domains.iter().take(10) {
                    if let Some(d) = domain.as_str() {
                        attributes.push(json!({
                            "type": "domain",
                            "category": "Network activity",
                            "value": d,
                            "to_ids": true,
                            "comment": "Extracted IOC",
                        }));
                    }
                }
            }
        }
    }

    // Source detections
    for source in &sources {
        let verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        if verdict == "MALICIOUS" || verdict == "SUSPICIOUS" {
            let name = source.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
            let detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");
            attributes.push(json!({
                "type": "text",
                "category": "External analysis",
                "value": format!("{}: {}", name, detections),
                "to_ids": false,
                "comment": format!("Verdict: {}", verdict),
            }));
        }
    }

    let event = json!({
        "Event": {
            "uuid": Uuid::new_v4().to_string(),
            "info": format!("bt-knife analysis: {} {}", target_type, target_value),
            "date": now,
            "threat_level_id": threat_level,
            "analysis": "2",
            "published": false,
            "Attribute": attributes,
            "Tag": [
                {"name": format!("bt-knife:risk-level={}", risk_level)},
                {"name": format!("bt-knife:score={:.2}", risk_score)},
            ],
        }
    });

    serde_json::to_string_pretty(&event)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("Serialization error: {}", e)))
}

// ════════════════════════════════════════════════════════════════════════════
// CSV Export
// ════════════════════════════════════════════════════════════════════════════

#[pyfunction]
fn export_csv(analysis_result: &Bound<'_, PyDict>) -> PyResult<String> {
    let result = py_dict_to_value(analysis_result)?;
    let result_map: HashMap<String, Value> =
        serde_json::from_value(result).unwrap_or_default();

    let target = result_map
        .get("target")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let risk = result_map
        .get("risk")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let sources = result_map
        .get("sources")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let target_type = target.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let target_value = target.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let risk_level = risk.get("level").and_then(|v| v.as_str()).unwrap_or("");
    let risk_score = risk.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let risk_verdict = risk.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
    let scan_date = result_map
        .get("meta")
        .and_then(|v| v.as_object())
        .and_then(|m| m.get("scan_date"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let mut csv = String::from("type,value,verdict,score,source,detections,scan_date\n");

    // Main row
    csv.push_str(&format!(
        "{},{},{},{},{},{},{}\n",
        csv_escape(target_type),
        csv_escape(target_value),
        csv_escape(risk_level),
        risk_score,
        csv_escape("bt-knife (aggregate)"),
        csv_escape(risk_verdict),
        csv_escape(scan_date),
    ));

    // Source rows
    for source in &sources {
        let s_verdict = source.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
        let s_score = source.get("score").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let s_name = source.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let s_detections = source.get("detections").and_then(|v| v.as_str()).unwrap_or("");

        csv.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            csv_escape(target_type),
            csv_escape(target_value),
            csv_escape(s_verdict),
            s_score,
            csv_escape(s_name),
            csv_escape(s_detections),
            csv_escape(scan_date),
        ));
    }

    Ok(csv)
}

fn csv_escape(val: &str) -> String {
    if val.contains(',') || val.contains('"') || val.contains('\n') {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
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
