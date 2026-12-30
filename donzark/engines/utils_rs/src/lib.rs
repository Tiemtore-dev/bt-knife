//! utils_rs — Utilitaires haute performance pour Donzark (ex bt-knife).
//!
//! Fonctions CPU-bound migrées depuis core/utils.py :
//! - Extraction d'IOCs (regex compilé)
//! - Hachage de fichiers (MD5, SHA1, SHA256, SHA512)
//! - Entropie de Shannon
//! - Validation / normalisation d'entrées
//! - Détection de typosquatting (Levenshtein)
//! - Extraction de payloads base64

use pyo3::prelude::*;
use pyo3::types::PyDict;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

// ════════════════════════════════════════════════════════════════════════════
// Constantes
// ════════════════════════════════════════════════════════════════════════════

const VERSION: &str = "2.0.0";

const MAX_IOC_INPUT_SIZE: usize = 10 * 1024 * 1024; // 10 MB
const MAX_IOCS_PER_TYPE: usize = 10_000;

static URL_SHORTENERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
        "bl.ink", "lnkd.in", "youtu.be", "amzn.to", "rb.gy",
    ]
    .into_iter()
    .collect()
});

static LEGITIMATE_DOMAINS: &[&str] = &[
    "google.com", "facebook.com", "amazon.com", "apple.com", "microsoft.com",
    "paypal.com", "netflix.com", "instagram.com", "twitter.com", "linkedin.com",
    "yahoo.com", "dropbox.com", "github.com", "stackoverflow.com", "reddit.com",
    "whatsapp.com", "telegram.org", "zoom.us", "slack.com", "discord.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "outlook.com", "hotmail.com", "gmail.com", "icloud.com",
];

static SUSPICIOUS_KEYWORDS: &[&str] = &[
    "login", "verify", "update", "secure", "account", "confirm",
    "password", "signin", "banking", "wallet", "suspend", "alert",
    "urgent", "restore", "unlock", "authenticate", "validate",
    "paypal", "ebay", "amazon", "apple", "microsoft",
];

// ════════════════════════════════════════════════════════════════════════════
// Regex compilés pour l'extraction d'IOCs
// ════════════════════════════════════════════════════════════════════════════

struct IocPatterns {
    ipv4: Regex,
    domain: Regex,
    url: Regex,
    email: Regex,
    md5: Regex,
    sha1: Regex,
    sha256: Regex,
    registry_key: Regex,
    file_path_windows: Regex,
    private_ip: Regex,
    base64: Regex,
}

static IOC_PATTERNS: LazyLock<IocPatterns> = LazyLock::new(|| IocPatterns {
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
    sha1: Regex::new(r"\b[a-fA-F0-9]{40}\b").unwrap(),
    sha256: Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap(),
    registry_key: Regex::new(r"\b(?:HKEY_[A-Z_]+\\[\w\\]+)\b").unwrap(),
    file_path_windows: Regex::new(
        r#"[A-Za-z]:\\(?:[^\\\s<>"'|?*]+\\)*[^\\\s<>"'|?*]+"#,
    )
    .unwrap(),
    private_ip: Regex::new(
        r"^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|255\.255\.255\.255)",
    )
    .unwrap(),
    base64: Regex::new(r"[A-Za-z0-9+/]{20,}={0,2}").unwrap(),
});

// Regex pour la validation IP (plus strict, match complet)
static IP_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{1,3}(\.\d{1,3}){3}$").unwrap());

// ════════════════════════════════════════════════════════════════════════════
// Extraction d'IOCs
// ════════════════════════════════════════════════════════════════════════════

/// Extrait tous les IOCs d'un texte avec protection ReDoS.
#[pyfunction]
#[pyo3(signature = (text, exclude_private_ips=true, max_input_size=None, max_per_type=None))]
fn extract_iocs(
    text: &str,
    exclude_private_ips: bool,
    max_input_size: Option<usize>,
    max_per_type: Option<usize>,
) -> HashMap<String, Vec<String>> {
    let max_input = max_input_size.unwrap_or(MAX_IOC_INPUT_SIZE);
    let max_per = max_per_type.unwrap_or(MAX_IOCS_PER_TYPE);

    // Protection ReDoS : tronquer les entrées trop volumineuses
    let text = if text.len() > max_input {
        &text[..max_input]
    } else {
        text
    };

    let patterns = &*IOC_PATTERNS;
    let mut iocs: HashMap<String, Vec<String>> = HashMap::new();

    // Macro pour éviter la répétition
    let mut extract_type = |name: &str, re: &Regex| {
        let mut seen = HashSet::new();
        let mut count = 0usize;
        for m in re.find_iter(text) {
            if count >= max_per {
                break;
            }
            let val = m.as_str().to_string();
            if seen.insert(val.clone()) {
                count += 1;
            }
        }
        let mut matches: Vec<String> = seen.into_iter().collect();

        // Filtrer les IPs privées pour le type ipv4
        if name == "ipv4" && exclude_private_ips {
            matches.retain(|ip| !patterns.private_ip.is_match(ip));
        }

        if !matches.is_empty() {
            matches.sort();
            iocs.insert(name.to_string(), matches);
        }
    };

    extract_type("ipv4", &patterns.ipv4);
    extract_type("domain", &patterns.domain);
    extract_type("url", &patterns.url);
    extract_type("email", &patterns.email);
    extract_type("md5", &patterns.md5);
    extract_type("sha1", &patterns.sha1);
    extract_type("sha256", &patterns.sha256);
    extract_type("registry_key", &patterns.registry_key);
    extract_type("file_path_windows", &patterns.file_path_windows);

    iocs
}

// ════════════════════════════════════════════════════════════════════════════
// Hachage
// ════════════════════════════════════════════════════════════════════════════

/// Calcule les hachages d'un fichier (MD5, SHA1, SHA256, SHA512).
#[pyfunction]
#[pyo3(signature = (filepath, algorithms=None))]
fn hash_file(filepath: &str, algorithms: Option<Vec<String>>) -> PyResult<HashMap<String, String>> {
    let algos = algorithms.unwrap_or_else(|| {
        vec![
            "md5".to_string(),
            "sha1".to_string(),
            "sha256".to_string(),
            "sha512".to_string(),
        ]
    });

    let path = Path::new(filepath);
    if !path.exists() {
        return Err(pyo3::exceptions::PyFileNotFoundError::new_err(format!(
            "Fichier introuvable : {}",
            filepath
        )));
    }

    let mut file = fs::File::open(path).map_err(|e| {
        pyo3::exceptions::PyIOError::new_err(format!("Erreur ouverture : {}", e))
    })?;

    // Initialiser les hashers demandés
    use md5::Md5;
    use sha1::Sha1;
    use sha2::{Digest, Sha256, Sha512};

    let mut md5_hasher: Option<Md5> = None;
    let mut sha1_hasher: Option<Sha1> = None;
    let mut sha256_hasher: Option<Sha256> = None;
    let mut sha512_hasher: Option<Sha512> = None;

    for algo in &algos {
        match algo.as_str() {
            "md5" => md5_hasher = Some(Md5::new()),
            "sha1" => sha1_hasher = Some(Sha1::new()),
            "sha256" => sha256_hasher = Some(Sha256::new()),
            "sha512" => sha512_hasher = Some(Sha512::new()),
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "Algorithme non supporté : {}",
                    algo
                )))
            }
        }
    }

    // Lire par blocs de 8 KB
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            pyo3::exceptions::PyIOError::new_err(format!("Erreur lecture : {}", e))
        })?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if let Some(ref mut h) = md5_hasher {
            Digest::update(h, chunk);
        }
        if let Some(ref mut h) = sha1_hasher {
            Digest::update(h, chunk);
        }
        if let Some(ref mut h) = sha256_hasher {
            Digest::update(h, chunk);
        }
        if let Some(ref mut h) = sha512_hasher {
            Digest::update(h, chunk);
        }
    }

    let mut result = HashMap::new();
    if let Some(h) = md5_hasher {
        result.insert("md5".to_string(), format!("{:x}", Digest::finalize(h)));
    }
    if let Some(h) = sha1_hasher {
        result.insert("sha1".to_string(), format!("{:x}", Digest::finalize(h)));
    }
    if let Some(h) = sha256_hasher {
        result.insert("sha256".to_string(), format!("{:x}", Digest::finalize(h)));
    }
    if let Some(h) = sha512_hasher {
        result.insert("sha512".to_string(), format!("{:x}", Digest::finalize(h)));
    }

    Ok(result)
}

/// Calcule le hash d'une chaîne de caractères.
#[pyfunction]
#[pyo3(signature = (data, algorithm="sha256"))]
fn hash_string(data: &str, algorithm: &str) -> PyResult<String> {
    use sha2::{Digest, Sha256, Sha512};

    let bytes = data.as_bytes();
    match algorithm {
        "md5" => {
            use md5::Md5;
            Ok(format!("{:x}", Md5::digest(bytes)))
        }
        "sha1" => {
            use sha1::Sha1;
            Ok(format!("{:x}", Sha1::digest(bytes)))
        }
        "sha256" => Ok(format!("{:x}", Sha256::digest(bytes))),
        "sha512" => Ok(format!("{:x}", Sha512::digest(bytes))),
        _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
            "Algorithme non supporté : {}",
            algorithm
        ))),
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Entropie de Shannon
// ════════════════════════════════════════════════════════════════════════════

/// Calcule l'entropie de Shannon en bits pour une chaîne de texte.
#[pyfunction]
fn shannon_entropy(data: &str) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in data.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }
    let n = data.chars().count() as f64;
    -freq
        .values()
        .map(|&f| {
            let p = f as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

/// Calcule l'entropie de Shannon pour des données binaires.
#[pyfunction]
fn byte_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f64;
    -freq
        .iter()
        .filter(|&&f| f > 0)
        .map(|&f| {
            let p = f as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

// ════════════════════════════════════════════════════════════════════════════
// Validation et normalisation
// ════════════════════════════════════════════════════════════════════════════

/// Valide une adresse IPv4.
#[pyfunction]
fn is_valid_ip(ip: &str) -> bool {
    if !IP_PATTERN.is_match(ip) {
        return false;
    }
    ip.split('.')
        .all(|part| part.parse::<u16>().map_or(false, |v| v <= 255))
}

/// Valide une URL.
#[pyfunction]
fn is_valid_url(url: &str) -> bool {
    if let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) {
        // Il faut un netloc (au moins un caractère avant / ou fin)
        !rest.is_empty() && !rest.starts_with('/')
    } else {
        false
    }
}

/// Valide un nom de domaine (vérification basique sans lib externe).
#[pyfunction]
fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    // Doit contenir au moins un point
    if !domain.contains('.') {
        return false;
    }
    // Chaque label : 1-63 chars, alphanumérique + tiret, pas de tiret en début/fin
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    // Le TLD ne doit pas être tout numérique
    if let Some(tld) = domain.rsplit('.').next() {
        if tld.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Détecte le type de hash (MD5, SHA1, SHA256, SHA512).
/// Retourne le type de hash ou None si invalide.
#[pyfunction]
fn is_valid_hash(h: &str) -> Option<String> {
    let h = h.trim().to_lowercase();
    if h.chars().all(|c| c.is_ascii_hexdigit()) {
        match h.len() {
            32 => Some("md5".to_string()),
            40 => Some("sha1".to_string()),
            64 => Some("sha256".to_string()),
            128 => Some("sha512".to_string()),
            _ => None,
        }
    } else {
        None
    }
}

/// Normalise une URL pour l'analyse.
#[pyfunction]
fn normalize_url(url: &str) -> String {
    let url = url.trim();
    let url = if !url.starts_with("http://") && !url.starts_with("https://") {
        format!("https://{}", url)
    } else {
        url.to_string()
    };
    // Supprimer le fragment
    if let Some(pos) = url.find('#') {
        url[..pos].to_string()
    } else {
        url
    }
}

/// Nettoie une entrée utilisateur (supprime les caractères de contrôle).
#[pyfunction]
fn sanitize_input(value: &str) -> String {
    static CONTROL_CHARS: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\x00-\x08\x0e-\x1f\x7f]").unwrap());
    CONTROL_CHARS.replace_all(value.trim(), "").to_string()
}

/// Détecte si une URL est un raccourcisseur connu.
#[pyfunction]
fn is_shortened_url(url: &str) -> bool {
    // Extraire le domaine depuis l'URL
    let url_lower = url.to_lowercase();
    let after_scheme = url_lower
        .strip_prefix("https://")
        .or_else(|| url_lower.strip_prefix("http://"))
        .unwrap_or(&url_lower);
    let domain = after_scheme.split('/').next().unwrap_or("");
    let domain = domain.strip_prefix("www.").unwrap_or(domain);
    URL_SHORTENERS.contains(domain)
}

// ════════════════════════════════════════════════════════════════════════════
// Extraction de payloads base64
// ════════════════════════════════════════════════════════════════════════════

/// Détecte et décode les payloads base64 dans un texte.
#[pyfunction]
fn extract_base64_payloads(py: Python, text: &str) -> PyResult<Vec<Py<PyDict>>> {
    use base64::Engine;
    let patterns = &*IOC_PATTERNS;
    let mut results = Vec::new();

    for m in patterns.base64.find_iter(text) {
        let encoded = m.as_str();
        if let Ok(decoded_bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) {
            let decoded = String::from_utf8_lossy(&decoded_bytes);
            // Vérifier que le décodage produit du texte lisible
            let has_alpha = decoded.chars().take(20).any(|c| c.is_alphabetic());
            if !decoded.is_empty() && has_alpha {
                let iocs = extract_iocs(&decoded, true, None, None);

                let dict = PyDict::new(py);
                let enc_display = if encoded.len() > 80 {
                    format!("{}...", &encoded[..80])
                } else {
                    encoded.to_string()
                };
                let dec_display = if decoded.len() > 200 {
                    format!("{}...", &decoded[..200])
                } else {
                    decoded.to_string()
                };
                dict.set_item("encoded", enc_display)?;
                dict.set_item("decoded", dec_display)?;
                dict.set_item("contains_iocs", !iocs.is_empty())?;
                dict.set_item("iocs", iocs)?;
                results.push(dict.into());
            }
        }
    }

    Ok(results)
}

// ════════════════════════════════════════════════════════════════════════════
// Typosquatting (distance de Levenshtein)
// ════════════════════════════════════════════════════════════════════════════

/// Calcule la distance de Levenshtein entre deux chaînes.
#[pyfunction]
fn levenshtein_distance(s1: &str, s2: &str) -> usize {
    let (s1, s2) = if s1.len() < s2.len() {
        (s2, s1)
    } else {
        (s1, s2)
    };

    if s2.is_empty() {
        return s1.len();
    }

    let s2_chars: Vec<char> = s2.chars().collect();
    let mut prev_row: Vec<usize> = (0..=s2_chars.len()).collect();

    for (i, c1) in s1.chars().enumerate() {
        let mut curr_row = vec![i + 1];
        for (j, &c2) in s2_chars.iter().enumerate() {
            let insertions = prev_row[j + 1] + 1;
            let deletions = curr_row[j] + 1;
            let substitutions = prev_row[j] + if c1 != c2 { 1 } else { 0 };
            curr_row.push(insertions.min(deletions).min(substitutions));
        }
        prev_row = curr_row;
    }

    prev_row[s2_chars.len()]
}

/// Compare un domaine avec les domaines légitimes pour détecter du typosquatting.
#[pyfunction]
#[pyo3(signature = (domain, threshold=3))]
fn check_typosquatting(py: Python, domain: &str, threshold: usize) -> PyResult<Vec<Py<PyDict>>> {
    let domain = domain.to_lowercase();
    let domain = domain.trim();
    let mut results: Vec<(String, usize)> = Vec::new();

    for &legit in LEGITIMATE_DOMAINS {
        let dist = levenshtein_distance(domain, legit);
        if dist > 0 && dist <= threshold {
            results.push((legit.to_string(), dist));
        }
    }

    results.sort_by_key(|r| r.1);

    let mut py_results = Vec::new();
    for (legit, dist) in results {
        let dict = PyDict::new(py);
        dict.set_item("legitimate_domain", legit)?;
        dict.set_item("distance", dist)?;
        dict.set_item("suspicious", true)?;
        py_results.push(dict.into());
    }

    Ok(py_results)
}

// ════════════════════════════════════════════════════════════════════════════
// Accès aux constantes depuis Python
// ════════════════════════════════════════════════════════════════════════════

/// Retourne la version de Donzark.
#[pyfunction]
fn get_version() -> &'static str {
    VERSION
}

/// Retourne la liste des mots-clés suspects.
#[pyfunction]
fn get_suspicious_keywords() -> Vec<&'static str> {
    SUSPICIOUS_KEYWORDS.to_vec()
}

/// Retourne la liste des domaines légitimes.
#[pyfunction]
fn get_legitimate_domains() -> Vec<&'static str> {
    LEGITIMATE_DOMAINS.to_vec()
}

/// Retourne la liste des raccourcisseurs d'URL.
#[pyfunction]
fn get_url_shorteners() -> Vec<String> {
    URL_SHORTENERS.iter().map(|s| s.to_string()).collect()
}

// ════════════════════════════════════════════════════════════════════════════
// Module PyO3
// ════════════════════════════════════════════════════════════════════════════

#[pymodule]
fn utils_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // Extraction d'IOCs
    m.add_function(wrap_pyfunction!(extract_iocs, m)?)?;

    // Hachage
    m.add_function(wrap_pyfunction!(hash_file, m)?)?;
    m.add_function(wrap_pyfunction!(hash_string, m)?)?;

    // Entropie
    m.add_function(wrap_pyfunction!(shannon_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(byte_entropy, m)?)?;

    // Validation / normalisation
    m.add_function(wrap_pyfunction!(is_valid_ip, m)?)?;
    m.add_function(wrap_pyfunction!(is_valid_url, m)?)?;
    m.add_function(wrap_pyfunction!(is_valid_domain, m)?)?;
    m.add_function(wrap_pyfunction!(is_valid_hash, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_url, m)?)?;
    m.add_function(wrap_pyfunction!(sanitize_input, m)?)?;
    m.add_function(wrap_pyfunction!(is_shortened_url, m)?)?;

    // Base64
    m.add_function(wrap_pyfunction!(extract_base64_payloads, m)?)?;

    // Typosquatting
    m.add_function(wrap_pyfunction!(levenshtein_distance, m)?)?;
    m.add_function(wrap_pyfunction!(check_typosquatting, m)?)?;

    // Constantes
    m.add_function(wrap_pyfunction!(get_version, m)?)?;
    m.add_function(wrap_pyfunction!(get_suspicious_keywords, m)?)?;
    m.add_function(wrap_pyfunction!(get_legitimate_domains, m)?)?;
    m.add_function(wrap_pyfunction!(get_url_shorteners, m)?)?;

    Ok(())
}
