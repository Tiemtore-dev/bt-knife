#!/usr/bin/env python3
"""
Prediction_URL.py — Prédiction d'URL malveillante (Phishing / Malware)
═══════════════════════════════════════════════════════════════════════
Pipeline :
  1. Threat Intelligence (VirusTotal, Google Safe Browsing, PhishTank, URLhaus)
  2. Feature Collection (DNS, TLS, WHOIS/RDAP, URL lexical, GeoIP)
  3. Prédiction ML via le modèle LightGBM calibré
  4. Verdict consolidé TI + ML

Usage :
  python Prediction_URL.py --url "https://example.com"
  python Prediction_URL.py --file urls.txt
  python Prediction_URL.py --url "https://x.com" --no-ti
  python Prediction_URL.py --url "https://x.com" --output results.json

Dépendances :
  pip install dnspython python-whois requests joblib pandas numpy lightgbm
"""

import argparse
import json
import math
import os
import re
import socket
import ssl
import struct
import sys
import time
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd

warnings.filterwarnings("ignore")

# ══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

# ── Chemins modèle ────────────────────────────────────────────────────────────
SCRIPT_DIR          = Path(__file__).resolve().parent
MODEL_DIR           = SCRIPT_DIR / "model_output" / "saved_models"
MODEL_PATH          = os.getenv("MODEL_PATH", str(MODEL_DIR / "best_model_pipeline.pkl"))
META_PATH           = os.getenv("META_PATH",  str(MODEL_DIR / "best_model_meta.json"))
OUTPUT_FILE         = "predictions.json"

# ── Clés API (variables d'environnement uniquement — jamais en dur) ──────────
VIRUSTOTAL_API_KEY  = os.getenv("VT_API_KEY", "")
GOOGLE_SB_API_KEY   = os.getenv("GSB_API_KEY", "")
URLHAUS_API_KEY     = os.getenv("URLHAUS_API_KEY", "")

# ── Seuils et timeouts ────────────────────────────────────────────────────────
VT_MALICIOUS_MIN    = 2       # nb moteurs VT pour lever l'alerte
REQUEST_TIMEOUT     = 10      # secondes (API HTTP)
DNS_TIMEOUT         = 5       # secondes (requêtes DNS)
TLS_TIMEOUT         = 5       # secondes (handshake TLS)
WHOIS_TIMEOUT       = 10      # secondes (requêtes WHOIS)

# ══════════════════════════════════════════════════════════════════════════════
# CHARGEMENT DU MODÈLE ET MÉTADONNÉES
# ══════════════════════════════════════════════════════════════════════════════

def load_model_and_meta() -> dict:
    """
    Charge le pipeline calibré et les métadonnées (seuil, features).
    Le seuil est lu depuis best_model_meta.json (F1-optimal du training).
    """
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Modèle introuvable : {MODEL_PATH}")
    if not os.path.exists(META_PATH):
        raise FileNotFoundError(f"Métadonnées introuvables : {META_PATH}")


    # --- HACK pour contourner les erreurs de version Scikit-Learn ---
    try:
        import sklearn.compose._column_transformer
        if not hasattr(sklearn.compose._column_transformer, '_RemainderColsList'):
            class _RemainderColsList(list):
                pass
            sklearn.compose._column_transformer._RemainderColsList = _RemainderColsList
    except Exception:
        pass

    try:
        import sklearn.impute._base
        if not hasattr(sklearn.impute._base.SimpleImputer, '_fill_dtype'):
            # Attribut supprimé dans sklearn >= 1.3, ajout d'un placeholder compatible
            sklearn.impute._base.SimpleImputer._fill_dtype = np.float64
    except Exception:
        pass

    pipeline = joblib.load(MODEL_PATH)

    with open(META_PATH, "r", encoding="utf-8") as f:
        meta = json.load(f)

    threshold    = meta.get("threshold", 0.5)
    feature_names = meta.get("feature_names", [])
    num_features  = meta.get("num_features", [])
    cat_features  = meta.get("cat_features", [])
    bin_features  = meta.get("bin_features", [])

    print(f"  ✅ Modèle chargé : {meta.get('model_name', 'LightGBM')}")
    print(f"     Features     : {len(feature_names)}"
          f" ({len(num_features)} num + {len(cat_features)} cat + {len(bin_features)} bin)")
    print(f"     Seuil        : {threshold:.4f} (F1-optimal)")
    print(f"     Entraîné le  : {meta.get('trained_at', 'N/A')}")

    return {
        "pipeline":      pipeline,
        "threshold":     threshold,
        "feature_names": feature_names,
        "num_features":  num_features,
        "cat_features":  cat_features,
        "bin_features":  bin_features,
        "meta":          meta,
    }


# ══════════════════════════════════════════════════════════════════════════════
# ÉTAPE 1 — THREAT INTELLIGENCE (APIs externes)
# ══════════════════════════════════════════════════════════════════════════════

def check_virustotal(url: str) -> dict:
    """Soumet l'URL à VirusTotal v3 et retourne le rapport."""
    result = {"source": "VirusTotal", "checked": False, "flagged": False,
              "detail": "", "engines_malicious": 0, "engines_suspicious": 0,
              "engines_total": 0}
    if not VIRUSTOTAL_API_KEY:
        result["detail"] = "Clé API non configurée (VT_API_KEY)"
        return result
    try:
        headers = {"x-apikey": VIRUSTOTAL_API_KEY,
                   "Content-Type": "application/x-www-form-urlencoded"}
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers, data=f"url={url}", timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            result["detail"] = f"Erreur soumission : HTTP {resp.status_code}"
            return result

        analysis_id = resp.json().get("data", {}).get("id", "")
        if not analysis_id:
            result["detail"] = "Pas d'ID d'analyse retourné"
            return result

        time.sleep(2)
        resp2 = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY}, timeout=REQUEST_TIMEOUT,
        )
        if resp2.status_code != 200:
            result["detail"] = f"Erreur rapport : HTTP {resp2.status_code}"
            return result

        stats = resp2.json().get("data", {}).get("attributes", {}).get("stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values())
        result.update({
            "checked": True,
            "flagged": malicious >= VT_MALICIOUS_MIN,
            "engines_malicious": malicious,
            "engines_suspicious": suspicious,
            "engines_total": total,
            "detail": f"{malicious} malveillants, {suspicious} suspects / {total}",
        })
    except Exception as e:
        result["detail"] = f"Exception : {e}"
    return result


def check_google_safe_browsing(url: str) -> dict:
    """Interroge l'API Google Safe Browsing v4."""
    result = {"source": "Google Safe Browsing", "checked": False,
              "flagged": False, "detail": "", "threat_types": []}
    if not GOOGLE_SB_API_KEY:
        result["detail"] = "Clé API non configurée (GSB_API_KEY)"
        return result
    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SB_API_KEY}"
        payload = {
            "client": {"clientId": "url-predictor", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING",
                                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        resp = requests.post(endpoint, json=payload, timeout=REQUEST_TIMEOUT)
        if resp.status_code != 200:
            result["detail"] = f"HTTP {resp.status_code}"
            return result

        matches = resp.json().get("matches", [])
        threat_types = list({m.get("threatType", "") for m in matches})
        result.update({
            "checked": True,
            "flagged": len(matches) > 0,
            "threat_types": threat_types,
            "detail": ", ".join(threat_types) if threat_types else "Aucune menace",
        })
    except Exception as e:
        result["detail"] = f"Exception : {e}"
    return result


def check_phishtank(url: str) -> dict:
    """Interroge PhishTank (API publique)."""
    result = {"source": "PhishTank", "checked": False, "flagged": False, "detail": ""}
    try:
        resp = requests.post(
            "https://checkurl.phishtank.com/checkurl/",
            data={"url": url, "format": "json", "app_key": ""},
            headers={"User-Agent": "phishtank/url-predictor"},
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code != 200:
            result["detail"] = f"HTTP {resp.status_code}"
            return result
        data = resp.json().get("results", {})
        in_db    = data.get("in_database", False)
        verified = data.get("verified", False)
        flagged  = in_db and verified
        result.update({
            "checked": True, "flagged": flagged,
            "detail": "Phishing vérifié" if flagged
                      else ("Dans la base, non vérifié" if in_db else "Absente"),
        })
    except Exception as e:
        result["detail"] = f"Exception : {e}"
    return result


def check_urlhaus(url: str) -> dict:
    """Interroge URLhaus (abuse.ch) — nécessite Auth-Key."""
    result = {"source": "URLhaus", "checked": False, "flagged": False,
              "detail": "", "tags": [], "threat": ""}
    if not URLHAUS_API_KEY:
        result["detail"] = "Clé API non configurée (URLHAUS_API_KEY)"
        return result
    try:
        resp = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "User-Agent": "URLhaus-Client/2.0",
                     "Auth-Key": URLHAUS_API_KEY},
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code == 401:
            result["detail"] = "Clé API invalide (HTTP 401)"
            return result
        if resp.status_code != 200:
            result["detail"] = f"HTTP {resp.status_code}"
            return result
        data = resp.json()
        flagged = data.get("query_status", "") == "is_listed"
        result.update({
            "checked": True, "flagged": flagged,
            "threat": data.get("threat", ""),
            "tags": data.get("tags") or [],
            "detail": data.get("threat", "") if flagged else data.get("query_status", ""),
        })
    except Exception as e:
        result["detail"] = f"Exception : {e}"
    return result


def run_threat_intelligence(url: str) -> dict:
    """Lance les 4 checks TI en parallèle et consolide le verdict."""
    print("\n🔍 Vérification Threat Intelligence...")
    checks = {}

    # Exécution parallèle des 4 APIs
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {
            executor.submit(check_virustotal, url): "virustotal",
            executor.submit(check_google_safe_browsing, url): "google_safe_browsing",
            executor.submit(check_phishtank, url): "phishtank",
            executor.submit(check_urlhaus, url): "urlhaus",
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                checks[name] = future.result()
            except Exception as e:
                checks[name] = {"source": name, "checked": False,
                                "flagged": False, "detail": f"Erreur : {e}"}

    # Affichage
    for name in ["virustotal", "google_safe_browsing", "phishtank", "urlhaus"]:
        check = checks.get(name, {})
        icon = "✓" if check.get("checked") else "⚠"
        flag = " 🔴" if check.get("flagged") else ""
        detail = check.get("detail", "")
        print(f"   {icon} {check.get('source', name)}{flag} — {detail}")

    sources_flagged = [k for k, v in checks.items() if v.get("flagged")]
    return {
        "checks": checks,
        "sources_flagged": sources_flagged,
        "ti_verdict": "MALVEILLANT" if sources_flagged else "PROPRE",
        "ti_confirmed": len(sources_flagged) > 0,
    }


# ══════════════════════════════════════════════════════════════════════════════
# ÉTAPE 2 — FEATURE COLLECTION
# Collecte les 25 features exactement comme le pipeline d'entraînement
# ══════════════════════════════════════════════════════════════════════════════

# ── 2a. DNS ───────────────────────────────────────────────────────────────────

def _collect_dns_features(hostname: str) -> dict:
    """
    Collecte les features DNS : ttl_A, ttl_MX, nb_A_records, nb_ips,
    has_AAAA, has_MX, dns_had_no_ips, nb_nameservers.
    Utilise dnspython pour des requêtes DNS précises.
    """
    features = {
        "ttl_A": 0, "ttl_MX": 0,
        "nb_A_records": 0, "nb_ips": 0,
        "has_AAAA": 0, "has_MX": 0,
        "dns_had_no_ips": 1,
        "nb_nameservers": 0,
    }

    if not hostname:
        return features

    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = DNS_TIMEOUT
        resolver.timeout  = DNS_TIMEOUT
    except ImportError:
        # Fallback sans dnspython : résolution basique
        try:
            ips = socket.getaddrinfo(hostname, None, socket.AF_INET)
            features["nb_A_records"] = len(set(r[4][0] for r in ips))
            features["nb_ips"] = features["nb_A_records"]
            features["dns_had_no_ips"] = 0 if features["nb_ips"] > 0 else 1
        except Exception:
            pass
        return features

    # ── A records ──
    try:
        ans_a = resolver.resolve(hostname, "A")
        a_ips = [r.address for r in ans_a]
        features["nb_A_records"] = len(a_ips)
        features["nb_ips"] = len(set(a_ips))
        features["ttl_A"] = int(ans_a.rrset.ttl) if ans_a.rrset else 0
        features["dns_had_no_ips"] = 0
    except Exception:
        pass

    # ── AAAA records ──
    try:
        ans_aaaa = resolver.resolve(hostname, "AAAA")
        if ans_aaaa:
            features["has_AAAA"] = 1
            features["dns_had_no_ips"] = 0
            features["nb_ips"] += len(set(r.address for r in ans_aaaa))
    except Exception:
        pass

    # ── MX records ──
    try:
        ans_mx = resolver.resolve(hostname, "MX")
        if ans_mx:
            features["has_MX"] = 1
            features["ttl_MX"] = int(ans_mx.rrset.ttl) if ans_mx.rrset else 0
    except Exception:
        pass

    # ── NS records ──
    try:
        ans_ns = resolver.resolve(hostname, "NS")
        features["nb_nameservers"] = len(list(ans_ns))
    except Exception:
        pass

    return features


# ── 2b. TLS / HTTP ────────────────────────────────────────────────────────────

def _collect_tls_features(hostname: str) -> dict:
    """
    Collecte les features TLS : tls_cert_count, cert_valid_len_days.
    Vérifie aussi is_alive via une connexion HTTP(S).
    """
    features = {
        "tls_cert_count": 0,
        "cert_valid_len_days": 0,
        "is_alive": 0,
    }

    if not hostname:
        return features

    # ── TLS certificate ──
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
            sock.settimeout(TLS_TIMEOUT)
            sock.connect((hostname, 443))
            cert = sock.getpeercert()

            if cert:
                features["tls_cert_count"] = 1
                features["is_alive"] = 1

                # Validité du certificat
                not_before_str = cert.get("notBefore", "")
                not_after_str  = cert.get("notAfter", "")
                if not_before_str and not_after_str:
                    try:
                        fmt = "%b %d %H:%M:%S %Y %Z"
                        not_before = datetime.strptime(not_before_str, fmt)
                        not_after  = datetime.strptime(not_after_str, fmt)
                        features["cert_valid_len_days"] = max(0, (not_after - not_before).days)
                    except ValueError:
                        pass
    except Exception:
        # Si TLS échoue, tenter HTTP pour is_alive
        try:
            import requests as req
            resp = req.head(f"http://{hostname}", timeout=TLS_TIMEOUT,
                           allow_redirects=True)
            features["is_alive"] = 1 if resp.status_code < 500 else 0
        except Exception:
            pass

    return features


# Regex pour détecter les adresses IP (utilisé par WHOIS et URL lexical)
IP_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# ── 2c. WHOIS / RDAP ─────────────────────────────────────────────────────────

def _collect_whois_features(hostname: str) -> dict:
    """
    Collecte les features WHOIS via RDAP (HTTPS, port 443) :
    domain_age_days, domain_remaining_days, nb_rdap_status, nb_nameservers.
    
    Utilise l'API RDAP en priorité (contourne les pare-feux bloquant le port 43).
    Fallback sur la commande système `whois` si RDAP échoue.
    """
    features = {
        "domain_age_days": 0,
        "domain_remaining_days": 0,
        "nb_rdap_status": 0,
        "nb_nameservers": 0,  # Récupéré aussi via RDAP
    }

    if not hostname:
        return features

    # Vérifier si c'est une IP (pas de WHOIS domaine pour les IPs)
    if IP_PATTERN.match(hostname):
        return features

    # Extraire le domaine de base (ex: sub.example.com → example.com)
    parts = hostname.split(".")
    if len(parts) >= 2:
        domain = ".".join(parts[-2:])
    else:
        domain = hostname

    now = datetime.now()
    rdap_success = False

    # ── Méthode 1 : RDAP API (HTTPS 443 — traverse tous les pare-feux) ──
    try:
        import requests as req
        from dateutil import parser as dateutil_parser

        resp = req.get(
            f"https://rdap.org/domain/{domain}",
            timeout=8,
            allow_redirects=True,
            headers={"Accept": "application/rdap+json, application/json"}
        )

        if resp.status_code == 200:
            data = resp.json()

            # — Dates —
            events_parsed = 0
            for event in data.get("events", []):
                action = event.get("eventAction", "").lower()
                date_str = event.get("eventDate", "")
                if not date_str:
                    continue
                try:
                    d = dateutil_parser.parse(date_str).replace(tzinfo=None)
                    if action == "registration":
                        features["domain_age_days"] = max(0, (now - d).days)
                        events_parsed += 1
                    elif action == "expiration":
                        features["domain_remaining_days"] = max(0, (d - now).days)
                        events_parsed += 1
                except Exception:
                    pass

            # — Statuts RDAP —
            statuses = data.get("status", [])
            if statuses:
                features["nb_rdap_status"] = len(statuses)

            # — Nameservers (bonus RDAP) —
            ns_entries = data.get("nameservers", [])
            if ns_entries:
                features["nb_nameservers"] = len(ns_entries)

            rdap_success = True
        else:
            print(f"     ⚠ RDAP HTTP {resp.status_code} pour {domain}")
    except Exception as e:
        print(f"     ⚠ RDAP échoué pour {domain} ({type(e).__name__}: {e})")

    # ── Méthode 2 : Fallback commande système whois (Port 43) ──
    if not rdap_success:
        try:
            import subprocess
            result = subprocess.run(
                ["whois", domain], capture_output=True, text=True, timeout=5
            )
            output = result.stdout

            def _extract_date(pattern, text):
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    try:
                        from dateutil import parser as dateutil_parser
                        d = dateutil_parser.parse(match.group(1).strip())
                        return d.replace(tzinfo=None)
                    except Exception:
                        pass
                return None

            creation = _extract_date(
                r"(?:Creation Date|Created|Registration Time):\s*(.+)", output
            )
            if creation:
                features["domain_age_days"] = max(0, (now - creation).days)

            expiration = _extract_date(
                r"(?:Registry Expiry Date|Expiration Date|Expiry|Expiration Time):\s*(.+)", output
            )
            if expiration:
                features["domain_remaining_days"] = max(0, (expiration - now).days)

            statuses = re.findall(r"Domain Status:\s*(.+)", output, re.IGNORECASE)
            if statuses:
                features["nb_rdap_status"] = len(set(s.split()[0] for s in statuses))

        except Exception as e:
            print(f"     ⚠ Échec WHOIS système pour {domain} ({e})")

    return features


# ── 2d. Réseau / GeoIP ───────────────────────────────────────────────────────

def _collect_network_features(hostname: str) -> dict:
    """
    Collecte average_rtt (via TCP SYN timing), primary_prefix_len,
    et primary_country_code via API GeoIP.
    """
    features = {
        "average_rtt": 0.0,
        "primary_prefix_len": 24,  # Convention dataset : /24 par défaut
        "primary_country_code": "inconnu",
    }

    if not hostname:
        return features

    # ── Résolution IP ──
    try:
        ip = socket.gethostbyname(hostname)
    except Exception:
        return features

    # ── RTT via TCP connect timing ──
    try:
        rtt_samples = []
        for _ in range(3):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            start = time.time()
            try:
                sock.connect((ip, 80))
                rtt_ms = (time.time() - start) * 1000
                rtt_samples.append(rtt_ms)
            except Exception:
                pass
            finally:
                sock.close()
        if rtt_samples:
            features["average_rtt"] = round(sum(rtt_samples) / len(rtt_samples), 2)
    except Exception:
        pass

    # ── primary_country_code (GeoIP) ──
    # Méthode 1 : Lookup LOCAL via GeoLite2-Country.mmdb (instantané)
    try:
        from geoip_local import lookup_ip as _local_lookup
        _, cc = _local_lookup(ip)
        if cc:
            features["primary_country_code"] = cc.lower()
            return features
    except ImportError:
        pass

    # Méthode 2 : API fallback (si MMDB indisponible)
    try:
        import requests as req
        resp = req.get(f"https://freeipapi.com/api/json/{ip}", timeout=3)
        if resp.status_code == 200:
            cc = resp.json().get("countryCode", "")
            if cc:
                features["primary_country_code"] = cc.lower()
    except Exception:
        pass

    return features


# ── 2e. URL Lexical ───────────────────────────────────────────────────────────


def _shannon_entropy(s: str) -> float:
    """Entropie de Shannon en bits."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _collect_url_features(url: str, hostname: str) -> dict:
    """
    Collecte les features lexicales de l'URL :
    url_length, domain_length, count_unique_chars, url_entropy,
    count_dots, count_slashes, num_subdomains, tld.
    """
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hn = parsed.hostname or hostname or ""

    # TLD
    parts = hn.split(".")
    tld = parts[-1] if len(parts) >= 2 else "inconnu"

    # Sous-domaines
    if IP_PATTERN.match(hn):
        num_subdomains = 0
    else:
        num_subdomains = max(0, len(parts) - 2)

    return {
        "url_length":        len(url),
        "domain_length":     len(hn),
        "count_unique_chars": len(set(url.lower())),
        "url_entropy":       round(_shannon_entropy(url), 6),
        "count_dots":        url.count("."),
        "count_slashes":     url.count("/"),
        "num_subdomains":    num_subdomains,
        "tld":               tld.lower(),
    }


# ── Collecteur principal ──────────────────────────────────────────────────────

def _normalize_url(url: str) -> str:
    """Supprime le préfixe http:// ou https:// pour l'extraction de features."""
    if not isinstance(url, str) or not url.strip():
        return ""
    return re.sub(r"^https?://", "", url.strip(), flags=re.IGNORECASE)

def collect_all_features(url: str) -> dict:
    """
    Collecte les 25 features nécessaires au modèle, en parallèle.
    Le préfixe http/https est retiré de l'URL pour correspondre à l'entraînement,
    tandis que les infos (hostname, etc.) sont calculées sur la base de la forme normale.
    """
    url_normalized = _normalize_url(url)
    
    # Pour récupérer le hostname correctement, urlparse a besoin du scheme
    parsed = urlparse("http://" + url_normalized if "://" not in url_normalized else url_normalized)
    hostname = parsed.hostname or ""

    print("\n📊 Collecte des features...")

    # Paralléliser DNS, TLS, WHOIS, Network
    results = {}
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = {
            executor.submit(_collect_dns_features, hostname):     "dns",
            executor.submit(_collect_tls_features, hostname):     "tls",
            executor.submit(_collect_whois_features, hostname):   "whois",
            executor.submit(_collect_network_features, hostname): "network",
        }
        for future in as_completed(futures):
            name = futures[future]
            try:
                results[name] = future.result()
                print(f"   ✓ {name.upper()}")
            except Exception as e:
                results[name] = {}
                print(f"   ⚠ {name.upper()} : {e}")

    # Features URL (pas besoin de réseau, instantané)
    # L'URL utilisée pour l'extraction lexicale est la version NORMALISÉE (sans http://)
    url_feats = _collect_url_features(url_normalized, hostname)
    print(f"   ✓ URL LEXICAL")

    # Fusionner tous les features
    # L'ordre est important : WHOIS/RDAP écrase nb_nameservers du DNS si celui-ci a échoué
    all_features = {}
    all_features.update(results.get("dns", {}))
    all_features.update(results.get("tls", {}))
    
    # WHOIS/RDAP : fusionner intelligemment nb_nameservers
    whois_data = results.get("whois", {})
    rdap_ns = whois_data.pop("nb_nameservers", 0)
    all_features.update(whois_data)
    # Si DNS n'a pas trouvé de NS mais RDAP oui, utiliser la valeur RDAP
    if all_features.get("nb_nameservers", 0) == 0 and rdap_ns > 0:
        all_features["nb_nameservers"] = rdap_ns
    
    all_features.update(results.get("network", {}))
    all_features.update(url_feats)

    return all_features


# ══════════════════════════════════════════════════════════════════════════════
# ÉTAPE 3 — PRÉDICTION ML
# ══════════════════════════════════════════════════════════════════════════════

def run_ml_prediction(url: str, bundle: dict) -> dict:
    """
    Collecte les features, les aligne sur le modèle, et retourne
    la probabilité et le verdict ML.
    """
    pipeline      = bundle["pipeline"]
    threshold     = bundle["threshold"]
    feature_names = bundle["feature_names"]
    cat_features  = bundle["cat_features"]

    # Collecte des 25 features
    raw = collect_all_features(url)
    if not raw:
        return {"error": "Feature collection échouée", "score": None}

    # Aligner sur les colonnes du modèle
    row = {}
    for f in feature_names:
        val = raw.get(f, 0)
        # Catégorielles : convertir en string lowercase
        if f in cat_features:
            val = str(val).strip().lower() if val else "inconnu"
            if val in ("nan", "none", "null", "", "0", "-"):
                val = "inconnu"
        row[f] = val

    X = pd.DataFrame([row], columns=feature_names)

    # Prédiction avec le pipeline calibré
    try:
        proba = pipeline.predict_proba(X)[0]
    except Exception as e:
        print(f"   ⚠ Erreur prédiction : {e}")
        return {
            "error": f"Erreur prédiction : {e}",
            "score": None,
            "features_collected": {k: round(v, 4) if isinstance(v, float) else v
                                   for k, v in raw.items()},
        }

    score     = float(proba[1])
    predicted = int(score >= threshold)
    confidence = score if predicted == 1 else (1 - score)

    # Niveau qualitatif
    if confidence >= 0.90:
        confidence_level = "TRÈS ÉLEVÉE"
    elif confidence >= 0.75:
        confidence_level = "ÉLEVÉE"
    elif confidence >= 0.60:
        confidence_level = "MODÉRÉE"
    else:
        confidence_level = "FAIBLE"

    return {
        "score_malveillant": round(score, 4),
        "score_benin":       round(float(proba[0]), 4),
        "predicted_label":   predicted,
        "predicted_class":   "MALVEILLANT" if predicted == 1 else "BÉNIN",
        "threshold_used":    round(threshold, 4),
        "confidence":        round(confidence, 4),
        "confidence_level":  confidence_level,
        "features_collected": {k: round(v, 4) if isinstance(v, float) else v
                               for k, v in raw.items()},
    }


# ══════════════════════════════════════════════════════════════════════════════
# VERDICT FINAL CONSOLIDÉ
# ══════════════════════════════════════════════════════════════════════════════

def consolidate_verdict(ti: dict, ml: dict) -> dict:
    """
    Logique de décision :
      1. TI confirme malveillant → MALVEILLANT (priorité absolue)
      2. ML prédit malveillant avec confiance ≥ MODÉRÉE → MALVEILLANT
      3. TI propre ET ML bénin → BÉNIN
      4. Sinon → SUSPECT
    """
    ti_confirmed = ti.get("ti_confirmed", False)
    ml_malicious = ml.get("predicted_label", 0) == 1
    ml_conf      = ml.get("confidence", 0)

    if ti_confirmed:
        verdict = "MALVEILLANT"
        reason  = f"Détecté par : {', '.join(ti['sources_flagged'])}"
    elif ml_malicious and ml_conf >= 0.60:
        verdict = "MALVEILLANT"
        reason  = (f"Modèle ML — score {ml['score_malveillant']:.2%}"
                   f" (confiance {ml['confidence_level']})")
    elif not ti_confirmed and not ml_malicious:
        verdict = "BÉNIN"
        reason  = (f"Aucune source TI ne signale l'URL,"
                   f" ML bénin à {ml.get('score_benin', 0):.2%}")
    else:
        verdict = "SUSPECT"
        reason  = (f"ML score {ml.get('score_malveillant', 0):.2%}"
                   f" (confiance {ml.get('confidence_level', 'N/A')})")

    return {"verdict": verdict, "reason": reason}


# ══════════════════════════════════════════════════════════════════════════════
# PIPELINE COMPLET POUR UNE URL
# ══════════════════════════════════════════════════════════════════════════════

def predict_url(url: str, bundle: dict, skip_ti: bool = False) -> dict:
    """Pipeline complet : TI → Features → ML → Verdict."""
    url = url.strip()
    print(f"\n{'═' * 65}")
    print(f"  🌐 URL : {url}")
    print(f"{'═' * 65}")

    result = {"url": url, "timestamp": datetime.now(timezone.utc).isoformat()}

    # ── Étape 1 : Threat Intelligence ─────────────────────────────────────
    if skip_ti:
        ti = {"checks": {}, "sources_flagged": [],
              "ti_verdict": "N/A", "ti_confirmed": False}
        print("\n  ⏭  TI ignorée (--no-ti)")
    else:
        ti = run_threat_intelligence(url)
        icon = "🔴" if ti["ti_confirmed"] else "🟢"
        print(f"\n  TI Verdict : {icon} {ti['ti_verdict']}")

    result["threat_intelligence"] = ti

    # ── Étape 2+3 : Features + ML ─────────────────────────────────────────
    print("\n🤖 Prédiction ML...")
    ml = run_ml_prediction(url, bundle)
    if "error" not in ml:
        icon = "🔴" if ml["predicted_label"] == 1 else "🟢"
        print(f"\n   Score malveillant : {ml['score_malveillant']:.4f}"
              f"  (seuil={ml['threshold_used']:.4f})")
        print(f"   Classe prédite    : {icon} {ml['predicted_class']}")
        print(f"   Confiance         : {ml['confidence']:.4f}"
              f" ({ml['confidence_level']})")
    else:
        print(f"   ⚠ {ml['error']}")

    result["ml_prediction"] = ml

    # ── Étape 4 : Verdict consolidé ───────────────────────────────────────
    verdict = consolidate_verdict(ti, ml)
    icons = {"MALVEILLANT": "🔴", "SUSPECT": "🟡", "BÉNIN": "🟢"}
    print(f"\n{'─' * 65}")
    print(f"  VERDICT FINAL : {icons.get(verdict['verdict'], '⚪')}"
          f"  {verdict['verdict']}")
    print(f"  Raison        : {verdict['reason']}")
    print(f"{'─' * 65}")

    result["verdict"] = verdict
    return result


# ══════════════════════════════════════════════════════════════════════════════
# SAUVEGARDE JSON
# ══════════════════════════════════════════════════════════════════════════════

def save_results(results: list, output_path: str):
    """Ajoute les résultats au fichier JSON existant (append mode)."""
    existing = []
    if os.path.exists(output_path):
        try:
            with open(output_path, "r", encoding="utf-8") as f:
                existing = json.load(f)
        except (json.JSONDecodeError, IOError):
            existing = []

    all_results = existing + results
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2, default=str)
    print(f"\n💾 Résultats → {output_path} ({len(all_results)} entrées)")


# ══════════════════════════════════════════════════════════════════════════════
# POINT D'ENTRÉE
# ══════════════════════════════════════════════════════════════════════════════

def parse_args():
    parser = argparse.ArgumentParser(
        description="Prédiction d'URL malveillante — TI + ML (WHOIS/DNS/TLS)"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url",  type=str, help="URL unique à analyser")
    group.add_argument("--file", type=str, help="Fichier texte (une URL par ligne)")

    parser.add_argument("--model",  type=str, default=MODEL_PATH,
                        help=f"Pipeline calibré (défaut : {MODEL_PATH})")
    parser.add_argument("--meta",   type=str, default=META_PATH,
                        help=f"Métadonnées JSON (défaut : {META_PATH})")
    parser.add_argument("--output", type=str, default=OUTPUT_FILE,
                        help=f"Fichier JSON de sortie (défaut : {OUTPUT_FILE})")
    parser.add_argument("--no-ti",  action="store_true",
                        help="Désactiver les vérifications TI (mode hors-ligne)")
    return parser.parse_args()


def main():
    args = parse_args()

    # Mise à jour des chemins si spécifiés
    global MODEL_PATH, META_PATH
    MODEL_PATH = args.model
    META_PATH  = args.meta

    print("═" * 65)
    print("  🛡️  PRÉDICTION URL — Phishing / Malware Detection")
    print("═" * 65)

    # Chargement du modèle
    bundle = load_model_and_meta()

    # Collecte des URLs
    if args.url:
        urls = [args.url]
    else:
        with open(args.file, "r", encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip()]
        print(f"\n📋 {len(urls)} URLs chargées depuis {args.file}")

    # Traitement
    results = []
    for i, url in enumerate(urls, 1):
        if len(urls) > 1:
            print(f"\n[{i}/{len(urls)}]", end="")
        res = predict_url(url, bundle, skip_ti=args.no_ti)
        results.append(res)

    # Sauvegarde
    save_results(results, args.output)

    # Résumé batch
    if len(results) > 1:
        verdicts = [r["verdict"]["verdict"] for r in results]
        print(f"\n{'═' * 65}")
        print("📊 RÉSUMÉ DU BATCH")
        print(f"   Total analysé   : {len(results)}")
        print(f"   🔴 Malveillants : {verdicts.count('MALVEILLANT')}")
        print(f"   🟡 Suspects     : {verdicts.count('SUSPECT')}")
        print(f"   🟢 Bénins       : {verdicts.count('BÉNIN')}")
        print(f"{'═' * 65}")


if __name__ == "__main__":
    # Import requests ici pour éviter l'erreur si non installé en mode --help
    try:
        import requests
    except ImportError:
        print("⚠ 'requests' non installé — pip install requests")
        sys.exit(1)
    main()
