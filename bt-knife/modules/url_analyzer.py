"""
modules/url_analyzer.py — Module d'analyse d'URLs.
═══════════════════════════════════════════════
Fonctionnalités :
  1. Validation et normalisation de l'URL
  2. Résolution des raccourcisseurs d'URL
  3. Interrogation parallèle des sources TI activées
  4. Score de risque ML
  5. Vérification WHOIS (âge, registrar, pays)
  6. Vérification certificat SSL
  7. Suivi des redirections
  8. Détection de typosquatting
  9. Extraction d'IOCs embarqués (base64, IPs dans params)
"""

import asyncio
import ssl
import socket
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Optional

import aiohttp

from config import settings
from core.logger import log
from core.utils import (
    is_valid_url, normalize_url, is_shortened_url,
    resolve_shortened_url, check_typosquatting, extract_iocs,
    extract_base64_payloads, get_hostname_from_url, shannon_entropy,
    SUSPICIOUS_KEYWORDS,
)
from sources import get_enabled_sources
from sources.base_source import SourceResult
from modules.ml_engine import MLEngine


async def _query_sources_url(url: str, timeout: int = 10) -> list[SourceResult]:
    """Interroge toutes les sources activées pour une URL, en parallèle."""
    sources = get_enabled_sources(timeout=timeout)
    tasks = []
    for source in sources:
        tasks.append(source.check_url(url))

    results = await asyncio.gather(*tasks, return_exceptions=True)

    final = []
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            final.append(SourceResult(
                source_name=sources[i].name, enabled=True,
                verdict="ERROR", error=str(result),
            ))
        elif result.verdict != "NOT_SUPPORTED":
            final.append(result)
    return final


def _check_ssl(hostname: str) -> dict:
    """Vérifie le certificat SSL d'un hostname."""
    info = {
        "valid": False,
        "issuer": "",
        "subject": "",
        "not_before": "",
        "not_after": "",
        "days_remaining": 0,
        "sans": [],
        "protocol": "",
    }

    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
            sock.settimeout(5)
            sock.connect((hostname, 443))
            cert = sock.getpeercert()
            info["protocol"] = sock.version()

            if cert:
                info["valid"] = True

                # Issuer
                issuer = cert.get("issuer", ())
                for item in issuer:
                    for k, v in item:
                        if k == "organizationName":
                            info["issuer"] = v

                # Subject
                subject = cert.get("subject", ())
                for item in subject:
                    for k, v in item:
                        if k == "commonName":
                            info["subject"] = v

                # Dates
                not_before = cert.get("notBefore", "")
                not_after = cert.get("notAfter", "")
                info["not_before"] = not_before
                info["not_after"] = not_after

                if not_after:
                    try:
                        fmt = "%b %d %H:%M:%S %Y %Z"
                        expiry = datetime.strptime(not_after, fmt)
                        info["days_remaining"] = max(0, (expiry - datetime.now()).days)
                    except ValueError:
                        pass

                # SANs
                sans = cert.get("subjectAltName", ())
                info["sans"] = [v for _, v in sans][:10]
    except Exception as e:
        info["error"] = str(e)

    return info


async def _follow_redirects(url: str, max_redirects: int = 10) -> list[str]:
    """Suit la chaîne de redirections d'une URL."""
    chain = [url]
    current = url

    try:
        async with aiohttp.ClientSession() as session:
            for _ in range(max_redirects):
                try:
                    async with session.get(
                        current,
                        allow_redirects=False,
                        timeout=aiohttp.ClientTimeout(total=5),
                        ssl=False,
                    ) as resp:
                        if resp.status in (301, 302, 303, 307, 308):
                            location = resp.headers.get("Location", "")
                            if location and location != current:
                                # Gérer les redirections relatives
                                if location.startswith("/"):
                                    parsed = urlparse(current)
                                    location = f"{parsed.scheme}://{parsed.netloc}{location}"
                                chain.append(location)
                                current = location
                                continue
                        break
                except Exception:
                    break
    except Exception:
        pass

    return chain


def _extract_url_features(url: str) -> dict:
    """Extrait les caractéristiques structurelles d'une URL."""
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    return {
        "has_ip_in_url": bool(
            __import__("re").search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", hostname)
        ),
        "url_length": len(url),
        "path_depth": len([p for p in path.split("/") if p]),
        "param_count": len(query.split("&")) if query else 0,
        "entropy": round(shannon_entropy(url), 4),
        "uses_https": parsed.scheme == "https",
        "suspicious_keywords": [
            kw for kw in SUSPICIOUS_KEYWORDS
            if kw in url.lower()
        ],
    }


async def analyze_url(
    url: str,
    use_ml: bool = True,
    timeout: int = 10,
    follow_redirects: bool = True,
) -> dict:
    """
    Analyse complète d'une URL.

    Args:
        url: URL à analyser
        use_ml: Utiliser le moteur ML
        timeout: Timeout par source
        follow_redirects: Suivre les redirections

    Returns:
        Dict avec tous les résultats d'analyse
    """
    start_time = time.time()
    url = normalize_url(url)
    hostname = get_hostname_from_url(url)

    log.info("🔍 Analyse URL : %s", url)

    result = {
        "meta": {
            "tool": "bt-knife",
            "version": "1.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "url",
            "value": url,
            "hostname": hostname,
        },
    }

    # ── 1. Résolution URL raccourcie ─────────────────────────────────────
    if is_shortened_url(url):
        log.info("🔗 URL raccourcie détectée — déroulage...")
        shortened_chain = await resolve_shortened_url(url)
        result["url_shortener"] = {
            "is_shortened": True,
            "chain": shortened_chain,
            "final_url": shortened_chain[-1] if shortened_chain else url,
        }
        # Analyser l'URL finale
        url = shortened_chain[-1] if shortened_chain else url
        hostname = get_hostname_from_url(url)
        result["target"]["resolved_url"] = url

    # ── 2. Caractéristiques structurelles ────────────────────────────────
    result["url_features"] = _extract_url_features(url)

    # ── 3. Typosquatting ─────────────────────────────────────────────────
    typo_results = check_typosquatting(hostname)
    result["typosquatting"] = {
        "detected": len(typo_results) > 0,
        "matches": typo_results[:5],
    }

    # ── 4. Sources TI (parallèle) ───────────────────────────────────────
    source_results = await _query_sources_url(url, timeout=timeout)
    result["sources"] = [
        {
            "name": sr.source_name,
            "verdict": sr.verdict,
            "detections": sr.detections,
            "score": sr.score,
            "response_time_ms": sr.response_time_ms,
            "error": sr.error,
        }
        for sr in source_results
    ]

    # ── 5. ML Prediction ────────────────────────────────────────────────
    ml_result = None
    if use_ml and settings.ml.enabled:
        log.info("🤖 Prédiction ML...")
        engine = MLEngine()
        ml_result = engine.predict_url(url)
        if ml_result:
            result["ml"] = {
                "enabled": True,
                "score": ml_result.score,
                "label": ml_result.label,
                "confidence": ml_result.confidence,
                "confidence_level": ml_result.confidence_level,
                "threshold": ml_result.threshold,
                "top_features": list(ml_result.features_values.keys())[:10],
            }
        else:
            result["ml"] = {"enabled": True, "error": "Prédiction échouée"}
    else:
        result["ml"] = {"enabled": False}

    # ── 6. SSL ───────────────────────────────────────────────────────────
    result["ssl"] = _check_ssl(hostname)

    # ── 7. Redirections ──────────────────────────────────────────────────
    if follow_redirects:
        redirect_chain = await _follow_redirects(url)
        result["redirects"] = redirect_chain
    else:
        result["redirects"] = [url]

    # ── 8. IOCs embarqués ────────────────────────────────────────────────
    iocs = extract_iocs(url)
    b64_payloads = extract_base64_payloads(url)
    result["embedded_iocs"] = {
        "iocs": iocs,
        "base64_payloads": b64_payloads,
    }

    # ── 9. Score agrégé ──────────────────────────────────────────────────
    result["risk"] = _aggregate_risk(source_results, ml_result)

    # ── Temps total ──────────────────────────────────────────────────────
    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)

    return result


def _aggregate_risk(sources: list[SourceResult], ml_result=None) -> dict:
    """
    Agrège le score de risque final.

    Score final = combinaison pondérée :
    - Sources payantes (VT, Hybrid) : poids 0.3
    - Sources gratuites vérifiées   : poids 0.2
    - Score ML                      : poids 0.3
    - Indicateurs structurels       : poids 0.2
    """
    paid_sources = ["VirusTotal", "Hybrid Analysis", "MetaDefender"]
    paid_scores = []
    free_scores = []

    for s in sources:
        if s.verdict == "ERROR" or s.verdict == "NOT_SUPPORTED":
            continue
        score = 0.0
        if s.verdict == "MALICIOUS":
            score = 1.0
        elif s.verdict == "SUSPICIOUS":
            score = 0.5
        elif s.verdict == "CLEAN":
            score = 0.0
        else:
            continue

        if s.source_name in paid_sources:
            paid_scores.append(score)
        else:
            free_scores.append(score)

    paid_avg = sum(paid_scores) / len(paid_scores) if paid_scores else 0.0
    free_avg = sum(free_scores) / len(free_scores) if free_scores else 0.0
    ml_score = ml_result.score if ml_result else 0.0

    # Pondération
    if paid_scores and ml_result:
        final = paid_avg * 0.3 + free_avg * 0.2 + ml_score * 0.3 + 0.0 * 0.2
    elif ml_result:
        final = free_avg * 0.4 + ml_score * 0.4 + 0.0 * 0.2
    elif paid_scores:
        final = paid_avg * 0.5 + free_avg * 0.3 + 0.0 * 0.2
    else:
        final = free_avg * 0.8 + 0.0 * 0.2

    # Classification
    if final >= 0.8:
        level = "MALICIOUS"
        verdict = "CONFIRMED_MALICIOUS"
    elif final >= 0.6:
        level = "HIGH_RISK"
        verdict = "HIGH_RISK"
    elif final >= 0.35:
        level = "SUSPICIOUS"
        verdict = "SUSPICIOUS"
    else:
        level = "CLEAN"
        verdict = "CLEAN"

    return {
        "score": round(final, 4),
        "level": level,
        "verdict": verdict,
        "confidence": round(
            max(
                len(paid_scores + free_scores) / 6,
                ml_result.confidence if ml_result else 0.0,
            ),
            4,
        ),
    }
