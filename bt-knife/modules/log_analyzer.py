"""
modules/log_analyzer.py - Module d'analyse de logs.
Extraction d'IOCs via le moteur Rust (log_analyzer_rs) avec mmap.
Analyse des IOCs extraits via les modules Python (appels API).
"""

import asyncio
import time
from datetime import datetime, timezone
from pathlib import Path

from core.logger import log
from core.utils import is_valid_ip, is_valid_domain

import log_analyzer_rs


def _summarize_entity_sources(res: dict) -> dict:
    """Extrait les sources ayant signalé l'IOC ainsi qu'un résumé compact."""
    raw_sources = res.get("sources", []) or []
    sources_compact = []
    flagged_sources = []
    clean_count = 0
    unknown_count = 0
    error_count = 0

    for src in raw_sources:
        name = str(src.get("name", ""))
        verdict = str(src.get("verdict", "UNKNOWN")).upper()
        detections = src.get("detections")
        score = src.get("score")
        error = src.get("error")

        compact = {
            "name": name,
            "verdict": verdict,
            "detections": detections,
            "score": score,
            "error": error,
        }
        sources_compact.append(compact)

        if verdict in ("MALICIOUS", "SUSPICIOUS"):
            flagged_sources.append({
                "name": name,
                "verdict": verdict,
                "detections": detections,
                "score": score,
            })
        elif verdict == "CLEAN":
            clean_count += 1
        elif verdict == "ERROR":
            error_count += 1
        else:
            unknown_count += 1

    # Ajouter DNSBL et Tor s'ils ont signalé l'IP
    dnsbl_listings = (res.get("dnsbl") or {}).get("listings") or []
    for bl in dnsbl_listings:
        bl_name = bl.get("blacklist") or bl.get("server") or "DNSBL"
        flagged_sources.append({
            "name": f"DNSBL ({bl_name})",
            "verdict": "SUSPICIOUS",
            "detections": bl.get("server") or "listé",
            "score": 0.3,
        })

    if (res.get("detections") or {}).get("is_tor_exit"):
        flagged_sources.append({
            "name": "Tor Exit Node",
            "verdict": "SUSPICIOUS",
            "detections": "dnsel.torproject.org",
            "score": 0.5,
        })

    return {
        "flagged_sources": flagged_sources,
        "sources": sources_compact,
        "sources_summary": {
            "checked": clean_count + sum(1 for s in sources_compact if s["verdict"] in ("MALICIOUS", "SUSPICIOUS")),
            "flagged": len(flagged_sources),
            "clean": clean_count,
            "unknown": unknown_count,
            "error": error_count,
        },
    }


async def analyze_log(
    filepath: str,
    extract_only: bool = False,
    timeout: int = 10,
    max_iocs: int = 50,
) -> dict:
    """
    Analyse un fichier de log pour extraire et analyser les IOCs.

    Args:
        filepath: Chemin vers le fichier de log
        extract_only: Si True, extraction uniquement (pas d'analyse)
        timeout: Timeout par source
        max_iocs: Nombre max d'IOCs a enrichir via TI

    Returns:
        Dict avec IOCs extraits et resultats d'analyse
    """
    start_time = time.time()
    path = Path(filepath)

    if not path.exists():
        return {"error": f"Fichier introuvable : {filepath}"}

    log.info("Analyse de log : %s", filepath)

    result = {
        "meta": {
            "tool": "donzark",
            "version": "2.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "log",
            "value": filepath,
            "size_bytes": path.stat().st_size,
        },
    }

    # Extraction d'IOCs via le moteur Rust (mmap + regex compile)
    # On extrait toutes les occurrences (plafond large) pour tout afficher dans l'UI.
    try:
        parsed = log_analyzer_rs.parse_log_file(filepath, max(max_iocs, 10_000))
    except Exception as e:
        return {"error": f"Impossible de lire le fichier : {e}"}

    result["log_stats"] = parsed.get("log_stats", {})
    result["extracted_iocs"] = parsed.get("extracted_iocs", {})

    # Si extraction uniquement, retourner ici
    if extract_only:
        result["analysis"] = {"skipped": True, "reason": "--extract-iocs mode"}
        result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
        return result

    # Analyse des IOCs extraits (concurrence bornée pour préserver les APIs)
    log.info("Analyse des IOCs extraits...")

    analysis_results = {"ips": [], "urls": [], "domains": []}
    iocs = result["extracted_iocs"]
    sem = asyncio.Semaphore(5)

    # Analyser toutes les IPs dans la limite demandée (plus de plafond codé en dur à 10)
    top_ips_data = iocs.get("ips", {}).get("top", [])
    top_ips = [d["value"] for d in top_ips_data[:max_iocs] if is_valid_ip(d["value"])]
    ip_occurrences = {d["value"]: d["occurrences"] for d in top_ips_data}

    if top_ips:
        from modules.ip_analyzer import analyze_ip

        async def _check_one_ip(ip_val: str):
            async with sem:
                return await analyze_ip(ip_val, timeout=timeout)

        ip_results = await asyncio.gather(*[_check_one_ip(ip) for ip in top_ips], return_exceptions=True)
        for i, res in enumerate(ip_results):
            if isinstance(res, Exception):
                analysis_results["ips"].append({
                    "ip": top_ips[i],
                    "occurrences": ip_occurrences.get(top_ips[i], 0),
                    "error": str(res),
                })
            elif "error" in res:
                analysis_results["ips"].append({
                    "ip": top_ips[i],
                    "occurrences": ip_occurrences.get(top_ips[i], 0),
                    "error": res["error"],
                })
            else:
                src_info = _summarize_entity_sources(res)
                analysis_results["ips"].append({
                    "ip": top_ips[i],
                    "occurrences": ip_occurrences.get(top_ips[i], 0),
                    "risk": res.get("risk", {}),
                    **src_info,
                })

    # Analyser tous les domaines dans la limite demandée (plus de plafond codé en dur à 10)
    top_domains_data = iocs.get("domains", {}).get("top", [])
    valid_domains = [d["value"] for d in top_domains_data[:max_iocs] if is_valid_domain(d["value"])]
    domain_occurrences = {d["value"]: d["occurrences"] for d in top_domains_data}

    if valid_domains:
        from modules.domain_analyzer import analyze_domain

        async def _check_one_domain(dom_val: str):
            async with sem:
                return await analyze_domain(dom_val, timeout=timeout)

        domain_results = await asyncio.gather(*[_check_one_domain(d) for d in valid_domains], return_exceptions=True)
        for i, res in enumerate(domain_results):
            if isinstance(res, Exception):
                analysis_results["domains"].append({
                    "domain": valid_domains[i],
                    "occurrences": domain_occurrences.get(valid_domains[i], 0),
                    "error": str(res),
                })
            elif "error" in res:
                analysis_results["domains"].append({
                    "domain": valid_domains[i],
                    "occurrences": domain_occurrences.get(valid_domains[i], 0),
                    "error": res["error"],
                })
            else:
                src_info = _summarize_entity_sources(res)
                analysis_results["domains"].append({
                    "domain": valid_domains[i],
                    "occurrences": domain_occurrences.get(valid_domains[i], 0),
                    "risk": res.get("risk", {}),
                    **src_info,
                })

    result["analysis"] = analysis_results

    # Resume des menaces
    threats = []
    for ip_res in analysis_results.get("ips", []):
        risk = ip_res.get("risk", {})
        if risk.get("level") in ("MALICIOUS", "HIGH_RISK", "SUSPICIOUS"):
            threats.append({
                "type": "ip",
                "value": ip_res["ip"],
                "level": risk["level"],
                "occurrences": ip_res.get("occurrences", 0),
                "flagged_sources": [s["name"] for s in ip_res.get("flagged_sources", [])],
            })

    for d_res in analysis_results.get("domains", []):
        risk = d_res.get("risk", {})
        if risk.get("level") in ("MALICIOUS", "HIGH_RISK", "SUSPICIOUS"):
            threats.append({
                "type": "domain",
                "value": d_res["domain"],
                "level": risk["level"],
                "occurrences": d_res.get("occurrences", 0),
                "flagged_sources": [s["name"] for s in d_res.get("flagged_sources", [])],
            })

    result["threats_summary"] = {
        "total_threats": len(threats),
        "threats": threats,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
