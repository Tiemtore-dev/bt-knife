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
        max_iocs: Nombre max d'IOCs a analyser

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
            "tool": "bt-knife",
            "version": "1.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "log",
            "value": filepath,
            "size_bytes": path.stat().st_size,
        },
    }

    # Extraction d'IOCs via le moteur Rust (mmap + regex compile)
    try:
        parsed = log_analyzer_rs.parse_log_file(filepath, max_iocs)
    except Exception as e:
        return {"error": f"Impossible de lire le fichier : {e}"}

    result["log_stats"] = parsed.get("log_stats", {})
    result["extracted_iocs"] = parsed.get("extracted_iocs", {})

    # Si extraction uniquement, retourner ici
    if extract_only:
        result["analysis"] = {"skipped": True, "reason": "--extract-iocs mode"}
        result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
        return result

    # Analyse des IOCs extraits (appels API - reste en Python)
    log.info("Analyse des IOCs extraits...")

    analysis_results = {"ips": [], "urls": [], "domains": []}
    iocs = result["extracted_iocs"]

    # Analyser les top IPs
    top_ips_data = iocs.get("ips", {}).get("top", [])
    top_ips = [d["value"] for d in top_ips_data[:min(max_iocs, 10)] if is_valid_ip(d["value"])]
    ip_occurrences = {d["value"]: d["occurrences"] for d in top_ips_data}

    if top_ips:
        from modules.ip_analyzer import analyze_ip
        ip_tasks = [analyze_ip(ip, timeout=timeout) for ip in top_ips]
        ip_results = await asyncio.gather(*ip_tasks, return_exceptions=True)
        for i, res in enumerate(ip_results):
            if isinstance(res, Exception):
                analysis_results["ips"].append({"ip": top_ips[i], "error": str(res)})
            else:
                analysis_results["ips"].append({
                    "ip": top_ips[i],
                    "occurrences": ip_occurrences.get(top_ips[i], 0),
                    "risk": res.get("risk", {}),
                })

    # Analyser les top domaines
    top_domains_data = iocs.get("domains", {}).get("top", [])
    valid_domains = [d["value"] for d in top_domains_data[:min(max_iocs, 10)] if is_valid_domain(d["value"])]
    domain_occurrences = {d["value"]: d["occurrences"] for d in top_domains_data}

    if valid_domains:
        from modules.domain_analyzer import analyze_domain
        domain_tasks = [analyze_domain(d, timeout=timeout) for d in valid_domains]
        domain_results = await asyncio.gather(*domain_tasks, return_exceptions=True)
        for i, res in enumerate(domain_results):
            if isinstance(res, Exception):
                analysis_results["domains"].append({"domain": valid_domains[i], "error": str(res)})
            else:
                analysis_results["domains"].append({
                    "domain": valid_domains[i],
                    "occurrences": domain_occurrences.get(valid_domains[i], 0),
                    "risk": res.get("risk", {}),
                })

    result["analysis"] = analysis_results

    # Resume des menaces
    threats = []
    for ip_res in analysis_results.get("ips", []):
        risk = ip_res.get("risk", {})
        if risk.get("level") in ("MALICIOUS", "HIGH_RISK"):
            threats.append({
                "type": "ip",
                "value": ip_res["ip"],
                "level": risk["level"],
                "occurrences": ip_res.get("occurrences", 0),
            })

    for d_res in analysis_results.get("domains", []):
        risk = d_res.get("risk", {})
        if risk.get("level") in ("MALICIOUS", "HIGH_RISK"):
            threats.append({
                "type": "domain",
                "value": d_res["domain"],
                "level": risk["level"],
                "occurrences": d_res.get("occurrences", 0),
            })

    result["threats_summary"] = {
        "total_threats": len(threats),
        "threats": threats,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
