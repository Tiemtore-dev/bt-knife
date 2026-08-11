"""
modules/log_analyzer.py — Module d'analyse de logs.
══════════════════════════════════════════════════
Extrait les IOCs (IPs, domaines, URLs, hashes) d'un fichier de log
et les analyse via les modules correspondants.
Supporte nginx, Apache, syslog et formats génériques.
"""

import asyncio
import re
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from core.logger import log
from core.utils import extract_iocs, is_valid_ip, is_valid_domain, is_valid_url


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
        max_iocs: Nombre max d'IOCs à analyser

    Returns:
        Dict avec IOCs extraits et résultats d'analyse
    """
    start_time = time.time()
    path = Path(filepath)

    if not path.exists():
        return {"error": f"Fichier introuvable : {filepath}"}

    log.info("📋 Analyse de log : %s", filepath)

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

    # ── Lire et extraire les IOCs ────────────────────────────────────────
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        return {"error": f"Impossible de lire le fichier : {e}"}

    lines = content.splitlines()
    result["log_stats"] = {
        "total_lines": len(lines),
        "file_size": path.stat().st_size,
    }

    # Extraire les IOCs
    all_iocs = extract_iocs(content)

    # Dédupliquer et compter les occurrences
    ip_counter = Counter(all_iocs.get("ipv4", []))
    url_counter = Counter(all_iocs.get("url", []))
    domain_counter = Counter(all_iocs.get("domain", []))
    hash_md5 = list(set(all_iocs.get("md5", [])))
    hash_sha256 = list(set(all_iocs.get("sha256", [])))

    # Filtrer les IPs valides
    valid_ips = [ip for ip in ip_counter.keys() if is_valid_ip(ip)]

    result["extracted_iocs"] = {
        "ips": {
            "count": len(valid_ips),
            "top": [{"value": ip, "occurrences": ip_counter[ip]}
                    for ip in sorted(valid_ips, key=lambda x: ip_counter[x], reverse=True)[:max_iocs]],
        },
        "urls": {
            "count": len(url_counter),
            "top": [{"value": url, "occurrences": url_counter[url]}
                    for url in sorted(url_counter, key=url_counter.get, reverse=True)[:max_iocs]],
        },
        "domains": {
            "count": len(domain_counter),
            "top": [{"value": d, "occurrences": domain_counter[d]}
                    for d in sorted(domain_counter, key=domain_counter.get, reverse=True)[:max_iocs]],
        },
        "hashes": {
            "md5": hash_md5[:max_iocs],
            "sha256": hash_sha256[:max_iocs],
        },
    }

    # ── Si extraction uniquement, retourner ici ──────────────────────────
    if extract_only:
        result["analysis"] = {"skipped": True, "reason": "--extract-iocs mode"}
        result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
        return result

    # ── Analyse des IOCs extraits ────────────────────────────────────────
    log.info("🔍 Analyse des IOCs extraits...")

    analysis_results = {"ips": [], "urls": [], "domains": []}

    # Analyser les top IPs
    top_ips = valid_ips[:min(max_iocs, 10)]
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
                    "occurrences": ip_counter[top_ips[i]],
                    "risk": res.get("risk", {}),
                })

    # Analyser les top domaines
    top_domains = list(domain_counter.keys())[:min(max_iocs, 10)]
    valid_domains = [d for d in top_domains if is_valid_domain(d)]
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
                    "occurrences": domain_counter[valid_domains[i]],
                    "risk": res.get("risk", {}),
                })

    result["analysis"] = analysis_results

    # ── Résumé des menaces ───────────────────────────────────────────────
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
