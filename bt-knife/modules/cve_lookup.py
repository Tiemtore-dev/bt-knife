"""
modules/cve_lookup.py — Module de recherche CVE.
══════════════════════════════════════════════════
Interroge les bases de données CVE pour obtenir les détails d'une vulnérabilité :
  - NVD (National Vulnerability Database) — NIST
  - CVE.circl.lu (CIRCL Luxembourg)
  - Calcul du score CVSS
  - Références et liens
"""

import asyncio
import re
import time
from datetime import datetime, timezone

import aiohttp

from core.logger import log
from core.utils import VERSION


async def _query_nvd(cve_id: str, timeout: int = 10) -> dict:
    """Interroge la NVD (NIST) pour un CVE."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=timeout)
        ) as session:
            async with session.get(url, ssl=False) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    vulns = data.get("vulnerabilities", [])
                    if vulns:
                        cve_data = vulns[0].get("cve", {})
                        # Extraire CVSS v3.1
                        metrics = cve_data.get("metrics", {})
                        cvss_v31 = metrics.get("cvssMetricV31", [{}])
                        cvss_v30 = metrics.get("cvssMetricV30", [{}])
                        cvss_v2 = metrics.get("cvssMetricV2", [{}])

                        cvss = None
                        if cvss_v31:
                            cvss = cvss_v31[0].get("cvssData", {})
                        elif cvss_v30:
                            cvss = cvss_v30[0].get("cvssData", {})

                        # Descriptions
                        descriptions = cve_data.get("descriptions", [])
                        desc_en = ""
                        for d in descriptions:
                            if d.get("lang") == "en":
                                desc_en = d.get("value", "")
                                break

                        # Références
                        references = [
                            {"url": r.get("url", ""), "source": r.get("source", "")}
                            for r in cve_data.get("references", [])[:10]
                        ]

                        # CWE
                        weaknesses = cve_data.get("weaknesses", [])
                        cwes = []
                        for w in weaknesses:
                            for wd in w.get("description", []):
                                if wd.get("lang") == "en":
                                    cwes.append(wd.get("value", ""))

                        # CPE
                        configs = cve_data.get("configurations", [])
                        affected_products = []
                        for config in configs[:5]:
                            for node in config.get("nodes", []):
                                for cpe in node.get("cpeMatch", [])[:10]:
                                    if cpe.get("vulnerable"):
                                        affected_products.append(cpe.get("criteria", ""))

                        return {
                            "source": "NVD",
                            "found": True,
                            "description": desc_en,
                            "published": cve_data.get("published", ""),
                            "modified": cve_data.get("lastModified", ""),
                            "cvss": {
                                "version": cvss.get("version", "") if cvss else None,
                                "score": cvss.get("baseScore", 0) if cvss else None,
                                "severity": cvss.get("baseSeverity", "") if cvss else None,
                                "vector": cvss.get("vectorString", "") if cvss else None,
                                "attack_vector": cvss.get("attackVector", "") if cvss else None,
                                "attack_complexity": cvss.get("attackComplexity", "") if cvss else None,
                                "privileges_required": cvss.get("privilegesRequired", "") if cvss else None,
                                "user_interaction": cvss.get("userInteraction", "") if cvss else None,
                            } if cvss else None,
                            "cwes": cwes,
                            "references": references,
                            "affected_products": affected_products[:15],
                        }
                    return {"source": "NVD", "found": False}
                elif resp.status == 403:
                    return {"source": "NVD", "found": False, "error": "Rate limited (NVD)"}
                else:
                    return {"source": "NVD", "found": False, "error": f"HTTP {resp.status}"}
    except Exception as e:
        return {"source": "NVD", "found": False, "error": str(e)}


async def _query_circl(cve_id: str, timeout: int = 10) -> dict:
    """Interroge CVE.circl.lu (CIRCL Luxembourg)."""
    url = f"https://cve.circl.lu/api/cve/{cve_id}"
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=timeout)
        ) as session:
            async with session.get(url, ssl=False) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    if data:
                        return {
                            "source": "CIRCL",
                            "found": True,
                            "summary": data.get("summary", ""),
                            "cvss": data.get("cvss", None),
                            "cvss_vector": data.get("access", {}),
                            "published": data.get("Published", ""),
                            "modified": data.get("Modified", ""),
                            "references": data.get("references", [])[:10],
                            "cwe": data.get("cwe", ""),
                            "vulnerable_product": data.get("vulnerable_product", [])[:10],
                        }
                return {"source": "CIRCL", "found": False}
    except Exception as e:
        return {"source": "CIRCL", "found": False, "error": str(e)}


async def _check_exploit_db(cve_id: str, timeout: int = 10) -> dict:
    """Vérifie si le CVE a des exploits connus (via cve.circl.lu)."""
    url = f"https://cve.circl.lu/api/search/{cve_id}"
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=timeout)
        ) as session:
            async with session.get(url, ssl=False) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    if data and isinstance(data, list) and len(data) > 0:
                        return {"has_exploit": True, "count": len(data)}
                return {"has_exploit": False, "count": 0}
    except Exception:
        return {"has_exploit": False, "count": 0}


async def analyze_cve(
    cve_id: str,
    timeout: int = 15,
) -> dict:
    """
    Recherche complète d'un CVE.

    Args:
        cve_id: Identifiant CVE (ex: CVE-2024-1234)
        timeout: Timeout par source

    Returns:
        Dict avec détails du CVE
    """
    start_time = time.time()

    # Validation format CVE
    cve_pattern = r"^CVE-\d{4}-\d{4,}$"
    if not re.match(cve_pattern, cve_id.upper()):
        return {"error": f"Format CVE invalide : {cve_id}. Attendu : CVE-YYYY-NNNNN"}

    cve_id = cve_id.upper()
    log.info("🔎 Recherche CVE : %s", cve_id)

    result = {
        "meta": {
            "tool": "bt-knife",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "cve",
            "value": cve_id,
        },
    }

    # Requêtes en parallèle
    nvd_result, circl_result, exploit_result = await asyncio.gather(
        _query_nvd(cve_id, timeout),
        _query_circl(cve_id, timeout),
        _check_exploit_db(cve_id, timeout),
        return_exceptions=True,
    )

    # Gérer les exceptions
    if isinstance(nvd_result, Exception):
        nvd_result = {"source": "NVD", "found": False, "error": str(nvd_result)}
    if isinstance(circl_result, Exception):
        circl_result = {"source": "CIRCL", "found": False, "error": str(circl_result)}
    if isinstance(exploit_result, Exception):
        exploit_result = {"has_exploit": False, "count": 0}

    result["nvd"] = nvd_result
    result["circl"] = circl_result
    result["exploits"] = exploit_result

    # Agréger les informations
    description = nvd_result.get("description", "") or circl_result.get("summary", "")
    cvss_data = nvd_result.get("cvss") if nvd_result.get("cvss") else None

    result["summary"] = {
        "description": description,
        "published": nvd_result.get("published", "") or circl_result.get("published", ""),
        "modified": nvd_result.get("modified", "") or circl_result.get("modified", ""),
        "cwes": nvd_result.get("cwes", []) or ([circl_result.get("cwe", "")] if circl_result.get("cwe") else []),
    }

    # Score de risque basé sur CVSS
    if cvss_data:
        cvss_score = cvss_data.get("score", 0)
        severity = cvss_data.get("severity", "UNKNOWN")
        result["cvss"] = cvss_data
    elif circl_result.get("cvss"):
        cvss_score = float(circl_result.get("cvss", 0))
        severity = "CRITICAL" if cvss_score >= 9.0 else "HIGH" if cvss_score >= 7.0 else "MEDIUM" if cvss_score >= 4.0 else "LOW"
        result["cvss"] = {"score": cvss_score, "severity": severity}
    else:
        cvss_score = 0
        severity = "UNKNOWN"
        result["cvss"] = None

    # Calcul de la criticité
    score = min(cvss_score / 10.0, 1.0) if cvss_score else 0.0
    if exploit_result.get("has_exploit"):
        score = min(score + 0.2, 1.0)

    level = "CLEAN"
    if score >= 0.9:
        level = "CRITICAL"
    elif score >= 0.7:
        level = "HIGH"
    elif score >= 0.4:
        level = "MEDIUM"
    elif score > 0:
        level = "LOW"

    result["risk"] = {
        "score": round(score, 2),
        "level": level,
        "cvss_score": cvss_score,
        "cvss_severity": severity,
        "has_exploit": exploit_result.get("has_exploit", False),
    }

    # Références combinées
    refs = nvd_result.get("references", [])
    circl_refs = circl_result.get("references", [])
    if isinstance(circl_refs, list):
        for r in circl_refs:
            if isinstance(r, str):
                refs.append({"url": r, "source": "CIRCL"})
    result["references"] = refs[:15]

    # Produits affectés
    products = nvd_result.get("affected_products", [])
    circl_products = circl_result.get("vulnerable_product", [])
    if isinstance(circl_products, list):
        products.extend(circl_products[:10])
    result["affected_products"] = products[:20]

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
