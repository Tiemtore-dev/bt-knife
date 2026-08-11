"""
modules/hash_lookup.py — Module de lookup de hachages.
═════════════════════════════════════════════════════
Interroge toutes les sources capables de hash lookup en parallèle.
"""

import asyncio
import time
from datetime import datetime, timezone

from core.logger import log
from core.utils import is_valid_hash
from sources import get_enabled_sources
from sources.base_source import SourceResult


async def analyze_hash(hash_value: str, timeout: int = 10) -> dict:
    """
    Recherche un hash sur toutes les sources TI disponibles.

    Args:
        hash_value: Hash à rechercher (MD5, SHA1, SHA256, SHA512)
        timeout: Timeout par source

    Returns:
        Dict avec les résultats de toutes les sources
    """
    start_time = time.time()

    hash_type = is_valid_hash(hash_value)
    if not hash_type:
        return {"error": f"Hash invalide : {hash_value}"}

    log.info("🔑 Lookup hash %s : %s", hash_type.upper(), hash_value)

    result = {
        "meta": {
            "tool": "bt-knife",
            "version": "1.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "hash",
            "value": hash_value,
            "hash_type": hash_type,
        },
    }

    # Interroger toutes les sources en parallèle
    sources = get_enabled_sources(timeout=timeout)
    tasks = [source.check_file_hash(hash_value) for source in sources]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    source_results = []
    for i, res in enumerate(results):
        if isinstance(res, Exception):
            source_results.append(SourceResult(
                source_name=sources[i].name, enabled=True,
                verdict="ERROR", error=str(res),
            ))
        elif res.verdict != "NOT_SUPPORTED":
            source_results.append(res)

    result["sources"] = [
        {
            "name": sr.source_name,
            "verdict": sr.verdict,
            "detections": sr.detections,
            "score": sr.score,
            "response_time_ms": sr.response_time_ms,
            "raw": sr.raw,
            "error": sr.error,
        }
        for sr in source_results
    ]

    # Score agrégé
    malicious = sum(1 for sr in source_results if sr.verdict == "MALICIOUS")
    suspicious = sum(1 for sr in source_results if sr.verdict == "SUSPICIOUS")
    total = sum(1 for sr in source_results if sr.verdict not in ("ERROR", "NOT_SUPPORTED", "UNKNOWN"))

    if total > 0:
        score = (malicious + suspicious * 0.5) / total
    else:
        score = 0.0

    if score >= 0.5:
        level = "MALICIOUS"
    elif score > 0:
        level = "SUSPICIOUS"
    else:
        level = "CLEAN"

    result["risk"] = {
        "score": round(min(score, 1.0), 4),
        "level": level,
        "malicious_sources": malicious,
        "suspicious_sources": suspicious,
        "total_checked": total,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
