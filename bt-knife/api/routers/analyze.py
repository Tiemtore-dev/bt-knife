"""
api/routers/analyze.py — Endpoints d'analyse IOC unitaire, bulk et extraction.
═════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request

from api.schemas import (
    BulkAnalyzeRequest,
    CveAnalyzeRequest,
    DomainAnalyzeRequest,
    EmailAnalyzeRequest,
    ExtractIocsRequest,
    HashAnalyzeRequest,
    IpAnalyzeRequest,
    UrlAnalyzeRequest,
)
from api.security import require_auth
from core.utils import (
    VERSION,
    extract_base64_payloads,
    extract_iocs,
    is_valid_domain,
    is_valid_hash,
    is_valid_ip,
    is_valid_url,
    normalize_url,
)
from sources import is_offline, offline_scope

router = APIRouter(
    prefix="/api/v1",
    tags=["Analyse IOC & Threat Intelligence"],
    dependencies=[Depends(require_auth)],
)


def _record(request: Request, scan_type: str, target: str, result: dict) -> dict:
    if isinstance(result, dict) and "error" not in result:
        scan_id = request.app.state.history.record(scan_type, target, result)
        result["scan_id"] = scan_id
    return result


@router.post("/analyze/url", summary="Analyser une URL (sources TI, SSL, WHOIS, redirections, typosquatting, ML)")
async def analyze_url_endpoint(payload: UrlAnalyzeRequest, request: Request) -> dict:
    from modules.url_analyzer import analyze_url

    effective_offline = payload.offline if payload.offline is not None else is_offline()
    with offline_scope(payload.offline):
        result = await analyze_url(
            payload.url,
            use_ml=payload.use_ml and not effective_offline,
            timeout=payload.timeout,
            follow_redirects=payload.follow_redirects,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "url", payload.url, result)


@router.post("/analyze/ip", summary="Analyser une adresse IP (TI, géolocalisation, reverse DNS, DNSBL, Tor)")
async def analyze_ip_endpoint(payload: IpAnalyzeRequest, request: Request) -> dict:
    from modules.ip_analyzer import analyze_ip

    with offline_scope(payload.offline):
        result = await analyze_ip(payload.ip, timeout=payload.timeout)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "ip", payload.ip, result)


@router.post("/analyze/domain", summary="Analyser un nom de domaine (DNS, WHOIS, SPF/DKIM/DMARC, crt.sh, TI)")
async def analyze_domain_endpoint(payload: DomainAnalyzeRequest, request: Request) -> dict:
    from modules.domain_analyzer import analyze_domain

    with offline_scope(payload.offline):
        result = await analyze_domain(payload.domain, timeout=payload.timeout)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "domain", payload.domain, result)


@router.post("/analyze/hash", summary="Rechercher un hash (MD5, SHA1, SHA256, SHA512)")
async def analyze_hash_endpoint(payload: HashAnalyzeRequest, request: Request) -> dict:
    from modules.hash_lookup import analyze_hash

    with offline_scope(payload.offline):
        result = await analyze_hash(payload.hash, timeout=payload.timeout)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "hash", payload.hash, result)


@router.post("/analyze/email", summary="Analyser une adresse email (MX, SPF/DKIM/DMARC, jetable, HIBP, WHOIS)")
async def analyze_email_endpoint(payload: EmailAnalyzeRequest, request: Request) -> dict:
    from modules.email_analyzer import analyze_email

    effective_offline = payload.offline if payload.offline is not None else is_offline()
    with offline_scope(payload.offline):
        result = await analyze_email(
            payload.email,
            timeout=payload.timeout,
            offline=effective_offline,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "email", payload.email, result)


@router.post("/analyze/cve", summary="Rechercher une vulnérabilité CVE (NVD, CIRCL, CVSS, CPE, exploits)")
async def analyze_cve_endpoint(payload: CveAnalyzeRequest, request: Request) -> dict:
    from modules.cve_lookup import analyze_cve

    effective_offline = payload.offline if payload.offline is not None else is_offline()
    if effective_offline:
        raise HTTPException(
            status_code=409,
            detail="Mode hors-ligne actif : la recherche CVE nécessite un accès réseau (NVD / CIRCL)",
        )

    result = await analyze_cve(payload.cve_id, timeout=payload.timeout)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "cve", payload.cve_id, result)


@router.post("/analyze/bulk", summary="Analyse en masse d'une liste d'IOCs avec auto-détection du type")
async def analyze_bulk_endpoint(payload: BulkAnalyzeRequest, request: Request) -> dict:
    from modules.domain_analyzer import analyze_domain
    from modules.hash_lookup import analyze_hash
    from modules.ip_analyzer import analyze_ip
    from modules.url_analyzer import analyze_url

    start_time = time.time()
    raw_iocs = [line.strip() for line in payload.iocs if line.strip() and not line.strip().startswith("#")]
    targets = raw_iocs[: payload.max_iocs]
    if not targets:
        raise HTTPException(status_code=400, detail="Aucun IOC valide fourni")

    effective_offline = payload.offline if payload.offline is not None else is_offline()
    sem = asyncio.Semaphore(5)

    async def _process_one(ioc: str) -> dict:
        async with sem:
            with offline_scope(payload.offline):
                try:
                    if is_valid_ip(ioc):
                        res = await analyze_ip(ioc, timeout=payload.timeout)
                        ioc_type = "ip"
                    elif is_valid_url(ioc) or ioc.startswith(("http://", "https://")):
                        url = normalize_url(ioc) if not ioc.startswith("http") else ioc
                        res = await analyze_url(
                            url,
                            use_ml=payload.use_ml and not effective_offline,
                            timeout=payload.timeout,
                        )
                        ioc_type = "url"
                    elif is_valid_domain(ioc):
                        res = await analyze_domain(ioc, timeout=payload.timeout)
                        ioc_type = "domain"
                    elif is_valid_hash(ioc):
                        res = await analyze_hash(ioc, timeout=payload.timeout)
                        ioc_type = "hash"
                    else:
                        return {"ioc": ioc, "type": "unknown", "error": "Type d'IOC non reconnu"}

                    return {
                        "ioc": ioc,
                        "type": ioc_type,
                        "risk": res.get("risk", {}),
                        "sources": res.get("sources", []),
                        "result": res,
                    }
                except Exception as exc:
                    return {"ioc": ioc, "type": "error", "error": str(exc)}

    items = await asyncio.gather(*(_process_one(i) for i in targets))
    malicious = sum(1 for r in items if r.get("risk", {}).get("level") in ("MALICIOUS", "HIGH_RISK"))
    suspicious = sum(1 for r in items if r.get("risk", {}).get("level") == "SUSPICIOUS")
    clean = sum(1 for r in items if r.get("risk", {}).get("level") == "CLEAN")
    errors = sum(1 for r in items if "error" in r)

    bulk_result = {
        "meta": {
            "tool": "bt-knife",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "scan_duration_ms": int((time.time() - start_time) * 1000),
        },
        "target": {
            "type": "bulk",
            "value": f"{len(targets)} IOCs",
        },
        "summary": {
            "total": len(items),
            "malicious": malicious,
            "suspicious": suspicious,
            "clean": clean,
            "errors": errors,
        },
        "items": items,
        "risk": {
            "score": round(min((malicious * 0.4 + suspicious * 0.15), 1.0), 2),
            "level": "MALICIOUS" if malicious > 0 else ("SUSPICIOUS" if suspicious > 0 else "CLEAN"),
        },
    }
    return _record(request, "bulk", f"{len(targets)} IOCs", bulk_result)


@router.post("/utils/extract-iocs", summary="Extraire les IOCs et payloads Base64 depuis un texte brut (Rust utils_rs)")
async def extract_iocs_endpoint(payload: ExtractIocsRequest) -> dict:
    iocs = await asyncio.to_thread(
        extract_iocs,
        payload.text,
        payload.exclude_private_ips,
        len(payload.text.encode("utf-8")) + 1024,
        payload.max_per_type,
    )
    b64 = await asyncio.to_thread(extract_base64_payloads, payload.text)
    return {
        "iocs": iocs,
        "base64_payloads": b64,
        "counts": {k: len(v) for k, v in iocs.items()},
    }
