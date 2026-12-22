"""
api/routers/files.py — Endpoints Fichiers/YARA, PCAP/Snort, Logs/Sigma et Reconstitution.
═══════════════════════════════════════════════════════════════════════════════════════════
Chaque endpoint supporte l'upload multipart ET un endpoint JSON dédié aux chemins locaux.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from api.schemas import (
    LocalFileRequest,
    LocalLogRequest,
    LocalPcapRequest,
    LocalReconstructRequest,
)
from api.security import require_auth, save_upload_to_temp, validate_local_path
from sources import is_offline, offline_scope

router = APIRouter(
    prefix="/api/v1",
    tags=["Fichiers, PCAP, Logs & Reconstitution"],
    dependencies=[Depends(require_auth)],
)


def _record(request: Request, scan_type: str, target: str, result: dict) -> dict:
    if isinstance(result, dict) and "error" not in result:
        scan_id = request.app.state.history.record(scan_type, target, result)
        result["scan_id"] = scan_id
    return result


async def _run_file_analysis(
    request: Request,
    filepath: Path,
    display_name: str,
    no_upload: bool,
    timeout: int,
    offline: Optional[bool],
) -> dict:
    from modules.file_analyzer import analyze_file

    precompiled_yara = await asyncio.to_thread(request.app.state.engines.get_yara)
    with offline_scope(offline):
        result = await analyze_file(
            str(filepath),
            no_upload=no_upload,
            timeout=timeout,
            precompiled_yara=precompiled_yara,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    if "target" in result:
        result["target"]["filename"] = display_name
    return _record(request, "file", display_name, result)


async def _run_pcap_analysis(
    request: Request,
    filepath: Path,
    display_name: str,
    auto_analyze: bool,
    max_iocs: int,
    timeout: int,
    offline: Optional[bool],
) -> dict:
    from modules.pcap_analyzer import analyze_pcap

    effective_offline = offline if offline is not None else is_offline()
    snort_engine = await asyncio.to_thread(request.app.state.engines.get_snort)
    with offline_scope(offline):
        result = await analyze_pcap(
            str(filepath),
            auto_analyze=auto_analyze and not effective_offline,
            max_iocs=max_iocs,
            timeout=timeout,
            snort_engine=snort_engine,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    if "target" in result:
        result["target"]["filename"] = display_name
    return _record(request, "pcap", display_name, result)


async def _run_log_analysis(
    request: Request,
    filepath: Path,
    display_name: str,
    extract_only: bool,
    run_sigma: bool,
    max_iocs: int,
    timeout: int,
    offline: Optional[bool],
) -> dict:
    from modules.log_analyzer import analyze_log

    effective_offline = offline if offline is not None else is_offline()
    with offline_scope(offline):
        result = await analyze_log(
            str(filepath),
            extract_only=extract_only or effective_offline,
            timeout=timeout,
            max_iocs=max_iocs,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])

    if run_sigma:
        sigma = await asyncio.to_thread(request.app.state.engines.get_sigma)
        if sigma.rules:
            sigma_results = await asyncio.to_thread(sigma.scan_file, str(filepath))
            result["sigma"] = sigma_results

    if "target" in result:
        result["target"]["value"] = display_name
    return _record(request, "log", display_name, result)


async def _run_reconstruct(
    request: Request,
    pcap_path: Optional[Path],
    log_path: Optional[Path],
    display_target: str,
    max_iocs: int,
    timeout: int,
    offline: Optional[bool],
) -> dict:
    from modules.attack_reconstructor import reconstruct_attack

    if not pcap_path and not log_path:
        raise HTTPException(status_code=400, detail="Fournissez au moins un fichier PCAP ou un fichier de log")

    sigma_engine = await asyncio.to_thread(request.app.state.engines.get_sigma) if log_path else None
    snort_engine = await asyncio.to_thread(request.app.state.engines.get_snort) if pcap_path else None

    with offline_scope(offline):
        result = await reconstruct_attack(
            pcap_path=str(pcap_path) if pcap_path else None,
            log_path=str(log_path) if log_path else None,
            timeout=timeout,
            max_iocs=max_iocs,
            sigma_engine=sigma_engine,
            snort_engine=snort_engine,
        )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return _record(request, "reconstruct", display_target, result)


# ── Endpoints Upload (multipart/form-data) ───────────────────────────────────

@router.post("/analyze/file", summary="Analyser un fichier uploadé (Hashes, PE/PDF/Office/ZIP, Entropie, YARA, TI)")
async def analyze_file_upload(
    request: Request,
    file: UploadFile = File(...),
    no_upload: bool = Form(default=True),
    timeout: int = Form(default=10, ge=1, le=120),
    offline: Optional[bool] = Form(default=None),
) -> dict:
    tmp_path = await save_upload_to_temp(file)
    try:
        return await _run_file_analysis(
            request, tmp_path, file.filename or tmp_path.name, no_upload, timeout, offline
        )
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post("/analyze/pcap", summary="Analyser une capture PCAP/PCAPNG uploadée (Scapy, Snort IDS, Auto-TI)")
async def analyze_pcap_upload(
    request: Request,
    file: UploadFile = File(...),
    auto_analyze: bool = Form(default=True),
    max_iocs: int = Form(default=20, ge=1, le=100),
    timeout: int = Form(default=10, ge=1, le=120),
    offline: Optional[bool] = Form(default=None),
) -> dict:
    tmp_path = await save_upload_to_temp(file, allowed_suffixes={".pcap", ".pcapng", ".cap"})
    try:
        return await _run_pcap_analysis(
            request, tmp_path, file.filename or tmp_path.name, auto_analyze, max_iocs, timeout, offline
        )
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post("/analyze/log", summary="Analyser un fichier de log uploadé (Extraction IOC Rust + Sigma)")
async def analyze_log_upload(
    request: Request,
    file: UploadFile = File(...),
    extract_only: bool = Form(default=False),
    run_sigma: bool = Form(default=True),
    max_iocs: int = Form(default=50, ge=1, le=200),
    timeout: int = Form(default=10, ge=1, le=120),
    offline: Optional[bool] = Form(default=None),
) -> dict:
    tmp_path = await save_upload_to_temp(file)
    try:
        return await _run_log_analysis(
            request, tmp_path, file.filename or tmp_path.name, extract_only, run_sigma, max_iocs, timeout, offline
        )
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post("/reconstruct", summary="Reconstituer une attaque MITRE ATT&CK depuis des fichiers uploadés")
async def reconstruct_upload(
    request: Request,
    pcap_file: Optional[UploadFile] = File(default=None),
    log_file: Optional[UploadFile] = File(default=None),
    max_iocs: int = Form(default=20, ge=1, le=100),
    timeout: int = Form(default=10, ge=1, le=120),
    offline: Optional[bool] = Form(default=None),
) -> dict:
    if not pcap_file and not log_file:
        raise HTTPException(status_code=400, detail="Fournissez au moins pcap_file ou log_file")

    pcap_tmp: Optional[Path] = None
    log_tmp: Optional[Path] = None
    names: list[str] = []
    try:
        if pcap_file:
            pcap_tmp = await save_upload_to_temp(pcap_file, allowed_suffixes={".pcap", ".pcapng", ".cap"})
            names.append(pcap_file.filename or pcap_tmp.name)
        if log_file:
            log_tmp = await save_upload_to_temp(log_file)
            names.append(log_file.filename or log_tmp.name)
        return await _run_reconstruct(
            request, pcap_tmp, log_tmp, " + ".join(names), max_iocs, timeout, offline
        )
    finally:
        if pcap_tmp:
            pcap_tmp.unlink(missing_ok=True)
        if log_tmp:
            log_tmp.unlink(missing_ok=True)


# ── Endpoints Local Path (JSON) ──────────────────────────────────────────────

@router.post("/analyze/file/local", summary="Analyser un fichier local par chemin (protégé)")
async def analyze_file_local(payload: LocalFileRequest, request: Request) -> dict:
    resolved = validate_local_path(payload.local_path)
    return await _run_file_analysis(
        request, resolved, str(resolved), payload.no_upload, payload.timeout, payload.offline
    )


@router.post("/analyze/pcap/local", summary="Analyser un PCAP local par chemin (protégé)")
async def analyze_pcap_local(payload: LocalPcapRequest, request: Request) -> dict:
    resolved = validate_local_path(payload.local_path, allowed_suffixes={".pcap", ".pcapng", ".cap"})
    return await _run_pcap_analysis(
        request, resolved, str(resolved), payload.auto_analyze, payload.max_iocs, payload.timeout, payload.offline
    )


@router.post("/analyze/log/local", summary="Analyser un log local par chemin (protégé)")
async def analyze_log_local(payload: LocalLogRequest, request: Request) -> dict:
    resolved = validate_local_path(payload.local_path)
    return await _run_log_analysis(
        request, resolved, str(resolved), payload.extract_only, payload.run_sigma, payload.max_iocs, payload.timeout, payload.offline
    )


@router.post("/reconstruct/local", summary="Reconstituer une attaque depuis des chemins locaux (protégé)")
async def reconstruct_local(payload: LocalReconstructRequest, request: Request) -> dict:
    pcap_resolved = validate_local_path(payload.pcap_path, allowed_suffixes={".pcap", ".pcapng", ".cap"}) if payload.pcap_path else None
    log_resolved = validate_local_path(payload.log_path) if payload.log_path else None
    names = [str(p) for p in (pcap_resolved, log_resolved) if p is not None]
    if not names:
        raise HTTPException(status_code=400, detail="Fournissez au moins pcap_path ou log_path")
    return await _run_reconstruct(
        request, pcap_resolved, log_resolved, " + ".join(names), payload.max_iocs, payload.timeout, payload.offline
    )
