"""
api/routers/behavioral.py — Endpoints d'analyse comportementale (UEBA + RBA + Sigma).
═════════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from api.schemas import LocalBehavioralRequest
from api.security import require_auth, save_upload_to_temp, validate_local_path

router = APIRouter(
    prefix="/api/v1",
    tags=["Analyse Comportementale & RBA"],
    dependencies=[Depends(require_auth)],
)


async def _run_behavioral(
    request: Request,
    filepath: Path,
    display_name: str,
    mode: Literal["baseline", "ml"],
    ml_method: Literal["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"],
    train_days: int,
    year: Optional[int],
    run_sigma: bool,
    max_lines: int,
    rba_decay: float,
    pseudonymize: bool,
) -> dict:
    from modules.behavioral_analyzer import analyze_behavioral_log

    sigma_engine = None
    if run_sigma:
        sigma_engine = await asyncio.to_thread(request.app.state.engines.get_sigma)

    result = await asyncio.to_thread(
        analyze_behavioral_log,
        str(filepath),
        mode=mode,
        ml_method=ml_method,
        train_days=train_days,
        year=year,
        run_sigma=run_sigma,
        max_lines=max_lines,
        rba_decay=rba_decay,
        sigma_engine=sigma_engine,
        display_name=display_name,
        pseudonymize=pseudonymize,
    )
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])

    scan_id = request.app.state.history.record("behavioral", display_name, result)
    result["scan_id"] = scan_id
    return result


@router.post(
    "/analyze/behavioral",
    summary="Analyser un fichier de log par entité (UEBA baseline/ML + RBA + Sigma)",
)
async def analyze_behavioral_upload(
    request: Request,
    file: UploadFile = File(...),
    mode: Literal["baseline", "ml"] = Form(default="ml"),
    ml_method: Literal["mahalanobis", "iforest", "lof", "ocsvm", "hybrid"] = Form(default="hybrid"),
    train_days: int = Form(default=30, ge=1, le=365),
    year: Optional[int] = Form(default=None, ge=1970, le=2100),
    run_sigma: bool = Form(default=True),
    max_lines: int = Form(default=200_000, ge=10, le=1_000_000),
    rba_decay: float = Form(default=0.55, ge=0.05, le=0.99),
    pseudonymize: bool = Form(default=False),
) -> dict:
    tmp_path = await save_upload_to_temp(file)
    try:
        return await _run_behavioral(
            request=request,
            filepath=tmp_path,
            display_name=file.filename or tmp_path.name,
            mode=mode,
            ml_method=ml_method,
            train_days=train_days,
            year=year,
            run_sigma=run_sigma,
            max_lines=max_lines,
            rba_decay=rba_decay,
            pseudonymize=pseudonymize,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post(
    "/analyze/behavioral/local",
    summary="Analyser un log local par entité (UEBA baseline/ML + RBA + Sigma, protégé)",
)
async def analyze_behavioral_local(payload: LocalBehavioralRequest, request: Request) -> dict:
    resolved = validate_local_path(payload.local_path)
    return await _run_behavioral(
        request=request,
        filepath=resolved,
        display_name=str(resolved),
        mode=payload.mode,
        ml_method=payload.ml_method,
        train_days=payload.train_days,
        year=payload.year,
        run_sigma=payload.run_sigma,
        max_lines=payload.max_lines,
        rba_decay=payload.rba_decay,
        pseudonymize=payload.pseudonymize,
    )
