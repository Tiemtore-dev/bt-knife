"""
api/routers/analyze.py — Endpoint d'extraction locale d'IOCs (Rust utils_rs).
═════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends

from api.schemas import ExtractIocsRequest
from api.security import require_auth
from core.utils import extract_base64_payloads, extract_iocs

router = APIRouter(
    prefix="/api/v1",
    tags=["Extraction IOC"],
    dependencies=[Depends(require_auth)],
)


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
