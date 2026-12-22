"""
api/routers/system.py — Endpoints santé, auth, statut, config, cache, règles et historique.
═══════════════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from api.schemas import (
    AuthLoginRequest,
    GlobalSettingsUpdateRequest,
    SourceConfigUpdateRequest,
)
from api.security import (
    SESSION_COOKIE_NAME,
    _validate_origin_header,
    compute_session_cookie_value,
    is_loopback_host,
    is_strict_auth,
    require_auth,
    sanitize_env_value,
    verify_api_token,
    verify_session_cookie,
)
from config import BASE_DIR, settings
from core.utils import VERSION
from modules.cache_manager import CacheManager
from sources import get_all_sources, is_offline, set_offline_mode
from sources.base_source import RateLimiter, ResponseCache

router = APIRouter(prefix="/api/v1", tags=["Système & Configuration"])

_SOURCE_ENV_PREFIX = {
    "virustotal": "VIRUSTOTAL",
    "urlscan": "URLSCAN",
    "abuseipdb": "ABUSEIPDB",
    "shodan": "SHODAN",
    "otx": "OTX",
    "threatfox": "THREATFOX",
    "phishtank": "PHISHTANK",
    "google_safebrowsing": "GOOGLE_SAFEBROWSING",
    "hybrid_analysis": "HYBRID_ANALYSIS",
    "metadefender": "METADEFENDER",
    "malwarebazaar": "MALWAREBAZAAR",
    "urlhaus": "URLHAUS",
}


def _mask_key(key: str) -> str:
    if not key or key == "your_key_here":
        return ""
    if len(key) <= 6:
        return "****"
    return f"{key[:2]}…{key[-4:]}"


def _upsert_env_vars(updates: dict[str, str]) -> None:
    """Met à jour atomiquement le fichier .env du projet avec permissions 0600."""
    import tempfile

    env_path = BASE_DIR / ".env"
    lines: list[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()

    remaining = dict(updates)
    new_lines: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        k, _ = line.split("=", 1)
        key_name = k.strip()
        if key_name in remaining:
            new_lines.append(f"{key_name}={remaining.pop(key_name)}")
        else:
            new_lines.append(line)

    for key_name, val in remaining.items():
        new_lines.append(f"{key_name}={val}")

    payload = ("\n".join(new_lines) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".env.tmp.", dir=str(BASE_DIR))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, env_path)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise


@router.get("/health", summary="Vérification de santé de l'API")
async def health(request: Request) -> dict:
    engines = request.app.state.engines
    return {
        "status": "ok",
        "tool": "bt-knife",
        "version": VERSION,
        "offline": is_offline(),
        "engines": engines.summary(),
    }


@router.get("/auth/status", summary="État de l'authentification locale")
async def auth_status(request: Request) -> dict:
    expected = request.app.state.api_token
    header_key = request.headers.get("X-API-Key")
    auth_header = request.headers.get("Authorization", "")
    bearer_token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else None
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    client_host = request.client.host if request.client else None

    authenticated = bool(
        (header_key and verify_api_token(header_key, expected))
        or (bearer_token and verify_api_token(bearer_token, expected))
        or (cookie_val and is_loopback_host(client_host) and verify_session_cookie(cookie_val, expected))
    )
    return {
        "authenticated": authenticated,
        "strict_auth": is_strict_auth(),
        "loopback": is_loopback_host(client_host),
    }


@router.post("/auth/login", summary="Authentification par token API (pose un cookie HttpOnly)")
async def auth_login(payload: AuthLoginRequest, request: Request, response: Response) -> dict:
    _validate_origin_header(request)
    expected = request.app.state.api_token
    if not verify_api_token(payload.token, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token API invalide")

    cookie_val = compute_session_cookie_value(expected)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=cookie_val,
        httponly=True,
        samesite="strict",
        path="/",
        max_age=86400 * 7,
    )
    return {"authenticated": True}


@router.post("/auth/logout", summary="Déconnexion de la session cookie")
async def auth_logout(response: Response) -> dict:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"authenticated": False}


@router.get("/status", dependencies=[Depends(require_auth)], summary="Statut complet (sources TI, moteurs, ML, cache)")
async def get_status(request: Request) -> dict:
    all_sources = get_all_sources(timeout=settings.timeout)
    sources_info = []
    for s in all_sources:
        cfg = getattr(s, "_cfg", None)
        requires_key = bool(cfg.requires_key) if cfg else True
        has_key = bool(cfg and cfg.api_key and cfg.api_key != "your_key_here") if cfg else False
        sources_info.append({
            "id": cfg.name if cfg else s.name.lower(),
            "name": s.name,
            "enabled": s.enabled,
            "configured_enabled": cfg.enabled if cfg else s.enabled,
            "requires_key": requires_key,
            "has_key": has_key,
            "key_preview": _mask_key(cfg.api_key) if cfg else "",
            "api_url": cfg.api_url if cfg else "",
            "rate_limit_per_min": RateLimiter._SOURCE_LIMITS.get(s.name, 10),
        })

    cache = CacheManager()
    try:
        sqlite_stats = cache.stats()
    finally:
        cache.close()

    engines = request.app.state.engines
    ml_model_path = BASE_DIR / settings.ml.model_path

    return {
        "version": VERSION,
        "offline": is_offline(),
        "timeout": settings.timeout,
        "sources": sources_info,
        "sources_enabled_count": sum(1 for item in sources_info if item["enabled"]),
        "sources_total": len(sources_info),
        "ml": {
            "enabled": settings.ml.enabled,
            "threshold": settings.ml.threshold,
            "model_present": ml_model_path.exists(),
        },
        "cache": {
            "enabled": settings.cache.enabled,
            "sqlite": sqlite_stats,
            "memory": ResponseCache.stats(),
        },
        "engines": engines.summary(),
        "rust_backends": [
            "utils_rs",
            "cache_rs",
            "ioc_export_rs",
            "log_analyzer_rs",
            "sigma_rs",
            "snort_rs",
        ],
    }


@router.get("/config/sources", dependencies=[Depends(require_auth)], summary="Configuration des 12 sources TI")
async def list_sources_config() -> dict:
    items = []
    for name, cfg in settings.sources.items():
        items.append({
            "id": name,
            "enabled": cfg.enabled,
            "available": cfg.is_available,
            "requires_key": cfg.requires_key,
            "has_key": bool(cfg.api_key and cfg.api_key != "your_key_here"),
            "key_preview": _mask_key(cfg.api_key),
            "api_url": cfg.api_url,
        })
    return {"sources": items}


@router.put("/config/sources/{source_id}", dependencies=[Depends(require_auth)], summary="Mettre à jour une source TI")
async def update_source_config(source_id: str, payload: SourceConfigUpdateRequest) -> dict:
    if source_id not in settings.sources:
        raise HTTPException(status_code=404, detail=f"Source inconnue : {source_id}")

    cfg = settings.sources[source_id]
    prefix = _SOURCE_ENV_PREFIX[source_id]
    env_updates: dict[str, str] = {}

    if payload.enabled is not None:
        cfg.enabled = payload.enabled
        env_val = "true" if payload.enabled else "false"
        os.environ[f"{prefix}_ENABLED"] = env_val
        env_updates[f"{prefix}_ENABLED"] = env_val

    if payload.api_key is not None:
        clean_key = sanitize_env_value(payload.api_key)
        cfg.api_key = clean_key
        os.environ[f"{prefix}_API_KEY"] = clean_key
        env_updates[f"{prefix}_API_KEY"] = clean_key

    if payload.api_url is not None:
        clean_url = sanitize_env_value(payload.api_url)
        if clean_url and not clean_url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400, detail="api_url doit commencer par http:// ou https://")
        if clean_url:
            cfg.api_url = clean_url
            os.environ[f"{prefix}_API_URL"] = clean_url
            env_updates[f"{prefix}_API_URL"] = clean_url

    if payload.persist_env and env_updates:
        _upsert_env_vars(env_updates)

    return {
        "id": cfg.name,
        "enabled": cfg.enabled,
        "available": cfg.is_available,
        "requires_key": cfg.requires_key,
        "has_key": bool(cfg.api_key and cfg.api_key != "your_key_here"),
        "key_preview": _mask_key(cfg.api_key),
        "api_url": cfg.api_url,
    }


@router.put("/config/settings", dependencies=[Depends(require_auth)], summary="Mettre à jour les paramètres globaux")
async def update_global_settings(payload: GlobalSettingsUpdateRequest) -> dict:
    if payload.offline is not None:
        set_offline_mode(payload.offline)
    if payload.ml_enabled is not None:
        settings.ml.enabled = payload.ml_enabled
        os.environ["ML_ENABLED"] = "true" if payload.ml_enabled else "false"
    if payload.timeout is not None:
        settings.timeout = payload.timeout

    return {
        "offline": is_offline(),
        "ml_enabled": settings.ml.enabled,
        "timeout": settings.timeout,
    }


@router.get("/cache/stats", dependencies=[Depends(require_auth)], summary="Statistiques des caches SQLite et mémoire")
async def get_cache_stats() -> dict:
    cache = CacheManager()
    try:
        sqlite_stats = cache.stats()
    finally:
        cache.close()
    return {
        "enabled": settings.cache.enabled,
        "sqlite": sqlite_stats,
        "memory": ResponseCache.stats(),
    }


@router.post("/cache/cleanup", dependencies=[Depends(require_auth)], summary="Supprimer les entrées expirées du cache")
async def cleanup_cache() -> dict:
    cache = CacheManager()
    try:
        cache.cleanup()
        sqlite_stats = cache.stats()
    finally:
        cache.close()
    return {"cleaned": True, "sqlite": sqlite_stats}


@router.delete("/cache", dependencies=[Depends(require_auth)], summary="Vider complètement les caches")
async def clear_cache() -> dict:
    cache = CacheManager()
    try:
        cache.clear()
        sqlite_stats = cache.stats()
    finally:
        cache.close()
    ResponseCache.clear()
    return {"cleared": True, "sqlite": sqlite_stats, "memory": ResponseCache.stats()}


@router.post("/rules/update", dependencies=[Depends(require_auth)], summary="Mettre à jour les règles Sigma, YARA et Snort")
async def trigger_rules_update(request: Request) -> dict:
    job = request.app.state.jobs.start_rules_update(request.app.state.engines)
    return job


@router.post("/rules/reload", dependencies=[Depends(require_auth)], summary="Recharger les moteurs de règles depuis le disque")
async def reload_rules(request: Request) -> dict:
    import asyncio
    reloaded = await asyncio.to_thread(request.app.state.engines.reload_rules)
    return {"reloaded": reloaded, "engines": request.app.state.engines.summary()}


@router.get("/jobs/{job_id}", dependencies=[Depends(require_auth)], summary="Statut d'un job asynchrone")
async def get_job_status(job_id: str, request: Request) -> dict:
    job = request.app.state.jobs.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job introuvable : {job_id}")
    return job


@router.get("/history", dependencies=[Depends(require_auth)], summary="Historique des analyses effectuées")
async def list_history(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    scan_type: Optional[str] = Query(default=None),
) -> dict:
    items = request.app.state.history.list_items(limit=limit, scan_type=scan_type)
    return {"items": items, "count": len(items)}


@router.get("/history/{scan_id}", dependencies=[Depends(require_auth)], summary="Détail complet d'une analyse passée")
async def get_history_item(scan_id: str, request: Request) -> dict:
    item = request.app.state.history.get_item(scan_id)
    if not item:
        raise HTTPException(status_code=404, detail=f"Analyse introuvable : {scan_id}")
    return item


@router.delete("/history/{scan_id}", dependencies=[Depends(require_auth)], summary="Supprimer une entrée d'historique")
async def delete_history_item(scan_id: str, request: Request) -> dict:
    deleted = request.app.state.history.delete_item(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Analyse introuvable : {scan_id}")
    return {"deleted": True, "id": scan_id}


@router.delete("/history", dependencies=[Depends(require_auth)], summary="Vider l'historique des analyses")
async def clear_history(request: Request) -> dict:
    count = request.app.state.history.clear()
    return {"cleared": count}
