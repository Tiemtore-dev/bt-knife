"""
api/app.py — Application FastAPI principale de Donzark.
═══════════════════════════════════════════════════════════
Expose l'API REST v1 (/api/v1/*), la documentation OpenAPI (/docs)
et sert l'interface Web React compilée (donzark-web/dist) lorsque présente.
"""

from __future__ import annotations

import os
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from api.routers import analyze, behavioral, files, monitoring, system
from api.security import (
    SESSION_COOKIE_NAME,
    compute_session_cookie_value,
    get_allowed_origins,
    get_or_create_api_token,
    is_loopback_host,
    is_strict_auth,
)
from api.state import EngineRegistry, JobManager, ScanHistoryStore, WatchManager
from config import BASE_DIR
from core.logger import log
from core.utils import VERSION
from core.web_build import ensure_frontend
from sources import is_offline

DEFAULT_WEB_DIST = BASE_DIR.parent / "donzark-web" / "dist"


def create_app(
    preload_engines: bool = True,
    history_db_path: Optional[Path] = None,
    frontend_dist: Optional[Path] = None,
) -> FastAPI:
    """Construit et configure l'instance FastAPI de Donzark."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.api_token = get_or_create_api_token()
        app.state.engines = EngineRegistry()
        app.state.history = ScanHistoryStore(db_path=history_db_path)
        app.state.watch = WatchManager()
        app.state.jobs = JobManager()

        if preload_engines:
            app.state.engines.start_background_warmup()
            if os.getenv("DONZARK_AUTO_UPDATE_RULES", "1") != "0":
                app.state.engines.start_background_sigma_sync(min_interval_seconds=0)

        log.info("🚀 Donzark API v%s démarrée", VERSION)
        try:
            yield
        finally:
            await app.state.watch.stop_all()
            await app.state.jobs.stop_all()
            await app.state.engines.stop()
            log.info("🛑 Donzark API arrêtée proprement")

    application = FastAPI(
        title="Donzark API",
        description=(
            "API REST Donzark — Threat Intelligence (12 sources), "
            "YARA, Sigma, Snort/Suricata IDS, PCAP, ML LightGBM, "
            "UEBA/RBA comportemental, "
            "NetMon, Watch Mode et Exports STIX 2.1 / MISP / CSV / HTML."
        ),
        version=VERSION,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # ── Protection Host / DNS Rebinding ────────────────────────────────────
    allowed_hosts_env = os.getenv("BT_KNIFE_ALLOWED_HOSTS", "").strip()
    if allowed_hosts_env:
        allowed_hosts = [h.strip() for h in allowed_hosts_env.split(",") if h.strip()]
    else:
        allowed_hosts = ["127.0.0.1", "localhost", "::1", "testserver"]
    application.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

    # ── CORS strict (origines locales explicites uniquement) ───────────────
    application.add_middleware(
        CORSMiddleware,
        allow_origins=get_allowed_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-API-Key"],
    )

    # ── En-têtes de sécurité HTTP ───────────────────────────────────────────
    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # CSP stricte sur le frontend/API (exclut /docs et /redoc qui chargent Swagger/ReDoc)
        if not request.url.path.startswith(("/docs", "/redoc")):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )
        return response

    # ── Routeurs API v1 ──────────────────────────────────────────────────────
    application.include_router(system.router)
    application.include_router(analyze.router)
    application.include_router(files.router)
    application.include_router(behavioral.router)
    application.include_router(monitoring.router)

    # ── Service du frontend Web SPA (donzark-web/dist) ─────────────────────
    dist_dir = frontend_dist
    if dist_dir is None:
        env_dist = os.getenv("BT_KNIFE_WEB_DIST", "").strip()
        dist_dir = Path(env_dist) if env_dist else DEFAULT_WEB_DIST

    if dist_dir.exists() and (dist_dir / "index.html").is_file():
        dist_resolved = dist_dir.resolve()
        assets_dir = dist_resolved / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="web-assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str, request: Request):
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="Endpoint API introuvable")

            if full_path:
                candidate = (dist_resolved / full_path).resolve()
                if candidate.is_relative_to(dist_resolved) and candidate.is_file():
                    return FileResponse(str(candidate))

            index_response = FileResponse(str(dist_resolved / "index.html"))
            client_host = request.client.host if request.client else None
            if is_loopback_host(client_host) and not is_strict_auth():
                token = getattr(request.app.state, "api_token", None) or get_or_create_api_token()
                index_response.set_cookie(
                    key=SESSION_COOKIE_NAME,
                    value=compute_session_cookie_value(token),
                    httponly=True,
                    samesite="strict",
                    path="/",
                    max_age=86400 * 7,
                )
            return index_response
    else:
        @application.get("/", include_in_schema=False)
        async def root_info():
            return JSONResponse(
                {
                    "tool": "donzark",
                    "version": VERSION,
                    "docs": "/docs",
                    "health": "/api/v1/health",
                    "web_ui_built": False,
                    "hint": "Depuis le dépôt source, lancez 'donzark-api' pour compiler et servir l'interface Web.",
                }
            )

    return application


app = create_app(preload_engines=os.getenv("BT_KNIFE_NO_PRELOAD", "0") != "1")


def run_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    reload: bool = False,
    preload: bool = True,
) -> None:
    """Lance le serveur HTTP Uvicorn pour l'API Donzark."""
    if not os.getenv("BT_KNIFE_WEB_DIST", "").strip():
        try:
            ensure_frontend(DEFAULT_WEB_DIST.parent, offline=is_offline())
        except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
            raise SystemExit(f"Compilation de l’interface Donzark impossible. {exc}") from exc

    if not preload:
        os.environ["BT_KNIFE_NO_PRELOAD"] = "1"
    from api.security import TOKEN_FILE_PATH
    token = get_or_create_api_token()
    log.info("🌐 Interface Web : http://%s:%d", host, port)
    log.info("📚 Swagger UI    : http://%s:%d/docs", host, port)
    log.info("🔐 Token API     : stocké dans %s (permissions 0600, len=%d)", TOKEN_FILE_PATH, len(token))
    if reload:
        uvicorn.run("api.app:app", host=host, port=port, reload=True)
    else:
        uvicorn.run(
            create_app(preload_engines=preload),
            host=host,
            port=port,
            log_level="info",
        )


def run_cli() -> None:
    """Point d'entrée console `donzark-api`."""
    import argparse

    parser = argparse.ArgumentParser(prog="donzark-api", description="Serveur API REST et interface Web de Donzark")
    parser.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port d'écoute (défaut: 8000)")
    parser.add_argument("--reload", action="store_true", help="Rechargement auto (dev)")
    parser.add_argument("--no-preload", action="store_true", help="Ne pas précharger les moteurs au démarrage")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, reload=args.reload, preload=not args.no_preload)
