"""
api/routers/monitoring.py — Endpoints NetMon, Watch Mode et Export IOC/Rapports.
═══════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from api.schemas import ExportRequest, NetmonRequest, WatchCreateRequest
from api.security import require_auth, validate_local_path
from core.reporter import render_html, render_json
from modules.ioc_exporter import export_iocs
from sources import is_offline, offline_scope

router = APIRouter(
    prefix="/api/v1",
    tags=["Monitoring, Watch & Exports"],
    dependencies=[Depends(require_auth)],
)


@router.post("/netmon", summary="Monitoring réseau local, historique système/navigateurs et analyse TI")
async def run_netmon(payload: NetmonRequest, request: Request) -> dict:
    from modules.netmon_analyzer import analyze_netmon

    validated_log_path = str(validate_local_path(payload.log_path)) if payload.log_path else None
    effective_offline = payload.offline if payload.offline is not None else is_offline()

    with offline_scope(payload.offline):
        result = await analyze_netmon(
            mode=payload.mode,
            analyze=payload.analyze and not effective_offline,
            max_ips=payload.max_ips,
            days=payload.days,
            browser=payload.browser,
            log_path=validated_log_path,
            timeout=payload.timeout,
            offline=effective_offline,
        )

    if isinstance(result, dict) and "error" not in result:
        scan_id = request.app.state.history.record("netmon", payload.mode, result)
        result["scan_id"] = scan_id
    return result


@router.post("/watch/tasks", summary="Créer et démarrer une tâche de surveillance continue")
async def create_watch_task(payload: WatchCreateRequest, request: Request) -> dict:
    return request.app.state.watch.create_watch(
        name=payload.name,
        targets=payload.targets,
        interval_seconds=payload.interval_seconds,
        timeout=payload.timeout,
        offline=payload.offline,
    )


@router.get("/watch/tasks", summary="Lister les tâches Watch actives et arrêtées")
async def list_watch_tasks(request: Request) -> dict:
    items = request.app.state.watch.list_watches()
    return {"tasks": items, "count": len(items)}


@router.get("/watch/tasks/{watch_id}", summary="Détail d'une tâche Watch")
async def get_watch_task(watch_id: str, request: Request) -> dict:
    task = request.app.state.watch.get_watch(watch_id)
    if not task:
        raise HTTPException(status_code=404, detail=f"Tâche watch introuvable : {watch_id}")
    return task


@router.post("/watch/tasks/{watch_id}/stop", summary="Arrêter une tâche Watch")
async def stop_watch_task(watch_id: str, request: Request) -> dict:
    stopped = await request.app.state.watch.stop_watch(watch_id)
    if not stopped:
        raise HTTPException(status_code=404, detail=f"Tâche watch introuvable : {watch_id}")
    return {"stopped": True, "id": watch_id}


@router.delete("/watch/tasks/{watch_id}", summary="Supprimer une tâche Watch")
async def delete_watch_task(watch_id: str, request: Request) -> dict:
    deleted = await request.app.state.watch.delete_watch(watch_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Tâche watch introuvable : {watch_id}")
    return {"deleted": True, "id": watch_id}


@router.post("/export", summary="Exporter un résultat d'analyse en STIX 2.1, MISP, CSV, JSON ou HTML")
async def export_result(payload: ExportRequest) -> Response:
    fmt = payload.format.lower()

    if fmt in ("stix2", "misp", "csv"):
        try:
            content = await asyncio.to_thread(export_iocs, payload.result, fmt)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Erreur d'export {fmt.upper()} : {exc}") from exc
        media_type = "text/csv; charset=utf-8" if fmt == "csv" else "application/json; charset=utf-8"
        ext = "csv" if fmt == "csv" else f"{fmt}.json"
    elif fmt == "json":
        content = render_json(payload.result)
        media_type = "application/json; charset=utf-8"
        ext = "json"
    elif fmt == "html":
        content = render_html(payload.result)
        media_type = "text/html; charset=utf-8"
        ext = "html"
    else:
        raise HTTPException(status_code=400, detail=f"Format non supporté : {fmt}")

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="bt-knife-export.{ext}"'},
    )
