"""
api/state.py — État applicatif : moteurs préchargés, historique SQLite et jobs.
═══════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from config import BASE_DIR
from core.logger import log
from core.utils import check_typosquatting, is_valid_domain, is_valid_ip, is_valid_url, normalize_url


# ══════════════════════════════════════════════════════════════════════════════
# Cache des moteurs de détection (Sigma, Snort, YARA)
# ══════════════════════════════════════════════════════════════════════════════

class EngineRegistry:
    """Conserve les moteurs Sigma, Snort et YARA précompilés en mémoire."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sigma_engine = None
        self._snort_engine = None
        self._yara_compiled: Optional[tuple[list, int]] = None
        self._warmup_task: Optional[asyncio.Task] = None
        self._sigma_sync_task: Optional[asyncio.Task] = None
        self.yara_status: str = "not_loaded"
        self.sigma_status: str = "not_loaded"
        self.snort_status: str = "not_loaded"
        self.sigma_sync_status: dict[str, Any] = {"status": "idle"}

    def get_sigma(self):
        with self._lock:
            if self._sigma_engine is None:
                from modules.sigma_engine import SigmaEngine
                self._sigma_engine = SigmaEngine(str(BASE_DIR / "sigma_rules"))
                self.sigma_status = f"ready ({len(self._sigma_engine.rules)} rules)"
            return self._sigma_engine

    def get_snort(self):
        with self._lock:
            if self._snort_engine is None:
                from modules.snort_engine import SnortEngine
                self._snort_engine = SnortEngine(str(BASE_DIR / "snort_rules"))
                self.snort_status = f"ready ({len(self._snort_engine.rules)} rules)"
            return self._snort_engine

    def get_yara(self) -> tuple[list, int]:
        with self._lock:
            if self._yara_compiled is None:
                from modules.file_analyzer import compile_yara_rules
                self.yara_status = "loading"
                try:
                    compiled, skipped = compile_yara_rules(str(BASE_DIR / "rules"))
                    self._yara_compiled = (compiled, skipped)
                    self.yara_status = f"ready ({len(compiled)} rules, {skipped} skipped)"
                except ImportError:
                    self._yara_compiled = ([], 0)
                    self.yara_status = "unavailable (yara-python missing)"
                except Exception as exc:
                    self._yara_compiled = ([], 0)
                    self.yara_status = f"error: {exc}"
            return self._yara_compiled

    def reload_sigma(self) -> int:
        """Recharge uniquement le moteur Sigma en mémoire après synchronisation."""
        with self._lock:
            self._sigma_engine = None
        sigma = self.get_sigma()
        return len(sigma.rules)

    def start_background_sigma_sync(self, min_interval_seconds: int = 0) -> None:
        """Vérifie et télécharge les mises à jour Sigma en tâche de fond au démarrage."""
        if self._sigma_sync_task is not None:
            return

        async def _sync():
            try:
                from scripts.update_rules import sync_sigma_rules
                self.sigma_sync_status = {"status": "checking"}
                res = await asyncio.to_thread(
                    sync_sigma_rules,
                    BASE_DIR / "sigma_rules",
                    False,
                    min_interval_seconds,
                )
                self.sigma_sync_status = {"status": "done", **res}
                if res.get("rules_added", 0) > 0:
                    total = await asyncio.to_thread(self.reload_sigma)
                    log.info(
                        "🔄 Sigma rechargé après sync : +%d nouvelles règles (%d au total)",
                        res["rules_added"],
                        total,
                    )
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                self.sigma_sync_status = {"status": "error", "error": str(exc)}
                log.warning("Erreur sync auto Sigma : %s", exc)

        self._sigma_sync_task = asyncio.create_task(_sync())

    def reload_rules(self) -> dict[str, Any]:
        """Force le rechargement complet de tous les jeux de règles."""
        with self._lock:
            self._sigma_engine = None
            self._snort_engine = None
            self._yara_compiled = None
        sigma = self.get_sigma()
        snort = self.get_snort()
        yara_rules, yara_skipped = self.get_yara()
        return {
            "sigma": len(sigma.rules),
            "snort": len(snort.rules),
            "yara": len(yara_rules),
            "yara_skipped": yara_skipped,
        }

    def start_background_warmup(self) -> None:
        """Précharge Sigma, Snort et YARA en arrière-plan sans bloquer le démarrage."""
        if self._warmup_task is not None:
            return

        async def _warm():
            try:
                await asyncio.to_thread(self.get_sigma)
                await asyncio.to_thread(self.get_snort)
                await asyncio.to_thread(self.get_yara)
                log.info(
                    "🔥 Warmup moteurs terminé — Sigma: %s | Snort: %s | YARA: %s",
                    self.sigma_status, self.snort_status, self.yara_status,
                )
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                log.warning("Erreur warmup moteurs : %s", exc)

        self._warmup_task = asyncio.create_task(_warm())

    async def stop(self) -> None:
        for task in (self._warmup_task, self._sigma_sync_task):
            if task and not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass

    def summary(self) -> dict[str, Any]:
        sigma_count = len(self._sigma_engine.rules) if self._sigma_engine else 0
        snort_count = len(self._snort_engine.rules) if self._snort_engine else 0
        yara_count = len(self._yara_compiled[0]) if self._yara_compiled else 0
        yara_skipped = self._yara_compiled[1] if self._yara_compiled else 0
        return {
            "sigma": {"status": self.sigma_status, "loaded": sigma_count},
            "snort": {"status": self.snort_status, "loaded": snort_count},
            "yara": {"status": self.yara_status, "loaded": yara_count, "skipped": yara_skipped},
            "sigma_sync": self.sigma_sync_status,
        }


# ══════════════════════════════════════════════════════════════════════════════
# Historique persistant des analyses (SQLite)
# ══════════════════════════════════════════════════════════════════════════════

class ScanHistoryStore:
    """Stocke les résultats d'analyses récentes dans une base SQLite dédiée."""

    def __init__(self, db_path: Optional[Path] = None, max_entries: int = 250) -> None:
        self.db_path = db_path or (BASE_DIR / "donzark-history.db")
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_history (
                        id TEXT PRIMARY KEY,
                        scan_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        created_at TEXT NOT NULL,
                        result_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_history_created ON scan_history(created_at DESC)"
                )

    def record(self, scan_type: str, target: str, result: dict[str, Any]) -> str:
        """Enregistre une analyse terminée et retourne son ID."""
        scan_id = str(uuid.uuid4())
        risk = result.get("risk") or {}
        meta = result.get("meta") or {}
        risk_level = str(risk.get("level", "UNKNOWN"))
        try:
            risk_score = float(risk.get("score", 0.0) or 0.0)
        except (TypeError, ValueError):
            risk_score = 0.0
        try:
            duration_ms = int(meta.get("scan_duration_ms", 0) or 0)
        except (TypeError, ValueError):
            duration_ms = 0
        created_at = str(meta.get("scan_date") or datetime.now(timezone.utc).isoformat())
        payload = json.dumps(result, ensure_ascii=False, default=str)

        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO scan_history
                    (id, scan_type, target, risk_level, risk_score, duration_ms, created_at, result_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (scan_id, scan_type, target, risk_level, risk_score, duration_ms, created_at, payload),
                )
                # Purger les entrées les plus anciennes au-delà de max_entries
                conn.execute(
                    """
                    DELETE FROM scan_history WHERE id NOT IN (
                        SELECT id FROM scan_history ORDER BY created_at DESC LIMIT ?
                    )
                    """,
                    (self.max_entries,),
                )
        return scan_id

    def list_items(self, limit: int = 50, scan_type: Optional[str] = None) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                if scan_type:
                    rows = conn.execute(
                        """
                        SELECT id, scan_type, target, risk_level, risk_score, duration_ms, created_at
                        FROM scan_history WHERE scan_type = ?
                        ORDER BY created_at DESC LIMIT ?
                        """,
                        (scan_type, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, scan_type, target, risk_level, risk_score, duration_ms, created_at
                        FROM scan_history
                        ORDER BY created_at DESC LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
        return [dict(r) for r in rows]

    def get_item(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM scan_history WHERE id = ?",
                    (scan_id,),
                ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["result"] = json.loads(data.pop("result_json"))
        return data

    def delete_item(self, scan_id: str) -> bool:
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
                return cur.rowcount > 0

    def clear(self) -> int:
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute("DELETE FROM scan_history")
                return cur.rowcount


# ══════════════════════════════════════════════════════════════════════════════
# Gestionnaire de tâches en arrière-plan (Watch & Update Rules)
# ══════════════════════════════════════════════════════════════════════════════

async def _analyze_watch_target(target: str, timeout: int = 10, offline: Optional[bool] = None) -> dict[str, Any]:
    from sources import offline_scope
    t = target.strip()
    with offline_scope(offline):
        if is_valid_ip(t):
            from modules.ip_analyzer import analyze_ip
            return await analyze_ip(t, timeout=timeout)
        if is_valid_domain(t):
            from modules.domain_analyzer import analyze_domain
            return await analyze_domain(t, timeout=timeout)
        return {"error": f"Type de cible non supporté pour watch : '{t}' (IP ou domaine attendu)"}


class WatchManager:
    """Gère les tâches de surveillance continue (watch mode) via l'API."""

    def __init__(self) -> None:
        self._tasks: dict[str, dict[str, Any]] = {}
        self._handles: dict[str, asyncio.Task] = {}

    def create_watch(
        self,
        name: str,
        targets: list[str],
        interval_seconds: int = 300,
        timeout: int = 10,
        offline: Optional[bool] = None,
    ) -> dict[str, Any]:
        watch_id = str(uuid.uuid4())[:12]
        cleaned_targets = [t.strip() for t in targets if t.strip()]
        record = {
            "id": watch_id,
            "name": name,
            "targets": cleaned_targets,
            "interval_seconds": interval_seconds,
            "timeout": timeout,
            "offline": offline,
            "status": "running",
            "iterations": 0,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_run_at": None,
            "latest_state": {},
            "changes": [],
        }
        self._tasks[watch_id] = record
        self._handles[watch_id] = asyncio.create_task(self._run_loop(watch_id))
        return self._public_view(record)

    async def _run_loop(self, watch_id: str) -> None:
        record = self._tasks[watch_id]
        previous_state: dict[str, dict[str, Any]] = {}

        try:
            while record["status"] == "running":
                current_state: dict[str, dict[str, Any]] = {}
                for target in record["targets"]:
                    try:
                        res = await _analyze_watch_target(
                            target,
                            timeout=record["timeout"],
                            offline=record["offline"],
                        )
                        risk = res.get("risk", {})
                        level = risk.get("level", "UNKNOWN")
                        score = risk.get("score", 0.0)
                        checked_at = datetime.now(timezone.utc).isoformat()
                        current_state[target] = {
                            "level": level,
                            "score": score,
                            "checked_at": checked_at,
                        }
                        prev = previous_state.get(target, {})
                        prev_level = prev.get("level", "UNKNOWN")
                        if prev_level != "UNKNOWN" and prev_level != level:
                            record["changes"].insert(
                                0,
                                {
                                    "target": target,
                                    "previous_level": prev_level,
                                    "current_level": level,
                                    "score": score,
                                    "timestamp": checked_at,
                                },
                            )
                            record["changes"] = record["changes"][:100]
                    except Exception as exc:
                        current_state[target] = {
                            "level": "ERROR",
                            "error": str(exc),
                            "checked_at": datetime.now(timezone.utc).isoformat(),
                        }

                record["iterations"] += 1
                record["last_run_at"] = datetime.now(timezone.utc).isoformat()
                record["latest_state"] = current_state
                previous_state = current_state

                await asyncio.sleep(record["interval_seconds"])
        except asyncio.CancelledError:
            record["status"] = "stopped"
        except Exception as exc:
            record["status"] = f"error: {exc}"

    def _public_view(self, rec: dict[str, Any]) -> dict[str, Any]:
        return dict(rec)

    def list_watches(self) -> list[dict[str, Any]]:
        return [self._public_view(r) for r in self._tasks.values()]

    def get_watch(self, watch_id: str) -> Optional[dict[str, Any]]:
        rec = self._tasks.get(watch_id)
        return self._public_view(rec) if rec else None

    async def stop_watch(self, watch_id: str) -> bool:
        rec = self._tasks.get(watch_id)
        if not rec:
            return False
        rec["status"] = "stopped"
        handle = self._handles.pop(watch_id, None)
        if handle and not handle.done():
            handle.cancel()
            try:
                await handle
            except asyncio.CancelledError:
                pass
        return True

    async def delete_watch(self, watch_id: str) -> bool:
        await self.stop_watch(watch_id)
        return self._tasks.pop(watch_id, None) is not None

    async def stop_all(self) -> None:
        for wid in list(self._handles.keys()):
            await self.stop_watch(wid)


class JobManager:
    """Suivi des tâches longues ponctuelles (ex: mise à jour des règles)."""

    def __init__(self) -> None:
        self._jobs: dict[str, dict[str, Any]] = {}
        self._handles: dict[str, asyncio.Task] = {}

    def start_rules_update(self, engines: EngineRegistry) -> dict[str, Any]:
        # Single-flight : éviter deux téléchargements/extractions concurrents
        for existing in self._jobs.values():
            if existing["type"] == "rules_update" and existing["status"] == "running":
                return dict(existing)

        job_id = str(uuid.uuid4())[:12]
        job = {
            "id": job_id,
            "type": "rules_update",
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "result": None,
            "error": None,
        }
        self._jobs[job_id] = job

        async def _run():
            try:
                from scripts.update_rules import update_all_rules
                t0 = time.time()
                await asyncio.to_thread(update_all_rules)
                reloaded = await asyncio.to_thread(engines.reload_rules)
                job["status"] = "completed"
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
                job["result"] = {
                    "duration_s": round(time.time() - t0, 2),
                    "reloaded": reloaded,
                }
            except asyncio.CancelledError:
                job["status"] = "cancelled"
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
            except Exception as exc:
                job["status"] = "failed"
                job["finished_at"] = datetime.now(timezone.utc).isoformat()
                job["error"] = str(exc)

        self._handles[job_id] = asyncio.create_task(_run())
        return dict(job)

    def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
        job = self._jobs.get(job_id)
        return dict(job) if job else None

    def list_jobs(self) -> list[dict[str, Any]]:
        return list(self._jobs.values())

    async def stop_all(self) -> None:
        for handle in list(self._handles.values()):
            if not handle.done():
                handle.cancel()
                try:
                    await handle
                except asyncio.CancelledError:
                    pass
