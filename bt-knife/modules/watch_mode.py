"""
modules/watch_mode.py — Mode surveillance continue.
══════════════════════════════════════════════════
Surveille une liste d'URLs/IPs/domaines à intervalles réguliers.
Détecte les changements de statut et envoie des alertes.
"""

import asyncio
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from core.logger import log
from modules.ip_analyzer import analyze_ip
from modules.domain_analyzer import analyze_domain
from core.utils import is_valid_ip, is_valid_domain


async def _analyze_target(target: str, timeout: int = 10) -> dict:
    """Analyse un target selon son type (IP ou domaine)."""
    target = target.strip()
    if is_valid_ip(target):
        return await analyze_ip(target, timeout=timeout)
    elif is_valid_domain(target):
        return await analyze_domain(target, timeout=timeout)
    else:
        return {"error": f"Type de cible non supporté : '{target}' (IP ou domaine attendu)"}


async def watch(
    targets_file: str,
    interval: int = 3600,
    timeout: int = 10,
    state_file: str = "bt-knife-watch-state.json",
):
    """
    Mode surveillance continue.

    Args:
        targets_file: Fichier texte avec une cible par ligne
        interval: Intervalle entre les scans (secondes)
        timeout: Timeout par source
        state_file: Fichier pour sauvegarder l'état précédent
    """
    path = Path(targets_file)
    if not path.exists():
        log.error("Fichier de cibles introuvable : %s", targets_file)
        return

    with open(path, "r", encoding="utf-8") as f:
        targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not targets:
        log.error("Aucune cible dans le fichier %s", targets_file)
        return

    log.info("👁️ Mode surveillance : %d cibles, intervalle %ds", len(targets), interval)

    # Charger l'état précédent
    previous_state = {}
    state_path = Path(state_file)
    if state_path.exists():
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                previous_state = json.load(f)
        except Exception:
            pass

    iteration = 0
    while True:
        iteration += 1
        log.info("🔄 Scan #%d — %s", iteration, datetime.now(timezone.utc).isoformat())

        current_state = {}
        changes = []

        for target in targets:
            try:
                result = await _analyze_target(target, timeout=timeout)
                risk = result.get("risk", {})
                level = risk.get("level", "UNKNOWN")
                score = risk.get("score", 0.0)

                current_state[target] = {
                    "level": level,
                    "score": score,
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                }

                # Comparer avec l'état précédent
                prev = previous_state.get(target, {})
                prev_level = prev.get("level", "UNKNOWN")

                if prev_level != level and prev_level != "UNKNOWN":
                    change = {
                        "target": target,
                        "previous_level": prev_level,
                        "current_level": level,
                        "score": score,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    changes.append(change)
                    log.warning(
                        "⚠️ CHANGEMENT : %s — %s → %s (score: %.2f)",
                        target, prev_level, level, score,
                    )

            except Exception as e:
                log.error("Erreur analyse %s : %s", target, e)
                current_state[target] = {
                    "level": "ERROR",
                    "error": str(e),
                    "checked_at": datetime.now(timezone.utc).isoformat(),
                }

        # Sauvegarder l'état
        with open(state_path, "w", encoding="utf-8") as f:
            json.dump(current_state, f, ensure_ascii=False, indent=2)

        previous_state = current_state

        log.info("⏳ Prochain scan dans %d secondes...", interval)
        await asyncio.sleep(interval)
