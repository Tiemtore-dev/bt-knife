"""
modules/watch_mode.py — Mode surveillance continue.
══════════════════════════════════════════════════
Surveille une liste d'URLs/IPs/domaines à intervalles réguliers.
Détecte les changements de statut et envoie des alertes.
"""

import asyncio
import json
import smtplib
import time
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path

from core.logger import log
from modules.url_analyzer import analyze_url
from modules.ip_analyzer import analyze_ip
from modules.domain_analyzer import analyze_domain
from core.utils import is_valid_ip, is_valid_domain, is_valid_url, normalize_url


async def _analyze_target(target: str, timeout: int = 10) -> dict:
    """Analyse un target selon son type."""
    target = target.strip()
    if is_valid_ip(target):
        return await analyze_ip(target, timeout=timeout)
    elif is_valid_url(target) or target.startswith("http"):
        return await analyze_url(normalize_url(target), use_ml=False, timeout=timeout)
    elif is_valid_domain(target):
        return await analyze_domain(target, timeout=timeout)
    else:
        # Tenter comme URL
        return await analyze_url(normalize_url(target), use_ml=False, timeout=timeout)


def _send_email_alert(to_email: str, subject: str, body: str):
    """Envoie une alerte par email (SMTP local)."""
    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = "bt-knife@localhost"
        msg["To"] = to_email

        with smtplib.SMTP("localhost", 25) as server:
            server.send_message(msg)
        log.info("📧 Alerte envoyée à %s", to_email)
    except Exception as e:
        log.warning("Impossible d'envoyer l'alerte email : %s", e)


async def watch(
    targets_file: str,
    interval: int = 3600,
    alert_email: str = None,
    timeout: int = 10,
    state_file: str = "bt-knife-watch-state.json",
):
    """
    Mode surveillance continue.

    Args:
        targets_file: Fichier texte avec une cible par ligne
        interval: Intervalle entre les scans (secondes)
        alert_email: Email pour les alertes (optionnel)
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

        # Alerter si des changements
        if changes and alert_email:
            body = "bt-knife — Changements détectés :\n\n"
            for c in changes:
                body += (
                    f"• {c['target']}\n"
                    f"  {c['previous_level']} → {c['current_level']} "
                    f"(score: {c['score']:.2f})\n\n"
                )
            _send_email_alert(
                alert_email,
                f"[bt-knife] {len(changes)} changement(s) détecté(s)",
                body,
            )

        previous_state = current_state

        log.info("⏳ Prochain scan dans %d secondes...", interval)
        await asyncio.sleep(interval)
