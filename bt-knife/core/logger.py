"""
core/logger.py — Logger centralisé avec Rich console + fichier.
══════════════════════════════════════════════════════════════════
- Affichage coloré via Rich Console
- Écriture simultanée dans un fichier de log
- Masquage automatique des secrets (clés API)
- Jamais de print() direct — toujours passer par ce module
"""

import logging
import os
import re
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.logging import RichHandler
from rich.theme import Theme

# ── Thème personnalisé bt-knife ──────────────────────────────────────────────
BT_THEME = Theme({
    "info":       "cyan",
    "warning":    "yellow bold",
    "error":      "red bold",
    "success":    "green bold",
    "malicious":  "red bold",
    "suspicious": "yellow",
    "clean":      "green",
    "header":     "bold magenta",
    "dim":        "dim",
})

# ── Console Rich globale ────────────────────────────────────────────────────
console = Console(theme=BT_THEME, stderr=True)

# ── Regex pour masquer les secrets dans les logs ─────────────────────────────
_SECRET_PATTERNS = [
    re.compile(r"((?:api[_-]?key|apikey|token|secret|password|auth)[=:\s]+)(['\"]?)(\S{8,})\2", re.IGNORECASE),
    re.compile(r"(x-apikey:\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(Auth-Key:\s*)(\S+)", re.IGNORECASE),
    re.compile(r"(Bearer\s+)(\S+)", re.IGNORECASE),
]


def _mask_secrets(message: str) -> str:
    """Masque automatiquement les valeurs de clés API dans un message."""
    for pattern in _SECRET_PATTERNS:
        message = pattern.sub(lambda m: m.group(0)[:len(m.group(1)) + 4] + "****", message)
    return message


class SecretMaskingFilter(logging.Filter):
    """Filtre de logging qui masque les secrets dans tous les messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _mask_secrets(record.msg)
        if record.args:
            masked_args = []
            for arg in record.args:
                if isinstance(arg, str):
                    masked_args.append(_mask_secrets(arg))
                else:
                    masked_args.append(arg)
            record.args = tuple(masked_args)
        return True


def setup_logger(
    name: str = "bt-knife",
    level: str = "INFO",
    log_file: Optional[str] = None,
) -> logging.Logger:
    """
    Configure et retourne le logger centralisé bt-knife.

    Args:
        name: Nom du logger
        level: Niveau de log (DEBUG, INFO, WARNING, ERROR)
        log_file: Chemin optionnel vers le fichier de log

    Returns:
        Logger configuré avec Rich + fichier
    """
    logger = logging.getLogger(name)

    # Éviter les handlers dupliqués si appelé plusieurs fois
    if logger.handlers:
        return logger

    log_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(log_level)

    # ── Filtre de masquage des secrets ───────────────────────────────────
    secret_filter = SecretMaskingFilter()

    # ── Handler Rich Console ────────────────────────────────────────────
    rich_handler = RichHandler(
        console=console,
        show_time=True,
        show_path=False,
        rich_tracebacks=True,
        tracebacks_show_locals=False,
        markup=True,
    )
    rich_handler.setLevel(log_level)
    rich_handler.addFilter(secret_filter)
    logger.addHandler(rich_handler)

    # ── Handler Fichier (optionnel) ─────────────────────────────────────
    if log_file:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        file_handler = logging.FileHandler(str(log_path), encoding="utf-8")
        file_handler.setLevel(log_level)
        file_handler.addFilter(secret_filter)
        file_formatter = logging.Formatter(
            "%(asctime)s │ %(levelname)-8s │ %(name)s │ %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    # Empêcher la propagation vers le root logger
    logger.propagate = False

    return logger


# ── Logger par défaut ────────────────────────────────────────────────────────
_log_level = os.getenv("LOG_LEVEL", "INFO")
_log_file = os.getenv("LOG_FILE", "")
log = setup_logger(level=_log_level, log_file=_log_file or None)
