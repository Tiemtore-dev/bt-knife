"""
sources/__init__.py — Registre des sources TI de bt-knife.
══════════════════════════════════════════════════════════
Auto-découverte et instanciation des sources activées.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator, Optional

from core.logger import log
from sources.base_source import BaseSource, SourceResult

# ── Drapeau mode hors-ligne ──────────────────────────────────────────────────
# Lorsque OFFLINE_MODE est True, aucune source TI externe n'est interrogée.
OFFLINE_MODE: bool = False
_OFFLINE_OVERRIDE: ContextVar[Optional[bool]] = ContextVar("bt_knife_offline_override", default=None)


def set_offline_mode(enabled: bool = True) -> None:
    """Active ou désactive le mode hors-ligne (aucun appel API externe)."""
    global OFFLINE_MODE
    OFFLINE_MODE = enabled
    if enabled:
        log.info("🔒 Mode OFFLINE activé — aucun appel API externe")


def is_offline() -> bool:
    """Retourne l'état effectif du mode hors-ligne pour le contexte courant."""
    override = _OFFLINE_OVERRIDE.get()
    if override is not None:
        return override
    return OFFLINE_MODE


@contextmanager
def offline_scope(offline: Optional[bool]) -> Iterator[None]:
    """Applique un override hors-ligne isolé au contexte asynchrone courant."""
    if offline is None:
        yield
        return
    token = _OFFLINE_OVERRIDE.set(offline)
    try:
        yield
    finally:
        _OFFLINE_OVERRIDE.reset(token)


# ── Import de toutes les sources ─────────────────────────────────────────────
from sources.virustotal import VirusTotalSource
from sources.urlscan import URLScanSource
from sources.abuseipdb import AbuseIPDBSource
from sources.shodan import ShodanSource
from sources.otx_alienvault import OTXAlienVaultSource
from sources.threatfox import ThreatFoxSource
from sources.phishtank import PhishTankSource
from sources.google_safebrowsing import GoogleSafeBrowsingSource
from sources.hybrid_analysis import HybridAnalysisSource
from sources.metadefender import MetaDefenderSource
from sources.malwarebazaar import MalwareBazaarSource
from sources.urlhaus import URLhausSource

# ── Registre des classes de sources ──────────────────────────────────────────
SOURCE_CLASSES = [
    VirusTotalSource,
    URLScanSource,
    AbuseIPDBSource,
    ShodanSource,
    OTXAlienVaultSource,
    ThreatFoxSource,
    PhishTankSource,
    GoogleSafeBrowsingSource,
    HybridAnalysisSource,
    MetaDefenderSource,
    MalwareBazaarSource,
    URLhausSource,
]


def get_all_sources(timeout: int = 10) -> list[BaseSource]:
    """Instancie toutes les sources (activées ou non)."""
    sources = []
    for cls in SOURCE_CLASSES:
        try:
            source = cls(timeout=timeout)
            sources.append(source)
        except Exception as e:
            log.warning("Impossible d'instancier la source %s : %s", cls.__name__, e)
    return sources


def get_enabled_sources(timeout: int = 10) -> list[BaseSource]:
    """Retourne uniquement les sources activées et opérationnelles.

    Si OFFLINE_MODE (ou son override contextuel) est actif, retourne une liste vide.
    """
    if is_offline():
        log.debug("Mode OFFLINE : aucune source TI interrogée")
        return []

    enabled = []
    disabled = []
    for source in get_all_sources(timeout):
        if source.enabled:
            enabled.append(source)
        else:
            disabled.append(source.name)

    if disabled:
        log.debug("Sources désactivées : %s", ", ".join(disabled))

    return enabled


def get_source_by_name(name: str, timeout: int = 10) -> Optional[BaseSource]:
    """Retourne une source par son nom."""
    for source in get_all_sources(timeout):
        if source.name.lower() == name.lower():
            return source
    return None
