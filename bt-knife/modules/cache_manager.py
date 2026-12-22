"""
modules/cache_manager.py - Cache SQLite pour bt-knife.
Wrapper autour du moteur Rust (cache_rs) avec rusqlite.
"""

import json
from typing import Optional

from config import settings
from core.logger import log

import cache_rs


class CacheManager:
    """
    Gestionnaire de cache SQLite (moteur Rust).

    Usage:
        cache = CacheManager()
        cache.get("virustotal", "url", "https://example.com")
        cache.set("virustotal", "url", "https://example.com", result_dict, ttl=3600)
        cache.clear()
        cache.stats()
    """

    def __init__(self, db_path: str = None):
        self._db_path = db_path or settings.cache.db_path
        self._enabled = settings.cache.enabled
        self._engine = None

        if self._enabled:
            try:
                self._engine = cache_rs.CacheManager(self._db_path, True)
            except Exception as e:
                log.warning("Impossible d'initialiser le cache : %s", e)
                self._enabled = False

    def get(self, source: str, check_type: str, target: str) -> Optional[dict]:
        """Recupere un resultat du cache s'il existe et n'est pas expire."""
        if not self._enabled or not self._engine:
            return None
        try:
            result = self._engine.get(source, check_type, target)
            if result:
                return json.loads(result)
        except Exception as e:
            log.debug("Erreur lecture cache : %s", e)
        return None

    def set(self, source: str, check_type: str, target: str, result: dict, ttl: int = None):
        """Stocke un resultat dans le cache."""
        if not self._enabled or not self._engine:
            return

        if ttl is None:
            source_ttls = {
                "virustotal": settings.cache.ttl_vt,
                "domain": settings.cache.ttl_domain,
            }
            ttl = source_ttls.get(source, settings.cache.ttl_default)

        try:
            self._engine.set(source, check_type, target, json.dumps(result, default=str), float(ttl))
        except Exception as e:
            log.debug("Erreur ecriture cache : %s", e)

    def clear(self):
        """Vide tout le cache."""
        if self._engine:
            try:
                self._engine.clear()
                log.info("Cache vide")
            except Exception as e:
                log.warning("Erreur vidange cache : %s", e)

    def cleanup(self):
        """Supprime les entrees expirees."""
        if self._engine:
            try:
                count = self._engine.cleanup()
                log.debug("Cache nettoye : %d entrees expirees supprimees", count)
            except Exception as e:
                log.debug("Erreur nettoyage cache : %s", e)

    def stats(self) -> dict:
        """Retourne les statistiques du cache."""
        if not self._engine:
            return {"enabled": False}
        try:
            return self._engine.stats()
        except Exception as e:
            return {"enabled": True, "error": str(e)}

    def close(self):
        """Ferme la connexion SQLite."""
        if self._engine:
            self._engine.close()
            self._engine = None
