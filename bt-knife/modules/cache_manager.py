"""
modules/cache_manager.py — Cache SQLite pour bt-knife.
═══════════════════════════════════════════════════════
Stocke les résultats des API avec TTL configurable pour
éviter les requêtes redondantes et respecter les rate limits.
"""

import json
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config import settings
from core.logger import log


class CacheManager:
    """
    Gestionnaire de cache SQLite.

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
        self._conn: Optional[sqlite3.Connection] = None

        if self._enabled:
            self._init_db()

    def _init_db(self):
        """Initialise la base de données SQLite."""
        try:
            self._conn = sqlite3.connect(self._db_path)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS cache (
                    source TEXT NOT NULL,
                    check_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    result TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    PRIMARY KEY (source, check_type, target)
                )
            """)
            self._conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_expires ON cache(expires_at)
            """)
            self._conn.commit()
        except Exception as e:
            log.warning("Impossible d'initialiser le cache : %s", e)
            self._enabled = False

    def get(self, source: str, check_type: str, target: str) -> Optional[dict]:
        """
        Récupère un résultat du cache s'il existe et n'est pas expiré.

        Args:
            source: Nom de la source (ex: "virustotal")
            check_type: Type de check (ex: "url", "ip")
            target: Cible (ex: "https://example.com")

        Returns:
            Dict du résultat ou None si absent/expiré
        """
        if not self._enabled or not self._conn:
            return None

        try:
            now = time.time()
            cursor = self._conn.execute(
                "SELECT result FROM cache WHERE source=? AND check_type=? AND target=? AND expires_at > ?",
                (source, check_type, target, now),
            )
            row = cursor.fetchone()
            if row:
                return json.loads(row[0])
        except Exception as e:
            log.debug("Erreur lecture cache : %s", e)

        return None

    def set(self, source: str, check_type: str, target: str, result: dict, ttl: int = None):
        """
        Stocke un résultat dans le cache.

        Args:
            source: Nom de la source
            check_type: Type de check
            target: Cible
            result: Résultat à stocker
            ttl: Time-To-Live en secondes (défaut: selon la source)
        """
        if not self._enabled or not self._conn:
            return

        if ttl is None:
            # TTL par source
            source_ttls = {
                "virustotal": settings.cache.ttl_vt,
                "domain": settings.cache.ttl_domain,
            }
            ttl = source_ttls.get(source, settings.cache.ttl_default)

        try:
            now = time.time()
            self._conn.execute(
                """INSERT OR REPLACE INTO cache (source, check_type, target, result, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (source, check_type, target, json.dumps(result, default=str),
                 now, now + ttl),
            )
            self._conn.commit()
        except Exception as e:
            log.debug("Erreur écriture cache : %s", e)

    def clear(self):
        """Vide tout le cache."""
        if not self._conn:
            return
        try:
            self._conn.execute("DELETE FROM cache")
            self._conn.commit()
            log.info("🗑️ Cache vidé")
        except Exception as e:
            log.warning("Erreur vidange cache : %s", e)

    def cleanup(self):
        """Supprime les entrées expirées."""
        if not self._conn:
            return
        try:
            now = time.time()
            cursor = self._conn.execute(
                "DELETE FROM cache WHERE expires_at <= ?", (now,)
            )
            self._conn.commit()
            log.debug("Cache nettoyé : %d entrées expirées supprimées", cursor.rowcount)
        except Exception as e:
            log.debug("Erreur nettoyage cache : %s", e)

    def stats(self) -> dict:
        """Retourne les statistiques du cache."""
        if not self._conn:
            return {"enabled": False}

        try:
            now = time.time()

            # Total entries
            total = self._conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]

            # Active entries
            active = self._conn.execute(
                "SELECT COUNT(*) FROM cache WHERE expires_at > ?", (now,)
            ).fetchone()[0]

            # Expired entries
            expired = total - active

            # Par source
            sources = {}
            for row in self._conn.execute(
                "SELECT source, COUNT(*) FROM cache WHERE expires_at > ? GROUP BY source",
                (now,),
            ):
                sources[row[0]] = row[1]

            # Taille de la base
            db_size = Path(self._db_path).stat().st_size if Path(self._db_path).exists() else 0

            return {
                "enabled": True,
                "db_path": self._db_path,
                "db_size_bytes": db_size,
                "total_entries": total,
                "active_entries": active,
                "expired_entries": expired,
                "by_source": sources,
            }
        except Exception as e:
            return {"enabled": True, "error": str(e)}

    def close(self):
        """Ferme la connexion SQLite."""
        if self._conn:
            self._conn.close()
            self._conn = None
