"""
sources/base_source.py — Classe abstraite pour toutes les sources TI.
══════════════════════════════════════════════════════════════════════
Pour ajouter une nouvelle source :
  1. Créer sources/ma_source.py héritant de BaseSource
  2. Implémenter les méthodes check_url(), check_file_hash(), check_ip(), check_domain()
  3. Ajouter les variables dans .env.example
  4. Enregistrer dans sources/__init__.py
C'est tout. Aucune autre modification requise.
"""

import asyncio
import hashlib
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional

import aiohttp

from core.logger import log


# ══════════════════════════════════════════════════════════════════════════════
# Résultat d'une source
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class SourceResult:
    """Résultat standardisé retourné par chaque source TI."""
    source_name: str
    enabled: bool
    verdict: str = "UNKNOWN"        # CLEAN | MALICIOUS | SUSPICIOUS | UNKNOWN | ERROR | NOT_SUPPORTED
    score: Optional[float] = None
    detections: Optional[str] = None
    raw: dict = field(default_factory=dict)
    response_time_ms: int = 0
    error: Optional[str] = None
    cached: bool = False

    @property
    def is_threat(self) -> bool:
        return self.verdict in ("MALICIOUS", "SUSPICIOUS")


# ══════════════════════════════════════════════════════════════════════════════
# Rate Limiter — Contrôle le débit par source API
# ══════════════════════════════════════════════════════════════════════════════

class RateLimiter:
    """
    Sémaphore + fenêtre glissante pour limiter les requêtes par source.
    Ex: VT gratuit = 4 req/min, AbuseIPDB = 1000 req/jour.
    """

    # Limites par source (requêtes max par minute)
    _SOURCE_LIMITS = {
        "VirusTotal": 4,         # Plan gratuit = 4 req/min
        "URLScan.io": 10,
        "AbuseIPDB": 30,
        "Shodan": 5,
        "OTX AlienVault": 20,
        "ThreatFox": 30,
        "PhishTank": 10,
        "Google Safe Browsing": 30,
        "Hybrid Analysis": 5,
        "MetaDefender": 10,
        "MalwareBazaar": 30,
        "URLhaus": 30,
    }

    _semaphores: dict[str, asyncio.Semaphore] = {}
    _request_times: dict[str, list[float]] = {}

    @classmethod
    def get_semaphore(cls, source_name: str) -> asyncio.Semaphore:
        """Retourne un sémaphore par source (max concurrence = limite/min)."""
        if source_name not in cls._semaphores:
            limit = cls._SOURCE_LIMITS.get(source_name, 10)
            cls._semaphores[source_name] = asyncio.Semaphore(limit)
        return cls._semaphores[source_name]

    @classmethod
    async def wait_if_needed(cls, source_name: str):
        """
        Attend si le rate limit de la source est atteint (fenêtre glissante 60s).
        """
        limit = cls._SOURCE_LIMITS.get(source_name, 10)
        now = time.time()

        if source_name not in cls._request_times:
            cls._request_times[source_name] = []

        # Nettoyer les requêtes de plus de 60s
        cls._request_times[source_name] = [
            t for t in cls._request_times[source_name] if now - t < 60
        ]

        if len(cls._request_times[source_name]) >= limit:
            oldest = cls._request_times[source_name][0]
            wait_time = 60 - (now - oldest) + 0.5  # +0.5s de marge
            if wait_time > 0:
                log.debug(
                    "⏳ Rate limit %s : attente %.1fs (%d/%d req/min)",
                    source_name, wait_time, len(cls._request_times[source_name]), limit,
                )
                await asyncio.sleep(wait_time)

        cls._request_times[source_name].append(time.time())


# ══════════════════════════════════════════════════════════════════════════════
# Cache simple pour les réponses API
# ══════════════════════════════════════════════════════════════════════════════

class ResponseCache:
    """
    Cache mémoire des réponses API avec TTL.
    Clé = hash(source_name + method + url + body).
    Évite les requêtes redondantes lors d'analyses chaînées (PCAP → URLs → sources TI).
    """

    _cache: dict[str, tuple[float, dict, int]] = {}  # key → (timestamp, data, status)
    _ttl: int = 300  # 5 minutes

    @classmethod
    def _make_key(cls, source_name: str, method: str, url: str,
                  json_data: dict = None, form_data: dict = None,
                  params: dict = None) -> str:
        """Génère une clé de cache déterministe."""
        raw = f"{source_name}:{method}:{url}"
        if json_data:
            raw += f":{json.dumps(json_data, sort_keys=True)}"
        if form_data:
            raw += f":{json.dumps(form_data, sort_keys=True)}"
        if params:
            raw += f":{json.dumps(params, sort_keys=True)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @classmethod
    def get(cls, source_name: str, method: str, url: str,
            json_data: dict = None, form_data: dict = None,
            params: dict = None) -> Optional[tuple[dict, int]]:
        """Retourne (data, status) si en cache et non expiré."""
        key = cls._make_key(source_name, method, url, json_data, form_data, params)
        if key in cls._cache:
            ts, data, status = cls._cache[key]
            if time.time() - ts < cls._ttl:
                return data, status
            else:
                del cls._cache[key]
        return None

    @classmethod
    def set(cls, source_name: str, method: str, url: str,
            data: dict, status: int,
            json_data: dict = None, form_data: dict = None,
            params: dict = None):
        """Met en cache une réponse."""
        key = cls._make_key(source_name, method, url, json_data, form_data, params)
        cls._cache[key] = (time.time(), data, status)

    @classmethod
    def clear(cls):
        """Vide le cache."""
        cls._cache.clear()

    @classmethod
    def stats(cls) -> dict:
        """Statistiques du cache."""
        now = time.time()
        valid = sum(1 for ts, _, _ in cls._cache.values() if now - ts < cls._ttl)
        return {"total": len(cls._cache), "valid": valid, "expired": len(cls._cache) - valid}


# ══════════════════════════════════════════════════════════════════════════════
# Classe abstraite BaseSource
# ══════════════════════════════════════════════════════════════════════════════

class BaseSource(ABC):
    """
    Classe de base pour toutes les sources de threat intelligence.
    Chaque source implémente les méthodes de check pertinentes.
    Les méthodes non implémentées retournent NOT_SUPPORTED.

    Inclut :
      - Rate limiting par source (fenêtre glissante 60s)
      - Cache mémoire des réponses (TTL 5 min)
      - Retry avec backoff exponentiel (429, 500, 502, 503)
      - Acceptation de tous les codes HTTP 2xx
    """

    # Codes HTTP retryables
    _RETRYABLE_STATUS = {429, 500, 502, 503}
    _MAX_RETRIES = 3
    _BACKOFF_BASE = 1.5  # secondes

    # Vérification SSL activée par défaut.
    # Mettre à False uniquement pour les environnements corporate avec
    # certificats auto-signés (ex: proxy d'entreprise).
    _SSL_VERIFY: bool = True

    def __init__(self, api_key: str = "", api_url: str = "", timeout: int = 10):
        self._api_key = api_key
        self._api_url = api_url.rstrip("/")
        self._timeout = timeout

    @property
    @abstractmethod
    def name(self) -> str:
        """Nom de la source TI."""
        ...

    @property
    @abstractmethod
    def enabled(self) -> bool:
        """Indique si la source est activée et opérationnelle."""
        ...

    # ── Helpers ──────────────────────────────────────────────────────────

    def _not_supported(self, check_type: str) -> SourceResult:
        """Retourne un résultat NOT_SUPPORTED pour un type de check."""
        return SourceResult(
            source_name=self.name,
            enabled=self.enabled,
            verdict="NOT_SUPPORTED",
            error=f"{check_type} non supporté par {self.name}",
        )

    def _error_result(self, error: str, response_time_ms: int = 0) -> SourceResult:
        """Retourne un résultat d'erreur."""
        return SourceResult(
            source_name=self.name,
            enabled=self.enabled,
            verdict="ERROR",
            error=error,
            response_time_ms=response_time_ms,
        )

    def _get_session_timeout(self) -> aiohttp.ClientTimeout:
        """Retourne le timeout pour aiohttp (connect + read séparés)."""
        return aiohttp.ClientTimeout(
            total=self._timeout,
            connect=min(self._timeout, 5),       # Max 5s pour la connexion
            sock_read=self._timeout,
        )

    async def _safe_request(
        self,
        method: str,
        url: str,
        headers: dict = None,
        json_data: dict = None,
        form_data: dict = None,
        params: dict = None,
    ) -> tuple[Optional[dict], int, Optional[str]]:
        """
        Effectue une requête HTTP avec :
          - Vérification du cache (hit → pas de requête réseau)
          - Rate limiting par source (fenêtre glissante 60s)
          - Retry avec backoff exponentiel sur 429/500/502/503
          - Acceptation de tous les codes HTTP 2xx

        Returns:
            (response_json, status_code, error_message)
        """
        # ── 1. Vérifier le cache ─────────────────────────────────────────
        cached = ResponseCache.get(
            self.name, method, url,
            json_data=json_data, form_data=form_data, params=params,
        )
        if cached:
            data, status = cached
            log.debug("💾 Cache hit : %s %s → %d", method, url[:60], status)
            return data, status, None

        # ── 2. Rate limiting ─────────────────────────────────────────────
        await RateLimiter.wait_if_needed(self.name)

        # ── 3. Requête avec retry ────────────────────────────────────────
        last_error = None
        last_status = 0

        for attempt in range(1, self._MAX_RETRIES + 1):
            start = time.time()
            try:
                async with aiohttp.ClientSession(timeout=self._get_session_timeout()) as session:
                    kwargs = {"headers": headers or {}, "ssl": self._SSL_VERIFY}
                    if json_data:
                        kwargs["json"] = json_data
                    if form_data:
                        kwargs["data"] = form_data
                    if params:
                        kwargs["params"] = params

                    async with getattr(session, method.lower())(url, **kwargs) as resp:
                        last_status = resp.status

                        # Accepter tous les 2xx
                        if 200 <= resp.status < 300:
                            try:
                                data = await resp.json(content_type=None)
                            except Exception:
                                text = await resp.text()
                                data = {"raw_text": text}

                            # Mettre en cache
                            ResponseCache.set(
                                self.name, method, url, data, resp.status,
                                json_data=json_data, form_data=form_data, params=params,
                            )
                            return data, resp.status, None

                        # Retryable ?
                        if resp.status in self._RETRYABLE_STATUS and attempt < self._MAX_RETRIES:
                            wait = self._BACKOFF_BASE ** attempt
                            log.warning(
                                "⚠️ %s → HTTP %d (tentative %d/%d) — retry dans %.1fs",
                                self.name, resp.status, attempt, self._MAX_RETRIES, wait,
                            )
                            await asyncio.sleep(wait)
                            continue

                        # Non-retryable ou dernière tentative
                        return None, resp.status, f"HTTP {resp.status}"

            except aiohttp.ClientError as e:
                last_error = f"Erreur réseau : {type(e).__name__}"
                if attempt < self._MAX_RETRIES:
                    wait = self._BACKOFF_BASE ** attempt
                    log.warning(
                        "⚠️ %s → %s (tentative %d/%d) — retry dans %.1fs",
                        self.name, last_error, attempt, self._MAX_RETRIES, wait,
                    )
                    await asyncio.sleep(wait)
                    continue
            except Exception as e:
                last_error = f"Exception : {type(e).__name__}: {e}"
                break  # Exception inattendue → pas de retry

        return None, last_status, last_error

    # ── Méthodes de check (à implémenter par les sous-classes) ───────────

    async def check_url(self, url: str) -> SourceResult:
        """Vérifie une URL. Retourne NOT_SUPPORTED par défaut."""
        return self._not_supported("URL check")

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        """Vérifie le hash d'un fichier. Retourne NOT_SUPPORTED par défaut."""
        return self._not_supported("File hash check")

    async def check_ip(self, ip: str) -> SourceResult:
        """Vérifie une adresse IP. Retourne NOT_SUPPORTED par défaut."""
        return self._not_supported("IP check")

    async def check_domain(self, domain: str) -> SourceResult:
        """Vérifie un domaine. Retourne NOT_SUPPORTED par défaut."""
        return self._not_supported("Domain check")
