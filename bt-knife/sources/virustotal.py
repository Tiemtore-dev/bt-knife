"""
sources/virustotal.py — Source VirusTotal v3.
═══════════════════════════════════════════════
Capacités : URL ✅ | File ✅ | IP ✅ | Domain ✅ | Hash ✅
Clé API : Requise
"""

import asyncio
import base64
import time

from config import settings
from core.logger import log
from sources.base_source import BaseSource, SourceResult


class VirusTotalSource(BaseSource):
    """Source VirusTotal v3 — moteur multi-scan antivirus."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("virustotal")
        super().__init__(
            api_key=cfg.api_key,
            api_url=cfg.api_url,
            timeout=timeout,
        )
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "VirusTotal"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    def _headers(self) -> dict:
        return {"x-apikey": self._api_key, "Accept": "application/json"}

    async def check_url(self, url: str) -> SourceResult:
        """Soumet une URL à VirusTotal v3 et récupère le rapport."""
        start = time.time()
        try:
            # Étape 1 : soumettre l'URL
            data, status, error = await self._safe_request(
                "POST",
                f"{self._api_url}/urls",
                headers={**self._headers(), "Content-Type": "application/x-www-form-urlencoded"},
                form_data=f"url={url}",
            )
            if error:
                return self._error_result(error, int((time.time() - start) * 1000))

            analysis_id = data.get("data", {}).get("id", "")
            if not analysis_id:
                return self._error_result("Pas d'ID d'analyse retourné", int((time.time() - start) * 1000))

            # Attendre un peu pour laisser VirusTotal analyser
            await asyncio.sleep(2)

            # Étape 2 : récupérer le rapport
            data2, status2, error2 = await self._safe_request(
                "GET",
                f"{self._api_url}/analyses/{analysis_id}",
                headers=self._headers(),
            )
            if error2:
                return self._error_result(error2, int((time.time() - start) * 1000))

            stats = data2.get("data", {}).get("attributes", {}).get("stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total = sum(stats.values())
            elapsed = int((time.time() - start) * 1000)

            verdict = "CLEAN"
            if malicious >= 2:
                verdict = "MALICIOUS"
            elif malicious >= 1 or suspicious >= 2:
                verdict = "SUSPICIOUS"

            return SourceResult(
                source_name=self.name,
                enabled=True,
                verdict=verdict,
                score=malicious / max(total, 1),
                detections=f"{malicious}/{total}",
                raw=stats,
                response_time_ms=elapsed,
            )
        except Exception as e:
            return self._error_result(str(e), int((time.time() - start) * 1000))

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        """Recherche un hash de fichier sur VirusTotal."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/files/{sha256}",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            if status == 404:
                return SourceResult(
                    source_name=self.name, enabled=True,
                    verdict="UNKNOWN", detections="Non trouvé",
                    response_time_ms=elapsed,
                )
            return self._error_result(error, elapsed)

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())

        verdict = "CLEAN"
        if malicious >= 2:
            verdict = "MALICIOUS"
        elif malicious >= 1:
            verdict = "SUSPICIOUS"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=malicious / max(total, 1),
            detections=f"{malicious}/{total}",
            raw={"stats": stats, "type_description": attrs.get("type_description", "")},
            response_time_ms=elapsed,
        )

    async def check_ip(self, ip: str) -> SourceResult:
        """Vérifie une adresse IP sur VirusTotal."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/ip_addresses/{ip}",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())

        verdict = "CLEAN"
        if malicious >= 2:
            verdict = "MALICIOUS"
        elif malicious >= 1:
            verdict = "SUSPICIOUS"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=malicious / max(total, 1),
            detections=f"{malicious}/{total}",
            raw={"stats": stats, "country": attrs.get("country", ""),
                 "as_owner": attrs.get("as_owner", "")},
            response_time_ms=elapsed,
        )

    async def check_domain(self, domain: str) -> SourceResult:
        """Vérifie un domaine sur VirusTotal."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/domains/{domain}",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())

        verdict = "CLEAN"
        if malicious >= 2:
            verdict = "MALICIOUS"
        elif malicious >= 1:
            verdict = "SUSPICIOUS"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=malicious / max(total, 1),
            detections=f"{malicious}/{total}",
            raw={"stats": stats, "registrar": attrs.get("registrar", ""),
                 "creation_date": str(attrs.get("creation_date", ""))},
            response_time_ms=elapsed,
        )
