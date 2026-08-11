"""
sources/otx_alienvault.py — Source OTX AlienVault.
══════════════════════════════════════════════════
Capacités : URL ✅ | File ✅ | IP ✅ | Domain ✅ | Hash ✅
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class OTXAlienVaultSource(BaseSource):
    """Source OTX AlienVault — plateforme de partage de Threat Intelligence."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("otx")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "OTX AlienVault"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    def _headers(self) -> dict:
        return {"X-OTX-API-KEY": self._api_key, "Accept": "application/json"}

    def _evaluate_pulses(self, data: dict) -> tuple[str, int]:
        """Évalue le verdict à partir des pulses OTX."""
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        if pulse_count == 0:
            pulses = data.get("pulses", [])
            pulse_count = len(pulses) if pulses else 0

        if pulse_count >= 3:
            return "MALICIOUS", pulse_count
        elif pulse_count >= 1:
            return "SUSPICIOUS", pulse_count
        return "CLEAN", pulse_count

    async def check_url(self, url: str) -> SourceResult:
        """Vérifie une URL sur OTX."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/indicators/url/{url}/general",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        verdict, pulse_count = self._evaluate_pulses(data)
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(pulse_count / 10, 1.0),
            detections=f"{pulse_count} pulses",
            raw={"pulse_count": pulse_count, "alexa": data.get("alexa", "")},
            response_time_ms=elapsed,
        )

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        """Vérifie un hash sur OTX."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/indicators/file/{sha256}/general",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        verdict, pulse_count = self._evaluate_pulses(data)
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(pulse_count / 10, 1.0),
            detections=f"{pulse_count} pulses",
            raw={"pulse_count": pulse_count},
            response_time_ms=elapsed,
        )

    async def check_ip(self, ip: str) -> SourceResult:
        """Vérifie une IP sur OTX."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/indicators/IPv4/{ip}/general",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        verdict, pulse_count = self._evaluate_pulses(data)
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(pulse_count / 10, 1.0),
            detections=f"{pulse_count} pulses",
            raw={
                "pulse_count": pulse_count,
                "country_name": data.get("country_name", ""),
                "asn": data.get("asn", ""),
            },
            response_time_ms=elapsed,
        )

    async def check_domain(self, domain: str) -> SourceResult:
        """Vérifie un domaine sur OTX."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/indicators/domain/{domain}/general",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        verdict, pulse_count = self._evaluate_pulses(data)
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(pulse_count / 10, 1.0),
            detections=f"{pulse_count} pulses",
            raw={
                "pulse_count": pulse_count,
                "alexa": data.get("alexa", ""),
                "whois": data.get("whois", ""),
            },
            response_time_ms=elapsed,
        )
