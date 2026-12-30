"""
sources/shodan.py — Source Shodan.
══════════════════════════════════
Capacités : URL ❌ | File ❌ | IP ✅ | Domain ❌ | Hash ❌
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class ShodanSource(BaseSource):
    """Source Shodan — moteur de recherche IoT / ports ouverts."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("shodan")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "Shodan"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    async def check_ip(self, ip: str) -> SourceResult:
        """Interroge Shodan pour les informations d'une IP."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/shodan/host/{ip}",
            params={"key": self._api_key},
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            if status == 404:
                return SourceResult(
                    source_name=self.name, enabled=True,
                    verdict="UNKNOWN", detections="IP non trouvée dans Shodan",
                    response_time_ms=elapsed,
                )
            return self._error_result(error, elapsed)

        ports = data.get("ports", [])
        vulns = data.get("vulns", [])
        os_info = data.get("os", "")
        org = data.get("org", "")
        country = data.get("country_code", "")

        # Extraire les banners
        banners = []
        for service in data.get("data", [])[:5]:
            banners.append({
                "port": service.get("port"),
                "transport": service.get("transport", "tcp"),
                "product": service.get("product", ""),
                "version": service.get("version", ""),
                "banner": (service.get("data", "")[:200] if service.get("data") else ""),
            })

        verdict = "CLEAN"
        if vulns:
            verdict = "SUSPICIOUS"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(len(vulns) / 10, 1.0) if vulns else 0.0,
            detections=f"{len(ports)} ports, {len(vulns)} CVEs",
            raw={
                "ports": ports,
                "vulns": vulns[:20],
                "os": os_info,
                "org": org,
                "country": country,
                "banners": banners,
                "hostnames": data.get("hostnames", []),
            },
            response_time_ms=elapsed,
        )
