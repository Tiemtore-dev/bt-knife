"""
sources/threatfox.py — Source ThreatFox (abuse.ch).
═══════════════════════════════════════════════════
Capacités : URL ✅ | File ✅ | IP ✅ | Domain ✅ | Hash ✅
Clé API : Auth-Key abuse.ch
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class ThreatFoxSource(BaseSource):
    """Source ThreatFox — base d'IOCs d'abuse.ch (Auth-Key requis depuis 2025)."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("threatfox")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "ThreatFox"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    async def _search_ioc(self, ioc_value: str, ioc_type: str) -> SourceResult:
        """Recherche un IOC dans ThreatFox."""
        start = time.time()
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Auth-Key"] = self._api_key
        data, status, error = await self._safe_request(
            "POST",
            self._api_url + "/",
            json_data={"query": "search_ioc", "search_term": ioc_value},
            headers=headers,
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        query_status = data.get("query_status", "")
        iocs = data.get("data", [])

        if query_status == "no_result" or not iocs:
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="CLEAN",
                detections="Non trouvé",
                response_time_ms=elapsed,
            )

        # IOC trouvé — analyser les résultats
        malware_families = list(set(
            ioc.get("malware", "") for ioc in iocs if ioc.get("malware")
        ))
        threat_types = list(set(
            ioc.get("threat_type", "") for ioc in iocs if ioc.get("threat_type")
        ))
        confidence_levels = [ioc.get("confidence_level", 0) for ioc in iocs]
        max_confidence = max(confidence_levels) if confidence_levels else 0

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict="MALICIOUS",
            score=max_confidence / 100 if max_confidence else 0.8,
            detections=f"IOC trouvé — {', '.join(malware_families[:3])}",
            raw={
                "ioc_count": len(iocs),
                "malware_families": malware_families,
                "threat_types": threat_types,
                "max_confidence": max_confidence,
            },
            response_time_ms=elapsed,
        )

    async def check_url(self, url: str) -> SourceResult:
        return await self._search_ioc(url, "url")

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        return await self._search_ioc(sha256, "hash")

    async def check_ip(self, ip: str) -> SourceResult:
        return await self._search_ioc(ip, "ip")

    async def check_domain(self, domain: str) -> SourceResult:
        return await self._search_ioc(domain, "domain")
