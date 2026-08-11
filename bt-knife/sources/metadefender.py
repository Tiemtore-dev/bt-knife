"""
sources/metadefender.py — Source MetaDefender (OPSWAT).
═══════════════════════════════════════════════════════
Capacités : URL ✅ | File ✅ | IP ✅ | Domain ✅ | Hash ✅
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class MetaDefenderSource(BaseSource):
    """Source MetaDefender — multi-scan antivirus OPSWAT."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("metadefender")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "MetaDefender"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    def _headers(self) -> dict:
        return {"apikey": self._api_key, "Accept": "application/json"}

    def _evaluate_scan(self, scan_results: dict) -> tuple[str, str, float]:
        """Évalue les résultats de scan MetaDefender."""
        total_avs = scan_results.get("total_avs", 0)
        total_detected = scan_results.get("total_detected_avs", 0)

        if total_avs == 0:
            return "UNKNOWN", "Aucun moteur", 0.0

        ratio = total_detected / total_avs
        if ratio >= 0.1:
            verdict = "MALICIOUS"
        elif total_detected >= 1:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return verdict, f"{total_detected}/{total_avs}", ratio

    async def check_url(self, url: str) -> SourceResult:
        """Vérifie une URL sur MetaDefender."""
        start = time.time()
        data, status, error = await self._safe_request(
            "POST",
            f"{self._api_url}/url",
            headers={**self._headers(), "Content-Type": "application/json"},
            json_data={"url": [url]},
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        lookup_results = data.get("lookup_results", {})
        sources = lookup_results.get("sources", [])
        detected = [s for s in sources if s.get("assessment", "").lower() in ("phishing", "malware", "suspicious")]

        verdict = "MALICIOUS" if detected else "CLEAN"
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=len(detected) / max(len(sources), 1),
            detections=f"{len(detected)}/{len(sources)} sources",
            raw={"sources": sources},
            response_time_ms=elapsed,
        )

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        """Recherche un hash sur MetaDefender."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/hash/{sha256}",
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

        scan_results = data.get("scan_results", {})
        verdict, detections, score = self._evaluate_scan(scan_results)

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict, score=score, detections=detections,
            raw={"scan_results": scan_results,
                 "file_info": data.get("file_info", {})},
            response_time_ms=elapsed,
        )

    async def check_ip(self, ip: str) -> SourceResult:
        """Vérifie une IP sur MetaDefender."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/ip/{ip}",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        geo = data.get("geo_info", {})
        lookup = data.get("lookup_results", {})
        sources = lookup.get("sources", [])
        detected = [s for s in sources if s.get("assessment", "").lower() != "clean"]

        verdict = "MALICIOUS" if detected else "CLEAN"
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=len(detected) / max(len(sources), 1),
            detections=f"{len(detected)}/{len(sources)} sources",
            raw={"geo_info": geo, "sources": sources},
            response_time_ms=elapsed,
        )

    async def check_domain(self, domain: str) -> SourceResult:
        """Vérifie un domaine sur MetaDefender."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/domain/{domain}",
            headers=self._headers(),
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        lookup = data.get("lookup_results", {})
        sources = lookup.get("sources", [])
        detected = [s for s in sources if s.get("assessment", "").lower() != "clean"]

        verdict = "MALICIOUS" if detected else "CLEAN"
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=len(detected) / max(len(sources), 1),
            detections=f"{len(detected)}/{len(sources)} sources",
            raw={"sources": sources},
            response_time_ms=elapsed,
        )
