"""
sources/urlhaus.py — Source URLhaus (abuse.ch).
══════════════════════════════════════════════
Capacités : URL ✅ | File ❌ | IP ❌ | Domain ✅ | Hash ❌
Clé API : Auth-Key abuse.ch
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class URLhausSource(BaseSource):
    """Source URLhaus — base d'URLs malveillantes d'abuse.ch (Auth-Key requis depuis 2025)."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("urlhaus")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "URLhaus"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    async def check_url(self, url: str) -> SourceResult:
        """Vérifie si une URL est dans URLhaus."""
        start = time.time()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self._api_key:
            headers["Auth-Key"] = self._api_key
        data, status, error = await self._safe_request(
            "POST",
            f"{self._api_url}/url/",
            form_data={"url": url},
            headers=headers,
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        query_status = data.get("query_status", "")
        if query_status != "is_listed":
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="CLEAN",
                detections=query_status,
                response_time_ms=elapsed,
            )

        threat = data.get("threat", "")
        tags = data.get("tags") or []
        url_status = data.get("url_status", "")

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict="MALICIOUS",
            score=1.0,
            detections=f"{threat}" if threat else "URL malveillante",
            raw={
                "threat": threat,
                "tags": tags,
                "url_status": url_status,
                "date_added": data.get("date_added", ""),
                "reporter": data.get("reporter", ""),
                "payloads": data.get("payloads", [])[:5],
            },
            response_time_ms=elapsed,
        )

    async def check_domain(self, domain: str) -> SourceResult:
        """Recherche un domaine dans URLhaus."""
        start = time.time()
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self._api_key:
            headers["Auth-Key"] = self._api_key
        data, status, error = await self._safe_request(
            "POST",
            f"{self._api_url}/host/",
            form_data={"host": domain},
            headers=headers,
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        query_status = data.get("query_status", "")
        urls = data.get("urls", [])
        url_count = data.get("url_count", len(urls))

        if query_status == "no_results" or url_count == 0:
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="CLEAN", detections="Non trouvé",
                response_time_ms=elapsed,
            )

        # Compter les URLs actives
        active = [u for u in urls if u.get("url_status") == "online"]

        verdict = "MALICIOUS" if active else "SUSPICIOUS"
        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=min(url_count / 10, 1.0),
            detections=f"{url_count} URLs ({len(active)} actives)",
            raw={
                "url_count": url_count,
                "active_count": len(active),
                "urls": urls[:5],
            },
            response_time_ms=elapsed,
        )
