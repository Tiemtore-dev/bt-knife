"""
sources/google_safebrowsing.py — Source Google Safe Browsing v4.
════════════════════════════════════════════════════════════════
Capacités : URL ✅ | File ❌ | IP ❌ | Domain ✅ | Hash ❌
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class GoogleSafeBrowsingSource(BaseSource):
    """Source Google Safe Browsing v4 — détection de malware et phishing."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("google_safebrowsing")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "Google Safe Browsing"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    async def _lookup(self, url: str) -> SourceResult:
        """Vérifie une URL/domaine via Google Safe Browsing v4."""
        start = time.time()
        payload = {
            "client": {"clientId": "bt-knife", "clientVersion": "1.0.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE", "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        data, status, error = await self._safe_request(
            "POST",
            f"{self._api_url}/threatMatches:find",
            params={"key": self._api_key},
            json_data=payload,
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        matches = data.get("matches", [])
        threat_types = list(set(m.get("threatType", "") for m in matches))

        if matches:
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="MALICIOUS",
                score=1.0,
                detections=", ".join(threat_types),
                raw={"matches": matches, "threat_types": threat_types},
                response_time_ms=elapsed,
            )
        else:
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="CLEAN",
                score=0.0,
                detections="Aucune menace détectée",
                raw={},
                response_time_ms=elapsed,
            )

    async def check_url(self, url: str) -> SourceResult:
        return await self._lookup(url)

    async def check_domain(self, domain: str) -> SourceResult:
        return await self._lookup(f"https://{domain}/")
