"""
sources/urlscan.py — Source URLScan.io.
═══════════════════════════════════════
Capacités : URL ✅ | File ❌ | IP ❌ | Domain ✅ | Hash ❌
Clé API : Requise
"""

import asyncio
import time

from config import settings
from core.logger import log
from sources.base_source import BaseSource, SourceResult


class URLScanSource(BaseSource):
    """Source URLScan.io — analyse de sites web."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("urlscan")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "URLScan.io"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    def _headers(self) -> dict:
        return {"API-Key": self._api_key, "Content-Type": "application/json"}

    async def check_url(self, url: str) -> SourceResult:
        """Soumet une URL à URLScan.io pour analyse."""
        start = time.time()
        try:
            # Soumettre le scan
            data, status, error = await self._safe_request(
                "POST",
                f"{self._api_url}/scan/",
                headers=self._headers(),
                json_data={"url": url, "visibility": "unlisted"},
            )
            if error:
                return self._error_result(error, int((time.time() - start) * 1000))

            result_url = data.get("api", "")
            if not result_url:
                return self._error_result("Pas d'URL de résultat", int((time.time() - start) * 1000))

            # Attendre le résultat
            await asyncio.sleep(10)

            data2, status2, error2 = await self._safe_request(
                "GET", result_url, headers={"API-Key": self._api_key},
            )
            elapsed = int((time.time() - start) * 1000)

            if error2:
                # Le scan peut ne pas être terminé
                return SourceResult(
                    source_name=self.name, enabled=True,
                    verdict="UNKNOWN", detections="Scan en cours",
                    response_time_ms=elapsed,
                )

            verdicts = data2.get("verdicts", {})
            overall = verdicts.get("overall", {})
            malicious = overall.get("malicious", False)
            score = overall.get("score", 0)

            verdict = "MALICIOUS" if malicious else "CLEAN"
            if not malicious and score > 0:
                verdict = "SUSPICIOUS"

            return SourceResult(
                source_name=self.name, enabled=True,
                verdict=verdict,
                score=score / 100 if score else 0.0,
                detections=f"Score: {score}",
                raw={"verdicts": verdicts, "page": data2.get("page", {})},
                response_time_ms=elapsed,
            )
        except Exception as e:
            return self._error_result(str(e), int((time.time() - start) * 1000))

    async def check_domain(self, domain: str) -> SourceResult:
        """Recherche un domaine sur URLScan.io."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/search/?q=domain:{domain}",
            headers={"API-Key": self._api_key},
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        results = data.get("results", [])
        has_results = len(results) > 0

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict="UNKNOWN",
            detections=f"{len(results)} résultats trouvés",
            raw={"total_results": len(results),
                 "latest": results[0] if results else {}},
            response_time_ms=elapsed,
        )
