"""
sources/hybrid_analysis.py — Source Hybrid Analysis.
═══════════════════════════════════════════════════
Capacités : URL ❌ | File ✅ | IP ❌ | Domain ❌ | Hash ✅
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class HybridAnalysisSource(BaseSource):
    """Source Hybrid Analysis — sandbox d'analyse de malware."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("hybrid_analysis")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "Hybrid Analysis"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    def _headers(self) -> dict:
        return {
            "api-key": self._api_key,
            "Accept": "application/json",
            "User-Agent": "Falcon Sandbox",
        }

    async def check_file_hash(self, sha256: str, **kwargs) -> SourceResult:
        """Recherche un hash sur Hybrid Analysis."""
        start = time.time()
        data, status, error = await self._safe_request(
            "POST",
            f"{self._api_url}/search/hash",
            headers={**self._headers(), "Content-Type": "application/x-www-form-urlencoded"},
            form_data=f"hash={sha256}",
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        if not data or (isinstance(data, list) and len(data) == 0):
            return SourceResult(
                source_name=self.name, enabled=True,
                verdict="UNKNOWN", detections="Non trouvé",
                response_time_ms=elapsed,
            )

        # Prendre le premier résultat
        result = data[0] if isinstance(data, list) else data
        threat_score = result.get("threat_score", 0)
        verdict_val = result.get("verdict", "")
        vx_family = result.get("vx_family", "")

        if verdict_val == "malicious" or threat_score >= 70:
            verdict = "MALICIOUS"
        elif verdict_val == "suspicious" or threat_score >= 30:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=threat_score / 100 if threat_score else 0.0,
            detections=f"Score: {threat_score}/100" + (f" — {vx_family}" if vx_family else ""),
            raw={
                "threat_score": threat_score,
                "verdict": verdict_val,
                "vx_family": vx_family,
                "type": result.get("type", ""),
                "environment": result.get("environment_description", ""),
            },
            response_time_ms=elapsed,
        )
