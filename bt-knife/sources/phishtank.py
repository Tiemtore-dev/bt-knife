"""
sources/phishtank.py — Source PhishTank.
═══════════════════════════════════════
Capacités : URL ✅ | File ❌ | IP ❌ | Domain ❌ | Hash ❌
Clé API : Non requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class PhishTankSource(BaseSource):
    """Source PhishTank — base de données communautaire de phishing."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("phishtank")
        super().__init__(api_key="", api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "PhishTank"

    @property
    def enabled(self) -> bool:
        return self._cfg.enabled

    async def check_url(self, url: str) -> SourceResult:
        """Vérifie si une URL est dans la base PhishTank."""
        start = time.time()
        data, status, error = await self._safe_request(
            "POST",
            self._cfg.api_url,
            form_data={"url": url, "format": "json", "app_key": ""},
            headers={
                "User-Agent": "phishtank/bt-knife",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        results = data.get("results", {})
        # PhishTank retourne les booléens sous forme de strings ("true"/"false")
        in_db = str(results.get("in_database", "false")).lower() in ("true", "1")
        verified = str(results.get("verified", "false")).lower() in ("true", "1")
        valid = str(results.get("valid", "true")).lower() in ("true", "1")
        is_phish = in_db and verified and valid

        if is_phish:
            verdict = "MALICIOUS"
            detail = "Phishing vérifié ✓"
        elif in_db and not verified:
            verdict = "SUSPICIOUS"
            detail = "Dans la base, non vérifié"
        elif in_db and verified and not valid:
            verdict = "CLEAN"
            detail = "Ancienne entrée phishing (invalidée)"
        else:
            verdict = "CLEAN"
            detail = "Non trouvé"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=1.0 if is_phish else (0.5 if in_db else 0.0),
            detections=detail,
            raw={
                "in_database": in_db,
                "verified": verified,
                "valid": valid,
                "phish_id": results.get("phish_id", ""),
                "phish_detail_page": results.get("phish_detail_page", ""),
            },
            response_time_ms=elapsed,
        )
