"""
sources/abuseipdb.py — Source AbuseIPDB.
═══════════════════════════════════════
Capacités : URL ❌ | File ❌ | IP ✅ | Domain ❌ | Hash ❌
Clé API : Requise
"""

import time

from config import settings
from sources.base_source import BaseSource, SourceResult


class AbuseIPDBSource(BaseSource):
    """Source AbuseIPDB — vérification d'IPs abusives."""

    def __init__(self, timeout: int = 10):
        cfg = settings.get_source("abuseipdb")
        super().__init__(api_key=cfg.api_key, api_url=cfg.api_url, timeout=timeout)
        self._cfg = cfg

    @property
    def name(self) -> str:
        return "AbuseIPDB"

    @property
    def enabled(self) -> bool:
        return self._cfg.is_available

    async def check_ip(self, ip: str) -> SourceResult:
        """Vérifie le score d'abus d'une IP sur AbuseIPDB."""
        start = time.time()
        data, status, error = await self._safe_request(
            "GET",
            f"{self._api_url}/check",
            headers={"Key": self._api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
        )
        elapsed = int((time.time() - start) * 1000)

        if error:
            return self._error_result(error, elapsed)

        info = data.get("data", {})
        abuse_score = info.get("abuseConfidenceScore", 0)
        total_reports = info.get("totalReports", 0)
        country = info.get("countryCode", "")
        isp = info.get("isp", "")
        usage_type = info.get("usageType", "")

        verdict = "CLEAN"
        if abuse_score >= 80:
            verdict = "MALICIOUS"
        elif abuse_score >= 25:
            verdict = "SUSPICIOUS"

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=abuse_score / 100,
            detections=f"Score: {abuse_score}% ({total_reports} rapports)",
            raw={
                "abuse_score": abuse_score,
                "total_reports": total_reports,
                "country": country,
                "isp": isp,
                "usage_type": usage_type,
                "is_tor": info.get("isTor", False),
                "is_whitelisted": info.get("isWhitelisted", False),
                "domain": info.get("domain", ""),
            },
            response_time_ms=elapsed,
        )
