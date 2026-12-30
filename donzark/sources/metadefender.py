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

    _BENIGN_ASSESSMENTS = frozenset({
        "",
        "clean",
        "unknown",
        "trustworthy",
        "benign",
        "safe",
        "none",
        "unrated",
        "not found",
        "no threat",
        "no threats",
        "whitelisted",
    })
    _STRONG_THREAT_KEYWORDS = (
        "malware",
        "malicious",
        "phishing",
        "botnet",
        "ransomware",
        "trojan",
        "exploit",
        "c&c",
        "c2",
        "blacklisted",
    )

    def _evaluate_lookup_sources(self, sources: list[dict]) -> tuple[str, str, float]:
        """Évalue les résultats `lookup_results.sources` de MetaDefender (URL/IP/Domaine).

        OPSWAT renvoie fréquemment `assessment: ""` (status 5 = non classé / aucune donnée)
        ou `assessment: "trustworthy"` (status 0 = fiable). Seules les évaluations
        explicitement menaçantes (ou statuts 1/2/8 sans label bénin) comptent comme détections.
        """
        if not sources:
            return "UNKNOWN", "0 sources", 0.0

        detected: list[tuple[str, str]] = []
        clean_count = 0

        for src in sources:
            assessment = str(src.get("assessment") or "").strip().lower()
            status = src.get("status")
            provider = str(src.get("provider") or "source").strip()

            is_benign_label = assessment in self._BENIGN_ASSESSMENTS
            is_threat_status = status in (1, 2, 8) and not (assessment and is_benign_label)
            is_threat_label = bool(assessment) and not is_benign_label

            if is_threat_label or is_threat_status:
                detected.append((provider, assessment or f"status={status}"))
            elif status == 0 or assessment in (
                "clean",
                "trustworthy",
                "benign",
                "safe",
                "whitelisted",
                "no threat",
                "no threats",
            ):
                clean_count += 1

        total = len(sources)
        if detected:
            ratio = len(detected) / max(total, 1)
            has_strong = any(
                any(kw in label for kw in self._STRONG_THREAT_KEYWORDS)
                for _, label in detected
            )
            verdict = "MALICIOUS" if (len(detected) >= 2 or has_strong) else "SUSPICIOUS"
            providers = ", ".join(p for p, _ in detected[:3])
            return verdict, f"{len(detected)}/{total} sources ({providers})", ratio

        if clean_count > 0:
            return "CLEAN", f"0/{total} sources", 0.0

        return "UNKNOWN", f"0/{total} (non classé)", 0.0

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
        verdict, detections, score = self._evaluate_lookup_sources(sources)

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=score,
            detections=detections,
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
        verdict, detections, score = self._evaluate_lookup_sources(sources)

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=score,
            detections=detections,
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
        verdict, detections, score = self._evaluate_lookup_sources(sources)

        return SourceResult(
            source_name=self.name, enabled=True,
            verdict=verdict,
            score=score,
            detections=detections,
            raw={"sources": sources},
            response_time_ms=elapsed,
        )
