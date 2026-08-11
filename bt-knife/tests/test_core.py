"""
tests/test_core.py — Tests unitaires pour les composants core de bt-knife.
══════════════════════════════════════════════════════════════════════════════
Couvre : BaseSource (RateLimiter, ResponseCache, retry/backoff),
         SigmaEngine, validation d'entrée, utilitaires.
"""

import asyncio
import sys
import time
from pathlib import Path

import pytest

# Ajouter le répertoire parent au path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ══════════════════════════════════════════════════════════════════════════════
# Tests RateLimiter
# ══════════════════════════════════════════════════════════════════════════════

class TestRateLimiter:
    """Tests pour le RateLimiter."""

    def test_source_limits_configured(self):
        from sources.base_source import RateLimiter
        assert len(RateLimiter._SOURCE_LIMITS) >= 10
        assert "VirusTotal" in RateLimiter._SOURCE_LIMITS
        assert RateLimiter._SOURCE_LIMITS["VirusTotal"] == 4

    def test_get_semaphore(self):
        from sources.base_source import RateLimiter
        sem = RateLimiter.get_semaphore("TestSource")
        assert sem is not None

    @pytest.mark.asyncio
    async def test_wait_if_needed(self):
        from sources.base_source import RateLimiter
        # Ne devrait pas bloquer pour une première requête
        start = time.time()
        await RateLimiter.wait_if_needed("TestSourceWait")
        elapsed = time.time() - start
        assert elapsed < 1.0  # Doit être quasi instantané


# ══════════════════════════════════════════════════════════════════════════════
# Tests ResponseCache
# ══════════════════════════════════════════════════════════════════════════════

class TestResponseCache:
    """Tests pour le ResponseCache."""

    def setup_method(self):
        from sources.base_source import ResponseCache
        ResponseCache.clear()

    def test_set_and_get(self):
        from sources.base_source import ResponseCache
        ResponseCache.set("TestSource", "GET", "http://test.com", {"ok": True}, 200)
        result = ResponseCache.get("TestSource", "GET", "http://test.com")
        assert result is not None
        assert result[0]["ok"] is True
        assert result[1] == 200

    def test_cache_miss(self):
        from sources.base_source import ResponseCache
        result = ResponseCache.get("Missing", "GET", "http://missing.com")
        assert result is None

    def test_different_params_different_cache(self):
        from sources.base_source import ResponseCache
        ResponseCache.set("S", "GET", "http://t.com", {"a": 1}, 200, params={"q": "1"})
        ResponseCache.set("S", "GET", "http://t.com", {"b": 2}, 200, params={"q": "2"})
        r1 = ResponseCache.get("S", "GET", "http://t.com", params={"q": "1"})
        r2 = ResponseCache.get("S", "GET", "http://t.com", params={"q": "2"})
        assert r1[0]["a"] == 1
        assert r2[0]["b"] == 2

    def test_stats(self):
        from sources.base_source import ResponseCache
        ResponseCache.set("S", "GET", "http://test", {"ok": True}, 200)
        stats = ResponseCache.stats()
        assert stats["total"] >= 1
        assert stats["valid"] >= 1

    def test_clear(self):
        from sources.base_source import ResponseCache
        ResponseCache.set("S", "GET", "http://test", {"ok": True}, 200)
        ResponseCache.clear()
        assert ResponseCache.stats()["total"] == 0


# ══════════════════════════════════════════════════════════════════════════════
# Tests SourceResult
# ══════════════════════════════════════════════════════════════════════════════

class TestSourceResult:
    """Tests pour le SourceResult."""

    def test_is_threat_malicious(self):
        from sources.base_source import SourceResult
        sr = SourceResult(source_name="test", enabled=True, verdict="MALICIOUS")
        assert sr.is_threat is True

    def test_is_threat_clean(self):
        from sources.base_source import SourceResult
        sr = SourceResult(source_name="test", enabled=True, verdict="CLEAN")
        assert sr.is_threat is False

    def test_is_threat_suspicious(self):
        from sources.base_source import SourceResult
        sr = SourceResult(source_name="test", enabled=True, verdict="SUSPICIOUS")
        assert sr.is_threat is True


# ══════════════════════════════════════════════════════════════════════════════
# Tests SigmaEngine
# ══════════════════════════════════════════════════════════════════════════════

class TestSigmaEngine:
    """Tests pour le moteur Sigma."""

    def test_load_rules(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        assert len(engine.rules) >= 4  # Au moins nos 5 règles

    def test_ssh_bruteforce_detection(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        matches = engine.scan_line("Mar 26 10:00:00 server sshd: Failed password for root from 192.168.1.1")
        assert len(matches) >= 1
        assert any("Brute Force" in m["rule"] for m in matches)

    def test_webshell_detection(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        matches = engine.scan_line('192.168.1.1 - - [26/Mar/2026] "GET /uploads/c99.php HTTP/1.1" 200')
        assert len(matches) >= 1
        assert any("Web Shell" in m["rule"] for m in matches)

    def test_sqli_detection(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        matches = engine.scan_line("GET /search?q=test' or 1=1-- HTTP/1.1")
        assert len(matches) >= 1

    def test_clean_line_fewer_matches_than_attack(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        clean_matches = engine.scan_line("xyzzy plugh abracadabra")
        attack_matches = engine.scan_line("Failed password for root from 192.168.1.1")
        # Les lignes d'attaque doivent toujours avoir plus de matchs que les lignes neutres
        assert len(attack_matches) > len(clean_matches)

    def test_scan_file(self):
        from modules.sigma_engine import SigmaEngine
        import tempfile
        engine = SigmaEngine(rules_dir="sigma_rules")
        # Créer un fichier de test
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            f.write("Mar 26 10:00:00 server sshd: Failed password for root\n")
            f.write("Normal log line\n")
            f.write("GET /admin/c99.php HTTP/1.1\n")
            path = f.name
        result = engine.scan_file(path)
        assert result["rules_loaded"] >= 4
        assert result["total_matches"] >= 2
        Path(path).unlink()  # Cleanup


# ══════════════════════════════════════════════════════════════════════════════
# Tests Utils
# ══════════════════════════════════════════════════════════════════════════════

class TestUtils:
    """Tests pour les fonctions utilitaires."""

    def test_is_valid_ip(self):
        from core.utils import is_valid_ip
        assert is_valid_ip("8.8.8.8") is True
        assert is_valid_ip("1.2.3.4") is True
        assert is_valid_ip("256.1.1.1") is False
        assert is_valid_ip("not_an_ip") is False
        assert is_valid_ip("") is False

    def test_is_valid_domain(self):
        from core.utils import is_valid_domain
        assert is_valid_domain("google.com") is True
        assert is_valid_domain("sub.domain.co.uk") is True
        assert is_valid_domain("invalid") is False

    def test_is_valid_url(self):
        from core.utils import is_valid_url
        assert is_valid_url("https://google.com") is True
        assert is_valid_url("http://example.com/path?q=1") is True
        assert is_valid_url("not a url") is False


# ══════════════════════════════════════════════════════════════════════════════
# Tests Sources Instantiation
# ══════════════════════════════════════════════════════════════════════════════

class TestSourcesInit:
    """Tests d'instanciation des sources."""

    def test_all_sources_instantiate(self):
        from sources import get_all_sources
        sources = get_all_sources()
        assert len(sources) == 12

    def test_source_names(self):
        from sources import get_all_sources
        names = [s.name for s in get_all_sources()]
        assert "VirusTotal" in names
        assert "AbuseIPDB" in names
        assert "OTX AlienVault" in names
        assert "ThreatFox" in names
        assert "PhishTank" in names


# ══════════════════════════════════════════════════════════════════════════════
# Tests CVE Lookup
# ══════════════════════════════════════════════════════════════════════════════

class TestCVELookup:
    """Tests pour le module CVE."""

    @pytest.mark.asyncio
    async def test_invalid_cve_format(self):
        from modules.cve_lookup import analyze_cve
        result = await analyze_cve("invalid")
        assert "error" in result

    @pytest.mark.asyncio
    async def test_valid_cve_format(self):
        from modules.cve_lookup import analyze_cve
        result = await analyze_cve("CVE-2021-44228")  # Log4Shell
        assert "target" in result
        assert result["target"]["value"] == "CVE-2021-44228"


# ══════════════════════════════════════════════════════════════════════════════
# Tests Email Analyzer
# ══════════════════════════════════════════════════════════════════════════════

class TestEmailAnalyzer:
    """Tests pour le module Email."""

    @pytest.mark.asyncio
    async def test_invalid_email(self):
        from modules.email_analyzer import analyze_email
        result = await analyze_email("not-an-email")
        assert "error" in result

    @pytest.mark.asyncio
    async def test_disposable_detection(self):
        from modules.email_analyzer import _check_disposable
        assert await _check_disposable("yopmail.com") is True
        assert await _check_disposable("gmail.com") is False


# ══════════════════════════════════════════════════════════════════════════════
# Tests IOC Exporter
# ══════════════════════════════════════════════════════════════════════════════

class TestIOCExporter:
    """Tests pour l'exporteur IOC."""

    def test_export_csv(self):
        from modules.ioc_exporter import export_csv
        result = export_csv({
            "target": {"type": "url", "value": "https://evil.com"},
            "risk": {"level": "MALICIOUS", "score": 0.95},
            "meta": {"scan_date": "2026-03-26T21:00:00Z"},
            "sources": [],
        })
        assert "evil.com" in result
        assert "MALICIOUS" in result

    def test_export_stix2(self):
        import json
        from modules.ioc_exporter import export_stix2
        result = export_stix2({
            "target": {"type": "url", "value": "https://evil.com"},
            "risk": {"level": "MALICIOUS", "score": 0.95},
            "sources": [],
        })
        bundle = json.loads(result)
        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) >= 2

    def test_invalid_format(self):
        from modules.ioc_exporter import export_iocs
        with pytest.raises(ValueError):
            export_iocs({}, format="invalid_format")
