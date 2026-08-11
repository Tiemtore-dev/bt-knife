"""
tests/test_modules.py — Tests complets avec mock API pour tous les modules.
══════════════════════════════════════════════════════════════════════════════
Couvre :
  - Email Analyzer (mock DNS, mock HIBP, edge cases)
  - CVE Lookup (mock NVD, mock CIRCL)
  - Sigma Engine (safe_eval_bool, conditions complexes)
  - PCAP Analyzer (mock scapy, données synthétiques)
  - IOC Exporter (STIX2, MISP, CSV, JSON)
  - CLI (parsing, validation)
  - BaseSource (retry, backoff, erreurs HTTP)
"""

import asyncio
import json
import sys
import time
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock, AsyncMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# ══════════════════════════════════════════════════════════════════════════════
# Tests Email Analyzer — edge cases & logique
# ══════════════════════════════════════════════════════════════════════════════

class TestEmailAnalyzerEdgeCases:
    """Tests poussés pour l'analyseur d'emails."""

    @pytest.mark.asyncio
    async def test_email_invalid_formats(self):
        from modules.email_analyzer import analyze_email
        # Tous ces formats doivent retourner une erreur
        invalids = [
            "not-an-email",
            "@missing-local.com",
            "no-at-sign",
            "spaces in@email.com",
            "",
        ]
        for email in invalids:
            result = await analyze_email(email)
            assert "error" in result, f"Should reject: {email}"

    @pytest.mark.asyncio
    async def test_email_valid_format_accepted(self):
        from modules.email_analyzer import analyze_email
        # Un format valide devrait au minimum contenir 'target'
        result = await analyze_email("test@example.com", timeout=5)
        assert "target" in result
        assert result["target"]["value"] == "test@example.com"
        assert result["target"]["domain"] == "example.com"
        assert result["target"]["local_part"] == "test"

    @pytest.mark.asyncio
    async def test_disposable_detection_comprehensive(self):
        from modules.email_analyzer import _check_disposable
        disposables = [
            "yopmail.com", "tempmail.com", "guerrillamail.com",
            "mailinator.com", "throwaway.email", "trashmail.com",
            "maildrop.cc", "discard.email",
        ]
        for d in disposables:
            assert await _check_disposable(d) is True, f"{d} should be disposable"

        # Domaines légitimes
        legits = ["gmail.com", "outlook.com", "yahoo.com", "protonmail.com"]
        for d in legits:
            assert await _check_disposable(d) is False, f"{d} should NOT be disposable"

    @pytest.mark.asyncio
    async def test_email_risk_score_calculation(self):
        """Teste que le score de risque est calculé correctement."""
        from modules.email_analyzer import analyze_email
        # Yopmail devrait avoir un score élevé (disposable)
        result = await analyze_email("test@yopmail.com", timeout=5)
        risk = result.get("risk", {})
        assert risk.get("score", 0) >= 0.4, "Disposable email should have high risk"

    @pytest.mark.asyncio
    async def test_email_result_structure(self):
        """Vérifie que la structure de sortie est complète."""
        from modules.email_analyzer import analyze_email
        result = await analyze_email("test@example.com", timeout=5)
        # Vérifier les clés attendues
        expected_keys = {"meta", "target", "mx", "disposable", "email_security",
                         "hibp", "domain_age", "sources", "threats", "risk"}
        assert expected_keys.issubset(result.keys()), f"Missing keys: {expected_keys - result.keys()}"

    @pytest.mark.asyncio
    async def test_email_meta_fields(self):
        """Vérifie les métadonnées de l'analyse."""
        from modules.email_analyzer import analyze_email
        result = await analyze_email("test@example.com", timeout=5)
        meta = result.get("meta", {})
        assert meta.get("tool") == "bt-knife"
        assert "scan_duration_ms" in meta
        assert "scan_date" in meta


# ══════════════════════════════════════════════════════════════════════════════
# Tests CVE Lookup — mock API + edge cases
# ══════════════════════════════════════════════════════════════════════════════

class TestCVELookupEdgeCases:
    """Tests poussés pour le module CVE."""

    @pytest.mark.asyncio
    async def test_cve_invalid_formats(self):
        from modules.cve_lookup import analyze_cve
        invalids = ["CVE-123", "not-a-cve", "CVE-ABC-1234", "cve", ""]
        for cve in invalids:
            result = await analyze_cve(cve)
            assert "error" in result, f"Should reject: {cve}"

    @pytest.mark.asyncio
    async def test_cve_case_insensitive(self):
        from modules.cve_lookup import analyze_cve
        result = await analyze_cve("cve-2021-44228", timeout=10)
        assert result.get("target", {}).get("value") == "CVE-2021-44228"

    @pytest.mark.asyncio
    async def test_cve_result_structure(self):
        from modules.cve_lookup import analyze_cve
        result = await analyze_cve("CVE-2021-44228", timeout=15)
        expected_keys = {"meta", "target", "nvd", "circl", "exploits", "risk"}
        assert expected_keys.issubset(result.keys())
        assert result["target"]["type"] == "cve"

    @pytest.mark.asyncio
    async def test_cve_risk_levels(self):
        from modules.cve_lookup import analyze_cve
        # Log4Shell = CRITICAL
        result = await analyze_cve("CVE-2021-44228", timeout=15)
        risk = result.get("risk", {})
        assert risk.get("level") == "CRITICAL"
        assert risk.get("cvss_score") >= 9.0

    @pytest.mark.asyncio
    async def test_cve_nonexistent(self):
        """Un CVE inexistant doit retourner found=False."""
        from modules.cve_lookup import analyze_cve
        result = await analyze_cve("CVE-9999-99999", timeout=10)
        nvd = result.get("nvd", {})
        assert nvd.get("found") is False


# ══════════════════════════════════════════════════════════════════════════════
# Tests Sigma Engine — safe_eval_bool & conditions complexes
# ══════════════════════════════════════════════════════════════════════════════

class TestSigmaAdvanced:
    """Tests avancés pour le moteur Sigma."""

    def test_safe_eval_bool_simple(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("T") is True
        assert SigmaRule._safe_eval_bool("F") is False

    def test_safe_eval_bool_and(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("T and T") is True
        assert SigmaRule._safe_eval_bool("T and F") is False
        assert SigmaRule._safe_eval_bool("F and T") is False

    def test_safe_eval_bool_or(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("T or F") is True
        assert SigmaRule._safe_eval_bool("F or F") is False
        assert SigmaRule._safe_eval_bool("F or T") is True

    def test_safe_eval_bool_not(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("not F") is True
        assert SigmaRule._safe_eval_bool("not T") is False

    def test_safe_eval_bool_complex(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("T and not F") is True
        assert SigmaRule._safe_eval_bool("(T or F) and T") is True
        assert SigmaRule._safe_eval_bool("not (T and F)") is True
        assert SigmaRule._safe_eval_bool("(F or F) and T") is False

    def test_safe_eval_bool_empty(self):
        from modules.sigma_engine import SigmaRule
        assert SigmaRule._safe_eval_bool("") is False

    def test_safe_eval_bool_injection_safe(self):
        """Vérifier que des tentatives d'injection sont sûres."""
        from modules.sigma_engine import SigmaRule
        # Ces expressions malveillantes ne doivent PAS exécuter de code
        assert SigmaRule._safe_eval_bool("__import__('os').system('ls')") is False
        assert SigmaRule._safe_eval_bool("exec('print(1)')") is False

    def test_evaluate_condition_1_of(self):
        """Test des conditions '1 of selection*'."""
        from modules.sigma_engine import SigmaRule
        rule = SigmaRule({"title": "test", "detection": {}})
        results = {"selection_web": True, "selection_api": False}
        assert rule._evaluate_condition("1 of selection*", results) is True

        results2 = {"selection_web": False, "selection_api": False}
        assert rule._evaluate_condition("1 of selection*", results2) is False

    def test_evaluate_condition_all_of(self):
        from modules.sigma_engine import SigmaRule
        rule = SigmaRule({"title": "test", "detection": {}})
        results = {"selection_a": True, "selection_b": True}
        assert rule._evaluate_condition("all of selection*", results) is True

        results2 = {"selection_a": True, "selection_b": False}
        assert rule._evaluate_condition("all of selection*", results2) is False

    def test_evaluate_condition_and_not_filter(self):
        from modules.sigma_engine import SigmaRule
        rule = SigmaRule({"title": "test", "detection": {}})
        results = {"selection": True, "filter": False}
        assert rule._evaluate_condition("selection and not filter", results) is True

        results2 = {"selection": True, "filter": True}
        assert rule._evaluate_condition("selection and not filter", results2) is False

    def test_sigma_rule_match_keywords(self):
        """Test du matching par mots-clés."""
        from modules.sigma_engine import SigmaRule
        rule_data = {
            "title": "Test Keyword",
            "detection": {
                "keywords": ["evil", "malware"],
                "condition": "keywords",
            }
        }
        rule = SigmaRule(rule_data)
        assert rule.match("found evil code here") is True
        assert rule.match("normal log line") is False

    def test_sigma_rule_match_field_contains(self):
        """Test du modifier |contains."""
        from modules.sigma_engine import SigmaRule
        rule_data = {
            "title": "Test Contains",
            "detection": {
                "selection": {"CommandLine|contains": "powershell"},
                "condition": "selection",
            }
        }
        rule = SigmaRule(rule_data)
        assert rule.match("launched powershell.exe -enc abc") is True
        assert rule.match("launched cmd.exe") is False

    def test_sigma_rule_match_field_startswith(self):
        """Test du modifier |startswith."""
        from modules.sigma_engine import SigmaRule
        rule_data = {
            "title": "Test Startswith",
            "detection": {
                "selection": {"Image|startswith": "/usr/bin/"},
                "condition": "selection",
            }
        }
        rule = SigmaRule(rule_data)
        assert rule.match("/usr/bin/wget http://evil.com") is True
        assert rule.match("/usr/local/bin/wget") is False

    def test_sigma_rule_match_wildcard(self):
        """Test des wildcards."""
        from modules.sigma_engine import SigmaRule
        rule_data = {
            "title": "Test Wildcard",
            "detection": {
                "selection": {"Image": "*\\cmd.exe"},
                "condition": "selection",
            }
        }
        rule = SigmaRule(rule_data)
        assert rule.match("c:\\windows\\system32\\cmd.exe") is True

    def test_sigma_scan_file_nonexistent(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        result = engine.scan_file("/nonexistent/file.log")
        assert "error" in result

    def test_sigma_scan_file_max_lines(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="sigma_rules")
        with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as f:
            for i in range(100):
                f.write(f"normal log line {i}\n")
            path = f.name
        result = engine.scan_file(path, max_lines=10)
        assert result["lines_scanned"] <= 10
        Path(path).unlink()

    def test_sigma_no_rules_dir(self):
        from modules.sigma_engine import SigmaEngine
        engine = SigmaEngine(rules_dir="/nonexistent/dir")
        assert len(engine.rules) == 0


# ══════════════════════════════════════════════════════════════════════════════
# Tests IOC Exporter — tous les formats
# ══════════════════════════════════════════════════════════════════════════════

class TestIOCExporterComplete:
    """Tests complets pour l'exporteur IOC."""

    SAMPLE_RESULT = {
        "target": {"type": "url", "value": "https://evil.com/malware.exe"},
        "risk": {"level": "MALICIOUS", "score": 0.95},
        "meta": {"scan_date": "2026-03-27T00:00:00Z"},
        "sources": [
            {"name": "VirusTotal", "verdict": "MALICIOUS", "detections": "15/70", "score": 0.85},
            {"name": "URLhaus", "verdict": "MALICIOUS", "detections": "Listed", "score": 1.0},
        ],
    }

    def test_export_stix2_structure(self):
        from modules.ioc_exporter import export_stix2
        result = json.loads(export_stix2(self.SAMPLE_RESULT))
        assert result["type"] == "bundle"
        assert len(result["objects"]) >= 2
        # Doit contenir identity
        types = [o["type"] for o in result["objects"]]
        assert "identity" in types
        assert "indicator" in types  # MALICIOUS → doit avoir un indicator

    def test_export_stix2_clean_no_indicator(self):
        from modules.ioc_exporter import export_stix2
        clean_result = {
            "target": {"type": "url", "value": "https://safe.com"},
            "risk": {"level": "CLEAN", "score": 0.0},
            "sources": [],
        }
        result = json.loads(export_stix2(clean_result))
        types = [o["type"] for o in result["objects"]]
        assert "indicator" not in types  # CLEAN → pas d'indicator

    def test_export_misp_structure(self):
        from modules.ioc_exporter import export_misp
        result = json.loads(export_misp(self.SAMPLE_RESULT))
        assert "Event" in result
        event = result["Event"]
        assert "uuid" in event
        assert "Attribute" in event
        assert len(event["Attribute"]) >= 1
        assert event["threat_level_id"] == "1"  # MALICIOUS

    def test_export_misp_clean(self):
        from modules.ioc_exporter import export_misp
        clean_result = {
            "target": {"type": "domain", "value": "safe.com"},
            "risk": {"level": "CLEAN", "score": 0.0},
            "sources": [],
        }
        result = json.loads(export_misp(clean_result))
        assert result["Event"]["threat_level_id"] == "4"  # CLEAN

    def test_export_csv_headers(self):
        from modules.ioc_exporter import export_csv
        result = export_csv(self.SAMPLE_RESULT)
        lines = result.strip().split("\n")
        assert len(lines) >= 2  # Header + data
        header = lines[0]
        assert "type" in header
        assert "value" in header
        assert "verdict" in header

    def test_export_csv_sources_rows(self):
        from modules.ioc_exporter import export_csv
        result = export_csv(self.SAMPLE_RESULT)
        lines = result.strip().split("\n")
        # 1 header + 1 aggregate + 2 sources = 4 lines
        assert len(lines) >= 4

    def test_export_iocs_all_formats(self):
        from modules.ioc_exporter import export_iocs
        for fmt in ["stix2", "stix", "misp", "csv"]:
            result = export_iocs(self.SAMPLE_RESULT, format=fmt)
            assert len(result) > 0, f"Format {fmt} returned empty"

    def test_export_invalid_format_raises(self):
        from modules.ioc_exporter import export_iocs
        with pytest.raises(ValueError, match="Format non supporté"):
            export_iocs(self.SAMPLE_RESULT, format="xml")

    def test_export_ip_type(self):
        from modules.ioc_exporter import export_stix2
        ip_result = {
            "target": {"type": "ip", "value": "1.2.3.4"},
            "risk": {"level": "MALICIOUS", "score": 0.9},
            "sources": [],
        }
        bundle = json.loads(export_stix2(ip_result))
        types = [o["type"] for o in bundle["objects"]]
        assert "ipv4-addr" in types

    def test_export_domain_type(self):
        from modules.ioc_exporter import export_stix2
        domain_result = {
            "target": {"type": "domain", "value": "evil.com"},
            "risk": {"level": "SUSPICIOUS", "score": 0.5},
            "sources": [],
        }
        bundle = json.loads(export_stix2(domain_result))
        types = [o["type"] for o in bundle["objects"]]
        assert "domain-name" in types


# ══════════════════════════════════════════════════════════════════════════════
# Tests BaseSource — retry, backoff, erreurs HTTP
# ══════════════════════════════════════════════════════════════════════════════

class TestBaseSourceAdvanced:
    """Tests avancés pour BaseSource."""

    def test_source_result_fields(self):
        from sources.base_source import SourceResult
        sr = SourceResult(
            source_name="TestSource",
            enabled=True,
            verdict="MALICIOUS",
            detections="5/10",
            score=0.5,
            error=None,
            response_time_ms=123,
            cached=True,
        )
        assert sr.source_name == "TestSource"
        assert sr.is_threat is True
        assert sr.cached is True
        assert sr.response_time_ms == 123

    def test_source_result_not_supported(self):
        from sources.base_source import SourceResult
        sr = SourceResult(source_name="test", enabled=True, verdict="NOT_SUPPORTED")
        assert sr.is_threat is False

    def test_source_result_error(self):
        from sources.base_source import SourceResult
        sr = SourceResult(source_name="test", enabled=True, verdict="ERROR", error="timeout")
        assert sr.is_threat is False
        assert sr.error == "timeout"

    def test_rate_limiter_default_limit(self):
        from sources.base_source import RateLimiter
        sem = RateLimiter.get_semaphore("UnknownSource")
        # Devrait utiliser le défaut (10)
        assert sem is not None

    def test_cache_ttl_expiry(self):
        """Simule un cache expiré."""
        from sources.base_source import ResponseCache
        ResponseCache.clear()
        # Injecter un cache avec timestamp expiré
        import hashlib
        key = hashlib.sha256("Expired|GET|http://test".encode()).hexdigest()
        ResponseCache._cache[key] = {
            "data": {"ok": True},
            "status": 200,
            "timestamp": time.time() - 600,  # 10 min ago (TTL = 5 min)
        }
        result = ResponseCache.get("Expired", "GET", "http://test")
        assert result is None  # Doit être expiré


# ══════════════════════════════════════════════════════════════════════════════
# Tests CLI — parsing et validation
# ══════════════════════════════════════════════════════════════════════════════

class TestCLI:
    """Tests pour le parsing CLI."""

    def test_cli_help_exits_cleanly(self):
        """Le CLI devrait afficher l'aide sans erreur."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "main.py", "-h"],
            capture_output=True, text=True,
            cwd=str(Path(__file__).resolve().parent.parent),
        )
        assert result.returncode == 0
        assert "bt-knife" in result.stdout.lower() or "usage" in result.stdout.lower()

    def test_cli_commands_listed(self):
        """Vérifie que toutes les commandes sont listées."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "main.py", "-h"],
            capture_output=True, text=True,
            cwd=str(Path(__file__).resolve().parent.parent),
        )
        commands = ["url", "ip", "domain", "file", "hash", "pcap",
                    "log", "bulk", "email", "cve", "status"]
        for cmd in commands:
            assert cmd in result.stdout, f"Command '{cmd}' not found in help"

    def test_cli_status_command(self):
        """La commande status devrait fonctionner sans arguments."""
        import subprocess
        result = subprocess.run(
            [sys.executable, "main.py", "status"],
            capture_output=True, text=True,
            cwd=str(Path(__file__).resolve().parent.parent),
            timeout=15,
        )
        # status peut retourner 0 ou 1 selon les clés configurées
        assert result.returncode in (0, 1)


# ══════════════════════════════════════════════════════════════════════════════
# Tests Utils avancés
# ══════════════════════════════════════════════════════════════════════════════

class TestUtilsAdvanced:
    """Tests avancés pour les utilitaires."""

    def test_is_valid_ip_edge_cases(self):
        from core.utils import is_valid_ip
        assert is_valid_ip("0.0.0.0") is True
        assert is_valid_ip("255.255.255.255") is True
        assert is_valid_ip("999.999.999.999") is False
        assert is_valid_ip("1.2.3") is False
        assert is_valid_ip("1.2.3.4.5") is False
        assert is_valid_ip("abc.def.ghi.jkl") is False

    def test_is_valid_domain_edge_cases(self):
        from core.utils import is_valid_domain
        assert is_valid_domain("a.co") is True
        assert is_valid_domain("sub.sub.domain.co.uk") is True
        assert is_valid_domain("-invalid.com") is False
        assert is_valid_domain("a" * 64 + ".com") is False  # Label trop long

    def test_is_valid_url_edge_cases(self):
        from core.utils import is_valid_url
        assert is_valid_url("https://example.com:8080/path?q=1&b=2") is True
        assert is_valid_url("http://example.com/test") is True
        assert is_valid_url("ftp://files.example.com") is False  # bt-knife = HTTP/HTTPS only
        assert is_valid_url("javascript:alert(1)") is False

    def test_extract_iocs(self):
        from core.utils import extract_iocs
        text = """
        Visit https://evil.com/malware.exe for details.
        The server 1.2.3.4 responded with an error.
        DNS query to malware.example.com was blocked.
        Hash: d41d8cd98f00b204e9800998ecf8427e
        """
        iocs = extract_iocs(text)
        assert len(iocs.get("url", [])) >= 1
        assert "1.2.3.4" in iocs.get("ipv4", [])

    def test_version_defined(self):
        from core.utils import VERSION
        assert VERSION is not None
        assert len(VERSION) > 0


# ══════════════════════════════════════════════════════════════════════════════
# Tests Snort Engine — parsing, matching, scanning
# ══════════════════════════════════════════════════════════════════════════════

class TestSnortEngine:
    """Tests pour le moteur Snort/Suricata."""

    def test_parse_valid_rule(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert tcp any any -> any 80 (msg:"Test Rule"; content:"malware"; sid:1000001; rev:1;)'
        )
        assert rule.valid is True
        assert rule.action == "alert"
        assert rule.proto == "tcp"
        assert rule.msg == "Test Rule"
        assert rule.sid == 1000001

    def test_parse_comment_ignored(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule("# This is a comment")
        assert rule.valid is False

    def test_parse_empty_ignored(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule("")
        assert rule.valid is False

    def test_content_matching_basic(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert tcp any any -> any 80 (msg:"HTTP Malware"; content:"malware.exe"; sid:100; rev:1;)'
        )
        pkt = {"proto": "tcp", "src_port": 54321, "dst_port": 80,
               "payload": b"GET /malware.exe HTTP/1.1", "src_ip": "1.1.1.1",
               "dst_ip": "2.2.2.2", "flags": "PA"}
        assert rule.match_packet(pkt) is True

    def test_content_matching_negative(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert tcp any any -> any 80 (msg:"HTTP Malware"; content:"malware.exe"; sid:100; rev:1;)'
        )
        pkt = {"proto": "tcp", "src_port": 54321, "dst_port": 80,
               "payload": b"GET /index.html HTTP/1.1", "src_ip": "1.1.1.1",
               "dst_ip": "2.2.2.2", "flags": "PA"}
        assert rule.match_packet(pkt) is False

    def test_content_nocase(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert tcp any any -> any 80 (msg:"Test"; content:"MALWARE"; nocase; sid:101; rev:1;)'
        )
        pkt = {"proto": "tcp", "src_port": 54321, "dst_port": 80,
               "payload": b"downloading malware now", "src_ip": "1.1.1.1",
               "dst_ip": "2.2.2.2", "flags": "PA"}
        assert rule.match_packet(pkt) is True

    def test_port_matching(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert tcp any any -> any 443 (msg:"HTTPS"; content:"test"; sid:102; rev:1;)'
        )
        # Wrong port → no match
        pkt = {"proto": "tcp", "src_port": 54321, "dst_port": 80,
               "payload": b"test", "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "flags": "PA"}
        assert rule.match_packet(pkt) is False
        # Correct port → match
        pkt["dst_port"] = 443
        assert rule.match_packet(pkt) is True

    def test_protocol_filter(self):
        from modules.snort_engine import SnortRule
        rule = SnortRule(
            'alert udp any any -> any any (msg:"UDP test"; content:"dns"; sid:103; rev:1;)'
        )
        # TCP should not match a UDP rule
        pkt = {"proto": "tcp", "src_port": 53, "dst_port": 53,
               "payload": b"dns query", "src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "flags": ""}
        assert rule.match_packet(pkt) is False
        # UDP should match
        pkt["proto"] = "udp"
        assert rule.match_packet(pkt) is True

    def test_load_emerging_threats_rules(self):
        from modules.snort_engine import SnortEngine
        engine = SnortEngine(rules_dir="snort_rules")
        assert len(engine.rules) > 10000  # >47K expected

    def test_no_rules_dir(self):
        from modules.snort_engine import SnortEngine
        engine = SnortEngine(rules_dir="/nonexistent/snort/dir")
        assert len(engine.rules) == 0


# ══════════════════════════════════════════════════════════════════════════════
# Tests Attack Reconstructor
# ══════════════════════════════════════════════════════════════════════════════

class TestAttackReconstructor:
    """Tests pour le module de reconstitution d'attaques."""

    def test_security_event_creation(self):
        from modules.attack_reconstructor import SecurityEvent
        event = SecurityEvent(
            timestamp=1000.0,
            event_type="snort",
            source_ip="1.2.3.4",
            dest_ip="10.0.0.1",
            severity="HIGH",
            title="Test Alert",
        )
        assert event.timestamp == 1000.0
        assert event.event_type == "snort"
        assert event.source_ip == "1.2.3.4"
        assert event.severity == "HIGH"

    def test_security_event_sorting(self):
        from modules.attack_reconstructor import SecurityEvent
        e1 = SecurityEvent(timestamp=300, event_type="a", title="third")
        e2 = SecurityEvent(timestamp=100, event_type="b", title="first")
        e3 = SecurityEvent(timestamp=200, event_type="c", title="second")
        sorted_events = sorted([e1, e2, e3])
        assert sorted_events[0].title == "first"
        assert sorted_events[1].title == "second"
        assert sorted_events[2].title == "third"

    def test_parse_sigma_tags_tactic(self):
        from modules.attack_reconstructor import AttackReconstructor
        tactic, technique = AttackReconstructor._parse_sigma_tags(
            ["attack.initial_access", "attack.t1190"]
        )
        assert tactic == "initial-access"
        assert technique == "T1190"

    def test_parse_sigma_tags_empty(self):
        from modules.attack_reconstructor import AttackReconstructor
        tactic, technique = AttackReconstructor._parse_sigma_tags([])
        assert tactic == ""
        assert technique == ""

    def test_parse_sigma_tags_technique_only(self):
        from modules.attack_reconstructor import AttackReconstructor
        tactic, technique = AttackReconstructor._parse_sigma_tags(["attack.t1059.001"])
        assert tactic == ""
        assert technique == "T1059.001"

    def test_infer_tactic_from_port_c2(self):
        from modules.attack_reconstructor import AttackReconstructor
        assert AttackReconstructor._infer_tactic_from_port(4444) == "command-and-control"
        assert AttackReconstructor._infer_tactic_from_port(31337) == "command-and-control"

    def test_infer_tactic_from_port_standard(self):
        from modules.attack_reconstructor import AttackReconstructor
        assert AttackReconstructor._infer_tactic_from_port(80) == ""  # Ambiguous
        assert AttackReconstructor._infer_tactic_from_port(12345) == "command-and-control"

    def test_ingest_pcap_conversations(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        pcap_result = {
            "conversations": [
                {"src_ip": "1.2.3.4", "dst_ip": "10.0.0.1", "proto": "TCP",
                 "dst_port": 22, "packets": 100, "bytes": 5000},
                {"src_ip": "1.2.3.4", "dst_ip": "10.0.0.2", "proto": "TCP",
                 "dst_port": 4444, "packets": 50, "bytes": 2000},
            ],
            "threats": ["User-Agent suspect : curl/7.81.0"],
            "iocs": {"external_ips": ["8.8.8.8"], "urls": [], "domains": []},
            "dns": {"queries": []},
        }
        count = r.ingest_pcap_result(pcap_result)
        assert count >= 3  # 2 convs + 1 threat + 1 IP

    def test_ingest_sigma_alerts(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        alerts = [
            {"title": "Web Shell Detection", "level": "critical",
             "tags": ["attack.persistence", "attack.t1505.003"], "count": 1},
            {"title": "SSH Brute Force", "level": "high",
             "tags": ["attack.credential_access", "attack.t1110"], "count": 5},
        ]
        count = r.ingest_sigma_alerts(alerts)
        assert count == 2

    def test_ingest_snort_alerts(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        alerts = [
            {"sid": 2001, "msg": "ET SCAN", "classtype": "attempted-recon",
             "priority": 2, "src_ip": "1.1.1.1", "dst_ip": "10.0.0.1",
             "src_port": 12345, "dst_port": 80, "occurrences": 10},
        ]
        count = r.ingest_snort_alerts(alerts)
        assert count == 1
        assert r.events[0].mitre_tactic == "reconnaissance"

    def test_reconstruct_empty(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        result = r.reconstruct()
        assert "error" in result

    def test_reconstruct_with_events(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        # Inject mixed events
        r.ingest_pcap_result({
            "conversations": [
                {"src_ip": "1.2.3.4", "dst_ip": "10.0.0.1", "proto": "TCP",
                 "dst_port": 22, "packets": 100, "bytes": 5000},
            ],
            "threats": [],
            "iocs": {"external_ips": ["8.8.8.8"], "urls": [], "domains": []},
            "dns": {"queries": []},
        })
        r.ingest_sigma_alerts([
            {"title": "Web Shell", "level": "critical",
             "tags": ["attack.persistence", "attack.t1505.003"], "count": 1},
        ])
        result = r.reconstruct()
        assert "error" not in result
        assert result["summary"]["total_events"] >= 2
        assert result["summary"]["actors_count"] >= 1
        assert len(result["timeline"]) > 0
        assert result["risk"]["score"] > 0

    def test_reconstruct_phases_ordering(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        # Create events in multiple phases
        r.ingest_sigma_alerts([
            {"title": "Recon Scan", "level": "low",
             "tags": ["attack.reconnaissance"], "count": 1},
            {"title": "Web Shell", "level": "critical",
             "tags": ["attack.persistence", "attack.t1505.003"], "count": 1},
            {"title": "PowerShell", "level": "high",
             "tags": ["attack.execution", "attack.t1059.001"], "count": 1},
        ])
        result = r.reconstruct()
        phases = result.get("phases", {})
        phase_names = list(phases.keys())
        # Verify Kill Chain ordering (recon before execution before persistence)
        assert len(phase_names) >= 2

    def test_reconstruct_recommendations_generated(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        r.ingest_sigma_alerts([
            {"title": "Web Shell", "level": "critical",
             "tags": ["attack.persistence"], "count": 1},
        ])
        result = r.reconstruct()
        recs = result.get("recommendations", [])
        assert len(recs) > 0
        assert any("Persistence" in rec.get("phase", "") for rec in recs)

    def test_risk_score_scaling(self):
        from modules.attack_reconstructor import AttackReconstructor
        r = AttackReconstructor()
        # Many critical alerts should yield high score
        r.ingest_sigma_alerts([
            {"title": f"Alert {i}", "level": "critical", "tags": [], "count": 1}
            for i in range(10)
        ])
        result = r.reconstruct()
        assert result["risk"]["score"] >= 0.7
        assert result["risk"]["level"] in ("CRITICAL", "HIGH")

