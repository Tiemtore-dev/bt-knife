"""
tests/test_api.py — Tests d'intégration et de sécurité de l'API FastAPI bt-knife.
═══════════════════════════════════════════════════════════════════════════════════
Teste tous les routeurs (/api/v1/*), la validation Pydantic v2,
l'authentification/CORS/Origin, les uploads, la protection de chemins locaux,
les exports (STIX2/MISP/CSV/JSON/HTML anti-XSS), l'historique et Watch Mode.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

BT_KNIFE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BT_KNIFE_DIR.parent
sys.path.insert(0, str(BT_KNIFE_DIR))

from api.app import create_app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """TestClient isolé avec token éphémère et base d'historique temporaire."""
    monkeypatch.setenv("BT_KNIFE_API_TOKEN", "test-secret-token-123456789")
    app = create_app(
        preload_engines=False,
        history_db_path=tmp_path / "test-history.db",
        frontend_dist=tmp_path / "nonexistent-dist",
    )
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    return {"X-API-Key": "test-secret-token-123456789"}


# ══════════════════════════════════════════════════════════════════════════════
# Santé, Auth & Sécurité
# ══════════════════════════════════════════════════════════════════════════════

def test_health_public(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["tool"] == "bt-knife"
    assert "engines" in data


def test_protected_endpoints_require_auth(client: TestClient):
    for method, path in [
        ("GET", "/api/v1/status"),
        ("GET", "/api/v1/history"),
        ("POST", "/api/v1/analyze/ip"),
        ("POST", "/api/v1/netmon"),
    ]:
        resp = client.request(method, path)
        assert resp.status_code == 401, f"{method} {path} should require auth"


def test_auth_bearer_and_cookie_login(client: TestClient):
    # Bearer
    r1 = client.get("/api/v1/status", headers={"Authorization": "Bearer test-secret-token-123456789"})
    assert r1.status_code == 200
    assert r1.json()["sources_total"] == 12

    # Bad login
    r_bad = client.post("/api/v1/auth/login", json={"token": "wrong-token-value"})
    assert r_bad.status_code == 401

    # Valid login sets HttpOnly cookie
    r_login = client.post("/api/v1/auth/login", json={"token": "test-secret-token-123456789"})
    assert r_login.status_code == 200
    assert r_login.json()["authenticated"] is True

    # Subsequent request works with cookie
    r_status = client.get("/api/v1/auth/status")
    assert r_status.status_code == 200
    assert r_status.json()["authenticated"] is True


def test_rejects_untrusted_origin(client: TestClient, auth_headers: dict):
    resp = client.get(
        "/api/v1/status",
        headers={**auth_headers, "Origin": "https://evil.example.com"},
    )
    assert resp.status_code == 403


def test_rejects_untrusted_host_and_sets_csp(client: TestClient):
    r_ok = client.get("/api/v1/health")
    assert r_ok.status_code == 200
    assert "content-security-policy" in r_ok.headers
    assert "script-src 'self'" in r_ok.headers["content-security-policy"]
    assert r_ok.headers.get("x-content-type-options") == "nosniff"
    assert r_ok.headers.get("x-frame-options") == "DENY"

    r_bad_host = client.get("/api/v1/health", headers={"Host": "evil.example.com:8000"})
    assert r_bad_host.status_code == 400


def test_upload_form_bounds_validation(client: TestClient, auth_headers: dict):
    resp = client.post(
        "/api/v1/analyze/log",
        headers=auth_headers,
        files={"file": ("sample.log", b"GET / HTTP/1.1\n", "text/plain")},
        data={"timeout": "999", "max_iocs": "50"},
    )
    assert resp.status_code == 422

    resp2 = client.post(
        "/api/v1/analyze/log",
        headers=auth_headers,
        files={"file": ("sample.log", b"GET / HTTP/1.1\n", "text/plain")},
        data={"timeout": "10", "max_iocs": "9999"},
    )
    assert resp2.status_code == 422


def test_local_path_blocks_sensitive_files(client: TestClient, auth_headers: dict, tmp_path: Path):
    # .env du projet
    env_file = BT_KNIFE_DIR / ".env"
    if env_file.exists():
        r = client.post(
            "/api/v1/analyze/log/local",
            headers=auth_headers,
            json={"local_path": str(env_file), "extract_only": True, "run_sigma": False},
        )
        assert r.status_code == 403

    # Extension .pem interdite et fichiers de credentials (.netrc, .npmrc)
    pem_file = tmp_path / "secret.pem"
    pem_file.write_text("PRIVATE KEY", encoding="utf-8")
    r_pem = client.post(
        "/api/v1/analyze/file/local",
        headers=auth_headers,
        json={"local_path": str(pem_file)},
    )
    assert r_pem.status_code == 403

    netrc_file = tmp_path / ".netrc"
    netrc_file.write_text("machine example.com login test", encoding="utf-8")
    r_netrc = client.post(
        "/api/v1/analyze/file/local",
        headers=auth_headers,
        json={"local_path": str(netrc_file)},
    )
    assert r_netrc.status_code == 403

    # Fichier inexistant
    r_missing = client.post(
        "/api/v1/analyze/log/local",
        headers=auth_headers,
        json={"local_path": str(tmp_path / "does-not-exist.log")},
    )
    assert r_missing.status_code == 404


def test_upload_size_limit_returns_413(client: TestClient, auth_headers: dict, monkeypatch: pytest.MonkeyPatch):
    import api.routers.files as files_router
    from api import security

    orig_save = security.save_upload_to_temp

    async def small_limit_save(upload, max_bytes=security.MAX_UPLOAD_BYTES, allowed_suffixes=None):
        return await orig_save(upload, max_bytes=32, allowed_suffixes=allowed_suffixes)

    monkeypatch.setattr(files_router, "save_upload_to_temp", small_limit_save)
    resp = client.post(
        "/api/v1/analyze/log",
        headers=auth_headers,
        files={"file": ("big.log", b"A" * 128, "text/plain")},
    )
    assert resp.status_code == 413


# ══════════════════════════════════════════════════════════════════════════════
# Analyseurs IOC (Validation + Exécution Offline / Mockée)
# ══════════════════════════════════════════════════════════════════════════════

def test_validation_errors_on_bad_iocs(client: TestClient, auth_headers: dict):
    assert client.post("/api/v1/analyze/ip", headers=auth_headers, json={"ip": "999.999.1.1"}).status_code == 422
    assert client.post("/api/v1/analyze/url", headers=auth_headers, json={"url": "8.8.8.8"}).status_code == 422
    assert client.post("/api/v1/analyze/domain", headers=auth_headers, json={"domain": "not_a_domain"}).status_code == 422
    assert client.post("/api/v1/analyze/hash", headers=auth_headers, json={"hash": "abcd"}).status_code == 422
    assert client.post("/api/v1/analyze/email", headers=auth_headers, json={"email": "bad-email"}).status_code == 422
    assert client.post("/api/v1/analyze/cve", headers=auth_headers, json={"cve_id": "CVE-BAD"}).status_code == 422


def test_analyze_ip_domain_hash_url_email_offline(client: TestClient, auth_headers: dict):
    r_hash = client.post(
        "/api/v1/analyze/hash",
        headers=auth_headers,
        json={"hash": "44d88612fea8a8f36de82e1278abb02f", "offline": True},
    )
    assert r_hash.status_code == 200
    assert r_hash.json()["target"]["hash_type"] == "md5"
    assert "scan_id" in r_hash.json()

    # Vérifie la correction du bug offline dans email_analyzer.py
    r_email = client.post(
        "/api/v1/analyze/email",
        headers=auth_headers,
        json={"email": "phishing@yopmail.com", "offline": True},
    )
    assert r_email.status_code == 200
    email_data = r_email.json()
    assert email_data["disposable"] is True
    assert email_data["risk"]["score"] >= 0.4

    # CVE en mode offline renvoie 409
    r_cve_off = client.post(
        "/api/v1/analyze/cve",
        headers=auth_headers,
        json={"cve_id": "CVE-2021-44228", "offline": True},
    )
    assert r_cve_off.status_code == 409


def test_analyze_cve_mocked(client: TestClient, auth_headers: dict):
    mocked = {
        "meta": {"tool": "bt-knife", "version": "1.0.0", "scan_date": "2026-12-16T00:00:00Z", "scan_duration_ms": 12},
        "target": {"type": "cve", "value": "CVE-2021-44228"},
        "risk": {"score": 1.0, "level": "CRITICAL", "cvss_score": 10.0, "cvss_severity": "CRITICAL", "has_exploit": True},
        "summary": {"description": "Log4Shell", "cwes": ["CWE-502"]},
        "sources": [],
    }
    with patch("modules.cve_lookup.analyze_cve", new=AsyncMock(return_value=mocked)):
        resp = client.post(
            "/api/v1/analyze/cve",
            headers=auth_headers,
            json={"cve_id": "CVE-2021-44228", "offline": False},
        )
    assert resp.status_code == 200
    assert resp.json()["risk"]["level"] == "CRITICAL"


def test_bulk_and_extract_iocs(client: TestClient, auth_headers: dict):
    r_extract = client.post(
        "/api/v1/utils/extract-iocs",
        headers=auth_headers,
        json={"text": "Connect to 185.143.223.1 and https://evil.example.org/login hash d41d8cd98f00b204e9800998ecf8427e"},
    )
    assert r_extract.status_code == 200
    ext = r_extract.json()
    assert "185.143.223.1" in ext["iocs"]["ipv4"]
    assert "d41d8cd98f00b204e9800998ecf8427e" in ext["iocs"]["md5"]

    r_bulk = client.post(
        "/api/v1/analyze/bulk",
        headers=auth_headers,
        json={"iocs": ["44d88612fea8a8f36de82e1278abb02f", "not_valid_ioc"], "offline": True},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["summary"]["total"] == 2


# ══════════════════════════════════════════════════════════════════════════════
# Fichiers, Logs (+Sigma), PCAP (+Snort), Reconstruct
# ══════════════════════════════════════════════════════════════════════════════

def test_file_upload_without_yara_compile_slowdown(client: TestClient, auth_headers: dict, monkeypatch: pytest.MonkeyPatch):
    # Évite de compiler les 2055 règles YARA pendant ce test unitaire rapide
    monkeypatch.setattr(client.app.state.engines, "get_yara", lambda: ([], 0))
    resp = client.post(
        "/api/v1/analyze/file",
        headers=auth_headers,
        files={"file": ("sample.txt", b"Hello http://185.143.223.1/payload.exe", "text/plain")},
        data={"offline": "true"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"]["filename"] == "sample.txt"
    assert "sha256" in data["hashes"]


def test_log_upload_and_sigma(client: TestClient, auth_headers: dict):
    sample_log = REPO_ROOT / "demo" / "sample_access.log"
    content = sample_log.read_bytes() if sample_log.exists() else b'185.143.223.1 - - "GET /shell.php?cmd=whoami HTTP/1.1" 200\n'
    resp = client.post(
        "/api/v1/analyze/log",
        headers=auth_headers,
        files={"file": ("sample_access.log", content, "text/plain")},
        data={"extract_only": "true", "run_sigma": "true", "offline": "true"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "extracted_iocs" in data
    assert "sigma" in data


def test_behavioral_upload_and_sigma_coupling(client: TestClient, auth_headers: dict):
    # Synthétise 16 jours normaux + 1 jour d'attaque SSH (nuit, nouvelle machine, échecs brute-force Sigma)
    lines = []
    for d in range(1, 17):
        for k in range(3):
            lines.append(
                f"Mar {d:2d} 09:{10 + k:02d}:00 srv1 sshd[{100 + k}]: Accepted publickey for alice from 10.0.0.10 port 5000 ssh2"
            )
            lines.append(
                f"Mar {d:2d} 09:{25 + k:02d}:00 srv2 sshd[{200 + k}]: Accepted publickey for bob from 10.0.0.20 port 5001 ssh2"
            )
    # Jour 17 : alice compromise la nuit sur srv9 avec brute force SSH (déclenche Sigma + anomalie comportementale)
    for k in range(5):
        lines.append(
            f"Mar 17 02:{10 + k:02d}:00 srv9 sshd[{900 + k}]: Failed password for alice from 10.9.9.9 port 5555 ssh2"
        )
    # Bob normal
    for k in range(3):
        lines.append(
            f"Mar 17 09:{25 + k:02d}:00 srv2 sshd[{300 + k}]: Accepted publickey for bob from 10.0.0.20 port 5001 ssh2"
        )
    payload = ("\n".join(lines) + "\n").encode("utf-8")

    resp = client.post(
        "/api/v1/analyze/behavioral",
        headers=auth_headers,
        files={"file": ("auth_test.log", payload, "text/plain")},
        data={
            "mode": "ml",
            "ml_method": "hybrid",
            "train_days": "15",
            "year": "2026",
            "run_sigma": "true",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["summary"]["events_parsed"] == len(lines)
    assert data["summary"]["sigma_hits_total"] >= 5
    assert data["summary"]["incidents_by_source"]["corroborated"] >= 1
    assert data["incidents"][0]["source"] == "corroborated"
    assert "rba_score" in data["top_alerts"][0]
    assert data["risk"]["level"] in ("HIGH", "CRITICAL")
    assert "scan_id" in data

    # Rejet des chemins sensibles sur l'endpoint local
    r_sens = client.post(
        "/api/v1/analyze/behavioral/local",
        headers=auth_headers,
        json={"local_path": "/etc/passwd"},
    )
    assert r_sens.status_code in (400, 403, 404)

    # Validation des bornes de formulaire
    r_bad = client.post(
        "/api/v1/analyze/behavioral",
        headers=auth_headers,
        files={"file": ("a.log", payload, "text/plain")},
        data={"train_days": "9999"},
    )
    assert r_bad.status_code == 422


def test_pcap_and_reconstruct_demo(client: TestClient, auth_headers: dict):
    demo_pcap = REPO_ROOT / "demo" / "capture.pcap"
    demo_log = REPO_ROOT / "demo" / "sample_access.log"
    if not demo_pcap.exists() or not demo_log.exists():
        pytest.skip("demo files absent")

    r_pcap = client.post(
        "/api/v1/analyze/pcap/local",
        headers=auth_headers,
        json={"local_path": str(demo_pcap), "auto_analyze": False, "offline": True},
    )
    assert r_pcap.status_code == 200
    pcap_data = r_pcap.json()
    assert pcap_data["network"]["total_packets"] > 0
    assert "snort_ids" in pcap_data

    r_recon = client.post(
        "/api/v1/reconstruct/local",
        headers=auth_headers,
        json={"pcap_path": str(demo_pcap), "log_path": str(demo_log), "offline": True},
    )
    assert r_recon.status_code == 200
    recon_data = r_recon.json()
    assert "timeline" in recon_data
    assert "phases" in recon_data
    assert "mitre_coverage" in recon_data
    assert "actors" in recon_data


# ══════════════════════════════════════════════════════════════════════════════
# NetMon, Watch, Exports (incl. XSS escaping), History, Config & Cache
# ══════════════════════════════════════════════════════════════════════════════

def test_netmon_active(client: TestClient, auth_headers: dict):
    resp = client.post(
        "/api/v1/netmon",
        headers=auth_headers,
        json={"mode": "active", "analyze": False, "offline": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "active_connections" in data
    assert "risk" in data


def test_watch_lifecycle(client: TestClient, auth_headers: dict):
    r_create = client.post(
        "/api/v1/watch/tasks",
        headers=auth_headers,
        json={"name": "Test Watch", "targets": ["8.8.8.8"], "interval_seconds": 60, "offline": True},
    )
    assert r_create.status_code == 200
    watch_id = r_create.json()["id"]

    r_list = client.get("/api/v1/watch/tasks", headers=auth_headers)
    assert r_list.status_code == 200
    assert any(t["id"] == watch_id for t in r_list.json()["tasks"])

    r_stop = client.post(f"/api/v1/watch/tasks/{watch_id}/stop", headers=auth_headers)
    assert r_stop.status_code == 200
    assert r_stop.json()["stopped"] is True

    r_del = client.delete(f"/api/v1/watch/tasks/{watch_id}", headers=auth_headers)
    assert r_del.status_code == 200


def test_exports_and_html_xss_protection(client: TestClient, auth_headers: dict):
    sample_result = {
        "meta": {"tool": "bt-knife", "version": "1.0.0", "scan_date": "2026-12-16T00:00:00Z", "scan_duration_ms": 5},
        "target": {"type": "url", "value": "https://evil.com/<script>alert(1)</script>"},
        "sources": [{"name": "TestSource", "verdict": "MALICIOUS", "score": 0.9, "detections": "<b>bad</b>"}],
        "risk": {"level": "MALICIOUS", "score": 0.9},
    }
    for fmt in ("stix2", "misp", "csv", "json", "html"):
        resp = client.post("/api/v1/export", headers=auth_headers, json={"result": sample_result, "format": fmt})
        assert resp.status_code == 200, f"Export {fmt} failed: {resp.text}"
        if fmt == "html":
            assert "<script>alert(1)</script>" not in resp.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in resp.text


def test_history_cache_and_config(client: TestClient, auth_headers: dict):
    # Créer une entrée via hash
    r_hash = client.post(
        "/api/v1/analyze/hash",
        headers=auth_headers,
        json={"hash": "44d88612fea8a8f36de82e1278abb02f", "offline": True},
    )
    scan_id = r_hash.json()["scan_id"]

    r_hist = client.get("/api/v1/history", headers=auth_headers)
    assert r_hist.status_code == 200
    assert any(item["id"] == scan_id for item in r_hist.json()["items"])

    r_detail = client.get(f"/api/v1/history/{scan_id}", headers=auth_headers)
    assert r_detail.status_code == 200
    assert r_detail.json()["result"]["target"]["value"] == "44d88612fea8a8f36de82e1278abb02f"

    assert client.delete(f"/api/v1/history/{scan_id}", headers=auth_headers).status_code == 200

    # Cache stats
    r_cache = client.get("/api/v1/cache/stats", headers=auth_headers)
    assert r_cache.status_code == 200

    # Config sources : jamais de clé brute retournée & rejet d'injection \n
    r_cfg = client.get("/api/v1/config/sources", headers=auth_headers)
    assert r_cfg.status_code == 200
    assert all("api_key" not in src for src in r_cfg.json()["sources"])

    r_inj = client.put(
        "/api/v1/config/sources/virustotal",
        headers=auth_headers,
        json={"api_key": "abc\nMALICIOUS=1", "persist_env": False},
    )
    assert r_inj.status_code == 400
