#!/usr/bin/env python3
"""
test_real.py — Tests réels sur données live pour bt-knife.
Exécute chaque module avec des données réelles et affiche les résultats.
"""

import asyncio
import json
import sys
import time
import traceback


# ── Helper ───────────────────────────────────────────────────────────────────

def print_section(title):
    print(f"\n{'═' * 60}")
    print(f"  {title}")
    print(f"{'═' * 60}")

def print_result(label, result):
    if isinstance(result, dict):
        risk = result.get("risk", {})
        meta = result.get("meta", {})
        target = result.get("target", {})
        sources = result.get("sources", [])

        print(f"  Target: {target.get('value', '')}")
        print(f"  Risk : {risk.get('level', 'N/A')} (score={risk.get('score', 'N/A')})")
        print(f"  Sources: {len(sources)} queried")
        for s in sources:
            v = s.get("verdict", "?")
            d = s.get("detections", "") or s.get("error", "")
            print(f"    • {s.get('name', '?'):20s} → {v:12s} | {d}")
        print(f"  Duration: {meta.get('scan_duration_ms', '?')}ms")

        # ML info
        ml = result.get("ml", {})
        if ml.get("enabled") and ml.get("score") is not None:
            print(f"  ML: score={ml['score']:.4f}  label={ml['label']}  confidence={ml.get('confidence', '?')}")
    else:
        print(f"  {result}")


async def main():
    errors = []
    total = 0
    passed = 0

    # ── TEST 1: URL bénigne (google.com) avec ML ─────────────────────────
    print_section("TEST 1: URL bénigne — https://google.com (avec ML)")
    total += 1
    try:
        from modules.url_analyzer import analyze_url
        result = await analyze_url("https://google.com", use_ml=True, timeout=15)
        print_result("URL bénigne", result)
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
        else:
            errors.append(f"TEST 1: {result.get('error')}")
            print(f"  ❌ FAIL: {result.get('error')}")
    except Exception as e:
        errors.append(f"TEST 1: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 2: URL suspecte ─────────────────────────────────────────────
    print_section("TEST 2: URL suspecte — http://testsafebrowsing.appspot.com/s/phishing.html")
    total += 1
    try:
        result = await analyze_url("http://testsafebrowsing.appspot.com/s/phishing.html", use_ml=True, timeout=15)
        print_result("URL suspecte", result)
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
        else:
            errors.append(f"TEST 2: {result.get('error')}")
            print(f"  ❌ FAIL: {result.get('error')}")
    except Exception as e:
        errors.append(f"TEST 2: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 3: IP (8.8.8.8 Google DNS) ──────────────────────────────────
    print_section("TEST 3: IP analysis — 8.8.8.8 (Google DNS)")
    total += 1
    try:
        from modules.ip_analyzer import analyze_ip
        result = await analyze_ip("8.8.8.8", timeout=15)
        print_result("IP", result)
        geo = result.get("geolocation", {})
        print(f"  Geo: {geo.get('city', '?')}, {geo.get('country', '?')}")
        print(f"  ISP: {geo.get('isp', '?')}")
        print(f"  rDNS: {result.get('reverse_dns', '?')}")
        dnsbl = result.get("dnsbl", {})
        print(f"  DNSBL: {dnsbl.get('listed_count', '?')}/{dnsbl.get('checked', '?')} listed")
        det = result.get("detections", {})
        print(f"  Tor: {det.get('is_tor_exit', '?')} | Proxy: {det.get('is_proxy', '?')} | Hosting: {det.get('is_hosting', '?')}")
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
        else:
            errors.append(f"TEST 3: {result.get('error')}")
    except Exception as e:
        errors.append(f"TEST 3: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 4: IP malveillante connue ───────────────────────────────────
    print_section("TEST 4: IP malveillante — 185.220.101.1 (nœud Tor connu)")
    total += 1
    try:
        result = await analyze_ip("185.220.101.1", timeout=15)
        print_result("IP malveillante", result)
        det = result.get("detections", {})
        print(f"  Tor: {det.get('is_tor_exit', '?')}")
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 4: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 5: Domain analysis ──────────────────────────────────────────
    print_section("TEST 5: Domain analysis — github.com")
    total += 1
    try:
        from modules.domain_analyzer import analyze_domain
        result = await analyze_domain("github.com", timeout=15)
        print_result("Domain", result)
        dns = result.get("dns", {})
        print(f"  A Records: {dns.get('A', [])[:3]}")
        print(f"  NS: {dns.get('NS', [])[:3]}")
        whois = result.get("whois", {})
        print(f"  Registrar: {whois.get('registrar', '?')}")
        print(f"  Age: {whois.get('domain_age_days', '?')} jours")
        email = result.get("email_security", {})
        print(f"  SPF: {email.get('spf', {}).get('found', '?')} | DKIM: {email.get('dkim', {}).get('found', '?')} | DMARC: {email.get('dmarc', {}).get('found', '?')}")
        subs = result.get("subdomains", {})
        print(f"  Sous-domaines: {subs.get('count', '?')} trouvés")
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 5: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 6: Hash lookup (EICAR test file SHA256) ─────────────────────
    print_section("TEST 6: Hash lookup — EICAR test file")
    total += 1
    eicar_sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    try:
        from modules.hash_lookup import analyze_hash
        result = await analyze_hash(eicar_sha256, timeout=15)
        print_result("Hash", result)
        if "error" not in result:
            passed += 1
            print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 6: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 7: Port scan localhost ──────────────────────────────────────
    print_section("TEST 7: Port scan — localhost (rapide)")
    total += 1
    try:
        from modules.port_scanner import scan_ports
        result = await scan_ports("127.0.0.1", ports=[22, 80, 443, 8080], timeout=1.0)
        print(f"  Target: {result.get('target', '?')}")
        print(f"  Open ports: {result.get('total_open', 0)}")
        for p in result.get("open_ports", []):
            print(f"    • {p['port']}/tcp → {p['service']} | {p.get('banner', '')[:60]}")
        print(f"  Duration: {result.get('meta', {}).get('scan_duration_ms', '?')}ms")
        passed += 1
        print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 7: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 8: IOC Exporter (STIX2) ─────────────────────────────────────
    print_section("TEST 8: IOC Export — STIX2")
    total += 1
    try:
        from modules.ioc_exporter import export_iocs
        # Utiliser le résultat du test 1
        fake_result = {
            "target": {"type": "ip", "value": "8.8.8.8"},
            "risk": {"level": "CLEAN", "score": 0.1},
            "sources": [{"name": "AbuseIPDB", "verdict": "CLEAN", "detections": "Score: 0%"}],
        }
        stix_output = export_iocs(fake_result, format="stix2")
        stix_data = json.loads(stix_output)
        print(f"  Bundle type: {stix_data.get('type', '?')}")
        print(f"  Objects: {len(stix_data.get('objects', []))}")
        for obj in stix_data.get("objects", []):
            print(f"    • {obj.get('type', '?')}: {obj.get('name', obj.get('value', obj.get('id', '')[:30]))}")
        passed += 1
        print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 8: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 9: Cache Manager ────────────────────────────────────────────
    print_section("TEST 9: Cache Manager")
    total += 1
    try:
        from modules.cache_manager import CacheManager
        cache = CacheManager(db_path="/tmp/bt-knife-test.db")
        cache.set("test_source", "url", "https://test.com", {"verdict": "CLEAN"}, ttl=60)
        cached = cache.get("test_source", "url", "https://test.com")
        print(f"  Set + Get: {cached}")
        stats = cache.stats()
        print(f"  Stats: {stats.get('active_entries', '?')} active entries")
        cache.clear()
        cache.close()
        import os
        os.unlink("/tmp/bt-knife-test.db")
        passed += 1
        print("  ✅ PASS")
    except Exception as e:
        errors.append(f"TEST 9: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── TEST 10: ML Engine ───────────────────────────────────────────────
    print_section("TEST 10: ML Engine — predict_url")
    total += 1
    try:
        from modules.ml_engine import MLEngine
        engine = MLEngine()
        if engine.load():
            print(f"  Model loaded ✓")
            print(f"  Threshold: {engine.model_info.get('threshold', '?')}")
            # Predict on a known benign URL
            ml_result = engine.predict_url("https://www.google.com")
            if ml_result:
                print(f"  google.com → score={ml_result.score:.4f}  label={ml_result.label}  confidence={ml_result.confidence:.4f} ({ml_result.confidence_level})")
                passed += 1
                print("  ✅ PASS")
            else:
                print("  ❌ FAIL: predict_url returned None")
                errors.append("TEST 10: predict_url returned None")
        else:
            print("  ⚠️  Model failed to load (may need compatible sklearn version)")
            errors.append("TEST 10: Model failed to load")
    except Exception as e:
        errors.append(f"TEST 10: {e}")
        print(f"  ❌ EXCEPTION: {e}")
        traceback.print_exc()

    # ── Résumé ───────────────────────────────────────────────────────────
    print_section(f"RÉSUMÉ: {passed}/{total} tests passés")
    if errors:
        print("  Erreurs :")
        for e in errors:
            print(f"    ❌ {e}")
    else:
        print("  🎉 Tous les tests passés !")

    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
