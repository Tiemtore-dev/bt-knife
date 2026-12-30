"""
modules/ip_analyzer.py — Module d'analyse d'adresses IP.
═══════════════════════════════════════════════════════
Fonctionnalités :
  1. Géolocalisation (ip-api.com)
  2. Reverse DNS
  3. ASN / Organisation (WHOIS)
  4. Sources TI (AbuseIPDB, Shodan, OTX, ThreatFox, VT, MetaDefender)
  5. Blacklists DNS (SPAMHAUS, SORBS, Barracuda)
  6. Détection Tor / VPN / Datacenter
"""

import asyncio
import socket
import time
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from config import settings
from core.logger import log
from core.utils import VERSION, is_valid_ip, reverse_dns
from sources import get_enabled_sources
from sources.base_source import SourceResult


# ══════════════════════════════════════════════════════════════════════════════
# Géolocalisation
# ══════════════════════════════════════════════════════════════════════════════

async def _geolocate_ip(ip: str) -> dict:
    """Géolocalise une IP via HTTPS (ipwho.is, puis fallback ip-api.com).

    Utilise ipwho.is (HTTPS, gratuit, sans clé) en priorité pour protéger
    les IPs investiguées contre l'interception réseau.
    """
    # ── Source 1 : ipwho.is (HTTPS, gratuit) ─────────────────────────────
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"https://ipwho.is/{ip}",
                timeout=aiohttp.ClientTimeout(total=5),
                ssl=True,
            ) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    if data.get("success", False):
                        return {
                            "country": data.get("country", ""),
                            "country_code": data.get("country_code", ""),
                            "region": data.get("region", ""),
                            "city": data.get("city", ""),
                            "lat": data.get("latitude"),
                            "lon": data.get("longitude"),
                            "timezone": data.get("timezone", {}).get("id", ""),
                            "isp": data.get("connection", {}).get("isp", ""),
                            "org": data.get("connection", {}).get("org", ""),
                            "as": f"AS{data.get('connection', {}).get('asn', '')}",
                            "asname": data.get("connection", {}).get("org", ""),
                            "is_mobile": False,
                            "is_proxy": data.get("security", {}).get("proxy", False),
                            "is_hosting": False,
                        }
    except Exception:
        log.debug("ipwho.is échoué pour %s — fallback vers ip-api.com", ip)

    # ── Source 2 (fallback) : ip-api.com (HTTP seulement en gratuit) ──────
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"},
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("status") == "success":
                        return {
                            "country": data.get("country", ""),
                            "country_code": data.get("countryCode", ""),
                            "region": data.get("regionName", ""),
                            "city": data.get("city", ""),
                            "lat": data.get("lat"),
                            "lon": data.get("lon"),
                            "timezone": data.get("timezone", ""),
                            "isp": data.get("isp", ""),
                            "org": data.get("org", ""),
                            "as": data.get("as", ""),
                            "asname": data.get("asname", ""),
                            "is_mobile": data.get("mobile", False),
                            "is_proxy": data.get("proxy", False),
                            "is_hosting": data.get("hosting", False),
                        }
    except Exception as e:
        log.warning("Erreur géolocalisation IP %s : %s", ip, e)
    return {}


# ══════════════════════════════════════════════════════════════════════════════
# DNSBL (DNS Blacklists)
# ══════════════════════════════════════════════════════════════════════════════

DNSBL_SERVERS = [
    ("zen.spamhaus.org", "Spamhaus"),
    ("dnsbl.sorbs.net", "SORBS"),
    ("b.barracudacentral.org", "Barracuda"),
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl-1.uceprotect.net", "UCEProtect"),
]


async def _check_dnsbl(ip: str) -> list[dict]:
    """Vérifie une IP contre les DNS blacklists."""
    reversed_ip = ".".join(reversed(ip.split(".")))
    results = []

    loop = asyncio.get_event_loop()

    async def _check_one(dnsbl: str, name: str):
        query = f"{reversed_ip}.{dnsbl}"
        try:
            await loop.run_in_executor(None, socket.gethostbyname, query)
            return {"blacklist": name, "server": dnsbl, "listed": True}
        except socket.gaierror:
            return {"blacklist": name, "server": dnsbl, "listed": False}
        except Exception:
            return {"blacklist": name, "server": dnsbl, "listed": False}

    tasks = [_check_one(server, name) for server, name in DNSBL_SERVERS]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r]


# ══════════════════════════════════════════════════════════════════════════════
# Détection Tor / VPN
# ══════════════════════════════════════════════════════════════════════════════

async def _check_tor_exit(ip: str) -> bool:
    """Vérifie si l'IP est un nœud de sortie Tor via le DNS."""
    reversed_ip = ".".join(reversed(ip.split(".")))
    query = f"{reversed_ip}.dnsel.torproject.org"
    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, socket.gethostbyname, query)
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
# Sources TI pour IP
# ══════════════════════════════════════════════════════════════════════════════

async def _query_sources_ip(ip: str, timeout: int = 10) -> list[SourceResult]:
    """Interroge toutes les sources activées pour une IP."""
    sources = get_enabled_sources(timeout=timeout)
    tasks = [source.check_ip(ip) for source in sources]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    final = []
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            final.append(SourceResult(
                source_name=sources[i].name, enabled=True,
                verdict="ERROR", error=str(result),
            ))
        elif result.verdict != "NOT_SUPPORTED":
            final.append(result)
    return final


# ══════════════════════════════════════════════════════════════════════════════
# Analyseur principal
# ══════════════════════════════════════════════════════════════════════════════

async def analyze_ip(ip: str, timeout: int = 10) -> dict:
    """
    Analyse complète d'une adresse IP.

    Args:
        ip: Adresse IPv4 à analyser
        timeout: Timeout par source

    Returns:
        Dict avec tous les résultats d'analyse
    """
    start_time = time.time()

    if not is_valid_ip(ip):
        return {"error": f"Adresse IP invalide : {ip}"}

    log.info("🌐 Analyse IP : %s", ip)

    result = {
        "meta": {
            "tool": "donzark",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "ip",
            "value": ip,
        },
    }

    # Exécution parallèle de toutes les vérifications
    geo_task = _geolocate_ip(ip)
    dnsbl_task = _check_dnsbl(ip)
    tor_task = _check_tor_exit(ip)
    sources_task = _query_sources_ip(ip, timeout=timeout)

    geo, dnsbl, is_tor, source_results = await asyncio.gather(
        geo_task, dnsbl_task, tor_task, sources_task
    )

    # ── Reverse DNS ──────────────────────────────────────────────────────
    rdns = reverse_dns(ip)
    result["reverse_dns"] = rdns

    # ── Géolocalisation ──────────────────────────────────────────────────
    result["geolocation"] = geo

    # ── ASN / Org ────────────────────────────────────────────────────────
    result["network"] = {
        "asn": geo.get("as", ""),
        "asname": geo.get("asname", ""),
        "org": geo.get("org", ""),
        "isp": geo.get("isp", ""),
    }

    # ── DNSBL ────────────────────────────────────────────────────────────
    listed_bls = [d for d in dnsbl if d.get("listed")]
    result["dnsbl"] = {
        "checked": len(dnsbl),
        "listed_count": len(listed_bls),
        "listings": listed_bls,
    }

    # ── Détection spéciale ───────────────────────────────────────────────
    result["detections"] = {
        "is_tor_exit": is_tor,
        "is_proxy": geo.get("is_proxy", False),
        "is_hosting": geo.get("is_hosting", False),
        "is_mobile": geo.get("is_mobile", False),
    }

    # ── Sources TI ───────────────────────────────────────────────────────
    result["sources"] = [
        {
            "name": sr.source_name,
            "verdict": sr.verdict,
            "detections": sr.detections,
            "score": sr.score,
            "response_time_ms": sr.response_time_ms,
            "raw": sr.raw,
            "error": sr.error,
        }
        for sr in source_results
    ]

    # ── Score agrégé ─────────────────────────────────────────────────────
    malicious_sources = sum(1 for sr in source_results if sr.verdict == "MALICIOUS")
    suspicious_sources = sum(1 for sr in source_results if sr.verdict == "SUSPICIOUS")
    flagged_sources = [sr.source_name for sr in source_results if sr.verdict in ("MALICIOUS", "SUSPICIOUS")]
    threat_count = malicious_sources + suspicious_sources
    total_checked = sum(1 for sr in source_results if sr.verdict not in ("ERROR", "NOT_SUPPORTED", "UNKNOWN"))

    # Facteurs de risque supplémentaires
    risk_factors = []
    if is_tor:
        risk_factors.append("Tor exit node")
    if listed_bls:
        bl_names = ", ".join(b.get("blacklist", b.get("server", "?")) for b in listed_bls)
        risk_factors.append(f"DNSBL: {len(listed_bls)} liste(s) ({bl_names})")
    if geo.get("is_proxy"):
        risk_factors.append("Proxy/VPN détecté")

    score = 0.0
    if total_checked > 0:
        score = threat_count / total_checked
    if is_tor:
        score = max(score, 0.5)
    if listed_bls:
        score = max(score, 0.3 * len(listed_bls))
    score = min(score, 1.0)

    has_signal = bool(flagged_sources or is_tor or listed_bls)
    if not has_signal and total_checked == 0:
        level = "UNKNOWN"
    elif not has_signal:
        level = "CLEAN"
        score = 0.0
    elif score >= 0.8:
        level = "MALICIOUS"
    elif score >= 0.5:
        level = "HIGH_RISK"
    elif score >= 0.25 or has_signal:
        level = "SUSPICIOUS"
    else:
        level = "CLEAN"

    result["risk"] = {
        "score": round(score, 4),
        "level": level,
        "risk_factors": risk_factors,
        "flagged_sources": flagged_sources,
        "malicious_sources": malicious_sources,
        "suspicious_sources": suspicious_sources,
        "total_checked": total_checked,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
