"""
modules/domain_analyzer.py — Module d'analyse de domaines.
═════════════════════════════════════════════════════════
Fonctionnalités :
  1. DNS complet : A, AAAA, MX, TXT, NS, CNAME, SOA
  2. WHOIS enrichi
  3. SPF / DKIM / DMARC parsing
  4. Sous-domaines via crt.sh
  5. Sources TI (parallèle)
  6. Score de réputation agrégé
"""

import asyncio
import re
import time
from datetime import datetime, timezone
from typing import Optional

import aiohttp

from config import settings
from core.logger import log
from core.utils import VERSION, is_valid_domain
from sources import get_enabled_sources
from sources.base_source import SourceResult


# ══════════════════════════════════════════════════════════════════════════════
# Résolution DNS complète
# ══════════════════════════════════════════════════════════════════════════════

def _resolve_dns(domain: str) -> dict:
    """Résout tous les types d'enregistrements DNS."""
    records = {
        "A": [], "AAAA": [], "MX": [], "TXT": [],
        "NS": [], "CNAME": [], "SOA": None,
    }

    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5
        resolver.timeout = 5

        for rtype in ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]:
            try:
                answers = resolver.resolve(domain, rtype)
                for rdata in answers:
                    if rtype == "MX":
                        records[rtype].append({
                            "priority": rdata.preference,
                            "exchange": str(rdata.exchange),
                        })
                    else:
                        records[rtype].append(str(rdata))
            except Exception:
                continue

        # SOA
        try:
            soa = resolver.resolve(domain, "SOA")
            for rdata in soa:
                records["SOA"] = {
                    "mname": str(rdata.mname),
                    "rname": str(rdata.rname),
                    "serial": rdata.serial,
                    "refresh": rdata.refresh,
                    "retry": rdata.retry,
                    "expire": rdata.expire,
                    "minimum": rdata.minimum,
                }
        except Exception:
            pass

    except ImportError:
        log.debug("dnspython non installé — DNS basique")
        import socket
        try:
            ips = socket.getaddrinfo(domain, None, socket.AF_INET)
            records["A"] = list(set(r[4][0] for r in ips))
        except Exception:
            pass

    return records


# ══════════════════════════════════════════════════════════════════════════════
# WHOIS enrichi
# ══════════════════════════════════════════════════════════════════════════════

def _whois_lookup(domain: str) -> dict:
    """Récupère les informations WHOIS enrichies."""
    info = {
        "created": "", "expires": "", "updated": "",
        "registrar": "", "registrant_country": "",
        "privacy_protection": False, "status": [],
        "name_servers": [],
    }

    try:
        import whois
        w = whois.whois(domain)

        if w.creation_date:
            d = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
            info["created"] = str(d)
            info["domain_age_days"] = max(0, (datetime.now() - d).days) if d else 0

        if w.expiration_date:
            d = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
            info["expires"] = str(d)
            info["days_remaining"] = max(0, (d - datetime.now()).days) if d else 0

        if w.updated_date:
            d = w.updated_date[0] if isinstance(w.updated_date, list) else w.updated_date
            info["updated"] = str(d)

        info["registrar"] = w.registrar or ""
        info["registrant_country"] = w.country or ""

        if w.status:
            info["status"] = w.status if isinstance(w.status, list) else [w.status]

        if w.name_servers:
            info["name_servers"] = w.name_servers if isinstance(w.name_servers, list) else [w.name_servers]

        # Détection privacy protection
        registrant = str(w.get("registrant_name", "")).lower()
        if any(kw in registrant for kw in ["privacy", "proxy", "redacted", "whoisguard", "domains by proxy"]):
            info["privacy_protection"] = True

    except ImportError:
        log.debug("python-whois non installé — WHOIS ignoré")
    except Exception as e:
        info["error"] = str(e)

    return info


# ══════════════════════════════════════════════════════════════════════════════
# SPF / DKIM / DMARC
# ══════════════════════════════════════════════════════════════════════════════

def _parse_email_security(domain: str, txt_records: list[str]) -> dict:
    """Parse les enregistrements SPF, DKIM et DMARC."""
    result = {
        "spf": {"found": False, "record": "", "analysis": ""},
        "dkim": {"found": False},
        "dmarc": {"found": False, "record": "", "policy": ""},
    }

    # SPF
    for txt in txt_records:
        if txt.startswith("v=spf1"):
            result["spf"]["found"] = True
            result["spf"]["record"] = txt
            if "-all" in txt:
                result["spf"]["analysis"] = "Strict (hard fail)"
            elif "~all" in txt:
                result["spf"]["analysis"] = "Permissif (soft fail)"
            elif "+all" in txt:
                result["spf"]["analysis"] = "⚠️ Dangereux (permet tout)"
            break

    # DMARC (via DNS)
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 5
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = str(rdata).strip('"')
            if txt.startswith("v=DMARC1"):
                result["dmarc"]["found"] = True
                result["dmarc"]["record"] = txt
                # Extraire la policy
                policy_match = re.search(r"p=(\w+)", txt)
                if policy_match:
                    result["dmarc"]["policy"] = policy_match.group(1)
    except Exception:
        pass

    # DKIM (vérification basique du sélecteur par défaut)
    for selector in ["default", "google", "selector1", "selector2", "k1"]:
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.lifetime = 3
            answers = resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            if answers:
                result["dkim"]["found"] = True
                result["dkim"]["selector"] = selector
                break
        except Exception:
            continue

    return result


# ══════════════════════════════════════════════════════════════════════════════
# Sous-domaines via crt.sh
# ══════════════════════════════════════════════════════════════════════════════

async def _enumerate_subdomains(domain: str) -> list[str]:
    """Énumère les sous-domaines via crt.sh (Certificate Transparency)."""
    subdomains = set()
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                timeout=aiohttp.ClientTimeout(total=10),
                ssl=True,
            ) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    for entry in data:
                        names = entry.get("name_value", "").split("\n")
                        for name in names:
                            name = name.strip().lower()
                            if name.endswith(f".{domain}") or name == domain:
                                subdomains.add(name)
    except Exception as e:
        log.debug("Erreur énumération sous-domaines via crt.sh : %s", e)

    return sorted(subdomains)


# ══════════════════════════════════════════════════════════════════════════════
# Sources TI pour domaine
# ══════════════════════════════════════════════════════════════════════════════

async def _query_sources_domain(domain: str, timeout: int = 10) -> list[SourceResult]:
    """Interroge toutes les sources activées pour un domaine."""
    sources = get_enabled_sources(timeout=timeout)
    tasks = [source.check_domain(domain) for source in sources]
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

async def analyze_domain(domain: str, timeout: int = 10) -> dict:
    """
    Analyse complète d'un domaine.

    Args:
        domain: Nom de domaine à analyser
        timeout: Timeout par source

    Returns:
        Dict avec tous les résultats d'analyse
    """
    start_time = time.time()

    if not is_valid_domain(domain):
        return {"error": f"Domaine invalide : {domain}"}

    log.info("🌍 Analyse domaine : %s", domain)

    result = {
        "meta": {
            "tool": "donzark",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "domain",
            "value": domain,
        },
    }

    # ── 1. DNS ───────────────────────────────────────────────────────────
    dns_records = _resolve_dns(domain)
    result["dns"] = dns_records

    # ── 2. WHOIS ─────────────────────────────────────────────────────────
    result["whois"] = _whois_lookup(domain)

    # ── 3. Email Security (SPF/DKIM/DMARC) ──────────────────────────────
    result["email_security"] = _parse_email_security(domain, dns_records.get("TXT", []))

    # ── 4. Sous-domaines + Sources TI (parallèle) ───────────────────────
    subdomain_task = _enumerate_subdomains(domain)
    sources_task = _query_sources_domain(domain, timeout=timeout)

    subdomains, source_results = await asyncio.gather(subdomain_task, sources_task)

    result["subdomains"] = {
        "count": len(subdomains),
        "list": subdomains[:100],
    }

    # ── 5. Sources TI ───────────────────────────────────────────────────
    result["sources"] = [
        {
            "name": sr.source_name,
            "verdict": sr.verdict,
            "detections": sr.detections,
            "score": sr.score,
            "response_time_ms": sr.response_time_ms,
            "error": sr.error,
        }
        for sr in source_results
    ]

    # ── 6. Score de réputation ───────────────────────────────────────────
    threat_count = sum(1 for sr in source_results if sr.verdict == "MALICIOUS")
    suspicious_count = sum(1 for sr in source_results if sr.verdict == "SUSPICIOUS")
    flagged_sources = [sr.source_name for sr in source_results if sr.verdict in ("MALICIOUS", "SUSPICIOUS")]
    total = sum(1 for sr in source_results if sr.verdict not in ("ERROR", "NOT_SUPPORTED", "UNKNOWN"))

    risk_factors = []
    whois = result["whois"]
    if whois.get("domain_age_days", 365) < 7:
        risk_factors.append("Domaine très récent (< 7 jours)")
    elif whois.get("domain_age_days", 365) < 30:
        risk_factors.append("Domaine récent (< 30 jours)")
    if whois.get("privacy_protection"):
        risk_factors.append("WHOIS privacy activé")
    if not result["email_security"]["spf"]["found"]:
        risk_factors.append("Pas de SPF")
    if not result["email_security"]["dmarc"]["found"]:
        risk_factors.append("Pas de DMARC")

    score = 0.0
    if total > 0:
        score = (threat_count + suspicious_count * 0.5) / total
    score = min(score, 1.0)

    has_signal = bool(flagged_sources)
    if not has_signal and total == 0:
        level = "UNKNOWN"
        score = 0.0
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
        "malicious_sources": threat_count,
        "suspicious_sources": suspicious_count,
        "total_checked": total,
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
