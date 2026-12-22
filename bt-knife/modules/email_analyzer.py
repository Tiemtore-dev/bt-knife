"""
modules/email_analyzer.py — Module d'analyse d'adresses email.
══════════════════════════════════════════════════════════════
Vérifie une adresse email :
  - Validation syntaxique et MX
  - Vérification du domaine (SPF, DKIM, DMARC)
  - Recherche dans les breaches (HIBP)
  - Ancienneté du domaine (WHOIS)
  - Sources TI (OTX, ThreatFox)
"""

import asyncio
import re
import time
from datetime import datetime, timezone

from core.logger import log
from core.utils import is_valid_domain, VERSION


async def _check_mx(domain: str) -> dict:
    """Vérifie l'existence d'enregistrements MX pour le domaine."""
    import dns.resolver
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_records = [
            {"priority": r.preference, "exchange": str(r.exchange).rstrip(".")}
            for r in answers
        ]
        return {"valid": True, "records": mx_records}
    except Exception:
        return {"valid": False, "records": []}


async def _check_disposable(domain: str) -> bool:
    """Vérifie si le domaine est un fournisseur jetable connu."""
    disposable_domains = {
        "tempmail.com", "guerrillamail.com", "mailinator.com", "throwaway.email",
        "yopmail.com", "trashmail.com", "10minutemail.com", "temp-mail.org",
        "fakeinbox.com", "sharklasers.com", "guerrillamailblock.com",
        "grr.la", "dispostable.com", "mailnesia.com", "maildrop.cc",
        "mailcatch.com", "tempr.email", "discard.email", "tmpmail.net",
    }
    return domain.lower() in disposable_domains


async def _check_email_security(domain: str) -> dict:
    """Vérifie SPF, DKIM, DMARC pour le domaine."""
    import dns.resolver
    result = {"spf": None, "dkim": None, "dmarc": None}

    # SPF
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for r in answers:
            # Concaténer les parties du TXT record (multi-part)
            txt = "".join(s.decode() if isinstance(s, bytes) else str(s) for s in r.strings)
            if txt.startswith("v=spf1"):
                result["spf"] = {"present": True, "record": txt}
                break
        if not result["spf"]:
            result["spf"] = {"present": False}
    except Exception:
        result["spf"] = {"present": False}

    # DMARC
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        for r in answers:
            txt = "".join(s.decode() if isinstance(s, bytes) else str(s) for s in r.strings)
            if "v=dmarc" in txt.lower():
                policy = "none"
                for part in txt.split(";"):
                    part = part.strip()
                    if part.lower().startswith("p="):
                        policy = part[2:].strip()
                result["dmarc"] = {"present": True, "policy": policy, "record": txt}
                break
        if not result["dmarc"]:
            result["dmarc"] = {"present": False}
    except Exception:
        result["dmarc"] = {"present": False}

    # DKIM — sélecteurs courants (Google, Microsoft, Mailchimp, etc.)
    dkim_found = False
    selectors = [
        "google", "default", "selector1", "selector2",  # Microsoft
        "mail", "k1", "k2", "k3",  # Mailchimp
        "dkim", "s1", "s2", "sig1",  # Generics
        "20161025", "20230601",  # Google rotated keys
        "smtpapi", "mandrill", "mxvault",  # ESP
    ]
    for selector in selectors:
        try:
            answers = dns.resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            if answers:
                dkim_found = True
                result["dkim"] = {"present": True, "selector": selector}
                break
        except Exception:
            continue
    if not dkim_found:
        result["dkim"] = {"present": False}

    return result


async def _check_hibp(email: str) -> dict:
    """Vérifie si l'email apparaît dans les breaches connues (Have I Been Pwned)."""
    import aiohttp
    try:
        headers = {
            "User-Agent": "bt-knife-BlueTeam",
        }
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers, ssl=True) as resp:
                if resp.status == 200:
                    breaches = await resp.json(content_type=None)
                    return {
                        "breached": True,
                        "count": len(breaches),
                        "breaches": [
                            {"name": b.get("Name", ""), "date": b.get("BreachDate", "")}
                            for b in breaches[:10]
                        ],
                    }
                elif resp.status == 404:
                    return {"breached": False, "count": 0, "breaches": []}
                elif resp.status == 401:
                    return {"breached": None, "error": "Clé API HIBP requise (plan payant)", "count": 0}
                else:
                    return {"breached": None, "error": f"HTTP {resp.status}", "count": 0}
    except Exception as e:
        return {"breached": None, "error": str(e), "count": 0}


async def _check_whois_age(domain: str) -> dict:
    """Vérifie l'âge du domaine via WHOIS."""
    try:
        import whois
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            age_days = (datetime.now() - creation).days
            return {
                "creation_date": str(creation),
                "age_days": age_days,
                "suspicious": age_days < 30,  # Domaine < 30 jours = suspect
            }
    except Exception:
        pass
    return {"creation_date": None, "age_days": None, "suspicious": None}


async def analyze_email(
    email: str,
    timeout: int = 10,
    offline: bool = False,
) -> dict:
    """
    Analyse complète d'une adresse email.

    Args:
        email: Adresse email à analyser
        timeout: Timeout par source
        offline: Si True, désactive les appels réseau (HIBP, MX, WHOIS)

    Returns:
        Dict avec résultats d'analyse
    """
    start_time = time.time()

    # Validation syntaxique
    email_regex = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    if not re.match(email_regex, email):
        return {"error": f"Adresse email invalide : {email}"}

    local_part, domain = email.rsplit("@", 1)
    log.info("📧 Analyse email : %s", email)

    result = {
        "meta": {
            "tool": "bt-knife",
            "version": VERSION,
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "email",
            "value": email,
            "local_part": local_part,
            "domain": domain,
        },
    }

    if offline:
        # Mode offline : uniquement les vérifications locales
        is_disposable = await _check_disposable(domain)
        mx_result = {"valid": None, "offline": True}
        security = {"spf": None, "dkim": None, "dmarc": None, "offline": True}
        hibp = {"breached": None, "offline": True}
        whois_age = {"offline": True}
        result["mx"] = mx_result
        result["disposable"] = is_disposable
        result["email_security"] = security
        result["hibp"] = hibp
        result["domain_age"] = whois_age
    else:
        # Analyses en parallèle (nécessite réseau)
        mx_task = _check_mx(domain)
        disposable_task = _check_disposable(domain)
        security_task = _check_email_security(domain)
        hibp_task = _check_hibp(email)
        whois_task = _check_whois_age(domain)

        mx_result, is_disposable, security, hibp, whois_age = await asyncio.gather(
            mx_task, disposable_task, security_task, hibp_task, whois_task,
            return_exceptions=True,
        )

        # Gérer les exceptions
        if isinstance(mx_result, Exception):
            mx_result = {"valid": False, "error": str(mx_result)}
        if isinstance(is_disposable, Exception):
            is_disposable = False
        if isinstance(security, Exception):
            security = {"spf": None, "dkim": None, "dmarc": None}
        if isinstance(hibp, Exception):
            hibp = {"breached": None, "error": str(hibp)}
        if isinstance(whois_age, Exception):
            whois_age = {}

        result["mx"] = mx_result
        result["disposable"] = is_disposable
        result["email_security"] = security
        result["hibp"] = hibp
        result["domain_age"] = whois_age

    # Analyse TI du domaine (ignorée en mode offline)
    sources_results = []
    if not offline:
        try:
            from sources import get_enabled_sources
            sources = get_enabled_sources(timeout=timeout)
            check_tasks = []
            for source in sources:
                check_tasks.append(source.check_domain(domain))

            source_results = await asyncio.gather(*check_tasks, return_exceptions=True)
            for sr in source_results:
                if isinstance(sr, Exception):
                    continue
                if sr.verdict != "NOT_SUPPORTED":
                    sources_results.append({
                        "name": sr.source_name,
                        "verdict": sr.verdict,
                        "detections": sr.detections,
                        "score": sr.score,
                        "error": sr.error,
                        "response_time_ms": sr.response_time_ms,
                    })
        except Exception as e:
            log.warning("Erreur sources TI pour %s : %s", domain, e)

    result["sources"] = sources_results

    # Calcul du score de risque
    threats = []
    score = 0.0

    if not mx_result.get("offline") and not mx_result.get("valid"):
        threats.append("Pas d'enregistrement MX — domaine ne peut recevoir d'email")
        score += 0.3

    if is_disposable:
        threats.append("Domaine email jetable (disposable)")
        score += 0.4

    spf = (security.get("spf") or {}) if isinstance(security, dict) else {}
    dmarc = (security.get("dmarc") or {}) if isinstance(security, dict) else {}
    dkim = (security.get("dkim") or {}) if isinstance(security, dict) else {}

    if spf and not spf.get("present"):
        threats.append("SPF absent")
        score += 0.1
    if dmarc and not dmarc.get("present"):
        threats.append("DMARC absent")
        score += 0.1
    if dkim and not dkim.get("present"):
        threats.append("DKIM absent")
        score += 0.05

    if isinstance(hibp, dict) and hibp.get("breached"):
        threats.append(f"Email trouvé dans {hibp.get('count', 0)} breaches (HIBP)")
        score += 0.3

    if isinstance(whois_age, dict) and whois_age.get("suspicious"):
        threats.append(f"Domaine récent ({whois_age.get('age_days')} jours)")
        score += 0.2

    # Sources TI
    for sr in sources_results:
        if sr.get("verdict") == "MALICIOUS":
            score += 0.3
        elif sr.get("verdict") == "SUSPICIOUS":
            score += 0.15

    score = min(score, 1.0)
    level = "CLEAN"
    if score >= 0.7:
        level = "MALICIOUS"
    elif score >= 0.4:
        level = "SUSPICIOUS"

    result["threats"] = threats
    result["risk"] = {
        "score": round(score, 2),
        "level": level,
        "threats_detected": len(threats),
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result
