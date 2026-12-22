"""
modules/pcap_analyzer.py — Module d'analyse de captures réseau (PCAP/CAP).
══════════════════════════════════════════════════════════════════════════
Fonctionnalités :
  1. Parsing de fichiers .pcap / .cap / .pcapng via scapy
  2. Extraction d'IOCs : URLs HTTP, IPs, domaines DNS, User-Agents
  3. Extraction de fichiers transférés (HTTP)
  4. Statistiques réseau (top IPs, protocoles, ports)
  5. Auto-analyse des IOCs détectés via les modules existants
"""

import asyncio
import os
import re
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from core.logger import log
from core.utils import extract_iocs, is_valid_ip, is_valid_url, is_valid_domain


# ══════════════════════════════════════════════════════════════════════════════
# Extraction d'IOCs depuis un PCAP
# ══════════════════════════════════════════════════════════════════════════════

def _extract_pcap_data(filepath: str) -> dict:
    """
    Parse un fichier PCAP et extrait les données pertinentes.
    Utilise scapy pour le parsing multi-format (pcap, pcapng, cap).
    """
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw
    except ImportError:
        return {"error": "scapy non installé — pip install scapy"}

    log.info("📦 Chargement du PCAP : %s", filepath)

    try:
        packets = rdpcap(filepath)
    except Exception as e:
        return {"error": f"Impossible de lire le PCAP : {e}"}

    # ── Collecteurs ──────────────────────────────────────────────────────
    all_ips_src = []
    all_ips_dst = []
    dns_queries = []
    dns_responses = {}
    http_requests = []
    urls_found = set()
    user_agents = set()
    protocols = Counter()
    dst_ports = Counter()
    raw_payloads = []
    conversations = Counter()  # (src_ip, dst_ip, proto, dst_port) → packet count
    conv_bytes = Counter()     # (src_ip, dst_ip, proto, dst_port) → bytes

    # Regex pour extraction HTTP
    http_request_re = re.compile(
        rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP/\d\.\d"
    )
    host_re = re.compile(rb"Host:\s*(\S+)", re.IGNORECASE)
    ua_re = re.compile(rb"User-Agent:\s*(.+?)(?:\r\n|\n)", re.IGNORECASE)

    for pkt in packets:
        # ── Couche IP ────────────────────────────────────────────────
        if pkt.haslayer(IP):
            ip_layer = pkt[IP]
            all_ips_src.append(ip_layer.src)
            all_ips_dst.append(ip_layer.dst)

            if pkt.haslayer(TCP):
                protocols["TCP"] += 1
                dst_ports[pkt[TCP].dport] += 1
                conv_key = (ip_layer.src, ip_layer.dst, "TCP", pkt[TCP].dport)
                conversations[conv_key] += 1
                conv_bytes[conv_key] += len(pkt)
            elif pkt.haslayer(UDP):
                protocols["UDP"] += 1
                dst_ports[pkt[UDP].dport] += 1
                conv_key = (ip_layer.src, ip_layer.dst, "UDP", pkt[UDP].dport)
                conversations[conv_key] += 1
                conv_bytes[conv_key] += len(pkt)
            else:
                protocols[str(ip_layer.proto)] += 1

        # ── DNS ──────────────────────────────────────────────────────
        if pkt.haslayer(DNS):
            dns_layer = pkt[DNS]
            if dns_layer.haslayer(DNSQR):
                qname = dns_layer[DNSQR].qname
                if isinstance(qname, bytes):
                    qname = qname.decode("utf-8", errors="ignore").rstrip(".")
                dns_queries.append(qname)

            if dns_layer.haslayer(DNSRR):
                for i in range(dns_layer.ancount):
                    try:
                        rr = dns_layer.an[i]
                        rrname = rr.rrname
                        if isinstance(rrname, bytes):
                            rrname = rrname.decode("utf-8", errors="ignore").rstrip(".")
                        rdata = str(rr.rdata)
                        if rrname not in dns_responses:
                            dns_responses[rrname] = []
                        dns_responses[rrname].append(rdata)
                    except Exception:
                        pass

        # ── HTTP (couche Raw) ────────────────────────────────────────
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            raw_payloads.append(payload)

            # Requêtes HTTP
            http_match = http_request_re.search(payload)
            if http_match:
                method = http_match.group(1).decode()
                path = http_match.group(2).decode("utf-8", errors="ignore")

                # Extraire le Host
                host_match = host_re.search(payload)
                host = host_match.group(1).decode("utf-8", errors="ignore") if host_match else ""

                # Construire l'URL complète
                if host:
                    url = f"http://{host}{path}"
                    urls_found.add(url)
                else:
                    urls_found.add(path)

                # User-Agent
                ua_match = ua_re.search(payload)
                ua = ua_match.group(1).decode("utf-8", errors="ignore").strip() if ua_match else ""

                http_requests.append({
                    "method": method,
                    "host": host,
                    "path": path,
                    "user_agent": ua,
                })

                if ua:
                    user_agents.add(ua)

    # ── Extraire les IOCs des payloads bruts ─────────────────────────────
    all_payload_text = b"\n".join(raw_payloads[:500]).decode("utf-8", errors="ignore")
    payload_iocs = extract_iocs(all_payload_text)

    # Ajouter les URLs trouvées dans les payloads
    for url in payload_iocs.get("url", []):
        urls_found.add(url)

    # ── Statistiques ─────────────────────────────────────────────────────
    ip_src_counter = Counter(all_ips_src)
    ip_dst_counter = Counter(all_ips_dst)
    all_unique_ips = set(all_ips_src + all_ips_dst)

    # Filtrer les IPs privées/locales pour l'analyse TI
    private_prefixes = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                        "172.30.", "172.31.", "192.168.", "127.", "0.", "255.")
    external_ips = [
        ip for ip in all_unique_ips
        if not any(ip.startswith(p) for p in private_prefixes)
        and is_valid_ip(ip)
    ]

    # Domaines uniques depuis DNS
    unique_domains = list(set(dns_queries))

    return {
        "total_packets": len(packets),
        "protocols": dict(protocols.most_common(10)),
        "top_dst_ports": dict(dst_ports.most_common(20)),
        "statistics": {
            "unique_src_ips": len(set(all_ips_src)),
            "unique_dst_ips": len(set(all_ips_dst)),
            "total_external_ips": len(external_ips),
            "dns_queries": len(dns_queries),
            "http_requests": len(http_requests),
            "unique_domains": len(unique_domains),
            "unique_urls": len(urls_found),
        },
        "top_src_ips": dict(ip_src_counter.most_common(20)),
        "top_dst_ips": dict(ip_dst_counter.most_common(20)),
        "dns": {
            "queries": unique_domains[:100],
            "responses": {k: v for k, v in list(dns_responses.items())[:50]},
        },
        "http": {
            "requests": http_requests[:100],
            "urls": sorted(urls_found)[:100],
            "user_agents": sorted(user_agents)[:20],
        },
        "conversations": [
            {
                "src_ip": k[0], "dst_ip": k[1], "proto": k[2],
                "dst_port": k[3], "packets": v, "bytes": conv_bytes[k],
            }
            for k, v in conversations.most_common(30)
        ],
        "iocs": {
            "external_ips": sorted(external_ips)[:100],
            "domains": unique_domains[:100],
            "urls": sorted(urls_found)[:100],
            "payload_iocs": payload_iocs,
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
# Auto-analyse des IOCs extraits
# ══════════════════════════════════════════════════════════════════════════════

async def _auto_analyze_iocs(
    urls: list[str],
    ips: list[str],
    domains: list[str],
    timeout: int = 10,
    max_iocs: int = 20,
) -> dict:
    """
    Analyse automatiquement les IOCs extraits du PCAP
    via les modules url_analyzer, ip_analyzer, domain_analyzer.
    """
    results = {"urls": [], "ips": [], "domains": []}

    # ── URLs ─────────────────────────────────────────────────────────────
    if urls:
        from modules.url_analyzer import analyze_url
        log.info("🔗 Auto-analyse de %d URLs (max %d)...", len(urls), max_iocs)
        for url in urls[:max_iocs]:
            try:
                r = await analyze_url(url, use_ml=False, timeout=timeout)
                risk = r.get("risk", {})
                results["urls"].append({
                    "url": url,
                    "risk_level": risk.get("level", "UNKNOWN"),
                    "risk_score": risk.get("score", 0),
                    "sources_checked": len(r.get("sources", [])),
                })
            except Exception as e:
                results["urls"].append({"url": url, "error": str(e)})

    # ── IPs ──────────────────────────────────────────────────────────────
    if ips:
        from modules.ip_analyzer import analyze_ip
        log.info("🌐 Auto-analyse de %d IPs (max %d)...", len(ips), max_iocs)
        for ip in ips[:max_iocs]:
            try:
                r = await analyze_ip(ip, timeout=timeout)
                risk = r.get("risk", {})
                geo = r.get("geolocation", {})
                results["ips"].append({
                    "ip": ip,
                    "risk_level": risk.get("level", "UNKNOWN"),
                    "risk_score": risk.get("score", 0),
                    "country": geo.get("country", ""),
                    "isp": geo.get("isp", ""),
                    "is_tor": r.get("detections", {}).get("is_tor_exit", False),
                    "dnsbl_listed": r.get("dnsbl", {}).get("listed_count", 0),
                })
            except Exception as e:
                results["ips"].append({"ip": ip, "error": str(e)})

    # ── Domaines ─────────────────────────────────────────────────────────
    if domains:
        from modules.domain_analyzer import analyze_domain
        log.info("🏷️  Auto-analyse de %d domaines (max %d)...", len(domains), max_iocs)
        for domain in domains[:max_iocs]:
            try:
                r = await analyze_domain(domain, timeout=timeout)
                risk = r.get("risk", {})
                results["domains"].append({
                    "domain": domain,
                    "risk_level": risk.get("level", "UNKNOWN"),
                    "risk_score": risk.get("score", 0),
                    "sources_checked": len(r.get("sources", [])),
                })
            except Exception as e:
                results["domains"].append({"domain": domain, "error": str(e)})

    return results


# ══════════════════════════════════════════════════════════════════════════════
# Analyseur principal
# ══════════════════════════════════════════════════════════════════════════════

async def analyze_pcap(
    filepath: str,
    auto_analyze: bool = True,
    max_iocs: int = 20,
    timeout: int = 10,
    snort_engine=None,
) -> dict:
    """
    Analyse complète d'un fichier PCAP/CAP/PCAPNG.

    Args:
        filepath: Chemin du fichier PCAP
        auto_analyze: Si True, analyse automatiquement les IOCs extraits
        max_iocs: Nombre max d'IOCs à auto-analyser par type
        timeout: Timeout par source TI

    Returns:
        Dict avec extraction réseau + résultats d'analyse des IOCs
    """
    start_time = time.time()
    filepath = os.path.abspath(filepath)

    if not os.path.exists(filepath):
        return {"error": f"Fichier introuvable : {filepath}"}

    file_size = os.path.getsize(filepath)
    log.info("📡 Analyse PCAP : %s (%d octets)", filepath, file_size)

    result = {
        "meta": {
            "tool": "bt-knife",
            "version": "1.0.0",
            "scan_date": datetime.now(timezone.utc).isoformat(),
        },
        "target": {
            "type": "pcap",
            "value": filepath,
            "filename": Path(filepath).name,
            "size_bytes": file_size,
        },
    }

    # ── 1. Extraction des données réseau ─────────────────────────────────
    pcap_data = _extract_pcap_data(filepath)

    if "error" in pcap_data:
        result["error"] = pcap_data["error"]
        result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
        return result

    result["network"] = {
        "total_packets": pcap_data["total_packets"],
        "protocols": pcap_data["protocols"],
        "top_dst_ports": pcap_data["top_dst_ports"],
        "statistics": pcap_data["statistics"],
    }
    result["top_src_ips"] = pcap_data["top_src_ips"]
    result["top_dst_ips"] = pcap_data["top_dst_ips"]
    result["dns"] = pcap_data["dns"]
    result["http"] = pcap_data["http"]
    result["iocs"] = pcap_data["iocs"]
    result["conversations"] = pcap_data.get("conversations", [])

    # ── 2. Résumé des menaces potentielles ───────────────────────────────
    threats = []
    stats = pcap_data["statistics"]

    # Ports suspects
    suspicious_ports = {4444, 5555, 6666, 8443, 1337, 31337, 12345, 9001}
    found_suspicious_ports = [
        p for p in pcap_data["top_dst_ports"]
        if int(p) in suspicious_ports
    ]
    if found_suspicious_ports:
        threats.append(f"Ports suspects détectés : {found_suspicious_ports}")

    # Beaucoup de DNS
    if stats["dns_queries"] > 500:
        threats.append(f"Volume DNS élevé ({stats['dns_queries']} requêtes) — possible tunneling DNS")

    # User-Agents suspects
    suspicious_ua_keywords = ["python-requests", "curl", "wget", "nmap", "nikto", "sqlmap", "masscan"]
    for ua in pcap_data["http"]["user_agents"]:
        if any(kw in ua.lower() for kw in suspicious_ua_keywords):
            threats.append(f"User-Agent suspect : {ua}")

    result["threats"] = threats

    # ── 3. Auto-analyse des IOCs ─────────────────────────────────────────
    if auto_analyze:
        iocs = pcap_data["iocs"]
        log.info(
            "🔎 Auto-analyse : %d URLs, %d IPs ext., %d domaines",
            len(iocs["urls"]), len(iocs["external_ips"]), len(iocs["domains"]),
        )
        result["auto_analysis"] = await _auto_analyze_iocs(
            urls=iocs["urls"],
            ips=iocs["external_ips"],
            domains=iocs["domains"],
            timeout=timeout,
            max_iocs=max_iocs,
        )

        # Résumé des résultats d'auto-analyse
        malicious_urls = [u for u in result["auto_analysis"]["urls"] if u.get("risk_level") == "MALICIOUS"]
        malicious_ips = [i for i in result["auto_analysis"]["ips"] if i.get("risk_level") == "MALICIOUS"]
        malicious_domains = [d for d in result["auto_analysis"]["domains"] if d.get("risk_level") == "MALICIOUS"]

        result["auto_analysis_summary"] = {
            "urls_analyzed": len(result["auto_analysis"]["urls"]),
            "urls_malicious": len(malicious_urls),
            "ips_analyzed": len(result["auto_analysis"]["ips"]),
            "ips_malicious": len(malicious_ips),
            "domains_analyzed": len(result["auto_analysis"]["domains"]),
            "domains_malicious": len(malicious_domains),
            "total_malicious": len(malicious_urls) + len(malicious_ips) + len(malicious_domains),
        }

        if malicious_urls or malicious_ips or malicious_domains:
            threats.append(
                f"🚨 {len(malicious_urls)} URLs + {len(malicious_ips)} IPs + "
                f"{len(malicious_domains)} domaines malveillants détectés"
            )

    # ── 4. Scan Snort/Suricata IDS ───────────────────────────────────────
    try:
        if snort_engine is not None:
            snort = snort_engine
        else:
            from modules.snort_engine import SnortEngine
            base_dir = Path(__file__).resolve().parent.parent
            snort = SnortEngine(rules_dir=str(base_dir / "snort_rules"))
        if snort.rules:
            log.info("🛡️  Scan Snort IDS : %d règles...", len(snort.rules))
            snort_result = snort.scan_pcap(filepath)
            result["snort_ids"] = {
                "rules_loaded": snort_result.get("rules_loaded", 0),
                "packets_scanned": snort_result.get("packets_scanned", 0),
                "total_alerts": snort_result.get("total_alerts", 0),
                "alerts": snort_result.get("alerts", [])[:50],  # Top 50
                "summary_by_priority": snort_result.get("summary_by_priority", {}),
                "summary_by_classtype": snort_result.get("summary_by_classtype", {}),
                "scan_duration_ms": snort_result.get("scan_duration_ms", 0),
            }
            snort_alerts = snort_result.get("total_alerts", 0)
            if snort_alerts > 0:
                p1 = snort_result.get("summary_by_priority", {}).get(1, 0)
                p2 = snort_result.get("summary_by_priority", {}).get(2, 0)
                threats.append(
                    f"🛡️ Snort IDS : {snort_alerts} alertes "
                    f"({p1} critiques, {p2} élevées)"
                )
    except Exception as e:
        log.debug("Snort IDS non disponible : %s", e)

    # ── Risk score ───────────────────────────────────────────────────────
    risk_score = 0.0
    if threats:
        risk_score = min(len(threats) * 0.2, 1.0)

    summary = result.get("auto_analysis_summary", {})
    total_mal = summary.get("total_malicious", 0)
    if total_mal > 0:
        risk_score = max(risk_score, min(total_mal * 0.3, 1.0))

    # Boost du score si Snort a détecté des alertes critiques
    snort_ids = result.get("snort_ids", {})
    snort_p1 = snort_ids.get("summary_by_priority", {}).get(1, 0)
    if snort_p1 > 0:
        risk_score = max(risk_score, 0.8)
    elif snort_ids.get("total_alerts", 0) > 10:
        risk_score = max(risk_score, 0.5)

    result["risk"] = {
        "score": round(risk_score, 2),
        "level": "MALICIOUS" if risk_score >= 0.7 else "SUSPICIOUS" if risk_score >= 0.4 else "CLEAN",
        "threats_detected": len(threats),
    }

    result["meta"]["scan_duration_ms"] = int((time.time() - start_time) * 1000)
    return result

