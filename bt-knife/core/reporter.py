"""
core/reporter.py — Agrégateur de résultats et génération de rapports.
═══════════════════════════════════════════════════════════════════
Formats de sortie :
  - terminal : Rich tables colorées
  - json     : JSON structuré
  - html     : Rapport HTML standalone avec Chart.js
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core.logger import console, log
from core.utils import VERSION


# ══════════════════════════════════════════════════════════════════════════════
# Affichage Terminal (Rich)
# ══════════════════════════════════════════════════════════════════════════════

VERDICT_COLORS = {
    "MALICIOUS": "red bold",
    "CONFIRMED_MALICIOUS": "red bold",
    "HIGH_RISK": "red",
    "SUSPICIOUS": "yellow",
    "CLEAN": "green",
    "UNKNOWN": "dim",
    "ERROR": "dim red",
    "NOT_SUPPORTED": "dim",
    "BENIGN": "green",
}

VERDICT_ICONS = {
    "MALICIOUS": "☠️ ",
    "CONFIRMED_MALICIOUS": "☠️ ",
    "HIGH_RISK": "🔴",
    "SUSPICIOUS": "⚠️ ",
    "CLEAN": "✅",
    "UNKNOWN": "❓",
    "ERROR": "❌",
    "BENIGN": "✅",
}


def render_terminal(result: dict, quiet: bool = False):
    """Affiche un rapport Rich dans le terminal."""
    target = result.get("target", {})
    risk = result.get("risk", {})
    meta = result.get("meta", {})
    target_type = target.get("type", "unknown")
    target_value = target.get("value", "")

    risk_level = risk.get("level", "UNKNOWN")
    risk_score = risk.get("score", 0.0)
    icon = VERDICT_ICONS.get(risk_level, "❓")
    color = VERDICT_COLORS.get(risk_level, "white")

    # ── Header ───────────────────────────────────────────────────────────
    header = Table.grid(padding=(0, 2))
    header.add_column(justify="right", style="bold")
    header.add_column()
    header.add_row("Target", target_value)
    header.add_row("Type", target_type.upper())
    header.add_row("Scan Date", meta.get("scan_date", "")[:19])

    # ML info
    ml = result.get("ml", {})
    if ml.get("enabled") and ml.get("score") is not None:
        ml_score = ml.get("score", 0)
        ml_label = ml.get("label", "UNKNOWN")
        ml_icon = VERDICT_ICONS.get(ml_label, "❓")
        header.add_row("ML Score", f"{ml_score:.2f} — {ml_icon} {ml_label}")

    header.add_row("Risk Score", f"{risk_score:.2f} — {icon} {risk_level}")

    console.print(Panel(
        header,
        title=f"[bold magenta]{target_type.upper()} ANALYSIS REPORT[/]",
        border_style="magenta",
        expand=True,
    ))

    if quiet:
        return

    # ── Sources ──────────────────────────────────────────────────────────
    sources = result.get("sources", [])
    if sources:
        table = Table(title="Sources TI", show_header=True, header_style="bold cyan")
        table.add_column("Source", min_width=20)
        table.add_column("Verdict", min_width=12)
        table.add_column("Détections", min_width=20)
        table.add_column("Temps", justify="right", min_width=8)

        for s in sources:
            verdict = s.get("verdict", "UNKNOWN")
            v_color = VERDICT_COLORS.get(verdict, "white")
            v_icon = VERDICT_ICONS.get(verdict, "")
            table.add_row(
                s.get("name", ""),
                f"[{v_color}]{v_icon} {verdict}[/]",
                s.get("detections", "") or s.get("error", ""),
                f"{s.get('response_time_ms', 0)}ms",
            )

        console.print(table)

    # ── Infos additionnelles par type ────────────────────────────────────
    if target_type == "url":
        _render_url_extras(result)
    elif target_type == "ip":
        _render_ip_extras(result)
    elif target_type == "domain":
        _render_domain_extras(result)
    elif target_type == "file":
        _render_file_extras(result)
    elif target_type == "pcap":
        _render_pcap_extras(result)
    elif target_type == "log":
        _render_log_extras(result)
    elif target_type == "email":
        _render_email_extras(result)
    elif target_type == "cve":
        _render_cve_extras(result)
    elif target_type == "reconstruction":
        _render_reconstruction_extras(result)
    elif target_type == "netmon":
        _render_netmon_extras(result)

    # ── Sigma (peut s'ajouter à log/pcap) ────────────────────────────────
    if "sigma" in result and result["sigma"].get("total_matches", 0) > 0:
        _render_sigma_extras(result["sigma"])

    # ── Snort IDS (peut s'ajouter à pcap) ────────────────────────────────
    if "snort_ids" in result and result["snort_ids"].get("total_alerts", 0) > 0:
        _render_snort_extras(result["snort_ids"])

    # ── Menaces ──────────────────────────────────────────────────────────
    threats = result.get("threats", [])
    if threats:
        threat_text = "\n".join(f"  • {t}" for t in threats)
        console.print(Panel(
            f"[yellow]{threat_text}[/]",
            title="[bold red]⚠️  Menaces Détectées[/]",
            border_style="red",
        ))

    # ── Durée ────────────────────────────────────────────────────────────
    duration = meta.get("scan_duration_ms", 0)
    console.print(f"\n[dim]Scan terminé en {duration}ms[/]")


def _render_url_extras(result: dict):
    """Affiche les détails supplémentaires pour une URL."""
    # WHOIS / SSL
    ssl_info = result.get("ssl", {})
    whois_info = result.get("whois", {})
    redirects = result.get("redirects", [])
    typo = result.get("typosquatting", {})

    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold")
    info.add_column()

    if ssl_info.get("valid"):
        info.add_row("SSL", f"{ssl_info.get('issuer', '')} | Expire dans {ssl_info.get('days_remaining', 0)} jours")
    elif ssl_info.get("error"):
        info.add_row("SSL", f"[red]Invalide[/]")

    if redirects and len(redirects) > 1:
        info.add_row("Redirections", " → ".join(redirects[:5]))

    if typo.get("detected"):
        matches = typo.get("matches", [])
        info.add_row(
            "Typosquatting",
            f"[yellow]⚠️ Similaire à : {', '.join(m['legitimate_domain'] for m in matches[:3])}[/]",
        )

    console.print(Panel(info, title="[bold]Détails[/]", border_style="blue"))


def _render_ip_extras(result: dict):
    """Affiche les détails supplémentaires pour une IP."""
    geo = result.get("geolocation", {})
    dnsbl = result.get("dnsbl", {})
    detections = result.get("detections", {})

    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold")
    info.add_column()

    if geo:
        info.add_row("Pays", f"{geo.get('country', '')} ({geo.get('country_code', '')})")
        info.add_row("Ville", geo.get("city", ""))
        info.add_row("ISP", geo.get("isp", ""))
        info.add_row("Org", geo.get("org", ""))
        info.add_row("ASN", geo.get("as", ""))

    if result.get("reverse_dns"):
        info.add_row("Reverse DNS", result["reverse_dns"])

    if dnsbl.get("listed_count", 0) > 0:
        bl_names = [d["blacklist"] for d in dnsbl.get("listings", [])]
        info.add_row("DNSBL", f"[red]Listé : {', '.join(bl_names)}[/]")

    flags = []
    if detections.get("is_tor_exit"):
        flags.append("🧅 Tor Exit")
    if detections.get("is_proxy"):
        flags.append("🔒 VPN/Proxy")
    if detections.get("is_hosting"):
        flags.append("🏢 Hosting")
    if flags:
        info.add_row("Flags", " | ".join(flags))

    console.print(Panel(info, title="[bold]Détails IP[/]", border_style="blue"))


def _render_domain_extras(result: dict):
    """Affiche les détails supplémentaires pour un domaine."""
    whois = result.get("whois", {})
    dns_records = result.get("dns", {})
    email_sec = result.get("email_security", {})
    subdomains = result.get("subdomains", {})

    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold")
    info.add_column()

    if whois.get("created"):
        info.add_row("Créé", str(whois["created"]))
    if whois.get("registrar"):
        info.add_row("Registrar", whois["registrar"])
    if whois.get("registrant_country"):
        info.add_row("Pays", whois["registrant_country"])

    a_records = dns_records.get("A", [])
    if a_records:
        info.add_row("A Records", ", ".join(a_records[:5]))

    ns_records = dns_records.get("NS", [])
    if ns_records:
        info.add_row("NS", ", ".join(ns_records[:3]))

    # Email security
    spf = email_sec.get("spf", {})
    dmarc = email_sec.get("dmarc", {})
    dkim = email_sec.get("dkim", {})
    sec_flags = []
    sec_flags.append(f"SPF: {'✅' if spf.get('found') else '❌'}")
    sec_flags.append(f"DKIM: {'✅' if dkim.get('found') else '❌'}")
    sec_flags.append(f"DMARC: {'✅' if dmarc.get('found') else '❌'}")
    info.add_row("Email Sec", " | ".join(sec_flags))

    if subdomains.get("count", 0) > 0:
        info.add_row("Sous-domaines", f"{subdomains['count']} trouvés")

    console.print(Panel(info, title="[bold]Détails Domaine[/]", border_style="blue"))


def _render_file_extras(result: dict):
    """Affiche les détails supplémentaires pour un fichier."""
    hashes = result.get("hashes", {})
    file_type = result.get("file_type", {})
    entropy = result.get("entropy", {})

    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold")
    info.add_column()

    info.add_row("Type", file_type.get("magic_type", "unknown"))
    info.add_row("MIME", file_type.get("mime_type", ""))
    if file_type.get("mismatch"):
        info.add_row("⚠️ Mismatch", "[yellow]Extension ne correspond pas au contenu[/]")

    for algo in ["md5", "sha1", "sha256"]:
        if algo in hashes:
            info.add_row(algo.upper(), hashes[algo])

    if entropy.get("global"):
        ent_val = entropy["global"]
        color = "red" if ent_val > 7.0 else ("yellow" if ent_val > 6.5 else "green")
        info.add_row("Entropie", f"[{color}]{ent_val:.4f}[/]" +
                      (" ⚠️ Probablement packé" if entropy.get("likely_packed") else ""))

    console.print(Panel(info, title="[bold]Détails Fichier[/]", border_style="blue"))


def _render_pcap_extras(result: dict):
    """Affiche les détails complets pour un fichier PCAP."""
    network = result.get("network", {})

    # ── Résumé réseau ────────────────────────────────────────────────────
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=18)
    info.add_column()
    info.add_row("Fichier", result.get("target", {}).get("value", ""))
    info.add_row("Paquets", str(network.get("total_packets", 0)))

    stats = network.get("statistics", {})
    if stats.get("duration_seconds"):
        info.add_row("Durée", f"{stats['duration_seconds']:.1f}s")
    if stats.get("bytes_total"):
        size_mb = stats["bytes_total"] / (1024 * 1024)
        info.add_row("Volume", f"{size_mb:.2f} MB")

    console.print(Panel(info, title="[bold cyan]📡 Résumé Réseau[/]", border_style="cyan"))

    # ── Protocoles ───────────────────────────────────────────────────────
    protocols = network.get("protocols", {})
    if protocols:
        proto_table = Table(title="Protocoles", show_header=True, header_style="bold cyan")
        proto_table.add_column("Protocole", min_width=12)
        proto_table.add_column("Paquets", justify="right", min_width=10)
        proto_table.add_column("Proportion", min_width=15)
        total_pkts = max(network.get("total_packets", 1), 1)
        for proto, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True):
            pct = (count / total_pkts) * 100
            bar = "█" * int(pct / 5) + "░" * (20 - int(pct / 5))
            proto_table.add_row(proto, str(count), f"{bar} {pct:.1f}%")
        console.print(proto_table)

    # ── Ports ────────────────────────────────────────────────────────────
    top_ports = network.get("top_dst_ports", {})
    if top_ports:
        port_table = Table(title="Top Ports Destination", show_header=True, header_style="bold cyan")
        port_table.add_column("Port", min_width=8)
        port_table.add_column("Service", min_width=12)
        port_table.add_column("Paquets", justify="right", min_width=8)
        WELL_KNOWN = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 25: "SMTP",
                      8080: "HTTP-Alt", 8443: "HTTPS-Alt", 3389: "RDP", 445: "SMB",
                      21: "FTP", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL",
                      8888: "HTTP-Proxy", 1433: "MSSQL", 6379: "Redis"}
        for port_str, count in list(top_ports.items())[:10]:
            port_num = int(port_str) if str(port_str).isdigit() else 0
            service = WELL_KNOWN.get(port_num, "—")
            port_table.add_row(str(port_str), service, str(count))
        console.print(port_table)

    # ── Conversations (qui communique avec qui) ──────────────────────────
    convos = result.get("conversations", network.get("conversations", []))
    if convos:
        WELL_KNOWN = {80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 25: "SMTP",
                      8080: "HTTP-Alt", 8443: "HTTPS-Alt", 3389: "RDP", 445: "SMB",
                      21: "FTP", 23: "Telnet", 3306: "MySQL", 5432: "PostgreSQL",
                      8888: "HTTP-Proxy", 1433: "MSSQL", 6379: "Redis",
                      9997: "Splunk", 8089: "Splunk-Mgmt", 123: "NTP"}
        conv_table = Table(title="🔄 Conversations Réseau (qui → qui)",
                          show_header=True, header_style="bold cyan")
        conv_table.add_column("Source", min_width=16)
        conv_table.add_column("", min_width=2)
        conv_table.add_column("Destination", min_width=16)
        conv_table.add_column("Proto", min_width=5)
        conv_table.add_column("Port", min_width=6)
        conv_table.add_column("Service", min_width=10)
        conv_table.add_column("Paquets", justify="right", min_width=8)
        conv_table.add_column("Volume", justify="right", min_width=10)
        for c in convos[:20]:
            if isinstance(c, dict):
                port = c.get("dst_port", 0)
                service = WELL_KNOWN.get(port, "—")
                nbytes = c.get("bytes", 0)
                vol = f"{nbytes / 1024:.1f} KB" if nbytes < 1048576 else f"{nbytes / 1048576:.2f} MB"
                conv_table.add_row(
                    c.get("src_ip", "?"),
                    "→",
                    c.get("dst_ip", "?"),
                    c.get("proto", "?"),
                    str(port),
                    service,
                    str(c.get("packets", 0)),
                    vol,
                )
        console.print(conv_table)

    # ── Top IPs ──────────────────────────────────────────────────────────
    src_ips = result.get("top_src_ips", {})
    dst_ips = result.get("top_dst_ips", {})
    if src_ips or dst_ips:
        ip_table = Table(title="Top Adresses IP", show_header=True, header_style="bold cyan")
        ip_table.add_column("Direction", min_width=10)
        ip_table.add_column("IP", min_width=16)
        ip_table.add_column("Paquets", justify="right", min_width=8)
        for ip, count in list(src_ips.items())[:5]:
            ip_table.add_row("[green]→ SRC[/]", ip, str(count))
        for ip, count in list(dst_ips.items())[:5]:
            ip_table.add_row("[yellow]← DST[/]", ip, str(count))
        console.print(ip_table)

    # ── DNS ──────────────────────────────────────────────────────────────
    dns = result.get("dns", {})
    queries = dns.get("queries", []) if isinstance(dns, dict) else []
    if queries:
        dns_table = Table(title="Requêtes DNS", show_header=True, header_style="bold cyan")
        dns_table.add_column("Domaine", min_width=30)
        dns_table.add_column("Type", min_width=6)
        dns_table.add_column("Réponses", min_width=20)
        for q in queries[:15]:
            if isinstance(q, dict):
                dns_table.add_row(
                    q.get("query", ""),
                    q.get("type", "A"),
                    ", ".join(q.get("answers", []))[:40],
                )
            elif isinstance(q, str):
                dns_table.add_row(q, "A", "—")
        console.print(dns_table)

    # ── HTTP ─────────────────────────────────────────────────────────────
    http = result.get("http", {})
    if isinstance(http, dict):
        hosts = http.get("hosts", [])
        user_agents = http.get("user_agents", [])
        if hosts or user_agents:
            http_info = Table.grid(padding=(0, 2))
            http_info.add_column(justify="right", style="bold", min_width=14)
            http_info.add_column()
            if hosts:
                http_info.add_row("Hosts", ", ".join(hosts[:8]))
            if user_agents:
                for ua in user_agents[:3]:
                    http_info.add_row("User-Agent", ua[:80])
            console.print(Panel(http_info, title="[bold]🌐 HTTP[/]", border_style="blue"))

    # ── IOCs extraits ────────────────────────────────────────────────────
    iocs = result.get("iocs", {})
    if isinstance(iocs, dict):
        urls = iocs.get("urls", [])
        ext_ips = iocs.get("external_ips", [])
        domains = iocs.get("domains", [])
        if urls or ext_ips or domains:
            ioc_info = Table.grid(padding=(0, 2))
            ioc_info.add_column(justify="right", style="bold", min_width=14)
            ioc_info.add_column()
            if urls:
                ioc_info.add_row(f"URLs ({len(urls)})", "\n".join(urls[:5]))
            if ext_ips:
                ioc_info.add_row(f"IPs ext. ({len(ext_ips)})", ", ".join(ext_ips[:10]))
            if domains:
                ioc_info.add_row(f"Domaines ({len(domains)})", ", ".join(domains[:10]))
            console.print(Panel(ioc_info, title="[bold]🔗 IOCs Extraits[/]", border_style="yellow"))

    # ── Auto-analyse summary ─────────────────────────────────────────────
    auto_sum = result.get("auto_analysis_summary", {})
    if auto_sum:
        auto_info = Table.grid(padding=(0, 2))
        auto_info.add_column(justify="right", style="bold", min_width=18)
        auto_info.add_column()
        for key, label in [("urls_analyzed", "URLs analysées"),
                           ("urls_malicious", "URLs malveillantes"),
                           ("ips_analyzed", "IPs analysées"),
                           ("ips_malicious", "IPs malveillantes"),
                           ("domains_analyzed", "Domaines analysés"),
                           ("domains_malicious", "Domaines malveillants")]:
            val = auto_sum.get(key, 0)
            style = "red bold" if "malicious" in key and val > 0 else ""
            auto_info.add_row(label, f"[{style}]{val}[/]" if style else str(val))
        console.print(Panel(auto_info, title="[bold]🔍 Auto-Analyse TI[/]", border_style="magenta"))


def _render_log_extras(result: dict):
    """Affiche les détails pour l'analyse de logs."""
    # ── Statistiques ─────────────────────────────────────────────────────
    log_stats = result.get("log_stats", {})
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=18)
    info.add_column()
    info.add_row("Fichier", result.get("target", {}).get("value", ""))
    info.add_row("Taille", f"{log_stats.get('file_size', 0):,} octets")
    info.add_row("Lignes totales", str(log_stats.get("total_lines", 0)))
    console.print(Panel(info, title="[bold cyan]📋 Résumé Log[/]", border_style="cyan"))

    # ── IOCs extraits ────────────────────────────────────────────────────
    extracted = result.get("extracted_iocs", {})
    if extracted:
        ioc_table = Table(title="IOCs Extraits", show_header=True, header_style="bold cyan")
        ioc_table.add_column("Type", min_width=10)
        ioc_table.add_column("Valeur", min_width=40)
        ioc_table.add_column("Occurrences", justify="right", min_width=10)

        # IPs
        ips_data = extracted.get("ips", {})
        if isinstance(ips_data, dict):
            for item in ips_data.get("top", [])[:10]:
                ioc_table.add_row("🌐 IP", item.get("value", ""),
                                 str(item.get("occurrences", 1)))

        # URLs
        urls_data = extracted.get("urls", {})
        if isinstance(urls_data, dict):
            for item in urls_data.get("top", [])[:10]:
                ioc_table.add_row("🔗 URL", item.get("value", "")[:60],
                                 str(item.get("occurrences", 1)))

        # Domaines
        domains_data = extracted.get("domains", {})
        if isinstance(domains_data, dict):
            for item in domains_data.get("top", [])[:10]:
                ioc_table.add_row("🏷️ Domaine", item.get("value", ""),
                                 str(item.get("occurrences", 1)))

        # Hashes
        hashes_data = extracted.get("hashes", {})
        if isinstance(hashes_data, dict):
            for h in hashes_data.get("md5", [])[:5]:
                ioc_table.add_row("#️⃣ MD5", h, "—")
            for h in hashes_data.get("sha256", [])[:5]:
                ioc_table.add_row("#️⃣ SHA256", h[:50], "—")

        console.print(ioc_table)

    # ── Résumé IOCs ──────────────────────────────────────────────────────
    if extracted:
        summary = Table.grid(padding=(0, 2))
        summary.add_column(justify="right", style="bold", min_width=18)
        summary.add_column()
        ip_count = extracted.get("ips", {}).get("count", 0) if isinstance(extracted.get("ips"), dict) else 0
        url_count = extracted.get("urls", {}).get("count", 0) if isinstance(extracted.get("urls"), dict) else 0
        dom_count = extracted.get("domains", {}).get("count", 0) if isinstance(extracted.get("domains"), dict) else 0
        summary.add_row("IPs uniques", str(ip_count))
        summary.add_row("URLs uniques", str(url_count))
        summary.add_row("Domaines uniques", str(dom_count))
        console.print(Panel(summary, title="[bold]📊 Résumé IOCs[/]", border_style="yellow"))

    # ── Menaces détectées ─────────────────────────────────────────────────
    threats_sum = result.get("threats_summary", {})
    if threats_sum.get("total_threats", 0) > 0:
        threat_table = Table(title="🚨 Menaces Détectées", show_header=True, header_style="bold red")
        threat_table.add_column("Type", min_width=8)
        threat_table.add_column("Valeur", min_width=25)
        threat_table.add_column("Niveau", min_width=12)
        threat_table.add_column("Occurrences", justify="right", min_width=10)
        for t in threats_sum.get("threats", []):
            color = "red bold" if t.get("level") == "MALICIOUS" else "red"
            threat_table.add_row(
                t.get("type", "?").upper(),
                t.get("value", "?"),
                f"[{color}]{t.get('level', '?')}[/]",
                str(t.get("occurrences", 0)),
            )
        console.print(threat_table)


def _render_email_extras(result: dict):
    """Affiche les détails pour l'analyse email."""
    target = result.get("target", {})

    # ── Header email ─────────────────────────────────────────────────────
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=14)
    info.add_column()
    info.add_row("Email", target.get("value", ""))
    info.add_row("Domaine", target.get("domain", ""))
    info.add_row("Local Part", target.get("local_part", ""))
    console.print(Panel(info, title="[bold cyan]📧 Analyse Email[/]", border_style="cyan"))

    # ── Sécurité email (SPF/DKIM/DMARC) ─────────────────────────────────
    sec = result.get("email_security", {})
    if sec:
        sec_table = Table(title="Sécurité Email", show_header=True, header_style="bold cyan")
        sec_table.add_column("Protocole", min_width=10)
        sec_table.add_column("Status", min_width=8)
        sec_table.add_column("Détails", min_width=40)

        spf = sec.get("spf", {})
        dkim = sec.get("dkim", {})
        dmarc = sec.get("dmarc", {})

        spf_found = spf.get("found", False)
        sec_table.add_row("SPF",
                         f"[green]✅ Trouvé[/]" if spf_found else "[red]❌ Absent[/]",
                         (spf.get("record", "—"))[:60])

        dkim_found = dkim.get("found", False)
        sel = dkim.get("selector", "—")
        sec_table.add_row("DKIM",
                         f"[green]✅ Trouvé[/]" if dkim_found else "[red]❌ Absent[/]",
                         f"Sélecteur: {sel}" if dkim_found else "Aucun sélecteur trouvé")

        dmarc_found = dmarc.get("found", False)
        sec_table.add_row("DMARC",
                         f"[green]✅ Trouvé[/]" if dmarc_found else "[red]❌ Absent[/]",
                         (dmarc.get("record", "—"))[:60])

        console.print(sec_table)

    # ── MX ───────────────────────────────────────────────────────────────
    mx = result.get("mx", {})
    if isinstance(mx, dict) and mx.get("records"):
        mx_info = Table.grid(padding=(0, 2))
        mx_info.add_column(justify="right", style="bold", min_width=14)
        mx_info.add_column()
        for rec in mx["records"][:5]:
            if isinstance(rec, dict):
                mx_info.add_row(f"Priorité {rec.get('priority', '?')}", rec.get("exchange", ""))
            else:
                mx_info.add_row("MX", str(rec))
        console.print(Panel(mx_info, title="[bold]📨 Enregistrements MX[/]", border_style="blue"))

    # ── Vérifications ────────────────────────────────────────────────────
    checks = Table.grid(padding=(0, 2))
    checks.add_column(justify="right", style="bold", min_width=14)
    checks.add_column()

    disp = result.get("disposable", {})
    if isinstance(disp, dict):
        is_disp = disp.get("is_disposable", False)
        checks.add_row("Jetable", f"[red]⚠️ OUI[/]" if is_disp else "[green]✅ Non[/]")

    hibp = result.get("hibp", {})
    if isinstance(hibp, dict):
        breaches = hibp.get("breach_count", 0)
        if breaches > 0:
            names = ", ".join(hibp.get("breach_names", [])[:5])
            checks.add_row("HIBP", f"[red]☠️ {breaches} fuite(s) : {names}[/]")
        else:
            checks.add_row("HIBP", "[green]✅ Aucune fuite connue[/]")

    age = result.get("domain_age", {})
    if isinstance(age, dict) and age.get("age_days") is not None:
        days = age["age_days"]
        style = "red" if days < 30 else ("yellow" if days < 90 else "green")
        checks.add_row("Âge domaine", f"[{style}]{days} jours[/]")

    console.print(Panel(checks, title="[bold]🔍 Vérifications[/]", border_style="yellow"))


def _parse_cpe(cpe_str: str) -> dict:
    """Parse un CPE URI en composants lisibles (vendor, product, version)."""
    # Format: cpe:2.3:a:vendor:product:version:...
    parts = cpe_str.split(":")
    if len(parts) >= 6:
        return {
            "vendor": parts[3].replace("_", " ").title(),
            "product": parts[4].replace("_", " ").title(),
            "version": parts[5] if parts[5] != "*" else "Toutes versions",
            "raw": cpe_str,
        }
    return {"vendor": "?", "product": cpe_str, "version": "?", "raw": cpe_str}


def _render_cve_extras(result: dict):
    """Affiche les détails pour un CVE lookup."""
    target = result.get("target", {})

    # ── Header CVE ───────────────────────────────────────────────────────
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=14)
    info.add_column()
    info.add_row("CVE ID", target.get("value", ""))
    console.print(Panel(info, title="[bold cyan]🛡️ CVE Lookup[/]", border_style="cyan"))

    # ── NVD ──────────────────────────────────────────────────────────────
    nvd = result.get("nvd", {})
    cvss_data = result.get("cvss", nvd.get("cvss", {}))
    if nvd.get("found"):
        nvd_info = Table.grid(padding=(0, 2))
        nvd_info.add_column(justify="right", style="bold", min_width=16)
        nvd_info.add_column()
        desc = nvd.get("description", "")
        # Word-wrap long descriptions
        if len(desc) > 120:
            nvd_info.add_row("Description", desc[:120])
            nvd_info.add_row("", desc[120:240])
        else:
            nvd_info.add_row("Description", desc)
        nvd_info.add_row("Publié", str(nvd.get("published", "—"))[:19])
        nvd_info.add_row("Modifié", str(nvd.get("modified", "—"))[:19])

        # CVSS
        if cvss_data:
            score = cvss_data.get("score", 0)
            severity = cvss_data.get("severity", "—")
            vector = cvss_data.get("vector", "—")
            color = "red bold" if score >= 9.0 else ("red" if score >= 7.0 else
                    ("yellow" if score >= 4.0 else "green"))
            bar = "█" * int(score) + "░" * (10 - int(score))
            nvd_info.add_row("CVSS Score", f"[{color}]{bar} {score:.1f} ({severity})[/]")
            nvd_info.add_row("Vecteur", str(vector)[:60])
            # CVSS Details
            if cvss_data.get("attack_vector"):
                nvd_info.add_row("Vecteur d'attaque", str(cvss_data["attack_vector"]))
            if cvss_data.get("attack_complexity"):
                nvd_info.add_row("Complexité", str(cvss_data["attack_complexity"]))
            if cvss_data.get("privileges_required"):
                nvd_info.add_row("Privilèges requis", str(cvss_data["privileges_required"]))
            if cvss_data.get("user_interaction"):
                nvd_info.add_row("Interaction", str(cvss_data["user_interaction"]))

        console.print(Panel(nvd_info, title="[bold]📋 NVD (NIST)[/]", border_style="blue"))

    # ── CWE ──────────────────────────────────────────────────────────────
    summary = result.get("summary", {})
    cwes = summary.get("cwes", []) or nvd.get("cwes", [])
    if cwes:
        cwe_info = Table.grid(padding=(0, 2))
        cwe_info.add_column(justify="right", style="bold", min_width=16)
        cwe_info.add_column()
        for cwe_id in cwes[:5]:
            cwe_info.add_row("CWE", str(cwe_id))
        console.print(Panel(cwe_info, title="[bold]🐛 Faiblesses (CWE)[/]", border_style="yellow"))

    # ── Produits Affectés (CPE) ──────────────────────────────────────────
    products = result.get("affected_products", [])
    if products:
        prod_table = Table(title="📦 Produits Affectés (CPE)",
                          show_header=True, header_style="bold cyan")
        prod_table.add_column("Éditeur", min_width=15)
        prod_table.add_column("Produit", min_width=20)
        prod_table.add_column("Version", min_width=15)
        prod_table.add_column("CPE", min_width=30)

        seen = set()
        for cpe_raw in products[:15]:
            parsed = _parse_cpe(str(cpe_raw))
            product_key = f"{parsed['vendor']}:{parsed['product']}"
            if product_key not in seen:
                seen.add(product_key)
                prod_table.add_row(
                    parsed["vendor"],
                    parsed["product"],
                    parsed["version"],
                    str(cpe_raw)[:50],
                )
        console.print(prod_table)

    # ── CIRCL ────────────────────────────────────────────────────────────
    circl = result.get("circl", {})
    if circl.get("found"):
        circl_info = Table.grid(padding=(0, 2))
        circl_info.add_column(justify="right", style="bold", min_width=16)
        circl_info.add_column()
        circl_summary = circl.get("summary", "")
        if circl_summary:
            circl_info.add_row("Summary", str(circl_summary)[:120])
        refs = circl.get("references", [])
        for ref in refs[:3]:
            if isinstance(ref, str):
                circl_info.add_row("Référence", ref[:80])
            elif isinstance(ref, dict):
                circl_info.add_row("Référence", ref.get("url", str(ref))[:80])
        console.print(Panel(circl_info, title="[bold]🔗 CIRCL[/]", border_style="blue"))

    # ── Références NVD ───────────────────────────────────────────────────
    refs = result.get("references", [])
    if refs:
        ref_table = Table(title="📎 Références", show_header=True, header_style="bold cyan")
        ref_table.add_column("Source", min_width=15)
        ref_table.add_column("URL", min_width=50)
        for r in refs[:8]:
            if isinstance(r, dict):
                ref_table.add_row(r.get("source", "—"), r.get("url", "")[:70])
            elif isinstance(r, str):
                ref_table.add_row("—", r[:70])
        console.print(ref_table)

    # ── Exploits ─────────────────────────────────────────────────────────
    exploits = result.get("exploits", {})
    if exploits.get("has_exploit") or exploits.get("found"):
        exp_info = Table.grid(padding=(0, 2))
        exp_info.add_column(justify="right", style="bold", min_width=16)
        exp_info.add_column()
        exp_info.add_row("⚠️ Exploits", f"[red bold]{exploits.get('count', 0)} exploit(s) connu(s)[/]")
        for exp in exploits.get("items", [])[:3]:
            exp_info.add_row("Exploit", str(exp.get("name", exp))[:80])
        console.print(Panel(exp_info, title="[bold red]💣 Exploits[/]", border_style="red"))


def _render_sigma_extras(sigma: dict):
    """Affiche les alertes Sigma."""
    alerts = sigma.get("alerts", [])
    if not alerts:
        return

    sigma_table = Table(title=f"🔎 Sigma — {sigma.get('total_matches', 0)} alertes",
                       show_header=True, header_style="bold magenta")
    sigma_table.add_column("Sévérité", min_width=10)
    sigma_table.add_column("Règle", min_width=30)
    sigma_table.add_column("Ligne", justify="right", min_width=6)
    sigma_table.add_column("Occurrences", justify="right", min_width=10)

    SEV_COLORS = {"critical": "red bold", "high": "red", "medium": "yellow",
                  "low": "cyan", "informational": "dim"}

    for alert in alerts[:20]:
        sev = alert.get("level", alert.get("severity", "medium"))
        color = SEV_COLORS.get(sev, "white")
        sigma_table.add_row(
            f"[{color}]{sev.upper()}[/]",
            alert.get("title", alert.get("rule", "—"))[:50],
            str(alert.get("first_line", "—")),
            str(alert.get("count", 1)),
        )

    console.print(sigma_table)

    # Résumé
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=18)
    info.add_column()
    info.add_row("Règles chargées", str(sigma.get("rules_loaded", 0)))
    info.add_row("Lignes scannées", str(sigma.get("lines_scanned", 0)))
    info.add_row("Alertes totales", str(sigma.get("total_matches", 0)))
    console.print(Panel(info, title="[bold]📊 Résumé Sigma[/]", border_style="magenta"))


def _render_snort_extras(snort: dict):
    """Affiche les alertes Snort/Suricata IDS."""
    alerts = snort.get("alerts", [])
    if not alerts:
        return

    snort_table = Table(title=f"🛡️ Snort IDS — {snort.get('total_alerts', 0)} alertes",
                       show_header=True, header_style="bold red")
    snort_table.add_column("Pri", min_width=4)
    snort_table.add_column("SID", min_width=10)
    snort_table.add_column("Message", min_width=35)
    snort_table.add_column("Src → Dst", min_width=25)
    snort_table.add_column("×", justify="right", min_width=4)

    PRI_COLORS = {1: "red bold", 2: "red", 3: "yellow", 4: "dim"}

    for alert in alerts[:25]:
        pri = alert.get("priority", 3)
        color = PRI_COLORS.get(pri, "white")
        src = f"{alert.get('src_ip', '?')}:{alert.get('src_port', '?')}"
        dst = f"{alert.get('dst_ip', '?')}:{alert.get('dst_port', '?')}"
        snort_table.add_row(
            f"[{color}]P{pri}[/]",
            str(alert.get("sid", "—")),
            alert.get("msg", "—")[:50],
            f"{src} → {dst}",
            str(alert.get("occurrences", 1)),
        )

    console.print(snort_table)

    # Résumé par classtype
    by_class = snort.get("summary_by_classtype", {})
    if by_class:
        class_table = Table(title="Alertes par Catégorie", show_header=True, header_style="bold red")
        class_table.add_column("Catégorie", min_width=30)
        class_table.add_column("Alertes", justify="right", min_width=8)
        for cls, count in sorted(by_class.items(), key=lambda x: x[1], reverse=True)[:10]:
            class_table.add_row(cls, str(count))
        console.print(class_table)

    # Résumé
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold", min_width=18)
    info.add_column()
    info.add_row("Règles chargées", str(snort.get("rules_loaded", 0)))
    info.add_row("Paquets scannés", str(snort.get("packets_scanned", 0)))
    by_pri = snort.get("summary_by_priority", {})
    info.add_row("Priorité 1 (Crítica)", f"[red bold]{by_pri.get(1, 0)}[/]")
    info.add_row("Priorité 2 (Élevée)", f"[red]{by_pri.get(2, 0)}[/]")
    info.add_row("Priorité 3 (Moyenne)", f"[yellow]{by_pri.get(3, 0)}[/]")
    info.add_row("Scan Snort", f"{snort.get('scan_duration_ms', 0)}ms")
    console.print(Panel(info, title="[bold]📊 Résumé Snort IDS[/]", border_style="red"))



# ══════════════════════════════════════════════════════════════════════════════

def render_json(result: dict) -> str:
    """Retourne le rapport en JSON formatté."""
    return json.dumps(result, indent=2, ensure_ascii=False, default=str)


# ══════════════════════════════════════════════════════════════════════════════
# Rapport HTML
# ══════════════════════════════════════════════════════════════════════════════

def render_html(result: dict) -> str:
    """Génère un rapport HTML standalone avec Chart.js (échappé contre XSS)."""
    import html as _html

    target = result.get("target", {})
    risk = result.get("risk", {})
    sources = result.get("sources", [])
    meta = result.get("meta", {})

    risk_level = str(risk.get("level", "UNKNOWN"))
    risk_score = float(risk.get("score", 0.0) or 0.0)
    target_value = str(target.get("value", ""))
    target_type = str(target.get("type", ""))

    safe_target_value = _html.escape(target_value, quote=True)
    safe_target_type = _html.escape(target_type.upper(), quote=True)
    safe_risk_level = _html.escape(risk_level, quote=True)
    safe_scan_date = _html.escape(str(meta.get("scan_date", ""))[:19], quote=True)
    safe_duration = int(meta.get("scan_duration_ms", 0) or 0)
    safe_raw_json = _html.escape(json.dumps(result, indent=2, ensure_ascii=False, default=str))

    # Données pour Chart.js (échappement '</' pour contexte <script>)
    def _safe_js_json(obj) -> str:
        return json.dumps(obj, ensure_ascii=False, default=str).replace("</", "<\\/")

    source_names = [s.get("name", "") for s in sources]
    source_scores = [s.get("score", 0) or 0 for s in sources]

    # Couleurs par verdict
    source_colors = []
    for s in sources:
        v = s.get("verdict", "UNKNOWN")
        if v == "MALICIOUS":
            source_colors.append("#ef4444")
        elif v == "SUSPICIOUS":
            source_colors.append("#f59e0b")
        elif v == "CLEAN":
            source_colors.append("#22c55e")
        else:
            source_colors.append("#6b7280")

    risk_color = {"MALICIOUS": "#ef4444", "HIGH_RISK": "#f97316",
                  "SUSPICIOUS": "#f59e0b", "CLEAN": "#22c55e"}.get(risk_level, "#6b7280")

    rows_html = []
    for s in sources:
        s_name = _html.escape(str(s.get("name", "")))
        s_verdict = str(s.get("verdict", ""))
        s_verdict_cls = _html.escape(s_verdict.lower(), quote=True)
        s_verdict_txt = _html.escape(s_verdict)
        s_det = _html.escape(str(s.get("detections", "") or s.get("error", "")))
        rows_html.append(
            f'<tr><td>{s_name}</td><td class="verdict-{s_verdict_cls}">{s_verdict_txt}</td><td>{s_det}</td></tr>'
        )

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>bt-knife Report — {safe_target_value}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; padding: 2rem; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  .header {{ background: linear-gradient(135deg, #1e293b, #334155); border-radius: 1rem; padding: 2rem; margin-bottom: 1.5rem; border: 1px solid #334155; }}
  .header h1 {{ font-size: 1.5rem; color: #38bdf8; margin-bottom: 1rem; }}
  .risk-badge {{ display: inline-block; padding: 0.5rem 1.5rem; border-radius: 2rem; font-weight: bold; font-size: 1.1rem; background: {risk_color}20; color: {risk_color}; border: 2px solid {risk_color}; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 1.5rem; }}
  .card {{ background: #1e293b; border-radius: 0.75rem; padding: 1.5rem; border: 1px solid #334155; }}
  .card h2 {{ color: #38bdf8; font-size: 1.1rem; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid #334155; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 0.5rem; text-align: left; border-bottom: 1px solid #1e293b; }}
  th {{ color: #94a3b8; font-weight: 600; }}
  .verdict-malicious {{ color: #ef4444; font-weight: bold; }}
  .verdict-suspicious {{ color: #f59e0b; }}
  .verdict-clean {{ color: #22c55e; }}
  .meta {{ display: flex; gap: 2rem; flex-wrap: wrap; margin-top: 1rem; color: #94a3b8; font-size: 0.9rem; }}
  .meta span {{ display: flex; align-items: center; gap: 0.5rem; }}
  .chart-container {{ position: relative; height: 250px; }}
  .info-grid {{ display: grid; grid-template-columns: auto 1fr; gap: 0.5rem 1rem; }}
  .info-grid dt {{ color: #94a3b8; font-weight: 600; }}
  .info-grid dd {{ color: #e2e8f0; }}
  @media (max-width: 768px) {{ .grid {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>🛡️ bt-knife — {safe_target_type} Analysis Report</h1>
    <div class="meta">
      <span>📌 <strong>{safe_target_value}</strong></span>
      <span>📅 {safe_scan_date}</span>
      <span>⏱️ {safe_duration}ms</span>
    </div>
    <div style="margin-top: 1rem;">
      <span class="risk-badge">{VERDICT_ICONS.get(risk_level, '')} {safe_risk_level} — Score: {risk_score:.2f}</span>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>📊 Sources TI</h2>
      <table>
        <tr><th>Source</th><th>Verdict</th><th>Détections</th></tr>
        {''.join(rows_html)}
      </table>
    </div>

    <div class="card">
      <h2>📈 Scores par Source</h2>
      <div class="chart-container">
        <canvas id="sourcesChart"></canvas>
      </div>
    </div>
  </div>

  <div class="card" style="margin-bottom: 1.5rem;">
    <h2>📋 Données Brutes (JSON)</h2>
    <details>
      <summary style="cursor: pointer; color: #38bdf8;">Cliquer pour afficher</summary>
      <pre style="margin-top: 1rem; padding: 1rem; background: #0f172a; border-radius: 0.5rem; overflow-x: auto; font-size: 0.85rem;">{safe_raw_json}</pre>
    </details>
  </div>
</div>

<script>
new Chart(document.getElementById('sourcesChart'), {{
  type: 'bar',
  data: {{
    labels: {_safe_js_json(source_names)},
    datasets: [{{
      label: 'Score',
      data: {_safe_js_json(source_scores)},
      backgroundColor: {_safe_js_json(source_colors)},
      borderRadius: 6,
    }}]
  }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    scales: {{ y: {{ beginAtZero: true, max: 1, ticks: {{ color: '#94a3b8' }}, grid: {{ color: '#1e293b' }} }},
              x: {{ ticks: {{ color: '#94a3b8' }}, grid: {{ display: false }} }} }},
    plugins: {{ legend: {{ display: false }} }}
  }}
}});
</script>
</body>
</html>"""

    return html


# ══════════════════════════════════════════════════════════════════════════════
# Dispatcher
# ══════════════════════════════════════════════════════════════════════════════

def report(result: dict, format: str = "terminal", save_path: str = None, quiet: bool = False):
    """
    Génère et affiche/sauvegarde le rapport.

    Args:
        result: Résultat de l'analyse
        format: Format de sortie (terminal, json, html)
        save_path: Chemin de sauvegarde (optionnel)
        quiet: Mode résumé uniquement
    """
    if format == "terminal":
        render_terminal(result, quiet=quiet)
        output = None
    elif format == "json":
        output = render_json(result)
        console.print(output)
    elif format == "html":
        output = render_html(result)
        if not save_path:
            save_path = "bt-knife-report.html"
    else:
        log.error("Format de sortie non supporté : %s", format)
        output = render_json(result)

    # Sauvegarder si demandé
    if save_path and output:
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
        with open(save_path, "w", encoding="utf-8") as f:
            f.write(output)
        log.info("💾 Rapport sauvegardé : %s", save_path)
    elif save_path and format == "terminal":
        # Sauvegarder en JSON si format terminal
        json_output = render_json(result)
        Path(save_path).parent.mkdir(parents=True, exist_ok=True)
        with open(save_path, "w", encoding="utf-8") as f:
            f.write(json_output)
        log.info("💾 Rapport sauvegardé : %s (JSON)", save_path)


# ══════════════════════════════════════════════════════════════════════════════
# Renderer — Reconstitution d'attaque
# ══════════════════════════════════════════════════════════════════════════════

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "⚪",
}


def _render_reconstruction_extras(result: dict):
    """Affiche le rapport de reconstitution d'attaque."""
    summary = result.get("summary", {})
    risk = result.get("risk", {})
    actors = result.get("actors", [])
    phases = result.get("phases", {})
    mitre = result.get("mitre_coverage", [])
    timeline = result.get("timeline", [])
    recommendations = result.get("recommendations", [])

    # ── 1. Résumé de l'attaque ─────────────────────────────────────────
    info = Table.grid(padding=(0, 2))
    info.add_column(justify="right", style="bold")
    info.add_column()

    info.add_row("Événements totaux", str(summary.get("total_events", 0)))
    info.add_row("Acteurs identifiés", str(summary.get("actors_count", 0)))
    info.add_row("Phases détectées", str(summary.get("phases_detected", 0)))
    info.add_row("Tactiques MITRE", str(summary.get("mitre_tactics_covered", 0)))

    # Compteurs de sévérité
    sev = summary.get("severity_counts", {})
    sev_parts = []
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        cnt = sev.get(level, 0)
        if cnt > 0:
            icon = SEVERITY_ICONS.get(level, "")
            sev_parts.append(f"{icon} {cnt} {level}")
    if sev_parts:
        info.add_row("Sévérité", "  ".join(sev_parts))

    # Type d'événements
    evt_types = summary.get("event_type_counts", {})
    type_parts = []
    type_icons = {"network": "🌐", "sigma": "📏", "snort": "🛡️", "ioc": "🔗", "threat": "⚠️"}
    for t, c in sorted(evt_types.items(), key=lambda x: x[1], reverse=True):
        icon = type_icons.get(t, "📌")
        type_parts.append(f"{icon} {c} {t}")
    if type_parts:
        info.add_row("Sources", "  ".join(type_parts))

    risk_level = risk.get("level", "UNKNOWN")
    risk_color = SEVERITY_COLORS.get(risk_level, "white")
    risk_score = risk.get("score", 0.0)
    bar_filled = int(risk_score * 20)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)
    info.add_row("Score de risque", f"[{risk_color}]{bar} {risk_score:.2f} {risk_level}[/]")

    console.print(Panel(
        info,
        title="[bold red]🎯 Résumé de l'attaque[/]",
        border_style="red",
        expand=True,
    ))

    # ── 2. Acteurs identifiés ────────────────────────────────────────
    if actors:
        actors_table = Table(
            title="🎭 Acteurs Identifiés",
            show_header=True,
            header_style="bold cyan",
        )
        actors_table.add_column("IP", min_width=16)
        actors_table.add_column("Rôle", min_width=14)
        actors_table.add_column("→ Source", justify="right")
        actors_table.add_column("← Dest", justify="right")
        actors_table.add_column("Total", justify="right")
        actors_table.add_column("Crit.", justify="right")
        actors_table.add_column("High", justify="right")

        for actor in actors[:15]:
            role = actor.get("role", "")
            crit = actor.get("critical", 0)
            high = actor.get("high", 0)
            actors_table.add_row(
                actor.get("ip", ""),
                role,
                str(actor.get("as_source", 0)),
                str(actor.get("as_dest", 0)),
                str(actor.get("total_events", 0)),
                f"[red]{crit}[/]" if crit else "0",
                f"[yellow]{high}[/]" if high else "0",
            )

        console.print(actors_table)

    # ── 3. Couverture MITRE ATT&CK ──────────────────────────────────
    if mitre:
        mitre_table = Table(
            title="🗺️ Couverture MITRE ATT&CK",
            show_header=True,
            header_style="bold cyan",
        )
        mitre_table.add_column("Tactique", min_width=22)
        mitre_table.add_column("Phase Kill Chain", min_width=24)
        mitre_table.add_column("Événements", justify="right")
        mitre_table.add_column("Techniques", min_width=16)
        mitre_table.add_column("Sév. Max", min_width=10)

        for entry in mitre:
            sev = entry.get("max_severity", "INFO")
            sev_icon = SEVERITY_ICONS.get(sev, "")
            sev_color = SEVERITY_COLORS.get(sev, "white")
            techniques = ", ".join(entry.get("techniques", [])) or "—"
            mitre_table.add_row(
                entry.get("tactic", ""),
                entry.get("phase", ""),
                str(entry.get("event_count", 0)),
                techniques,
                f"[{sev_color}]{sev_icon} {sev}[/]",
            )

        console.print(mitre_table)

    # ── 4. Phases de l'attaque ────────────────────────────────────────
    if phases:
        for phase_name, phase_data in phases.items():
            events_list = phase_data.get("events", [])
            sev_max = phase_data.get("severity_max", "INFO")
            sev_icon = SEVERITY_ICONS.get(sev_max, "")
            sev_color = SEVERITY_COLORS.get(sev_max, "white")

            phase_table = Table(
                show_header=True,
                header_style="bold",
                title_style="bold",
            )
            phase_table.add_column("Sév.", min_width=4)
            phase_table.add_column("Type", min_width=8)
            phase_table.add_column("Événement", min_width=40)
            phase_table.add_column("Source", min_width=16)
            phase_table.add_column("Dest", min_width=16)
            phase_table.add_column("MITRE")

            for evt in events_list[:8]:
                evt_sev = evt.get("severity", "INFO")
                evt_icon = SEVERITY_ICONS.get(evt_sev, "")
                evt_color = SEVERITY_COLORS.get(evt_sev, "white")
                phase_table.add_row(
                    f"[{evt_color}]{evt_icon}[/]",
                    evt.get("type", ""),
                    evt.get("title", "")[:55],
                    evt.get("src", ""),
                    evt.get("dst", ""),
                    evt.get("mitre", ""),
                )

            console.print(Panel(
                phase_table,
                title=f"[bold]{phase_name}[/] — {phase_data.get('event_count', 0)} événements [{sev_color}]{sev_icon} {sev_max}[/]",
                border_style="blue",
            ))

    # ── 5. Timeline chronologique ───────────────────────────────────
    if timeline:
        tl_table = Table(
            title="📅 Timeline Chronologique (top événements)",
            show_header=True,
            header_style="bold cyan",
        )
        tl_table.add_column("#", justify="right", min_width=3)
        tl_table.add_column("Sév.", min_width=4)
        tl_table.add_column("Type", min_width=8)
        tl_table.add_column("Événement", min_width=40)
        tl_table.add_column("Source", min_width=16)
        tl_table.add_column("Dest", min_width=16)
        tl_table.add_column("Phase", min_width=18)

        for i, evt in enumerate(timeline[:25], 1):
            sev = evt.get("severity", "INFO")
            sev_icon = SEVERITY_ICONS.get(sev, "")
            sev_color = SEVERITY_COLORS.get(sev, "white")
            tl_table.add_row(
                str(i),
                f"[{sev_color}]{sev_icon}[/]",
                evt.get("event_type", ""),
                evt.get("title", "")[:55],
                evt.get("source", ""),
                evt.get("dest", ""),
                evt.get("phase", "")[:22],
            )

        console.print(tl_table)

    # ── 6. Recommandations ───────────────────────────────────────────
    if recommendations:
        recs_parts = []
        for rec in recommendations:
            phase = rec.get("phase", "")
            actions = rec.get("actions", [])
            recs_parts.append(f"  [bold]{phase}[/]")
            for action in actions:
                recs_parts.append(f"    • {action}")
            recs_parts.append("")

        if recs_parts:
            console.print(Panel(
                "\n".join(recs_parts),
                title="[bold green]💡 Recommandations[/]",
                border_style="green",
            ))


# ══════════════════════════════════════════════════════════════════════════════
# NETMON — Monitoring réseau & historique
# ══════════════════════════════════════════════════════════════════════════════

def _render_netmon_extras(result: dict):
    """Affiche les détails du scan netmon."""
    mode = result.get("meta", {}).get("mode", "full")

    # ── 1. Connexions actives ────────────────────────────────────────────
    active = result.get("active_connections", {})
    if active and "error" not in active:
        total = active.get("total", 0)
        by_state = active.get("by_state", {})

        # Résumé états
        state_parts = []
        for state, count in sorted(by_state.items(), key=lambda x: x[1], reverse=True):
            pct = (count / total * 100) if total > 0 else 0
            bar_len = max(1, int(pct / 5))
            bar = "█" * bar_len
            state_parts.append(f"  {state:16s} {bar} {count:4d} ({pct:.1f}%)")

        console.print(Panel(
            f"Total connexions : [bold]{total}[/]\n" + "\n".join(state_parts),
            title="[bold cyan]📡 Connexions Actives — États[/]",
            border_style="cyan",
        ))

        # Tableau par processus
        by_process = active.get("by_process", [])
        if by_process:
            proc_table = Table(
                title="📊 Connexions par Processus",
                show_header=True, header_style="bold cyan",
            )
            proc_table.add_column("Processus", min_width=20)
            proc_table.add_column("PID", justify="right", min_width=7)
            proc_table.add_column("Connexions", justify="right", min_width=11)
            proc_table.add_column("Externes", justify="right", min_width=9)
            proc_table.add_column("Ports distants", min_width=20)

            for p in by_process[:15]:
                ports_str = ", ".join(str(pt) for pt in p.get("ports", [])[:8])
                ext_count = p.get("external", 0)
                ext_style = "red" if ext_count > 10 else ("yellow" if ext_count > 5 else "green")
                proc_table.add_row(
                    p.get("name", "unknown"),
                    str(p.get("pid", 0)),
                    str(p.get("connections", 0)),
                    f"[{ext_style}]{ext_count}[/]",
                    ports_str or "—",
                )
            console.print(proc_table)

        # IPs externes
        ext_ips = active.get("external_ips", [])
        if ext_ips:
            ip_table = Table(
                title="🌐 IPs Externes Contactées",
                show_header=True, header_style="bold cyan",
            )
            ip_table.add_column("IP", min_width=16)
            ip_table.add_column("Connexions", justify="right", min_width=11)

            for entry in ext_ips[:20]:
                ip_table.add_row(
                    entry.get("ip", ""),
                    str(entry.get("connections", 0)),
                )
            console.print(ip_table)

        # Ports en écoute
        listen = active.get("listen_ports", [])
        if listen:
            listen_table = Table(
                title="🔓 Ports en Écoute",
                show_header=True, header_style="bold cyan",
            )
            listen_table.add_column("Port", justify="right", min_width=6)
            listen_table.add_column("Service", min_width=14)
            listen_table.add_column("Processus", min_width=16)
            listen_table.add_column("PID", justify="right", min_width=7)
            listen_table.add_column("Suspect", min_width=8)

            for lp in listen:
                suspect = "[red]⚠ OUI[/]" if lp.get("is_suspicious") else "[green]Non[/]"
                listen_table.add_row(
                    str(lp.get("port", 0)),
                    lp.get("service", ""),
                    lp.get("process", ""),
                    str(lp.get("pid", 0)),
                    suspect,
                )
            console.print(listen_table)

        # Risques actifs
        risks = active.get("risks", [])
        if risks:
            risk_lines = []
            for r in risks:
                sev = r.get("severity", "INFO")
                icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(sev, "🔵")
                risk_lines.append(f"  {icon} [{sev}] {r.get('detail', '')}")
            console.print(Panel(
                "\n".join(risk_lines),
                title="[bold red]⚠️  Risques Détectés (Connexions)[/]",
                border_style="red",
            ))

    elif active and "error" in active:
        console.print(f"[red]❌ Connexions actives : {active['error']}[/]")

    # ── 2. Historique des connexions ─────────────────────────────────────
    history = result.get("connection_history", {})
    if history:
        logins = history.get("logins", [])
        ssh_sessions = history.get("ssh_sessions", [])

        if logins:
            login_table = Table(
                title=f"📜 Historique des Logins ({len(logins)} sessions)",
                show_header=True, header_style="bold cyan",
            )
            login_table.add_column("Utilisateur", min_width=14)
            login_table.add_column("Terminal", min_width=10)
            login_table.add_column("IP", min_width=16)
            login_table.add_column("Date", min_width=20)
            login_table.add_column("Actif", min_width=6)

            for login in logins[:30]:
                active_icon = "[green]✓[/]" if login.get("still_active") else "[dim]—[/]"
                ip_val = login.get("ip", "") or "[dim]local[/]"
                login_table.add_row(
                    login.get("user", ""),
                    login.get("terminal", ""),
                    ip_val,
                    login.get("date", ""),
                    active_icon,
                )
            console.print(login_table)

        if ssh_sessions:
            ssh_table = Table(
                title=f"🔑 Sessions SSH ({len(ssh_sessions)})",
                show_header=True, header_style="bold cyan",
            )
            ssh_table.add_column("Date", min_width=18)
            ssh_table.add_column("Utilisateur", min_width=12)
            ssh_table.add_column("IP", min_width=16)
            ssh_table.add_column("Méthode", min_width=10)
            ssh_table.add_column("Status", min_width=10)

            for session in ssh_sessions[:30]:
                status = session.get("status", "")
                status_color = "green" if status == "success" else "red"
                status_icon = "✅" if status == "success" else "❌"
                ssh_table.add_row(
                    session.get("date", ""),
                    session.get("user", ""),
                    session.get("ip", ""),
                    session.get("method", ""),
                    f"[{status_color}]{status_icon} {status}[/]",
                )
            console.print(ssh_table)

        # Brute force
        bf = history.get("brute_force_detected", [])
        if bf:
            bf_lines = []
            for entry in bf:
                bf_lines.append(f"  🔴 {entry['ip']:16s} — {entry['attempts']} tentatives")
            console.print(Panel(
                "\n".join(bf_lines),
                title="[bold red]🚨 Brute Force Détecté[/]",
                border_style="red",
            ))

        # Anomalies
        anomalies = history.get("anomalies", [])
        if anomalies:
            anom_lines = []
            for a in anomalies:
                sev = a.get("severity", "INFO")
                icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(sev, "🔵")
                anom_lines.append(f"  {icon} {a.get('detail', '')}")
            console.print(Panel(
                "\n".join(anom_lines),
                title="[bold yellow]⚠️  Anomalies[/]",
                border_style="yellow",
            ))

    # ── 3. Historique web ────────────────────────────────────────────────
    web = result.get("web_history", {})
    if web:
        browsers = web.get("browsers_found", [])
        total = web.get("total_entries", 0)
        unique = web.get("unique_domains", 0)
        date_range = web.get("date_range", {})

        summary_lines = [
            f"  Navigateurs  : {', '.join(browsers) if browsers else '[dim]aucun trouvé[/]'}",
            f"  Entrées      : {total}",
            f"  Domaines     : {unique} uniques",
        ]
        if date_range:
            summary_lines.append(f"  Période      : {date_range.get('from', '')} → {date_range.get('to', '')}")

        console.print(Panel(
            "\n".join(summary_lines),
            title="[bold cyan]🌍 Historique Web — Résumé[/]",
            border_style="cyan",
        ))

        # Top domaines
        top_domains = web.get("top_domains", [])
        if top_domains:
            dom_table = Table(
                title="📊 Top Domaines Visités",
                show_header=True, header_style="bold cyan",
            )
            dom_table.add_column("#", justify="right", min_width=3)
            dom_table.add_column("Domaine", min_width=30)
            dom_table.add_column("Visites", justify="right", min_width=8)

            for i, d in enumerate(top_domains[:25], 1):
                dom_table.add_row(
                    str(i),
                    d.get("domain", ""),
                    str(d.get("visits", 0)),
                )
            console.print(dom_table)

        # URLs suspectes
        suspicious = web.get("suspicious_urls", [])
        if suspicious:
            sus_table = Table(
                title="🔴 URLs Suspectes Détectées",
                show_header=True, header_style="bold red",
            )
            sus_table.add_column("URL", min_width=50)
            sus_table.add_column("Mot-clé", min_width=14)
            sus_table.add_column("Navigateur", min_width=10)
            sus_table.add_column("Date", min_width=18)

            for s in suspicious[:20]:
                url_truncated = s.get("url", "")[:80]
                sus_table.add_row(
                    url_truncated,
                    f"[red]{s.get('keyword', '')}[/]",
                    s.get("browser", ""),
                    s.get("last_visit", ""),
                )
            console.print(sus_table)

    # ── 4. Analyse TI des IPs ────────────────────────────────────────────
    ip_analysis = result.get("ip_analysis", {})
    if ip_analysis and not ip_analysis.get("skipped"):
        total_unique = ip_analysis.get("total_unique_ips", 0)
        total_analyzed = ip_analysis.get("total_analyzed", 0)
        threats = ip_analysis.get("threats", [])
        ip_results = ip_analysis.get("results", [])

        if ip_results:
            ti_table = Table(
                title=f"🛡️ Analyse TI — {total_analyzed}/{total_unique} IPs analysées",
                show_header=True, header_style="bold cyan",
            )
            ti_table.add_column("IP", min_width=16)
            ti_table.add_column("Occ.", justify="right", min_width=5)
            ti_table.add_column("Risque", min_width=14)
            ti_table.add_column("Score", justify="right", min_width=6)
            ti_table.add_column("Pays", min_width=8)
            ti_table.add_column("ISP / Org", min_width=20)
            ti_table.add_column("Flags", min_width=12)

            for ip_res in ip_results:
                if "error" in ip_res:
                    ti_table.add_row(
                        ip_res.get("ip", ""), "", "[red]ERREUR[/]",
                        "", "", ip_res.get("error", "")[:30], "",
                    )
                    continue

                level = ip_res.get("risk_level", "UNKNOWN")
                color = VERDICT_COLORS.get(level, "white")
                icon = VERDICT_ICONS.get(level, "")
                score = ip_res.get("risk_score", 0.0)

                flags = []
                if ip_res.get("is_tor"):
                    flags.append("🧅Tor")
                if ip_res.get("is_proxy"):
                    flags.append("🔀Proxy")
                if ip_res.get("dnsbl_listed", 0) > 0:
                    flags.append(f"📛BL:{ip_res['dnsbl_listed']}")

                ti_table.add_row(
                    ip_res.get("ip", ""),
                    str(ip_res.get("occurrences", 0)),
                    f"[{color}]{icon} {level}[/]",
                    f"{score:.2f}",
                    ip_res.get("country_code", "").upper(),
                    (ip_res.get("isp", "") or ip_res.get("org", ""))[:25],
                    " ".join(flags) or "—",
                )
            console.print(ti_table)

        if threats:
            console.print(f"\n[bold red]🚨 {len(threats)} IP(s) à risque détectée(s) ![/]")
