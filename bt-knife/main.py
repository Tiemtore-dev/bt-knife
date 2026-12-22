#!/usr/bin/env python3
"""
main.py — Point d'entrée CLI de bt-knife (Blue Team Knife).
═══════════════════════════════════════════════════════════
CLI défensif pour l'analyse de menaces.

Usage :
  python main.py url https://suspect.site
  python main.py file malware.exe
  python main.py ip 185.143.223.1
  python main.py domain evil.com
  python main.py hash <sha256>
  python main.py pcap capture.pcap --auto-analyze
  python main.py log access.log
  python main.py watch targets.txt --interval 3600
"""

import argparse
import asyncio
import sys

from rich.console import Console

from core.logger import log
from core.utils import VERSION


console = Console()


# ══════════════════════════════════════════════════════════════════════════════
# BANNER
# ══════════════════════════════════════════════════════════════════════════════

BANNER = r"""
[bold magenta]
    ██████╗ ████████╗   ██╗  ██╗███╗   ██╗██╗███████╗███████╗
    ██╔══██╗╚══██╔══╝   ██║ ██╔╝████╗  ██║██║██╔════╝██╔════╝
    ██████╔╝   ██║█████╗█████╔╝ ██╔██╗ ██║██║█████╗  █████╗
    ██╔══██╗   ██║╚════╝██╔═██╗ ██║╚██╗██║██║██╔══╝  ██╔══╝
    ██████╔╝   ██║      ██║  ██╗██║ ╚████║██║██║     ███████╗
    ╚═════╝    ╚═╝      ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝╚═╝     ╚══════╝
[/bold magenta]
[dim]    Blue Team Knife — Couteau suisse défensif v{version}[/dim]
"""


# ══════════════════════════════════════════════════════════════════════════════
# Sous-commandes
# ══════════════════════════════════════════════════════════════════════════════

async def cmd_url(args):
    """Analyse une URL."""
    from modules.url_analyzer import analyze_url
    from core.reporter import report
    from modules.ioc_exporter import export_iocs
    from core.utils import is_valid_ip, is_valid_url, normalize_url

    target = args.target
    # Validation d'entrée : avertir si ça ressemble à un autre type
    if is_valid_ip(target):
        console.print(f"[yellow]⚠️ '{target}' ressemble à une IP. Utilisez 'bt-knife ip {target}' à la place.[/]")
        return
    # Normaliser l'URL si pas de schéma
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    result = await analyze_url(
        target,
        use_ml=not args.no_ml and not args.offline,
        timeout=args.timeout,
        follow_redirects=not args.no_redirect,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)

    if args.export:
        export_output = export_iocs(result, format=args.export)
        export_path = args.export_file or f"bt-knife-export.{args.export}"
        with open(export_path, "w", encoding="utf-8") as f:
            f.write(export_output)
        log.info("📤 Export %s → %s", args.export.upper(), export_path)


async def cmd_file(args):
    """Analyse un fichier."""
    import os
    from modules.file_analyzer import analyze_file
    from core.reporter import report

    if not os.path.exists(args.target):
        console.print(f"[red]❌ Fichier introuvable : {args.target}[/]")
        return

    result = await analyze_file(
        args.target,
        no_upload=args.no_upload,
        timeout=args.timeout,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_ip(args):
    """Analyse une adresse IP."""
    from modules.ip_analyzer import analyze_ip
    from core.reporter import report
    from modules.ioc_exporter import export_iocs
    from core.utils import is_valid_ip

    if not is_valid_ip(args.target):
        console.print(f"[yellow]⚠️ '{args.target}' n'est pas une IP valide.[/]")
        return

    result = await analyze_ip(args.target, timeout=args.timeout)
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)

    if args.export:
        export_output = export_iocs(result, format=args.export)
        export_path = args.export_file or f"bt-knife-export.{args.export}"
        with open(export_path, "w", encoding="utf-8") as f:
            f.write(export_output)
        log.info("📤 Export %s → %s", args.export.upper(), export_path)


async def cmd_domain(args):
    """Analyse un domaine."""
    from modules.domain_analyzer import analyze_domain
    from core.reporter import report
    from modules.ioc_exporter import export_iocs

    result = await analyze_domain(args.target, timeout=args.timeout)
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)

    if args.export:
        export_output = export_iocs(result, format=args.export)
        export_path = args.export_file or f"bt-knife-export.{args.export}"
        with open(export_path, "w", encoding="utf-8") as f:
            f.write(export_output)
        log.info("📤 Export %s → %s", args.export.upper(), export_path)


async def cmd_hash(args):
    """Recherche un hash."""
    from modules.hash_lookup import analyze_hash
    from core.reporter import report

    result = await analyze_hash(args.target, timeout=args.timeout)
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_pcap(args):
    """Analyse un fichier PCAP/CAP/PCAPNG."""
    import os
    from modules.pcap_analyzer import analyze_pcap
    from core.reporter import report

    if not os.path.exists(args.target):
        console.print(f"[red]❌ Fichier PCAP introuvable : {args.target}[/]")
        return

    # En mode offline, désactiver l'auto-analyse TI des IOCs
    auto_analyze = args.auto_analyze and not args.offline

    result = await analyze_pcap(
        args.target,
        auto_analyze=auto_analyze,
        max_iocs=args.max_iocs or 20,
        timeout=args.timeout,
    )
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_log(args):
    """Analyse un fichier de log."""
    from modules.log_analyzer import analyze_log
    from core.reporter import report

    # En mode offline, forcer l'extraction seule (pas de lookups TI)
    extract_only = args.extract_iocs or args.offline

    result = await analyze_log(
        args.target,
        extract_only=extract_only,
        timeout=args.timeout,
        max_iocs=args.max_iocs or 50,
    )

    # Scan Sigma si disponible (local, pas de réseau)
    try:
        from modules.sigma_engine import SigmaEngine
        sigma = SigmaEngine()
        if sigma.rules:
            sigma_results = sigma.scan_file(args.target)
            result["sigma"] = sigma_results
            if sigma_results.get("total_matches", 0) > 0:
                log.warning(
                    "🚨 Sigma: %d alertes détectées (%d règles)",
                    sigma_results["total_matches"],
                    len(sigma_results.get("alerts", [])),
                )
    except Exception as e:
        log.debug("Sigma non disponible : %s", e)

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_watch(args):
    """Mode surveillance continue."""
    from modules.watch_mode import watch

    await watch(
        targets_file=args.target,
        interval=args.interval or 3600,
        alert_email=args.alert_email,
        timeout=args.timeout,
    )


async def cmd_email(args):
    """Analyse une adresse email."""
    from modules.email_analyzer import analyze_email
    from core.reporter import report

    result = await analyze_email(
        args.target,
        timeout=args.timeout,
        offline=args.offline,
    )
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_cve(args):
    """Recherche un CVE."""
    from modules.cve_lookup import analyze_cve
    from core.reporter import report

    if args.offline:
        console.print("[yellow]⚠️ Mode OFFLINE : la recherche CVE nécessite un accès API (NVD/CIRCL) — ignorée.[/]")
        return

    result = await analyze_cve(args.target, timeout=args.timeout)
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_bulk(args):
    """Analyse en masse d'IOCs depuis un fichier texte."""
    import os
    from core.utils import is_valid_ip, is_valid_url, is_valid_domain, normalize_url
    from core.reporter import report

    if not os.path.exists(args.target):
        console.print(f"[red]❌ Fichier introuvable : {args.target}[/]")
        return

    with open(args.target, "r", encoding="utf-8") as f:
        iocs = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not iocs:
        console.print("[yellow]⚠️ Aucun IOC trouvé dans le fichier.[/]")
        return

    max_iocs = args.max_iocs or 50
    iocs = iocs[:max_iocs]
    log.info("📋 Analyse en masse : %d IOCs depuis %s", len(iocs), args.target)

    results = []
    for ioc in iocs:
        try:
            if is_valid_ip(ioc):
                from modules.ip_analyzer import analyze_ip
                r = await analyze_ip(ioc, timeout=args.timeout)
                r["_bulk_type"] = "ip"
            elif is_valid_url(ioc) or ioc.startswith(("http://", "https://")):
                from modules.url_analyzer import analyze_url
                url = normalize_url(ioc) if not ioc.startswith("http") else ioc
                r = await analyze_url(url, use_ml=False, timeout=args.timeout)
                r["_bulk_type"] = "url"
            elif is_valid_domain(ioc):
                from modules.domain_analyzer import analyze_domain
                r = await analyze_domain(ioc, timeout=args.timeout)
                r["_bulk_type"] = "domain"
            elif len(ioc) in (32, 40, 64, 128):
                from modules.hash_lookup import analyze_hash
                r = await analyze_hash(ioc, timeout=args.timeout)
                r["_bulk_type"] = "hash"
            else:
                log.warning("Type inconnu pour '%s' — ignoré", ioc)
                continue

            risk = r.get("risk", {})
            level = risk.get("level", "UNKNOWN")
            score = risk.get("score", 0.0)
            icon = {"CLEAN": "✅", "MALICIOUS": "☠️", "SUSPICIOUS": "⚠️"}.get(level, "❓")
            console.print(f"  {icon} {ioc:50s} {level:12s} ({score:.2f})")
            results.append(r)

        except Exception as e:
            console.print(f"  ❌ {ioc:50s} ERREUR: {e}")

    # Résumé
    total = len(results)
    malicious = sum(1 for r in results if r.get("risk", {}).get("level") == "MALICIOUS")
    suspicious = sum(1 for r in results if r.get("risk", {}).get("level") == "SUSPICIOUS")
    console.print(f"\n[bold]Résumé : {total} analysés — ☠️ {malicious} MALICIOUS, ⚠️ {suspicious} SUSPICIOUS[/]")

    # Sauvegarder si -o
    if args.output:
        import json
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        log.info("💾 Résultats bulk sauvegardés : %s", args.output)


async def cmd_reconstruct(args):
    """Reconstitue une attaque depuis des sources multiples."""
    from modules.attack_reconstructor import reconstruct_attack
    from core.reporter import report

    if not args.pcap and not args.log:
        console.print("[red]❌ Spécifiez au moins --pcap ou --log[/]")
        return

    result = await reconstruct_attack(
        pcap_path=args.pcap,
        log_path=args.log,
        timeout=args.timeout,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_netmon(args):
    """Monitoring réseau & historique des connexions."""
    from modules.netmon_analyzer import analyze_netmon
    from core.reporter import report

    mode = args.mode or "full"
    if mode not in ("active", "history", "web", "full"):
        console.print(f"[red]❌ Mode invalide : {mode}. Utilisez active, history, web ou full.[/]")
        return

    result = await analyze_netmon(
        mode=mode,
        analyze=args.analyze and not args.offline,
        max_ips=args.max_ips or 20,
        days=args.days or 7,
        browser=args.browser or "all",
        log_path=args.log_path,
        timeout=args.timeout,
        offline=args.offline,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_status(args):
    """Affiche le statut de bt-knife."""
    from config import settings
    from sources import get_enabled_sources, get_all_sources
    from rich.table import Table
    from rich.panel import Panel

    all_sources = get_all_sources()
    enabled = [s for s in all_sources if s.enabled]
    disabled = [s for s in all_sources if not s.enabled]

    table = Table(title="📡 Sources de Threat Intelligence", show_header=True, header_style="bold cyan")
    table.add_column("Source", min_width=20)
    table.add_column("Status", min_width=12)
    table.add_column("API Key", min_width=12)

    for s in all_sources:
        status = "[green]✅ Activée[/]" if s.enabled else "[red]❌ Désactivée[/]"
        key_status = "[dim]Non requise[/]"
        if hasattr(s, '_cfg'):
            cfg = s._cfg
            if cfg.requires_key:
                key_status = "[green]Configurée[/]" if cfg.api_key and cfg.api_key != "your_key_here" else "[red]Manquante[/]"
            else:
                key_status = "[dim]Non requise[/]"
        table.add_row(s.name, status, key_status)

    console.print(table)
    console.print(f"\n[bold]{len(enabled)}[/] sources activées / [dim]{len(disabled)} désactivées[/]")

    # ML status
    ml_status = "✅ Activé" if settings.ml.enabled else "❌ Désactivé"
    console.print(f"\n🤖 Moteur ML : {ml_status}")

    # Cache status
    cache_status = "✅ Activé" if settings.cache.enabled else "❌ Désactivé"
    console.print(f"💾 Cache SQLite : {cache_status}")


# ══════════════════════════════════════════════════════════════════════════════
# CLI Parser
# ══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Construit le parser CLI."""
    parser = argparse.ArgumentParser(
        prog="bt-knife",
        description="🛡️ Blue Team Knife — CLI modulaire d'analyse de menaces",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation :
  [Analyse basique]
  bt-knife url https://suspect.site           # Analyser une URL (sans ML: --no-ml)
  bt-knife ip 185.143.223.1 -f html -o out.html # Analyser une IP et exporter en HTML
  bt-knife domain evil.com --export stix2     # Analyser un domaine et exporter en STIX 2.1
  bt-knife hash 44d88612fea8a8f36de82e1278abb02f # Analyser un hash (MD5/SHA1/256/512)
  bt-knife email phishing@test.com            # Analyser un email (vérif HIBP, SPF, MX)
  bt-knife cve CVE-2021-44228                 # Rechercher les infos d'un CVE (NVD/CIRCL)

  [Analyse de fichiers et réseau]
  bt-knife file malware.exe --format json     # Analyser un fichier (YARA, SSDeep, PE, OLE)
  bt-knife pcap capture.pcap --auto-analyze   # Analyser un PCAP et extraire+analyser les IOCs
  bt-knife log /var/log/nginx/access.log      # Analyser des logs avec les règles Sigma

  [Analyse de masse et reconstitution]
  bt-knife bulk iocs.txt                      # Analyser une liste d'IOCs depuis un fichier
  bt-knife reconstruct -p c.pcap -l auth.log  # Reconstituer une attaque (Kill Chain)

  [Modes d'exécution spéciaux]
  bt-knife --offline pcap capture.pcap        # Mode hors-ligne : AUCUNE donnée envoyée sur Internet
  bt-knife watch targets.txt --interval 3600  # Mode surveillance : vérification toutes les heures
  bt-knife status                             # Afficher l'état de l'outil et des sources configurées
        """,
    )

    # Options globales
    parser.add_argument("-v", "--verbose", action="store_true", help="Mode verbeux")
    parser.add_argument("-q", "--quiet", action="store_true", help="Mode résumé uniquement")
    parser.add_argument(
        "-f", "--format",
        choices=["terminal", "json", "html"],
        default="terminal",
        help="Format de sortie (défaut: terminal)",
    )
    parser.add_argument("-o", "--output", help="Fichier de sortie")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout par source en secondes (défaut: 10)")
    parser.add_argument("--export", choices=["stix2", "misp", "csv"], help="Exporter les IOCs")
    parser.add_argument("--export-file", help="Chemin du fichier d'export")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Mode hors-ligne : aucun appel API externe (analyse locale uniquement)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Commande")

    # ── URL ──────────────────────────────────────────────────────────────
    url_parser = subparsers.add_parser("url", help="Analyse une URL")
    url_parser.add_argument("target", help="URL à analyser")
    url_parser.add_argument("--no-ml", action="store_true", help="Désactiver le score ML")
    url_parser.add_argument("--no-redirect", action="store_true", help="Ne pas suivre les redirections")

    # ── File ─────────────────────────────────────────────────────────────
    file_parser = subparsers.add_parser("file", help="Analyse un fichier")
    file_parser.add_argument("target", help="Chemin du fichier")
    file_parser.add_argument("--no-upload", action="store_true", help="Hash lookup uniquement (pas d'upload)")

    # ── IP ───────────────────────────────────────────────────────────────
    ip_parser = subparsers.add_parser("ip", help="Analyse une adresse IP")
    ip_parser.add_argument("target", help="Adresse IP à analyser")

    # ── Domain ───────────────────────────────────────────────────────────
    domain_parser = subparsers.add_parser("domain", help="Analyse un domaine")
    domain_parser.add_argument("target", help="Nom de domaine à analyser")

    # ── Hash ─────────────────────────────────────────────────────────────
    hash_parser = subparsers.add_parser("hash", help="Recherche un hash")
    hash_parser.add_argument("target", help="Hash à rechercher (MD5/SHA1/SHA256/SHA512)")

    # ── PCAP ─────────────────────────────────────────────────────────────
    pcap_parser = subparsers.add_parser("pcap", help="Analyse un fichier PCAP/CAP/PCAPNG")
    pcap_parser.add_argument("target", help="Chemin du fichier PCAP")
    pcap_parser.add_argument("--auto-analyze", action="store_true", default=True,
                             help="Auto-analyse des IOCs extraits (défaut: activé)")
    pcap_parser.add_argument("--no-auto-analyze", dest="auto_analyze", action="store_false",
                             help="Désactive l'auto-analyse des IOCs")
    pcap_parser.add_argument("--max-iocs", type=int, default=20,
                             help="Nombre max d'IOCs à auto-analyser par type (défaut: 20)")

    # ── Log ──────────────────────────────────────────────────────────────
    log_parser = subparsers.add_parser("log", help="Analyse un fichier de log")
    log_parser.add_argument("target", help="Chemin du fichier de log")
    log_parser.add_argument("--extract-iocs", action="store_true", help="Extraction uniquement (pas d'analyse)")
    log_parser.add_argument("--max-iocs", type=int, default=50, help="Nombre max d'IOCs à analyser (défaut: 50)")

    # ── Watch ────────────────────────────────────────────────────────────
    watch_parser = subparsers.add_parser("watch", help="Mode surveillance continue")
    watch_parser.add_argument("target", help="Fichier texte avec les cibles")
    watch_parser.add_argument("--interval", type=int, default=3600, help="Intervalle en secondes (défaut: 3600)")
    watch_parser.add_argument("--alert-email", help="Email pour les alertes de changement")

    # ── Status ───────────────────────────────────────────────────────────
    subparsers.add_parser("status", help="Affiche le statut de bt-knife")

    # ── Bulk ─────────────────────────────────────────────────────────────
    bulk_parser = subparsers.add_parser("bulk", help="Analyse en masse d'IOCs depuis un fichier texte")
    bulk_parser.add_argument("target", help="Fichier texte avec un IOC par ligne")
    bulk_parser.add_argument("--max-iocs", type=int, default=50, help="Nombre max d'IOCs à analyser (défaut: 50)")

    # ── Email ────────────────────────────────────────────────────────────
    email_parser = subparsers.add_parser("email", help="Analyse une adresse email")
    email_parser.add_argument("target", help="Adresse email à analyser")

    # ── CVE ──────────────────────────────────────────────────────────────
    cve_parser = subparsers.add_parser("cve", help="Recherche un CVE (NVD + CIRCL)")
    cve_parser.add_argument("target", help="Identifiant CVE (ex: CVE-2024-1234)")

    # ── Reconstruct ─────────────────────────────────────────────────────
    recon_parser = subparsers.add_parser(
        "reconstruct",
        help="Reconstitue une attaque depuis des sources multiples (PCAP + logs)",
    )
    recon_parser.add_argument("--pcap", help="Chemin du fichier PCAP")
    recon_parser.add_argument("--log", help="Chemin du fichier de log")

    # ── Netmon ──────────────────────────────────────────────────────────
    netmon_parser = subparsers.add_parser(
        "netmon",
        help="Monitoring réseau : connexions actives, historique IP/web, analyse TI",
    )
    netmon_parser.add_argument(
        "mode", nargs="?", default="full",
        choices=["active", "history", "web", "full"],
        help="Mode d'analyse (défaut: full)",
    )
    netmon_parser.add_argument(
        "--analyze", action="store_true",
        help="Analyser les IPs découvertes via les sources TI",
    )
    netmon_parser.add_argument(
        "--max-ips", type=int, default=20,
        help="Nombre max d'IPs à analyser (défaut: 20)",
    )
    netmon_parser.add_argument(
        "--days", type=int, default=7,
        help="Historique sur N jours (défaut: 7)",
    )
    netmon_parser.add_argument(
        "--browser",
        choices=["chrome", "firefox", "safari", "brave", "edge", "all"],
        default="all",
        help="Navigateur cible pour l'historique web (défaut: all)",
    )
    netmon_parser.add_argument(
        "--log-path",
        help="Chemin custom vers un fichier de log système",
    )

    # update-rules parser
    subparsers.add_parser(
        "update-rules",
        help="Mettre à jour automatiquement les règles de détection (Sigma, YARA, Snort)",
    )

    # serve parser (API REST + Web UI)
    serve_parser = subparsers.add_parser(
        "serve",
        help="Lancer l'API REST FastAPI et l'interface Web (port 8000 par défaut)",
    )
    serve_parser.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut: 127.0.0.1)")
    serve_parser.add_argument("--port", type=int, default=8000, help="Port d'écoute (défaut: 8000)")
    serve_parser.add_argument("--reload", action="store_true", help="Rechargement automatique (dev)")
    serve_parser.add_argument("--no-preload", action="store_true", help="Désactiver le préchauffage des moteurs")

    return parser


async def cmd_update_rules(args):
    """Met à jour les règles de détection (Sigma, YARA, Snort)."""
    from scripts.update_rules import update_all_rules
    update_all_rules()


def cmd_serve(args):
    """Démarre l'API REST FastAPI et l'interface Web bt-knife."""
    from api.app import run_server

    run_server(
        host=args.host,
        port=args.port,
        reload=args.reload,
        preload=not args.no_preload,
    )


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """Point d'entrée principal."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        console.print(BANNER.format(version=VERSION))
        parser.print_help()
        sys.exit(0)

    # Mapping commandes
    commands = {
        "url": cmd_url,
        "file": cmd_file,
        "ip": cmd_ip,
        "domain": cmd_domain,
        "hash": cmd_hash,
        "pcap": cmd_pcap,
        "log": cmd_log,
        "watch": cmd_watch,
        "status": cmd_status,
        "bulk": cmd_bulk,
        "email": cmd_email,
        "cve": cmd_cve,
        "reconstruct": cmd_reconstruct,
        "netmon": cmd_netmon,
        "update-rules": cmd_update_rules,
        "serve": cmd_serve,
    }

    handler = commands.get(args.command)
    if not handler:
        parser.print_help()
        sys.exit(1)

    # Mode offline — activer avant toute commande
    if getattr(args, "offline", False):
        from sources import set_offline_mode
        set_offline_mode(True)

    # Banner
    if not getattr(args, "quiet", False):
        console.print(BANNER.format(version=VERSION))

    try:
        if args.command == "serve":
            handler(args)
        else:
            asyncio.run(handler(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]⏹️ Interrompu par l'utilisateur[/]")
        sys.exit(130)
    except Exception as e:
        log.error("Erreur fatale : %s", e)
        if getattr(args, "verbose", False):
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
